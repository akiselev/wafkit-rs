use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        LazyLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use regex::Regex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{failure, ErrorKind, Result};

pub(crate) const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

const SHA256_CHALLENGE: &str = "h7b0c470f0cfe3a80a9e26526ad185f484f6817d0832712a4a37a908786a6a67f";
const SCRYPT_CHALLENGE: &str = "h72f957df656e80ba55f5d8ce2e8c7ccb59687dba3bfb273d54b08a261b2f3002";
const MAX_FIELD_LEN: usize = 16_384;
static PROPS_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bwindow\s*\.\s*gokuProps\s*=\s*").expect("valid gokuProps expression")
});

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct GokuProps {
    pub key: String,
    pub iv: String,
    pub context: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Challenge {
    pub input: String,
    pub hmac: String,
    pub region: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Inputs {
    pub challenge: Challenge,
    pub challenge_type: String,
    pub difficulty: i32,
}

pub(crate) fn parse_interstitial(
    body: &[u8],
    page_url: &Url,
    allowed_challenge_origins: &[Url],
) -> Result<(GokuProps, Url)> {
    let html =
        std::str::from_utf8(body).map_err(|_| failure(ErrorKind::ProtocolError, "interstitial"))?;
    let mut props = GokuProps::default();
    let mut endpoint = None;
    let mut assignments = 0usize;
    let mut cursor = 0usize;

    while let Some(relative) = html[cursor..].find('<') {
        let start = cursor + relative;
        let rest = &html[start..];
        if rest.starts_with("<!--") {
            cursor = rest.find("-->").map_or(html.len(), |end| start + end + 3);
            continue;
        }
        let Some(close_relative) = rest.find('>') else {
            break;
        };
        let close = start + close_relative;
        let tag = &html[start + 1..close];
        if tag.starts_with('!') || tag.starts_with('?') || tag.starts_with('/') {
            cursor = close + 1;
            continue;
        }
        let (name, attrs) = parse_tag(tag);
        if name.eq_ignore_ascii_case("base") {
            return Err(failure(ErrorKind::Unsupported, "html_base"));
        }
        cursor = close + 1;
        if !name.eq_ignore_ascii_case("script") {
            continue;
        }

        let mut src = None;
        for (key, value) in attrs {
            if key.eq_ignore_ascii_case("src") {
                if src.as_ref().is_some_and(|old: &String| !old.is_empty()) {
                    return Err(failure(ErrorKind::Unsupported, "script_source"));
                }
                src = Some(value);
            }
        }
        if let Some(src) = src.filter(|src| !src.is_empty()) {
            let script_url = page_url
                .join(&src)
                .map_err(|_| failure(ErrorKind::Unsupported, "script_source"))?;
            if script_url.path().ends_with("/captcha.js") {
                return Err(failure(ErrorKind::Unsupported, "captcha"));
            }
            if !script_url.path().ends_with("/challenge.js") {
                continue;
            }
            let allowed = allowed_challenge_origins
                .iter()
                .any(|allowed| allowed.origin() == script_url.origin());
            if endpoint.is_some()
                || script_url.scheme() != "https"
                || !script_url.username().is_empty()
                || script_url.password().is_some()
                || script_url.fragment().is_some()
                || script_url.path() != "/challenge.js"
                || !allowed
            {
                return Err(failure(ErrorKind::ScopeViolation, "challenge_origin"));
            }
            let mut origin = script_url;
            origin.set_path("");
            origin.set_query(None);
            endpoint = Some(origin);
            continue;
        }

        let content_end = find_script_end(html, cursor).unwrap_or(html.len());
        let text = &html[cursor..content_end];
        for matched in PROPS_ASSIGNMENT.find_iter(text) {
            assignments += 1;
            if assignments != 1 {
                return Err(failure(ErrorKind::Unsupported, "ambiguous_properties"));
            }
            let tail = &text[matched.end()..];
            let mut values = serde_json::Deserializer::from_str(tail).into_iter::<GokuProps>();
            props = values
                .next()
                .transpose()
                .map_err(|_| failure(ErrorKind::Unsupported, "challenge_properties"))?
                .ok_or_else(|| failure(ErrorKind::Unsupported, "challenge_properties"))?;
            let rest = tail[values.byte_offset()..].trim_start();
            if !rest.is_empty() && !rest.starts_with(';') {
                return Err(failure(ErrorKind::Unsupported, "challenge_properties"));
            }
        }
        if content_end == html.len() {
            break;
        }
        let tag_close = html[content_end..]
            .find('>')
            .map_or(html.len(), |end| content_end + end + 1);
        cursor = tag_close;
    }

    if assignments != 1
        || endpoint.is_none()
        || props.key.is_empty()
        || props.iv.is_empty()
        || props.context.is_empty()
        || props.key.len() > MAX_FIELD_LEN
        || props.iv.len() > MAX_FIELD_LEN
        || props.context.len() > MAX_FIELD_LEN
    {
        return Err(failure(ErrorKind::Unsupported, "interstitial"));
    }
    Ok((props, endpoint.expect("checked above")))
}

fn parse_tag(tag: &str) -> (&str, Vec<(String, String)>) {
    let bytes = tag.as_bytes();
    let mut pos = bytes
        .iter()
        .position(|b| b.is_ascii_whitespace() || *b == b'/')
        .unwrap_or(bytes.len());
    let name = &tag[..pos];
    let mut attrs = Vec::new();
    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b'/') {
            pos += 1;
        }
        let start = pos;
        while pos < bytes.len()
            && !bytes[pos].is_ascii_whitespace()
            && !matches!(bytes[pos], b'=' | b'/')
        {
            pos += 1;
        }
        if start == pos {
            pos += 1;
            continue;
        }
        let key = tag[start..pos].to_ascii_lowercase();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let mut value = String::new();
        if pos < bytes.len() && bytes[pos] == b'=' {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() && matches!(bytes[pos], b'\'' | b'"') {
                let quote = bytes[pos];
                pos += 1;
                let start = pos;
                while pos < bytes.len() && bytes[pos] != quote {
                    pos += 1;
                }
                value = tag[start..pos].to_owned();
                pos = (pos + 1).min(bytes.len());
            } else {
                let start = pos;
                while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'/' {
                    pos += 1;
                }
                value = tag[start..pos].to_owned();
            }
        }
        attrs.push((key, value));
    }
    (name, attrs)
}

fn find_script_end(html: &str, from: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut pos = from;
    while pos + 8 <= bytes.len() {
        if bytes[pos] == b'<'
            && bytes[pos + 1] == b'/'
            && html[pos + 2..]
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case("script"))
        {
            let after = pos + 8;
            if after == bytes.len() || bytes[after].is_ascii_whitespace() || bytes[after] == b'>' {
                return Some(pos);
            }
        }
        pos += 1;
    }
    None
}

fn solve_proof(
    input: &Inputs,
    checksum: &str,
    max_attempts: u64,
    deadline: Instant,
) -> Result<String> {
    let length = if input.challenge_type == SCRYPT_CHALLENGE {
        128
    } else if input.challenge_type == SHA256_CHALLENGE {
        256
    } else {
        return Err(failure(ErrorKind::Unsupported, "proof_type"));
    };
    if input.difficulty < 0
        || input.difficulty > length
        || input.challenge.input.is_empty()
        || input.challenge.input.len() > MAX_FIELD_LEN
        || input.challenge.hmac.is_empty()
        || input.challenge.region.is_empty()
    {
        return Err(failure(ErrorKind::ProtocolError, "proof_inputs"));
    }

    let prefix = format!("{}{}", input.challenge.input, checksum);
    let scrypt_params = scrypt::Params::new(7, 8, 1, 16)
        .map_err(|_| failure(ErrorKind::ProtocolError, "scrypt"))?;
    for nonce in 0..max_attempts {
        if Instant::now() >= deadline {
            return Err(failure(ErrorKind::Timeout, "proof"));
        }
        let solution = nonce.to_string();
        let candidate = format!("{prefix}{solution}");
        let digest = if input.challenge_type == SHA256_CHALLENGE {
            Sha256::digest(candidate.as_bytes()).to_vec()
        } else {
            let mut digest = [0u8; 16];
            scrypt::scrypt(
                candidate.as_bytes(),
                checksum.as_bytes(),
                &scrypt_params,
                &mut digest,
            )
            .map_err(|_| failure(ErrorKind::ProtocolError, "scrypt"))?;
            digest.to_vec()
        };
        if Instant::now() >= deadline {
            return Err(failure(ErrorKind::Timeout, "proof"));
        }
        let mut remaining = input.difficulty;
        for value in digest {
            let zeros = value.leading_zeros() as i32;
            remaining -= zeros;
            if remaining <= 0 {
                return Ok(solution);
            }
            if zeros < 8 {
                break;
            }
        }
    }
    Err(failure(ErrorKind::ProofBudget, "proof"))
}

pub(crate) async fn build_payload(
    input: Inputs,
    props: GokuProps,
    application_host: &str,
    proof_timeout: Duration,
    max_attempts: u64,
) -> Result<Value> {
    let application_host = application_host.to_owned();
    let worker = tokio::task::spawn_blocking(move || {
        build_payload_sync(input, props, application_host, proof_timeout, max_attempts)
    });
    match tokio::time::timeout(proof_timeout, worker).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(failure(ErrorKind::ProtocolError, "proof_worker")),
        Err(_) => Err(failure(ErrorKind::Timeout, "proof")),
    }
}

fn build_payload_sync(
    input: Inputs,
    props: GokuProps,
    application_host: String,
    proof_timeout: Duration,
    max_attempts: u64,
) -> Result<Value> {
    let deadline = Instant::now()
        .checked_add(proof_timeout)
        .unwrap_or_else(Instant::now);
    if Instant::now() >= deadline {
        return Err(failure(ErrorKind::Timeout, "proof"));
    }
    let mut random = Random::new()?;
    let (checksum, signal) = fingerprint(&mut random)?;
    let solution = solve_proof(&input, &checksum, max_attempts, deadline)?;
    let metric =
        |name: &str, value: f64, unit: &str| json!({"name": name, "value": value, "unit": unit});
    let metrics = vec![
        metric("2", random.float(), "2"),
        metric("100", 0.0, "2"),
        metric("101", 0.0, "2"),
        metric("102", 0.0, "2"),
        metric("103", 8.0, "2"),
        metric("104", 0.0, "2"),
        metric("105", 0.0, "2"),
        metric("106", 0.0, "2"),
        metric("107", 0.0, "2"),
        metric("108", 1.0, "2"),
        metric("undefined", 0.0, "2"),
        metric("110", 0.0, "2"),
        metric("111", 2.0, "2"),
        metric("112", 0.0, "2"),
        metric("undefined", 0.0, "2"),
        metric("3", 4.0, "2"),
        metric("7", 0.0, "4"),
        metric("1", random.float() * 10.0 + 10.0, "2"),
        metric("4", 36.5, "2"),
        metric("5", random.float(), "2"),
        metric("6", random.float() * 10.0 + 50.0, "2"),
        metric("0", random.float() * 10.0 + 130.0, "2"),
        metric("8", 1.0, "4"),
    ];
    Ok(json!({
        "challenge": input.challenge,
        "solution": solution,
        "signals": [{"name": "Zoey", "value": {"Present": signal}}],
        "checksum": checksum,
        "existing_token": Value::Null,
        "client": "Browser",
        "domain": application_host,
        "metrics": metrics,
        "goku_props": props,
    }))
}

fn fingerprint(random: &mut Random) -> Result<(String, String)> {
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failure(ErrorKind::ProtocolError, "fingerprint"))?
        .as_millis() as i64;
    let mut bins = vec![0; 256];
    for bin in &mut bins {
        *bin = random.below(40);
    }
    bins[0] = random.below(2100) + 14_473;
    bins[255] = random.below(2100) + 14_473;
    let extensions = "ANGLE_instanced_arrays;EXT_blend_minmax;EXT_clip_control;EXT_color_buffer_half_float;EXT_depth_clamp;EXT_disjoint_timer_query;EXT_float_blend;EXT_frag_depth;EXT_polygon_offset_clamp;EXT_shader_texture_lod;EXT_texture_compression_bptc;EXT_texture_compression_rgtc;EXT_texture_filter_anisotropic;EXT_texture_mirror_clamp_to_edge;EXT_sRGB;KHR_parallel_shader_compile;OES_element_index_uint;OES_fbo_render_mipmap;OES_standard_derivatives;OES_texture_float;OES_texture_float_linear;OES_texture_half_float;OES_texture_half_float_linear;OES_vertex_array_object;WEBGL_blend_func_extended;WEBGL_color_buffer_float;WEBGL_compressed_texture_s3tc;WEBGL_compressed_texture_s3tc_srgb;WEBGL_debug_renderer_info;WEBGL_debug_shaders;WEBGL_depth_texture;WEBGL_draw_buffers;WEBGL_lose_context;WEBGL_multi_draw;WEBGL_polygon_mode";
    let fp = json!({
        "metrics": {"fp2": 1, "browser": 0, "capabilities": 1, "gpu": 7, "dnt": 0, "math": 0, "screen": 0, "navigator": 0, "auto": 1, "stealth": 0, "subtle": 0, "canvas": 113, "formdetector": 1, "be": 0},
        "start": start,
        "flashVersion": Value::Null,
        "plugins": [
            {"name": "PDF Viewer", "str": "PDF Viewer "},
            {"name": "Chrome PDF Viewer", "str": "Chrome PDF Viewer "},
            {"name": "Chromium PDF Viewer", "str": "Chromium PDF Viewer "},
            {"name": "Microsoft Edge PDF Viewer", "str": "Microsoft Edge PDF Viewer "},
            {"name": "WebKit built-in PDF", "str": "WebKit built-in PDF "},
        ],
        "dupedPlugins": "PDF Viewer Chrome PDF Viewer Chromium PDF Viewer Microsoft Edge PDF Viewer WebKit built-in PDF ||1920-1080-1032-24-*-*-*",
        "screenInfo": "1920-1080-1032-24-*-*-*",
        "referrer": "",
        "userAgent": USER_AGENT,
        "location": "",
        "webDriver": false,
        "capabilities": {
            "css": {"textShadow": 1, "WebkitTextStroke": 1, "boxShadow": 1, "borderRadius": 1, "borderImage": 1, "opacity": 1, "transform": 1, "transition": 1},
            "js": {"audio": true, "geolocation": random.below(2) == 1, "localStorage": "supported", "touch": false, "video": true, "webWorker": random.below(2) == 1},
            "elapsed": 1,
        },
        "gpu": {"vendor": "Google Inc. (AMD)", "model": "ANGLE (AMD, AMD Radeon(TM) Graphics (0x00001681) Direct3D11 vs_5_0 ps_5_0, D3D11)", "extensions": extensions.split(';').collect::<Vec<_>>()},
        "dnt": Value::Null,
        "math": {"tan": "-1.4214488238747245", "sin": "0.8178819121159085", "cos": "-0.5753861119575491"},
        "automation": {"wd": {"properties": {"document": [], "window": [], "navigator": []}}, "phantom": {"properties": {"window": []}}},
        "stealth": {"t1": 0, "t2": 0, "i": 1, "mte": 0, "mtd": false},
        "crypto": {"crypto": 1, "subtle": 1, "encrypt": true, "decrypt": true, "wrapKey": true, "unwrapKey": true, "sign": true, "verify": true, "digest": true, "deriveBits": true, "deriveKey": true, "getRandomValues": true, "randomUUID": true},
        "canvas": {"hash": random.below(90_020_000) + 645_172_295, "emailHash": Value::Null, "histogramBins": bins},
        "formDetected": false,
        "numForms": 0,
        "numFormElements": 0,
        "be": {"si": false},
        "end": start + 1,
        "errors": [],
        "version": "2.4.0",
        "id": random.uuid(),
    });
    let payload =
        serde_json::to_vec(&fp).map_err(|_| failure(ErrorKind::ProtocolError, "fingerprint"))?;
    let checksum = format!("{:08X}", crc32(&payload));
    let mut plain = format!("{checksum}#").into_bytes();
    plain.extend_from_slice(&payload);
    let signal = encrypt_fingerprint(&plain, random);
    Ok((checksum, signal))
}

static RANDOM_COUNTER: AtomicU64 = AtomicU64::new(1);

struct Random(u64);

impl Random {
    fn new() -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| failure(ErrorKind::ProtocolError, "fingerprint"))?
            .as_nanos();
        let sequence = RANDOM_COUNTER.fetch_add(1, Ordering::Relaxed);
        let seed = format!("{nanos}:{}:{sequence}", std::process::id());
        let digest = Sha256::digest(seed.as_bytes());
        let state = u64::from_le_bytes(digest[..8].try_into().expect("eight bytes"));
        Ok(Self(if state == 0 {
            0x9e3779b97f4a7c15
        } else {
            state
        }))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545f4914f6cdd1d)
    }

    fn below(&mut self, upper: i32) -> i32 {
        (self.next() % upper as u64) as i32
    }

    fn float(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn uuid(&mut self) -> String {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.next().to_be_bytes());
        bytes[8..].copy_from_slice(&self.next().to_be_bytes());
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let hex = hex::encode(bytes);
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    }

    fn iv(&mut self) -> [u8; 12] {
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&self.next().to_be_bytes());
        iv[8..].copy_from_slice(&(self.next() as u32).to_be_bytes());
        iv
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn encrypt_fingerprint(plain: &[u8], random: &mut Random) -> String {
    const KEY: [u8; 32] = [
        0x6f, 0x71, 0xa5, 0x12, 0xb1, 0xe0, 0x35, 0xea, 0xab, 0x53, 0xd8, 0xbe, 0x73, 0x12, 0x0d,
        0x3f, 0xb6, 0x8a, 0x0c, 0xa3, 0x46, 0xb9, 0x56, 0x0a, 0xab, 0x3e, 0x5c, 0xdf, 0x75, 0x3d,
        0x5e, 0x98,
    ];
    let iv = random.iv();
    let aes = Aes256::new(&KEY);
    let mut h = [0u8; 16];
    aes.encrypt(&mut h);
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(&iv);
    counter[15] = 1;
    let initial = counter;
    let mut ciphertext = vec![0u8; plain.len()];
    for (block_index, (source, destination)) in
        plain.chunks(16).zip(ciphertext.chunks_mut(16)).enumerate()
    {
        increment_counter(&mut counter);
        let mut stream = counter;
        aes.encrypt(&mut stream);
        for i in 0..source.len() {
            destination[i] = source[i] ^ stream[i];
        }
        debug_assert!(block_index < u32::MAX as usize);
    }
    let mut s = [0u8; 16];
    for block in ciphertext.chunks(16) {
        let mut padded = [0u8; 16];
        padded[..block.len()].copy_from_slice(block);
        xor(&mut s, &padded);
        s = galois_multiply(&s, &h);
    }
    let mut lengths = [0u8; 16];
    lengths[8..].copy_from_slice(&((plain.len() as u64) * 8).to_be_bytes());
    xor(&mut s, &lengths);
    s = galois_multiply(&s, &h);
    let mut tag_mask = initial;
    aes.encrypt(&mut tag_mask);
    xor(&mut s, &tag_mask);
    format!(
        "{}::{}::{}",
        BASE64.encode(iv),
        hex::encode(s),
        hex::encode(ciphertext)
    )
}

fn increment_counter(counter: &mut [u8; 16]) {
    let value = u32::from_be_bytes(counter[12..].try_into().expect("four bytes")).wrapping_add(1);
    counter[12..].copy_from_slice(&value.to_be_bytes());
}

fn xor(left: &mut [u8; 16], right: &[u8; 16]) {
    for i in 0..16 {
        left[i] ^= right[i];
    }
}

fn galois_multiply(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if (x[i / 8] >> (7 - i % 8)) & 1 == 1 {
            xor(&mut z, &v);
        }
        let low = v[15] & 1;
        for j in (1..16).rev() {
            v[j] = (v[j] >> 1) | (v[j - 1] << 7);
        }
        v[0] >>= 1;
        if low == 1 {
            v[0] ^= 0xe1;
        }
    }
    z
}

struct Aes256 {
    round_keys: [u8; 240],
}

impl Aes256 {
    fn new(key: &[u8; 32]) -> Self {
        let mut round_keys = [0u8; 240];
        round_keys[..32].copy_from_slice(key);
        let mut generated = 32;
        let mut rcon = 1u8;
        let mut temp = [0u8; 4];
        while generated < 240 {
            temp.copy_from_slice(&round_keys[generated - 4..generated]);
            if generated % 32 == 0 {
                temp.rotate_left(1);
                for byte in &mut temp {
                    *byte = SBOX[*byte as usize];
                }
                temp[0] ^= rcon;
                rcon = xtime(rcon);
            } else if generated % 32 == 16 {
                for byte in &mut temp {
                    *byte = SBOX[*byte as usize];
                }
            }
            for byte in temp {
                round_keys[generated] = round_keys[generated - 32] ^ byte;
                generated += 1;
            }
        }
        Self { round_keys }
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[..16]);
        for round in 1..14 {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, &self.round_keys[round * 16..round * 16 + 16]);
        }
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[224..240]);
    }
}

fn add_round_key(state: &mut [u8; 16], key: &[u8]) {
    for i in 0..16 {
        state[i] ^= key[i];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state {
        *byte = SBOX[*byte as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for row in 0..4 {
        for column in 0..4 {
            state[row + 4 * column] = old[row + 4 * ((column + row) % 4)];
        }
    }
}

fn xtime(value: u8) -> u8 {
    (value << 1) ^ (((value >> 7) & 1) * 0x1b)
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let i = column * 4;
        let [a, b, c, d] = [state[i], state[i + 1], state[i + 2], state[i + 3]];
        let all = a ^ b ^ c ^ d;
        state[i] ^= all ^ xtime(a ^ b);
        state[i + 1] ^= all ^ xtime(b ^ c);
        state[i + 2] ^= all ^ xtime(c ^ d);
        state[i + 3] ^= all ^ xtime(d ^ a);
    }
}

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[cfg(test)]
mod tests {
    use super::*;

    const APP_ORIGIN: &str = "https://app.example.test";
    const CHALLENGE_ORIGIN: &str = "https://challenge.example.test";

    fn interstitial(host: &str) -> String {
        format!(
            r#"<html><script src="https://unrelated.example.test/a.js"></script><script>window.gokuProps = {{"key":"key","iv":"iv","context":"value;with:semicolon"}};</script><script defer src='{host}/challenge.js'></script></html>"#
        )
    }

    fn inputs() -> Inputs {
        Inputs {
            challenge: Challenge {
                input: "fixture-seed".into(),
                hmac: "fixture-hmac".into(),
                region: "fixture-region".into(),
            },
            challenge_type: SHA256_CHALLENGE.into(),
            difficulty: 3,
        }
    }

    #[test]
    fn interstitial_parses_attributes_and_json_strings() {
        let page = Url::parse(&format!("{APP_ORIGIN}/page")).unwrap();
        let allowed = [Url::parse(CHALLENGE_ORIGIN).unwrap()];
        let (props, endpoint) =
            parse_interstitial(interstitial(CHALLENGE_ORIGIN).as_bytes(), &page, &allowed).unwrap();
        assert_eq!(props.context, "value;with:semicolon");
        assert_eq!(endpoint.origin(), allowed[0].origin());

        let malformed = vec![
            r#"<script>window.gokuProps={"key":"k","iv":"i","context":"c"};</script><script src="https://unrelated.example.test/a.js"></script>"#.to_owned(),
            format!(r#"<script src="{CHALLENGE_ORIGIN}/challenge.js"></script>"#),
            interstitial("https://outside.example.test"),
            format!("<base href=\"https://outside.example.test\">{}", interstitial(CHALLENGE_ORIGIN)),
            format!("{}<script>window.gokuProps={{}};</script>", interstitial(CHALLENGE_ORIGIN)),
            format!("{}<script src=\"{CHALLENGE_ORIGIN}/challenge.js\"></script>", interstitial(CHALLENGE_ORIGIN)),
            interstitial(CHALLENGE_ORIGIN).replace("/challenge.js", "/different/challenge.js"),
            interstitial(CHALLENGE_ORIGIN).replace("/challenge.js", "/captcha.js"),
            interstitial(CHALLENGE_ORIGIN).replace(r#""context":"value;with:semicolon""#, r#""context":{}"#),
            interstitial(CHALLENGE_ORIGIN).replace("};</script>", "} + execute();</script>"),
        ];
        for body in malformed {
            assert!(
                parse_interstitial(body.as_bytes(), &page, &allowed).is_err(),
                "accepted {body}"
            );
        }
    }

    #[test]
    fn proof_algorithms_honor_difficulty_and_bounds() {
        for kind in [SHA256_CHALLENGE, SCRYPT_CHALLENGE] {
            let mut input = inputs();
            input.challenge_type = kind.into();
            input.difficulty = 2;
            let deadline = Instant::now() + Duration::from_secs(5);
            let solution = solve_proof(&input, "checksum", 1024, deadline).unwrap();
            let candidate = format!("{}checksum{solution}", input.challenge.input);
            let digest = if kind == SHA256_CHALLENGE {
                Sha256::digest(candidate.as_bytes()).to_vec()
            } else {
                let mut output = [0u8; 16];
                scrypt::scrypt(
                    candidate.as_bytes(),
                    b"checksum",
                    &scrypt::Params::new(7, 8, 1, 16).unwrap(),
                    &mut output,
                )
                .unwrap();
                output.to_vec()
            };
            assert_eq!(digest[0] >> 6, 0);
        }
        let mut input = inputs();
        input.difficulty = 256;
        assert_eq!(
            solve_proof(
                &input,
                "checksum",
                1,
                Instant::now() + Duration::from_secs(1)
            )
            .unwrap_err()
            .kind,
            ErrorKind::ProofBudget
        );
        input.difficulty = -1;
        assert!(solve_proof(
            &input,
            "checksum",
            1,
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
        input.difficulty = 257;
        assert!(solve_proof(
            &input,
            "checksum",
            1,
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
        assert_eq!(
            solve_proof(&inputs(), "checksum", 1024, Instant::now())
                .unwrap_err()
                .kind,
            ErrorKind::Timeout
        );
    }

    #[tokio::test]
    async fn payload_has_exchange_shape() {
        let props = GokuProps {
            key: "key".into(),
            iv: "iv".into(),
            context: "context".into(),
        };
        let payload = build_payload(
            inputs(),
            props,
            "app.example.test",
            Duration::from_secs(5),
            1024,
        )
        .await
        .unwrap();
        assert_eq!(payload["domain"], "app.example.test");
        assert_eq!(payload["goku_props"]["context"], "context");
        assert!(payload["existing_token"].is_null());
        assert_eq!(payload["signals"][0]["name"], "Zoey");
        assert_eq!(payload["metrics"].as_array().unwrap().len(), 23);
        assert!(payload["solution"]
            .as_str()
            .is_some_and(|nonce| nonce.parse::<u64>().is_ok()));
    }

    #[test]
    fn aes_256_matches_standard_vector() {
        let key = [0u8; 32];
        let mut block = [0u8; 16];
        Aes256::new(&key).encrypt(&mut block);
        assert_eq!(hex::encode(block), "dc95c078a2408989ad48a21492842087");
    }
}
