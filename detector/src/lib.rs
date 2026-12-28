//! Passive WAF/interstitial response classification.
//!
//! No HTTP client, browser, proxy, credentials, challenge solver, or I/O.
//! Absence of a detection is not proof that the payload is valid or authorized.
//! Collectors should pass a bounded response body and independently validate
//! content type/schema/identity before applying authoritative updates.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use http::{header::HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Family {
    #[serde(rename = "aws.challenge")]
    AwsChallenge,
    #[serde(rename = "aws.captcha")]
    AwsCaptcha,
    #[serde(rename = "aws.block")]
    AwsBlock,
    #[serde(rename = "cloudflare.challenge")]
    CloudflareChallenge,
    #[serde(rename = "cloudflare.block")]
    CloudflareBlock,
    #[serde(rename = "cloudflare.bot_management")]
    CloudflareBotManagement,
    #[serde(rename = "ddosguard.interstitial")]
    DdosGuard,
    #[serde(rename = "cloudflare.turnstile")]
    Turnstile,
    #[serde(rename = "imperva.incapsula")]
    ImpervaIncapsula,
    #[serde(rename = "imperva.reese84")]
    ImpervaReese84,
    #[serde(rename = "imperva.utmvc")]
    ImpervaUtmvc,
    #[serde(rename = "akamai.bot_manager")]
    AkamaiBotManager,
    #[serde(rename = "akamai.edge")]
    AkamaiEdge,
    #[serde(rename = "datadome.challenge")]
    DataDome,
    #[serde(rename = "perimeterx.challenge")]
    PerimeterX,
    #[serde(rename = "kasada.challenge")]
    Kasada,
    #[serde(rename = "alibaba.waf")]
    AlibabaWaf,
    #[serde(rename = "queueit.waiting_room")]
    QueueIt,
}

/// What the response itself shows, not whether a challenge is solvable or the
/// application content is accessible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Present,
    Challenge,
    Block,
    SoftBlock,
    Queue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub family: Family,
    pub confidence: String,
    pub state: State,
    pub evidence: Vec<String>,
}

impl Detection {
    pub fn is_active(&self) -> bool {
        matches!(
            self.state,
            State::Challenge | State::Block | State::SoftBlock
        )
    }

    /// Whether a passive collector must stop processing this response as
    /// application content. A queue is not an active challenge, but it is
    /// also not the resource the collector requested.
    pub fn requires_stop(&self) -> bool {
        self.is_active() || self.state == State::Queue
    }
}

// A branded title is a page signal. The service also hosts ordinary pages.
static DDOS_GUARD_TITLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<title[\t\n\r ]*>[\t\n\r ]*ddos-guard[\t\n\r ]*</title[\t\n\r ]*>")
        .expect("valid static DDoS-Guard title regex")
});
static DDOS_GUARD_CHALLENGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/\.well-known/ddos-guard/js-challenge/")
        .expect("valid static DDoS-Guard challenge regex")
});
static CLOUDFLARE_TITLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)<title[\t\n\r ]*>[\t\n\r ]*just a moment(?:\.\.\.|…)[\t\n\r ]*</title[\t\n\r ]*>",
    )
    .expect("valid static Cloudflare title regex")
});

/// Detect response signals without a captured HTTP status.
pub fn detect(headers: &HeaderMap, body: &[u8]) -> Vec<Detection> {
    detect_inner(None, headers, body)
}

/// Identify response signals, not solvability or an application's access
/// decision. Multiple detections may coexist, and no signals does not prove
/// that no WAF is present.
pub fn detect_response(status: StatusCode, headers: &HeaderMap, body: &[u8]) -> Vec<Detection> {
    detect_inner(Some(status), headers, body)
}

fn detect_inner(status: Option<StatusCode>, headers: &HeaderMap, body: &[u8]) -> Vec<Detection> {
    let mut out = Vec::new();
    let text = String::from_utf8_lossy(body).to_lowercase();
    let cookies = cookie_names(headers);
    let block_status = matches!(
        status,
        Some(
            StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
        )
    );

    match header(headers, "x-amzn-waf-action")
        .trim()
        .to_lowercase()
        .as_str()
    {
        "challenge" => add(
            &mut out,
            Family::AwsChallenge,
            "high",
            State::Challenge,
            &["x-amzn-waf-action: challenge"],
        ),
        "captcha" => add(
            &mut out,
            Family::AwsCaptcha,
            "high",
            State::Challenge,
            &["x-amzn-waf-action: captcha"],
        ),
        "block" => add(
            &mut out,
            Family::AwsBlock,
            "high",
            State::Block,
            &["x-amzn-waf-action: block"],
        ),
        _ => {}
    }

    let mitigated = header(headers, "cf-mitigated").trim().to_lowercase();
    if !mitigated.is_empty() {
        match mitigated.as_str() {
            "challenge" | "managed_challenge" => add(
                &mut out,
                Family::CloudflareChallenge,
                "high",
                State::Challenge,
                &[match mitigated.as_str() {
                    "challenge" => "cf-mitigated: challenge",
                    _ => "cf-mitigated: managed_challenge",
                }],
            ),
            "block" => add(
                &mut out,
                Family::CloudflareBlock,
                "high",
                State::Block,
                &["cf-mitigated: block"],
            ),
            _ => {}
        }
    } else if CLOUDFLARE_TITLE.is_match(&text) && text.contains("/cdn-cgi/challenge-platform/") {
        add(
            &mut out,
            Family::CloudflareChallenge,
            "medium",
            State::Challenge,
            &["interstitial title and Cloudflare challenge-platform reference"],
        );
    }
    if has_cookie(&cookies, &["__cf_bm"])
        && !has_detection(&out, Family::CloudflareChallenge)
        && !has_detection(&out, Family::CloudflareBlock)
    {
        add(
            &mut out,
            Family::CloudflareBotManagement,
            "low",
            State::Present,
            &["Cloudflare bot-management cookie"],
        );
    }

    let ddos_guard_title = DDOS_GUARD_TITLE.is_match(&text);
    let ddos_guard_challenge = DDOS_GUARD_CHALLENGE.is_match(&text);
    if ddos_guard_title || ddos_guard_challenge {
        let mut evidence = Vec::with_capacity(3);
        if ddos_guard_title {
            evidence.push("DDoS-Guard title marker".to_owned());
        }
        if ddos_guard_challenge {
            evidence.push("DDoS-Guard js-challenge reference".to_owned());
        }
        let server_matches = header(headers, "server")
            .trim()
            .eq_ignore_ascii_case("ddos-guard");
        if server_matches {
            evidence.push("matching DDoS-Guard server header".to_owned());
        }
        out.push(Detection {
            family: Family::DdosGuard,
            confidence: if server_matches { "high" } else { "medium" }.to_owned(),
            state: State::Challenge,
            evidence,
        });
    }

    if text.contains("challenges.cloudflare.com/turnstile/") {
        add(
            &mut out,
            Family::Turnstile,
            "medium",
            State::Challenge,
            &["Turnstile script reference; widget may be optional"],
        );
    }

    // Imperva / Incapsula has two generations. Cookie prefixes are authoritative.
    let incapsula_cookie = has_cookie_prefix(&cookies, &["visid_incap_", "incap_ses_", "nlbi_"]);
    let incapsula_header = header(headers, "x-cdn")
        .to_lowercase()
        .contains("incapsula")
        || !header(headers, "x-iinfo").is_empty();
    let incapsula_body = text.contains("_incapsula_resource");
    let incident = text.contains("incapsula incident id");
    if incapsula_cookie || incapsula_header || incapsula_body || incident {
        let (state, confidence) = if incident {
            (State::Block, "high")
        } else if block_status || incapsula_cookie || incapsula_body {
            (State::Challenge, "high")
        } else {
            (State::Present, "low")
        };
        let mut evidence = vec!["Imperva/Incapsula response marker".to_owned()];
        if incident {
            evidence.push("Incapsula incident ID".to_owned());
        }
        out.push(Detection {
            family: Family::ImpervaIncapsula,
            confidence: confidence.to_owned(),
            state,
            evidence,
        });
    }
    if text.contains("_incapsula_resource?swjiylwa=") {
        add(
            &mut out,
            Family::ImpervaUtmvc,
            "medium",
            State::Challenge,
            &["UTMVC script reference"],
        );
    }
    if has_cookie(&cookies, &["reese84"]) {
        add(
            &mut out,
            Family::ImpervaReese84,
            "high",
            State::Challenge,
            &["Reese84 token cookie"],
        );
    } else if text.contains("reese84") {
        add(
            &mut out,
            Family::ImpervaReese84,
            "low",
            State::Present,
            &["Reese84 name in page; requires confirmation"],
        );
    }

    // Akamai Bot Manager is cookie-driven. AkamaiGHost alone is only edge presence.
    let akamai_bot = has_cookie(
        &cookies,
        &["_abck", "bm_sz", "ak_bmsc", "bm_sv", "bm_mi", "sbsd"],
    );
    let akamai_edge = header(headers, "server")
        .trim()
        .eq_ignore_ascii_case("AkamaiGHost")
        || !header(headers, "x-akamai-transformed").is_empty()
        || header(headers, "server-timing")
            .to_lowercase()
            .contains("ak_p");
    let akamai_denial = !header(headers, "x-reference-error").is_empty()
        || (akamai_edge
            && (text.contains("reference #")
                || text.contains("access denied")
                || text.contains("access to this page has been denied")));
    let denial_state = if status == Some(StatusCode::OK) {
        State::SoftBlock
    } else {
        State::Block
    };
    if akamai_bot && akamai_denial {
        add(
            &mut out,
            Family::AkamaiBotManager,
            "high",
            denial_state,
            &["Akamai Bot Manager cookie and denial page"],
        );
    } else if akamai_bot {
        add(
            &mut out,
            Family::AkamaiBotManager,
            "high",
            State::Present,
            &["Akamai Bot Manager cookie"],
        );
    } else if akamai_denial {
        add(
            &mut out,
            Family::AkamaiBotManager,
            "medium",
            denial_state,
            &["Akamai denial page or reference"],
        );
    } else if akamai_edge {
        add(
            &mut out,
            Family::AkamaiEdge,
            "low",
            State::Present,
            &["Akamai edge header"],
        );
    }

    if !header(headers, "x-datadome").is_empty()
        || !header(headers, "x-datadome-cid").is_empty()
        || has_cookie(&cookies, &["datadome"])
    {
        let state = if block_status || text.contains("captcha-delivery.com") {
            State::Challenge
        } else {
            State::Present
        };
        add(
            &mut out,
            Family::DataDome,
            "high",
            state,
            &["DataDome header or cookie"],
        );
    } else if text.contains("captcha-delivery.com") {
        add(
            &mut out,
            Family::DataDome,
            "high",
            State::Challenge,
            &["DataDome captcha-delivery reference"],
        );
    }

    let px_cookie = has_cookie(
        &cookies,
        &["_px3", "_pxhd", "pxcts", "_pxcaptcha", "_pxvid"],
    );
    let px_body =
        text.contains("_pxappid") || text.contains("px-cloud.net") || text.contains("px-captcha");
    if px_cookie || px_body {
        let mut state = State::Present;
        let mut confidence = "medium";
        let mut evidence = vec!["PerimeterX cookie or script marker".to_owned()];
        if text.contains("access to this page has been denied") {
            state = if status == Some(StatusCode::OK) {
                State::SoftBlock
            } else {
                State::Block
            };
            confidence = "high";
            evidence.push("PerimeterX denial copy".to_owned());
        } else if text.contains("px-captcha") || has_cookie(&cookies, &["_px3", "_pxcaptcha"]) {
            state = State::Challenge;
            confidence = "high";
        }
        out.push(Detection {
            family: Family::PerimeterX,
            confidence: confidence.to_owned(),
            state,
            evidence,
        });
    }

    let kpsdk = !header(headers, "x-kpsdk-ct").is_empty()
        || !header(headers, "x-kpsdk-cd").is_empty()
        || !header(headers, "x-kpsdk-v").is_empty()
        || !header(headers, "x-kpsdk-r").is_empty();
    if kpsdk {
        add(
            &mut out,
            Family::Kasada,
            "high",
            State::Challenge,
            &["Kasada x-kpsdk header"],
        );
    } else if text.contains("kpsdk") || text.contains("149e9513-01fa-4fb0-aad4-566afd725d1b") {
        add(
            &mut out,
            Family::Kasada,
            "medium",
            State::Challenge,
            &["Kasada script marker"],
        );
    }

    if has_cookie(
        &cookies,
        &["acw_sc__v2", "acw_sc__v3", "aliyungf_tc", "acw_tc"],
    ) || text.contains("acw_sc__v2")
        || text.contains("acw_sc__v3")
    {
        add(
            &mut out,
            Family::AlibabaWaf,
            "high",
            State::Challenge,
            &["Alibaba Cloud WAF challenge cookie or script"],
        );
    }

    let location = header(headers, "location").to_lowercase();
    if location.contains("queue-it.net")
        || text.contains("queue-it.net")
        || text.contains("you are now in line")
    {
        add(
            &mut out,
            Family::QueueIt,
            "medium",
            State::Queue,
            &["Queue-it waiting-room redirect or page"],
        );
    }

    out
}

fn add(
    out: &mut Vec<Detection>,
    family: Family,
    confidence: &str,
    state: State,
    evidence: &[&str],
) {
    out.push(Detection {
        family,
        confidence: confidence.to_owned(),
        state,
        evidence: evidence.iter().map(|value| (*value).to_owned()).collect(),
    });
}

fn has_detection(detections: &[Detection], family: Family) -> bool {
    detections
        .iter()
        .any(|detection| detection.family == family)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

fn cookie_names(headers: &HeaderMap) -> HashSet<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|line| {
            let pair = line.split(';').next().unwrap_or_default();
            let (name, _) = pair.split_once('=')?;
            let name = name.trim().to_lowercase();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

fn has_cookie(cookies: &HashSet<String>, names: &[&str]) -> bool {
    names.iter().any(|name| cookies.contains(*name))
}

fn has_cookie_prefix(cookies: &HashSet<String>, prefixes: &[&str]) -> bool {
    cookies
        .iter()
        .any(|name| prefixes.iter().any(|prefix| name.starts_with(prefix)))
}

#[cfg(test)]
mod tests {
    use http::header::{HeaderValue, SET_COOKIE};

    use super::*;

    #[test]
    fn layered_detection_does_not_claim_solvability() {
        let mut headers = HeaderMap::new();
        headers.insert("x-amzn-waf-action", HeaderValue::from_static("challenge"));
        headers.insert("cf-mitigated", HeaderValue::from_static("challenge"));
        let got = detect(
            &headers,
            br#"<script src="/_Incapsula_Resource?SWJIYLWA=sample"></script>"#,
        );
        assert_eq!(got.len(), 4);
        assert_eq!(got[2].family, Family::ImpervaIncapsula);
        assert_eq!(got[2].confidence, "high");
        assert_eq!(got[3].family, Family::ImpervaUtmvc);
        assert_eq!(got[3].confidence, "medium");
    }

    #[test]
    fn ordinary_cloudflare_response_is_not_a_challenge() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("cloudflare"));
        headers.insert("cf-ray", HeaderValue::from_static("example"));
        assert!(detect(&headers, b"ordinary application content").is_empty());
    }

    #[test]
    fn ddos_guard_interstitial() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("ddos-guard"));
        for page in [
            "ordinary file listing",
            "<title>Books about DDoS-Guard</title>",
            "<title>Access denied</title>",
        ] {
            assert!(detect(&headers, page.as_bytes()).is_empty());
        }

        let page = b"<TITLE>\n DDoS-Guard </TITLE>";
        let got = detect(&HeaderMap::new(), page);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::DdosGuard);
        assert_eq!(got[0].confidence, "medium");
        assert_eq!(got[0].state, State::Challenge);

        headers.insert("cf-mitigated", HeaderValue::from_static("challenge"));
        let got = detect(&headers, page);
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].family, Family::DdosGuard);
        assert_eq!(got[1].confidence, "high");
        assert_eq!(got[1].evidence.len(), 2);
    }

    #[test]
    fn cloudflare_interstitial_body() {
        let title = "<title>Just a moment...</title>";
        let script = "<script src='/cdn-cgi/challenge-platform/sample'></script>";
        for page in [title, script] {
            assert!(detect(&HeaderMap::new(), page.as_bytes()).is_empty());
        }
        let got = detect(&HeaderMap::new(), format!("{title}{script}").as_bytes());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::CloudflareChallenge);
        assert_eq!(got[0].confidence, "medium");
        assert_eq!(got[0].state, State::Challenge);
    }

    #[test]
    fn ddos_guard_challenge_script() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("ddos-guard"));
        let got = detect(
            &headers,
            br#"<script src="/.well-known/ddos-guard/js-challenge/index.js"></script>"#,
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::DdosGuard);
        assert_eq!(got[0].confidence, "high");
        assert_eq!(got[0].evidence.len(), 2);
        assert!(detect(&HeaderMap::new(), b"ordinary page mentioning ddos-guard").is_empty());
    }

    #[test]
    fn akamai_bot_manager_soft_block() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("AkamaiGHost"));
        headers.insert(
            "x-reference-error",
            HeaderValue::from_static("18.4b53d117.1795823795.7fcfc789"),
        );
        headers.insert(
            "x-akamai-transformed",
            HeaderValue::from_static("9l - 0 pmb=mRUM,2"),
        );
        let got = detect_response(
            StatusCode::OK,
            &headers,
            b"<title>Access to this page has been denied.</title><p>Access to this page has been denied because we believe you are using automation tools.</p>",
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::AkamaiBotManager);
        assert_eq!(got[0].state, State::SoftBlock);
        assert_eq!(got[0].confidence, "medium");
        assert!(got[0].is_active());
    }

    #[test]
    fn akamai_bot_manager_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("AkamaiGHost"));
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("_abck=value; Domain=.example.com; Path=/"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("bm_sz=value; Domain=.example.com; Path=/"),
        );
        let got = detect_response(StatusCode::FORBIDDEN, &headers, b"blocked");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::AkamaiBotManager);
        assert_eq!(got[0].state, State::Present);
        assert_eq!(got[0].confidence, "high");
        assert!(!got[0].is_active());
    }

    #[test]
    fn akamai_edge_alone_is_not_a_challenge() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("AkamaiGHost"));
        let got = detect_response(StatusCode::OK, &headers, b"ordinary page");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::AkamaiEdge);
        assert_eq!(got[0].state, State::Present);
        assert_eq!(got[0].confidence, "low");
    }

    #[test]
    fn datadome_challenge() {
        let mut headers = HeaderMap::new();
        headers.insert("x-datadome", HeaderValue::from_static("protected"));
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("datadome=value; Path=/; Secure"),
        );
        let got = detect_response(
            StatusCode::FORBIDDEN,
            &headers,
            br#"{"url":"https://geo.captcha-delivery.com/captcha/"}"#,
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::DataDome);
        assert_eq!(got[0].state, State::Challenge);
        assert_eq!(got[0].confidence, "high");
    }

    #[test]
    fn perimeterx_block() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("_px3=value; Path=/; Secure"),
        );
        let got = detect_response(
            StatusCode::FORBIDDEN,
            &headers,
            b"Access to this page has been denied because we believe you are using automation tools.",
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::PerimeterX);
        assert_eq!(got[0].state, State::Block);
        assert_eq!(got[0].confidence, "high");
    }

    #[test]
    fn imperva_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert("x-iinfo", HeaderValue::from_static("49-45054245-45054260"));
        headers.insert("x-cdn", HeaderValue::from_static("Imperva"));
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("visid_incap_2587712=value; Path=/; Domain=.tti.com"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("incap_ses_362_2587712=value; Path=/; Domain=.tti.com"),
        );
        let got = detect_response(StatusCode::FORBIDDEN, &headers, b"challenge");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::ImpervaIncapsula);
        assert_eq!(got[0].state, State::Challenge);
        assert_eq!(got[0].confidence, "high");
    }

    #[test]
    fn kasada_header() {
        let mut headers = HeaderMap::new();
        headers.insert("x-kpsdk-ct", HeaderValue::from_static("value"));
        let got = detect_response(StatusCode::TOO_MANY_REQUESTS, &headers, b"");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::Kasada);
        assert_eq!(got[0].state, State::Challenge);
        assert_eq!(got[0].confidence, "high");
    }

    #[test]
    fn alibaba_waf_challenge() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("acw_sc__v2=value; Path=/"),
        );
        let got = detect_response(StatusCode::FORBIDDEN, &headers, b"challenge");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::AlibabaWaf);
        assert_eq!(got[0].state, State::Challenge);
    }

    #[test]
    fn queue_it_waiting_room() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "location",
            HeaderValue::from_static("https://customer.queue-it.net/?c=customer&e=event"),
        );
        let got = detect_response(StatusCode::FOUND, &headers, b"");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::QueueIt);
        assert_eq!(got[0].state, State::Queue);
        assert!(!got[0].is_active());
        assert!(got[0].requires_stop());
    }

    #[test]
    fn passive_collection_stops_for_challenge_block_or_queue_only() {
        for (state, expected) in [
            (State::Present, false),
            (State::Challenge, true),
            (State::Block, true),
            (State::SoftBlock, true),
            (State::Queue, true),
        ] {
            let detection = Detection {
                family: Family::CloudflareChallenge,
                confidence: "high".to_owned(),
                state,
                evidence: Vec::new(),
            };
            assert_eq!(detection.requires_stop(), expected);
        }
    }

    #[test]
    fn cloudflare_block() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-mitigated", HeaderValue::from_static("block"));
        let got = detect_response(StatusCode::FORBIDDEN, &headers, b"");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].family, Family::CloudflareBlock);
        assert_eq!(got[0].state, State::Block);
    }

    #[test]
    fn generic_denial_copy_does_not_name_a_vendor() {
        let got = detect_response(
            StatusCode::FORBIDDEN,
            &HeaderMap::new(),
            b"Access denied. Reference # not found.",
        );
        assert!(got.is_empty());
    }

    #[test]
    fn serialized_names_match_provider_contract() {
        let detection = Detection {
            family: Family::DdosGuard,
            confidence: "high".to_owned(),
            state: State::Challenge,
            evidence: vec!["DDoS-Guard js-challenge reference".to_owned()],
        };
        assert_eq!(
            serde_json::to_value(detection).unwrap(),
            serde_json::json!({
                "family": "ddosguard.interstitial",
                "confidence": "high",
                "state": "challenge",
                "evidence": ["DDoS-Guard js-challenge reference"]
            })
        );
    }
}
