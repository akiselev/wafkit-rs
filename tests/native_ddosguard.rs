use std::{
    collections::HashMap,
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rcgen::generate_simple_self_signed;
use rustls::{
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use wafkit::{Client, ErrorKind, StatusCode};

const CHALLENGE_PAGE: &str = r#"<!doctype html><title>DDoS-Guard</title><script src="/.well-known/ddos-guard/js-challenge/index.js"></script>"#;
const PROBES: &str = concat!(
    r#"{"0":{"code":"var a=['getUserAge']; // getUserAgent"},"#,
    r#""1":{"code":"var a=['getColorDe']; // getColorDe"},"#,
    r#""2":{"code":"var a=['getPlatfor']; // getPlatfor"}}"#
);

struct State {
    cleared: Arc<AtomicBool>,
    seen_mark: AtomicBool,
    probes: String,
}

struct Env {
    app: String,
    challenge: String,
    state: Arc<State>,
    tasks: Vec<JoinHandle<()>>,
}

impl Env {
    async fn new(probes: &str) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let state = Arc::new(State {
            cleared: Arc::new(AtomicBool::new(false)),
            seen_mark: AtomicBool::new(false),
            probes: probes.to_owned(),
        });
        let (challenge, challenge_task) = serve(move |request, _: ()| async move {
            if request.target == "/check.js" {
                response(200, r#"(function(){new Image().src='https://check.ddos-guard.net/set/id/testid';})()"#, None)
            } else {
                response(404, "not found", None)
            }
        }, ()).await;
        let app_state = state.clone();
        let (app, app_task) = serve(
            move |request, state| {
                let state = state.clone();
                async move { app_response(request, state).await }
            },
            app_state,
        )
        .await;
        Self {
            app,
            challenge,
            state,
            tasks: vec![challenge_task, app_task],
        }
    }

    fn client(&self) -> Client {
        Client::builder()
            .challenge_origin(self.challenge.clone())
            .request_timeout(Duration::from_secs(5))
            .solve_timeout(Duration::from_secs(10))
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Debug, Clone)]
struct Request {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

enum Reply {
    Response(Vec<u8>),
    WebSocket {
        probes: String,
        cleared: Arc<AtomicBool>,
    },
}

async fn serve<F, Fut, S>(handler: F, state: S) -> (String, JoinHandle<()>)
where
    F: Fn(Request, S) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Reply> + Send + 'static,
    S: Clone + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificates = vec![certified.cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let handler = &handler;
            let state = state.clone();
            // The scoped reference cannot cross this spawned connection, so each
            // connection is handled inline; test clients serialize requests.
            let Ok(stream) = acceptor.accept(stream).await else {
                continue;
            };
            let mut reader = BufReader::new(stream);
            let Some(request) = read_request(&mut reader).await else {
                continue;
            };
            match handler(request.clone(), state).await {
                Reply::Response(raw) => {
                    let _ = reader.get_mut().write_all(&raw).await;
                    let _ = reader.get_mut().shutdown().await;
                }
                Reply::WebSocket { probes, cleared } => {
                    websocket(reader, request, probes, cleared).await
                }
            }
        }
    });
    (format!("https://127.0.0.1:{}", address.port()), task)
}

async fn read_request(reader: &mut BufReader<TlsStream<TcpStream>>) -> Option<Request> {
    let mut line = String::new();
    if reader.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut headers = HashMap::new();
    loop {
        line.clear();
        reader.read_line(&mut line).await.ok()?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.insert(name.trim().to_lowercase(), value.trim().to_owned());
    }
    let length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await.ok()?;
    Some(Request {
        method,
        target,
        headers,
        body,
    })
}

async fn websocket(
    mut reader: BufReader<TlsStream<TcpStream>>,
    request: Request,
    probes: String,
    cleared: Arc<AtomicBool>,
) {
    let Some(key) = request.headers.get("sec-websocket-key") else {
        return;
    };
    let accept = BASE64.encode(Sha1::digest(
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    ));
    let handshake = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSet-Cookie: __ddgclear=1; Path=/\r\n\r\n");
    if reader
        .get_mut()
        .write_all(handshake.as_bytes())
        .await
        .is_err()
    {
        return;
    }
    if write_frame(reader.get_mut(), probes.as_bytes())
        .await
        .is_err()
    {
        return;
    }
    let Ok(payload) = read_frame(&mut reader).await else {
        return;
    };
    let Ok(values) = serde_json::from_slice::<serde_json::Value>(&payload) else {
        return;
    };
    let cookies = request
        .headers
        .get("cookie")
        .map(String::as_str)
        .unwrap_or("");
    if values["0"]["value"] != serde_json::Value::String("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36".to_owned())
        || values["1"]["value"] != 24 || values["2"]["value"] != "Win32" || !cookies.contains("__ddg2_=test")
    {
        return;
    }
    cleared.store(true, Ordering::SeqCst);
    let _ = reader.get_mut().write_all(&[0x88, 0x02, 0x03, 0xe8]).await;
}

async fn write_frame(stream: &mut TlsStream<TcpStream>, payload: &[u8]) -> std::io::Result<()> {
    let mut header = vec![0x81];
    if payload.len() < 126 {
        header.push(payload.len() as u8);
    } else {
        header.extend_from_slice(&[126, (payload.len() >> 8) as u8, payload.len() as u8]);
    }
    stream.write_all(&header).await?;
    stream.write_all(payload).await
}

async fn read_frame(reader: &mut BufReader<TlsStream<TcpStream>>) -> std::io::Result<Vec<u8>> {
    let mut header = [0; 2];
    reader.read_exact(&mut header).await?;
    let length = match header[1] & 0x7f {
        126 => {
            let mut raw = [0; 2];
            reader.read_exact(&mut raw).await?;
            u16::from_be_bytes(raw) as usize
        }
        length => length as usize,
    };
    let mut mask = [0; 4];
    reader.read_exact(&mut mask).await?;
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload).await?;
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    Ok(payload)
}

fn response(status: u16, body: &str, cookie: Option<&str>) -> Reply {
    response_with_headers(status, body, cookie, &[])
}

fn response_with_headers(
    status: u16,
    body: &str,
    cookie: Option<&str>,
    headers: &[(&str, &str)],
) -> Reply {
    let reason = if status == 200 { "OK" } else { "response" };
    let mut raw = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    )
    .into_bytes();
    if let Some(cookie) = cookie {
        raw.extend_from_slice(format!("Set-Cookie: {cookie}\r\n").as_bytes());
    }
    for (name, value) in headers {
        raw.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(body.as_bytes());
    Reply::Response(raw)
}

async fn app_response(request: Request, state: Arc<State>) -> Reply {
    match request.target.as_str() {
        "/search" if state.cleared.load(Ordering::SeqCst) => {
            response(200, "application result", None)
        }
        "/search" => response(403, CHALLENGE_PAGE, None),
        "/denied" => response(403, "application denial", None),
        "/redirect" => response_with_headers(302, "", None, &[("Location", "/search")]),
        path if path.starts_with("/.well-known/ddos-guard/id/") => {
            response(200, "png", Some("__ddg2_=test; Path=/; HttpOnly"))
        }
        "/.well-known/ddos-guard/mark/" => {
            if request.method != "POST"
                || !String::from_utf8_lossy(&request.body).contains("\"context\":\"free_splash\"")
            {
                response(400, "bad fingerprint", None)
            } else {
                state.seen_mark.store(true, Ordering::SeqCst);
                response(200, "", None)
            }
        }
        "/.well-known/ddos-guard/mark/ws" => Reply::WebSocket {
            probes: state.probes.clone(),
            cleared: Arc::clone(&state.cleared),
        },
        _ => response(404, "not found", None),
    }
}

#[tokio::test]
async fn solves_challenge_through_requests_api() {
    let env = Env::new(PROBES).await;
    let response = env
        .client()
        .get(format!("{}/search", env.app))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "application result");
    assert!(env.state.seen_mark.load(Ordering::SeqCst));
}

#[tokio::test]
async fn follows_same_origin_redirects() {
    let env = Env::new(PROBES).await;
    let response = env
        .client()
        .get(format!("{}/redirect", env.app))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.url().path(), "/search");
    assert_eq!(response.text().await.unwrap(), "application result");
}

#[tokio::test]
async fn returns_an_application_denial() {
    let env = Env::new(PROBES).await;
    let response = env
        .client()
        .get(format!("{}/denied", env.app))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.text().await.unwrap(), "application denial");
}

#[tokio::test]
async fn rejects_non_replayable_challenges() {
    let env = Env::new(PROBES).await;
    let error = env
        .client()
        .post(format!("{}/search", env.app))
        .body("body")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::ReplayForbidden);
}

#[tokio::test]
async fn unknown_probes_fail_closed() {
    let env = Env::new(r#"{"0":{"code":"var a=['mystery']; // mystery"}}"#).await;
    let error = env
        .client()
        .get(format!("{}/search", env.app))
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Unsupported);
    assert!(!env.state.cleared.load(Ordering::SeqCst));
}
