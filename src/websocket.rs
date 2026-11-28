use std::{collections::BTreeMap, time::Duration};

use futures_util::{SinkExt, StreamExt};
use native_tls::TlsConnector;
use reqwest::{
    header::{
        HeaderValue, ACCEPT_ENCODING, ACCEPT_LANGUAGE, CACHE_CONTROL, COOKIE, ORIGIN, PRAGMA,
        SET_COOKIE, USER_AGENT,
    },
    Url,
};
use serde::Deserialize;
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        protocol::{CloseFrame, WebSocketConfig},
        Message,
    },
    Connector,
};

use crate::{
    cookies::SharedCookies,
    error::{failure, ErrorKind},
    probe::answer_probe,
    profile, Result,
};

const MAX_MESSAGE_BYTES: usize = 1 << 20;
const MAX_PROBE_CODE_BYTES: usize = 512 << 10;
const MAX_PROBE_KEYS: usize = 64;

#[derive(Deserialize)]
struct Probe {
    code: String,
}

pub(crate) async fn solve(
    endpoint: Url,
    cookies: SharedCookies,
    tls: TlsConnector,
    budget: Duration,
) -> Result<()> {
    match timeout(budget, solve_inner(endpoint, cookies, tls)).await {
        Ok(result) => result,
        Err(_) => Err(failure(ErrorKind::Timeout, "websocket")),
    }
}

async fn solve_inner(endpoint: Url, cookies: SharedCookies, tls: TlsConnector) -> Result<()> {
    let mut request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|_| failure(ErrorKind::ProtocolError, "websocket_request"))?;
    let headers = request.headers_mut();
    headers.insert(USER_AGENT, HeaderValue::from_static(profile::USER_AGENT));
    headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        ACCEPT_ENCODING,
        HeaderValue::from_static("gzip, deflate, br, zstd"),
    );
    let host = endpoint
        .host_str()
        .ok_or_else(|| failure(ErrorKind::ProtocolError, "websocket_origin"))?;
    let origin = HeaderValue::from_str(&format!("https://{host}"))
        .map_err(|_| failure(ErrorKind::ProtocolError, "websocket_origin"))?;
    headers.insert(ORIGIN, origin);
    let mut https_url = endpoint.clone();
    https_url
        .set_scheme("https")
        .map_err(|_| failure(ErrorKind::ProtocolError, "websocket_origin"))?;
    if let Some(cookie) = cookies.header(&https_url) {
        headers.insert(COOKIE, cookie);
    }
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE_BYTES);
    config.max_frame_size = Some(MAX_MESSAGE_BYTES);
    let (mut socket, response) = connect_async_tls_with_config(
        request,
        Some(config),
        false,
        Some(Connector::NativeTls(tls)),
    )
    .await
    .map_err(|_| failure(ErrorKind::NetworkError, "websocket_handshake"))?;
    let mut set_cookies = response.headers().get_all(SET_COOKIE).iter();
    cookies.set_cookies(&mut set_cookies, &https_url);

    while let Some(message) = socket.next().await {
        match message.map_err(|_| failure(ErrorKind::NetworkError, "websocket_read"))? {
            Message::Text(text) => {
                let probes: BTreeMap<String, Probe> = serde_json::from_str(text.as_str())
                    .map_err(|_| failure(ErrorKind::ProtocolError, "websocket_json"))?;
                if probes.is_empty() || probes.len() > MAX_PROBE_KEYS {
                    return Err(failure(ErrorKind::ProtocolError, "websocket_probes"));
                }
                let mut responses = BTreeMap::new();
                for (key, probe) in probes {
                    if probe.code.is_empty() || probe.code.len() > MAX_PROBE_CODE_BYTES {
                        return Err(failure(ErrorKind::ProtocolError, "websocket_probe_code"));
                    }
                    responses.insert(
                        key,
                        serde_json::json!({"value": answer_probe(&probe.code)?}),
                    );
                }
                let raw = serde_json::to_string(&responses)
                    .map_err(|_| failure(ErrorKind::ProtocolError, "websocket_response"))?;
                socket
                    .send(Message::Text(raw.into()))
                    .await
                    .map_err(|_| failure(ErrorKind::NetworkError, "websocket_write"))?;
            }
            Message::Binary(_) => return Err(failure(ErrorKind::Unsupported, "websocket_binary")),
            Message::Ping(_) => socket
                .flush()
                .await
                .map_err(|_| failure(ErrorKind::NetworkError, "websocket_pong"))?,
            Message::Pong(_) => {}
            Message::Close(frame) => {
                return match close_code(frame) {
                    Some(1000) => Ok(()),
                    _ => Err(failure(ErrorKind::Rejected, "websocket_close")),
                }
            }
            Message::Frame(_) => {}
        }
    }
    Err(failure(ErrorKind::NetworkError, "websocket_read"))
}

fn close_code(frame: Option<CloseFrame>) -> Option<u16> {
    frame.map(|frame| frame.code.into())
}

use reqwest::cookie::CookieStore;
