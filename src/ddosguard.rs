use std::sync::LazyLock;

use reqwest::{
    header::{HeaderValue, ACCEPT_LANGUAGE, CONTENT_TYPE, ORIGIN, REFERER, USER_AGENT},
    Method, StatusCode, Url,
};
use tokio::time::timeout;

use crate::{
    config::Settings,
    cookies::SharedCookies,
    error::{failure, status_failure, ErrorKind},
    profile,
    response::read_bounded,
    websocket, Result,
};

static ID_PATTERN: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"set/id/([A-Za-z0-9_-]{1,64})").unwrap());

pub(crate) async fn solve(
    http: &reqwest::Client,
    settings: &Settings,
    cookies: SharedCookies,
    target: &Url,
) -> Result<()> {
    match timeout(
        settings.solve_timeout,
        solve_inner(http, settings, cookies, target),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(failure(ErrorKind::Timeout, "solve")),
    }
}

async fn solve_inner(
    http: &reqwest::Client,
    settings: &Settings,
    cookies: SharedCookies,
    target: &Url,
) -> Result<()> {
    let mut check_url = settings.challenge_origin.clone();
    check_url.set_path("/check.js");
    let (status, body) =
        challenge_request(http, settings, Method::GET, check_url, None, None).await?;
    require_ok(status, "check_script")?;
    let captures = ID_PATTERN
        .captures(&body)
        .ok_or_else(|| failure(ErrorKind::ProtocolError, "check_script_id"))?;
    let id = captures
        .get(1)
        .map(|value| value.as_bytes())
        .and_then(|value| std::str::from_utf8(value).ok())
        .ok_or_else(|| failure(ErrorKind::ProtocolError, "check_script_id"))?;

    let id_url = url_for_origin(target, &format!("{}/id/{id}", profile::CHALLENGE_BASE_PATH))?;
    let (status, _) =
        challenge_request(http, settings, Method::GET, id_url, Some(target), None).await?;
    require_ok(status, "id_endpoint")?;

    let mark_url = url_for_origin(target, &format!("{}/mark/", profile::CHALLENGE_BASE_PATH))?;
    let (status, _) = challenge_request(
        http,
        settings,
        Method::POST,
        mark_url,
        Some(target),
        Some(profile::fingerprint_body()?),
    )
    .await?;
    require_ok(status, "mark_endpoint")?;

    let mut websocket_url =
        url_for_origin(target, &format!("{}/mark/ws", profile::CHALLENGE_BASE_PATH))?;
    websocket_url
        .set_scheme("wss")
        .map_err(|_| failure(ErrorKind::ProtocolError, "websocket_origin"))?;
    websocket::solve(
        websocket_url,
        cookies,
        settings.tls_connector.clone(),
        settings.solve_timeout,
    )
    .await
}

fn require_ok(status: StatusCode, stage: &'static str) -> Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(status_failure(ErrorKind::Rejected, stage, status))
    }
}

fn url_for_origin(target: &Url, path: &str) -> Result<Url> {
    let mut url = target.clone();
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

async fn challenge_request(
    http: &reqwest::Client,
    settings: &Settings,
    method: Method,
    url: Url,
    referer: Option<&Url>,
    body: Option<Vec<u8>>,
) -> Result<(StatusCode, Vec<u8>)> {
    let mut request = http
        .request(method, url)
        .header(USER_AGENT, profile::USER_AGENT)
        .header(ACCEPT_LANGUAGE, "en-US,en;q=0.9");
    if let Some(referer) = referer {
        request = request.header(REFERER, referer.as_str());
    }
    if body.is_some() {
        let origin = format!(
            "{}://{}",
            referer.map(Url::scheme).unwrap_or("https"),
            referer.and_then(host_with_port).unwrap_or_default()
        );
        request = request
            .header(CONTENT_TYPE, "text/plain;charset=UTF-8")
            .header(
                ORIGIN,
                HeaderValue::from_str(&origin)
                    .map_err(|_| failure(ErrorKind::ProtocolError, "challenge_origin"))?,
            );
    }
    if let Some(body) = body {
        request = request.body(body);
    }
    let request = request
        .build()
        .map_err(|_| failure(ErrorKind::ProtocolError, "challenge_request"))?;
    let mut response = match timeout(settings.request_timeout, http.execute(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) if error.is_timeout() => {
            return Err(failure(ErrorKind::Timeout, "challenge_transport"))
        }
        Ok(Err(_)) => return Err(failure(ErrorKind::NetworkError, "challenge_transport")),
        Err(_) => return Err(failure(ErrorKind::Timeout, "challenge_transport")),
    };
    let status = response.status();
    let body = read_bounded(&mut response, Vec::new(), profile::BODY_LIMIT).await?;
    Ok((status, body))
}

fn host_with_port(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}
