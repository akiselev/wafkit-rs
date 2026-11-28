use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use reqwest::{
    header::{HeaderMap, HeaderValue, ACCEPT_LANGUAGE, COOKIE, HOST, LOCATION, USER_AGENT},
    Method, StatusCode, Url,
};
use serde::{de::DeserializeOwned, Deserialize};
use tokio::sync::Mutex;

use crate::{
    aws,
    browser::{Browser, BrowserClearance, BrowserCookie, BrowserResponse},
    config::Settings,
    cookies::SharedCookies,
    ddosguard,
    detector::{detect_response, Detection, Family},
    error::{failure, status_failure, ErrorKind},
    profile,
    response::{read_bounded, read_prefix, Response, ResponseTransport},
    Result,
};

const SNIFF_LIMIT: usize = 64 << 10;

pub(crate) struct Session {
    origin: Url,
    settings: Arc<Settings>,
    cookies: SharedCookies,
    http: reqwest::Client,
    emulated: wreq::Client,
    emulate_replay: AtomicBool,
    browser: Option<Browser>,
    user_agent: Mutex<HeaderValue>,
    gate: Arc<Mutex<()>>,
}

impl Session {
    pub fn new(
        origin: Url,
        settings: Arc<Settings>,
        cookies: SharedCookies,
        browser: Option<Browser>,
    ) -> Result<Self> {
        if origin.origin() == settings.challenge_origin.origin() {
            return Err(failure(ErrorKind::Configuration, "challenge_origin"));
        }
        let http = settings.http_client(Some(Arc::new(cookies.clone())))?;
        let emulated = settings.emulated_client()?;
        Ok(Self {
            origin,
            settings,
            cookies,
            http,
            emulated,
            emulate_replay: AtomicBool::new(false),
            browser,
            user_agent: Mutex::new(HeaderValue::from_static(profile::USER_AGENT)),
            gate: Arc::new(Mutex::new(())),
        })
    }

    pub async fn execute(self: &Arc<Self>, request: reqwest::Request) -> Result<Response> {
        validate_request(&request, &self.origin)?;
        let replayable =
            matches!(request.method(), &Method::GET | &Method::HEAD) && request.body().is_none();
        self.execute_locked(request, replayable).await
    }

    async fn execute_locked(
        &self,
        request: reqwest::Request,
        replayable: bool,
    ) -> Result<Response> {
        let mut permit = None;
        let mut original = Some(request);
        let mut target = original.as_ref().expect("initial request").url().clone();
        let mut redirects = 0usize;
        let mut ddgs_cycles = 0usize;
        let mut aws_attempted = false;
        let mut browser_solved = false;

        loop {
            let mut attempt = if replayable {
                original
                    .as_ref()
                    .and_then(reqwest::Request::try_clone)
                    .ok_or_else(|| failure(ErrorKind::ReplayForbidden, "request_body"))?
            } else {
                original
                    .take()
                    .ok_or_else(|| failure(ErrorKind::ReplayForbidden, "challenge"))?
            };
            *attempt.url_mut() = target.clone();
            let user_agent = self.user_agent.lock().await.clone();
            prepare_application_headers(attempt.headers_mut(), &user_agent);
            let (mut response, transport, response_url) = self.send_application(attempt).await?;
            let status = response.status();
            let prefix = read_prefix(&mut response, SNIFF_LIMIT).await?;
            let detections = detect_response(status, response.headers(), &prefix);
            let active = detections.iter().any(Detection::is_active);

            if !active {
                if is_redirect(status) && replayable && redirects < self.settings.max_redirects {
                    let location = response.headers().get(LOCATION).ok_or_else(|| {
                        status_failure(ErrorKind::ProtocolError, "redirect_location", status)
                    })?;
                    let location = location.to_str().map_err(|_| {
                        status_failure(ErrorKind::ProtocolError, "redirect_location", status)
                    })?;
                    match redirect_target(&target, location) {
                        Ok(next) => {
                            drop(response);
                            target = next;
                            redirects += 1;
                            continue;
                        }
                        Err(error) if error.kind == ErrorKind::ScopeViolation => {
                            return Ok(Response::new_with_url(
                                response,
                                response_url,
                                prefix,
                                permit.take(),
                            )
                            .with_transport(transport));
                        }
                        Err(error) => return Err(error),
                    }
                }
                return Ok(
                    Response::new_with_url(response, response_url, prefix, permit.take())
                        .with_transport(transport),
                );
            }

            if !replayable {
                return Err(status_failure(
                    ErrorKind::ReplayForbidden,
                    "challenge",
                    status,
                ));
            }

            if permit.is_none() {
                drop(response);
                permit = Some(Arc::clone(&self.gate).lock_owned().await);
                // Another request may have installed clearance while we waited.
                continue;
            }

            let is_ddgs = has_family(&detections, Family::DdosGuard);
            if is_ddgs
                && self.settings.proxy_url.is_none()
                && ddgs_cycles < self.settings.max_cycles
            {
                ddgs_cycles += 1;
                drop(response);
                match ddosguard::solve(&self.http, &self.settings, self.cookies.clone(), &target)
                    .await
                {
                    Ok(()) => continue,
                    Err(error)
                        if self.browser.is_some()
                            && matches!(
                                error.kind,
                                ErrorKind::Unsupported | ErrorKind::Rejected
                            ) =>
                    {
                        let browser = self.browser.as_ref().expect("checked in guard");
                        let clearance =
                            browser.solve(self.origin.as_str(), target.as_str()).await?;
                        self.install_browser_clearance(clearance).await?;
                        browser_solved = true;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }

            let is_aws = has_family(&detections, Family::AwsChallenge);
            if is_aws && !aws_attempted && !self.settings.aws_challenge_origins.is_empty() {
                aws_attempted = true;
                if let Some(request) = original.as_mut() {
                    request
                        .headers_mut()
                        .insert(USER_AGENT, HeaderValue::from_static(aws::USER_AGENT));
                }
                let body =
                    read_bounded(&mut response, prefix.to_vec(), profile::BODY_LIMIT).await?;
                match self.solve_aws(&target, &body).await {
                    Ok(()) => continue,
                    Err(error)
                        if self.browser.is_some()
                            && matches!(
                                error.kind,
                                ErrorKind::Unsupported
                                    | ErrorKind::ScopeViolation
                                    | ErrorKind::Rejected
                            ) => {}
                    Err(error) => return Err(error),
                }
            }

            let browser = self
                .browser
                .as_ref()
                .ok_or_else(|| status_failure(ErrorKind::BrowserRequired, "challenge", status))?;
            if browser_solved {
                let request = original
                    .as_ref()
                    .and_then(reqwest::Request::try_clone)
                    .ok_or_else(|| failure(ErrorKind::ReplayForbidden, "request_body"))?;
                let fetched = browser.fetch(self.origin.as_str(), &request).await?;
                let (url, fetched_status, headers, body) = browser_parts(fetched)?;
                let detections = detect_response(fetched_status, &headers, &body);
                if !detections.iter().any(Detection::is_active) {
                    return Ok(Response::from_parts(
                        url,
                        fetched_status,
                        headers,
                        body,
                        permit.take(),
                    ));
                }
                let request = original
                    .as_ref()
                    .and_then(reqwest::Request::try_clone)
                    .ok_or_else(|| failure(ErrorKind::ReplayForbidden, "request_body"))?;
                if wants_document(request.headers()) {
                    let document = browser
                        .document_fetch(self.origin.as_str(), &request)
                        .await?;
                    let (url, document_status, headers, body) = browser_parts(document)?;
                    let detections = detect_response(document_status, &headers, &body);
                    if !detections.iter().any(Detection::is_active) {
                        return Ok(Response::from_parts(
                            url,
                            document_status,
                            headers,
                            body,
                            permit.take(),
                        ));
                    }
                }
                return Err(status_failure(
                    ErrorKind::ChallengeActive,
                    "browser_retry",
                    status,
                ));
            }

            drop(response);
            let clearance = browser.solve(self.origin.as_str(), target.as_str()).await?;
            self.install_browser_clearance(clearance).await?;
            browser_solved = true;
        }
    }

    async fn send_application(
        &self,
        request: reqwest::Request,
    ) -> Result<(reqwest::Response, ResponseTransport, Url)> {
        if self.emulate_replay.load(Ordering::Relaxed) && request.body().is_none() {
            return self.send_emulated(request).await;
        }
        match tokio::time::timeout(self.settings.request_timeout, self.http.execute(request)).await
        {
            Ok(Ok(response)) => {
                let url = response.url().clone();
                Ok((response, ResponseTransport::Reqwest, url))
            }
            Ok(Err(error)) if error.is_timeout() => Err(failure(ErrorKind::Timeout, "transport")),
            Ok(Err(_)) => Err(failure(ErrorKind::NetworkError, "transport")),
            Err(_) => Err(failure(ErrorKind::Timeout, "transport")),
        }
    }

    async fn send_emulated(
        &self,
        request: reqwest::Request,
    ) -> Result<(reqwest::Response, ResponseTransport, Url)> {
        let url = request.url().clone();
        let method = request.method().clone();
        let mut headers = request.headers().clone();
        if !headers.contains_key(COOKIE) {
            if let Some(cookie) = self.cookies.header(&url) {
                headers.insert(COOKIE, cookie);
            }
        }
        let operation = self
            .emulated
            .request(method, url.as_str())
            .headers(headers)
            .send();
        let response = match tokio::time::timeout(self.settings.request_timeout, operation).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return Err(failure(ErrorKind::NetworkError, "emulated_transport")),
            Err(_) => return Err(failure(ErrorKind::Timeout, "emulated_transport")),
        };
        let status = response.status();
        let headers = response.headers().clone();
        let version = response.version();
        self.cookies.store_response(&headers, &url);
        let mut raw = http::Response::new(reqwest::Body::wrap_stream(response.bytes_stream()));
        *raw.status_mut() = status;
        *raw.headers_mut() = headers;
        *raw.version_mut() = version;
        let response = reqwest::Response::from(raw);
        Ok((response, ResponseTransport::ChromeEmulation, url))
    }

    async fn solve_aws(&self, target: &Url, body: &[u8]) -> Result<()> {
        let (props, endpoint) =
            aws::parse_interstitial(body, target, &self.settings.aws_challenge_origins)?;
        let inputs: aws::Inputs = self
            .aws_exchange(Method::GET, &endpoint, "/inputs", None)
            .await?;
        let host = self
            .origin
            .host_str()
            .ok_or_else(|| failure(ErrorKind::ProtocolError, "application_origin"))?;
        let payload = aws::build_payload(
            inputs,
            props,
            host,
            self.settings.proof_timeout,
            self.settings.max_proof_attempts,
        )
        .await?;
        let verification: VerifyResponse = self
            .aws_exchange(Method::POST, &endpoint, "/verify", Some(payload))
            .await?;
        if verification.token.is_empty() || verification.token.len() > 16_384 {
            return Err(failure(ErrorKind::ProtocolError, "verification_token"));
        }
        let cookie = HeaderValue::from_str(&format!(
            "aws-waf-token={}; Path=/; Secure; HttpOnly",
            verification.token
        ))
        .map_err(|_| failure(ErrorKind::ProtocolError, "verification_token"))?;
        let mut values = std::iter::once(&cookie);
        reqwest::cookie::CookieStore::set_cookies(&self.cookies, &mut values, &self.origin);
        Ok(())
    }

    async fn aws_exchange<T: DeserializeOwned>(
        &self,
        method: Method,
        endpoint: &Url,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        let mut url = endpoint.clone();
        url.set_path(path);
        if method == Method::GET {
            url.set_query(Some("client=browser"));
        }
        let mut request = self
            .http
            .request(method, url)
            .header(USER_AGENT, aws::USER_AGENT)
            .header(ACCEPT_LANGUAGE, "en-US,en;q=0.9")
            .header(reqwest::header::ACCEPT, "application/json");
        if body.is_some() {
            request = request.header(reqwest::header::CONTENT_TYPE, "text/plain;charset=UTF-8");
        }
        if let Some(body) = body {
            request = request.body(
                serde_json::to_vec(&body)
                    .map_err(|_| failure(ErrorKind::ProtocolError, "payload"))?,
            );
        }
        let request = request
            .build()
            .map_err(|_| failure(ErrorKind::ProtocolError, "challenge_request"))?;
        let mut response =
            match tokio::time::timeout(self.settings.request_timeout, self.http.execute(request))
                .await
            {
                Ok(Ok(response)) => response,
                Ok(Err(error)) if error.is_timeout() => {
                    return Err(failure(ErrorKind::Timeout, "challenge_transport"))
                }
                Ok(Err(_)) => return Err(failure(ErrorKind::NetworkError, "challenge_transport")),
                Err(_) => return Err(failure(ErrorKind::Timeout, "challenge_transport")),
            };
        if response.status() != StatusCode::OK {
            return Err(status_failure(
                ErrorKind::Rejected,
                "challenge_endpoint",
                response.status(),
            ));
        }
        let body = read_bounded(&mut response, Vec::new(), profile::BODY_LIMIT).await?;
        serde_json::from_slice(&body)
            .map_err(|_| failure(ErrorKind::ProtocolError, "response_json"))
    }

    async fn install_browser_clearance(&self, clearance: BrowserClearance) -> Result<()> {
        let user_agent = HeaderValue::from_str(&clearance.user_agent)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser_user_agent"))?;
        *self.user_agent.lock().await = user_agent;
        self.install_browser_cookies(clearance.cookies)?;
        self.emulate_replay.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn install_browser_cookies(&self, cookies: Vec<BrowserCookie>) -> Result<()> {
        for cookie in cookies {
            let mut value = format!("{}={}; Path={}", cookie.name, cookie.value, cookie.path);
            if !cookie.domain.is_empty() {
                value.push_str(&format!("; Domain={}", cookie.domain));
            }
            if let Some(expires) = cookie.expires.filter(|expires| *expires > 0) {
                let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires as u64);
                value.push_str(&format!("; Expires={}", httpdate::fmt_http_date(time)));
            }
            if cookie.secure {
                value.push_str("; Secure");
            }
            if cookie.http_only {
                value.push_str("; HttpOnly");
            }
            let value = HeaderValue::from_str(&value)
                .map_err(|_| failure(ErrorKind::ProtocolError, "browser_cookie"))?;
            let mut values = std::iter::once(&value);
            reqwest::cookie::CookieStore::set_cookies(&self.cookies, &mut values, &self.origin);
        }
        Ok(())
    }
}

fn browser_parts(response: BrowserResponse) -> Result<(Url, StatusCode, HeaderMap, Vec<u8>)> {
    let mut headers = HeaderMap::new();
    for (name, value) in response.headers {
        let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser_response_headers"))?;
        let value = HeaderValue::from_str(&value)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser_response_headers"))?;
        headers.append(name, value);
    }
    Ok((response.url, response.status, headers, response.body))
}

#[derive(Deserialize)]
struct VerifyResponse {
    token: String,
}

fn has_family(detections: &[Detection], family: Family) -> bool {
    detections
        .iter()
        .any(|detection| detection.family == family)
}

fn prepare_application_headers(headers: &mut HeaderMap, user_agent: &HeaderValue) {
    for name in [
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    let managed_identity = headers
        .get(USER_AGENT)
        .is_some_and(|value| value == HeaderValue::from_static(profile::USER_AGENT));
    if !headers.contains_key(USER_AGENT) || managed_identity {
        headers.insert(USER_AGENT, user_agent.clone());
    }
    if !headers.contains_key(ACCEPT_LANGUAGE) {
        headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
    }
}

fn validate_request(request: &reqwest::Request, origin: &Url) -> Result<()> {
    let url = request.url();
    if url.scheme() != "https" || url.origin() != origin.origin() {
        return Err(failure(ErrorKind::ScopeViolation, "application_origin"));
    }
    if let Some(host) = request.headers().get(HOST) {
        let expected = url
            .host_str()
            .map(|host| match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            })
            .unwrap_or_default();
        if !host.as_bytes().eq_ignore_ascii_case(expected.as_bytes()) {
            return Err(failure(ErrorKind::ScopeViolation, "host"));
        }
    }
    for name in request.headers().keys() {
        if name.as_str().starts_with("sec-ch-ua") {
            return Err(failure(ErrorKind::IdentityMismatch, "client_hints"));
        }
    }
    for value in request.headers().get_all(USER_AGENT) {
        if !value.is_empty() && value != HeaderValue::from_static(profile::USER_AGENT) {
            return Err(failure(ErrorKind::IdentityMismatch, "user_agent"));
        }
    }
    for value in request.headers().get_all(COOKIE) {
        let value = value
            .to_str()
            .map_err(|_| failure(ErrorKind::ProtocolError, "cookie"))?;
        for pair in value.split(';') {
            let name = pair.trim().split('=').next().unwrap_or_default().trim();
            if name.starts_with("__ddg") || name == "aws-waf-token" {
                return Err(failure(
                    ErrorKind::IdentityMismatch,
                    "caller_challenge_cookie",
                ));
            }
        }
    }
    Ok(())
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn redirect_target(current: &Url, location: &str) -> Result<Url> {
    if location.is_empty() {
        return Err(failure(ErrorKind::ProtocolError, "redirect_location"));
    }
    let next = current
        .join(location)
        .map_err(|_| failure(ErrorKind::ProtocolError, "redirect_location"))?;
    if next.scheme() != "https"
        || !next.username().is_empty()
        || next.password().is_some()
        || next.fragment().is_some()
        || next.origin() != current.origin()
    {
        return Err(failure(ErrorKind::ScopeViolation, "redirect"));
    }
    Ok(next)
}

fn wants_document(headers: &HeaderMap) -> bool {
    let Some(accept) = headers
        .get(reqwest::header::ACCEPT)
        .and_then(|value| value.to_str().ok())
    else {
        return true;
    };
    let accept = accept.to_lowercase();
    accept.contains("text/html")
        || accept.contains("application/xhtml+xml")
        || accept.contains("*/*")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_identity_replaces_the_native_default() {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(profile::USER_AGENT));
        let browser_agent = HeaderValue::from_static("Chrome/156");
        prepare_application_headers(&mut headers, &browser_agent);
        assert_eq!(headers.get(USER_AGENT), Some(&browser_agent));
    }

    #[test]
    fn redirects_stay_on_exact_origin() {
        let current = Url::parse("https://example.test/a").unwrap();
        assert_eq!(
            redirect_target(&current, "/b").unwrap().as_str(),
            "https://example.test/b"
        );
        assert_eq!(
            redirect_target(&current, "https://other.test/")
                .unwrap_err()
                .kind,
            ErrorKind::ScopeViolation
        );
        assert_eq!(
            redirect_target(&current, "http://example.test/")
                .unwrap_err()
                .kind,
            ErrorKind::ScopeViolation
        );
    }
}
