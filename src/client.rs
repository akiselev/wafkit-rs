use std::{collections::HashMap, sync::Arc, time::Duration};

use reqwest::{cookie::CookieStore, IntoUrl, Method, Url};
use serde::Serialize;
use tokio::sync::Mutex;

use crate::{
    browser::{Browser, BrowserConfig},
    config::Settings,
    cookies::SharedCookies,
    error::{failure, ErrorKind},
    response::Response,
    session::Session,
    Result,
};

#[derive(Clone)]
pub struct Client {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub direct: reqwest::Client,
    pub settings: Arc<Settings>,
    pub cookies: SharedCookies,
    pub browser: Option<Browser>,
    pub allowed: Vec<String>,
    pub sessions: Mutex<HashMap<String, Arc<Session>>>,
}

impl Client {
    pub fn new() -> Self {
        Self::builder()
            .build()
            .expect("default HTTP/TLS backend unavailable")
    }

    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    pub fn request<U: IntoUrl>(&self, method: Method, url: U) -> RequestBuilder {
        RequestBuilder {
            client: self.clone(),
            inner: self.inner.direct.request(method, url),
        }
    }

    pub fn get<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::GET, url)
    }
    pub fn post<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::POST, url)
    }
    pub fn put<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PUT, url)
    }
    pub fn patch<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PATCH, url)
    }
    pub fn delete<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }
    pub fn head<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    pub async fn execute(&self, request: reqwest::Request) -> Result<Response> {
        validate_url(request.url())?;
        if !allowed_host(request.url(), &self.inner.allowed) {
            return Err(failure(ErrorKind::ScopeViolation, "allowed_host"));
        }
        match request.url().scheme() {
            "http" => {
                let response = match tokio::time::timeout(
                    self.inner.settings.request_timeout,
                    self.inner.direct.execute(request),
                )
                .await
                {
                    Ok(Ok(response)) => response,
                    Ok(Err(error)) if error.is_timeout() => {
                        return Err(failure(ErrorKind::Timeout, "transport"))
                    }
                    Ok(Err(_)) => return Err(failure(ErrorKind::NetworkError, "transport")),
                    Err(_) => return Err(failure(ErrorKind::Timeout, "transport")),
                };
                Ok(Response::new(response, bytes::Bytes::new(), None))
            }
            "https" => self.session(request.url()).await?.execute(request).await,
            _ => Err(failure(ErrorKind::ScopeViolation, "scheme")),
        }
    }

    async fn session(&self, url: &Url) -> Result<Arc<Session>> {
        let key = url.origin().ascii_serialization();
        let mut sessions = self.inner.sessions.lock().await;
        if let Some(session) = sessions.get(&key) {
            return Ok(session.clone());
        }
        let origin = Url::parse(&key)
            .map_err(|_| failure(ErrorKind::ProtocolError, "application_origin"))?;
        let session = Arc::new(Session::new(
            origin,
            self.inner.settings.clone(),
            self.inner.cookies.clone(),
            self.inner.browser.clone(),
        )?);
        sessions.insert(key, session.clone());
        Ok(session)
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ClientBuilder {
    allowed: Vec<String>,
    challenge_origin: std::result::Result<Url, ()>,
    aws_challenge_origins: Vec<Url>,
    invalid_aws_challenge_origin: bool,
    proxy_url: Option<String>,
    request_timeout: Duration,
    solve_timeout: Duration,
    proof_timeout: Duration,
    max_proof_attempts: u64,
    max_cycles: usize,
    max_redirects: usize,
    danger_accept_invalid_certs: bool,
    cookies: Option<SharedCookies>,
    browser: Option<BrowserConfig>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self {
            allowed: Vec::new(),
            challenge_origin: Url::parse("https://check.ddos-guard.net").map_err(|_| ()),
            aws_challenge_origins: Vec::new(),
            invalid_aws_challenge_origin: false,
            proxy_url: None,
            request_timeout: Duration::from_secs(15),
            solve_timeout: Duration::from_secs(30),
            proof_timeout: Duration::from_secs(2),
            max_proof_attempts: 262_144,
            max_cycles: 8,
            max_redirects: 5,
            danger_accept_invalid_certs: false,
            cookies: None,
            browser: None,
        }
    }
}

impl ClientBuilder {
    pub fn allow_host_suffix(mut self, suffix: impl AsRef<str>) -> Self {
        for part in suffix.as_ref().split(',') {
            let part = part.trim().trim_start_matches('.').to_lowercase();
            if !part.is_empty() {
                self.allowed.push(part);
            }
        }
        self
    }

    pub fn challenge_origin<U: IntoUrl>(mut self, origin: U) -> Self {
        self.challenge_origin = origin.into_url().map_err(|_| ());
        self
    }

    pub fn aws_challenge_origin<U: IntoUrl>(mut self, origin: U) -> Self {
        match origin.into_url() {
            Ok(url) => match plain_origin(url) {
                Ok(origin) => self.aws_challenge_origins.push(origin),
                Err(_) => self.invalid_aws_challenge_origin = true,
            },
            Err(_) => self.invalid_aws_challenge_origin = true,
        }
        self
    }

    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
    pub fn solve_timeout(mut self, timeout: Duration) -> Self {
        self.solve_timeout = timeout;
        self
    }
    pub fn proof_timeout(mut self, timeout: Duration) -> Self {
        self.proof_timeout = timeout;
        self
    }
    pub fn max_proof_attempts(mut self, attempts: u64) -> Self {
        self.max_proof_attempts = attempts;
        self
    }
    pub fn max_challenge_cycles(mut self, cycles: usize) -> Self {
        self.max_cycles = cycles;
        self
    }
    pub fn max_redirects(mut self, redirects: usize) -> Self {
        self.max_redirects = redirects;
        self
    }
    pub fn proxy(mut self, proxy: impl Into<String>) -> Self {
        self.proxy_url = Some(proxy.into());
        self
    }
    pub fn browser(mut self, config: BrowserConfig) -> Self {
        self.browser = Some(config);
        self
    }
    pub fn danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.danger_accept_invalid_certs = accept;
        self
    }

    pub fn cookie_provider<C>(mut self, provider: Arc<C>) -> Self
    where
        C: CookieStore + 'static,
    {
        self.cookies = Some(SharedCookies::new(provider));
        self
    }

    pub fn build(mut self) -> Result<Client> {
        if self.invalid_aws_challenge_origin {
            return Err(failure(ErrorKind::Configuration, "aws_challenge_origin"));
        }
        if !(Duration::from_millis(1)..=Duration::from_secs(60)).contains(&self.request_timeout)
            || !(Duration::from_millis(1)..=Duration::from_secs(120)).contains(&self.solve_timeout)
            || !(Duration::from_millis(1)..=Duration::from_secs(10)).contains(&self.proof_timeout)
            || !(1..=1_048_576).contains(&self.max_proof_attempts)
            || !(1..=16).contains(&self.max_cycles)
            || self.max_redirects > 16
        {
            return Err(failure(ErrorKind::Configuration, "budgets"));
        }
        let mut proxy_url = self.proxy_url.clone();
        if let Some(config) = self.browser.as_mut() {
            if let Some(browser_proxy) = config.proxy_url.clone() {
                if proxy_url
                    .as_ref()
                    .is_some_and(|proxy| *proxy != browser_proxy)
                {
                    return Err(failure(ErrorKind::Configuration, "proxy_mismatch"));
                }
                proxy_url = Some(browser_proxy);
            }
            config.proxy_url = proxy_url.clone();
        }
        let challenge_origin = self
            .challenge_origin
            .and_then(plain_origin)
            .map_err(|_| failure(ErrorKind::Configuration, "challenge_origin"))?;
        let tls_connector = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(self.danger_accept_invalid_certs)
            .build()
            .map_err(|_| failure(ErrorKind::Configuration, "tls"))?;
        let settings = Arc::new(Settings {
            challenge_origin,
            aws_challenge_origins: self.aws_challenge_origins,
            proxy_url,
            request_timeout: self.request_timeout,
            solve_timeout: self.solve_timeout,
            proof_timeout: self.proof_timeout,
            max_proof_attempts: self.max_proof_attempts,
            max_cycles: self.max_cycles,
            max_redirects: self.max_redirects,
            danger_accept_invalid_certs: self.danger_accept_invalid_certs,
            tls_connector,
        });
        let cookies = self
            .cookies
            .unwrap_or_else(|| SharedCookies::new(Arc::new(reqwest::cookie::Jar::default())));
        let direct = settings.http_client(None)?;
        let browser = self.browser.map(Browser::new).transpose()?;
        Ok(Client {
            inner: Arc::new(Inner {
                direct,
                settings,
                cookies,
                browser,
                allowed: self.allowed,
                sessions: Mutex::new(HashMap::new()),
            }),
        })
    }
}

fn plain_origin(url: Url) -> std::result::Result<Url, ()> {
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(());
    }
    Ok(url)
}

fn validate_url(url: &Url) -> Result<()> {
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        Err(failure(ErrorKind::ScopeViolation, "request_url"))
    } else {
        Ok(())
    }
}

fn allowed_host(url: &Url, allowed: &[String]) -> bool {
    let Some(host) = url.host_str().map(str::to_lowercase) else {
        return false;
    };
    allowed.is_empty()
        || allowed
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

pub struct RequestBuilder {
    client: Client,
    inner: reqwest::RequestBuilder,
}

impl RequestBuilder {
    pub fn header<K, V>(self, key: K, value: V) -> Self
    where
        reqwest::header::HeaderName: TryFrom<K>,
        reqwest::header::HeaderValue: TryFrom<V>,
        <reqwest::header::HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        <reqwest::header::HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        Self {
            inner: self.inner.header(key, value),
            ..self
        }
    }

    pub fn headers(self, headers: reqwest::header::HeaderMap) -> Self {
        Self {
            inner: self.inner.headers(headers),
            ..self
        }
    }
    pub fn query<T: Serialize + ?Sized>(self, query: &T) -> Self {
        Self {
            inner: self.inner.query(query),
            ..self
        }
    }
    pub fn body<T: Into<reqwest::Body>>(self, body: T) -> Self {
        Self {
            inner: self.inner.body(body),
            ..self
        }
    }
    pub fn json<T: Serialize + ?Sized>(self, json: &T) -> Self {
        Self {
            inner: self.inner.json(json),
            ..self
        }
    }
    pub fn form<T: Serialize + ?Sized>(self, form: &T) -> Self {
        Self {
            inner: self.inner.form(form),
            ..self
        }
    }
    pub fn bearer_auth<T: std::fmt::Display>(self, token: T) -> Self {
        Self {
            inner: self.inner.bearer_auth(token),
            ..self
        }
    }
    pub fn basic_auth<U: std::fmt::Display, P: std::fmt::Display>(
        self,
        username: U,
        password: Option<P>,
    ) -> Self {
        Self {
            inner: self.inner.basic_auth(username, password),
            ..self
        }
    }
    pub fn timeout(self, timeout: Duration) -> Self {
        Self {
            inner: self.inner.timeout(timeout),
            ..self
        }
    }

    pub fn build(self) -> Result<reqwest::Request> {
        self.inner
            .build()
            .map_err(|_| failure(ErrorKind::ProtocolError, "request"))
    }

    pub async fn send(self) -> Result<Response> {
        let RequestBuilder { client, inner } = self;
        let request = inner
            .build()
            .map_err(|_| failure(ErrorKind::ProtocolError, "request"))?;
        client.execute(request).await
    }
}

pub async fn get<U: IntoUrl>(url: U) -> Result<Response> {
    Client::new().get(url).send().await
}
