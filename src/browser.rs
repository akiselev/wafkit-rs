use std::{
    collections::{BTreeMap, HashMap},
    env,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use reqwest::{
    header::{HeaderMap, CONTENT_LENGTH, CONTENT_TYPE, COOKIE},
    Method, Request, StatusCode, Url,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    net::TcpStream as AsyncTcpStream,
    process::{Child, Command},
    sync::Mutex,
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
    MaybeTlsStream, WebSocketStream,
};

use crate::error::{failure, status_failure, ErrorKind, Result};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_BODY_BYTES: usize = 64 << 20;
const MAX_CDP_MESSAGE_BYTES: usize = 96 << 20;
const STATE_POLLS: usize = 60;

/// Configuration for the lazy, persistent Chrome process.
#[derive(Clone, Debug)]
pub struct BrowserConfig {
    pub executable: Option<PathBuf>,
    pub user_data_dir: Option<PathBuf>,
    /// Run without Chrome's headless mode. This is the default.
    pub headless: bool,
    /// X11 display used by headful Chrome, for example `:0` on a KDE desktop.
    /// If unset, Chrome inherits `DISPLAY` from the current process.
    pub display: Option<String>,
    /// X11 authority file used with `display`. If unset, `XAUTHORITY` is inherited.
    pub xauthority: Option<PathBuf>,
    pub timeout: Duration,
    pub proxy_url: Option<String>,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            executable: None,
            user_data_dir: None,
            headless: false,
            display: None,
            xauthority: None,
            timeout: DEFAULT_TIMEOUT,
            proxy_url: None,
        }
    }
}

#[derive(Clone, Debug)]
struct ResolvedConfig {
    executable: PathBuf,
    user_data_dir: PathBuf,
    headless: bool,
    display: Option<String>,
    xauthority: Option<PathBuf>,
    timeout: Duration,
    proxy_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrowserCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    /// Unix time in seconds. `None` denotes a session cookie.
    pub expires: Option<i64>,
}

#[derive(Clone, Debug)]
pub(crate) struct BrowserClearance {
    pub cookies: Vec<BrowserCookie>,
    pub user_agent: String,
}

#[derive(Clone, Debug)]
pub(crate) struct BrowserResponse {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub url: Url,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct Browser {
    inner: Arc<Inner>,
}

struct Inner {
    config: ResolvedConfig,
    connection: Mutex<Option<Connection>>,
}

struct Connection {
    child: Child,
    websocket: WebSocketStream<MaybeTlsStream<AsyncTcpStream>>,
    next_id: u64,
    tabs: HashMap<String, Tab>,
    broken: bool,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

#[derive(Clone)]
struct Tab {
    session_id: String,
}

impl Browser {
    pub(crate) fn new(config: BrowserConfig) -> Result<Self> {
        if !(Duration::from_secs(10)..=Duration::from_secs(600)).contains(&config.timeout) {
            return Err(failure(ErrorKind::Configuration, "browser.timeout"));
        }

        let executable = match config.executable {
            Some(path) => path,
            None => default_executable()
                .ok_or_else(|| failure(ErrorKind::Configuration, "browser.executable"))?,
        };
        if !executable.is_absolute() || !is_executable(&executable) {
            return Err(failure(ErrorKind::Configuration, "browser.executable"));
        }

        let user_data_dir = match config.user_data_dir {
            Some(path) => path,
            None => {
                let home = env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .ok_or_else(|| failure(ErrorKind::Configuration, "browser.user_data_dir"))?;
                home.join(".wafkit").join("chrome")
            }
        };
        if !user_data_dir.is_absolute() {
            return Err(failure(ErrorKind::Configuration, "browser.user_data_dir"));
        }
        create_profile_dir(&user_data_dir)
            .map_err(|_| failure(ErrorKind::Configuration, "browser.user_data_dir"))?;

        if let Some(proxy) = &config.proxy_url {
            let valid = Url::parse(proxy)
                .ok()
                .is_some_and(|url| url.host_str().is_some());
            if !valid {
                return Err(failure(ErrorKind::Configuration, "browser.proxy"));
            }
        }

        Ok(Self {
            inner: Arc::new(Inner {
                config: ResolvedConfig {
                    executable,
                    user_data_dir,
                    headless: config.headless,
                    display: config.display,
                    xauthority: config.xauthority,
                    timeout: config.timeout,
                    proxy_url: config.proxy_url,
                },
                connection: Mutex::new(None),
            }),
        })
    }

    pub(crate) async fn solve(
        &self,
        origin: &str,
        target: impl AsRef<str>,
    ) -> Result<BrowserClearance> {
        let origin = normalize_origin(origin)?;
        let target = scoped_url(&origin, target.as_ref())?;
        let timeout = self.inner.config.timeout;
        let mut guard = tokio::time::timeout(timeout, self.inner.connection.lock())
            .await
            .map_err(|_| failure(ErrorKind::Timeout, "browser.queue"))?;

        tokio::time::timeout(timeout, async {
            let connection = ensure_connection(&mut guard, &self.inner.config).await?;
            let tab = connection.tab(&origin).await?;
            let cookies = connection
                .navigate_and_wait(&tab, &origin, target.as_str())
                .await?;
            let user_agent = connection
                .evaluate::<String>(&tab, "navigator.userAgent".to_owned())
                .await?;
            if user_agent.is_empty() || user_agent.len() > 512 {
                return Err(failure(ErrorKind::ProtocolError, "browser.user_agent"));
            }
            Ok(BrowserClearance {
                cookies,
                user_agent,
            })
        })
        .await
        .map_err(|_| failure(ErrorKind::Timeout, "browser.solve"))?
    }

    pub(crate) async fn fetch(&self, origin: &str, request: &Request) -> Result<BrowserResponse> {
        let origin = normalize_origin(origin)?;
        validate_request(&origin, request)?;
        let timeout = self.inner.config.timeout;
        let mut guard = tokio::time::timeout(timeout, self.inner.connection.lock())
            .await
            .map_err(|_| failure(ErrorKind::Timeout, "browser.queue"))?;

        tokio::time::timeout(timeout, async {
            let connection = ensure_connection(&mut guard, &self.inner.config).await?;
            let tab = connection.tab(&origin).await?;
            let result = connection.browser_fetch(&tab, request).await;
            if result.as_ref().err().is_some_and(|error| {
                error.kind == ErrorKind::ChallengeActive
                    && request.method() == Method::GET
                    && request_body(request).is_ok_and(|body| body.is_empty())
            }) {
                connection
                    .navigate_and_wait(&tab, &origin, request.url().as_str())
                    .await?;
                connection.browser_fetch(&tab, request).await
            } else {
                result
            }
        })
        .await
        .map_err(|_| failure(ErrorKind::Timeout, "browser.fetch"))?
    }

    pub(crate) async fn document_fetch(
        &self,
        origin: &str,
        request: &Request,
    ) -> Result<BrowserResponse> {
        let origin = normalize_origin(origin)?;
        validate_request(&origin, request)?;
        if request.method() != Method::GET || !request_body(request)?.is_empty() {
            return Err(failure(
                ErrorKind::ReplayForbidden,
                "browser.document_fetch",
            ));
        }
        let timeout = self.inner.config.timeout;
        let mut guard = tokio::time::timeout(timeout, self.inner.connection.lock())
            .await
            .map_err(|_| failure(ErrorKind::Timeout, "browser.queue"))?;

        tokio::time::timeout(timeout, async {
            let connection = ensure_connection(&mut guard, &self.inner.config).await?;
            let tab = connection.tab(&origin).await?;
            connection.document_fetch(&tab, &origin, request).await
        })
        .await
        .map_err(|_| failure(ErrorKind::Timeout, "browser.document_fetch"))?
    }
}

fn create_profile_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn default_executable() -> Option<PathBuf> {
    [
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| is_executable(path))
}

async fn ensure_connection<'a>(
    slot: &'a mut Option<Connection>,
    config: &ResolvedConfig,
) -> Result<&'a mut Connection> {
    if let Some(connection) = slot.as_mut() {
        let exited = connection.broken || connection.child.try_wait().ok().flatten().is_some();
        if exited {
            *slot = None;
        }
    }
    if slot.is_none() {
        *slot = Some(Connection::launch(config).await?);
    }
    Ok(slot.as_mut().expect("connection installed"))
}

impl Connection {
    async fn launch(config: &ResolvedConfig) -> Result<Self> {
        let active_port = config.user_data_dir.join("DevToolsActivePort");
        match tokio::fs::remove_file(&active_port).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(failure(ErrorKind::Configuration, "browser.user_data_dir")),
        }

        let mut command = Command::new(&config.executable);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .arg("--remote-debugging-address=127.0.0.1")
            .arg("--remote-debugging-port=0")
            .arg(format!(
                "--user-data-dir={}",
                config.user_data_dir.display()
            ))
            .arg("--no-sandbox")
            .arg("--disable-dev-shm-usage")
            .arg("--disable-blink-features=AutomationControlled")
            .arg("--window-size=1920,1080")
            .arg("--lang=en-US")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
            .arg("--disable-client-side-phishing")
            .arg("--disable-default-apps")
            .arg("--disable-extensions")
            .arg("--disable-hang-monitor")
            .arg("--disable-popup-blocking")
            .arg("--disable-prompt-on-repost")
            .arg("--disable-sync")
            .arg("--disable-translate")
            .arg("--metrics-recording-only")
            .arg("--safebrowsing-disable-auto-update")
            .arg("about:blank");
        if let Some(display) = &config.display {
            command.env("DISPLAY", display);
        }
        if let Some(xauthority) = &config.xauthority {
            command.env("XAUTHORITY", xauthority);
        }
        if config.headless {
            command
                .arg("--headless=new")
                .arg("--hide-scrollbars")
                .arg("--mute-audio");
        } else {
            command.arg("--start-maximized");
        }
        if let Some(proxy) = &config.proxy_url {
            command.arg(format!("--proxy-server={proxy}"));
        }

        let mut child = command
            .spawn()
            .map_err(|_| failure(ErrorKind::NetworkError, "browser.launch"))?;
        let websocket_url = loop {
            if child.try_wait().ok().flatten().is_some() {
                return Err(failure(ErrorKind::NetworkError, "browser.launch"));
            }
            if let Ok(contents) = tokio::fs::read_to_string(&active_port).await {
                let mut lines = contents.lines();
                if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                    if port.trim().parse::<u16>().is_ok() && path.starts_with('/') {
                        break format!("ws://127.0.0.1:{}{}", port.trim(), path.trim());
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        let mut websocket_config = WebSocketConfig::default();
        websocket_config.max_message_size = Some(MAX_CDP_MESSAGE_BYTES);
        websocket_config.max_frame_size = Some(MAX_CDP_MESSAGE_BYTES);
        let (websocket, _) =
            connect_async_with_config(websocket_url, Some(websocket_config), false)
                .await
                .map_err(|_| failure(ErrorKind::NetworkError, "browser.connect"))?;

        Ok(Self {
            child,
            websocket,
            next_id: 0,
            tabs: HashMap::new(),
            broken: false,
        })
    }

    async fn tab(&mut self, origin: &str) -> Result<Tab> {
        if let Some(tab) = self.tabs.get(origin) {
            return Ok(tab.clone());
        }

        let created = self
            .call(None, "Target.createTarget", json!({"url": "about:blank"}))
            .await?;
        let target_id = created
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| failure(ErrorKind::ProtocolError, "browser.target"))?
            .to_owned();
        let attached = self
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target_id, "flatten": true}),
            )
            .await?;
        let session_id = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| failure(ErrorKind::ProtocolError, "browser.target"))?
            .to_owned();
        let tab = Tab { session_id };
        self.tabs.insert(origin.to_owned(), tab.clone());
        Ok(tab)
    }

    async fn call(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| failure(ErrorKind::ProtocolError, "browser.cdp"))?;
        let id = self.next_id;
        let mut command = json!({"id": id, "method": method, "params": params});
        if let Some(session_id) = session_id {
            command["sessionId"] = Value::String(session_id.to_owned());
        }
        let encoded = serde_json::to_string(&command)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.cdp"))?;
        drop(command);
        if self.websocket.send(Message::text(encoded)).await.is_err() {
            self.broken = true;
            return Err(failure(ErrorKind::NetworkError, "browser.cdp"));
        }

        loop {
            let message = match self.websocket.next().await {
                Some(Ok(message)) => message,
                Some(Err(_)) | None => {
                    self.broken = true;
                    return Err(failure(ErrorKind::NetworkError, "browser.cdp"));
                }
            };
            let mut response = match message {
                Message::Text(text) => serde_json::from_str::<Value>(&text),
                Message::Binary(bytes) => serde_json::from_slice::<Value>(&bytes),
                Message::Close(_) => {
                    self.broken = true;
                    return Err(failure(ErrorKind::NetworkError, "browser.cdp"));
                }
                _ => continue,
            }
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.cdp"))?;

            if response.get("id").and_then(Value::as_u64) != Some(id) {
                // Target events and late responses from cancelled operations are
                // unrelated to this serialized command.
                continue;
            }
            if response.get("error").is_some() {
                return Err(failure(ErrorKind::ProtocolError, "browser.cdp"));
            }
            return Ok(response
                .as_object_mut()
                .and_then(|object| object.remove("result"))
                .unwrap_or(Value::Null));
        }
    }

    async fn evaluate<T: DeserializeOwned>(&mut self, tab: &Tab, expression: String) -> Result<T> {
        let mut evaluation = self
            .call(
                Some(&tab.session_id),
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "awaitPromise": true,
                    "returnByValue": true,
                    "userGesture": true,
                }),
            )
            .await?;
        if evaluation.get("exceptionDetails").is_some() {
            return Err(failure(ErrorKind::ProtocolError, "browser.evaluate"));
        }
        let remote = evaluation
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| failure(ErrorKind::ProtocolError, "browser.evaluate"))?;
        let mut remote = match remote {
            Value::Object(object) => object,
            _ => return Err(failure(ErrorKind::ProtocolError, "browser.evaluate")),
        };
        let value = remote
            .remove("value")
            .ok_or_else(|| failure(ErrorKind::ProtocolError, "browser.evaluate"))?;
        serde_json::from_value(value)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.evaluate"))
    }

    async fn navigate_and_wait(
        &mut self,
        tab: &Tab,
        origin: &str,
        target: &str,
    ) -> Result<Vec<BrowserCookie>> {
        let navigation = self
            .call(
                Some(&tab.session_id),
                "Page.navigate",
                json!({"url": target}),
            )
            .await?;
        if navigation.get("errorText").is_some() {
            return Err(failure(ErrorKind::NetworkError, "browser.navigate"));
        }

        let mut interactive = false;
        for _ in 0..STATE_POLLS {
            let state = self
                .evaluate::<PageState>(tab, PAGE_STATE_SCRIPT.to_owned())
                .await;
            match state {
                Ok(state) => {
                    if interactive_copy(&state.title) || interactive_copy(&state.body) {
                        interactive = true;
                    }
                    if state.ready && !challenge_page(&state.title, &state.body, &state.html) {
                        return self.refresh_cookies(tab, origin).await;
                    }
                }
                Err(error) if error.kind == ErrorKind::ProtocolError => {
                    // Navigation can destroy an execution context between the
                    // navigate response and the first evaluation.
                }
                Err(error) => return Err(error),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if interactive {
            Err(failure(ErrorKind::Interactive, "browser.solve"))
        } else {
            Err(failure(ErrorKind::ChallengeActive, "browser.solve"))
        }
    }

    async fn refresh_cookies(&mut self, tab: &Tab, origin: &str) -> Result<Vec<BrowserCookie>> {
        let url = format!("{origin}/");
        let result = self
            .call(
                Some(&tab.session_id),
                "Network.getCookies",
                json!({"urls": [url]}),
            )
            .await?;
        #[derive(Deserialize)]
        struct CookieList {
            cookies: Vec<WireCookie>,
        }
        let list: CookieList = serde_json::from_value(result)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.cookies"))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        Ok(list
            .cookies
            .into_iter()
            .filter_map(|cookie| {
                let expires = if cookie.expires > 0.0 {
                    let expires = cookie.expires.floor() as i64;
                    if expires < now {
                        return None;
                    }
                    Some(expires)
                } else {
                    None
                };
                Some(BrowserCookie {
                    name: cookie.name,
                    value: cookie.value,
                    domain: cookie.domain,
                    path: cookie.path,
                    secure: cookie.secure,
                    http_only: cookie.http_only,
                    expires,
                })
            })
            .collect())
    }

    async fn install_request_cookies(&mut self, tab: &Tab, request: &Request) -> Result<()> {
        let Some(cookie_header) = request.headers().get(COOKIE) else {
            return Ok(());
        };
        let cookie_header = cookie_header
            .to_str()
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.request_cookies"))?;
        let cookies: Vec<Value> = cookie_header
            .split(';')
            .filter_map(|pair| {
                let (name, value) = pair.trim().split_once('=')?;
                let name = name.trim();
                if name.is_empty() {
                    return None;
                }
                Some(json!({
                    "name": name,
                    "value": value.trim(),
                    "url": request.url().as_str(),
                }))
            })
            .collect();
        if cookies.is_empty() {
            return Ok(());
        }
        self.call(
            Some(&tab.session_id),
            "Network.setCookies",
            json!({"cookies": cookies}),
        )
        .await?;
        Ok(())
    }

    async fn browser_fetch(&mut self, tab: &Tab, request: &Request) -> Result<BrowserResponse> {
        self.install_request_cookies(tab, request).await?;
        let body = request_body(request)?;
        let payload = FetchRequest {
            url: request.url().as_str(),
            method: request.method().as_str(),
            headers: forwarded_headers(request.headers())?,
            body: if body.is_empty() {
                String::new()
            } else {
                BASE64.encode(body)
            },
        };
        let encoded_payload = serde_json::to_string(&payload)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.request"))?;
        drop(payload);
        let mut script = String::with_capacity(
            FETCH_SCRIPT_PREFIX.len() + encoded_payload.len() + FETCH_SCRIPT_SUFFIX.len(),
        );
        script.push_str(FETCH_SCRIPT_PREFIX);
        script.push_str(&encoded_payload);
        script.push_str(FETCH_SCRIPT_SUFFIX);
        drop(encoded_payload);
        let result: FetchResult = self.evaluate(tab, script).await?;
        if !result.ok {
            if result.error.as_deref() == Some("body_too_large") {
                return Err(failure(ErrorKind::Rejected, "browser.response_body"));
            }
            return Err(failure(ErrorKind::NetworkError, "browser.fetch"));
        }
        let status = StatusCode::from_u16(result.status)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.fetch_status"))?;
        let url = Url::parse(&result.url)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.fetch_url"))?;
        let body = BASE64
            .decode(result.body)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.fetch_body"))?;
        if body.len() > MAX_BODY_BYTES {
            return Err(failure(ErrorKind::Rejected, "browser.response_body"));
        }
        let mut headers = sanitize_response_headers(result.headers);
        headers.push((CONTENT_LENGTH.to_string(), body.len().to_string()));
        reject_challenge_response(status, &headers, &body, "browser.fetch")?;
        Ok(BrowserResponse {
            status,
            headers,
            url,
            body,
        })
    }

    async fn document_fetch(
        &mut self,
        tab: &Tab,
        origin: &str,
        request: &Request,
    ) -> Result<BrowserResponse> {
        self.install_request_cookies(tab, request).await?;
        self.navigate_and_wait(tab, origin, request.url().as_str())
            .await?;
        let content_type: String = self
            .evaluate(tab, "document.contentType || \"\"".to_owned())
            .await?;
        if !content_type.to_ascii_lowercase().contains("html") {
            return Err(failure(ErrorKind::Unsupported, "browser.binary_document"));
        }
        let document: DocumentState = self
            .evaluate(
                tab,
                "({html: document.documentElement ? document.documentElement.outerHTML : \"\", url: location.href, status: (performance.getEntriesByType(\"navigation\")[0] || {}).responseStatus || 200})".to_owned(),
            )
            .await?;
        if document.html.len() > MAX_BODY_BYTES {
            return Err(failure(ErrorKind::Rejected, "browser.response_body"));
        }
        let status = if (100..=599).contains(&document.status) {
            StatusCode::from_u16(document.status).unwrap_or(StatusCode::OK)
        } else {
            StatusCode::OK
        };
        let url = Url::parse(&document.url)
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.document_url"))?;
        let body = document.html.into_bytes();
        let headers = vec![
            (
                CONTENT_TYPE.to_string(),
                "text/html; charset=utf-8".to_owned(),
            ),
            (CONTENT_LENGTH.to_string(), body.len().to_string()),
        ];
        reject_challenge_response(status, &headers, &body, "browser.document_fetch")?;
        Ok(BrowserResponse {
            status,
            headers,
            url,
            body,
        })
    }
}

#[derive(Deserialize)]
struct WireCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    secure: bool,
    #[serde(rename = "httpOnly")]
    http_only: bool,
    #[serde(default)]
    expires: f64,
}

#[derive(Deserialize)]
struct PageState {
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    html: String,
    #[serde(default)]
    ready: bool,
}

#[derive(Serialize)]
struct FetchRequest<'a> {
    url: &'a str,
    method: &'a str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    body: String,
}

#[derive(Deserialize)]
struct FetchResult {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    status: u16,
    #[serde(default)]
    url: String,
    #[serde(default)]
    headers: Vec<Vec<String>>,
    #[serde(default)]
    body: String,
}

#[derive(Deserialize)]
struct DocumentState {
    html: String,
    url: String,
    #[serde(default = "default_document_status")]
    status: u16,
}

fn default_document_status() -> u16 {
    200
}

const PAGE_STATE_SCRIPT: &str = r#"({
    title: document.title || "",
    body: document.body ? document.body.innerText.slice(0, 4000) : "",
    html: document.documentElement ? document.documentElement.outerHTML.slice(0, 30000) : "",
    url: location.href || "",
    ready: document.readyState === "complete"
})"#;

const FETCH_SCRIPT_PREFIX: &str = r#"(async () => {
    const req = "#;

const FETCH_SCRIPT_SUFFIX: &str = r#";
    const init = {method: req.method, headers: req.headers || {}, credentials: "include", redirect: "follow"};
    if (req.body) {
        const binary = atob(req.body);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        init.body = bytes;
    }
    try {
        const response = await fetch(req.url, init);
        const buffer = await response.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        if (bytes.length > 67108864) return {ok: false, error: "body_too_large"};
        let binary = "";
        const chunk = 0x8000;
        for (let i = 0; i < bytes.length; i += chunk) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
        }
        return {ok: true, status: response.status, statusText: response.statusText,
            url: response.url, headers: [...response.headers], body: btoa(binary)};
    } catch (error) {
        return {ok: false, error: "fetch_failed"};
    }
})()"#;

fn normalize_origin(raw: &str) -> Result<String> {
    let url = Url::parse(raw).map_err(|_| failure(ErrorKind::ScopeViolation, "browser.origin"))?;
    validate_origin_url(&url)?;
    Ok(url.origin().ascii_serialization())
}

fn validate_origin_url(url: &Url) -> Result<()> {
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(failure(ErrorKind::ScopeViolation, "browser.origin"));
    }
    Ok(())
}

fn scoped_url(origin: &str, raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| failure(ErrorKind::ScopeViolation, "browser.target"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.origin().ascii_serialization() != origin
    {
        return Err(failure(ErrorKind::ScopeViolation, "browser.target"));
    }
    Ok(url)
}

fn validate_request(origin: &str, request: &Request) -> Result<()> {
    let expected = scoped_url(origin, request.url().as_str())?;
    if expected != *request.url() {
        return Err(failure(ErrorKind::ScopeViolation, "browser.target"));
    }
    request_body(request).map(|_| ())
}

fn request_body(request: &Request) -> Result<&[u8]> {
    let Some(body) = request.body() else {
        return Ok(&[]);
    };
    let bytes = body
        .as_bytes()
        .ok_or_else(|| failure(ErrorKind::ReplayForbidden, "browser.request_body"))?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(failure(ErrorKind::Rejected, "browser.request_body"));
    }
    Ok(bytes)
}

fn forwarded_headers(source: &HeaderMap) -> Result<BTreeMap<String, String>> {
    let mut output = BTreeMap::new();
    for name in source.keys() {
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "content-length"
                | "accept-encoding"
                | "cookie"
        ) {
            continue;
        }
        let Some(value) = source.get_all(name).iter().next() else {
            continue;
        };
        let value = value
            .to_str()
            .map_err(|_| failure(ErrorKind::ProtocolError, "browser.request_headers"))?;
        output.insert(name.to_string(), value.to_owned());
    }
    Ok(output)
}

fn sanitize_response_headers(headers: Vec<Vec<String>>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter_map(|pair| {
            if pair.len() != 2 {
                return None;
            }
            let mut pair = pair.into_iter();
            let name = pair.next()?;
            let value = pair.next()?;
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "set-cookie"
                    | "content-encoding"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
            ) {
                return None;
            }
            Some((name, value))
        })
        .collect()
}

fn reject_challenge_response(
    status: StatusCode,
    headers: &[(String, String)],
    body: &[u8],
    stage: &'static str,
) -> Result<()> {
    let header_challenge = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cf-mitigated")
            && value.to_ascii_lowercase().contains("challenge")
    });
    let prefix = &body[..body.len().min(64 << 10)];
    let text = String::from_utf8_lossy(prefix);
    let textual = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && {
            let value = value.to_ascii_lowercase();
            value.contains("html")
                || value.contains("json")
                || value.starts_with("text/")
                || value.contains("xml")
        }
    }) || text.trim_start().starts_with('<');
    let interactive = textual && interactive_copy(&text);
    let challenged = header_challenge || (textual && challenge_page("", &text, &text));
    let kind = if interactive {
        ErrorKind::Interactive
    } else if challenged {
        ErrorKind::ChallengeActive
    } else {
        return Ok(());
    };
    Err(status_failure(kind, stage, status))
}

fn interactive_copy(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "please complete the security check",
        "completing the captcha",
        "verify you are a human",
        "complete the captcha",
        "one more step",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

fn challenge_page(title: &str, body: &str, html: &str) -> bool {
    if challenge_copy(title) || challenge_copy(body) {
        return true;
    }
    let html = html.to_ascii_lowercase();
    [
        "captcha-delivery",
        "px-block",
        "incapsula incident",
        "ddos-guard/js-challenge",
    ]
    .iter()
    .any(|marker| html.contains(marker))
}

fn challenge_copy(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "just a moment",
        "performing security verification",
        "checking your browser",
        "ddos-guard",
        "incapsula incident",
        "access denied",
        "access to this page has been denied",
        "captcha-delivery",
        "please complete the security check",
        "completing the captcha",
        "verify you are a human",
        "complete the captcha",
        "one more step",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{
        HeaderValue, ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, SET_COOKIE,
    };

    #[test]
    fn recognizes_challenge_and_interactive_copy() {
        assert!(challenge_copy("Just A Moment..."));
        assert!(challenge_page(
            "",
            "",
            "<script src=\"/ddos-guard/js-challenge/x\">"
        ));
        assert!(interactive_copy("Please Complete The Security Check"));
        assert!(!challenge_page(
            "Example",
            "A normal page",
            "<html>Example</html>"
        ));
    }

    #[test]
    fn forwards_only_end_to_end_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("text/html"));
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("4"));
        headers.insert(COOKIE, HeaderValue::from_static("secret=value"));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer value"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer second"));
        let forwarded = forwarded_headers(&headers).unwrap();
        assert_eq!(forwarded.len(), 2);
        assert_eq!(
            forwarded.get("accept").map(String::as_str),
            Some("text/html")
        );
        assert_eq!(
            forwarded.get("authorization").map(String::as_str),
            Some("Bearer value")
        );
        assert!(!forwarded.contains_key("cookie"));
    }

    #[test]
    fn strips_cookie_and_hop_response_headers() {
        let headers = sanitize_response_headers(vec![
            vec![SET_COOKIE.to_string(), "secret=value".to_owned()],
            vec!["Content-Encoding".to_owned(), "gzip".to_owned()],
            vec![
                "Content-Type".to_owned(),
                "application/octet-stream".to_owned(),
            ],
        ]);
        assert_eq!(
            headers,
            vec![(
                "Content-Type".to_owned(),
                "application/octet-stream".to_owned()
            )]
        );
    }
}
