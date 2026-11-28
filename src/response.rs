use bytes::Bytes;
use reqwest::{
    header::{HeaderMap, CONTENT_TYPE},
    StatusCode, Url,
};
use serde::de::DeserializeOwned;
use tokio::sync::OwnedMutexGuard;

use crate::{
    error::{failure, status_failure, ErrorKind},
    Result,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseTransport {
    Reqwest,
    ChromeEmulation,
    Browser,
}

pub struct Response {
    inner: reqwest::Response,
    url: Url,
    prefix: Bytes,
    position: usize,
    transport: ResponseTransport,
    _permit: Option<OwnedMutexGuard<()>>,
}

impl Response {
    pub(crate) fn new(
        inner: reqwest::Response,
        prefix: Bytes,
        permit: Option<OwnedMutexGuard<()>>,
    ) -> Self {
        let url = inner.url().clone();
        Self::new_with_url(inner, url, prefix, permit)
    }

    pub(crate) fn new_with_url(
        inner: reqwest::Response,
        url: Url,
        prefix: Bytes,
        permit: Option<OwnedMutexGuard<()>>,
    ) -> Self {
        Self {
            inner,
            url,
            prefix,
            position: 0,
            transport: ResponseTransport::Reqwest,
            _permit: permit,
        }
    }

    pub(crate) fn from_parts(
        url: Url,
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
        permit: Option<OwnedMutexGuard<()>>,
    ) -> Self {
        let mut raw = http::Response::new(reqwest::Body::from(body));
        *raw.status_mut() = status;
        *raw.headers_mut() = headers;
        Self {
            inner: reqwest::Response::from(raw),
            url,
            prefix: Bytes::new(),
            position: 0,
            transport: ResponseTransport::Browser,
            _permit: permit,
        }
    }

    pub fn transport(&self) -> ResponseTransport {
        self.transport
    }

    pub(crate) fn with_transport(mut self, transport: ResponseTransport) -> Self {
        self.transport = transport;
        self
    }

    pub fn status(&self) -> StatusCode {
        self.inner.status()
    }
    pub fn url(&self) -> &Url {
        &self.url
    }
    pub fn headers(&self) -> &HeaderMap {
        self.inner.headers()
    }
    pub fn version(&self) -> reqwest::Version {
        self.inner.version()
    }
    pub fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.remote_addr()
    }
    pub fn content_length(&self) -> Option<u64> {
        self.inner.content_length()
    }

    pub async fn chunk(&mut self) -> Result<Option<Bytes>> {
        if self.position < self.prefix.len() {
            let bytes = self.prefix.slice(self.position..);
            self.position = self.prefix.len();
            return Ok(Some(bytes));
        }
        self.inner
            .chunk()
            .await
            .map_err(|_| failure(ErrorKind::NetworkError, "response_body"))
    }

    pub async fn bytes(mut self) -> Result<Bytes> {
        let mut body = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(body))
    }

    pub async fn text(self) -> Result<String> {
        let encoding = self
            .inner
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(charset_label)
            .and_then(|label| encoding_rs::Encoding::for_label(label.as_bytes()))
            .unwrap_or(encoding_rs::UTF_8);
        let bytes = self.bytes().await?;
        let (text, _, _) = encoding.decode(&bytes);
        Ok(text.into_owned())
    }

    pub async fn json<T: DeserializeOwned>(self) -> Result<T> {
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| failure(ErrorKind::ProtocolError, "response_json"))
    }

    pub fn error_for_status(self) -> Result<Self> {
        let status = self.status();
        if status.is_client_error() || status.is_server_error() {
            Err(status_failure(ErrorKind::HttpStatus, "status", status))
        } else {
            Ok(self)
        }
    }

    pub fn error_for_status_ref(&self) -> Result<()> {
        let status = self.status();
        if status.is_client_error() || status.is_server_error() {
            Err(status_failure(ErrorKind::HttpStatus, "status", status))
        } else {
            Ok(())
        }
    }
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status())
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

fn charset_label(content_type: &str) -> Option<&str> {
    content_type.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        if name.trim().eq_ignore_ascii_case("charset") {
            Some(value.trim().trim_matches(['\'', '"']))
        } else {
            None
        }
    })
}

pub(crate) async fn read_prefix(response: &mut reqwest::Response, limit: usize) -> Result<Bytes> {
    let mut prefix = Vec::new();
    while prefix.len() < limit {
        match response.chunk().await {
            Ok(Some(chunk)) => prefix.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(_) => return Err(failure(ErrorKind::NetworkError, "response_body")),
        }
    }
    Ok(Bytes::from(prefix))
}

pub(crate) async fn read_bounded(
    response: &mut reqwest::Response,
    mut prefix: Vec<u8>,
    limit: usize,
) -> Result<Vec<u8>> {
    while prefix.len() <= limit {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if prefix.len().saturating_add(chunk.len()) > limit {
                    return Err(failure(ErrorKind::ProtocolError, "response_size"));
                }
                prefix.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(prefix),
            Err(_) => return Err(failure(ErrorKind::NetworkError, "response_body")),
        }
    }
    Err(failure(ErrorKind::ProtocolError, "response_size"))
}
