use std::{sync::Arc, time::Duration};

use native_tls::TlsConnector;
use reqwest::Url;

pub(crate) struct Settings {
    pub challenge_origin: Url,
    pub aws_challenge_origins: Vec<Url>,
    pub proxy_url: Option<String>,
    pub request_timeout: Duration,
    pub solve_timeout: Duration,
    pub proof_timeout: Duration,
    pub max_proof_attempts: u64,
    pub max_cycles: usize,
    pub max_redirects: usize,
    pub danger_accept_invalid_certs: bool,
    pub tls_connector: TlsConnector,
}

impl Settings {
    pub fn http_client(
        &self,
        cookies: Option<Arc<crate::cookies::SharedCookies>>,
    ) -> Result<reqwest::Client, crate::Error> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(self.request_timeout)
            .danger_accept_invalid_certs(self.danger_accept_invalid_certs)
            .https_only(false);
        if let Some(proxy) = &self.proxy_url {
            let proxy = reqwest::Proxy::all(proxy)
                .map_err(|_| crate::error::failure(crate::ErrorKind::Configuration, "proxy"))?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }
        if let Some(cookies) = cookies {
            builder = builder.cookie_provider(cookies);
        }
        builder
            .build()
            .map_err(|_| crate::error::failure(crate::ErrorKind::Configuration, "http_client"))
    }
}
