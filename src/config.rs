use std::{sync::Arc, time::Duration};

use reqwest::Url;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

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
    pub tls_config: Arc<ClientConfig>,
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

    pub fn emulated_client(&self) -> Result<wreq::Client, crate::Error> {
        let mut builder = wreq::Client::builder()
            .emulation(wreq_util::Profile::Chrome149)
            .redirect(wreq::redirect::Policy::none())
            .connect_timeout(self.request_timeout)
            .tls_cert_verification(!self.danger_accept_invalid_certs)
            .tls_verify_hostname(!self.danger_accept_invalid_certs);
        if let Some(proxy) = &self.proxy_url {
            let proxy = wreq::Proxy::all(proxy)
                .map_err(|_| crate::error::failure(crate::ErrorKind::Configuration, "proxy"))?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }
        builder
            .build()
            .map_err(|_| crate::error::failure(crate::ErrorKind::Configuration, "emulated_client"))
    }
}

pub(crate) fn tls_config(danger_accept_invalid_certs: bool) -> Arc<ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if danger_accept_invalid_certs {
        return Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
                .with_no_client_auth(),
        );
    }
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}
