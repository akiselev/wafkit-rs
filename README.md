# wafkit

`wafkit` is an async, `reqwest`-style scraping client. Ordinary requests and
response bodies use `reqwest`; challenge state and cookies are reused per exact
HTTPS origin. DDoS-Guard and AWS silent challenges have native solvers. Other
detected challenges can use one lazily started, persistent Chrome process to
obtain clearance, after which downloads return to `reqwest`.

```rust,no_run
use wafkit::{BrowserConfig, Client, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let client = Client::builder()
        .allow_host_suffix("annas-archive.gl")
        .browser(BrowserConfig::default()) // optional; launched only if required
        .build()?;

    let response = client
        .get("https://annas-archive.gl/search?q=example")
        .header("accept", "text/html")
        .send()
        .await?
        .error_for_status()?;

    println!("{}", response.text().await?);
    Ok(())
}
```

## API

- `Client::{get, post, put, patch, delete, head, request}` and `RequestBuilder`
  provide familiar headers, query, body, form, JSON, authentication, timeout,
  and streaming `Response::chunk` APIs.
- `ClientBuilder::allow_host_suffix` restricts targets by exact host or a real
  dot-boundary subdomain. With no suffixes, all hosts are allowed.
- `ClientBuilder::cookie_provider` accepts a shared `reqwest` cookie store.
- `ClientBuilder::proxy` applies one proxy to application requests and Chrome.
  A conflicting `BrowserConfig::proxy_url` is rejected. Native DDoS-Guard is
  bypassed in proxied mode because its WebSocket leg has no proxy support.
- `ClientBuilder::aws_challenge_origin` explicitly trusts an AWS challenge
  script origin. Downloaded HTML cannot select an arbitrary solver endpoint.
- `ClientBuilder::browser` enables generic browser clearance. Without it, a
  challenge requiring Chrome returns `ErrorKind::BrowserRequired` instead of
  silently starting a process.
- `Response::transport` reports `Reqwest`, `ChromeEmulation`, or `Browser`, so
  callers can verify that cleared downloads do not silently stay on Chrome.

The fast path uses `reqwest` and permits concurrent requests per origin. After
browser clearance, fingerprint-bound origins replay through a Chrome TLS/HTTP2
emulation transport with the captured browser identity and shared cookies.
Challenge solving is serialized per origin; waiting requests re-check clearance
before starting another solve. Only bodyless `GET`/`HEAD` requests are
replayed after a challenge. Redirects are bounded and same-origin. Browser
fetch is used only when a cleared request still shows an active challenge; it
is capped at 64 MiB. Queue-it responses are returned rather than bypassed.
Interactive CAPTCHAs and unknown challenge variants fail closed.

Errors are typed and sanitized: they do not include target URLs, cookies,
authorization headers, challenge tokens, or upstream error strings. HTTP status
alone does not prove that the expected application resource was downloaded;
callers must still validate its schema and identity.

## Headful Chrome over SSH

`BrowserConfig::default()` is headful. To place Chrome on an existing KDE/X11
desktop from an SSH session, set that desktop's display and authority file:

```rust,no_run
use wafkit::BrowserConfig;

let chrome = BrowserConfig {
    headless: false,
    display: Some(":0".to_owned()),
    xauthority: Some("/run/user/1000/xauth_example".into()),
    ..BrowserConfig::default()
};
```

These variables are set only on the Chrome child process. If omitted, Chrome
inherits `DISPLAY` and `XAUTHORITY` from the current process. This starts a
separate persistent Chrome window on the KDE desktop; it does not attach to an
already-running Chrome instance. The SSH user needs permission to use that X11
display, and its user-data directory must not belong to another running Chrome.

## Scope and compatibility

The native profiles are experimental and tied to specific observed provider
revisions. Browser clearance supports the detected Cloudflare,
Akamai, Imperva, DataDome, PerimeterX, Kasada, Alibaba, DDoS-Guard, and Turnstile
families, but interactive challenges require a human and no success is claimed
for every deployment. Browser clearance captures the actual browser User-Agent
along with its cookies so replay does not mix browser identities. Cookies may be
bound to that User-Agent, egress IP, and TLS fingerprint; a failed replay therefore
falls back to the browser rather than being presented as cleared.

This crate does not execute downloaded challenge JavaScript in its native
solvers. Chrome is the only JavaScript execution path. The native DDoS-Guard
transport is direct-only. No proxy rotation is performed.

## Passive detector for crawlers

The same response classifier is available as the lightweight
`wafkit-detector` package in `detector/`. It has no network client, browser,
clearance, native solver, or TLS/emulation dependencies. Use the package by
itself when a crawler should identify and stop at an interstitial rather than
attempt to clear it.

```rust
use wafkit_detector::detect_response;

fn blocked(status: http::StatusCode, headers: &http::HeaderMap, body: &[u8]) -> bool {
    detect_response(status, headers, body)
        .iter()
        .any(|signal| signal.requires_stop())
}
```

Pass a bounded response body and retain existing host pacing, backoff,
robots checks and status handling. A challenge, block, soft block or queue
must not become an authoritative empty result. A WAF presence-only signal
does not itself mean a page is blocked; no detection does not prove success.
Always validate the resource shape and identity before updating a corpus.
The full client still reexports the original detection API unchanged;
`is_active()` retains its historical meaning (excluding queues).

Test the detector without building the full client:

```sh
cargo test --manifest-path detector/Cargo.toml
```

## Build requirements

Rust 1.98 or newer is required. The emulation transport uses BoringSSL and
requires CMake, Clang/libclang, and a C/C++ toolchain. Native HTTP and WebSocket
transports use rustls, so OpenSSL and BoringSSL are not mixed in one binary.

## Checks

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```
