use std::{fmt, sync::Arc};

use reqwest::{cookie::CookieStore, header::HeaderValue, Url};

#[derive(Clone)]
pub(crate) struct SharedCookies(Arc<dyn CookieStore>);

impl SharedCookies {
    pub fn new<C>(provider: Arc<C>) -> Self
    where
        C: CookieStore + 'static,
    {
        Self(provider)
    }

    pub fn header(&self, url: &Url) -> Option<HeaderValue> {
        self.0.cookies(url)
    }
}

impl CookieStore for SharedCookies {
    fn set_cookies(&self, cookie_headers: &mut dyn Iterator<Item = &HeaderValue>, url: &Url) {
        self.0.set_cookies(cookie_headers, url);
    }

    fn cookies(&self, url: &Url) -> Option<HeaderValue> {
        self.0.cookies(url)
    }
}

impl fmt::Debug for SharedCookies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedCookies(..)")
    }
}
