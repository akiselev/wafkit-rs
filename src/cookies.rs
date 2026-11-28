use std::{fmt, sync::Arc};

use reqwest::{
    cookie::CookieStore,
    header::{HeaderMap, HeaderValue, SET_COOKIE},
    Url,
};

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

    pub fn store_response(&self, headers: &HeaderMap, url: &Url) {
        let mut values = headers.get_all(SET_COOKIE).iter();
        self.0.set_cookies(&mut values, url);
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
