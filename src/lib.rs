#![recursion_limit = "256"]
#![doc = include_str!("../README.md")]

mod aws;
mod browser;
mod client;
mod config;
mod cookies;
mod ddosguard;
mod detector;
mod error;
mod probe;
mod profile;
mod response;
mod session;
mod websocket;

pub use browser::BrowserConfig;
pub use bytes::Bytes;
pub use client::{get, Client, ClientBuilder, RequestBuilder};
pub use detector::{detect, detect_response, Detection, Family, State};
pub use error::{Error, ErrorKind, Result};
pub use profile::{PROFILE_ID as DDOSGUARD_PROFILE_ID, USER_AGENT as DDOSGUARD_USER_AGENT};
pub use reqwest::{header, Method, StatusCode, Url, Version};
pub use response::{Response, ResponseTransport};
