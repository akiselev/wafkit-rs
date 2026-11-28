use std::fmt;

use reqwest::StatusCode;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    Unsupported,
    ScopeViolation,
    IdentityMismatch,
    ReplayForbidden,
    ProtocolError,
    NetworkError,
    Rejected,
    Timeout,
    ProofBudget,
    BrowserRequired,
    ChallengeActive,
    Interactive,
    HttpStatus,
    Configuration,
}

/// A sanitized error. URLs, cookies, tokens, headers, and upstream error strings
/// are deliberately excluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub stage: &'static str,
    pub status: Option<StatusCode>,
}

impl Error {
    pub fn status_code(&self) -> Option<u16> {
        self.status.map(|status| status.as_u16())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wafkit {:?} at {}", self.kind, self.stage)?;
        if let Some(status) = self.status {
            write!(f, " (HTTP {})", status.as_u16())?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

pub(crate) fn failure(kind: ErrorKind, stage: &'static str) -> Error {
    Error {
        kind,
        stage,
        status: None,
    }
}

pub(crate) fn status_failure(kind: ErrorKind, stage: &'static str, status: StatusCode) -> Error {
    Error {
        kind,
        stage,
        status: Some(status),
    }
}
