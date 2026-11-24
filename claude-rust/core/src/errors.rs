//! File: claude-rust/core/src/errors.rs
//!
//! Purpose: the app's error type with the stable error codes of the bridge contract (claude-ui
//! `src/bridge/types.ts` ErrorCode, plan section 4.6), and `clean_text`, which turns untrusted text into a short,
//! safe message. Port of claude-electron `src/main/errors.ts`.
//! Inputs: messages written by the app, or text from a service reply (untrusted).
//! Outputs: BridgeError values and sanitised strings.
//! Security:
//!  - Messages shown to the person never carry stack traces, file contents or internals (CWE-209, CWE-497,
//!    STIG APSC-DV-002570); anything unexpected becomes E_INTERNAL with generic text, and the detail goes only to
//!    the redacted app log.
//!  - Text from services is stripped of control characters, redacted and cut short, so it cannot forge log lines
//!    or flood the interface (CWE-117, CWE-400, CWE-532).
//!
//! Dependencies: regex, crate::redact, crate::js.

use regex::Regex;
use std::fmt;
use std::sync::LazyLock;

use crate::js::{js_trim, shorten, JS_WS_CLASS};
use crate::limits::MAX_UPSTREAM_ERROR_CHARS;
use crate::redact::redact;

/// Stable error codes the interface knows how to explain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    BadRequest,
    NotAllowed,
    Declined,
    Unavailable,
    Busy,
    Timeout,
    TooLarge,
    Upstream,
    Keychain,
    Vault,
    PrivacyLock,
    Internal,
}

impl ErrorCode {
    /// The code as the bridge contract spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "E_BAD_REQUEST",
            ErrorCode::NotAllowed => "E_NOT_ALLOWED",
            ErrorCode::Declined => "E_DECLINED",
            ErrorCode::Unavailable => "E_UNAVAILABLE",
            ErrorCode::Busy => "E_BUSY",
            ErrorCode::Timeout => "E_TIMEOUT",
            ErrorCode::TooLarge => "E_TOO_LARGE",
            ErrorCode::Upstream => "E_UPSTREAM",
            ErrorCode::Keychain => "E_KEYCHAIN",
            ErrorCode::Vault => "E_VAULT",
            ErrorCode::PrivacyLock => "E_PRIVACY_LOCK",
            ErrorCode::Internal => "E_INTERNAL",
        }
    }
}

/// Generic text for unexpected failures; the detail is logged, never shown (CWE-209).
pub const INTERNAL_MESSAGE: &str =
    "NEXUS Desktop could not finish that. Details are in the app log.";

/// An expected failure with a code and a plain-English message that is safe to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeError {
    pub code: ErrorCode,
    pub message: String,
    /// HTTP status of a failed service call, when there was one.
    pub status: Option<u16>,
}

impl BridgeError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        BridgeError {
            code,
            message: message.into(),
            status: None,
        }
    }

    pub fn with_status(code: ErrorCode, message: impl Into<String>, status: u16) -> Self {
        BridgeError {
            code,
            message: message.into(),
            status: Some(status),
        }
    }

    /// E_INTERNAL with the generic message. The caller logs the real cause (redacted) itself.
    pub fn internal() -> Self {
        BridgeError::new(ErrorCode::Internal, INTERNAL_MESSAGE)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        BridgeError::new(ErrorCode::BadRequest, message)
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for BridgeError {}

/// Shorthand: `Err(BridgeError::new(code, message))`.
pub fn fail<T>(code: ErrorCode, message: impl Into<String>) -> Result<T, BridgeError> {
    Err(BridgeError::new(code, message))
}

static CONTROLS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f-\x{9f}]+").expect("static pattern"));
static SPACES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("[{JS_WS_CLASS}]{{2,}}")).expect("static pattern"));

/// Makes untrusted text safe to show: no control characters, secrets masked, at most `max` UTF-16 units
/// (cut with "…").
pub fn clean_text(text: &str, max: usize) -> String {
    // SECURITY: C0/C1 controls and line breaks are replaced, so a reply cannot fake extra log lines (CWE-117).
    let flat = CONTROLS.replace_all(text, " ");
    let flat = SPACES.replace_all(&flat, " ");
    let masked = redact(js_trim(&flat));
    shorten(&masked, max)
}

/// [`clean_text`] with the default limit for service error text (300).
pub fn clean_upstream(text: &str) -> String {
    clean_text(text, MAX_UPSTREAM_ERROR_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_untrusted_text() {
        assert_eq!(
            clean_text("a\n\u{85}b   c token=abcdef", 300),
            "a b c token=[REDACTED]"
        );
        assert_eq!(clean_text("abcdef", 4), "abc…");
    }
}
