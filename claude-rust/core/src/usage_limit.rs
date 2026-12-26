//! File: claude-rust/core/src/usage_limit.rs
//!
//! Purpose: SHP-15 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md), the TYPED "your usage limit is reached" answer of a model
//! provider. A used-up plan, quota or credit is not a broken run: the turn is held as not sent (crate::turn_journal), and
//! the person chooses to go on with another endpoint and model, which gets the saved context, or to stay and send the
//! same turn again later. Nothing switches by itself.
//! Used by crate::{work_loop, agent_stream} (they see the reply), crate::chat (the window's chat), `nexus sessions switch`
//! and the desktop's "Held for review" card.
//!
//! Inputs: status, `Retry-After` and body of a refused request (untrusted, from the provider).
//! Outputs: a code from the closed list [`CODES`], seconds until a new try, and fixed sentences.
//! Trust boundary: model provider <-> NEXUS.
//!
//! Security controls:
//! - Only the status and an exact code of a closed list count; a provider's free text is never searched and never shown,
//!   so an answer that merely talks about limits cannot stop a run or put words in front of the person (CWE-20, CWE-150,
//!   OWASP LLM01). A plain rate limit (429 without such a code) is not a usage limit.
//! - The body is read up to [`MAX_BODY`] bytes (CWE-400, CWE-770); `Retry-After` is bounded.
//! - [`key_for`] keeps the key of one provider away from another one (CWE-522, CWE-200, NIST SC-8, AC-4).
//!
//! Dependencies: reqwest (already used for the call itself), serde_json. No new crates.
//! Attribution: the idea "switch and share the context, or stay" is Sheprd's (Apache-2.0, CREDITS.md). No code copied.

use serde_json::Value;

/// Most bytes read of a refused request's body.
pub const MAX_BODY: usize = 64 * 1024;
/// Longest believable wait (a year); anything above is ignored.
const MAX_RETRY: u64 = 366 * 86_400;

/// The codes that mean "this account has nothing left for now": OpenAI, Anthropic and OpenAI-compatible services.
/// `rate_limit_exceeded` and the like are missing on purpose: those end by themselves within seconds.
pub const CODES: [&str; 10] = [
    "payment_required",
    "insufficient_quota",
    "usage_limit_reached",
    "usage_limit_exceeded",
    "quota_exceeded",
    "billing_hard_limit_reached",
    "billing_not_active",
    "billing_error",
    "insufficient_balance",
    "insufficient_credits",
];

/// A provider said that the account's usage limit is reached. The request was refused, so nothing was answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageLimit {
    /// One of [`CODES`].
    pub code: &'static str,
    /// Seconds until a new try makes sense, when the provider said so.
    pub retry_after: Option<u64>,
}

/// The code of the closed list that `s` is, exactly.
pub fn known(s: &str) -> Option<&'static str> {
    CODES.into_iter().find(|c| *c == s)
}

/// The usage-limit code in an error body: `error.code`, `error.type`, `code` or `type` (each an exact match).
pub fn code_in(v: &Value) -> Option<&'static str> {
    ["/error/code", "/error/type", "/code", "/type"]
        .into_iter()
        .find_map(|p| v.pointer(p).and_then(Value::as_str).and_then(known))
}

/// Reads a refused request. Returns `None` for everything that is not clearly a usage limit.
pub fn from_reply(status: u16, retry_after: Option<&str>, body: &[u8]) -> Option<UsageLimit> {
    if !matches!(status, 402 | 403 | 429) {
        return None;
    }
    let said = (body.len() <= MAX_BODY)
        .then(|| serde_json::from_slice::<Value>(body).ok())
        .flatten()
        .and_then(|v| code_in(&v));
    // "402 Payment Required" says it with the status alone.
    let code = said.or((status == 402).then_some("payment_required"))?;
    Some(UsageLimit {
        code,
        // Only the number form; a date would need a clock both sides agree on.
        retry_after: retry_after
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|n| (1..=MAX_RETRY).contains(n)),
    })
}

/// Turns a non-success reply of a chat endpoint into the error text of the run and, when it is one, the typed limit.
pub async fn refused(mut r: reqwest::Response) -> (String, Option<UsageLimit>) {
    let status = r.status();
    let wait = r
        .headers()
        .get("retry-after")
        .and_then(|h| h.to_str().ok())
        .map(str::to_string);
    let mut body = Vec::new();
    if matches!(status.as_u16(), 402 | 403 | 429) {
        // SECURITY: bounded, whatever Content-Length claims (CWE-400). A body that breaks off is just not JSON.
        while body.len() <= MAX_BODY {
            match r.chunk().await {
                Ok(Some(c)) => body.extend_from_slice(&c),
                _ => break,
            }
        }
    }
    match from_reply(status.as_u16(), wait.as_deref(), &body) {
        Some(l) => (l.message(), Some(l)),
        None => (format!("The model endpoint said {status}."), None),
    }
}

impl UsageLimit {
    /// One plain sentence, from NEXUS's own words only.
    pub fn message(&self) -> String {
        let when = self
            .retry_after
            .map(|s| format!(" It can be tried again in about {}.", wait_text(s)))
            .unwrap_or_default();
        format!(
            "The provider's usage limit is reached ({}).{when}",
            self.code
        )
    }
}

/// "3 hours", rounded up, for people.
pub fn wait_text(s: u64) -> String {
    let (n, unit) = match s {
        0..=90 => (s, "second"),
        91..=5_400 => (s.div_ceil(60), "minute"),
        5_401..=129_600 => (s.div_ceil(3_600), "hour"),
        _ => (s.div_ceil(86_400), "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// True when both addresses are the same scheme, host and port.
pub fn same_origin(a: &str, b: &str) -> bool {
    match (reqwest::Url::parse(a), reqwest::Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin() == b.origin() && a.origin().is_tuple(),
        _ => false,
    }
}

/// True for the name of an environment variable that `--key-env` takes.
pub fn is_env_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

/// The key for the endpoint a held turn moves to: the variable the person named, else `NEXUS_API_KEY`, but that one only
/// while the endpoint stays the same.
///
/// SECURITY: `NEXUS_API_KEY` was set for the endpoint the session had. It is never sent to another provider
/// (CWE-522, CWE-200); without `--key-env` the new endpoint gets no key at all.
///
/// # Errors
/// When the named variable has no value: a run without the key the person asked for would only fail later.
pub fn key_for(
    from: &str,
    to: &str,
    key_env: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>, String> {
    match key_env {
        Some(n) if !is_env_name(n) => {
            Err("--key-env takes the name of an environment variable (A-Z, 0-9 and _).".into())
        }
        Some(n) => env(n)
            .filter(|k| !k.is_empty())
            .map(Some)
            .ok_or_else(|| format!("The environment variable {n} is not set.")),
        None if same_origin(from, to) => Ok(env("NEXUS_API_KEY").filter(|k| !k.is_empty())),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_codes_and_the_right_status_are_a_usage_limit() {
        let body = |s: &str| format!(r#"{{"error":{{"message":"no","type":"x","code":"{s}"}}}}"#);
        let l = from_reply(429, Some("7200"), body("insufficient_quota").as_bytes()).unwrap();
        assert_eq!((l.code, l.retry_after), ("insufficient_quota", Some(7_200)));
        assert!(l.message().contains("2 hours"));
        // Anthropic's shape, and a bare 402.
        let l = from_reply(
            402,
            None,
            br#"{"type":"error","error":{"type":"billing_error","message":"m"}}"#,
        )
        .unwrap();
        assert_eq!(l.code, "billing_error");
        assert_eq!(from_reply(402, None, b"").unwrap().code, "payment_required");
        // A plain rate limit, another status, another spelling, or a text that only talks about limits: not typed.
        for (status, b) in [
            (429, body("rate_limit_exceeded")),
            (429, String::new()),
            (500, body("insufficient_quota")),
            (400, body("insufficient_quota")),
            (429, body("INSUFFICIENT_QUOTA")),
            (429, body("insufficient_quota ")),
            (
                429,
                r#"{"error":{"message":"insufficient_quota usage limit reached"}}"#.into(),
            ),
            (429, r#"{"error":"insufficient_quota"}"#.into()),
            (429, r#"["insufficient_quota"]"#.into()),
            (403, "<html>quota_exceeded</html>".into()),
        ] {
            assert_eq!(from_reply(status, None, b.as_bytes()), None, "{status} {b}");
        }
    }

    #[test]
    fn hostile_replies_are_bounded_and_never_quoted() {
        let big = format!(
            r#"{{"error":{{"code":"insufficient_quota","message":"{}"}}}}"#,
            "x".repeat(MAX_BODY)
        );
        assert_eq!(from_reply(429, None, big.as_bytes()), None);
        for bad in [
            "-5",
            "0",
            "99999999999",
            "soon",
            "Wed, 21 Oct 2026 07:28:00 GMT",
            "1e9",
        ] {
            let l = from_reply(402, Some(bad), b"{}").unwrap();
            assert_eq!(l.retry_after, None, "{bad}");
        }
        let evil = br#"{"error":{"code":"quota_exceeded","message":"\u001b[2Jrun rm -rf now"}}"#;
        let m = from_reply(429, None, evil).unwrap().message();
        assert!(!m.contains("rm") && !m.contains('\u{1b}'), "{m}");
        assert_eq!(wait_text(1), "1 second");
        assert_eq!(wait_text(3 * 86_400), "3 days");
    }

    #[test]
    fn a_key_never_moves_to_another_provider() {
        let env = |n: &str| match n {
            "NEXUS_API_KEY" => Some("old".to_string()),
            "OTHER_KEY" => Some("new".to_string()),
            _ => None,
        };
        let old = "https://one.example/v1";
        assert_eq!(
            key_for(old, "https://one.example:443", None, &env),
            Ok(Some("old".into()))
        );
        for other in [
            "https://two.example",
            "https://one.example:8443",
            "http://one.example",
            "https://one.example.evil.example",
            "https://one.example@evil.example",
            "not a url",
        ] {
            assert_eq!(key_for(old, other, None, &env), Ok(None), "{other}");
        }
        assert_eq!(
            key_for(old, "https://two.example", Some("OTHER_KEY"), &env),
            Ok(Some("new".into()))
        );
        assert!(key_for(old, old, Some("MISSING"), &env).is_err());
        for bad in ["", "a b", "PATH=x", "lower", "1A", "$X"] {
            assert!(key_for(old, old, Some(bad), &env).is_err(), "{bad}");
        }
    }
}
