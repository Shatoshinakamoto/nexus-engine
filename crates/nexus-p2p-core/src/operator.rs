//! operator -- NR-18 "Sign this gateway in": the person who runs this computer's public gateway signs in once, with
//! scope `operate`, and the gateway (not this app) keeps that sign-in to name its operator on every signed advert.
//!
//! Flow: [`setup`] reads the gateway's operator settings from the setup folder's `.env` (written by
//! `setup.sh --operator-issuer/--operator-audience`); [`begin`] starts a browser sign-in at that account service with
//! scope `operate` only; after [`crate::account::Pending::finish`], [`store`] hands the refresh token to the gateway's
//! admin API (`PUT /v1/admin/discovery/operator`), which keeps it in an owner-only file and rotates it on every publish
//! round. [`sign_out`] removes it there; [`status`] reads the gateway's view (`GET /v1/admin/discovery`).
//!
//! Inputs and trust boundaries: the setup folder (`.env`, admin key, stack CA; written by setup.sh on this computer),
//! the account service's answers (via [`crate::account`]), the own gateway's admin answers (127.0.0.1, own CA).
//!
//! Security:
//! - The operator refresh token is never stored by this app (not in the keychain, not in a file), never logged and
//!   never returned to the webview: it goes from the token answer straight into one admin request to the own gateway
//!   over TLS to the stack's own CA (CWE-522, CWE-532, NIST SC-8, SC-28).
//! - Least privilege: the sign-in asks for `operate` only, not chat or account (NIST AC-6). The account service
//!   refuses `operate` to a password-only sign-in (NIST SP 800-63B AAL2).
//! - The sign-in goes only to the issuer named in this computer's own `.env`, re-checked by [`crate::account::home_url`]
//!   (https, or loopback http for tests), so a webview value cannot redirect it (CWE-601, CWE-918).
//! - Fixed error texts; gateway bodies are parsed for three fields only (CWE-209, CWE-20).
//!
//! Dependencies: serde_json (already used by the core) and the core's own account and admin modules.

use crate::account::{self, AccountError, Pending, Signed};
use crate::admin::{self, Admin};
use serde::Serialize;
use std::path::Path;

/// The gateway's operator settings from `.env`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OperatorSetup {
    /// The account service's issuer URL (where the sign-in goes).
    pub issuer: String,
    /// The directories' token audience.
    pub audience: String,
}

/// The gateway's view of its operator sign-in, for the Account page.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct OperatorStatus {
    /// True when `GATEWAY_DISCOVERY_OPERATOR=on` in `.env`.
    pub configured: bool,
    /// The settings when configured.
    pub setup: Option<OperatorSetup>,
    /// The gateway's last publish problem (fixed text from the gateway, never a token); empty after a success.
    pub last_error: String,
    /// False when the gateway did not answer (not started).
    pub reachable: bool,
}

/// Reads the last value of `key` from `.env` text (quotes trimmed).
fn env_value(env: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    env.lines()
        .filter_map(|l| l.trim().strip_prefix(prefix.as_str()))
        .next_back()
        .map(|v| v.trim().trim_matches('"').to_string())
        .unwrap_or_default()
}

/// The operator settings in a setup's `.env`, or None when the gateway does not name its operator.
///
/// Security: the issuer must pass [`account::home_url`] and the audience the same allow-list as the gateway's
/// (3-128 of `a-z 0-9 . _ : -`), so nothing else reaches a URL or a request (CWE-20).
pub fn setup_from_env(env: &str) -> Option<OperatorSetup> {
    if env_value(env, "GATEWAY_DISCOVERY_OPERATOR") != "on" {
        return None;
    }
    let issuer = account::home_url(&env_value(env, "GATEWAY_DISCOVERY_OPERATOR_ISSUER")).ok()?;
    let audience = env_value(env, "GATEWAY_DISCOVERY_OPERATOR_AUDIENCE");
    let first_ok = audience
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !(3..=128).contains(&audience.len())
        || !first_ok
        || !audience
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:-".contains(&b))
    {
        return None;
    }
    Some(OperatorSetup { issuer, audience })
}

/// The operator settings of the setup folder `dir` (absolute, checked by the caller).
pub fn setup(dir: &Path) -> Option<OperatorSetup> {
    admin::read_env(dir).ok().and_then(|e| setup_from_env(&e))
}

/// Starts the browser sign-in for this gateway's operator (scope `operate` only).
///
/// Errors: `Input` when the setup does not name an operator (run Set up with the operator settings first).
pub fn begin(dir: &Path) -> Result<Pending, AccountError> {
    let s = setup(dir).ok_or(AccountError::Input(
        "this gateway does not name its operator; set the operator sign-in options in Setup first",
    ))?;
    account::start_with_scopes(&s.issuer, "operate")
}

/// The JSON body of the hand-off. Built with serde, so the token cannot break out of its string (CWE-116).
fn store_body(refresh: &str) -> Result<String, AccountError> {
    serde_json::to_string(&serde_json::json!({ "refresh_token": refresh }))
        .map_err(|_| AccountError::Answer)
}

/// Hands a finished operator sign-in to this computer's gateway and forgets it here.
///
/// Errors: `MustChange` when the person still has a one-time password (the service would refuse every refresh),
/// `Input` with a fixed reason when the gateway is not set up, not started or refused it.
/// Security: see the module header; the token lives only inside this call.
pub fn store(dir: &Path, signed: Signed) -> Result<(), AccountError> {
    if signed.must_change() {
        return Err(AccountError::MustChange);
    }
    let s = setup(dir).ok_or(AccountError::Input(
        "this gateway does not name its operator; set the operator sign-in options in Setup first",
    ))?;
    // SECURITY: the sign-in must come from the issuer this gateway trades tokens at; another service's token would
    // only fail at the next publish round (CWE-345).
    if signed.home() != s.issuer {
        return Err(AccountError::Input(
            "this sign-in is from another account service than the gateway's",
        ));
    }
    let admin = Admin::from_setup(dir).map_err(|_| {
        AccountError::Input("this folder has no gateway setup, or its admin key or CA is missing")
    })?;
    let body = store_body(&signed.into_refresh())?;
    match admin.send("PUT", "/v1/admin/discovery/operator", Some(body)) {
        Ok(_) => Ok(()),
        Err(admin::AdminError::Unreachable) => Err(AccountError::Input(
            "the gateway on this computer did not answer; press Start and sign the gateway in again",
        )),
        Err(admin::AdminError::Status(404)) => Err(AccountError::Input(
            "the running gateway has the operator sign-in off; run Set up and Start again",
        )),
        Err(_) => Err(AccountError::Input(
            "the gateway refused the operator sign-in",
        )),
    }
}

/// Signs the gateway's operator out on the gateway (its adverts stop until the next sign-in).
pub fn sign_out(dir: &Path) -> Result<(), AccountError> {
    let admin = Admin::from_setup(dir).map_err(|_| {
        AccountError::Input("this folder has no gateway setup, or its admin key or CA is missing")
    })?;
    admin
        .send("DELETE", "/v1/admin/discovery/operator", None)
        .map(|_| ())
        .map_err(|_| AccountError::Input("the gateway did not sign its operator out"))
}

/// Parses `GET /v1/admin/discovery` for the operator part (`operator: {on, audience, last_error}`).
fn parse_status(body: &str) -> Option<(bool, String)> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let op = v.get("operator")?;
    let on = op.get("on")?.as_bool()?;
    let mut err: String = op
        .get("last_error")
        .and_then(|e| e.as_str())
        .unwrap_or("")
        .chars()
        .take(200)
        .collect();
    // SECURITY: only printable text reaches the page (rendered as React text anyway, CWE-79/CWE-117).
    err.retain(|c| !c.is_control());
    Some((on, err))
}

/// The operator state of the setup folder `dir`: settings from `.env`, the last error from the running gateway.
pub fn status(dir: &Path) -> OperatorStatus {
    let Some(s) = setup(dir) else {
        return OperatorStatus::default();
    };
    let mut out = OperatorStatus {
        configured: true,
        setup: Some(s),
        ..Default::default()
    };
    if let Ok(admin) = Admin::from_setup(dir) {
        if let Ok(body) = admin.send("GET", "/v1/admin/discovery", None) {
            if let Some((_, err)) = parse_status(&body) {
                out.reachable = true;
                out.last_error = err;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &str = "GATEWAY_DISCOVERY_OPERATOR=on\nGATEWAY_DISCOVERY_OPERATOR_ISSUER=https://accounts.example.org\nGATEWAY_DISCOVERY_OPERATOR_AUDIENCE=p2p-ai-directory\n";

    #[test]
    fn setup_reads_the_env() {
        assert_eq!(
            setup_from_env(ENV),
            Some(OperatorSetup {
                issuer: "https://accounts.example.org".into(),
                audience: "p2p-ai-directory".into()
            })
        );
        assert_eq!(setup_from_env(&ENV.replace("=on", "=off")), None);
        assert_eq!(setup_from_env(""), None);
    }

    #[test]
    fn setup_refuses_bad_values() {
        // SECURITY: no plain-http issuer, no user info, no odd audience (CWE-20, CWE-319).
        for bad in [
            "http://accounts.example.org",
            "https://u:p@accounts.example.org",
            "https://a.example.org/?x=1",
        ] {
            let e = ENV.replace("https://accounts.example.org", bad);
            assert_eq!(setup_from_env(&e), None, "{bad}");
        }
        for bad in ["A", "ab", "Upper-Case", "a b c", "-lead"] {
            let e = ENV.replace("p2p-ai-directory", bad);
            assert_eq!(setup_from_env(&e), None, "{bad}");
        }
    }

    #[test]
    fn store_body_escapes() {
        let b = store_body("p2prt_\"x\\").unwrap();
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["refresh_token"], "p2prt_\"x\\");
        assert_eq!(v.as_object().unwrap().len(), 1);
    }

    #[test]
    fn status_parses_only_the_operator_part() {
        let (on, err) = parse_status(
            r#"{"operator":{"on":true,"audience":"d","last_error":"the account service refused\u0007"}}"#,
        )
        .unwrap();
        assert!(on);
        assert_eq!(err, "the account service refused");
        assert!(parse_status(r#"{"x":1}"#).is_none());
        assert!(parse_status("not json").is_none());
    }

    #[test]
    fn scopes_are_allow_listed() {
        assert!(account::start_with_scopes("https://accounts.example.org", "operate x").is_err());
        assert!(account::start_with_scopes("https://accounts.example.org", "").is_err());
        assert!(account::start_with_scopes("https://accounts.example.org", "operate").is_ok());
    }
}
