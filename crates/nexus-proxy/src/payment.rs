// =============================================================================
// File: crates/nexus-proxy/src/payment.rs
// Purpose: RLC-07 x402 payment and Agent Passport spending-cap header validation
//          and sanitized upstream forwarding for `nexus-proxy`.
// Inputs:  Incoming Axum `HeaderMap` from `/api/chat`, `/v1/chat/completions`,
//          and `/api/generate` requests (untrusted).
// Outputs: Validated forwarding headers for upstream requests and response
//          telemetry headers (`x-nexus-payment-checked`,
//          `x-nexus-passport-remaining-micro-usd`).
// NOT done here: no signature, wallet or ledger is checked. The passport and its
//          `spent_micro_usd` are the caller's own statement, so the cap protects an
//          honest agent from overspending. It does not stop a dishonest caller.
//          The payee must verify the x402 proof and refuse a replay (RLC-08, RLC-09).
// Security Controls:
//   - CWE-20 / CWE-113 (Improper Input Validation / HTTP Header Injection):
//     rejects non-UTF-8, oversized (> 4096 bytes), duplicate conflicting, or
//     control/CRLF-containing payment/passport headers before upstream use.
//   - CWE-285 / CWE-840 (Improper Authorization / Business Logic): fail-closed
//     HTTP 402 Payment Required when an Agent Passport is revoked, exceeds its
//     `max_spend_micro_usd` or `x-nexus-spending-cap`, uses a disallowed chain,
//     or declares a non-zero spend without x402 payment/passport proof.
//   - CWE-400 (Resource Limits): bounded header sizes and chain allow-list count.
//   - NIST SP 800-53 SI-10 / AC-3, OWASP API4 / API5.
//   - CWE-601 / CWE-522: a request that carries a payment header never follows a redirect.
// Dependencies: axum::http, serde, serde_json, reqwest, nexus-tls (all existing), crate::error::ProxyError.
// =============================================================================

use std::sync::OnceLock;
use std::time::Duration;

use axum::http::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};

use crate::error::ProxyError;

/// x402 v1 payment payload header.
pub const HEADER_X402_PAYMENT: &str = "x-payment";
/// x402 v2 payment signature header.
pub const HEADER_X402_PAYMENT_SIGNATURE: &str = "payment-signature";
/// Serialized Agent Passport JSON header (`RLC-07` / `P2P-NEXT-PAY-02`).
pub const HEADER_AGENT_PASSPORT: &str = "x-nexus-agent-passport";
/// Optional explicit spending-cap override/ceiling in micro-USD (`u64`).
pub const HEADER_SPENDING_CAP: &str = "x-nexus-spending-cap";
/// Requested charge for the current turn in micro-USD (`u64`).
pub const HEADER_SPEND_MICRO_USD: &str = "x-nexus-spend-micro-usd";
/// Response telemetry header reporting remaining passport balance in micro-USD.
pub const HEADER_PASSPORT_REMAINING: &str = "x-nexus-passport-remaining-micro-usd";
/// Response header saying what the proxy checked. The only value is [`PAYMENT_CHECKED_FORMAT`].
pub const HEADER_PAYMENT_CHECKED: &str = "x-nexus-payment-checked";
/// SECURITY: "format", never "verified": no signature or settlement is checked here, and an agent must not
/// take this header as proof of payment (CWE-345).
pub const PAYMENT_CHECKED_FORMAT: &str = "format";

/// Maximum accepted byte length for any payment or passport header (CWE-400).
pub const MAX_PAYMENT_HEADER_BYTES: usize = 4096;
/// Maximum allowed chains listed in an Agent Passport header (CWE-400).
pub const MAX_PASSPORT_CHAINS: usize = 32;

/// Parsed Agent Passport header payload (`RLC-07`, aligned with `nexus-p2p-network` `AgentPassport`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPassportHeader {
    pub agent_id: String,
    pub max_spend_micro_usd: u64,
    #[serde(default)]
    pub spent_micro_usd: u64,
    pub allowed_chains: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub charge_micro_usd: Option<u64>,
    #[serde(default)]
    pub chain: Option<String>,
}

/// Validated x402 / Agent Passport headers ready for upstream forwarding and response telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatedPaymentHeaders {
    /// Sanitized `(name, value)` header pairs safe to forward upstream.
    pub forward: Vec<(HeaderName, HeaderValue)>,
    /// True if at least one x402 payment or Agent Passport header was supplied and is well formed.
    pub checked: bool,
    /// Remaining micro-USD budget when an Agent Passport or spending cap was evaluated.
    pub remaining_micro_usd: Option<u64>,
}

/// Reads at most one header value for `name`, enforcing UTF-8, length bounds, and zero control/CRLF chars.
///
/// # Security
/// Prevents HTTP header smuggling (`CWE-113`), oversized header DoS (`CWE-400`), and ambiguous duplicate
/// header interpretation (`CWE-436`).
fn read_single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, ProxyError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ProxyError::BadRequest(format!(
            "Duplicate '{name}' header is not allowed"
        )));
    }
    if first.len() > MAX_PAYMENT_HEADER_BYTES {
        return Err(ProxyError::BadRequest(format!(
            "Header '{name}' exceeds {MAX_PAYMENT_HEADER_BYTES} bytes"
        )));
    }
    let s = first
        .to_str()
        .map_err(|_| ProxyError::BadRequest(format!("Header '{name}' must be valid UTF-8")))?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::BadRequest(format!(
            "Header '{name}' must not be empty"
        )));
    }
    // SECURITY: forbid ASCII control chars, DEL, CR/LF, and NUL (CWE-113, CWE-20).
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '\r' || c == '\n')
    {
        return Err(ProxyError::BadRequest(format!(
            "Header '{name}' contains forbidden control characters"
        )));
    }
    Ok(Some(trimmed))
}

fn parse_u64_header(headers: &HeaderMap, name: &str) -> Result<Option<u64>, ProxyError> {
    let Some(raw) = read_single_header(headers, name)? else {
        return Ok(None);
    };
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::BadRequest(format!(
            "Header '{name}' must be an unsigned integer in micro-USD"
        )));
    }
    let val = raw.parse::<u64>().map_err(|_| {
        ProxyError::BadRequest(format!("Header '{name}' exceeds u64 micro-USD range"))
    })?;
    Ok(Some(val))
}

fn is_valid_id_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

fn validate_x402_payload(name: &str, raw: &str) -> Result<(), ProxyError> {
    if raw.len() < 8 {
        return Err(ProxyError::BadRequest(format!(
            "Header '{name}' payload is too short to be a valid x402 token"
        )));
    }
    if raw.starts_with('{') {
        let obj: serde_json::Value = serde_json::from_str(raw).map_err(|_| {
            ProxyError::BadRequest(format!("Header '{name}' must be valid JSON or a token"))
        })?;
        let Some(map) = obj.as_object() else {
            return Err(ProxyError::BadRequest(format!(
                "Header '{name}' JSON must be an object"
            )));
        };
        if map.is_empty() {
            return Err(ProxyError::BadRequest(format!(
                "Header '{name}' JSON object must not be empty"
            )));
        }
        return Ok(());
    }
    // Token/base64/compact x402 payload: allow URL-safe/base64/structured ASCII without spaces.
    if !raw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-' | b':' | b','
            )
    }) {
        return Err(ProxyError::BadRequest(format!(
            "Header '{name}' contains invalid token characters"
        )));
    }
    Ok(())
}

fn validate_passport(raw: &str) -> Result<AgentPassportHeader, ProxyError> {
    let passport: AgentPassportHeader = serde_json::from_str(raw).map_err(|_| {
        ProxyError::BadRequest("Header 'x-nexus-agent-passport' must be valid JSON".to_string())
    })?;
    if !is_valid_id_token(&passport.agent_id, 128) {
        return Err(ProxyError::BadRequest(
            "AgentPassport 'agent_id' is missing or invalid".to_string(),
        ));
    }
    if passport.allowed_chains.is_empty() || passport.allowed_chains.len() > MAX_PASSPORT_CHAINS {
        return Err(ProxyError::BadRequest(
            "AgentPassport 'allowed_chains' must contain 1..=32 chains".to_string(),
        ));
    }
    for chain in &passport.allowed_chains {
        if !is_valid_id_token(chain, 64) {
            return Err(ProxyError::BadRequest(
                "AgentPassport 'allowed_chains' contains an invalid chain name".to_string(),
            ));
        }
    }
    if let Some(ref chain) = passport.chain {
        if !is_valid_id_token(chain, 64) {
            return Err(ProxyError::BadRequest(
                "AgentPassport 'chain' contains invalid characters".to_string(),
            ));
        }
    }
    Ok(passport)
}

fn push_header(
    out: &mut Vec<(HeaderName, HeaderValue)>,
    name: &'static str,
    val: &str,
) -> Result<(), ProxyError> {
    let hname = HeaderName::from_static(name);
    let mut hval = HeaderValue::from_str(val).map_err(|_| {
        ProxyError::BadRequest(format!("Header '{name}' could not be encoded cleanly"))
    })?;
    // SECURITY: a payment proof can be spent by whoever reads it, so debug output must not print it (CWE-532).
    hval.set_sensitive(true);
    out.push((hname, hval));
    Ok(())
}

/// Validates incoming x402 payment and Agent Passport spending-cap headers fail-closed.
///
/// If none of the payment/passport headers are present, returns an empty `ValidatedPaymentHeaders`
/// (preserving free/local requests without a wallet). When any payment or spending-cap header is
/// present, every rule is enforced fail-closed (`CWE-20`, `CWE-285`, `CWE-840`).
pub fn validate_and_prepare_headers(
    headers: &HeaderMap,
) -> Result<ValidatedPaymentHeaders, ProxyError> {
    let x_payment = read_single_header(headers, HEADER_X402_PAYMENT)?;
    let payment_sig = read_single_header(headers, HEADER_X402_PAYMENT_SIGNATURE)?;
    let passport_raw = read_single_header(headers, HEADER_AGENT_PASSPORT)?;
    let cap_header = parse_u64_header(headers, HEADER_SPENDING_CAP)?;
    let spend_header = parse_u64_header(headers, HEADER_SPEND_MICRO_USD)?;

    if x_payment.is_none()
        && payment_sig.is_none()
        && passport_raw.is_none()
        && cap_header.is_none()
        && spend_header.is_none()
    {
        return Ok(ValidatedPaymentHeaders::default());
    }

    let mut forward = Vec::new();
    let has_x402 = x_payment.is_some() || payment_sig.is_some();

    if let Some(val) = x_payment {
        validate_x402_payload(HEADER_X402_PAYMENT, val)?;
        push_header(&mut forward, HEADER_X402_PAYMENT, val)?;
    }
    if let Some(val) = payment_sig {
        validate_x402_payload(HEADER_X402_PAYMENT_SIGNATURE, val)?;
        push_header(&mut forward, HEADER_X402_PAYMENT_SIGNATURE, val)?;
    }

    let mut remaining_micro_usd = None;
    let mut checked = has_x402;

    if let Some(raw) = passport_raw {
        let passport = validate_passport(raw)?;
        // SECURITY: fail closed on revoked passports (CWE-285).
        if passport.revoked {
            return Err(ProxyError::PaymentRequired(
                "AgentPassport is revoked".to_string(),
            ));
        }
        if let Some(ref chain) = passport.chain {
            if !passport
                .allowed_chains
                .iter()
                .any(|c| c.eq_ignore_ascii_case(chain))
            {
                return Err(ProxyError::PaymentRequired(
                    "AgentPassport chain policy exceeded".to_string(),
                ));
            }
        }
        // Effective spending cap is the stricter of passport.max_spend_micro_usd and x-nexus-spending-cap.
        let effective_cap = match cap_header {
            Some(c) => passport.max_spend_micro_usd.min(c),
            None => passport.max_spend_micro_usd,
        };
        if passport.spent_micro_usd > effective_cap {
            return Err(ProxyError::PaymentRequired(
                "AgentPassport spending cap already exceeded".to_string(),
            ));
        }
        let requested_charge = match (spend_header, passport.charge_micro_usd) {
            (Some(h), Some(p)) if h != p => {
                return Err(ProxyError::BadRequest(
                    "Conflicting x-nexus-spend-micro-usd and passport charge_micro_usd".to_string(),
                ));
            }
            (Some(h), _) => h,
            (None, Some(p)) => p,
            (None, None) => 0,
        };
        // SECURITY: a charge must name its chain, or leaving the field out would skip the chain list (CWE-285).
        if requested_charge > 0 && passport.chain.is_none() {
            return Err(ProxyError::PaymentRequired(
                "AgentPassport charge does not name its chain".to_string(),
            ));
        }
        let projected = passport
            .spent_micro_usd
            .checked_add(requested_charge)
            .ok_or_else(|| {
                ProxyError::PaymentRequired(
                    "AgentPassport spending arithmetic overflow".to_string(),
                )
            })?;
        if projected > effective_cap {
            return Err(ProxyError::PaymentRequired(
                "AgentPassport spending cap exceeded".to_string(),
            ));
        }
        remaining_micro_usd = Some(effective_cap.saturating_sub(projected));
        checked = true;

        let canonical_passport = serde_json::to_string(&passport)?;
        push_header(&mut forward, HEADER_AGENT_PASSPORT, &canonical_passport)?;
        push_header(
            &mut forward,
            HEADER_SPENDING_CAP,
            &effective_cap.to_string(),
        )?;
        if requested_charge > 0 {
            push_header(
                &mut forward,
                HEADER_SPEND_MICRO_USD,
                &requested_charge.to_string(),
            )?;
        }
    } else {
        if let Some(cap) = cap_header {
            let spend = spend_header.unwrap_or(0);
            if spend > cap {
                return Err(ProxyError::PaymentRequired(
                    "Requested spend exceeds x-nexus-spending-cap".to_string(),
                ));
            }
            remaining_micro_usd = Some(cap.saturating_sub(spend));
            push_header(&mut forward, HEADER_SPENDING_CAP, &cap.to_string())?;
        }
        if let Some(spend) = spend_header {
            if spend > 0 && !has_x402 {
                return Err(ProxyError::PaymentRequired(
                    "Non-zero spend requires x402 payment or AgentPassport header".to_string(),
                ));
            }
            push_header(&mut forward, HEADER_SPEND_MICRO_USD, &spend.to_string())?;
        }
    }

    Ok(ValidatedPaymentHeaders {
        forward,
        checked,
        remaining_micro_usd,
    })
}

/// Attaches non-sensitive x402/Agent Passport validation telemetry headers to a proxy response.
pub fn attach_payment_response_headers(
    headers: &mut HeaderMap,
    validated: &ValidatedPaymentHeaders,
) {
    if validated.checked {
        headers.insert(
            HEADER_PAYMENT_CHECKED,
            HeaderValue::from_static(PAYMENT_CHECKED_FORMAT),
        );
    }
    if let Some(remaining) = validated.remaining_micro_usd {
        if let Ok(v) = HeaderValue::from_str(&remaining.to_string()) {
            headers.insert(HEADER_PASSPORT_REMAINING, v);
        }
    }
}

/// The client for requests that carry payment headers; built on first use.
static PAID_CLIENT: OnceLock<nexus_tls::RoutedClient> = OnceLock::new();

/// Picks the HTTP client for an upstream request: `normal` without payment headers, otherwise one that does not
/// follow redirects.
///
/// # Errors
/// A short message when the client cannot start. It never falls back to `normal` (CWE-636).
///
/// # Security
/// SECURITY: reqwest removes `Authorization` when a redirect leads to another host, but not these headers. The
/// other host could then spend the payment proof (CWE-601, CWE-522). A redirect becomes an upstream error instead.
pub fn client_for<'a>(
    normal: &'a nexus_tls::RoutedClient,
    validated: &ValidatedPaymentHeaders,
) -> Result<&'a nexus_tls::RoutedClient, String> {
    if validated.forward.is_empty() {
        return Ok(normal);
    }
    if let Some(c) = PAID_CLIENT.get() {
        return Ok(c);
    }
    // The server start has already refused a bad value; anything unreadable here means the default of 30 s.
    let secs = std::env::var("NEXUS_UPSTREAM_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| (1..=3600).contains(n))
        .unwrap_or(30);
    let client = nexus_tls::RoutedClient::new(|b| {
        b.timeout(Duration::from_secs(secs))
            .redirect(reqwest::redirect::Policy::none())
            // No idle connection is kept: paid calls are rare, and each one stands alone.
            .pool_max_idle_per_host(0)
    })
    .map_err(|_| "payment client could not start".to_string())?;
    // Another request may have been first; both clients are the same, so either will do.
    Ok(PAID_CLIENT.get_or_init(|| client))
}

/// Applies validated payment headers to an outbound `reqwest::RequestBuilder`.
pub fn apply_forwarded_headers(
    mut req: reqwest::RequestBuilder,
    validated: &ValidatedPaymentHeaders,
) -> reqwest::RequestBuilder {
    for (name, val) in &validated.forward {
        req = req.header(name, val);
    }
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        map
    }

    #[test]
    fn empty_headers_preserve_free_without_wallet_mode() {
        let out = validate_and_prepare_headers(&HeaderMap::new()).unwrap();
        assert!(!out.checked);
        assert!(out.forward.is_empty());
        assert_eq!(out.remaining_micro_usd, None);
    }

    #[test]
    fn valid_x402_and_agent_passport_within_cap_forward_cleanly() {
        let passport = serde_json::json!({
            "agent_id": "agent_01",
            "max_spend_micro_usd": 5000,
            "spent_micro_usd": 1200,
            "allowed_chains": ["base", "solana"],
            "revoked": false,
            "charge_micro_usd": 800,
            "chain": "solana"
        })
        .to_string();
        let h = headers_with(&[
            ("x-payment", "x402_proof_v1_abcdef0123456789"),
            ("x-nexus-agent-passport", &passport),
            ("x-nexus-spending-cap", "4000"),
            ("x-nexus-spend-micro-usd", "800"),
        ]);
        let out = validate_and_prepare_headers(&h).unwrap();
        assert!(out.checked);
        assert_eq!(out.remaining_micro_usd, Some(2000));
        assert!(out
            .forward
            .iter()
            .any(|(k, v)| k == HEADER_X402_PAYMENT && v == "x402_proof_v1_abcdef0123456789"));
        assert!(out
            .forward
            .iter()
            .any(|(k, v)| k == HEADER_SPENDING_CAP && v == "4000"));
    }

    #[test]
    fn revoked_passport_fails_closed_with_402() {
        let passport = serde_json::json!({
            "agent_id": "agent_revoked",
            "max_spend_micro_usd": 5000,
            "spent_micro_usd": 0,
            "allowed_chains": ["base"],
            "revoked": true
        })
        .to_string();
        let h = headers_with(&[("x-nexus-agent-passport", &passport)]);
        let err = validate_and_prepare_headers(&h).unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[test]
    fn spending_cap_exceeded_fails_closed_with_402() {
        let passport = serde_json::json!({
            "agent_id": "agent_02",
            "max_spend_micro_usd": 1000,
            "spent_micro_usd": 700,
            "allowed_chains": ["base"],
            "revoked": false,
            "chain": "base",
            "charge_micro_usd": 400
        })
        .to_string();
        let h = headers_with(&[("x-nexus-agent-passport", &passport)]);
        let err = validate_and_prepare_headers(&h).unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[test]
    fn disallowed_chain_fails_closed_with_402() {
        let passport = serde_json::json!({
            "agent_id": "agent_03",
            "max_spend_micro_usd": 5000,
            "spent_micro_usd": 0,
            "allowed_chains": ["base"],
            "revoked": false,
            "chain": "ethereum"
        })
        .to_string();
        let h = headers_with(&[("x-nexus-agent-passport", &passport)]);
        let err = validate_and_prepare_headers(&h).unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);
    }

    /// Leaving the chain out must not be a way around the chain list, and proofs stay out of debug output.
    #[test]
    fn charge_without_chain_is_refused_and_proofs_are_sensitive() {
        let passport = serde_json::json!({
            "agent_id": "agent_04",
            "max_spend_micro_usd": 5000,
            "allowed_chains": ["base"],
            "charge_micro_usd": 1
        })
        .to_string();
        let err =
            validate_and_prepare_headers(&headers_with(&[("x-nexus-agent-passport", &passport)]))
                .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);

        let out =
            validate_and_prepare_headers(&headers_with(&[("x-payment", "secret-proof-0123")]))
                .unwrap();
        assert!(out.forward.iter().all(|(_, v)| v.is_sensitive()));
        assert!(!format!("{out:?}").contains("secret-proof"));
    }

    /// Two copies of a header, a value over the limit and an overflowing sum are all refused.
    #[test]
    fn duplicates_oversize_and_overflow_are_refused() {
        let twice = headers_with(&[("x-payment", "proof-01234"), ("x-payment", "proof-56789")]);
        let big = "a".repeat(MAX_PAYMENT_HEADER_BYTES + 1);
        let long = headers_with(&[("x-payment", &big)]);
        for h in [twice, long] {
            let err = validate_and_prepare_headers(&h).unwrap_err();
            assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
        }
        let passport = serde_json::json!({
            "agent_id": "agent_05",
            "max_spend_micro_usd": u64::MAX,
            "spent_micro_usd": u64::MAX,
            "allowed_chains": ["base"],
            "chain": "base",
            "charge_micro_usd": 1
        })
        .to_string();
        let err =
            validate_and_prepare_headers(&headers_with(&[("x-nexus-agent-passport", &passport)]))
                .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[test]
    fn malformed_headers_and_nonzero_spend_without_proof_fail_closed() {
        let bad_cap = headers_with(&[("x-nexus-spending-cap", "-100")]);
        assert_eq!(
            validate_and_prepare_headers(&bad_cap)
                .unwrap_err()
                .into_response()
                .status(),
            StatusCode::BAD_REQUEST
        );

        let no_proof = headers_with(&[("x-nexus-spend-micro-usd", "500")]);
        assert_eq!(
            validate_and_prepare_headers(&no_proof)
                .unwrap_err()
                .into_response()
                .status(),
            StatusCode::PAYMENT_REQUIRED
        );

        let bad_x402 = headers_with(&[("payment-signature", "bad token with spaces")]);
        assert_eq!(
            validate_and_prepare_headers(&bad_x402)
                .unwrap_err()
                .into_response()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
}
