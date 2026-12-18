// =============================================================================
// File: crates/nexus-proxy/src/decepticon.rs
// Purpose: Opt-in, arm's-length adapter letting a NEXUS Engine developer drive
//          their OWN, separately installed Decepticon (`BitterSecurity/Decepticon`)
//          autonomous red-teaming / pentesting console over its HTTP API.
//          Zero Decepticon source code is vendored or linked into NEXUS Engine.
//
//          SCOPE & SAFETY INVARIANTS:
//            - Off by default (`NEXUS_DECEPTICON=1` required).
//            - Authorized-use-only: requires `NEXUS_DECEPTICON_AUTHORIZED`
//              assertion and validates optional `NEXUS_DECEPTICON_ROE_SHA256`
//              (Rules of Engagement SHA-256 pin).
//            - Fail-closed OPPLAN guard: refuses engagements with empty scope,
//              IP literals (CWE-918), or `require_human_approval == false`.
//            - Loopback/private endpoint only (CWE-918), redacted bearer token
//              in `Debug` (CWE-532), 4 MiB response cap (CWE-400), 30 s timeout.
// Inputs:  Operator environment config + `DecepticonOpPlan` requests.
// Outputs: Bounded JSON responses from the operator's Decepticon instance.
// Security Controls: NIST AC-3/AC-6/AU-9/CM-7/SI-7, CWE-20, CWE-400, CWE-522,
//                    CWE-532, CWE-918.
// Dependencies: `reqwest`, `serde`, `serde_json`, `thiserror`.
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

/// Must equal `1` / `on` / `true` to enable the Decepticon adapter.
pub const ENABLE_ENV: &str = "NEXUS_DECEPTICON";
/// Base URL of the operator's locally/privately hosted Decepticon server.
pub const ENDPOINT_ENV: &str = "NEXUS_DECEPTICON_ENDPOINT";
/// Secret Bearer token for the Decepticon API (never logged).
pub const TOKEN_ENV: &str = "NEXUS_DECEPTICON_TOKEN";
/// Mandatory human authorization / engagement attestation string.
pub const AUTH_ASSERT_ENV: &str = "NEXUS_DECEPTICON_AUTHORIZED";
/// Optional 64-hex SHA-256 digest pinning the Rules of Engagement (RoE) document.
pub const ROE_SHA256_ENV: &str = "NEXUS_DECEPTICON_ROE_SHA256";

/// Maximum response body buffered from Decepticon (4 MiB, CWE-400).
pub const MAX_BODY: usize = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by the Decepticon adapter (never echo tokens or raw targets).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecepticonError {
    #[error("decepticon adapter disabled: {0}")]
    Disabled(String),
    #[error("authorization or RoE not asserted: {0}")]
    Unauthorized(String),
    #[error("invalid decepticon config or opplan: {0}")]
    Invalid(String),
    #[error("decepticon request failed: {0}")]
    Transport(String),
}

pub type Result<T> = std::result::Result<T, DecepticonError>;

/// Validated operator configuration for an arm's-length Decepticon instance.
#[derive(Clone)]
pub struct DecepticonConfig {
    base: String,
    token: String,
    authorization: String,
    roe_sha256: Option<String>,
}

// SECURITY: redact bearer token from Debug output (CWE-532).
impl fmt::Debug for DecepticonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecepticonConfig")
            .field("base", &self.base)
            .field("token", &"[REDACTED]")
            .field("authorization", &self.authorization)
            .field("roe_sha256", &self.roe_sha256)
            .finish()
    }
}

/// Validates that `base` is an `http://` or `https://` loopback or RFC-1918 private endpoint (CWE-918).
fn validate_endpoint(base: &str) -> Result<String> {
    let trimmed = base.trim().trim_end_matches('/');
    let url = reqwest::Url::parse(trimmed)
        .map_err(|_| DecepticonError::Invalid("malformed NEXUS_DECEPTICON_ENDPOINT URL".into()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(DecepticonError::Invalid(
            "endpoint scheme must be http or https".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| DecepticonError::Invalid("endpoint missing host".into()))?;
    let allowed = host == "localhost"
        || host == "127.0.0.1"
        || host == "::1"
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.ends_with(".local");
    if !allowed {
        return Err(DecepticonError::Invalid(
            "endpoint must be loopback or private local host (CWE-918)".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl DecepticonConfig {
    /// Constructs a validated config directly (used by tests and programmatic callers).
    pub fn new(
        endpoint: impl Into<String>,
        token: impl Into<String>,
        authorization: impl Into<String>,
        roe_sha256: Option<String>,
    ) -> Result<Self> {
        let base = validate_endpoint(&endpoint.into())?;
        let token = token.into().trim().to_string();
        if token.is_empty() {
            return Err(DecepticonError::Disabled(
                "NEXUS_DECEPTICON_TOKEN is empty".into(),
            ));
        }
        let authorization = authorization.into().trim().to_string();
        if authorization.is_empty() {
            return Err(DecepticonError::Unauthorized(
                "NEXUS_DECEPTICON_AUTHORIZED must be set to an engagement authorization id".into(),
            ));
        }
        let roe = match roe_sha256 {
            Some(r) if !r.trim().is_empty() => {
                let clean = r.trim().to_ascii_lowercase();
                if !validate_sha256_hex(&clean) {
                    return Err(DecepticonError::Invalid(
                        "NEXUS_DECEPTICON_ROE_SHA256 must be 64 hex characters".into(),
                    ));
                }
                Some(clean)
            }
            _ => None,
        };
        Ok(Self {
            base,
            token,
            authorization,
            roe_sha256: roe,
        })
    }

    /// Loads config strictly from environment variables (disabled unless `NEXUS_DECEPTICON=1`).
    pub fn from_env() -> Result<Self> {
        let enabled = matches!(
            std::env::var(ENABLE_ENV).as_deref(),
            Ok("1") | Ok("on") | Ok("true")
        );
        if !enabled {
            return Err(DecepticonError::Disabled(
                "set NEXUS_DECEPTICON=1 to enable".into(),
            ));
        }
        let ep = std::env::var(ENDPOINT_ENV)
            .map_err(|_| DecepticonError::Disabled("NEXUS_DECEPTICON_ENDPOINT not set".into()))?;
        let tok = std::env::var(TOKEN_ENV)
            .map_err(|_| DecepticonError::Disabled("NEXUS_DECEPTICON_TOKEN not set".into()))?;
        let auth = std::env::var(AUTH_ASSERT_ENV).map_err(|_| {
            DecepticonError::Unauthorized("NEXUS_DECEPTICON_AUTHORIZED not set".into())
        })?;
        let roe = std::env::var(ROE_SHA256_ENV).ok();
        Self::new(ep, tok, auth, roe)
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }
    pub fn authorization(&self) -> &str {
        &self.authorization
    }
    pub fn roe_sha256(&self) -> Option<&str> {
        self.roe_sha256.as_deref()
    }
}

/// Authorized Decepticon OPPLAN (Rules of Engagement + scoped sub-agent roster).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecepticonOpPlan {
    pub name: String,
    pub goal: String,
    /// Allow-listed target hostnames/domains (IP literals refused, CWE-918).
    pub scope_hosts: Vec<String>,
    /// Requested specialized agent roles (e.g. `recon`, `validator`, `reporter`).
    #[serde(default)]
    pub roles: Vec<String>,
    /// Must always be `true` in NEXUS Engine (no unattended offensive execution).
    #[serde(default = "default_true")]
    pub require_human_approval: bool,
    /// Optional SHA-256 digest of the Rules of Engagement document.
    #[serde(default)]
    pub roe_sha256: Option<String>,
}

fn default_true() -> bool {
    true
}

impl DecepticonOpPlan {
    /// Fail-closed validation of OPPLAN scope, roles, and human-approval requirement.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(DecepticonError::Invalid(
                "opplan name must be 1..=128 chars".into(),
            ));
        }
        if self.goal.trim().is_empty() || self.goal.len() > 2000 {
            return Err(DecepticonError::Invalid(
                "opplan goal must be 1..=2000 chars".into(),
            ));
        }
        // SECURITY: NEXUS never forwards unattended offensive engagements.
        if !self.require_human_approval {
            return Err(DecepticonError::Unauthorized(
                "require_human_approval must remain true".into(),
            ));
        }
        if self.scope_hosts.is_empty() || self.scope_hosts.len() > 32 {
            return Err(DecepticonError::Invalid(
                "scope_hosts must have 1..=32 entries".into(),
            ));
        }
        for host in &self.scope_hosts {
            let h = host.trim();
            if h.is_empty() || h.contains("://") || h.parse::<std::net::IpAddr>().is_ok() {
                return Err(DecepticonError::Invalid(
                    "scope_hosts must contain explicit hostnames only, never IP literals or URLs (CWE-918)".into(),
                ));
            }
        }
        if let Some(ref r) = self.roe_sha256 {
            if !validate_sha256_hex(r.trim()) {
                return Err(DecepticonError::Invalid(
                    "roe_sha256 must be 64 hex chars".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Thin arm's-length HTTP client for an operator-run Decepticon server.
#[derive(Clone)]
pub struct DecepticonClient {
    cfg: DecepticonConfig,
    http: reqwest::Client,
}

impl DecepticonClient {
    pub fn new(cfg: DecepticonConfig, http: reqwest::Client) -> Self {
        Self { cfg, http }
    }

    async fn read_capped_json(resp: reqwest::Response) -> Result<Value> {
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| DecepticonError::Transport("failed reading decepticon body".into()))?;
        if bytes.len() > MAX_BODY {
            return Err(DecepticonError::Transport(
                "response exceeded 4 MiB cap (CWE-400)".into(),
            ));
        }
        if !status.is_success() {
            return Err(DecepticonError::Transport(format!(
                "decepticon HTTP {}",
                status.as_u16()
            )));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| DecepticonError::Transport("invalid JSON from decepticon".into()))
    }

    /// Calls `GET /health` on the operator's Decepticon endpoint.
    pub async fn health(&self) -> Result<Value> {
        let resp = self
            .http
            .get(format!("{}/health", self.cfg.base))
            .bearer_auth(&self.cfg.token)
            .timeout(TIMEOUT)
            .send()
            .await
            .map_err(|_| DecepticonError::Transport("could not reach decepticon /health".into()))?;
        Self::read_capped_json(resp).await
    }

    /// Submits a validated RoE/OPPLAN engagement to `POST /api/v1/engagements`.
    pub async fn create_engagement(&self, plan: &DecepticonOpPlan) -> Result<Value> {
        plan.validate()?;
        if let Some(pinned) = self.cfg.roe_sha256() {
            if plan
                .roe_sha256
                .as_deref()
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
                != Some(pinned)
            {
                return Err(DecepticonError::Unauthorized(
                    "opplan roe_sha256 does not match pinned NEXUS_DECEPTICON_ROE_SHA256".into(),
                ));
            }
        }
        let body = json!({
            "name": plan.name,
            "goal": plan.goal,
            "scope_hosts": plan.scope_hosts,
            "roles": plan.roles,
            "require_human_approval": true,
            "x_nexus_authorization": self.cfg.authorization,
            "x_nexus_roe_sha256": plan.roe_sha256.as_deref().or(self.cfg.roe_sha256()),
        });
        let resp = self
            .http
            .post(format!("{}/api/v1/engagements", self.cfg.base))
            .bearer_auth(&self.cfg.token)
            .timeout(TIMEOUT)
            .json(&body)
            .send()
            .await
            .map_err(|_| {
                DecepticonError::Transport("failed creating decepticon engagement".into())
            })?;
        Self::read_capped_json(resp).await
    }

    /// Reads evidence-bound findings from `GET /api/v1/findings`.
    pub async fn list_findings(&self) -> Result<Value> {
        let resp = self
            .http
            .get(format!("{}/api/v1/findings", self.cfg.base))
            .bearer_auth(&self.cfg.token)
            .timeout(TIMEOUT)
            .send()
            .await
            .map_err(|_| DecepticonError::Transport("failed reading decepticon findings".into()))?;
        Self::read_capped_json(resp).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_public_host_and_redacts_token() {
        assert!(DecepticonConfig::new("https://evil.example.com", "tok", "AUTH-1", None).is_err());
        assert!(DecepticonConfig::new("http://127.0.0.1:9000", "tok", "", None).is_err());
        let cfg = DecepticonConfig::new(
            "http://127.0.0.1:9000/",
            "super-secret-token",
            "AUTH-ROE-2026",
            Some("a".repeat(64)),
        )
        .unwrap();
        assert_eq!(cfg.base_url(), "http://127.0.0.1:9000");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn opplan_enforces_human_approval_and_rejects_ip_literals() {
        let mut plan = DecepticonOpPlan {
            name: "staging-audit".into(),
            goal: "Verify auth boundaries".into(),
            scope_hosts: vec!["staging.internal.local".into()],
            roles: vec!["recon".into(), "validator".into()],
            require_human_approval: true,
            roe_sha256: Some("b".repeat(64)),
        };
        assert!(plan.validate().is_ok());
        plan.require_human_approval = false;
        assert!(plan.validate().is_err());
        plan.require_human_approval = true;
        plan.scope_hosts = vec!["169.254.169.254".into()];
        assert!(plan.validate().is_err());
    }
}
