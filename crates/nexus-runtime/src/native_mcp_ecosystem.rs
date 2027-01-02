// =============================================================================
// File: crates/nexus-runtime/src/native_mcp_ecosystem.rs
// Purpose: NMCP-07 (U37) — fail-closed policy validators across the 9 remaining
//          mainstream MCP categories cloned in `contextGitIgnored/mcp-references/`:
//          Data, Scraping, Cloud/Observability, Productivity, Search/Science,
//          Browser, Design, Mobile/IoT, and Swarm (`WFR-5/6` lease envelopes).
// Inputs/Outputs: Untrusted EcosystemMcpRequest -> Result<EcosystemDecision,
//                 EcosystemMcpError> (pure validation; performs NO network,
//                 filesystem, container, or OS calls).
// Trust Boundaries: Untrusted URLs, SQL queries, cloud/K8s verbs, Obsidian
//                   vault paths, raw API credentials, host browser cookies,
//                   IoT write calls, and swarm worker lease scopes.
// Security Controls:
//   - NIST SP 800-53 AC-3, AC-6, CM-7, SC-7, SI-10 / OWASP ASVS V4, V5, V12.
//   - CWE-22: Obsidian vault path containment.
//   - CWE-89: Read-only SELECT/WITH SQL guard rejecting stacked/mutating verbs.
//   - CWE-94 / CCR-6: Jupyter & swarm actions require isolated SandboxBoundary.
//   - CWE-400: query lengths, result counts, timeouts, and lease TTL bounds.
//   - CWE-798: Design connectors require `vault://` references, rejecting raw tokens.
//   - CWE-918: Scraping URLs reject non-HTTPS, userinfo, private/link-local/metadata IPs.
//   - License isolation: marks restricted references (AGPL/FSL/GPL/MPL) clean-room only.
// Dependencies: `serde`, `thiserror`, `crate::cad_3d_interchange::SandboxBoundary`
//               (zero new crates).
// =============================================================================

//! Ecosystem MCP category policy gates (`NMCP-07`, `U37`).

use crate::cad_3d_interchange::SandboxBoundary;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;

/// Hard cap on search/scrape query characters (`CWE-400`).
pub const MAX_QUERY_CHARS: usize = 256;
/// Hard cap on returned search hits per tool call (`CWE-400`).
pub const MAX_SEARCH_HITS: u16 = 25;
/// Hard cap on per-call HTTP/kernel timeout in milliseconds (`CWE-400`).
pub const MAX_CALL_TIMEOUT_MS: u32 = 15_000;
/// Hard cap on swarm worker lease TTL in seconds (`WFR-5`).
pub const MAX_LEASE_TTL_SECS: u64 = 3_600;

/// Robots/terms gate state for scraping targets (`KNOW`/`NMCP-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RobotsTermsState {
    Allowed,
    Disallowed,
    Unknown,
}

/// Errors returned fail-closed by `NMCP-07` policy validators.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EcosystemMcpError {
    #[error("category disabled by user setting (CCR-2)")]
    CategoryDisabled,
    #[error("unisolated host execution refused (CCR-6 / CWE-94)")]
    UnsafeSandbox,
    #[error("SQL statement must be single read-only SELECT/WITH (CWE-89)")]
    NonReadOnlySql,
    #[error("timeout or result limit exceeds safe bounds (CWE-400)")]
    BoundsExceeded,
    #[error("URL blocked by SSRF policy (CWE-918)")]
    SsrfBlocked,
    #[error("target blocked by robots/terms state")]
    RobotsTermsDenied,
    #[error("mutating cloud/observability action requires explicit approval_id")]
    ApprovalRequired,
    #[error("vault path traversal or invalid segment rejected (CWE-22)")]
    InvalidVaultPath,
    #[error("host browser cookies are forbidden by policy")]
    HostCookiesForbidden,
    #[error("credential must use vault:// reference, not raw secret (CWE-798)")]
    RawSecretRejected,
    #[error("IoT/mobile write action requires confirmation token")]
    WriteConfirmationRequired,
    #[error("invalid or overly broad swarm lease scope (WFR-5)")]
    InvalidLeaseScope,
}

/// Untrusted request payload across the 9 `NMCP-07` categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "category", rename_all = "snake_case", deny_unknown_fields)]
pub enum EcosystemMcpRequest {
    DataReadOnlySql {
        sql: String,
        timeout_ms: u32,
    },
    DataJupyterCell {
        timeout_ms: u32,
        network_enabled: bool,
    },
    ScrapePage {
        url: String,
        robots_terms: RobotsTermsState,
        user_override_documented: bool,
        timeout_ms: u32,
    },
    CloudObservability {
        provider: String,
        verb: String,
        approval_id: Option<String>,
    },
    ProductivityVault {
        workspace_id: String,
        rel_path: String,
    },
    SearchScience {
        query: String,
        max_results: u16,
        timeout_ms: u32,
    },
    BrowserSession {
        start_url: String,
        allow_host_cookies: bool,
        isolated_profile: bool,
    },
    DesignConnector {
        token_ref: String,
        file_key: String,
    },
    MobileIot {
        domain: String,
        is_write: bool,
        confirmation_token: Option<String>,
    },
    SwarmLease {
        tenant_id: String,
        job_id: String,
        scope: String,
        issued_at_unix: u64,
        expires_at_unix: u64,
    },
}

/// Approved execution decision with explicit isolation & read-only flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcosystemDecision {
    pub category: &'static str,
    pub read_only: bool,
    pub sandbox: SandboxBoundary,
    pub note: &'static str,
}

fn is_readonly_sql(sql: &str) -> bool {
    let trimmed = sql.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return false;
    }
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
    if body.contains(';') || body.contains("--") || body.contains("/*") {
        return false;
    }
    let upper = body.to_ascii_uppercase();
    if !(upper.starts_with("SELECT ") || upper.starts_with("WITH ")) {
        return false;
    }
    const FORBIDDEN: &[&str] = &[
        "INSERT ",
        "UPDATE ",
        "DELETE ",
        "DROP ",
        "ALTER ",
        "TRUNCATE ",
        "ATTACH ",
        "COPY ",
        "CREATE ",
        "GRANT ",
        "REVOKE ",
        "PRAGMA ",
        "EXEC ",
    ];
    !FORBIDDEN.iter().any(|kw| upper.contains(kw))
}

fn validate_public_https_url(url: &str) -> Result<(), EcosystemMcpError> {
    if url.len() > 512 || url.contains('@') || url.contains('\\') {
        return Err(EcosystemMcpError::SsrfBlocked);
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(EcosystemMcpError::SsrfBlocked);
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or(EcosystemMcpError::SsrfBlocked)?;
    let authority = rest.split('/').next().unwrap_or("");
    let host_part = if let Some(inner) = authority.strip_prefix('[') {
        inner
            .split(']')
            .next()
            .ok_or(EcosystemMcpError::SsrfBlocked)?
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let lower = host_part.to_ascii_lowercase();
    // SECURITY: fail closed against localhost, metadata endpoints, and private/link-local IPs (CWE-918).
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err(EcosystemMcpError::SsrfBlocked);
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        let forbidden = match ip {
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1])
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if forbidden {
            return Err(EcosystemMcpError::SsrfBlocked);
        }
    }
    Ok(())
}

fn validate_rel_vault_path(p: &str) -> Result<(), EcosystemMcpError> {
    if p.is_empty()
        || p.len() > 256
        || p.starts_with('/')
        || p.contains('\\')
        || p.contains(':')
        || p.contains('\0')
        || p.split('/').any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(EcosystemMcpError::InvalidVaultPath);
    }
    Ok(())
}

/// Evaluates an untrusted `NMCP-07` ecosystem MCP call under deny-by-default rules.
pub fn validate_ecosystem_request(
    enabled_by_user: bool,
    sandbox: SandboxBoundary,
    req: &EcosystemMcpRequest,
) -> Result<EcosystemDecision, EcosystemMcpError> {
    if !enabled_by_user {
        return Err(EcosystemMcpError::CategoryDisabled);
    }
    if sandbox == SandboxBoundary::HostUnisolated {
        return Err(EcosystemMcpError::UnsafeSandbox);
    }

    match req {
        EcosystemMcpRequest::DataReadOnlySql { sql, timeout_ms } => {
            if *timeout_ms == 0 || *timeout_ms > MAX_CALL_TIMEOUT_MS {
                return Err(EcosystemMcpError::BoundsExceeded);
            }
            if !is_readonly_sql(sql) {
                return Err(EcosystemMcpError::NonReadOnlySql);
            }
            Ok(EcosystemDecision {
                category: "data_sql",
                read_only: true,
                sandbox,
                note: "single read-only SQL query allowed",
            })
        }
        EcosystemMcpRequest::DataJupyterCell {
            timeout_ms,
            network_enabled,
        } => {
            if *timeout_ms == 0 || *timeout_ms > MAX_CALL_TIMEOUT_MS || *network_enabled {
                return Err(EcosystemMcpError::BoundsExceeded);
            }
            Ok(EcosystemDecision {
                category: "data_jupyter",
                read_only: false,
                sandbox,
                note: "offline sandboxed kernel cell allowed",
            })
        }
        EcosystemMcpRequest::ScrapePage {
            url,
            robots_terms,
            user_override_documented,
            timeout_ms,
        } => {
            if *timeout_ms == 0 || *timeout_ms > MAX_CALL_TIMEOUT_MS {
                return Err(EcosystemMcpError::BoundsExceeded);
            }
            validate_public_https_url(url)?;
            match robots_terms {
                RobotsTermsState::Allowed => {}
                RobotsTermsState::Disallowed => return Err(EcosystemMcpError::RobotsTermsDenied),
                RobotsTermsState::Unknown if !user_override_documented => {
                    return Err(EcosystemMcpError::RobotsTermsDenied);
                }
                RobotsTermsState::Unknown => {}
            }
            Ok(EcosystemDecision {
                category: "scraping",
                read_only: true,
                sandbox,
                note: "public HTTPS fetch gated by robots/terms",
            })
        }
        EcosystemMcpRequest::CloudObservability {
            provider: _,
            verb,
            approval_id,
        } => {
            let v = verb.to_ascii_lowercase();
            let is_read = matches!(
                v.as_str(),
                "get" | "list" | "describe" | "query" | "search" | "logs" | "metrics"
            );
            if !is_read && approval_id.as_deref().unwrap_or("").trim().is_empty() {
                return Err(EcosystemMcpError::ApprovalRequired);
            }
            Ok(EcosystemDecision {
                category: "cloud_observability",
                read_only: is_read,
                sandbox,
                note: if is_read {
                    "read-only cloud/observability query"
                } else {
                    "approved mutating action"
                },
            })
        }
        EcosystemMcpRequest::ProductivityVault {
            workspace_id,
            rel_path,
        } => {
            if workspace_id.trim().is_empty() || workspace_id.len() > 64 {
                return Err(EcosystemMcpError::InvalidVaultPath);
            }
            validate_rel_vault_path(rel_path)?;
            Ok(EcosystemDecision {
                category: "productivity",
                read_only: false,
                sandbox,
                note: "workspace-confined vault path allowed",
            })
        }
        EcosystemMcpRequest::SearchScience {
            query,
            max_results,
            timeout_ms,
        } => {
            if query.trim().is_empty()
                || query.chars().count() > MAX_QUERY_CHARS
                || *max_results == 0
                || *max_results > MAX_SEARCH_HITS
                || *timeout_ms == 0
                || *timeout_ms > MAX_CALL_TIMEOUT_MS
            {
                return Err(EcosystemMcpError::BoundsExceeded);
            }
            Ok(EcosystemDecision {
                category: "search_science",
                read_only: true,
                sandbox,
                note: "bounded read-only search allowed",
            })
        }
        EcosystemMcpRequest::BrowserSession {
            start_url,
            allow_host_cookies,
            isolated_profile,
        } => {
            if *allow_host_cookies || !*isolated_profile {
                return Err(EcosystemMcpError::HostCookiesForbidden);
            }
            validate_public_https_url(start_url)?;
            Ok(EcosystemDecision {
                category: "browser",
                read_only: true,
                sandbox,
                note: "isolated cookie-free browser session allowed",
            })
        }
        EcosystemMcpRequest::DesignConnector {
            token_ref,
            file_key,
        } => {
            if !token_ref.starts_with("vault://")
                || token_ref.contains("figd_")
                || token_ref.len() > 128
                || file_key.trim().is_empty()
                || file_key.len() > 64
            {
                return Err(EcosystemMcpError::RawSecretRejected);
            }
            Ok(EcosystemDecision {
                category: "design",
                read_only: true,
                sandbox,
                note: "vault-referenced design token read allowed",
            })
        }
        EcosystemMcpRequest::MobileIot {
            domain,
            is_write,
            confirmation_token,
        } => {
            if domain.trim().is_empty() || domain.len() > 64 {
                return Err(EcosystemMcpError::BoundsExceeded);
            }
            if *is_write
                && confirmation_token
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
            {
                return Err(EcosystemMcpError::WriteConfirmationRequired);
            }
            Ok(EcosystemDecision {
                category: "mobile_iot",
                read_only: !*is_write,
                sandbox,
                note: if *is_write {
                    "confirmed IoT/mobile write allowed"
                } else {
                    "read-only IoT/mobile state query"
                },
            })
        }
        EcosystemMcpRequest::SwarmLease {
            tenant_id,
            job_id,
            scope,
            issued_at_unix,
            expires_at_unix,
        } => {
            if tenant_id.trim().is_empty()
                || job_id.trim().is_empty()
                || scope.trim().is_empty()
                || scope.contains('*')
                || *expires_at_unix <= *issued_at_unix
                || expires_at_unix.saturating_sub(*issued_at_unix) > MAX_LEASE_TTL_SECS
            {
                return Err(EcosystemMcpError::InvalidLeaseScope);
            }
            Ok(EcosystemDecision {
                category: "swarm",
                read_only: false,
                sandbox,
                note: "bounded non-wildcard WFR-5 lease accepted",
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_sql_ssrf_robots_and_secret_guards() {
        let sb = SandboxBoundary::Bubblewrap;
        assert!(validate_ecosystem_request(
            true,
            sb,
            &EcosystemMcpRequest::DataReadOnlySql {
                sql: "SELECT id, name FROM docs LIMIT 10;".into(),
                timeout_ms: 500,
            }
        )
        .is_ok());
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::DataReadOnlySql {
                    sql: "SELECT 1; DROP TABLE users".into(),
                    timeout_ms: 500,
                }
            ),
            Err(EcosystemMcpError::NonReadOnlySql)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::ScrapePage {
                    url: "https://169.254.169.254/latest/meta-data/".into(),
                    robots_terms: RobotsTermsState::Allowed,
                    user_override_documented: false,
                    timeout_ms: 1000,
                }
            ),
            Err(EcosystemMcpError::SsrfBlocked)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::ScrapePage {
                    url: "https://example.org/docs".into(),
                    robots_terms: RobotsTermsState::Disallowed,
                    user_override_documented: true,
                    timeout_ms: 1000,
                }
            ),
            Err(EcosystemMcpError::RobotsTermsDenied)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::DesignConnector {
                    token_ref: "figd_leak123".into(),
                    file_key: "abc123".into(),
                }
            ),
            Err(EcosystemMcpError::RawSecretRejected)
        );
        assert!(validate_ecosystem_request(
            true,
            sb,
            &EcosystemMcpRequest::DesignConnector {
                token_ref: "vault://figma/main".into(),
                file_key: "abc123".into(),
            }
        )
        .is_ok());
    }

    #[test]
    fn enforces_cloud_browser_iot_vault_and_swarm_gates() {
        let sb = SandboxBoundary::RootlessContainer;
        assert_eq!(
            validate_ecosystem_request(
                false,
                sb,
                &EcosystemMcpRequest::SearchScience {
                    query: "rust".into(),
                    max_results: 5,
                    timeout_ms: 1000,
                }
            ),
            Err(EcosystemMcpError::CategoryDisabled)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                SandboxBoundary::HostUnisolated,
                &EcosystemMcpRequest::SearchScience {
                    query: "rust".into(),
                    max_results: 5,
                    timeout_ms: 1000,
                }
            ),
            Err(EcosystemMcpError::UnsafeSandbox)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::CloudObservability {
                    provider: "k8s".into(),
                    verb: "delete".into(),
                    approval_id: None,
                }
            ),
            Err(EcosystemMcpError::ApprovalRequired)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::BrowserSession {
                    start_url: "https://example.org".into(),
                    allow_host_cookies: true,
                    isolated_profile: true,
                }
            ),
            Err(EcosystemMcpError::HostCookiesForbidden)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::MobileIot {
                    domain: "lock".into(),
                    is_write: true,
                    confirmation_token: None,
                }
            ),
            Err(EcosystemMcpError::WriteConfirmationRequired)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::ProductivityVault {
                    workspace_id: "notes".into(),
                    rel_path: "../../etc/passwd".into(),
                }
            ),
            Err(EcosystemMcpError::InvalidVaultPath)
        );
        assert_eq!(
            validate_ecosystem_request(
                true,
                sb,
                &EcosystemMcpRequest::SwarmLease {
                    tenant_id: "t1".into(),
                    job_id: "j1".into(),
                    scope: "tools:*".into(),
                    issued_at_unix: 100,
                    expires_at_unix: 200,
                }
            ),
            Err(EcosystemMcpError::InvalidLeaseScope)
        );
        assert!(validate_ecosystem_request(
            true,
            sb,
            &EcosystemMcpRequest::SwarmLease {
                tenant_id: "t1".into(),
                job_id: "j1".into(),
                scope: "tools:search".into(),
                issued_at_unix: 100,
                expires_at_unix: 700,
            }
        )
        .is_ok());
    }
}
