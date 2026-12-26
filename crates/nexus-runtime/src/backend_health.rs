// =============================================================================
// File: crates/nexus-runtime/src/backend_health.rs
// Purpose: Backend listing and health (`UNX-API-04`): per-backend health
//          records for the `GET /v1/nexus/backends` route, showing what each
//          backend unlocks and which policy or host checks stand between it
//          and being usable. The report is honest by construction: a backend
//          that has never been probed is `unknown`, and unknown is not
//          healthy - the same philosophy as the `UNX-RUN-22` preflight.
// Security controls:
//   - Every check names its subject and verdict; details are fixed strings
//     or display-safe figures (no paths, no user data) (`CWE-200`/`CWE-117`).
//   - Fail closed: `unknown` verdicts and an unset arbiter ceiling make the
//     backend unhealthy rather than silently assumed-good (`CWE-757`).
//   - The evaluation is a pure function of declared manifests, the offline
//     policy and host figures - nothing is executed, nothing is probed.
// Dependencies: `serde`; `backend_protocol` types.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::backend_protocol::{BackendManifest, OfflinePolicyState};

/// One health check with a fixed verdict (`UNX-API-04`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthCheck {
    /// `policy-loopback` | `host-gpu` | `host-memory` | `identity-digest`.
    pub check: String,
    /// `pass` | `fail` | `unknown`.
    pub verdict: String,
    /// Fixed reason naming the figures; display-safe.
    pub detail: String,
}

/// The health record of one backend (`UNX-API-04`): what it unlocks, which
/// checks passed, and whether it is healthy. `healthy` means every check
/// passed - an `unknown` check is a failure, never an assumption.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendHealth {
    pub backend_id: String,
    pub version: String,
    /// `"bundled-permissive-native"` | `"user-installed-isolated"`.
    pub connection_mode: String,
    /// `ready` | `policy-blocked` | `host-insufficient` | `unknown`.
    pub status: String,
    /// The capabilities this backend unlocks when it is usable
    /// ("shows what each backend unlocks").
    pub unlocks: Vec<String>,
    pub checks: Vec<HealthCheck>,
    /// True only when every check passed. Unknown checks fail closed.
    pub healthy: bool,
}

/// Evaluates the health of every backend in the catalog (`UNX-API-04`).
/// The inputs are the declared manifests, the current offline policy and
/// the host figures (GPU VRAM in MiB, the arbiter ceiling in bytes). No
/// backend process is started and no probe is run: a backend that has not
/// declared a versioned identity is `unknown` where a fact is missing.
pub fn evaluate_backend_health(
    catalog: &[BackendManifest],
    offline: &OfflinePolicyState,
    gpu_available: bool,
    gpu_vram_mb: Option<u32>,
    arbiter_ceiling_bytes: u64,
) -> Vec<BackendHealth> {
    catalog
        .iter()
        .map(|m| {
            let mut checks = Vec::new();
            let mut healthy = true;

            // Policy: an isolated user-installed backend connects over
            // loopback; with Offline Mode on and loopback backends
            // disallowed, it is policy-blocked.
            if m.connection_mode == "user-installed-isolated"
                && offline.offline_mode
                && !offline.allow_loopback_backends
            {
                checks.push(HealthCheck {
                    check: "policy-loopback".to_string(),
                    verdict: "fail".to_string(),
                    detail: "Offline Mode is on and loopback backends are disallowed; \
                             the backend cannot connect"
                        .to_string(),
                });
                healthy = false;
            } else {
                checks.push(HealthCheck {
                    check: "policy-loopback".to_string(),
                    verdict: "pass".to_string(),
                    detail: if offline.offline_mode {
                        "Offline Mode is on; loopback backends are explicitly allowed".to_string()
                    } else {
                        "Offline Mode is off; no policy blocks the connection".to_string()
                    },
                });
            }

            // Host: a GPU-requiring backend needs VRAM this host may not
            // report. A missing figure is unknown, never assumed.
            if m.requires_gpu {
                if !gpu_available {
                    checks.push(HealthCheck {
                        check: "host-gpu".to_string(),
                        verdict: "fail".to_string(),
                        detail: "the backend requires the GPU and no compute adapter \
                                 was detected on this host"
                            .to_string(),
                    });
                    healthy = false;
                } else {
                    match gpu_vram_mb {
                        Some(0) => {
                            checks.push(HealthCheck {
                                check: "host-gpu".to_string(),
                                verdict: "fail".to_string(),
                                detail: "the backend requires the GPU and this host \
                                         reports no VRAM"
                                    .to_string(),
                            });
                            healthy = false;
                        }
                        Some(mb) => checks.push(HealthCheck {
                            check: "host-gpu".to_string(),
                            verdict: "pass".to_string(),
                            detail: format!("the host reports {mb} MiB of VRAM"),
                        }),
                        None => {
                            checks.push(HealthCheck {
                                check: "host-gpu".to_string(),
                                verdict: "unknown".to_string(),
                                detail: "a compute adapter is present but no VRAM figure \
                                         is available on this host"
                                    .to_string(),
                            });
                            healthy = false;
                        }
                    }
                }
            }

            // Host: the declared overhead must fit the arbiter ceiling.
            let overhead_bytes = m.vram_overhead_mb.saturating_mul(1024 * 1024);
            if arbiter_ceiling_bytes == 0 {
                checks.push(HealthCheck {
                    check: "host-memory".to_string(),
                    verdict: "unknown".to_string(),
                    detail: "no memory ceiling is configured for the arbiter".to_string(),
                });
                healthy = false;
            } else if overhead_bytes > arbiter_ceiling_bytes {
                checks.push(HealthCheck {
                    check: "host-memory".to_string(),
                    verdict: "fail".to_string(),
                    detail: format!(
                        "the declared overhead is {} MiB and exceeds the configured ceiling",
                        m.vram_overhead_mb
                    ),
                });
                healthy = false;
            } else {
                checks.push(HealthCheck {
                    check: "host-memory".to_string(),
                    verdict: "pass".to_string(),
                    detail: format!(
                        "the declared overhead is {} MiB and fits the configured ceiling",
                        m.vram_overhead_mb
                    ),
                });
            }

            // Identity: an isolated backend without a pinned digest is
            // unknown (the digest is pinned at install, `UNX-RUN-23`).
            if m.connection_mode == "user-installed-isolated" && m.executable_sha256.is_none() {
                checks.push(HealthCheck {
                    check: "identity-digest".to_string(),
                    verdict: "unknown".to_string(),
                    detail: "the backend is isolated but has no pinned digest; the \
                             digest is pinned at install time"
                        .to_string(),
                });
                healthy = false;
            }

            let status = if !healthy {
                if checks
                    .iter()
                    .any(|c| c.check == "policy-loopback" && c.verdict == "fail")
                {
                    "policy-blocked"
                } else {
                    "host-insufficient"
                }
            } else {
                "ready"
            };

            BackendHealth {
                backend_id: m.id.clone(),
                version: m.version.clone(),
                connection_mode: m.connection_mode.clone(),
                status: status.to_string(),
                unlocks: m.supported_capabilities.clone(),
                checks,
                healthy,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend_protocol::builtin_backend_catalog;

    fn offline(mode: bool, loopback: bool) -> OfflinePolicyState {
        let mut st = OfflinePolicyState::new(mode, false);
        st.allow_loopback_backends = loopback;
        st
    }

    #[test]
    fn bundled_backends_are_healthy_and_isolated_ones_wait_for_install() {
        let catalog = builtin_backend_catalog();
        let health = evaluate_backend_health(
            &catalog,
            &offline(true, true),
            false,
            Some(0),
            4 * 1024 * 1024 * 1024,
        );
        assert_eq!(health.len(), catalog.len());
        for h in &health {
            assert!(
                !h.unlocks.is_empty(),
                "the report shows what each backend unlocks"
            );
            if h.connection_mode == "user-installed-isolated" {
                // Honest: the built-in declaration pins no digest, so an
                // isolated backend is not healthy until install pins it.
                assert!(!h.healthy, "{}: {:?}", h.backend_id, h.checks);
                let check = h
                    .checks
                    .iter()
                    .find(|c| c.check == "identity-digest")
                    .expect("the digest check is reported");
                assert_eq!(check.verdict, "unknown");
            } else {
                assert!(h.healthy, "{}: {:?}", h.backend_id, h.checks);
                assert_eq!(h.status, "ready");
                for c in &h.checks {
                    assert_eq!(c.verdict, "pass", "{}: {:?}", c.check, c.detail);
                }
            }
        }
        // The native backend unlocks text generation and embeddings.
        let native = health
            .iter()
            .find(|h| h.backend_id == "nexus-native-nxm")
            .expect("the native backend is in the catalog");
        assert!(native.unlocks.iter().any(|c| c == "text-generation"));
        assert!(native.unlocks.iter().any(|c| c == "embeddings"));
    }

    #[test]
    fn offline_policy_blocks_isolated_backends_and_names_the_reason() {
        let catalog = builtin_backend_catalog();
        // Offline Mode on, loopback backends NOT allowed.
        let health = evaluate_backend_health(
            &catalog,
            &offline(true, false),
            false,
            Some(0),
            4 * 1024 * 1024 * 1024,
        );
        for h in &health {
            if h.connection_mode == "user-installed-isolated" {
                assert!(!h.healthy, "{}", h.backend_id);
                assert_eq!(h.status, "policy-blocked");
                let check = h
                    .checks
                    .iter()
                    .find(|c| c.check == "policy-loopback")
                    .unwrap();
                assert_eq!(check.verdict, "fail");
                assert!(check.detail.contains("Offline Mode is on"));
            } else {
                assert!(h.healthy, "{}", h.backend_id);
            }
        }
        // Allowing loopback backends clears the policy block (isolated backends
        // without a pinned digest still wait on `identity-digest`).
        let health = evaluate_backend_health(
            &catalog,
            &offline(true, true),
            false,
            Some(0),
            4 * 1024 * 1024 * 1024,
        );
        for h in &health {
            let check = h
                .checks
                .iter()
                .find(|c| c.check == "policy-loopback")
                .unwrap();
            assert_eq!(check.verdict, "pass", "{}", h.backend_id);
            assert_ne!(h.status, "policy-blocked", "{}", h.backend_id);
            if h.connection_mode != "user-installed-isolated" {
                assert!(h.healthy, "{}", h.backend_id);
            }
        }
    }

    #[test]
    fn gpu_requirements_and_missing_figures_fail_closed() {
        let mut gpu_backend = builtin_backend_catalog().into_iter().next().unwrap();
        gpu_backend.id = "gpu-native".to_string();
        gpu_backend.requires_gpu = true;
        gpu_backend.connection_mode = "bundled-permissive-native".to_string();
        // No compute adapter at all: outright failure.
        let health = evaluate_backend_health(
            std::slice::from_ref(&gpu_backend),
            &offline(true, true),
            false,
            Some(8192),
            4 * 1024 * 1024 * 1024,
        );
        assert!(!health[0].healthy);
        let check = health[0]
            .checks
            .iter()
            .find(|c| c.check == "host-gpu")
            .unwrap();
        assert_eq!(check.verdict, "fail");
        assert!(check.detail.contains("no compute adapter"));
        // Adapter present but no VRAM figure: unknown, and unknown is not healthy.
        let health = evaluate_backend_health(
            std::slice::from_ref(&gpu_backend),
            &offline(true, true),
            true,
            None,
            4 * 1024 * 1024 * 1024,
        );
        assert!(!health[0].healthy);
        assert_eq!(health[0].status, "host-insufficient");
        let check = health[0]
            .checks
            .iter()
            .find(|c| c.check == "host-gpu")
            .unwrap();
        assert_eq!(check.verdict, "unknown");
        // Zero VRAM is an outright failure with the figure named.
        let health = evaluate_backend_health(
            std::slice::from_ref(&gpu_backend),
            &offline(true, true),
            true,
            Some(0),
            4 * 1024 * 1024 * 1024,
        );
        assert!(!health[0].healthy);
        let check = health[0]
            .checks
            .iter()
            .find(|c| c.check == "host-gpu")
            .unwrap();
        assert_eq!(check.verdict, "fail");
        assert!(check.detail.contains("no VRAM"));
        // Real VRAM passes with the figure echoed.
        let health = evaluate_backend_health(
            std::slice::from_ref(&gpu_backend),
            &offline(true, true),
            true,
            Some(8192),
            4 * 1024 * 1024 * 1024,
        );
        assert!(health[0].healthy);
        assert!(health[0].checks[1].detail.contains("8192"));
    }

    #[test]
    fn memory_fits_and_identity_digests_are_checked() {
        let mut big = builtin_backend_catalog().into_iter().next().unwrap();
        big.vram_overhead_mb = 5_000; // exceeds a 4 GiB ceiling
        let health = evaluate_backend_health(
            std::slice::from_ref(&big),
            &offline(true, true),
            false,
            Some(0),
            4 * 1024 * 1024 * 1024,
        );
        let check = health[0]
            .checks
            .iter()
            .find(|c| c.check == "host-memory")
            .unwrap();
        assert_eq!(check.verdict, "fail");
        assert!(check.detail.contains("exceeds the configured ceiling"));
        assert!(!health[0].healthy);
        // No ceiling configured: unknown, not healthy.
        let health = evaluate_backend_health(
            std::slice::from_ref(&big),
            &offline(true, true),
            false,
            Some(0),
            0,
        );
        let check = health[0]
            .checks
            .iter()
            .find(|c| c.check == "host-memory")
            .unwrap();
        assert_eq!(check.verdict, "unknown");
        assert!(!health[0].healthy);
        // An isolated backend without a pinned digest is unknown.
        let mut isolated = builtin_backend_catalog().into_iter().next().unwrap();
        isolated.connection_mode = "user-installed-isolated".to_string();
        isolated.executable_sha256 = None;
        let health = evaluate_backend_health(
            std::slice::from_ref(&isolated),
            &offline(true, true),
            false,
            Some(0),
            4 * 1024 * 1024 * 1024,
        );
        let check = health[0]
            .checks
            .iter()
            .find(|c| c.check == "identity-digest")
            .unwrap();
        assert_eq!(check.verdict, "unknown");
        assert!(!health[0].healthy);
        // With a digest the check is absent (nothing to report).
        isolated.executable_sha256 = Some("ab".repeat(32));
        let health = evaluate_backend_health(
            std::slice::from_ref(&isolated),
            &offline(true, true),
            false,
            Some(0),
            4 * 1024 * 1024 * 1024,
        );
        assert!(!health[0]
            .checks
            .iter()
            .any(|c| c.check == "identity-digest"));
        assert!(health[0].healthy);
    }
}
