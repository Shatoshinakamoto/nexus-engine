// =============================================================================
// File: crates/nexus-runtime/src/tee_profile.rs
// Purpose: Confidential GPU TEE serving profile validator (FKyHOTY-9Jg: Hopper
//          H100 <5% overhead, Blackwell B200 1-3% throughput hit with async
//          staging + command batching vs. 30-40% collapse on sync bounce
//          buffers; parity with nexus-p2p-network internal/teecfg).
// Security controls:
//   - CWE-20 / NIST SC-8: refuses unknown GPU classes, missing attestation,
//     and misconfigured synchronous bounce-buffer TEE profiles.
// Dependencies: `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Confidential GPU TEE serving profile validator (`FKyHOTY-9Jg`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned for unsupported or unattested TEE profiles.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TeeProfileError {
    #[error("unsupported GPU TEE class or missing attestation")]
    InvalidProfile,
}

/// Opt-in confidential inference enclave configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeServingProfile {
    pub enabled: bool,
    pub gpu_class: String,
    #[serde(default)]
    pub async_staging: bool,
    #[serde(default)]
    pub command_batching: bool,
    #[serde(default)]
    pub sync_bounce_buffers: bool,
    #[serde(default)]
    pub attestation_required: bool,
}

/// Validation result reporting expected overhead band and warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeProfileVerdict {
    pub accepted: bool,
    pub estimated_overhead_band: String,
    pub warnings: Vec<String>,
    pub requires_hardware_verify: bool,
}

/// Validates a confidential GPU TEE serving profile against the 30-40% trap.
pub fn validate_tee_profile(p: &TeeServingProfile) -> Result<TeeProfileVerdict, TeeProfileError> {
    if !p.enabled {
        return Ok(TeeProfileVerdict {
            accepted: true,
            estimated_overhead_band: "disabled (0%)".to_string(),
            warnings: vec![],
            requires_hardware_verify: false,
        });
    }
    let band = match p.gpu_class.trim().to_ascii_lowercase().as_str() {
        "h100-cc" => "<5% throughput (when batched & async)",
        "b200-cc" => "1-3% throughput / 1.2-4.3% TPOT (when batched & async)",
        _ => return Err(TeeProfileError::InvalidProfile),
    };
    if !p.attestation_required {
        return Err(TeeProfileError::InvalidProfile);
    }
    if p.sync_bounce_buffers || !p.async_staging {
        return Ok(TeeProfileVerdict {
            accepted: false,
            estimated_overhead_band: "30-40% regression (misconfigured bounce buffers)".to_string(),
            warnings: vec![
                "synchronous H2D encrypted bounce buffers risk 30-40% throughput collapse"
                    .to_string(),
            ],
            requires_hardware_verify: true,
        });
    }
    let warnings = if p.command_batching {
        vec![]
    } else {
        vec![
            "enable command batching (CUDA graphs equivalent) to keep per-kernel overhead <1%"
                .to_string(),
        ]
    };
    Ok(TeeProfileVerdict {
        accepted: true,
        estimated_overhead_band: band.to_string(),
        warnings,
        requires_hardware_verify: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_sync_bounce_buffer_trap() {
        let ok = validate_tee_profile(&TeeServingProfile {
            enabled: true,
            gpu_class: "b200-cc".into(),
            async_staging: true,
            command_batching: true,
            sync_bounce_buffers: false,
            attestation_required: true,
        })
        .unwrap();
        assert!(ok.accepted && ok.warnings.is_empty());

        let trap = validate_tee_profile(&TeeServingProfile {
            enabled: true,
            gpu_class: "h100-cc".into(),
            async_staging: false,
            command_batching: false,
            sync_bounce_buffers: true,
            attestation_required: true,
        })
        .unwrap();
        assert!(!trap.accepted && !trap.warnings.is_empty());
    }
}
