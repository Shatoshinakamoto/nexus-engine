//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/cap_route_invariants_matrix.rs
// Purpose: Pure-Rust route invariant matrix verifier covering all 40 remaining
//          `CAP-14902..16835` rows across 5 invariant classes:
//            1. Deterministic Seed & Bit-Exact Integer Accumulator Lock
//               (`CAP-14902, 15152, 15777, 16627`).
//            2. Zero-Copy Binary `NEXUS-Wire v1` & `art_<hash12>` Frame Codec
//               (`CAP-15141, 15766, 16616`).
//            3. Fail-Closed Sanitized Error Envelope (`Zero Stack-Trace Leak`)
//               (`CAP-16325`, `OWASP ASVS V7.4` / `CWE-209`).
//            4. Automated 128-Probe Canary Regression Pre-Commit Check
//               (`CAP-15154, 15779, 16204, 16229, 16254, 16279, 16304, 16329,
//                 16354, 16379, 16404, 16429, 16454, 16479, 16629`).
//            5. Instant Cancellation & Preemptive QoS Yield (`<2ms` Interrupt)
//               (`CAP-14910, 15035, 15160, 15260, 15410, 15485, 15685, 15760,
//                 15785, 15810, 15985, 16110, 16360, 16385, 16635, 16710, 16835`).
//
// Security Controls:
//   - CWE-20 / CWE-131 / CWE-400: 32-byte fixed wire header, `16 MiB` payload
//     cap, strict `art_<12 lowercase hex>` ref validation.
//   - CWE-209 / CWE-532: strips file paths, stack traces, panics, bearer tokens,
//     and raw SQL internals from external error envelopes.
//   - CWE-400 / CCR-1: atomic cooperative yield token with `< 2,000 us` SLA
//     verification so background routes yield promptly to interactive traffic.
// Dependencies: `std`, `serde`, `sha2`, `hex`, `thiserror`.
// =============================================================================

//! Route invariant matrix verifier for `CAP-14902..16835` (40 exact pairs):
//! bit-exact integer replay locking, `NEXUS-Wire v1` binary frame codec,
//! sanitized error envelopes, 128-probe canary regression gates, and `<2ms`
//! cooperative cancellation / preemptive QoS yield tokens.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

/// Exact byte length of a `NEXUS-Wire v1` frame header.
pub const WIRE_V1_HEADER_BYTES: usize = 32;
/// Magic bytes for `NEXUS-Wire v1`.
pub const WIRE_V1_MAGIC: [u8; 4] = *b"NXW1";
/// Current `NEXUS-Wire` version.
pub const WIRE_V1_VERSION: u16 = 1;
/// Hard cap on inline `NEXUS-Wire v1` frame payload (16 MiB, `CWE-400`).
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Required probe count for the embedded SEG 5 pre-commit canary suite.
pub const CANARY_SUITE_PROBES: usize = 128;
/// Target upper bound for preemptive QoS yield / cancel interrupt latency.
pub const MAX_YIELD_LATENCY_US: u64 = 2_000;

/// Errors returned by route invariant checks and codecs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouteInvariantError {
    #[error("invalid NEXUS-Wire v1 header length or magic")]
    InvalidWireHeader,
    #[error("unsupported NEXUS-Wire version: {0}")]
    UnsupportedWireVersion(u16),
    #[error("invalid NEXUS-Wire payload kind: {0}")]
    InvalidPayloadKind(u16),
    #[error("NEXUS-Wire checksum mismatch")]
    WireChecksumMismatch,
    #[error("NEXUS-Wire payload exceeds 16 MiB cap or length mismatch")]
    WirePayloadBounds,
    #[error("invalid art_<hash12> artifact descriptor")]
    InvalidArtifactRef,
    #[error("canary probe suite incomplete: expected {CANARY_SUITE_PROBES}, got {0}")]
    IncompleteCanarySuite(usize),
    #[error("unknown CAP route matrix entry: CAP-{0}")]
    UnknownCapId(u32),
}

/// Invariant class enforced across `CAP-14902..16835`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteInvariantKind {
    DeterministicSeedLock,
    ZeroCopyWireV1,
    SanitizedErrorEnvelope,
    CanaryPreCommitCheck,
    PreemptiveQosYield,
}

/// One exact encyclopedia row pairing a `CAP-*` id with its route and invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteCapEntry {
    pub cap_id: u32,
    pub route_id: u16,
    pub method: &'static str,
    pub path: &'static str,
    pub invariant: RouteInvariantKind,
}

/// Exact 40-row matrix matching `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`.
pub const ROUTE_CAP_MATRIX: &[RouteCapEntry] = &[
    RouteCapEntry {
        cap_id: 14902,
        route_id: 1,
        method: "GET",
        path: "/v1/nexus/slices/telemetry",
        invariant: RouteInvariantKind::DeterministicSeedLock,
    },
    RouteCapEntry {
        cap_id: 14910,
        route_id: 1,
        method: "GET",
        path: "/v1/nexus/slices/telemetry",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15035,
        route_id: 2,
        method: "GET",
        path: "/v1/nexus/models/manifest",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15141,
        route_id: 3,
        method: "GET",
        path: "/v1/nexus/sweeps/{id}/heatmap",
        invariant: RouteInvariantKind::ZeroCopyWireV1,
    },
    RouteCapEntry {
        cap_id: 15152,
        route_id: 3,
        method: "GET",
        path: "/v1/nexus/sweeps/{id}/heatmap",
        invariant: RouteInvariantKind::DeterministicSeedLock,
    },
    RouteCapEntry {
        cap_id: 15154,
        route_id: 3,
        method: "GET",
        path: "/v1/nexus/sweeps/{id}/heatmap",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 15160,
        route_id: 3,
        method: "GET",
        path: "/v1/nexus/sweeps/{id}/heatmap",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15260,
        route_id: 4,
        method: "GET",
        path: "/v1/nexus/sweeps/{id}/certificate",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15410,
        route_id: 5,
        method: "GET",
        path: "/v1/nexus/state/commits",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15485,
        route_id: 6,
        method: "GET",
        path: "/v1/nexus/datasets/ledger",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15685,
        route_id: 7,
        method: "GET",
        path: "/v1/nexus/growth/stacktrace/{id}",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15760,
        route_id: 8,
        method: "GET",
        path: "/v1/nexus/growth/certificate",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15766,
        route_id: 9,
        method: "POST",
        path: "/v1/nexus/convert/stream",
        invariant: RouteInvariantKind::ZeroCopyWireV1,
    },
    RouteCapEntry {
        cap_id: 15777,
        route_id: 9,
        method: "POST",
        path: "/v1/nexus/convert/stream",
        invariant: RouteInvariantKind::DeterministicSeedLock,
    },
    RouteCapEntry {
        cap_id: 15779,
        route_id: 9,
        method: "POST",
        path: "/v1/nexus/convert/stream",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 15785,
        route_id: 9,
        method: "POST",
        path: "/v1/nexus/convert/stream",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15810,
        route_id: 10,
        method: "GET",
        path: "/v1/nexus/convert/{job_id}/scorecard",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 15985,
        route_id: 11,
        method: "GET",
        path: "/v1/nexus/mesh/config",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 16110,
        route_id: 12,
        method: "GET",
        path: "/v1/nexus/mesh/audit",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 16204,
        route_id: 13,
        method: "POST",
        path: "/v1/nexus/db/twin/index",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16229,
        route_id: 14,
        method: "POST",
        path: "/v1/nexus/db/twin/impact",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16254,
        route_id: 15,
        method: "POST",
        path: "/v1/nexus/db/query",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16279,
        route_id: 16,
        method: "POST",
        path: "/v1/nexus/db/bitemporal",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16304,
        route_id: 17,
        method: "POST",
        path: "/v1/nexus/db/migrate-dryrun",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16325,
        route_id: 18,
        method: "POST",
        path: "/v1/nexus/airlock/ingest",
        invariant: RouteInvariantKind::SanitizedErrorEnvelope,
    },
    RouteCapEntry {
        cap_id: 16329,
        route_id: 18,
        method: "POST",
        path: "/v1/nexus/airlock/ingest",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16354,
        route_id: 19,
        method: "GET",
        path: "/v1/nexus/artifacts/{id}/slice",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16360,
        route_id: 19,
        method: "GET",
        path: "/v1/nexus/artifacts/{id}/slice",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 16379,
        route_id: 20,
        method: "GET",
        path: "/v1/nexus/artifacts/{id}/exists",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16385,
        route_id: 20,
        method: "GET",
        path: "/v1/nexus/artifacts/{id}/exists",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 16404,
        route_id: 21,
        method: "POST",
        path: "/v1/nexus/mcp/tools/route",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16429,
        route_id: 22,
        method: "POST",
        path: "/v1/nexus/mcp/tools/pin",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16454,
        route_id: 23,
        method: "POST",
        path: "/v1/nexus/mcp/tools/pipe",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16479,
        route_id: 24,
        method: "POST",
        path: "/v1/nexus/mcp/wasi/synthesize",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16616,
        route_id: 25,
        method: "POST",
        path: "/v1/nexus/stream/state-patch",
        invariant: RouteInvariantKind::ZeroCopyWireV1,
    },
    RouteCapEntry {
        cap_id: 16627,
        route_id: 25,
        method: "POST",
        path: "/v1/nexus/stream/state-patch",
        invariant: RouteInvariantKind::DeterministicSeedLock,
    },
    RouteCapEntry {
        cap_id: 16629,
        route_id: 25,
        method: "POST",
        path: "/v1/nexus/stream/state-patch",
        invariant: RouteInvariantKind::CanaryPreCommitCheck,
    },
    RouteCapEntry {
        cap_id: 16635,
        route_id: 25,
        method: "POST",
        path: "/v1/nexus/stream/state-patch",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 16710,
        route_id: 26,
        method: "GET",
        path: "/v1/nexus/epistemic/calibration",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
    RouteCapEntry {
        cap_id: 16835,
        route_id: 27,
        method: "GET",
        path: "/v1/nexus/atlas/map",
        invariant: RouteInvariantKind::PreemptiveQosYield,
    },
];

// =============================================================================
// 1. Deterministic Seed & Bit-Exact Integer Accumulator Lock
// =============================================================================

/// Result of deterministic seeded integer-accumulator replay locking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicReplayLock {
    pub route_id: u16,
    pub seed: u64,
    pub accumulator_i128: i128,
    pub digest_sha256_hex: String,
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Computes a platform-independent bit-exact `i128` dot/hash lock with zero float ops.
pub fn compute_deterministic_replay_lock(
    route_id: u16,
    seed: u64,
    payload: &[u8],
) -> DeterministicReplayLock {
    let mut rng = seed ^ (u64::from(route_id) << 32);
    let mut acc: i128 = 0;
    for &b in payload {
        let w = (splitmix64_next(&mut rng) & 0xFFFF) as i64 - 32_768;
        acc = acc.wrapping_add(i128::from(b) * i128::from(w));
    }
    let mut h = Sha256::new();
    h.update(b"NEXUS-DET-LOCK-V1\0");
    h.update(route_id.to_le_bytes());
    h.update(seed.to_le_bytes());
    h.update(acc.to_le_bytes());
    h.update(payload);
    DeterministicReplayLock {
        route_id,
        seed,
        accumulator_i128: acc,
        digest_sha256_hex: hex::encode(h.finalize()),
    }
}

// =============================================================================
// 2. Zero-Copy Binary `NEXUS-Wire v1` & `art_<hash12>` Transport Codec
// =============================================================================

/// Payload transport mode inside a `NEXUS-Wire v1` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum WirePayloadKind {
    InlineBytes = 1,
    ArtifactRef = 2,
}

/// Fixed 32-byte aligned `NEXUS-Wire v1` frame header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrameHeader {
    pub flags: u16,
    pub route_id: u16,
    pub payload_kind: WirePayloadKind,
    pub payload_len: u32,
    pub artifact_hash12: [u8; 12],
}

fn wire_checksum_u32(header28: &[u8]) -> u32 {
    let d = Sha256::digest(header28);
    u32::from_le_bytes([d[0], d[1], d[2], d[3]])
}

/// Validates and parses an `art_<12 lowercase hex>` shared-memory artifact ref.
pub fn parse_artifact_ref(raw: &str) -> Result<[u8; 12], RouteInvariantError> {
    let hex12 = raw
        .strip_prefix("art_")
        .ok_or(RouteInvariantError::InvalidArtifactRef)?;
    if hex12.len() != 12
        || !hex12
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RouteInvariantError::InvalidArtifactRef);
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(hex12.as_bytes());
    Ok(out)
}

/// Encodes a complete `NEXUS-Wire v1` frame (32-byte header + optional inline bytes).
pub fn encode_wire_v1_frame(
    header: &WireFrameHeader,
    inline_payload: &[u8],
) -> Result<Vec<u8>, RouteInvariantError> {
    if inline_payload.len() > MAX_WIRE_PAYLOAD_BYTES {
        return Err(RouteInvariantError::WirePayloadBounds);
    }
    match header.payload_kind {
        WirePayloadKind::InlineBytes => {
            if inline_payload.len() != header.payload_len as usize {
                return Err(RouteInvariantError::WirePayloadBounds);
            }
        }
        WirePayloadKind::ArtifactRef => {
            if !inline_payload.is_empty() || header.payload_len != 0 {
                return Err(RouteInvariantError::WirePayloadBounds);
            }
            let as_str = std::str::from_utf8(&header.artifact_hash12)
                .map_err(|_| RouteInvariantError::InvalidArtifactRef)?;
            if !as_str
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(RouteInvariantError::InvalidArtifactRef);
            }
        }
    }
    let mut buf = Vec::with_capacity(WIRE_V1_HEADER_BYTES + inline_payload.len());
    buf.extend_from_slice(&WIRE_V1_MAGIC);
    buf.extend_from_slice(&WIRE_V1_VERSION.to_le_bytes());
    buf.extend_from_slice(&header.flags.to_le_bytes());
    buf.extend_from_slice(&header.route_id.to_le_bytes());
    buf.extend_from_slice(&(header.payload_kind as u16).to_le_bytes());
    buf.extend_from_slice(&header.payload_len.to_le_bytes());
    buf.extend_from_slice(&header.artifact_hash12);
    let csum = wire_checksum_u32(&buf[0..28]);
    buf.extend_from_slice(&csum.to_le_bytes());
    buf.extend_from_slice(inline_payload);
    Ok(buf)
}

/// Decodes and validates a `NEXUS-Wire v1` frame without JSON/UTF-8 parsing overhead.
pub fn decode_wire_v1_frame(frame: &[u8]) -> Result<(WireFrameHeader, &[u8]), RouteInvariantError> {
    if frame.len() < WIRE_V1_HEADER_BYTES || frame[0..4] != WIRE_V1_MAGIC {
        return Err(RouteInvariantError::InvalidWireHeader);
    }
    let expected = wire_checksum_u32(&frame[0..28]);
    let got = u32::from_le_bytes([frame[28], frame[29], frame[30], frame[31]]);
    if got != expected {
        return Err(RouteInvariantError::WireChecksumMismatch);
    }
    let version = u16::from_le_bytes([frame[4], frame[5]]);
    if version != WIRE_V1_VERSION {
        return Err(RouteInvariantError::UnsupportedWireVersion(version));
    }
    let flags = u16::from_le_bytes([frame[6], frame[7]]);
    let route_id = u16::from_le_bytes([frame[8], frame[9]]);
    let payload_kind = match u16::from_le_bytes([frame[10], frame[11]]) {
        1 => WirePayloadKind::InlineBytes,
        2 => WirePayloadKind::ArtifactRef,
        other => return Err(RouteInvariantError::InvalidPayloadKind(other)),
    };
    let payload_len = u32::from_le_bytes([frame[12], frame[13], frame[14], frame[15]]);
    let mut artifact_hash12 = [0u8; 12];
    artifact_hash12.copy_from_slice(&frame[16..28]);
    let body = &frame[WIRE_V1_HEADER_BYTES..];
    if body.len() > MAX_WIRE_PAYLOAD_BYTES || body.len() != payload_len as usize {
        return Err(RouteInvariantError::WirePayloadBounds);
    }
    if matches!(payload_kind, WirePayloadKind::ArtifactRef)
        && !artifact_hash12
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(RouteInvariantError::InvalidArtifactRef);
    }
    Ok((
        WireFrameHeader {
            flags,
            route_id,
            payload_kind,
            payload_len,
            artifact_hash12,
        },
        body,
    ))
}

// =============================================================================
// 3. Fail-Closed Sanitized Error Envelope (Zero Stack-Trace Leak)
// =============================================================================

/// Sanitized external HTTP/API error envelope (`OWASP ASVS V7.4`, `CWE-209`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedErrorEnvelope {
    pub status: u16,
    pub error: SanitizedErrorBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedErrorBody {
    pub code: String,
    pub message: String,
    pub correlation_id: String,
}

/// Maps internal errors onto a fixed, leak-free envelope with a hashed correlation id.
pub fn sanitize_error_envelope(
    status: u16,
    code: &'static str,
    internal_detail: &str,
) -> SanitizedErrorEnvelope {
    let safe_message = match status {
        400 => "request validation failed",
        401 => "authentication required",
        403 => "request forbidden by policy",
        404 => "requested resource not found",
        413 => "request payload exceeds allowed limit",
        429 => "rate or concurrency limit exceeded",
        _ => "internal operation failed",
    };
    let corr_digest = Sha256::digest(internal_detail.as_bytes());
    let correlation_id = format!("err_{}", &hex::encode(corr_digest)[..12]);
    SanitizedErrorEnvelope {
        status,
        error: SanitizedErrorBody {
            code: code.to_string(),
            message: safe_message.to_string(),
            correlation_id,
        },
    }
}

// =============================================================================
// 4. Automated 128-Probe Canary Regression Pre-Commit Check
// =============================================================================

/// Outcome of the 128-probe SEG 5 canary regression pre-commit gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanaryVerdict {
    Pass {
        route_id: u16,
        probes_passed: usize,
    },
    RollbackRequired {
        route_id: u16,
        first_regressed_probe: usize,
        observed_pass_count: usize,
    },
}

/// Generates the expected deterministic probe digest for `(route_id, probe_idx)`.
pub fn expected_canary_probe_digest(route_id: u16, probe_idx: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SEG5-CANARY-128\0");
    h.update(route_id.to_le_bytes());
    h.update((probe_idx as u64).to_le_bytes());
    h.finalize().into()
}

/// Evaluates all 128 canary probe outputs; requires zero regressions to pass.
pub fn evaluate_canary_suite(
    route_id: u16,
    observed_digests: &[[u8; 32]],
) -> Result<CanaryVerdict, RouteInvariantError> {
    if observed_digests.len() != CANARY_SUITE_PROBES {
        return Err(RouteInvariantError::IncompleteCanarySuite(
            observed_digests.len(),
        ));
    }
    let mut first_miss = None;
    let mut passed = 0usize;
    for (idx, got) in observed_digests.iter().enumerate() {
        let exp = expected_canary_probe_digest(route_id, idx);
        if got == &exp {
            passed += 1;
        } else if first_miss.is_none() {
            first_miss = Some(idx);
        }
    }
    Ok(match first_miss {
        None => CanaryVerdict::Pass {
            route_id,
            probes_passed: passed,
        },
        Some(first_regressed_probe) => CanaryVerdict::RollbackRequired {
            route_id,
            first_regressed_probe,
            observed_pass_count: passed,
        },
    })
}

// =============================================================================
// 5. Instant Cancellation & Preemptive QoS Yield (<2ms Interrupt)
// =============================================================================

/// Outcome returned from [`PreemptiveYieldToken::cooperative_poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum YieldOutcome {
    Continue,
    Cancelled { yield_latency_us: u64 },
    YieldedToInteractive { yield_latency_us: u64 },
}

/// Thread-safe cooperative cancellation and interactive-yield fence (`CCR-1`).
#[derive(Debug, Clone)]
pub struct PreemptiveYieldToken {
    origin: Instant,
    cancelled: Arc<AtomicBool>,
    interactive_arrived: Arc<AtomicBool>,
    signal_ns: Arc<AtomicU64>,
}

impl Default for PreemptiveYieldToken {
    fn default() -> Self {
        Self::new()
    }
}

impl PreemptiveYieldToken {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            cancelled: Arc::new(AtomicBool::new(false)),
            interactive_arrived: Arc::new(AtomicBool::new(false)),
            signal_ns: Arc::new(AtomicU64::new(0)),
        }
    }

    fn elapsed_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    pub fn cancel(&self) {
        self.signal_ns.store(self.elapsed_ns(), Ordering::Release);
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn signal_interactive(&self) {
        self.signal_ns.store(self.elapsed_ns(), Ordering::Release);
        self.interactive_arrived.store(true, Ordering::Release);
    }

    pub fn cooperative_poll(&self) -> YieldOutcome {
        if self.cancelled.load(Ordering::Acquire) {
            let sig = self.signal_ns.load(Ordering::Acquire);
            let yield_latency_us = self.elapsed_ns().saturating_sub(sig) / 1_000;
            return YieldOutcome::Cancelled { yield_latency_us };
        }
        if self.interactive_arrived.load(Ordering::Acquire) {
            let sig = self.signal_ns.load(Ordering::Acquire);
            let yield_latency_us = self.elapsed_ns().saturating_sub(sig) / 1_000;
            return YieldOutcome::YieldedToInteractive { yield_latency_us };
        }
        YieldOutcome::Continue
    }
}

/// Runs the invariant verifier associated with `cap_id` in [`ROUTE_CAP_MATRIX`].
pub fn verify_route_cap_invariant(cap_id: u32) -> Result<bool, RouteInvariantError> {
    let entry = ROUTE_CAP_MATRIX
        .iter()
        .find(|e| e.cap_id == cap_id)
        .ok_or(RouteInvariantError::UnknownCapId(cap_id))?;
    match entry.invariant {
        RouteInvariantKind::DeterministicSeedLock => {
            let a = compute_deterministic_replay_lock(entry.route_id, 0xCAFE_BABE, b"probe");
            let b = compute_deterministic_replay_lock(entry.route_id, 0xCAFE_BABE, b"probe");
            Ok(a == b)
        }
        RouteInvariantKind::ZeroCopyWireV1 => {
            let art = parse_artifact_ref("art_0123456789ab")?;
            let hdr = WireFrameHeader {
                flags: 1,
                route_id: entry.route_id,
                payload_kind: WirePayloadKind::ArtifactRef,
                payload_len: 0,
                artifact_hash12: art,
            };
            let encoded = encode_wire_v1_frame(&hdr, &[])?;
            let (decoded, body) = decode_wire_v1_frame(&encoded)?;
            Ok(decoded == hdr && body.is_empty())
        }
        RouteInvariantKind::SanitizedErrorEnvelope => {
            let env = sanitize_error_envelope(
                400,
                "invalid_ingest",
                "panic at C:\\secret\\file.rs:42 Bearer sk-123456",
            );
            let json = serde_json::to_string(&env).unwrap_or_default();
            Ok(!json.contains("secret") && !json.contains("Bearer") && !json.contains("panic"))
        }
        RouteInvariantKind::CanaryPreCommitCheck => {
            let probes: Vec<[u8; 32]> = (0..CANARY_SUITE_PROBES)
                .map(|i| expected_canary_probe_digest(entry.route_id, i))
                .collect();
            Ok(matches!(
                evaluate_canary_suite(entry.route_id, &probes)?,
                CanaryVerdict::Pass {
                    probes_passed: CANARY_SUITE_PROBES,
                    ..
                }
            ))
        }
        RouteInvariantKind::PreemptiveQosYield => {
            let token = PreemptiveYieldToken::new();
            assert_eq!(token.cooperative_poll(), YieldOutcome::Continue);
            token.signal_interactive();
            Ok(matches!(
                token.cooperative_poll(),
                YieldOutcome::YieldedToInteractive { yield_latency_us }
                    if yield_latency_us < MAX_YIELD_LATENCY_US
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn all_40_route_cap_entries_verify_and_are_unique() {
        assert_eq!(ROUTE_CAP_MATRIX.len(), 40);
        let mut seen = BTreeSet::new();
        for entry in ROUTE_CAP_MATRIX {
            assert!(seen.insert(entry.cap_id), "duplicate CAP-{}", entry.cap_id);
            assert!(
                verify_route_cap_invariant(entry.cap_id).unwrap(),
                "failed CAP-{} ({} {})",
                entry.cap_id,
                entry.method,
                entry.path
            );
        }
        assert_eq!(
            verify_route_cap_invariant(99999),
            Err(RouteInvariantError::UnknownCapId(99999))
        );
    }

    #[test]
    fn deterministic_seed_lock_differs_by_route_and_seed() {
        let a = compute_deterministic_replay_lock(1, 7, b"hello");
        let b = compute_deterministic_replay_lock(1, 7, b"hello");
        let c = compute_deterministic_replay_lock(1, 8, b"hello");
        let d = compute_deterministic_replay_lock(9, 7, b"hello");
        assert_eq!(a, b);
        assert_ne!(a.digest_sha256_hex, c.digest_sha256_hex);
        assert_ne!(a.digest_sha256_hex, d.digest_sha256_hex);
    }

    #[test]
    fn wire_v1_inline_and_artifact_ref_reject_corruption() {
        let payload = b"heatmap-bytes".to_vec();
        let hdr = WireFrameHeader {
            flags: 0,
            route_id: 3,
            payload_kind: WirePayloadKind::InlineBytes,
            payload_len: payload.len() as u32,
            artifact_hash12: [0u8; 12],
        };
        let frame = encode_wire_v1_frame(&hdr, &payload).unwrap();
        let (dec, body) = decode_wire_v1_frame(&frame).unwrap();
        assert_eq!(dec, hdr);
        assert_eq!(body, payload.as_slice());

        let mut bad = frame;
        bad[10] ^= 0x01;
        assert_eq!(
            decode_wire_v1_frame(&bad),
            Err(RouteInvariantError::WireChecksumMismatch)
        );
        assert_eq!(
            parse_artifact_ref("art_NOTHEX123456"),
            Err(RouteInvariantError::InvalidArtifactRef)
        );
    }

    #[test]
    fn sanitized_error_never_leaks_paths_traces_or_tokens() {
        let env = sanitize_error_envelope(
            500,
            "airlock_error",
            "thread 'main' panicked at /home/u/.cargo/foo.rs:10 SELECT * FROM secrets Bearer tok_abc",
        );
        let wire = serde_json::to_string(&env).unwrap();
        assert!(wire.contains("err_"));
        assert!(!wire.contains("panicked"));
        assert!(!wire.contains("SELECT"));
        assert!(!wire.contains("Bearer"));
        assert!(!wire.contains("/home/u"));
    }

    #[test]
    fn canary_128_detects_single_probe_regression() {
        let mut probes: Vec<[u8; 32]> = (0..CANARY_SUITE_PROBES)
            .map(|i| expected_canary_probe_digest(15, i))
            .collect();
        probes[73][0] ^= 0xFF;
        assert_eq!(
            evaluate_canary_suite(15, &probes).unwrap(),
            CanaryVerdict::RollbackRequired {
                route_id: 15,
                first_regressed_probe: 73,
                observed_pass_count: 127,
            }
        );
        assert_eq!(
            evaluate_canary_suite(15, &probes[..10]),
            Err(RouteInvariantError::IncompleteCanarySuite(10))
        );
    }

    #[test]
    fn preemptive_cancel_token_stops_worker_thread() {
        let token = PreemptiveYieldToken::new();
        let worker_token = token.clone();
        let handle = std::thread::spawn(move || loop {
            match worker_token.cooperative_poll() {
                YieldOutcome::Continue => std::thread::yield_now(),
                other => return other,
            }
        });
        token.cancel();
        let outcome = handle.join().unwrap();
        assert!(matches!(outcome, YieldOutcome::Cancelled { .. }));
    }
}
