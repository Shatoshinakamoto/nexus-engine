// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/nxu.rs
// Purpose: The `.nxu` NEXUS update format (roadmap NT-01, design
//          docs/architecture/network-training-design.md section 5): a signed,
//          data-only LoRA delta for one exact base model, plus its fail-closed
//          verifier. Passive training writes these files; network mode will
//          only ever move these files between peers. Nothing here touches the
//          network.
// Inputs:  For signing: adapter tensors (`<target>.lora_A.weight` /
//          `<target>.lora_B.weight`), a description of the base, and this
//          installation's update-signing key. For verifying: the bytes of a
//          `.nxu` file (UNTRUSTED: may come from any peer) and a view of a
//          base model the caller trusts.
// Outputs: `.nxu` bytes; or a `VerifiedUpdate`, or a `Refusal` with a fixed,
//          machine-readable reason code.
// Trust boundary: every byte of a `.nxu` file is attacker-controlled until the
//          verifier returns `Ok`. Even then it only means "well-formed, for this
//          base, inside the bounds, signed by that key"; whether the update is
//          GOOD is decided later by the aggregator and the held-out gate.
// Layout: a standard safetensors file whose header is canonical JSON and whose
//          `__metadata__` has exactly one key, `nxu`, holding the canonical-JSON
//          manifest. Tensors are laid out contiguously in sorted-name order.
// Security controls:
//   - CWE-502 / CWE-94: safetensors only (a JSON header and raw numbers);
//     nothing is deserialised into code, no converter, template, tokenizer or
//     shell is ever involved, and no field can name a file, URL or command.
//   - CWE-345 / CWE-347 / NIST SI-7: Ed25519 (`ring`, via `media_signing`)
//     over a domain-separated canonical manifest (`NEXUS-NXU-V1\n`); the
//     manifest binds the SHA-256 of the tensor table and data
//     (`NXU-BODY-V1\n`), so no byte of the file can change unnoticed.
//   - CWE-20 / CWE-1286 / NIST SI-10: header and manifest must be byte-equal to
//     their canonical re-encoding (sorted keys, no whitespace, integers only),
//     which also rejects duplicate keys and alternative encodings; exact field
//     sets; every value range-checked; tensor names allow-listed (attention and
//     MLP projections only; never embeddings, norms, output head).
//   - CWE-294: `issued_at` / `expires_at` with a 30-day maximum life and 5 min
//     skew.
//   - CWE-400 / CWE-770 / CWE-190: size caps checked BEFORE parsing; checked
//     arithmetic on every offset and size; contiguous, non-overlapping tensor
//     data with no trailing bytes.
//   - Model integrity (poisoning bound): every value finite and bounded; the
//     effective delta `(alpha/r)·B·A` must stay under `max_rel_norm` of the
//     base tensor's Frobenius norm (computed exactly with r×r Gram matrices).
//   - CWE-209 / CWE-532: refusals are fixed codes; no paths or values in them.
// Dependencies: `serde_json` (parse only; the canonical writer is here),
//          `sha2`, `hex`, `ring` through `media_signing` (all already pinned in
//          the workspace; no new crate), `native_io` (dtype codecs, base reader).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::media_signing::SigningKey;
use crate::native_io::{decode, Dt, StSource};

/// Domain-separation prefix of the signed manifest bytes (format v1, Ed25519 only).
pub const SIG_PREFIX: &[u8] = b"NEXUS-NXU-V1\n";
/// Domain-separation prefix of the signed manifest bytes in format v2 (hybrid Ed25519 + ML-DSA-65, NTI-91). A
/// different prefix per version means a v2 signature can never be replayed as a v1 file with the post-quantum
/// fields stripped (downgrade protection, CWE-757).
pub const SIG_PREFIX_V2: &[u8] = b"NEXUS-NXU-V2\n";
/// Domain-separation prefix of the body digest.
pub const BODY_PREFIX: &[u8] = b"NXU-BODY-V1\n";
/// Largest accepted safetensors header (bytes). Sized so an update with `MAX_TARGETS` targets under long names fits
/// (each target costs a manifest entry and two tensor-table entries, about 350 bytes for DeepSeek-V3 names): the
/// 64 KiB cap used before 2026-12-06 refused every full-roles DeepSeek-V3 671B adapter (488 targets, about 130 KB of
/// header; NT-14 PC run). Still small and checked before the header is parsed (CWE-400, CWE-770).
pub const MAX_HEADER_BYTES: u64 = 512 * 1024;
/// Default largest `.nxu` file (bytes).
pub const DEFAULT_MAX_UPDATE_BYTES: u64 = 256 * 1024 * 1024;
/// Largest LoRA rank of an update nobody chose by hand (training jobs, network mode): the default of
/// [`VerifyPolicy::max_rank`].
pub const MAX_RANK: u64 = 64;
/// Most target tensors in one update.
pub const MAX_TARGETS: usize = 1024;
/// Longest validity window (seconds).
pub const MAX_LIFETIME_S: i64 = 30 * 86_400;
/// Accepted clock skew (seconds).
pub const CLOCK_SKEW_S: i64 = 300;
/// Default cap of `||(alpha/r)·B·A||_F / ||W||_F`.
pub const DEFAULT_MAX_REL_NORM: f64 = 0.05;
/// Largest absolute value of any element of `A` or `B`.
pub const MAX_ABS_VALUE: f32 = 1.0e4;
/// Deepest JSON nesting accepted by the canonical writer (CWE-674).
const MAX_DEPTH: usize = 8;
/// Longest tensor name.
const MAX_NAME_LEN: usize = 200;
/// Name of the key file and its folder below the key directory.
pub const KEY_DIR: &str = "update-signing";
pub const KEY_FILE: &str = "ed25519.pk8";
/// Environment variable that overrides the key file location.
pub const ENV_KEY_FILE: &str = "NEXUS_UPDATE_KEY";

/// Why a `.nxu` file was refused. The code (`code()`) is stable and is what
/// routes, the CLI and the future network `verdict` message carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    TooLarge,
    HeaderTooLarge,
    Malformed,
    NotCanonical,
    ManifestMissing,
    ManifestInvalid,
    UnsupportedVersion,
    BadSignature,
    NotYetValid,
    Expired,
    PeerBanned,
    PeerNotTrusted,
    BodyHashMismatch,
    WrongBase,
    TargetNotAllowed,
    TensorSetMismatch,
    ShapeMismatch,
    DtypeNotAllowed,
    NonFinite,
    ValueTooLarge,
    NormTooLarge,
    BaseUnreadable,
    /// The policy requires differential privacy and the update does not
    /// claim it, or claims a larger epsilon than allowed (NT-06).
    DpRequired,
    /// The policy requires a post-quantum (ML-DSA-65) signature and the file is format v1 (NTI-91).
    PqRequired,
}

impl Refusal {
    /// Stable snake_case reason code.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::TooLarge => "too_large",
            Refusal::HeaderTooLarge => "header_too_large",
            Refusal::Malformed => "malformed",
            Refusal::NotCanonical => "not_canonical",
            Refusal::ManifestMissing => "manifest_missing",
            Refusal::ManifestInvalid => "manifest_invalid",
            Refusal::UnsupportedVersion => "unsupported_version",
            Refusal::BadSignature => "bad_signature",
            Refusal::NotYetValid => "not_yet_valid",
            Refusal::Expired => "expired",
            Refusal::PeerBanned => "peer_banned",
            Refusal::PeerNotTrusted => "peer_not_trusted",
            Refusal::BodyHashMismatch => "body_hash_mismatch",
            Refusal::WrongBase => "wrong_base",
            Refusal::TargetNotAllowed => "target_not_allowed",
            Refusal::TensorSetMismatch => "tensor_set_mismatch",
            Refusal::ShapeMismatch => "shape_mismatch",
            Refusal::DtypeNotAllowed => "dtype_not_allowed",
            Refusal::NonFinite => "non_finite",
            Refusal::ValueTooLarge => "value_too_large",
            Refusal::NormTooLarge => "norm_too_large",
            Refusal::BaseUnreadable => "base_unreadable",
            Refusal::DpRequired => "dp_required",
            Refusal::PqRequired => "pq_required",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "update refused: {}", self.code())
    }
}

// -----------------------------------------------------------------------------
// Canonical JSON
// -----------------------------------------------------------------------------

/// Canonical JSON: object keys sorted by UTF-8 byte order, no whitespace,
/// integers only (the same rules as P2P-AI `decentralized/protocol/src/canonical.ts`).
///
/// # Errors
/// `NotCanonical` for a float, a number outside i64/u64, or nesting deeper
/// than 8. SECURITY: floats are refused because their text form differs
/// between languages (CWE-1286), so signer and verifier always see identical bytes.
pub fn canonical(v: &Value) -> Result<String, Refusal> {
    let mut out = String::new();
    write_canonical(v, 0, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, depth: usize, out: &mut String) -> Result<(), Refusal> {
    if depth > MAX_DEPTH {
        return Err(Refusal::NotCanonical);
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            // SECURITY: integers only (CWE-1286).
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(Refusal::NotCanonical);
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).map_err(|_| Refusal::NotCanonical)?)
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            // Sort explicitly: never rely on serde_json's map type, whose order
            // changes with the `preserve_order` feature anywhere in the build.
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|_| Refusal::NotCanonical)?);
                out.push(':');
                write_canonical(&m[*k], depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Parses `text` and requires it to be byte-equal to its canonical form.
/// SECURITY: this one check rejects whitespace tricks, duplicate keys (the
/// parser keeps one, so the re-encoding is shorter), floats and alternative
/// number or string spellings (CWE-20, CWE-436).
fn parse_canonical(text: &str) -> Result<Value, Refusal> {
    let v: Value = serde_json::from_str(text).map_err(|_| Refusal::Malformed)?;
    if canonical(&v)? != text {
        return Err(Refusal::NotCanonical);
    }
    Ok(v)
}

// -----------------------------------------------------------------------------
// Manifest
// -----------------------------------------------------------------------------

/// The base model an update applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseRef {
    /// SHA-256 (lowercase hex) of the base model file.
    pub sha256: String,
    /// Family id (`[a-z0-9._-]`, 1-32 characters), e.g. `llama`, `qwen2`, `mlp`.
    pub arch: String,
    /// Parameter count of the base.
    pub params: u64,
}

/// Training claims. Shown to people and used as hints only; never trusted
/// for a security decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub rows: u64,
    pub steps: u64,
    /// Differential-privacy epsilon × 1000, or `null` when trained without DP.
    pub dp_epsilon_milli: Option<u64>,
    /// Per-example clip norm × 1000 (0 when not clipped).
    pub clip_norm_milli: u64,
}

/// The signed manifest (design section 5.2). Field set is exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub v: u64,
    pub kind: String,
    pub base: BaseRef,
    pub targets: Vec<String>,
    pub rank: u64,
    pub alpha_milli: u64,
    pub parent: Option<String>,
    pub body_sha256: String,
    pub stats: Stats,
    /// Signer's Ed25519 public key, 64 lowercase hex.
    pub peer: String,
    pub issued_at: i64,
    pub expires_at: i64,
    /// Ed25519 signature, 128 lowercase hex.
    pub sig: String,
    /// v2 only (NTI-91): post-quantum algorithm, always `ml-dsa-65`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    /// v2 only: signer's ML-DSA-65 public key, 3,904 lowercase hex. Covered by BOTH signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_peer: Option<String>,
    /// v2 only: ML-DSA-65 signature, 6,618 lowercase hex, over the same bytes as `sig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig: Option<String>,
}

/// Extra manifest keys of format v2 (hybrid signatures, NTI-91).
const MANIFEST_KEYS_V2_EXTRA: [&str; 3] = ["pq_alg", "pq_peer", "pq_sig"];

const MANIFEST_KEYS: [&str; 13] = [
    "alpha_milli",
    "base",
    "body_sha256",
    "expires_at",
    "issued_at",
    "kind",
    "parent",
    "peer",
    "rank",
    "sig",
    "stats",
    "targets",
    "v",
];
const BASE_KEYS: [&str; 3] = ["arch", "params", "sha256"];
const STATS_KEYS: [&str; 4] = ["clip_norm_milli", "dp_epsilon_milli", "rows", "steps"];

fn exact_keys(v: &Value, keys: &[&str]) -> bool {
    match v.as_object() {
        Some(m) => m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)),
        None => false,
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_arch(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        })
}

/// A tensor name: `[A-Za-z0-9._-]`, at most 200 characters, no empty segment.
/// SECURITY: names are never used as paths, but they are shown in the UI and
/// logs, so they are kept to a plain character set (CWE-117, CWE-20).
fn is_plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME_LEN
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Projection names an update may target. Everything else (embeddings,
/// norms, output head, router gates, biases) is refused.
const ALLOWED_PROJECTIONS: [&str; 23] = [
    // Hugging Face / safetensors LLM names
    "q_proj",
    "k_proj",
    "v_proj",
    "o_proj",
    "gate_proj",
    "up_proj",
    "down_proj",
    // DeepSeek-V2/V3/R1 multi-head latent attention (roadmap NT-14)
    "q_a_proj",
    "q_b_proj",
    "kv_a_proj_with_mqa",
    "kv_b_proj",
    // GGUF names
    "attn_q",
    "attn_k",
    "attn_v",
    "attn_output",
    "ffn_gate",
    "ffn_up",
    "ffn_down",
    // GGUF names of the DeepSeek MLA projections (llama.cpp)
    "attn_q_a",
    "attn_q_b",
    "attn_kv_a_mqa",
    "attn_kv_b",
    // Small native MLP (`train_native.rs`); `fc2` is listed below
    "fc1",
];

/// True when `name` is a weight an update may change (design section 5.2).
///
/// SECURITY: allow-list, not deny-list (CWE-184): only attention and MLP
/// projection weights; anything mentioning embeddings, norms or the output
/// head is refused even if its last segment would match.
pub fn is_allowed_target(name: &str) -> bool {
    if !is_plain_name(name) {
        return false;
    }
    let Some(stem) = name.strip_suffix(".weight") else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    for bad in [
        "embed",
        "norm",
        "lm_head",
        "output.weight",
        "token",
        "router",
        "lora_",
    ] {
        if lower.contains(bad) && !(bad == "output.weight" && stem.ends_with("attn_output")) {
            return false;
        }
    }
    let last = stem.rsplit('.').next().unwrap_or("");
    ALLOWED_PROJECTIONS.contains(&last) || last == "fc2"
}

fn lora_names(target: &str) -> Option<(String, String)> {
    let stem = target.strip_suffix(".weight")?;
    Some((
        format!("{stem}.lora_A.weight"),
        format!("{stem}.lora_B.weight"),
    ))
}

/// Checks every manifest field's range (design section 5.2). `max_rank` is the largest LoRA rank to accept
/// ([`VerifyPolicy::max_rank`]).
fn check_manifest(m: &Manifest, max_rank: u64) -> Result<(), Refusal> {
    // SECURITY (NTI-91): v1 = Ed25519 only, v2 = hybrid Ed25519 + ML-DSA-65; anything else is refused. The
    // post-quantum fields must be absent in v1 and exactly shaped in v2 (CWE-20).
    match m.v {
        1 => {
            if m.pq_alg.is_some() || m.pq_peer.is_some() || m.pq_sig.is_some() {
                return Err(Refusal::ManifestInvalid);
            }
        }
        2 => {
            let ok = m.pq_alg.as_deref() == Some(crate::pq_signing::ALG)
                && m.pq_peer
                    .as_deref()
                    .is_some_and(crate::pq_signing::is_public_key_hex)
                && m.pq_sig
                    .as_deref()
                    .is_some_and(crate::pq_signing::is_signature_hex);
            if !ok {
                return Err(Refusal::ManifestInvalid);
            }
        }
        _ => return Err(Refusal::UnsupportedVersion),
    }
    let ok = m.kind == "lora_delta"
        && is_hex(&m.base.sha256, 64)
        && is_arch(&m.base.arch)
        && (1..=10_000_000_000_000).contains(&m.base.params)
        && !m.targets.is_empty()
        && m.targets.len() <= MAX_TARGETS
        && m.targets
            .windows(2)
            .all(|w| w[0].as_bytes() < w[1].as_bytes())
        && (1..=max_rank).contains(&m.rank)
        && (1..=1_000_000).contains(&m.alpha_milli)
        && m.parent.as_deref().is_none_or(|p| is_hex(p, 64))
        && is_hex(&m.body_sha256, 64)
        && m.stats.rows <= 1_000_000_000_000
        && m.stats.steps <= 1_000_000_000_000
        && m.stats.dp_epsilon_milli.is_none_or(|e| e <= 1_000_000_000)
        && m.stats.clip_norm_milli <= 1_000_000_000
        && is_hex(&m.peer, 64)
        && is_hex(&m.sig, 128)
        && m.issued_at > 0
        && m.expires_at > m.issued_at
        && m.expires_at - m.issued_at <= MAX_LIFETIME_S;
    if !ok {
        return Err(Refusal::ManifestInvalid);
    }
    if !m.targets.iter().all(|t| is_allowed_target(t)) {
        return Err(Refusal::TargetNotAllowed);
    }
    Ok(())
}

/// The exact bytes the signatures cover: the version's prefix + canonical manifest without `sig` (and, in v2,
/// without `pq_sig`). In v2 both the Ed25519 and the ML-DSA-65 signature cover these same bytes, which include
/// `peer`, `pq_alg` and `pq_peer`, so each signature binds the other key (no key substitution).
fn signed_bytes(manifest_value: &Value) -> Result<Vec<u8>, Refusal> {
    let mut v = manifest_value.clone();
    let prefix = match v.get("v").and_then(Value::as_u64) {
        Some(1) => SIG_PREFIX,
        Some(2) => SIG_PREFIX_V2,
        _ => return Err(Refusal::UnsupportedVersion),
    };
    let obj = v.as_object_mut().ok_or(Refusal::ManifestInvalid)?;
    obj.remove("sig");
    obj.remove("pq_sig");
    let mut out = prefix.to_vec();
    out.extend_from_slice(canonical(&v)?.as_bytes());
    Ok(out)
}

/// Key id of a public key: first 16 hex characters of its SHA-256 (the same
/// rule as `media_signing`).
pub fn key_id(public_hex: &str) -> String {
    let raw = hex::decode(public_hex).unwrap_or_default();
    hex::encode(Sha256::digest(raw))[..16].to_string()
}

// -----------------------------------------------------------------------------
// Container (safetensors) structure
// -----------------------------------------------------------------------------

/// One tensor as read from a `.nxu` file.
#[derive(Debug, Clone)]
pub struct NxuTensor {
    pub dtype: Dt,
    pub shape: Vec<usize>,
    /// Byte range in the data section.
    pub start: usize,
    pub end: usize,
}

/// A `.nxu` file that passed the base-independent checks (steps 1-5 and the
/// peer policy): structure, canonical form, manifest ranges, signature,
/// validity window and body hash.
#[derive(Debug, Clone)]
pub struct ParsedUpdate {
    pub manifest: Manifest,
    /// SHA-256 of the whole file: the update's content address.
    pub update_id: String,
    /// Signer's key id.
    pub key_id: String,
    /// v2 only: key id of the signer's ML-DSA-65 key (NTI-91).
    pub pq_key_id: Option<String>,
    pub tensors: BTreeMap<String, NxuTensor>,
    data_offset: usize,
}

impl ParsedUpdate {
    /// The numbers of tensor `name`, decoded; `bytes` must be the file this was parsed from.
    ///
    /// `None` for an unknown name, or when `bytes` is another file (the range is checked again, CWE-125).
    pub fn tensor_f32(&self, bytes: &[u8], name: &str) -> Option<Vec<f32>> {
        let t = self.tensors.get(name)?;
        let raw = bytes.get(self.data_offset..)?.get(t.start..t.end)?;
        Some(decode(t.dtype, raw))
    }

    /// SHA-256 (64 lowercase hex) of the signer's ML-DSA-65 public key, `None` for a v1 file. This is the form that
    /// [`VerifyPolicy::trusted_pq_keys`] compares, so a person can copy it from the output into the setting.
    pub fn pq_key_sha256(&self) -> Option<String> {
        let raw = hex::decode(self.manifest.pq_peer.as_deref()?).ok()?;
        Some(sha256_hex(&raw))
    }
}

/// Checks that depend on the node's own rules, not the file.
#[derive(Debug, Clone)]
pub struct VerifyPolicy {
    pub max_update_bytes: u64,
    pub max_rel_norm: f64,
    /// Largest accepted LoRA rank. [`MAX_RANK`] everywhere, except for a community adapter a person chose
    /// (`adapter_generations::MAX_HUB_RANK`). It bounds the r x r work and memory per target (CWE-400).
    pub max_rank: u64,
    /// Public keys (64 hex) whose updates are refused.
    pub banned_peers: BTreeSet<String>,
    /// When set, only these public keys are accepted ("trusted peers only").
    pub trusted_peers: Option<BTreeSet<String>>,
    /// When set, only updates whose signed manifest claims DP training with
    /// an epsilon at most this value are accepted (`require_dp`, NT-06). The
    /// claim is the signer's: it filters honest peers' non-private updates,
    /// it cannot prove a malicious peer trained privately.
    pub max_dp_epsilon: Option<f64>,
    /// NTI-91: refuse files without a valid post-quantum (ML-DSA-65) signature, i.e. format v1
    /// (`pq_required`). [`VerifyPolicy::at`] takes it from `NEXUS_REQUIRE_PQ`, like every other signed format; it is
    /// off while that is not set, so every existing v1 file keeps verifying. A caller may only add to it (`|=`).
    pub require_pq: bool,
    /// NTI-91: when set, only v2 files whose ML-DSA-65 public key has one of these SHA-256 digests (64 hex) are
    /// accepted (`peer_not_trusted`); implies `require_pq`. Pinning the post-quantum key as well as the Ed25519
    /// key is what keeps a trusted-peers list safe once Ed25519 can be forged.
    pub trusted_pq_keys: Option<BTreeSet<String>>,
    /// Current time, unix seconds.
    pub now: i64,
}

impl VerifyPolicy {
    /// Defaults with the given clock, and the person's `NEXUS_REQUIRE_PQ` choice.
    ///
    /// SECURITY: the switch is read here, in the one constructor that every check of a `.nxu` file goes through
    /// (commands, the server's routes, the network inbox, adapters loaded at a start), so none of them can forget it
    /// and accept a file with one signature from a person who asked for two (CWE-757, CWE-636). An unknown value of
    /// the variable counts as on.
    pub fn at(now: i64) -> Self {
        Self {
            max_update_bytes: DEFAULT_MAX_UPDATE_BYTES,
            max_rel_norm: DEFAULT_MAX_REL_NORM,
            max_rank: MAX_RANK,
            banned_peers: BTreeSet::new(),
            trusted_peers: None,
            max_dp_epsilon: None,
            require_pq: nexus_pq_sign::Policy::from_env().require_pq,
            trusted_pq_keys: None,
            now,
        }
    }
}

/// Current unix time in seconds (0 if the clock is before 1970).
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// SHA-256 of `b`, lowercase hex (the update id of a `.nxu` file).
pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Body digest: SHA-256 over `NXU-BODY-V1\n`, the canonical tensor table
/// (header without `__metadata__`) and the data bytes.
fn body_digest(table: &Value, data: &[u8]) -> Result<String, Refusal> {
    let mut h = Sha256::new();
    h.update(BODY_PREFIX);
    h.update(canonical(table)?.as_bytes());
    h.update(data);
    Ok(hex::encode(h.finalize()))
}

/// Verifier steps 1-5 plus the peer policy (design section 5.3): everything
/// that does not need the base model.
///
/// # Errors
/// The first failed check, as a [`Refusal`].
///
/// # Security
/// Size caps run before any parsing (CWE-400); all offsets use checked
/// arithmetic (CWE-190); tensors must be contiguous in sorted-name order with
/// no gap, overlap or trailing byte (CWE-20); the signature is verified before
/// any value is trusted (CWE-347).
pub fn parse_and_authenticate(
    bytes: &[u8],
    policy: &VerifyPolicy,
) -> Result<ParsedUpdate, Refusal> {
    // 1. Size.
    if bytes.len() as u64 > policy.max_update_bytes {
        return Err(Refusal::TooLarge);
    }
    if bytes.len() < 8 {
        return Err(Refusal::Malformed);
    }
    let hlen = u64::from_le_bytes(bytes[..8].try_into().map_err(|_| Refusal::Malformed)?);
    if hlen > MAX_HEADER_BYTES {
        return Err(Refusal::HeaderTooLarge);
    }
    let hend = 8usize
        .checked_add(hlen as usize)
        .ok_or(Refusal::Malformed)?;
    if hend > bytes.len() {
        return Err(Refusal::Malformed);
    }
    // 2. Structure: canonical header (trailing spaces are the safetensors 8-byte padding).
    let header_text = std::str::from_utf8(&bytes[8..hend]).map_err(|_| Refusal::Malformed)?;
    let header_text = header_text.trim_end_matches(' ');
    let header = parse_canonical(header_text)?;
    let obj = header.as_object().ok_or(Refusal::Malformed)?;
    let meta = obj.get("__metadata__").ok_or(Refusal::ManifestMissing)?;
    if !exact_keys(meta, &["nxu"]) {
        return Err(Refusal::ManifestMissing);
    }
    let manifest_text = meta["nxu"].as_str().ok_or(Refusal::ManifestMissing)?;
    // SECURITY: the v2 manifest is about 10.6 KB longer (ML-DSA-65 key + signature); the header cap above
    // (512 KiB) already bounds it before parsing (CWE-400).

    let data = &bytes[hend..];
    let mut names: Vec<&String> = obj
        .keys()
        .filter(|k| k.as_str() != "__metadata__")
        .collect();
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut tensors = BTreeMap::new();
    let mut cursor: usize = 0;
    for name in names {
        if !is_plain_name(name) {
            return Err(Refusal::Malformed);
        }
        let t = &obj[name.as_str()];
        if !exact_keys(t, &["data_offsets", "dtype", "shape"]) {
            return Err(Refusal::Malformed);
        }
        let dtype = match t["dtype"].as_str() {
            Some("F32") => Dt::F32,
            Some("F16") => Dt::F16,
            Some("BF16") => Dt::Bf16,
            Some(_) => return Err(Refusal::DtypeNotAllowed),
            None => return Err(Refusal::Malformed),
        };
        let shape_v = t["shape"].as_array().ok_or(Refusal::Malformed)?;
        if shape_v.len() != 2 {
            return Err(Refusal::ShapeMismatch);
        }
        let mut shape = Vec::with_capacity(2);
        for d in shape_v {
            let d = d.as_u64().ok_or(Refusal::Malformed)?;
            if d == 0 || d > (1 << 24) {
                return Err(Refusal::ShapeMismatch);
            }
            shape.push(d as usize);
        }
        let offs = t["data_offsets"].as_array().ok_or(Refusal::Malformed)?;
        if offs.len() != 2 {
            return Err(Refusal::Malformed);
        }
        let start = offs[0].as_u64().ok_or(Refusal::Malformed)? as usize;
        let end = offs[1].as_u64().ok_or(Refusal::Malformed)? as usize;
        let want = shape[0]
            .checked_mul(shape[1])
            .and_then(|n| n.checked_mul(dtype.bytes()))
            .ok_or(Refusal::Malformed)?;
        // SECURITY: contiguous, in order, exact length (no overlap or gap; CWE-20).
        if start != cursor || end.checked_sub(start) != Some(want) {
            return Err(Refusal::Malformed);
        }
        cursor = end;
        tensors.insert(
            name.clone(),
            NxuTensor {
                dtype,
                shape,
                start,
                end,
            },
        );
    }
    // SECURITY: no trailing bytes after the last tensor (no hidden payload).
    if cursor != data.len() {
        return Err(Refusal::Malformed);
    }

    // 3. Manifest.
    let mv = parse_canonical(manifest_text).map_err(|e| match e {
        Refusal::Malformed => Refusal::ManifestInvalid,
        other => other,
    })?;
    // SECURITY: exact key set per format version (CWE-20): v1 = 13 keys, v2 = those + pq_alg/pq_peer/pq_sig.
    let keys_ok = match mv.get("v").and_then(Value::as_u64) {
        Some(2) => {
            let all: Vec<&str> = MANIFEST_KEYS
                .iter()
                .chain(MANIFEST_KEYS_V2_EXTRA.iter())
                .copied()
                .collect();
            exact_keys(&mv, &all)
        }
        Some(1) => exact_keys(&mv, &MANIFEST_KEYS),
        Some(_) => return Err(Refusal::UnsupportedVersion),
        None => false,
    };
    if !keys_ok || !exact_keys(&mv["base"], &BASE_KEYS) || !exact_keys(&mv["stats"], &STATS_KEYS) {
        return Err(Refusal::ManifestInvalid);
    }
    let manifest: Manifest =
        serde_json::from_value(mv.clone()).map_err(|_| Refusal::ManifestInvalid)?;
    check_manifest(&manifest, policy.max_rank)?;

    // 4. Signature, then validity window.
    let msg = signed_bytes(&mv)?;
    let public = hex::decode(&manifest.peer).map_err(|_| Refusal::ManifestInvalid)?;
    let sig = hex::decode(&manifest.sig).map_err(|_| Refusal::ManifestInvalid)?;
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(&msg, &sig)
        .map_err(|_| Refusal::BadSignature)?;
    // SECURITY (NTI-91): hybrid AND-composition: a v2 file is accepted only if the ML-DSA-65 signature over the
    // same bytes ALSO verifies, so forging it needs both Ed25519 and ML-DSA-65 broken (FIPS 204, CWE-347).
    let mut pq_key_id = None;
    if manifest.v == 2 {
        let (Some(pq_pk), Some(pq_sig)) = (manifest.pq_peer.as_deref(), manifest.pq_sig.as_deref())
        else {
            return Err(Refusal::ManifestInvalid);
        };
        if !crate::pq_signing::verify_hex(pq_pk, &msg, pq_sig) {
            return Err(Refusal::BadSignature);
        }
        pq_key_id = Some(crate::pq_signing::key_id_hex(pq_pk));
    }
    if policy.now.saturating_add(CLOCK_SKEW_S) < manifest.issued_at {
        return Err(Refusal::NotYetValid);
    }
    if policy.now.saturating_sub(CLOCK_SKEW_S) > manifest.expires_at {
        return Err(Refusal::Expired);
    }
    // Peer policy (cheap; before any tensor work).
    if policy.banned_peers.contains(&manifest.peer) {
        return Err(Refusal::PeerBanned);
    }
    if let Some(trusted) = &policy.trusted_peers {
        if !trusted.contains(&manifest.peer) {
            return Err(Refusal::PeerNotTrusted);
        }
    }
    // NTI-91: post-quantum policy. Old (v1) files are refused only when the node asks for it.
    if (policy.require_pq || policy.trusted_pq_keys.is_some()) && manifest.v != 2 {
        return Err(Refusal::PqRequired);
    }
    if let Some(pins) = &policy.trusted_pq_keys {
        let digest = manifest
            .pq_peer
            .as_deref()
            .and_then(|h| hex::decode(h).ok())
            .map(|raw| sha256_hex(&raw));
        if !digest.is_some_and(|d| pins.contains(&d)) {
            return Err(Refusal::PeerNotTrusted);
        }
    }
    // SECURITY: require_dp (NT-06): no claim, or a claim above the cap, is refused.
    if let Some(max) = policy.max_dp_epsilon {
        let ok = manifest
            .stats
            .dp_epsilon_milli
            .is_some_and(|e| e as f64 / 1000.0 <= max && manifest.stats.clip_norm_milli > 0);
        if !ok {
            return Err(Refusal::DpRequired);
        }
    }

    // 5. Body hash.
    let mut table = header.clone();
    table
        .as_object_mut()
        .ok_or(Refusal::Malformed)?
        .remove("__metadata__");
    if body_digest(&table, data)? != manifest.body_sha256 {
        return Err(Refusal::BodyHashMismatch);
    }

    Ok(ParsedUpdate {
        key_id: key_id(&manifest.peer),
        pq_key_id,
        manifest,
        update_id: sha256_hex(bytes),
        tensors,
        data_offset: hend,
    })
}

// -----------------------------------------------------------------------------
// Base model view and the base-dependent checks
// -----------------------------------------------------------------------------

/// What the verifier needs to know about a base model the caller trusts.
///
/// `Sync`: [`check_against_base`] reads several changed tensors at the same time.
pub trait BaseView: Sync {
    /// SHA-256 (lowercase hex) of the base file.
    fn sha256(&self) -> &str;
    /// Family id, when known.
    fn arch(&self) -> Option<&str>;
    /// Parameter count, when known.
    fn params(&self) -> Option<u64>;
    /// Shape of a tensor, `None` when absent.
    fn shape(&self, name: &str) -> Option<Vec<usize>>;
    /// Frobenius norm of a tensor, `None` when absent or unreadable.
    fn frobenius(&self, name: &str) -> Option<f64>;
}

/// A single-file `.safetensors` base read through the bounds-checked reader.
pub struct SafetensorsBase {
    src: StSource,
    sha256: String,
    arch: Option<String>,
    params: u64,
}

impl SafetensorsBase {
    /// Opens `path`. `sha256` may be supplied when the caller already knows it
    /// (for example from the model registry); otherwise the file is hashed.
    pub fn open(
        path: &Path,
        sha256: Option<String>,
        arch: Option<String>,
    ) -> Result<Self, Refusal> {
        let src = StSource::open(path).map_err(|_| Refusal::BaseUnreadable)?;
        let sha256 = match sha256 {
            Some(s) if is_hex(&s, 64) => s,
            Some(_) => return Err(Refusal::BaseUnreadable),
            None => crate::native_io::sha256_file(path).map_err(|_| Refusal::BaseUnreadable)?,
        };
        let mut params: u64 = 0;
        for n in src.names() {
            let (_, shape) = src.meta(&n).map_err(|_| Refusal::BaseUnreadable)?;
            let e = shape.iter().try_fold(1u64, |a, d| a.checked_mul(*d as u64));
            params = params.saturating_add(e.ok_or(Refusal::BaseUnreadable)?);
        }
        Ok(Self {
            src,
            sha256,
            arch,
            params,
        })
    }
}

impl BaseView for SafetensorsBase {
    fn sha256(&self) -> &str {
        &self.sha256
    }
    fn arch(&self) -> Option<&str> {
        self.arch.as_deref()
    }
    fn params(&self) -> Option<u64> {
        Some(self.params)
    }
    fn shape(&self, name: &str) -> Option<Vec<usize>> {
        self.src.meta(name).ok().map(|(_, s)| s)
    }
    fn frobenius(&self, name: &str) -> Option<f64> {
        let v = self.src.read(name).ok()?;
        Some(
            v.iter()
                .map(|x| (*x as f64) * (*x as f64))
                .sum::<f64>()
                .sqrt(),
        )
    }
}

/// An update that passed every verifier step.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedUpdate {
    pub update_id: String,
    pub key_id: String,
    /// v2 only (NTI-91): key id of the ML-DSA-65 key that also signed the update.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_key_id: Option<String>,
    /// v2 only: the full SHA-256 of that key, the value to pin in `trusted_pq_keys`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_key_sha256: Option<String>,
    pub manifest: Manifest,
    /// Per target: `||(alpha/r)·B·A||_F / ||W||_F`.
    pub rel_norms: BTreeMap<String, f64>,
}

/// `||B·A||_F` without forming `B·A`: `sqrt(sum_ij (BᵀB)_ij (AAᵀ)_ij)`, in f64.
/// `a` is `[r, in]`, `b` is `[out, r]`, both row-major.
///
/// Both products are symmetric, so only one half is computed and the other half is read from it. The terms are
/// still added in the old order, so the answer is the same number to the last bit (a rank 64 adapter needs half
/// the time).
pub fn lora_delta_frobenius(a: &[f32], b: &[f32], r: usize, inp: usize, out: usize) -> f64 {
    let mut g = vec![0f64; r * r]; // BᵀB, upper half
    for row in 0..out {
        let br = &b[row * r..(row + 1) * r];
        for i in 0..r {
            for j in i..r {
                g[i * r + j] += br[i] as f64 * br[j] as f64;
            }
        }
    }
    let mut h = vec![0f64; r * r]; // AAᵀ, upper half
    for i in 0..r {
        let ai = &a[i * inp..(i + 1) * inp];
        for j in i..r {
            let aj = &a[j * inp..(j + 1) * inp];
            h[i * r + j] = ai.iter().zip(aj).map(|(x, y)| *x as f64 * *y as f64).sum();
        }
    }
    let mut s = 0f64;
    for i in 0..r {
        for j in 0..r {
            let at = i.min(j) * r + i.max(j);
            s += g[at] * h[at];
        }
    }
    s.max(0.0).sqrt()
}

/// Most changed tensors checked at the same time by [`check_against_base`].
const CHECK_WORKERS: usize = 4;

/// Memory the checking threads may use together for decoded base tensors (one tensor is always allowed).
const CHECK_MEMORY: usize = 512 * 1024 * 1024;

/// Checks one changed tensor (shape, values, size of the change) and answers `||(alpha/r)·B·A||_F / ||W||_F`.
///
/// # Errors
/// The verifier's refusal for this tensor.
fn check_target(
    bytes: &[u8],
    parsed: &ParsedUpdate,
    base: &dyn BaseView,
    policy: &VerifyPolicy,
    t: &str,
) -> Result<f64, Refusal> {
    let m = &parsed.manifest;
    let r = m.rank as usize;
    let scale = (m.alpha_milli as f64 / 1000.0) / r as f64;
    let data = &bytes[parsed.data_offset..];
    let ws = base.shape(t).ok_or(Refusal::WrongBase)?;
    if ws.len() != 2 {
        return Err(Refusal::ShapeMismatch);
    }
    let (out, inp) = (ws[0], ws[1]);
    let (an, bn) = lora_names(t).ok_or(Refusal::TargetNotAllowed)?;
    let ta = &parsed.tensors[&an];
    let tb = &parsed.tensors[&bn];
    if ta.shape != [r, inp] || tb.shape != [out, r] {
        return Err(Refusal::ShapeMismatch);
    }
    // 8. Values.
    let a = decode(ta.dtype, &data[ta.start..ta.end]);
    let b = decode(tb.dtype, &data[tb.start..tb.end]);
    for v in a.iter().chain(b.iter()) {
        if !v.is_finite() {
            return Err(Refusal::NonFinite);
        }
        if v.abs() > MAX_ABS_VALUE {
            return Err(Refusal::ValueTooLarge);
        }
    }
    let wn = base.frobenius(t).ok_or(Refusal::BaseUnreadable)?;
    if !wn.is_finite() || wn <= 0.0 {
        return Err(Refusal::BaseUnreadable);
    }
    let rel = scale * lora_delta_frobenius(&a, &b, r, inp, out) / wn;
    // SECURITY: NaN compares as `None` and is refused (fail closed).
    if !matches!(
        rel.partial_cmp(&policy.max_rel_norm),
        Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
    ) {
        return Err(Refusal::NormTooLarge);
    }
    Ok(rel)
}

/// Runs [`check_target`] for every signed target with a few threads (each load of a model with an adapter waits
/// for this, and it reads every changed base tensor).
///
/// The answer does not depend on the threads: numbers are stored per target, and when several targets are refused
/// the first one in the signed order decides, as with one thread.
///
/// # Errors
/// The refusal of the first refused target.
///
/// # Security
/// Threads are bounded by [`CHECK_WORKERS`] and by [`CHECK_MEMORY`] for the largest changed tensor, so an update
/// for a very large model cannot multiply the memory needed (CWE-400).
fn relative_norms(
    bytes: &[u8],
    parsed: &ParsedUpdate,
    base: &dyn BaseView,
    policy: &VerifyPolicy,
) -> Result<BTreeMap<String, f64>, Refusal> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let targets = &parsed.manifest.targets;
    let largest = targets
        .iter()
        .filter_map(|t| base.shape(t))
        .map(|s| s.iter().fold(4usize, |n, d| n.saturating_mul(*d)))
        .max()
        .unwrap_or(1);
    let workers = (CHECK_MEMORY / largest.max(1))
        .min(CHECK_WORKERS)
        .min(std::thread::available_parallelism().map_or(1, |n| n.get()))
        .min(targets.len())
        .max(1);
    let next = AtomicUsize::new(0);
    // Index of the first refused target found so far: later targets need no check any more.
    let refused = AtomicUsize::new(usize::MAX);
    let work = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= targets.len() || i > refused.load(Ordering::Relaxed) {
                return done;
            }
            let r = check_target(bytes, parsed, base, policy, &targets[i]);
            if r.is_err() {
                refused.fetch_min(i, Ordering::Relaxed);
            }
            done.push((i, r));
        }
    };
    let mut all = Vec::with_capacity(targets.len());
    std::thread::scope(|s| {
        let others: Vec<_> = (1..workers).map(|_| s.spawn(work)).collect();
        all.extend(work());
        for o in others {
            match o.join() {
                Ok(part) => all.extend(part),
                // SECURITY: a thread that stopped early means "not checked": refuse (fail closed, CWE-754).
                Err(_) => all.push((usize::MAX, Err(Refusal::BaseUnreadable))),
            }
        }
    });
    all.sort_by_key(|(i, _)| *i);
    let mut norms = BTreeMap::new();
    for (i, r) in all {
        let rel = r?;
        norms.insert(targets[i].clone(), rel);
    }
    // SECURITY: every signed target must have been checked (CWE-354).
    if norms.len() != targets.iter().collect::<BTreeSet<_>>().len() {
        return Err(Refusal::BaseUnreadable);
    }
    Ok(norms)
}

/// Verifier steps 6-8 (design section 5.3): base match, tensor allow-list and
/// shapes, value bounds and the relative-norm cap.
///
/// # Security
/// The tensor set must equal exactly the pairs named by the signed targets
/// (no extra tensor can ride along); shapes must match the base; every value
/// must be finite and bounded; the effective delta is capped relative to the
/// base weight, which bounds how far one update can move the model.
pub fn check_against_base(
    bytes: &[u8],
    parsed: &ParsedUpdate,
    base: &dyn BaseView,
    policy: &VerifyPolicy,
) -> Result<VerifiedUpdate, Refusal> {
    let m = &parsed.manifest;
    // 6. Base match.
    if m.base.sha256 != base.sha256() {
        return Err(Refusal::WrongBase);
    }
    if base.arch().is_some_and(|a| a != m.base.arch)
        || base.params().is_some_and(|p| p != m.base.params)
    {
        return Err(Refusal::WrongBase);
    }
    // 7. Exact tensor set.
    let mut expected = BTreeSet::new();
    for t in &m.targets {
        let (a, b) = lora_names(t).ok_or(Refusal::TargetNotAllowed)?;
        expected.insert(a);
        expected.insert(b);
    }
    let present: BTreeSet<String> = parsed.tensors.keys().cloned().collect();
    if present != expected {
        return Err(Refusal::TensorSetMismatch);
    }
    let rel_norms = relative_norms(bytes, parsed, base, policy)?;
    Ok(VerifiedUpdate {
        update_id: parsed.update_id.clone(),
        key_id: parsed.key_id.clone(),
        pq_key_id: parsed.pq_key_id.clone(),
        pq_key_sha256: parsed.pq_key_sha256(),
        manifest: m.clone(),
        rel_norms,
    })
}

/// One target's effective delta `(alpha/r)·B·A` as a dense row-major
/// `[out, in]` matrix (the aggregator's unit of work, design section 7.2).
#[derive(Debug, Clone, PartialEq)]
pub struct DenseDelta {
    pub out: usize,
    pub inp: usize,
    pub data: Vec<f32>,
}

/// Most dense elements one update may expand to (64 Mi floats = 256 MiB).
pub const MAX_DENSE_ELEMENTS: u64 = 64 * 1024 * 1024;

/// Runs the full verifier, then expands every target to its dense
/// effective delta.
///
/// **Security:** the expansion happens only after [`verify`] returned `Ok`,
/// so no unverified byte is ever multiplied out; the total size is checked
/// before any allocation (`TooLarge`, CWE-400 / CWE-770).
///
/// # Errors
/// The verifier's refusal, or `TooLarge` when the dense form would exceed
/// `max_elements`.
pub fn verified_deltas(
    bytes: &[u8],
    base: &dyn BaseView,
    policy: &VerifyPolicy,
    max_elements: u64,
) -> Result<(VerifiedUpdate, BTreeMap<String, DenseDelta>), Refusal> {
    let (v, f) = verified_factors(bytes, base, policy)?;
    let mut total: u64 = 0;
    for x in f.values() {
        total = total
            .checked_add(
                (x.out as u64)
                    .checked_mul(x.inp as u64)
                    .ok_or(Refusal::TooLarge)?,
            )
            .ok_or(Refusal::TooLarge)?;
    }
    // SECURITY: size checked before allocating the dense matrices (CWE-770).
    if total > max_elements {
        return Err(Refusal::TooLarge);
    }
    Ok((v, f.into_iter().map(|(k, x)| (k, x.to_dense())).collect()))
}

/// One target's LoRA factors as stored in a verified update:
/// `ΔW = scale · B · A`, `A` `[rank, inp]`, `B` `[out, rank]`, row-major f32.
#[derive(Debug, Clone, PartialEq)]
pub struct LoraFactors {
    pub out: usize,
    pub inp: usize,
    pub rank: usize,
    /// `alpha / rank`.
    pub scale: f32,
    pub a: Vec<f32>,
    pub b: Vec<f32>,
}

impl LoraFactors {
    /// The dense `[out, inp]` effective delta. Allocates `out · inp` floats:
    /// callers check their element cap first.
    pub fn to_dense(&self) -> DenseDelta {
        let (out, inp, r) = (self.out, self.inp, self.rank);
        let mut d = vec![0f32; out * inp];
        for o in 0..out {
            let row = &mut d[o * inp..(o + 1) * inp];
            for k in 0..r {
                let bk = self.b[o * r + k] * self.scale;
                if bk == 0.0 {
                    continue;
                }
                let ak = &self.a[k * inp..(k + 1) * inp];
                for (x, y) in row.iter_mut().zip(ak) {
                    *x += bk * y;
                }
            }
        }
        DenseDelta { out, inp, data: d }
    }
}

/// Runs the full verifier, then returns every target's LoRA factors without
/// expanding them (the 600B path, roadmap NT-14: memory stays the size of the
/// file, never `out · inp`).
///
/// **Security:** only reached after [`verify`]'s checks passed, so shapes,
/// values and norms are already bounded; the factors are copies of the
/// verified bytes.
///
/// # Errors
/// The verifier's refusal.
pub fn verified_factors(
    bytes: &[u8],
    base: &dyn BaseView,
    policy: &VerifyPolicy,
) -> Result<(VerifiedUpdate, BTreeMap<String, LoraFactors>), Refusal> {
    let parsed = parse_and_authenticate(bytes, policy)?;
    let v = check_against_base(bytes, &parsed, base, policy)?;
    let m = &parsed.manifest;
    let r = m.rank as usize;
    let scale = ((m.alpha_milli as f64 / 1000.0) / r as f64) as f32;
    let data = &bytes[parsed.data_offset..];
    let mut out_map = BTreeMap::new();
    for t in &m.targets {
        let ws = base.shape(t).ok_or(Refusal::WrongBase)?;
        let (an, bn) = lora_names(t).ok_or(Refusal::TargetNotAllowed)?;
        let ta = &parsed.tensors[&an];
        let tb = &parsed.tensors[&bn];
        out_map.insert(
            t.clone(),
            LoraFactors {
                out: ws[0],
                inp: ws[1],
                rank: r,
                scale,
                a: decode(ta.dtype, &data[ta.start..ta.end]),
                b: decode(tb.dtype, &data[tb.start..tb.end]),
            },
        );
    }
    Ok((v, out_map))
}

/// Full verifier: [`parse_and_authenticate`] then [`check_against_base`].
pub fn verify(
    bytes: &[u8],
    base: &dyn BaseView,
    policy: &VerifyPolicy,
) -> Result<VerifiedUpdate, Refusal> {
    let parsed = parse_and_authenticate(bytes, policy)?;
    check_against_base(bytes, &parsed, base, policy)
}

/// Reads a `.nxu` file with the size cap enforced before reading (CWE-400) and
/// symlinks refused (CWE-59).
pub fn read_update_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, Refusal> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| Refusal::Malformed)?;
    if !meta.file_type().is_file() {
        return Err(Refusal::Malformed);
    }
    if meta.len() > max_bytes {
        return Err(Refusal::TooLarge);
    }
    let bytes = std::fs::read(path).map_err(|_| Refusal::Malformed)?;
    if bytes.len() as u64 > max_bytes {
        return Err(Refusal::TooLarge);
    }
    Ok(bytes)
}

// -----------------------------------------------------------------------------
// Signing
// -----------------------------------------------------------------------------

/// One adapter tensor to sign.
#[derive(Debug, Clone)]
pub struct AdapterTensor {
    pub name: String,
    pub dtype: Dt,
    pub shape: Vec<usize>,
    /// Little-endian bytes in `dtype`.
    pub data: Vec<u8>,
}

/// The tensors of an update whose signature and layout [`parse_and_authenticate`] accepted.
///
/// # Errors
/// `bytes` are not the bytes `parsed` was read from.
pub fn update_tensors(bytes: &[u8], parsed: &ParsedUpdate) -> Result<Vec<AdapterTensor>, String> {
    // The data section starts after the 8-byte header length and the header (safetensors layout); the parser
    // has already checked that every tensor range lies inside it.
    let data = bytes
        .first_chunk::<8>()
        .and_then(|b| usize::try_from(u64::from_le_bytes(*b)).ok())
        .and_then(|header| bytes.get(header.saturating_add(8)..))
        .ok_or("truncated update")?;
    parsed
        .tensors
        .iter()
        .map(|(name, t)| {
            let raw = data
                .get(t.start..t.end)
                .ok_or("update tensor outside its data section")?;
            Ok(AdapterTensor {
                name: name.clone(),
                dtype: t.dtype,
                shape: t.shape.clone(),
                data: raw.to_vec(),
            })
        })
        .collect()
}

/// What the signer is told about the update (the rest is derived).
#[derive(Debug, Clone)]
pub struct SignRequest {
    pub base: BaseRef,
    pub alpha_milli: u64,
    pub parent: Option<String>,
    pub stats: Stats,
    pub issued_at: i64,
    pub lifetime_s: i64,
}

/// Default key file: `NEXUS_UPDATE_KEY`, else `<per-user config>/nexus/update-signing/ed25519.pk8`
/// (the folder `growth-limits.json` lives in).
pub fn default_key_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_KEY_FILE) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let policy = crate::growth_limits::default_policy_path()?;
    Some(policy.parent()?.join(KEY_DIR).join(KEY_FILE))
}

/// Loads this installation's `.nxu` signing key: the Ed25519 key at `path` plus its ML-DSA-65 companion
/// (`mldsa65.pk8` in the same folder), each created on first use (NTI-91). Files signed with the result are
/// format v2 (hybrid).
///
/// # Errors
/// Fixed codes from either key loader; a damaged key file is never replaced.
///
/// # Security
/// Both keys owner-only (0600 files, 0700 folder when created; CWE-732, NIST SC-12).
pub fn load_update_key(path: &Path) -> Result<SigningKey, String> {
    let ed = SigningKey::load_or_create_at(path)?;
    let pq = crate::pq_signing::PqSigningKey::load_or_create_at(
        &crate::pq_signing::key_path_beside(path),
    )?;
    Ok(ed.with_pq(pq))
}

/// Strips the PEFT `base_model.model.` prefix so adapter names match base names.
pub fn normalise_adapter_name(name: &str) -> &str {
    name.strip_prefix("base_model.model.").unwrap_or(name)
}

/// Builds and signs a `.nxu` file in memory, with a rank of at most [`MAX_RANK`].
///
/// Targets and rank are derived from the tensor names and shapes; every
/// tensor must belong to a complete `lora_A` / `lora_B` pair of an allowed
/// target, and all pairs must share one rank.
///
/// # Errors
/// A fixed message when the tensors are not a valid adapter, or when the
/// result would not pass this module's own structural checks (the signer
/// never writes a file the verifier would refuse for its structure).
pub fn build_update(
    key: &SigningKey,
    tensors: &[AdapterTensor],
    req: &SignRequest,
) -> Result<Vec<u8>, String> {
    build_update_ranked(key, tensors, req, MAX_RANK)
}

/// [`build_update`] with another rank limit. A file with a rank above [`MAX_RANK`] is refused by every verifier whose
/// [`VerifyPolicy::max_rank`] was not raised, so such a file is for this installation only (a community adapter bound
/// to a local model, hub plan row CSH-48) and never for the network.
///
/// # Errors
/// As [`build_update`].
pub fn build_update_ranked(
    key: &SigningKey,
    tensors: &[AdapterTensor],
    req: &SignRequest,
    max_rank: u64,
) -> Result<Vec<u8>, String> {
    if tensors.is_empty() {
        return Err("the adapter has no tensors".into());
    }
    if !(1..=MAX_LIFETIME_S).contains(&req.lifetime_s) {
        return Err("lifetime must be between 1 second and 30 days".into());
    }
    let mut by_name: BTreeMap<String, &AdapterTensor> = BTreeMap::new();
    for t in tensors {
        let n = normalise_adapter_name(&t.name).to_string();
        if !is_plain_name(&n) {
            return Err("an adapter tensor name has characters outside [A-Za-z0-9._-]".into());
        }
        if t.shape.len() != 2 {
            return Err("every adapter tensor must be 2-D".into());
        }
        let want = t.shape[0]
            .checked_mul(t.shape[1])
            .and_then(|e| e.checked_mul(t.dtype.bytes()))
            .ok_or("adapter tensor size overflows")?;
        if t.data.len() != want {
            return Err("adapter tensor byte length does not match its shape".into());
        }
        if by_name.insert(n, t).is_some() {
            return Err("duplicate adapter tensor name".into());
        }
    }
    let mut targets = BTreeSet::new();
    let mut rank: Option<usize> = None;
    for n in by_name.keys() {
        let stem = n
            .strip_suffix(".lora_A.weight")
            .or_else(|| n.strip_suffix(".lora_B.weight"))
            .ok_or("only <target>.lora_A.weight / .lora_B.weight tensors are allowed")?;
        let target = format!("{stem}.weight");
        if !is_allowed_target(&target) {
            return Err("an adapter targets a tensor that updates may not change (allowed: attention and MLP projections)".into());
        }
        let (an, bn) = lora_names(&target).ok_or("bad target")?;
        let (a, b) = match (by_name.get(&an), by_name.get(&bn)) {
            (Some(a), Some(b)) => (a, b),
            _ => return Err("every target needs both lora_A and lora_B".into()),
        };
        let r = a.shape[0];
        if b.shape[1] != r || rank.is_some_and(|x| x != r) {
            return Err("all adapter pairs must share one rank".into());
        }
        rank = Some(r);
        targets.insert(target);
    }
    let rank = rank.ok_or("no adapter pairs")?;
    if rank == 0 || rank as u64 > max_rank {
        return Err(format!("rank must be between 1 and {max_rank}"));
    }
    if targets.len() > MAX_TARGETS {
        return Err("too many target tensors".into());
    }

    // Tensor table and data, contiguous in sorted-name order.
    let mut table = serde_json::Map::new();
    let mut data = Vec::new();
    for (n, t) in &by_name {
        let start = data.len();
        data.extend_from_slice(&t.data);
        table.insert(
            n.clone(),
            serde_json::json!({
                "dtype": t.dtype.name(),
                "shape": [t.shape[0] as u64, t.shape[1] as u64],
                "data_offsets": [start as u64, data.len() as u64],
            }),
        );
    }
    let table = Value::Object(table);
    let body = body_digest(&table, &data).map_err(|e| e.to_string())?;

    // NTI-91: a key with an ML-DSA-65 companion writes format v2 (hybrid); a plain Ed25519 key writes v1.
    let pq = key.pq();
    let mut manifest = serde_json::json!({
        "v": if pq.is_some() { 2 } else { 1 },
        "kind": "lora_delta",
        "base": {"sha256": req.base.sha256, "arch": req.base.arch, "params": req.base.params},
        "targets": targets.iter().collect::<Vec<_>>(),
        "rank": rank as u64,
        "alpha_milli": req.alpha_milli,
        "parent": req.parent,
        "body_sha256": body,
        "stats": {
            "rows": req.stats.rows,
            "steps": req.stats.steps,
            "dp_epsilon_milli": req.stats.dp_epsilon_milli,
            "clip_norm_milli": req.stats.clip_norm_milli,
        },
        "peer": key.public_key_hex(),
        "issued_at": req.issued_at,
        "expires_at": req.issued_at.saturating_add(req.lifetime_s),
        "sig": "0".repeat(128),
    });
    if let Some(pq) = pq {
        let obj = manifest.as_object_mut().ok_or("internal manifest error")?;
        obj.insert(
            "pq_alg".into(),
            Value::String(crate::pq_signing::ALG.into()),
        );
        obj.insert("pq_peer".into(), Value::String(pq.public_key_hex()));
        obj.insert(
            "pq_sig".into(),
            Value::String("0".repeat(crate::pq_signing::SIGNATURE_BYTES * 2)),
        );
    }
    let msg = signed_bytes(&manifest).map_err(|e| e.to_string())?;
    manifest["sig"] = Value::String(key.sign(&msg).sig);
    if let Some(pq) = pq {
        // SECURITY: both signatures over the identical domain-separated bytes (hybrid AND-composition).
        manifest["pq_sig"] = Value::String(pq.sign_hex(&msg)?);
    }
    let parsed: Manifest =
        serde_json::from_value(manifest.clone()).map_err(|_| "internal manifest error")?;
    check_manifest(&parsed, max_rank).map_err(|e| e.to_string())?;

    let mut header = table;
    header
        .as_object_mut()
        .ok_or("internal header error")?
        .insert(
            "__metadata__".into(),
            serde_json::json!({"nxu": canonical(&manifest).map_err(|e| e.to_string())?}),
        );
    Ok(assemble(
        &canonical(&header).map_err(|e| e.to_string())?,
        &data,
    ))
}

/// Header length + header padded with spaces to 8 bytes + data.
fn assemble(header: &str, data: &[u8]) -> Vec<u8> {
    let mut h = header.as_bytes().to_vec();
    while !h.len().is_multiple_of(8) {
        h.push(b' ');
    }
    let mut out = Vec::with_capacity(8 + h.len() + data.len());
    out.extend_from_slice(&(h.len() as u64).to_le_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(data);
    out
}

/// Reads an adapter `.safetensors` (PEFT names accepted) into [`AdapterTensor`]s.
pub fn read_adapter(path: &Path) -> Result<Vec<AdapterTensor>, String> {
    let src = StSource::open(path)?;
    let mut out = Vec::new();
    for n in src.names() {
        let (dtype, shape) = src.meta(&n)?;
        let vals = src.read(&n)?;
        // F16/BF16 -> f32 -> F16/BF16 is exact, so re-encoding keeps the bytes.
        out.push(AdapterTensor {
            name: n,
            dtype,
            shape,
            data: crate::native_io::encode(dtype, &vals),
        });
    }
    Ok(out)
}

/// Writes `bytes` to `out` atomically: `<out>.part` created with `create_new`
/// (never follows or reuses an existing entry, CWE-59), then hard-linked to
/// `out` (fails if `out` exists) and the `.part` name removed.
pub fn write_update_file(out: &Path, bytes: &[u8]) -> Result<(), String> {
    let part = PathBuf::from(format!("{}.part", out.display()));
    // DRV-15: the job's drive write guard (floor, slowdown pause, throttle), if it entered one; the floor is
    // checked before the .part file exists so a refusal leaves nothing behind (CWE-400, CWE-459).
    // A plain name has an empty parent; `volume_probe_dir` gives the current folder for it, so the floor holds there too.
    let dir = crate::growth_limits::volume_probe_dir(out);
    nexus_ollama::write_guard::check_scope_floor(&dir, bytes.len() as u64)
        .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
    let res = (|| -> Result<(), String> {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|_| {
                "the output could not be created (does a .part file already exist?)".to_string()
            })?;
        let mut f = nexus_ollama::write_guard::GuardedWrite::new(f, Some(&dir));
        f.write_all(bytes)
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        f.flush()
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        drop(f);
        // SECURITY: hard_link fails when `out` exists, so an existing file is
        // never replaced and there is no check-then-rename race (CWE-367).
        std::fs::hard_link(&part, out).map_err(|_| {
            "the output already exists or could not be created; choose a new name".to_string()
        })
    })();
    let _ = std::fs::remove_file(&part);
    res
}

// -----------------------------------------------------------------------------
// Tests (malicious inputs per design section 5.3)
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_io::encode;
    use std::collections::HashMap;

    const NOW: i64 = 1_800_000_000;
    const OUT: usize = 8;
    const INP: usize = 6;
    const R: usize = 2;

    struct MemBase {
        sha: String,
        shapes: HashMap<String, Vec<usize>>,
        norms: HashMap<String, f64>,
    }
    impl BaseView for MemBase {
        fn sha256(&self) -> &str {
            &self.sha
        }
        fn arch(&self) -> Option<&str> {
            Some("llama")
        }
        fn params(&self) -> Option<u64> {
            Some(1000)
        }
        fn shape(&self, n: &str) -> Option<Vec<usize>> {
            self.shapes.get(n).cloned()
        }
        fn frobenius(&self, n: &str) -> Option<f64> {
            self.norms.get(n).copied()
        }
    }

    const T1: &str = "model.layers.0.self_attn.q_proj.weight";
    const T2: &str = "model.layers.0.mlp.down_proj.weight";

    fn base() -> MemBase {
        let mut shapes = HashMap::new();
        let mut norms = HashMap::new();
        for t in [T1, T2] {
            shapes.insert(t.to_string(), vec![OUT, INP]);
            norms.insert(t.to_string(), 100.0);
        }
        MemBase {
            sha: "ab".repeat(32),
            shapes,
            norms,
        }
    }

    fn key(tag: &str) -> SigningKey {
        let d = std::env::temp_dir().join(format!("nexus_nxu_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        SigningKey::load_or_create_at(&d.join(KEY_DIR).join(KEY_FILE)).unwrap()
    }

    fn adapter(scale: f32) -> Vec<AdapterTensor> {
        let mut v = Vec::new();
        for t in [T1, T2] {
            let stem = t.strip_suffix(".weight").unwrap();
            let a: Vec<f32> = (0..R * INP)
                .map(|i| ((i % 5) as f32 - 2.0) * 0.1 * scale)
                .collect();
            let b: Vec<f32> = (0..OUT * R)
                .map(|i| ((i % 3) as f32 - 1.0) * 0.1 * scale)
                .collect();
            v.push(AdapterTensor {
                name: format!("base_model.model.{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![R, INP],
                data: encode(Dt::F32, &a),
            });
            v.push(AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F16,
                shape: vec![OUT, R],
                data: encode(Dt::F16, &b),
            });
        }
        v
    }

    fn req() -> SignRequest {
        SignRequest {
            base: BaseRef {
                sha256: "ab".repeat(32),
                arch: "llama".into(),
                params: 1000,
            },
            alpha_milli: 4000,
            parent: None,
            stats: Stats {
                rows: 10,
                steps: 5,
                dp_epsilon_milli: Some(8000),
                clip_norm_milli: 1000,
            },
            issued_at: NOW,
            lifetime_s: 86_400,
        }
    }

    fn good(k: &SigningKey) -> Vec<u8> {
        build_update(k, &adapter(1.0), &req()).unwrap()
    }

    /// Splits a file into (header value, data).
    fn split(bytes: &[u8]) -> (Value, Vec<u8>) {
        let n = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
        let h: Value =
            serde_json::from_str(std::str::from_utf8(&bytes[8..8 + n]).unwrap().trim_end())
                .unwrap();
        (h, bytes[8 + n..].to_vec())
    }

    /// Rebuilds a file after `edit` changed the header table, manifest or
    /// data, then re-signs it correctly, so each test hits ONE check only.
    fn forge(k: &SigningKey, edit: impl FnOnce(&mut Value, &mut Value, &mut Vec<u8>)) -> Vec<u8> {
        let (mut h, mut data) = split(&good(k));
        let mut m: Value =
            serde_json::from_str(h["__metadata__"]["nxu"].as_str().unwrap()).unwrap();
        h.as_object_mut().unwrap().remove("__metadata__");
        edit(&mut h, &mut m, &mut data);
        if m.get("body_sha256").is_some() {
            m["body_sha256"] = Value::String(body_digest(&h, &data).unwrap());
        }
        if m.get("sig").is_some() {
            // An unknown version has no signed form; leave the old signature (the version check refuses it first).
            if let Ok(msg) = signed_bytes(&m) {
                m["sig"] = Value::String(k.sign(&msg).sig);
            }
        }
        h.as_object_mut().unwrap().insert(
            "__metadata__".into(),
            serde_json::json!({"nxu": canonical(&m).unwrap()}),
        );
        assemble(&canonical(&h).unwrap(), &data)
    }

    fn refusal(bytes: &[u8]) -> Refusal {
        verify(bytes, &base(), &VerifyPolicy::at(NOW)).unwrap_err()
    }

    #[test]
    fn signed_update_round_trips_and_verifies() {
        let k = key("roundtrip");
        let bytes = good(&k);
        let v = verify(&bytes, &base(), &VerifyPolicy::at(NOW)).unwrap();
        assert_eq!(v.manifest.targets, vec![T2.to_string(), T1.to_string()]);
        assert_eq!(v.manifest.rank, R as u64);
        assert_eq!(v.manifest.peer, k.public_key_hex());
        assert_eq!(v.key_id, k.key_id());
        assert_eq!(v.update_id, sha256_hex(&bytes));
        assert!(v
            .rel_norms
            .values()
            .all(|r| *r > 0.0 && *r < DEFAULT_MAX_REL_NORM));
        // Deterministic: the same inputs give the same bytes (Ed25519 is deterministic).
        assert_eq!(bytes, good(&k));
        // Header length is a multiple of 8, like every safetensors writer.
        assert_eq!(u64::from_le_bytes(bytes[..8].try_into().unwrap()) % 8, 0);
    }

    #[test]
    fn verified_deltas_expand_scale_b_a_and_respect_the_element_cap() {
        let k = key("dense");
        let bytes = good(&k);
        let (v, d) =
            verified_deltas(&bytes, &base(), &VerifyPolicy::at(NOW), MAX_DENSE_ELEMENTS).unwrap();
        assert_eq!(d.len(), 2);
        let scale = 4.0f32 / R as f32;
        let src = adapter(1.0);
        let a = decode(Dt::F32, &src[0].data);
        let b = decode(Dt::F16, &src[1].data);
        let m = &d[T1];
        assert_eq!((m.out, m.inp), (OUT, INP));
        for o in 0..OUT {
            for i in 0..INP {
                let want: f32 = (0..R).map(|r| scale * b[o * R + r] * a[r * INP + i]).sum();
                assert!((m.data[o * INP + i] - want).abs() < 1e-6);
            }
        }
        // Its norm matches the verifier's relative norm (base norm 100).
        let n: f64 = m
            .data
            .iter()
            .map(|x| (*x as f64).powi(2))
            .sum::<f64>()
            .sqrt();
        assert!((n / 100.0 - v.rel_norms[T1]).abs() < 1e-6);
        // SECURITY: the cap is checked before expanding (CWE-770).
        assert_eq!(
            verified_deltas(&bytes, &base(), &VerifyPolicy::at(NOW), (OUT * INP) as u64)
                .unwrap_err(),
            Refusal::TooLarge
        );
        // Unverified bytes are never expanded.
        let mut bad = bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(
            verified_deltas(&bad, &base(), &VerifyPolicy::at(NOW), MAX_DENSE_ELEMENTS).is_err()
        );
    }

    #[test]
    fn gram_trick_matches_the_naive_product_norm() {
        let a: Vec<f32> = (0..R * INP).map(|i| (i as f32 * 0.37).sin()).collect();
        let b: Vec<f32> = (0..OUT * R).map(|i| (i as f32 * 0.11).cos()).collect();
        let mut naive = 0f64;
        for o in 0..OUT {
            for i in 0..INP {
                let s: f64 = (0..R)
                    .map(|k| b[o * R + k] as f64 * a[k * INP + i] as f64)
                    .sum();
                naive += s * s;
            }
        }
        let fast = lora_delta_frobenius(&a, &b, R, INP, OUT);
        assert!(
            (fast - naive.sqrt()).abs() < 1e-9,
            "{fast} vs {}",
            naive.sqrt()
        );
    }

    #[test]
    fn half_of_the_gram_matrices_gives_the_same_number_to_the_last_bit() {
        // The formula as it was before both halves were shared, term by term.
        let whole = |a: &[f32], b: &[f32], r: usize, inp: usize, out: usize| {
            let mut s = 0f64;
            for i in 0..r {
                for j in 0..r {
                    let mut g = 0f64;
                    for o in 0..out {
                        g += b[o * r + i] as f64 * b[o * r + j] as f64;
                    }
                    let h: f64 = (0..inp)
                        .map(|x| a[i * inp + x] as f64 * a[j * inp + x] as f64)
                        .sum();
                    s += g * h;
                }
            }
            s.max(0.0).sqrt()
        };
        for (r, inp, out) in [(1, 5, 3), (7, 33, 29), (16, 64, 48)] {
            let a: Vec<f32> = (0..r * inp).map(|i| (i as f32 * 0.7371).sin()).collect();
            let b: Vec<f32> = (0..out * r).map(|i| (i as f32 * 0.3119).cos()).collect();
            assert_eq!(
                lora_delta_frobenius(&a, &b, r, inp, out).to_bits(),
                whole(&a, &b, r, inp, out).to_bits()
            );
        }
    }

    #[test]
    fn threads_change_neither_the_numbers_nor_the_refusal() {
        let k = key("threads");
        let name = |i: usize| format!("model.layers.{i}.mlp.down_proj.weight");
        let mut tensors = Vec::new();
        let mut b = base();
        for i in 0..40 {
            let mut pair = adapter(1.0 + i as f32 / 40.0).split_off(2);
            for t in &mut pair {
                t.name = t.name.replace("layers.0.", &format!("layers.{i}."));
            }
            tensors.extend(pair);
            b.shapes.insert(name(i), vec![OUT, INP]);
            b.norms.insert(name(i), 100.0 + i as f64);
        }
        let bytes = build_update(&k, &tensors, &req()).unwrap();
        let policy = VerifyPolicy::at(NOW);
        let v = verify(&bytes, &b, &policy).unwrap();
        let parsed = parse_and_authenticate(&bytes, &policy).unwrap();
        assert_eq!(v.rel_norms.len(), 40);
        for (t, rel) in &v.rel_norms {
            let one = check_target(&bytes, &parsed, &b, &policy, t).unwrap();
            assert_eq!(one.to_bits(), rel.to_bits(), "{t}");
        }
        // Several layers are refused for different reasons: the first one in the signed order decides, always.
        let order = &v.manifest.targets;
        b.norms.insert(order[30].clone(), 0.0);
        b.norms.insert(order[12].clone(), 1e-9);
        b.norms.insert(order[13].clone(), f64::NAN);
        for _ in 0..50 {
            assert_eq!(
                verify(&bytes, &b, &policy).unwrap_err(),
                Refusal::NormTooLarge
            );
        }
    }

    #[test]
    fn tampering_with_any_signed_byte_is_refused() {
        let k = key("tamper");
        // Data byte flipped, body hash not updated.
        let mut b = good(&k);
        let last = b.len() - 1;
        b[last] ^= 0x01;
        assert_eq!(refusal(&b), Refusal::BodyHashMismatch);
        // A manifest field changed after signing (no re-sign).
        let (mut h, data) = split(&good(&k));
        let mut m: Value =
            serde_json::from_str(h["__metadata__"]["nxu"].as_str().unwrap()).unwrap();
        m["alpha_milli"] = serde_json::json!(5000);
        h["__metadata__"] = serde_json::json!({"nxu": canonical(&m).unwrap()});
        assert_eq!(
            refusal(&assemble(&canonical(&h).unwrap(), &data)),
            Refusal::BadSignature
        );
        // Signed by another key but claiming the first key.
        let other = key("tamper_other");
        let mut m2 = m.clone();
        m2["alpha_milli"] = serde_json::json!(4000);
        m2["sig"] = Value::String(other.sign(&signed_bytes(&m2).unwrap()).sig);
        h["__metadata__"] = serde_json::json!({"nxu": canonical(&m2).unwrap()});
        assert_eq!(
            refusal(&assemble(&canonical(&h).unwrap(), &data)),
            Refusal::BadSignature
        );
    }

    /// An adapter with one target and rank `r`.
    fn ranked(r: usize) -> Vec<AdapterTensor> {
        let stem = T1.strip_suffix(".weight").unwrap();
        vec![
            AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![r, INP],
                data: encode(Dt::F32, &vec![0.01; r * INP]),
            },
            AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![OUT, r],
                data: encode(Dt::F32, &vec![0.01; OUT * r]),
            },
        ]
    }

    #[test]
    fn a_rank_above_64_needs_a_signer_and_a_policy_that_allow_it() {
        let k = key("rank");
        assert!(build_update(&k, &ranked(64), &req()).is_ok());
        assert_eq!(
            build_update(&k, &ranked(65), &req()).unwrap_err(),
            "rank must be between 1 and 64"
        );
        let f = build_update_ranked(&k, &ranked(65), &req(), 128).unwrap();
        // SECURITY: every verifier that was not told otherwise refuses it.
        assert_eq!(
            verify(&f, &base(), &VerifyPolicy::at(NOW)).unwrap_err(),
            Refusal::ManifestInvalid
        );
        let wide = VerifyPolicy {
            max_rank: 128,
            ..VerifyPolicy::at(NOW)
        };
        verify(&f, &base(), &wide).unwrap();
        assert_eq!(
            build_update_ranked(&k, &ranked(129), &req(), 128).unwrap_err(),
            "rank must be between 1 and 128"
        );
        // The numbers of a parsed file, by name.
        let p = parse_and_authenticate(&f, &wide).unwrap();
        let name = "model.layers.0.self_attn.q_proj.lora_A.weight";
        assert_eq!(p.tensor_f32(&f, name).unwrap(), vec![0.01; 65 * INP]);
        assert_eq!(p.tensor_f32(&f, "nothing"), None);
        assert_eq!(p.tensor_f32(&f[..64], name), None);
    }

    #[test]
    fn wrong_base_and_base_shape_mismatch_are_refused() {
        let k = key("base");
        let mut other = base();
        other.sha = "cd".repeat(32);
        assert_eq!(
            verify(&good(&k), &other, &VerifyPolicy::at(NOW)).unwrap_err(),
            Refusal::WrongBase
        );
        let mut wide = base();
        wide.shapes.insert(T1.into(), vec![OUT, INP + 1]);
        assert_eq!(
            verify(&good(&k), &wide, &VerifyPolicy::at(NOW)).unwrap_err(),
            Refusal::ShapeMismatch
        );
    }

    #[test]
    fn an_extra_or_missing_tensor_is_refused() {
        let k = key("extra");
        let b = forge(&k, |h, _, data| {
            let start = data.len() as u64;
            data.extend_from_slice(&encode(Dt::F32, &[0.0; 4]));
            h["zz.payload"] = serde_json::json!({"dtype": "F32", "shape": [2, 2], "data_offsets": [start, start + 16]});
        });
        assert_eq!(refusal(&b), Refusal::TensorSetMismatch);
        // Target listed in the manifest without its tensors.
        let b = forge(&k, |_, m, _| {
            m["targets"] = serde_json::json!([T2, T1, "model.layers.1.self_attn.v_proj.weight"]);
        });
        assert_eq!(refusal(&b), Refusal::TensorSetMismatch);
    }

    #[test]
    fn non_finite_and_oversized_values_are_refused() {
        let k = key("values");
        let b = forge(&k, |_, _, data| {
            data[0..4].copy_from_slice(&f32::NAN.to_le_bytes())
        });
        assert_eq!(refusal(&b), Refusal::NonFinite);
        let b = forge(&k, |_, _, data| {
            data[0..4].copy_from_slice(&f32::INFINITY.to_le_bytes())
        });
        assert_eq!(refusal(&b), Refusal::NonFinite);
        let b = forge(&k, |_, _, data| {
            data[0..4].copy_from_slice(&2.0e4f32.to_le_bytes())
        });
        assert_eq!(refusal(&b), Refusal::ValueTooLarge);
    }

    #[test]
    fn a_delta_too_large_for_the_base_is_refused() {
        let k = key("norm");
        let big = build_update(&k, &adapter(30.0), &req()).unwrap();
        assert_eq!(refusal(&big), Refusal::NormTooLarge);
        // A stricter node policy refuses even the normal update.
        let mut p = VerifyPolicy::at(NOW);
        p.max_rel_norm = 1e-6;
        assert_eq!(
            verify(&good(&k), &base(), &p).unwrap_err(),
            Refusal::NormTooLarge
        );
        // A zero-norm base tensor cannot anchor the ratio: fail closed.
        let mut z = base();
        z.norms.insert(T1.into(), 0.0);
        assert_eq!(
            verify(&good(&k), &z, &VerifyPolicy::at(NOW)).unwrap_err(),
            Refusal::BaseUnreadable
        );
    }

    #[test]
    fn unknown_missing_or_out_of_range_manifest_fields_are_refused() {
        let k = key("fields");
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["comment"] = serde_json::json!("hi"))),
            Refusal::ManifestInvalid
        );
        assert_eq!(
            refusal(&forge(&k, |_, m, _| {
                m.as_object_mut().unwrap().remove("parent");
            })),
            Refusal::ManifestInvalid
        );
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["stats"]["note"] = serde_json::json!(1))),
            Refusal::ManifestInvalid
        );
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["rank"] = serde_json::json!(65))),
            Refusal::ManifestInvalid
        );
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["v"] = serde_json::json!(2))),
            // NTI-91: v2 exists now; a v2 manifest without the post-quantum fields has the wrong key set.
            Refusal::ManifestInvalid
        );
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["v"] = serde_json::json!(3))),
            Refusal::UnsupportedVersion
        );
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["kind"] = serde_json::json!("full_weights"))),
            Refusal::ManifestInvalid
        );
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["expires_at"] =
                serde_json::json!(NOW + MAX_LIFETIME_S + 1))),
            Refusal::ManifestInvalid
        );
        // Targets must be sorted and unique.
        assert_eq!(
            refusal(&forge(&k, |_, m, _| m["targets"] = serde_json::json!([T1, T2]))),
            Refusal::ManifestInvalid
        );
    }

    #[test]
    fn targets_outside_the_allow_list_are_refused() {
        for bad in [
            "model.embed_tokens.weight",
            "lm_head.weight",
            "model.norm.weight",
            "output.weight",
            "token_embd.weight",
            "model.layers.0.input_layernorm.weight",
            "model.layers.0.self_attn.q_proj.bias",
            "model.layers.0.mlp.experts.router.weight",
            "../etc/passwd.q_proj.weight",
            "model.layers.0.self_attn.q_proj.lora_A.weight",
            // MLA norms stay off-limits even next to allowed MLA names.
            "model.layers.0.self_attn.kv_a_layernorm.weight",
            "model.layers.0.self_attn.q_a_layernorm.weight",
            "blk.0.attn_kv_a_norm.weight",
            // Stacked GGUF experts are 3-D: not a LoRA target yet.
            "blk.3.ffn_gate_exps.weight",
            // MoE gate (router) of DeepSeek.
            "model.layers.3.mlp.gate.weight",
        ] {
            assert!(!is_allowed_target(bad), "{bad} must not be allowed");
        }
        for ok in [
            T1,
            T2,
            "blk.3.attn_output.weight",
            "blk.0.ffn_up.weight",
            "fc1.weight",
            "fc2.weight",
            // DeepSeek MLA and routed / shared experts (NT-14).
            "model.layers.0.self_attn.q_a_proj.weight",
            "model.layers.0.self_attn.q_b_proj.weight",
            "model.layers.0.self_attn.kv_a_proj_with_mqa.weight",
            "model.layers.0.self_attn.kv_b_proj.weight",
            "model.layers.3.mlp.experts.17.gate_proj.weight",
            "model.layers.3.mlp.shared_experts.down_proj.weight",
            "blk.0.attn_q_a.weight",
            "blk.0.attn_kv_b.weight",
        ] {
            assert!(is_allowed_target(ok), "{ok} must be allowed");
        }
        let k = key("allow");
        let embed = vec![
            AdapterTensor {
                name: "model.embed_tokens.lora_A.weight".into(),
                dtype: Dt::F32,
                shape: vec![1, 2],
                data: encode(Dt::F32, &[0.0; 2]),
            },
            AdapterTensor {
                name: "model.embed_tokens.lora_B.weight".into(),
                dtype: Dt::F32,
                shape: vec![2, 1],
                data: encode(Dt::F32, &[0.0; 2]),
            },
        ];
        assert!(
            build_update(&k, &embed, &req()).is_err(),
            "the signer refuses too"
        );
        // A forged, correctly signed manifest naming the embedding is refused by the verifier.
        let b = forge(&k, |_, m, _| {
            m["targets"] = serde_json::json!(["model.embed_tokens.weight"])
        });
        assert_eq!(refusal(&b), Refusal::TargetNotAllowed);
    }

    #[test]
    fn non_canonical_headers_and_manifests_are_refused() {
        let k = key("canon");
        let (h, data) = split(&good(&k));
        // Pretty-printed header (same meaning, different bytes).
        let pretty = serde_json::to_string_pretty(&h).unwrap();
        assert_eq!(refusal(&assemble(&pretty, &data)), Refusal::NotCanonical);
        // Duplicate key: the parser keeps one, the canonical re-encoding differs.
        let c = canonical(&h).unwrap();
        let dup = format!("{{\"__metadata__\":{{\"nxu\":\"x\"}},{}", &c[1..]);
        assert_eq!(refusal(&assemble(&dup, &data)), Refusal::NotCanonical);
        // A float anywhere in the manifest (spliced as text: the canonical writer
        // itself refuses to produce one).
        let mtext = h["__metadata__"]["nxu"]
            .as_str()
            .unwrap()
            .replace("\"rows\":10", "\"rows\":1.5");
        let mut hf = h.clone();
        hf["__metadata__"] = serde_json::json!({"nxu": mtext});
        assert_eq!(
            refusal(&assemble(&canonical(&hf).unwrap(), &data)),
            Refusal::NotCanonical
        );
        // Manifest with whitespace inside the metadata string.
        let mut h2 = h.clone();
        let m: Value = serde_json::from_str(h["__metadata__"]["nxu"].as_str().unwrap()).unwrap();
        h2["__metadata__"] = serde_json::json!({"nxu": serde_json::to_string_pretty(&m).unwrap()});
        assert_eq!(
            refusal(&assemble(&canonical(&h2).unwrap(), &data)),
            Refusal::NotCanonical
        );
        // Extra metadata key.
        let mut h3 = h.clone();
        h3["__metadata__"]["format"] = serde_json::json!("pt");
        assert_eq!(
            refusal(&assemble(&canonical(&h3).unwrap(), &data)),
            Refusal::ManifestMissing
        );
    }

    /// NT-14: an update with `MAX_TARGETS` targets under long DeepSeek-V3 names fits the header cap; the old 64 KiB
    /// cap refused every full-roles DeepSeek-V3 671B adapter.
    #[test]
    fn an_update_with_max_targets_fits_the_header_cap() {
        let k = key("maxtargets");
        let mut t = Vec::new();
        for i in 0..MAX_TARGETS {
            let stem = format!(
                "model.layers.{}.mlp.shared_experts.experts_block_{:04}.gate_proj",
                i / 16,
                i
            );
            t.push(AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::Bf16,
                shape: vec![1, 2],
                data: vec![0; 4],
            });
            t.push(AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::Bf16,
                shape: vec![2, 1],
                data: vec![0; 4],
            });
        }
        let bytes = build_update(&k, &t, &req()).unwrap();
        let hlen = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        assert!(hlen > 64 * 1024, "the test must exceed the old cap: {hlen}");
        assert!(hlen <= MAX_HEADER_BYTES, "header {hlen} above the cap");
        let parsed = parse_and_authenticate(&bytes, &VerifyPolicy::at(NOW)).unwrap();
        assert_eq!(parsed.manifest.targets.len(), MAX_TARGETS);
    }

    #[test]
    fn structural_attacks_are_refused() {
        let k = key("struct");
        let g = good(&k);
        // Trailing bytes after the last tensor.
        let mut t = g.clone();
        t.extend_from_slice(b"MZ");
        assert_eq!(refusal(&t), Refusal::Malformed);
        // Header length beyond the cap, and beyond the file.
        let mut big = g.clone();
        big[..8].copy_from_slice(&(MAX_HEADER_BYTES + 8).to_le_bytes());
        assert_eq!(refusal(&big), Refusal::HeaderTooLarge);
        let mut past = g.clone();
        past[..8].copy_from_slice(&((g.len() as u64 / 8) * 8).to_le_bytes());
        assert!(matches!(
            refusal(&past),
            Refusal::Malformed | Refusal::NotCanonical
        ));
        // Overlapping tensors (second points at the first one's bytes).
        let b = forge(&k, |h, _, _| {
            let first = h.as_object().unwrap().keys().min().unwrap().clone();
            let off = h[&first]["data_offsets"].clone();
            let second = h
                .as_object()
                .unwrap()
                .keys()
                .filter(|x| **x != first)
                .min()
                .unwrap()
                .clone();
            h[&second]["data_offsets"] = off;
        });
        assert_eq!(refusal(&b), Refusal::Malformed);
        // Unsupported dtype and a 3-D tensor.
        let b = forge(&k, |h, _, _| {
            let n = h.as_object().unwrap().keys().next().unwrap().clone();
            h[&n]["dtype"] = serde_json::json!("I64");
        });
        assert_eq!(refusal(&b), Refusal::DtypeNotAllowed);
        // Short file.
        assert_eq!(refusal(&g[..5]), Refusal::Malformed);
        // File over the node's cap is refused before parsing.
        let mut p = VerifyPolicy::at(NOW);
        p.max_update_bytes = 64;
        assert_eq!(verify(&g, &base(), &p).unwrap_err(), Refusal::TooLarge);
    }

    #[test]
    fn validity_window_and_peer_policy_are_enforced() {
        let k = key("time");
        let g = good(&k);
        assert_eq!(
            verify(&g, &base(), &VerifyPolicy::at(NOW - CLOCK_SKEW_S - 1)).unwrap_err(),
            Refusal::NotYetValid
        );
        assert!(
            verify(&g, &base(), &VerifyPolicy::at(NOW - CLOCK_SKEW_S)).is_ok(),
            "skew tolerated"
        );
        assert_eq!(
            verify(
                &g,
                &base(),
                &VerifyPolicy::at(NOW + 86_400 + CLOCK_SKEW_S + 1)
            )
            .unwrap_err(),
            Refusal::Expired
        );
        let mut p = VerifyPolicy::at(NOW);
        p.banned_peers.insert(k.public_key_hex());
        assert_eq!(verify(&g, &base(), &p).unwrap_err(), Refusal::PeerBanned);
        let mut p = VerifyPolicy::at(NOW);
        p.trusted_peers = Some(BTreeSet::from(["00".repeat(32)]));
        assert_eq!(
            verify(&g, &base(), &p).unwrap_err(),
            Refusal::PeerNotTrusted
        );
        p.trusted_peers = Some(BTreeSet::from([k.public_key_hex()]));
        assert!(verify(&g, &base(), &p).is_ok());
        // require_dp (NT-06): the signed claim (epsilon 8) must be within the cap.
        let mut p = VerifyPolicy::at(NOW);
        p.max_dp_epsilon = Some(10.0);
        assert!(verify(&g, &base(), &p).is_ok());
        p.max_dp_epsilon = Some(5.0);
        assert_eq!(verify(&g, &base(), &p).unwrap_err(), Refusal::DpRequired);
        let mut r = req();
        r.stats.dp_epsilon_milli = None;
        let no_dp = build_update(&k, &adapter(1.0), &r).unwrap();
        p.max_dp_epsilon = Some(1000.0);
        assert_eq!(
            verify(&no_dp, &base(), &p).unwrap_err(),
            Refusal::DpRequired
        );
        assert_eq!(Refusal::DpRequired.code(), "dp_required");
    }

    #[test]
    fn canonical_json_sorts_keys_and_refuses_floats() {
        let v = serde_json::json!({"b": 1, "a": [true, null, "x\n"], "B": {"z": -3}});
        assert_eq!(
            canonical(&v).unwrap(),
            r#"{"B":{"z":-3},"a":[true,null,"x\n"],"b":1}"#
        );
        assert_eq!(
            canonical(&serde_json::json!({"f": 0.5})).unwrap_err(),
            Refusal::NotCanonical
        );
        let mut deep = serde_json::json!(1);
        for _ in 0..12 {
            deep = serde_json::json!([deep]);
        }
        assert_eq!(canonical(&deep).unwrap_err(), Refusal::NotCanonical);
    }

    #[test]
    fn safetensors_base_and_files_on_disk_work_end_to_end() {
        use crate::native_io::{write_streaming, PlannedTensor};
        let d = std::env::temp_dir().join(format!("nexus_nxu_disk_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let basef = d.join("base.safetensors");
        let plan: Vec<PlannedTensor> = [T1, T2, "model.embed_tokens.weight"]
            .iter()
            .map(|n| PlannedTensor {
                name: n.to_string(),
                dtype: Dt::F32,
                shape: vec![OUT, INP],
            })
            .collect();
        write_streaming(&basef, &[], &plan, 1 << 20, |_, _| {
            Ok(encode(Dt::F32, &[1.0; OUT * INP]))
        })
        .unwrap();
        let base = SafetensorsBase::open(&basef, None, Some("llama".into())).unwrap();
        let mut r = req();
        r.base = BaseRef {
            sha256: base.sha256().to_string(),
            arch: "llama".into(),
            params: (3 * OUT * INP) as u64,
        };
        let k = key("disk");
        let bytes = build_update(&k, &adapter(0.1), &r).unwrap();
        let out = d.join("u.nxu");
        // DRV-15: under a drive write guard whose floor cannot be met, nothing is written, not even a .part.
        {
            use nexus_ollama::write_guard::{enter_scope, WriteGuard, WriteGuardConfig};
            let g = WriteGuard::new(WriteGuardConfig {
                min_free_bytes: Some(64 << 40),
                ..Default::default()
            })
            .unwrap();
            let _scope = enter_scope(std::sync::Arc::new(g));
            let refused = d.join("refused.nxu");
            assert!(write_update_file(&refused, &bytes)
                .unwrap_err()
                .starts_with("disk-floor:"));
            assert!(!refused.exists());
            assert!(!d.join("refused.nxu.part").exists());
            // A plain name lies in the current folder and is held to the floor of that drive.
            let plain = Path::new("nexus-nxu-plain-name.nxu");
            let e = write_update_file(plain, &bytes).unwrap_err();
            assert!(
                e.starts_with("disk-floor:") && e.contains("GiB free"),
                "{e}"
            );
            assert!(!plain.exists());
        }
        write_update_file(&out, &bytes).unwrap();
        assert!(write_update_file(&out, &bytes).is_err(), "never overwrites");
        let read = read_update_file(&out, DEFAULT_MAX_UPDATE_BYTES).unwrap();
        let v = verify(&read, &base, &VerifyPolicy::at(NOW)).unwrap();
        assert_eq!(v.manifest.base.params, (3 * OUT * INP) as u64);
        assert_eq!(read_update_file(&out, 16).unwrap_err(), Refusal::TooLarge);
        // A standard safetensors reader can open the .nxu (it is a normal safetensors file).
        let st = StSource::open(&out).unwrap();
        assert_eq!(st.names().len(), 4);
        let _ = std::fs::remove_dir_all(&d);
    }

    // -------------------------------------------------------------------------
    // NTI-91: hybrid Ed25519 + ML-DSA-65 (format v2)
    // -------------------------------------------------------------------------

    use crate::pq_signing::PqSigningKey;

    fn hybrid_key(tag: &str) -> SigningKey {
        key(tag).with_pq(PqSigningKey::generate().unwrap())
    }

    /// Re-wraps an edited manifest into a file WITHOUT re-signing anything (an attacker without the keys).
    fn rewrap(bytes: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let (mut h, data) = split(bytes);
        let mut m: Value =
            serde_json::from_str(h["__metadata__"]["nxu"].as_str().unwrap()).unwrap();
        edit(&mut m);
        h["__metadata__"] = serde_json::json!({"nxu": canonical(&m).unwrap()});
        assemble(&canonical(&h).unwrap(), &data)
    }

    fn manifest_of(bytes: &[u8]) -> Value {
        let (h, _) = split(bytes);
        serde_json::from_str(h["__metadata__"]["nxu"].as_str().unwrap()).unwrap()
    }

    fn flip_hex(s: &str, at: usize) -> String {
        let mut b = s.as_bytes().to_vec();
        b[at] = if b[at] == b'0' { b'1' } else { b'0' };
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn hybrid_v2_round_trips_and_both_signatures_are_present() {
        let k = hybrid_key("pq_rt");
        let bytes = good(&k);
        let v = verify(&bytes, &base(), &VerifyPolicy::at(NOW)).unwrap();
        assert_eq!(v.manifest.v, 2);
        assert_eq!(v.manifest.pq_alg.as_deref(), Some("ml-dsa-65"));
        assert_eq!(
            v.manifest.pq_peer.as_deref(),
            Some(k.pq().unwrap().public_key_hex().as_str())
        );
        assert_eq!(
            v.pq_key_id.as_deref(),
            Some(k.pq().unwrap().key_id().as_str())
        );
        assert_eq!(v.key_id, k.key_id());
        // Size cost: ML-DSA-65 key + signature (1,952 + 3,309 bytes) as hex, about 10.5 KB of header.
        let grown = bytes.len() - good(&key("pq_rt_v1")).len();
        assert!((10_400..10_800).contains(&grown), "grew by {grown}");
        // The same file also passes when the node requires post-quantum signatures.
        let mut p = VerifyPolicy::at(NOW);
        p.require_pq = true;
        assert!(verify(&bytes, &base(), &p).is_ok());
    }

    #[test]
    fn old_v1_files_still_verify_unless_pq_is_required() {
        let bytes = good(&key("pq_v1"));
        assert_eq!(
            verify(&bytes, &base(), &VerifyPolicy::at(NOW))
                .unwrap()
                .manifest
                .v,
            1
        );
        assert!(verify(&bytes, &base(), &VerifyPolicy::at(NOW))
            .unwrap()
            .pq_key_id
            .is_none());
        let mut p = VerifyPolicy::at(NOW);
        p.require_pq = true;
        assert_eq!(
            verify(&bytes, &base(), &p).unwrap_err(),
            Refusal::PqRequired
        );
        assert_eq!(Refusal::PqRequired.code(), "pq_required");
        let mut p = VerifyPolicy::at(NOW);
        p.trusted_pq_keys = Some(BTreeSet::new());
        assert_eq!(
            verify(&bytes, &base(), &p).unwrap_err(),
            Refusal::PqRequired
        );
    }

    #[test]
    fn either_signature_failing_refuses_the_file() {
        let bytes = good(&hybrid_key("pq_tamper"));
        let m = manifest_of(&bytes);
        let pq_sig = m["pq_sig"].as_str().unwrap().to_string();
        let sig = m["sig"].as_str().unwrap().to_string();
        // Bad ML-DSA signature, good Ed25519 signature.
        let b = rewrap(&bytes, |m| {
            m["pq_sig"] = Value::String(flip_hex(&pq_sig, 40))
        });
        assert_eq!(refusal(&b), Refusal::BadSignature);
        // Good ML-DSA signature, bad Ed25519 signature.
        let b = rewrap(&bytes, |m| m["sig"] = Value::String(flip_hex(&sig, 40)));
        assert_eq!(refusal(&b), Refusal::BadSignature);
        // Any signed field changed: both fail.
        let b = rewrap(&bytes, |m| m["rank"] = serde_json::json!(3));
        assert_eq!(refusal(&b), Refusal::BadSignature);
    }

    #[test]
    fn stripping_the_pq_signature_cannot_downgrade_to_v1() {
        let bytes = good(&hybrid_key("pq_strip"));
        // Remove the post-quantum fields and claim v1, keeping the original Ed25519 signature: the v1 prefix makes
        // the signed bytes differ, so the Ed25519 signature no longer verifies.
        let b = rewrap(&bytes, |m| {
            let o = m.as_object_mut().unwrap();
            o.remove("pq_alg");
            o.remove("pq_peer");
            o.remove("pq_sig");
            o.insert("v".into(), serde_json::json!(1));
        });
        assert_eq!(refusal(&b), Refusal::BadSignature);
        // Same, but keep v2: the exact v2 key set is required.
        let b = rewrap(&bytes, |m| {
            m.as_object_mut().unwrap().remove("pq_sig");
        });
        assert_eq!(refusal(&b), Refusal::ManifestInvalid);
    }

    #[test]
    fn swapping_in_another_pq_key_is_refused() {
        let bytes = good(&hybrid_key("pq_swap"));
        let attacker = PqSigningKey::generate().unwrap();
        // The attacker replaces the ML-DSA key and signs with their own ML-DSA key, but cannot redo Ed25519: the
        // Ed25519 signature covers pq_peer, so it fails.
        let b = rewrap(&bytes, |m| {
            m["pq_peer"] = Value::String(attacker.public_key_hex());
            let msg = signed_bytes(m).unwrap();
            m["pq_sig"] = Value::String(attacker.sign_hex(&msg).unwrap());
        });
        assert_eq!(refusal(&b), Refusal::BadSignature);
    }

    #[test]
    fn pinned_pq_keys_hold_even_if_ed25519_is_forged() {
        // Model an attacker who can forge Ed25519 (holds the Ed25519 key) but not the victim's ML-DSA key.
        let victim = hybrid_key("pq_pin");
        let ed_path = std::env::temp_dir()
            .join(format!("nexus_nxu_pq_pin_{}", std::process::id()))
            .join(KEY_DIR)
            .join(KEY_FILE);
        let forged = SigningKey::load_or_create_at(&ed_path)
            .unwrap()
            .with_pq(PqSigningKey::generate().unwrap());
        assert_eq!(victim.public_key_hex(), forged.public_key_hex());
        let pin: String = sha256_hex(&hex::decode(victim.pq().unwrap().public_key_hex()).unwrap());
        let mut p = VerifyPolicy::at(NOW);
        p.trusted_peers = Some(BTreeSet::from([victim.public_key_hex()]));
        // Ed25519-only trust cannot tell them apart ...
        assert!(verify(&good(&forged), &base(), &p).is_ok());
        // ... pinning the ML-DSA key can.
        p.trusted_pq_keys = Some(BTreeSet::from([pin]));
        assert!(verify(&good(&victim), &base(), &p).is_ok());
        assert_eq!(
            verify(&good(&forged), &base(), &p).unwrap_err(),
            Refusal::PeerNotTrusted
        );
    }

    #[test]
    fn malformed_pq_fields_and_unknown_versions_are_refused() {
        let k = hybrid_key("pq_shape");
        // forge() re-signs Ed25519 only, so these reach the field checks.
        let b = forge(&k, |_, m, _| {
            m["pq_alg"] = Value::String("ml-dsa-44".into())
        });
        assert_eq!(refusal(&b), Refusal::ManifestInvalid);
        let b = forge(&k, |_, m, _| m["pq_peer"] = Value::String("ab".repeat(10)));
        assert_eq!(refusal(&b), Refusal::ManifestInvalid);
        let b = forge(&k, |_, m, _| m["pq_sig"] = Value::String("AB".repeat(3309)));
        assert_eq!(refusal(&b), Refusal::ManifestInvalid);
        let b = forge(&k, |_, m, _| m["v"] = serde_json::json!(3));
        assert_eq!(refusal(&b), Refusal::UnsupportedVersion);
        // v1 carrying post-quantum fields is not a valid v1 file.
        let k1 = key("pq_shape_v1");
        let b = forge(&k1, |_, m, _| {
            m["pq_alg"] = Value::String("ml-dsa-65".into())
        });
        assert_eq!(refusal(&b), Refusal::ManifestInvalid);
    }

    #[test]
    fn load_update_key_makes_both_keys_and_signs_v2() {
        let d = std::env::temp_dir().join(format!("nexus_nxu_pqload_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let path = d.join(KEY_DIR).join(KEY_FILE);
        let k = load_update_key(&path).unwrap();
        assert!(path.is_file());
        assert!(d.join(KEY_DIR).join(crate::pq_signing::KEY_FILE).is_file());
        let again = load_update_key(&path).unwrap();
        assert_eq!(
            k.pq().unwrap().public_key_hex(),
            again.pq().unwrap().public_key_hex()
        );
        let v = verify(&good(&k), &base(), &VerifyPolicy::at(NOW)).unwrap();
        assert_eq!(v.manifest.v, 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}
