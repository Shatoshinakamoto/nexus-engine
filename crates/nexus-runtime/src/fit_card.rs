// =============================================================================
// fit_card.rs — shareable, signed fit cards: machine, model, measured (RTM-4, AR-08)
// =============================================================================
//
// Purpose: a small JSON format that says "this machine", "this model" and "this model
//          measured on this machine at these settings", so desktops, the swarm and P2P-AI
//          gateways can share fit evidence (RTM-19 routes on it). The measured card follows
//          the arena-nexus-engine runtime-evidence-v0 lessons (AR-08, arena ch.47): full
//          identities (machine, model, runtime settings, numerics, sampler, workload), raw
//          per-run samples instead of one summary number, unknown values stay `null`, and a
//          prediction can never be written into a measured card.
//
// Inputs:  `HardwareProfile` (machine card), model facts supplied by the caller (model
//          card), bench reports supplied by the caller (measured card); card JSON read
//          from files or the network (untrusted, see `parse_and_verify`).
// Outputs: `FitCard` JSON; schema in docs/files/fit-card-v1.schema.json.
//
// Opt-in / removal: used only by `nexus-fit --card ...` and callers that ask for it.
//          Remove with this file and its `pub mod` line in lib.rs.
//
// Security controls:
//   - RTM-SR-3 / CWE-200: no usernames, paths or hostnames. Every string field is
//     restricted to [A-Za-z0-9._+:-] (no '/', '\\', spaces or '@'), so a path or an e-mail
//     cannot be stored; the machine id is a salted SHA-256, never a hostname.
//   - CWE-20 / ASVS V5: `deny_unknown_fields`, fixed format tag, bounded strings, maps and
//     arrays, hex fields checked for length and charset, integers only (no floats, so the
//     signed bytes are canonical, CWE-1286).
//   - CWE-400: card files capped at 64 KiB before parsing.
//   - NIST SI-7 / SC-13: Ed25519 signature (ring, via media_signing) over a domain prefix
//     plus canonical JSON (nxu::canonical: sorted keys, integers only). Verification
//     checks the key id against the carried public key; WHO may be trusted is the caller's
//     policy (allow-list of key ids), not this module's.
//   - NIST AU-10: the card body carries its own `created_at`; editing any field breaks the
//     signature.
//
// Dependencies: serde/serde_json, sha2, hex, ring (all already in this crate).
// =============================================================================

use crate::media_signing::{MarkSignature, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Format tag of every card.
pub const FORMAT: &str = "nexus-fit-card-v1";
/// Domain separation prefix of the signed bytes.
const SIG_PREFIX: &[u8] = b"NEXUS-FIT-CARD-v1\0";
/// Largest card accepted for parsing (bytes).
pub const MAX_CARD_BYTES: usize = 64 * 1024;
/// Longest free-text identifier (architecture, dtype names, settings values).
const MAX_STR: usize = 64;
/// Most measured runs in one card.
const MAX_RUNS: usize = 64;
/// Most map entries (dtype mix, settings).
const MAX_MAP: usize = 32;
/// Runtime settings a measured card may record (all change speed, none are secrets).
pub const SETTINGS_ALLOW_LIST: &[&str] = &[
    "NEXUS_CPU_KERNELS",
    "NEXUS_EXACT_TRANSPOSED_HSUM",
    "NEXUS_MATVEC_THREADS",
    "NEXUS_MATVEC_POOL",
    "NEXUS_MATVEC_SHARDS_PER_THREAD",
    "NEXUS_KV_DTYPE",
    "NEXUS_SPECULATIVE",
    "NEXUS_SPEC_DRAFT",
    "NEXUS_SPEC_ADAPTIVE",
    "NEXUS_BATCHED_FORWARD",
    "NEXUS_PARALLEL_ATTENTION",
    "NEXUS_GPU_LAYERS",
];

/// A card: format tag, creation time, one body, optional signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FitCard {
    pub format: String,
    /// Unix seconds when the card was made.
    pub created_at: i64,
    pub card: CardBody,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<MarkSignature>,
}

/// The three card kinds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body", rename_all = "snake_case")]
pub enum CardBody {
    Machine(MachineCard),
    Model(ModelCard),
    Measured(MeasuredCard),
}

/// What a machine can do, with no identifying names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineCard {
    /// Salted SHA-256 (64 hex) of the hardware facts; stable per signing key.
    pub machine_id: String,
    pub arch: String,
    pub os: String,
    pub simd: String,
    pub sockets: u32,
    pub physical_cores: u32,
    pub logical_cpus: u32,
    pub performance_cores: Option<u32>,
    pub efficiency_cores: Option<u32>,
    pub l3_total_kib: Option<u64>,
    pub numa_nodes: u32,
    /// Total RAM rounded to whole GiB (exact bytes would fingerprint more).
    pub ram_total_gib: u32,
    /// Measured peak read bandwidth, MB/s; `null` = not measured.
    pub mem_bandwidth_mb_s: Option<u64>,
    pub bandwidth_knee_threads: Option<u32>,
}

/// What a model file needs, from its header only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCard {
    /// SHA-256 (64 hex) of the file, or of its header when `hash_scope` is `header`.
    pub model_sha256: String,
    /// `file` or `header`.
    pub hash_scope: String,
    pub file_bytes: u64,
    pub architecture: String,
    pub params: u64,
    /// Stored tensor bytes per dtype name (e.g. `Q8_0`).
    pub dtype_bytes: BTreeMap<String, u64>,
    pub resident_bytes: u64,
    pub active_bytes_per_token: u64,
    pub kv_bytes_per_token: u64,
    /// `(used, total)` experts for MoE models.
    pub moe_experts: Option<(u64, u64)>,
}

/// Runtime identity of a measurement: engine version and speed-relevant settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIdentity {
    pub engine: String,
    pub engine_version: String,
    /// Short commit, when known.
    pub git_commit: Option<String>,
    /// Allow-listed `NEXUS_*` settings that were set; unset ones are absent.
    pub settings: BTreeMap<String, String>,
    /// `cpu` or `gpu` (from the bench report).
    pub backend: String,
    /// Weight layout the engine used (`q8_0`, `f16`, ...).
    pub quant_policy: String,
}

/// Workload identity: what was asked, without the text itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    /// SHA-256 of the prompt token ids (little-endian u32s).
    pub prompt_sha256: String,
    pub prompt_tokens: u64,
    pub generated_tokens: u64,
    /// `greedy` is the only sampler the bench path uses today.
    pub sampler: String,
}

/// One measured run, integers only (microseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSample {
    pub ttft_us: u64,
    pub total_us: u64,
    pub generated_tokens: u64,
}

/// A measurement of one model on one machine. Holds measured values only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredCard {
    pub machine_id: String,
    pub model_sha256: String,
    pub runtime: RuntimeIdentity,
    pub workload: Workload,
    pub runs: Vec<RunSample>,
    /// SHA-256 of the generated token ids of the first run (equality checks across machines).
    pub tokens_sha256: String,
    /// Peak resident memory; `null` = not measured (never estimated).
    pub rss_peak_bytes: Option<u64>,
    /// Quality score from a real eval; `null` = not measured.
    pub quality_milli: Option<u64>,
    /// RTM-6 (PRC-45b): measured forward-pass time in microseconds for W tokens of one sequence, index = W
    /// (index 0 is 0), from `batch_width::measure_width_costs`. Empty = not measured; omitted from the JSON then, so
    /// older cards and their signatures are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub width_cost_us: Vec<u64>,
    /// RTM-6 (PRC-45b): batch width for parallel chats chosen by Fibonacci search on measured throughput
    /// (`batch_width::choose_batch_width`); `null`/absent = not measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_width: Option<u64>,
}

impl MeasuredCard {
    /// Median decode speed over the runs in tokens per second x 1000 (derived on read,
    /// never stored, so a card cannot claim a summary its samples do not support).
    pub fn median_decode_milli_tok_s(&self) -> Option<u64> {
        let mut v: Vec<u64> = self
            .runs
            .iter()
            .filter(|r| r.total_us > r.ttft_us && r.generated_tokens > 1)
            .map(|r| (r.generated_tokens - 1) * 1_000_000_000 / (r.total_us - r.ttft_us))
            .collect();
        if v.is_empty() {
            return None;
        }
        v.sort_unstable();
        Some(v[v.len() / 2])
    }
}

/// SHA-256 hex of bytes.
pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// SHA-256 hex of token ids as little-endian u32s.
pub fn token_ids_sha256(ids: &[u32]) -> String {
    let mut h = Sha256::new();
    for id in ids {
        h.update(id.to_le_bytes());
    }
    hex::encode(h.finalize())
}

/// Builds a machine card from a hardware profile.
///
/// `salt` makes `machine_id` unlinkable across signers: pass the signing key's public key
/// bytes to keep the id stable per key, or random bytes for a one-off card.
pub fn machine_card(hw: &crate::hardware::HardwareProfile, salt: &[u8]) -> MachineCard {
    let t = hw.cpu_topology.clone().unwrap_or_default();
    let mut c = MachineCard {
        machine_id: String::new(),
        arch: clean(&hw.arch),
        os: clean(&hw.os),
        simd: clean(&hw.active_simd),
        sockets: t.sockets.max(1) as u32,
        physical_cores: t.physical_cores.max(1) as u32,
        logical_cpus: t.logical_cpus.max(hw.cpu_logical_cores).max(1) as u32,
        performance_cores: t.performance_cores.map(|v| v as u32),
        efficiency_cores: t.efficiency_cores.map(|v| v as u32),
        l3_total_kib: t.l3_total_kib,
        numa_nodes: t.numa_nodes.len().max(1) as u32,
        ram_total_gib: ((hw.total_ram_bytes + (1 << 29)) >> 30) as u32,
        mem_bandwidth_mb_s: hw.mem_bandwidth.as_ref().map(|m| m.peak_mb_s),
        bandwidth_knee_threads: hw.mem_bandwidth.as_ref().map(|m| m.knee_threads as u32),
    };
    // SECURITY: salted hash of hardware facts only; no hostname or user data (RTM-SR-3).
    let mut h = Sha256::new();
    h.update(b"nexus-fit-machine-v1\0");
    h.update(salt);
    h.update(
        format!(
            "{}|{}|{}|{}|{}|{}|{:?}|{}",
            c.arch,
            c.os,
            c.sockets,
            c.physical_cores,
            c.logical_cpus,
            c.numa_nodes,
            c.l3_total_kib,
            c.ram_total_gib
        )
        .as_bytes(),
    );
    c.machine_id = hex::encode(h.finalize());
    c
}

/// Replaces characters outside the allowed set with `_` and truncates (for values that
/// come from the OS or a model header).
pub fn clean(s: &str) -> String {
    s.chars()
        .take(MAX_STR)
        .map(|c| if allowed_char(c) { c } else { '_' })
        .collect()
}

fn allowed_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | ':' | '-')
}

/// SECURITY: identifier allow-list (CWE-20, CWE-200: no path separators, spaces or '@').
fn ok_str(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_STR && s.chars().all(allowed_char)
}

fn ok_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl FitCard {
    /// Wraps a body in an unsigned card stamped with the current time.
    pub fn new(card: CardBody) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self {
            format: FORMAT.into(),
            created_at: now,
            card,
            sig: None,
        }
    }

    /// Kind name (`machine`, `model`, `measured`).
    pub fn kind(&self) -> &'static str {
        match self.card {
            CardBody::Machine(_) => "machine",
            CardBody::Model(_) => "model",
            CardBody::Measured(_) => "measured",
        }
    }

    /// Structural validation of every field. Fixed error strings (no input echoed).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.format != FORMAT {
            return Err("format-unknown");
        }
        // 2020-01-01 .. 2100-01-01.
        if !(1_577_836_800..=4_102_444_800).contains(&self.created_at) {
            return Err("created-at-out-of-range");
        }
        match &self.card {
            CardBody::Machine(m) => {
                if !ok_hex64(&m.machine_id)
                    || !ok_str(&m.arch)
                    || !ok_str(&m.os)
                    || !ok_str(&m.simd)
                {
                    return Err("machine-field-invalid");
                }
                let counts_ok = (1..=64).contains(&m.sockets)
                    && (1..=65_536).contains(&m.physical_cores)
                    && (m.physical_cores..=65_536).contains(&m.logical_cpus)
                    && (1..=1_024).contains(&m.numa_nodes)
                    && m.ram_total_gib <= 1 << 20;
                if !counts_ok {
                    return Err("machine-count-out-of-range");
                }
            }
            CardBody::Model(m) => {
                if !ok_hex64(&m.model_sha256)
                    || !matches!(m.hash_scope.as_str(), "file" | "header")
                    || !ok_str(&m.architecture)
                    || m.dtype_bytes.len() > MAX_MAP
                    || !m.dtype_bytes.keys().all(|k| ok_str(k))
                {
                    return Err("model-field-invalid");
                }
                if let Some((used, total)) = m.moe_experts {
                    if used == 0 || used > total || total > 4_096 {
                        return Err("model-moe-invalid");
                    }
                }
            }
            CardBody::Measured(m) => {
                if !ok_hex64(&m.machine_id)
                    || !ok_hex64(&m.model_sha256)
                    || !ok_hex64(&m.tokens_sha256)
                    || !ok_hex64(&m.workload.prompt_sha256)
                {
                    return Err("measured-hash-invalid");
                }
                let r = &m.runtime;
                let ids_ok = ok_str(&r.engine)
                    && ok_str(&r.engine_version)
                    && r.git_commit.as_deref().is_none_or(ok_str)
                    && ok_str(&r.backend)
                    && ok_str(&r.quant_policy)
                    && ok_str(&m.workload.sampler);
                if !ids_ok {
                    return Err("measured-identity-invalid");
                }
                // SECURITY: only allow-listed setting names, clean values (CWE-20, CWE-200).
                if r.settings.len() > MAX_MAP
                    || !r
                        .settings
                        .iter()
                        .all(|(k, v)| SETTINGS_ALLOW_LIST.contains(&k.as_str()) && ok_str(v))
                {
                    return Err("measured-settings-invalid");
                }
                if m.runs.is_empty() || m.runs.len() > MAX_RUNS {
                    return Err("measured-runs-count");
                }
                // A run must be physically possible: TTFT inside total, at most one hour.
                if !m.runs.iter().all(|s| {
                    s.total_us > 0 && s.ttft_us <= s.total_us && s.total_us <= 3_600_000_000
                }) {
                    return Err("measured-run-invalid");
                }
                // SECURITY: bounded, physically possible width table and batch width (CWE-20, CWE-400).
                let wc = &m.width_cost_us;
                if !wc.is_empty()
                    && (wc.len() > crate::batch_width::MAX_MEASURED_WIDTH + 1
                        || wc[0] != 0
                        || wc[1..].iter().any(|&us| us == 0 || us > 600_000_000))
                {
                    return Err("measured-width-costs-invalid");
                }
                if m.batch_width
                    .is_some_and(|b| b == 0 || b > crate::batch_width::MAX_BATCH_SEARCH as u64)
                {
                    return Err("measured-batch-width-invalid");
                }
            }
        }
        Ok(())
    }

    /// The exact bytes the signature covers: prefix + canonical JSON without `sig`.
    fn signed_bytes(&self) -> Result<Vec<u8>, &'static str> {
        let mut v = serde_json::to_value(self).map_err(|_| "card-encode")?;
        v.as_object_mut().ok_or("card-encode")?.remove("sig");
        let canon = crate::nxu::canonical(&v).map_err(|_| "card-not-canonical")?;
        let mut out = SIG_PREFIX.to_vec();
        out.extend_from_slice(canon.as_bytes());
        Ok(out)
    }

    /// Validates, then signs (replacing any earlier signature).
    pub fn sign(&mut self, key: &SigningKey) -> Result<(), &'static str> {
        self.sig = None;
        self.validate()?;
        let bytes = self.signed_bytes()?;
        self.sig = Some(key.sign(&bytes));
        Ok(())
    }

    /// Checks structure and, when present, the signature. Returns the signer's key id
    /// (`None` for an unsigned card). Trusting that key id is the caller's decision.
    pub fn verify(&self) -> Result<Option<String>, &'static str> {
        self.validate()?;
        match &self.sig {
            None => Ok(None),
            Some(sig) => {
                let bytes = self.signed_bytes()?;
                crate::media_signing::verify(sig, &bytes).map(Some)
            }
        }
    }
}

/// Parses untrusted card bytes (size-capped) and verifies them.
///
/// # Security
/// Size cap before parsing (CWE-400); `deny_unknown_fields` and `validate` (CWE-20);
/// signature check (NIST SI-7). Errors are fixed strings.
pub fn parse_and_verify(bytes: &[u8]) -> Result<(FitCard, Option<String>), &'static str> {
    if bytes.len() > MAX_CARD_BYTES {
        return Err("card-too-large");
    }
    let card: FitCard = serde_json::from_slice(bytes).map_err(|_| "card-malformed")?;
    let key = card.verify()?;
    Ok((card, key))
}

/// RTM-6 (PRC-45b): a measured card's `width_cost_us` as the adaptive scheduler's cost table (milliseconds per width,
/// 0 = not measured). Entries past the table are ignored.
pub fn width_cost_table(m: &MeasuredCard) -> crate::spec_adaptive::CostTable {
    let mut t = [0.0; crate::spec_adaptive::MAX_WIDTH + 1];
    for (w, &us) in m
        .width_cost_us
        .iter()
        .enumerate()
        .skip(1)
        .take(crate::spec_adaptive::MAX_WIDTH)
    {
        t[w] = us as f64 / 1000.0;
    }
    t
}

/// Reads the model card embedded in a `.nxm` v2 file's SEG 0 (`fit_card` key, written by
/// `nexus-ollama compile-nxm --fit-card`, RTM-4). `Ok(None)` when the file has no card.
///
/// Only Page 0 and SEG 0 are read (`nexus_ollama::compile_nxm_v2::read_nxm_v2_seg0_json`, capped at 16 MiB), so
/// this works for models of any size.
///
/// # Errors
/// Fixed strings: `nxm-unreadable` (not an `.nxm` v2 file or bad SEG 0), `card-*` from [`parse_and_verify`],
/// `card-not-model` when the embedded card is a machine or measured card.
///
/// # Security
/// The card goes through the same size cap, `deny_unknown_fields`, validation and signature check as a card file
/// (CWE-20, CWE-400, NIST SI-7). SEG 0 integrity itself is checked only by a full-file verify
/// (`verify_nxm_v2_preimage_sha256`); an unsigned embedded card is therefore advisory, a signed one is
/// self-authenticating and the caller decides which key ids to trust.
pub fn nxm_model_card(
    path: &std::path::Path,
) -> Result<Option<(FitCard, Option<String>)>, &'static str> {
    let seg0 =
        nexus_ollama::compile_nxm_v2::read_nxm_v2_seg0_json(path).map_err(|_| "nxm-unreadable")?;
    let v: serde_json::Value = serde_json::from_str(&seg0).map_err(|_| "nxm-unreadable")?;
    let Some(card) = v.get("fit_card") else {
        return Ok(None);
    };
    let bytes = serde_json::to_vec(card).map_err(|_| "card-malformed")?;
    let (card, key) = parse_and_verify(&bytes)?;
    if !matches!(card.card, CardBody::Model(_)) {
        return Err("card-not-model");
    }
    Ok(Some((card, key)))
}

/// Reads allow-listed `NEXUS_*` settings from the environment (cleaned values).
pub fn settings_from_env() -> BTreeMap<String, String> {
    SETTINGS_ALLOW_LIST
        .iter()
        .filter_map(|k| {
            let v = std::env::var(k).ok()?;
            let v = clean(v.trim());
            (!v.is_empty()).then(|| (k.to_string(), v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("nexus-fitcard-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d)
            .unwrap_or_else(|_| panic!("Failed to create temp dir: {}", d.display()));
        let k = SigningKey::load_or_create_at(&d.join("ed25519.pk8"))
            .expect("Failed to load or create signing key");
        let _ = std::fs::remove_dir_all(&d);
        k
    }

    fn measured() -> FitCard {
        FitCard::new(CardBody::Measured(MeasuredCard {
            width_cost_us: Vec::new(),
            batch_width: None,
            machine_id: "a".repeat(64),
            model_sha256: "b".repeat(64),
            runtime: RuntimeIdentity {
                engine: "nexus-runtime".into(),
                engine_version: "0.1.0".into(),
                git_commit: Some("8a315ea".into()),
                settings: [("NEXUS_CPU_KERNELS".to_string(), "exact".to_string())].into(),
                backend: "cpu".into(),
                quant_policy: "q8_0".into(),
            },
            workload: Workload {
                prompt_sha256: token_ids_sha256(&[1, 2, 3]),
                prompt_tokens: 3,
                generated_tokens: 48,
                sampler: "greedy".into(),
            },
            runs: vec![
                RunSample {
                    ttft_us: 100_000,
                    total_us: 1_100_000,
                    generated_tokens: 48,
                },
                RunSample {
                    ttft_us: 90_000,
                    total_us: 1_090_000,
                    generated_tokens: 48,
                },
                RunSample {
                    ttft_us: 95_000,
                    total_us: 2_095_000,
                    generated_tokens: 48,
                },
            ],
            tokens_sha256: token_ids_sha256(&[9, 9]),
            rss_peak_bytes: None,
            quality_milli: None,
        }))
    }

    #[test]
    fn sign_verify_roundtrip_and_tamper_detection() {
        let k = key();
        let mut c = measured();
        c.sign(&k).unwrap();
        let json = serde_json::to_vec(&c).unwrap();
        let (back, kid) = parse_and_verify(&json).unwrap();
        assert_eq!(kid.as_deref(), Some(k.key_id().as_str()));
        assert_eq!(back, c);
        // Any edit breaks the signature.
        let mut t = c.clone();
        if let CardBody::Measured(m) = &mut t.card {
            m.runs[0].total_us += 1;
        }
        assert_eq!(t.verify(), Err("signature-invalid"));
        // Unsigned cards verify structurally with no key id.
        let u = measured();
        assert_eq!(u.verify(), Ok(None));
    }

    #[test]
    fn hostile_cards_are_refused() {
        let ok = serde_json::to_value(measured()).unwrap();
        // Unknown field (e.g. an "estimate" smuggled into a measured card).
        let mut v = ok.clone();
        v["card"]["body"]["predicted_tok_s"] = 99.into();
        assert_eq!(
            parse_and_verify(v.to_string().as_bytes()).unwrap_err(),
            "card-malformed"
        );
        // A path in a string field.
        let mut v = ok.clone();
        v["card"]["body"]["runtime"]["engine"] = "/home/someone/bin".into();
        assert_eq!(
            parse_and_verify(v.to_string().as_bytes()).unwrap_err(),
            "measured-identity-invalid"
        );
        // A setting outside the allow-list.
        let mut v = ok.clone();
        v["card"]["body"]["runtime"]["settings"]["HF_TOKEN"] = "x".into();
        assert_eq!(
            parse_and_verify(v.to_string().as_bytes()).unwrap_err(),
            "measured-settings-invalid"
        );
        // Impossible run.
        let mut v = ok.clone();
        v["card"]["body"]["runs"][0]["ttft_us"] = 9_000_000.into();
        assert_eq!(
            parse_and_verify(v.to_string().as_bytes()).unwrap_err(),
            "measured-run-invalid"
        );
        // Floats are not canonical and are refused by the integer fields.
        let mut v = ok.clone();
        v["card"]["body"]["runs"][0]["ttft_us"] = 1.5.into();
        assert!(parse_and_verify(v.to_string().as_bytes()).is_err());
        // Oversized input.
        assert_eq!(
            parse_and_verify(&vec![b' '; MAX_CARD_BYTES + 1]).unwrap_err(),
            "card-too-large"
        );
        // Wrong format tag.
        let mut v = ok;
        v["format"] = "nexus-fit-card-v0".into();
        assert_eq!(
            parse_and_verify(v.to_string().as_bytes()).unwrap_err(),
            "format-unknown"
        );
    }

    #[test]
    fn machine_card_has_no_names_and_salted_id() {
        let hw = crate::hardware::HardwareProfile::probe();
        let a = machine_card(&hw, b"salt-a");
        let b = machine_card(&hw, b"salt-b");
        assert_ne!(a.machine_id, b.machine_id);
        assert_eq!(a.machine_id, machine_card(&hw, b"salt-a").machine_id);
        let c = FitCard::new(CardBody::Machine(a));
        c.verify().unwrap();
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains('/') && !json.contains('\\'));
    }

    #[test]
    fn median_decode_is_derived_from_samples() {
        let c = measured();
        let CardBody::Measured(m) = &c.card else {
            unreachable!()
        };
        // Runs: 47 tokens in 1.0 s, 1.0 s, 2.0 s -> median 47 tok/s.
        assert_eq!(m.median_decode_milli_tok_s(), Some(47_000));
    }

    #[test]
    fn committed_fixture_cards_verify() {
        // Cards made by `nexus-fit --card ... --sign` in the cloud (2026-12-07). They must keep
        // verifying on every machine and after every format change.
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/fit_cards");
        for kind in ["machine", "model", "measured"] {
            let bytes = std::fs::read(dir.join(format!("{kind}.json"))).unwrap();
            let (card, key) = parse_and_verify(&bytes).unwrap();
            assert_eq!(card.kind(), kind);
            assert!(key.is_some());
        }
    }

    #[test]
    fn clean_strips_separators() {
        assert_eq!(clean("C:\\Users\\x y@z"), "C:_Users_x_y_z");
        assert_eq!(clean(&"a".repeat(200)).len(), MAX_STR);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn measured_card_keeps_width_costs_and_batch_width_signed() {
        // PRC-45b: the fields round-trip, are covered by the signature, and are omitted when empty.
        let plain = serde_json::to_string(&measured()).unwrap();
        assert!(
            !plain.contains("width_cost_us") && !plain.contains("batch_width"),
            "old cards unchanged"
        );
        let mut c = measured();
        if let CardBody::Measured(m) = &mut c.card {
            m.width_cost_us = vec![0, 9000, 25000, 31000];
            m.batch_width = Some(14);
        }
        c.sign(&key()).unwrap();
        let bytes = serde_json::to_vec(&c).unwrap();
        let (back, k) = parse_and_verify(&bytes).unwrap();
        assert!(k.is_some());
        let CardBody::Measured(m) = &back.card else {
            unreachable!()
        };
        let t = width_cost_table(m);
        assert_eq!((t[1], t[3], t[4]), (9.0, 31.0, 0.0));
        // SECURITY: an edited width table breaks the signature (NIST SI-7).
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["card"]["body"]["batch_width"] = serde_json::json!(64);
        assert!(parse_and_verify(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    #[test]
    fn impossible_width_tables_are_refused() {
        for (wc, bw) in [
            (vec![5u64, 1], None),           // index 0 must be 0
            (vec![0u64, 0], None),           // a measured width cannot take 0 us
            (vec![0u64; 18], None),          // longer than 16 widths
            (vec![0u64, 700_000_000], None), // over 10 minutes
            (Vec::new(), Some(0u64)),        // batch width 0
            (Vec::new(), Some(65u64)),       // above the search range
        ] {
            let mut c = measured();
            if let CardBody::Measured(m) = &mut c.card {
                m.width_cost_us = wc.clone();
                m.batch_width = bw;
            }
            assert!(c.validate().is_err(), "{wc:?} {bw:?}");
        }
    }
}
