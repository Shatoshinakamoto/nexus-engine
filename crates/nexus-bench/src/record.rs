// =============================================================================
// File: crates/nexus-bench/src/record.rs
// Purpose: the two signed record formats of network benchmark scoring (plan rows NBS-1 and NBS-20):
//          - `nexus-bench-result-v1`: one benchmark run by a network provider on one exact model artefact (CID),
//            with its config, value, interval, optional per-item scores and the producer's signature;
//          - `nexus-bench-import-v1`: one published score (vendor model card, third-party leaderboard, Hugging Face
//            eval results) with full source citation, provenance tier and the importer's signature.
//          Also renders the citation line shown next to every imported number (plan section 7.2).
// Inputs / trust boundaries: record bytes from providers, importers, gateways and hubs are UNTRUSTED.
// Outputs: `VerifiedResult` / `VerifiedImport` with the signer key; citation text.
// Security controls:
//   - CWE-347 / NIST SI-7: hybrid Ed25519 (+ optional ML-DSA-65) signature over the canonical record without `sig`;
//     the bytes must already be canonical so one record has exactly one signed text.
//   - CWE-20 / CWE-400: size cap before parsing, every field shape-checked, values bounded, item lists capped.
//   - Values are integers in millionths (`*_micro`): canonical JSON refuses floats (one number = one spelling).
//   - CWE-918: source URLs are only checked (https, no user info or port) and printed, never fetched here.
//   - CWE-117: free text has no control characters, so it cannot forge log or terminal lines.
// Dependencies: serde/serde_json, ring (Ed25519), nexus-pq-sign (hybrid envelope), nexus-share (canonical JSON,
//          https URL check).
// =============================================================================

//! Signed result and import records.

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nexus_pq_sign::hybrid::{self, Policy, Presented};
use nexus_pq_sign::mldsa::PqSigningKey;
use nexus_share::canonical::canonical;
use nexus_share::manifest::https_url_ok;

use crate::registry::id_ok;

/// Result record format id and signature domain.
pub const RESULT_FORMAT: &str = "nexus-bench-result-v1";
/// Import record format id and signature domain.
pub const IMPORT_FORMAT: &str = "nexus-bench-import-v1";
/// Largest record accepted.
pub const MAX_RECORD: usize = 512 * 1024;
/// Most per-item scores one result may carry.
pub const MAX_ITEMS: usize = 20_000;
/// Largest absolute value in millionths (10^12 = one million in the raw unit).
pub const MAX_MICRO: i64 = 1_000_000_000_000_000;

/// Hybrid signature fields (same shape as every NEXUS signed format).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigFields {
    pub public_key: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// How the benchmark was run (network results).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunConfig {
    pub shots: u32,
    pub chain_of_thought: bool,
    pub tools: bool,
    /// Thinking or effort setting as the runtime names it (`off`, `low`, `high`, a token budget, ...).
    pub thinking: String,
    /// Sampling temperature in thousandths (0 = greedy).
    pub temperature_milli: u32,
    pub seed: u64,
    pub harness: String,
    pub harness_version: String,
}

/// Whether the model was freshly loaded for a run (VID-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunState {
    /// Nothing of the model or prompt was held from earlier work.
    Cold,
    /// The model was already loaded.
    Warm,
}

/// Speed and resource facts of one run (NBS-12, plan section 6.9).
///
/// Shown beside the capability score and never folded into it (owner triangle rule 2026-12-13: Speed,
/// Accuracy and Usage are each kept visible). All fields are whole numbers so the record stays in canonical
/// JSON without floats.
///
/// Security: every field is range-checked in [`UsageFacts::check`] so a hostile record cannot carry absurd
/// values into a division or a rendered table (CWE-20, CWE-369).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageFacts {
    /// Wall-clock time spent on model calls for all items, in milliseconds.
    pub wall_ms: u64,
    /// Prompt tokens sent to the model over all items (as the runtime counts them).
    pub prompt_tokens: u64,
    /// Tokens the model generated over all items.
    pub completion_tokens: u64,
    /// Median time to first token, in milliseconds, when the runner measured it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_token_ms_p50: Option<u64>,
    /// Peak resident memory of the model process, in MiB, when the runner measured it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_memory_mib: Option<u64>,
    /// VID-7: cold or warm run, as the runner saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_state: Option<RunState>,
    /// VID-7: prompt tokens the runtime answered from its prompt cache (`prompt_cache_hit_tokens`), over all items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_prompt_tokens: Option<u64>,
    /// VID-7: lowest free memory the operating system reported during the run, in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_memory_mib: Option<u64>,
}

/// Upper bound for a run's wall time: 30 days.
const MAX_WALL_MS: u64 = 30 * 24 * 3_600_000;
/// Upper bound for token counts in one record (a trillion).
const MAX_TOKENS: u64 = 1_000_000_000_000;

impl UsageFacts {
    /// True when more than half of the prompt tokens came from the prompt cache. Such a run mostly measured the
    /// cache, so its speed is shown with a mark and left out of the speed figures that compare models (VID-7).
    #[must_use]
    pub fn repeated_prompt(&self) -> bool {
        self.cached_prompt_tokens
            .is_some_and(|c| c > self.prompt_tokens / 2)
    }

    /// Range checks.
    ///
    /// # Errors
    /// `bad_usage` when a field is zero where it must not be, or out of range.
    pub fn check(&self) -> Result<(), String> {
        let ok = self.wall_ms > 0
            && self.wall_ms <= MAX_WALL_MS
            && self.prompt_tokens <= MAX_TOKENS
            && self.completion_tokens <= MAX_TOKENS
            && self.first_token_ms_p50.is_none_or(|v| v <= MAX_WALL_MS)
            // SECURITY: 64 TiB cap keeps the value meaningful and bounded (CWE-20).
            && self.peak_memory_mib.is_none_or(|v| v > 0 && v <= 64 * 1024 * 1024)
            && self.min_free_memory_mib.is_none_or(|v| v <= 64 * 1024 * 1024)
            && self.cached_prompt_tokens.is_none_or(|v| v <= self.prompt_tokens)
            // A cold run has no cached prompt: a record claiming both contradicts itself.
            && (self.run_state != Some(RunState::Cold) || self.cached_prompt_tokens.unwrap_or(0) == 0);
        if ok {
            Ok(())
        } else {
            Err("bad_usage".into())
        }
    }
}

/// A network benchmark result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultRecord {
    pub format: String,
    /// CID of the exact model artefact (one quantisation, one merge, one base + adapter).
    pub model_cid: String,
    /// Display name of the model.
    pub model_name: String,
    /// Canonical benchmark id (registry).
    pub benchmark: String,
    pub benchmark_version: String,
    /// SHA-256 of the benchmark pack's item data, lowercase hex.
    pub data_sha256: String,
    pub config: RunConfig,
    /// Raw value in millionths of the registry unit.
    pub value_micro: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_low_micro: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_high_micro: Option<i64>,
    pub n_items: u32,
    /// Per-item scores in millionths (for bootstrap intervals and IRT), in item order. Optional.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub item_scores_micro: Vec<i64>,
    /// Hardware class as advertised by the provider (`cpu-avx2-32g`, `gpu-24g`, ...).
    pub hardware: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: String,
    /// Speed and usage facts (NBS-12); optional so records made before it still verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// Provenance tier of an imported number (plan section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ImportTier {
    /// Independent third party that ran the evaluation itself.
    I1,
    /// The model's own vendor or author.
    I2,
    /// Community claim; shown, never scored.
    I3,
}

/// Where an imported number came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub url: String,
    pub publisher: String,
    pub title: String,
    /// `YYYY-MM-DD` when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<String>,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub retrieved_at: String,
    /// SHA-256 of the fetched page or file, lowercase hex.
    pub sha256: String,
    /// Where in the source the number is (table, row, column, or a short quote).
    pub locator: String,
    /// Licence or terms of the data (`CC-BY-4.0`, `quote-with-citation`, ...).
    pub licence: String,
}

/// The config as the source states it (`None` = not stated).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatedConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shots: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_k: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// An imported published score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRecord {
    pub format: String,
    /// Model id as the source names it (vendor id and version string).
    pub model_id: String,
    /// Catalog CID when the model is in the catalog (open weights); absent for closed API models.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_cid: Option<String>,
    /// Benchmark name exactly as the source writes it.
    pub source_benchmark: String,
    /// Canonical benchmark id it maps to.
    pub benchmark: String,
    /// Benchmark version as the source states it (or `unstated`).
    pub benchmark_version: String,
    pub value_micro: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_low_micro: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_high_micro: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n_items: Option<u32>,
    #[serde(default)]
    pub config: StatedConfig,
    pub source: Source,
    pub tier: ImportTier,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// A result whose checks and signature passed.
#[derive(Debug, Clone)]
pub struct VerifiedResult {
    pub record: ResultRecord,
    /// Producer's Ed25519 key, lowercase hex.
    pub producer_key: String,
}

/// An import whose checks and signature passed.
#[derive(Debug, Clone)]
pub struct VerifiedImport {
    pub record: ImportRecord,
    /// Importer's Ed25519 key, lowercase hex.
    pub importer_key: String,
}

pub(crate) fn text_ok(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    // SECURITY: no control characters (CWE-117 log/terminal injection), bounded length (CWE-400).
    n >= min && n <= max && !s.chars().any(char::is_control) && s.trim() == s
}

pub(crate) fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
pub fn time_ok(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

fn date_ok(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && [0, 1, 2, 3, 5, 6, 8, 9]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

fn micro_ok(v: i64) -> bool {
    (-MAX_MICRO..=MAX_MICRO).contains(&v)
}

fn interval_ok(v: i64, lo: Option<i64>, hi: Option<i64>) -> bool {
    match (lo, hi) {
        (None, None) => true,
        // SECURITY: an interval must contain its value; a lying interval would distort scores and flags (CWE-20).
        (Some(l), Some(h)) => micro_ok(l) && micro_ok(h) && l <= v && v <= h,
        _ => false,
    }
}

pub(crate) fn cid_ok(c: &str) -> bool {
    nexus_share::cid::Cid::parse(c).is_ok()
}

/// Converts millionths to the raw unit.
pub fn from_micro(v: i64) -> f64 {
    v as f64 / 1_000_000.0
}

/// Converts a raw value to millionths (rounded), refusing non-finite or out-of-range values.
///
/// # Errors
/// `bad_value`.
pub fn to_micro(v: f64) -> Result<i64, String> {
    let m = (v * 1_000_000.0).round();
    if !m.is_finite() || m.abs() > MAX_MICRO as f64 {
        return Err("bad_value".into());
    }
    Ok(m as i64)
}

fn payload_without_sig<T: Serialize>(r: &T) -> Result<Vec<u8>, String> {
    let mut v = serde_json::to_value(r).map_err(|_| "encode_failed")?;
    if let Value::Object(m) = &mut v {
        m.remove("sig");
    }
    canonical(&v).map_err(String::from)
}

pub(crate) fn sign_into<T: Serialize>(
    domain: &str,
    r: &T,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
) -> Result<SigFields, String> {
    let payload = payload_without_sig(r)?;
    let s = hybrid::sign(domain, ed, pq, &payload)?;
    Ok(SigFields {
        public_key: s.public_key,
        signature: s.signature,
        pq_alg: s.pq_alg,
        pq_public_key: s.pq_public_key,
        pq_signature: s.pq_signature,
    })
}

pub(crate) fn verify_sig<T: Serialize>(
    domain: &str,
    r: &T,
    sig: &SigFields,
    policy: Policy,
) -> Result<String, String> {
    let payload = payload_without_sig(r)?;
    let checked = hybrid::verify(
        domain,
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &payload,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(checked.public_key)
}

/// Parses bytes that must already be canonical JSON.
pub(crate) fn parse_canonical<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, String> {
    // SECURITY: size cap before parsing (CWE-400).
    if bytes.len() > MAX_RECORD {
        return Err("too_big".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    // SECURITY: only the canonical text is accepted, so a signature covers exactly one text (CWE-347).
    if canonical(&v).map_err(String::from)? != bytes {
        return Err("not_canonical".into());
    }
    serde_json::from_value(v).map_err(|_| "bad_json".into())
}

impl ResultRecord {
    /// Checks every field.
    ///
    /// # Errors
    /// A short code naming the first bad field.
    pub fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != RESULT_FORMAT {
            return e("bad_format");
        }
        if !cid_ok(&self.model_cid) {
            return e("bad_model_cid");
        }
        if !text_ok(&self.model_name, 1, 200) {
            return e("bad_model_name");
        }
        if !id_ok(&self.benchmark, 64) || !text_ok(&self.benchmark_version, 1, 32) {
            return e("bad_benchmark");
        }
        if !hex_ok(&self.data_sha256, 64) {
            return e("bad_data_sha256");
        }
        let c = &self.config;
        if c.shots > 1_000
            || c.temperature_milli > 5_000
            || !text_ok(&c.thinking, 1, 32)
            || !id_ok(&c.harness, 48)
            || !text_ok(&c.harness_version, 1, 64)
        {
            return e("bad_config");
        }
        if !micro_ok(self.value_micro)
            || !interval_ok(self.value_micro, self.ci_low_micro, self.ci_high_micro)
        {
            return e("bad_value");
        }
        if self.n_items == 0 || self.n_items as usize > 10_000_000 {
            return e("bad_n_items");
        }
        if self.item_scores_micro.len() > MAX_ITEMS
            || (!self.item_scores_micro.is_empty()
                && self.item_scores_micro.len() != self.n_items as usize)
            || self.item_scores_micro.iter().any(|v| !micro_ok(*v))
        {
            return e("bad_items");
        }
        if !id_ok(&self.hardware, 48) {
            return e("bad_hardware");
        }
        if !time_ok(&self.created_at) {
            return e("bad_created_at");
        }
        if let Some(u) = &self.usage {
            u.check()?;
        }
        Ok(())
    }

    /// Signs in place and returns the final canonical bytes.
    ///
    /// # Errors
    /// Check failures, canonical-form errors, `bad_domain`, `pq-sign-failed`.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        self.sig = Some(sign_into(RESULT_FORMAT, self, ed, pq)?);
        canonical(&serde_json::to_value(&*self).map_err(|_| "encode_failed")?).map_err(String::from)
    }
}

/// Parses and verifies a result record.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, signature refusal codes.
pub fn verify_result(bytes: &[u8], policy: Policy) -> Result<VerifiedResult, String> {
    let r: ResultRecord = parse_canonical(bytes)?;
    let sig = r.sig.clone().ok_or("unsigned")?;
    r.check()?;
    let producer_key = verify_sig(RESULT_FORMAT, &r, &sig, policy)?;
    Ok(VerifiedResult {
        record: r,
        producer_key,
    })
}

impl ImportRecord {
    /// Checks every field.
    ///
    /// # Errors
    /// A short code naming the first bad field.
    pub fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != IMPORT_FORMAT {
            return e("bad_format");
        }
        if !text_ok(&self.model_id, 1, 200) {
            return e("bad_model_id");
        }
        if self.model_cid.as_deref().is_some_and(|c| !cid_ok(c)) {
            return e("bad_model_cid");
        }
        if !text_ok(&self.source_benchmark, 1, 120)
            || !id_ok(&self.benchmark, 64)
            || !text_ok(&self.benchmark_version, 1, 32)
        {
            return e("bad_benchmark");
        }
        if !micro_ok(self.value_micro)
            || !interval_ok(self.value_micro, self.ci_low_micro, self.ci_high_micro)
        {
            return e("bad_value");
        }
        if self.n_items == Some(0) {
            return e("bad_n_items");
        }
        let c = &self.config;
        let opt_text = |o: &Option<String>, max| o.as_deref().is_none_or(|s| text_ok(s, 1, max));
        if c.shots.is_some_and(|s| s > 1_000)
            || c.pass_k.is_some_and(|k| k == 0 || k > 1_000)
            || !opt_text(&c.thinking, 32)
            || !opt_text(&c.judge, 120)
            || !opt_text(&c.notes, 300)
        {
            return e("bad_config");
        }
        let s = &self.source;
        // SECURITY: https only, no user info or port; the URL is printed as a citation, never fetched here (CWE-918).
        if !https_url_ok(&s.url) {
            return e("bad_source_url");
        }
        if !text_ok(&s.publisher, 1, 120)
            || !text_ok(&s.title, 1, 300)
            || !text_ok(&s.locator, 1, 300)
            || !text_ok(&s.licence, 1, 64)
        {
            return e("bad_source_text");
        }
        if s.published.as_deref().is_some_and(|d| !date_ok(d)) || !time_ok(&s.retrieved_at) {
            return e("bad_source_date");
        }
        if !hex_ok(&s.sha256, 64) {
            return e("bad_source_sha256");
        }
        if !time_ok(&self.created_at) {
            return e("bad_created_at");
        }
        Ok(())
    }

    /// Signs in place and returns the final canonical bytes.
    ///
    /// # Errors
    /// Check failures, canonical-form errors, `bad_domain`, `pq-sign-failed`.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        self.sig = Some(sign_into(IMPORT_FORMAT, self, ed, pq)?);
        canonical(&serde_json::to_value(&*self).map_err(|_| "encode_failed")?).map_err(String::from)
    }

    /// The citation line shown next to the number (plan section 7.2), for example
    /// `Epoch AI, "Benchmarking Hub", published 2026-12-20, retrieved 2026-12-21, https://... (CC-BY-4.0)`.
    pub fn citation(&self) -> String {
        let s = &self.source;
        let published = s
            .published
            .as_deref()
            .map(|d| format!(", published {d}"))
            .unwrap_or_default();
        format!(
            "{}, \"{}\"{published}, retrieved {}, {} ({}; {})",
            s.publisher,
            s.title,
            &s.retrieved_at[..10],
            s.url,
            s.licence,
            match self.tier {
                ImportTier::I1 => "imported, independent",
                ImportTier::I2 => "imported, self-reported",
                ImportTier::I3 => "unverified claim",
            }
        )
    }
}

/// Parses and verifies an import record.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, signature refusal codes.
pub fn verify_import(bytes: &[u8], policy: Policy) -> Result<VerifiedImport, String> {
    let r: ImportRecord = parse_canonical(bytes)?;
    let sig = r.sig.clone().ok_or("unsigned")?;
    r.check()?;
    let importer_key = verify_sig(IMPORT_FORMAT, &r, &sig, policy)?;
    Ok(VerifiedImport {
        record: r,
        importer_key,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    pub(crate) fn key() -> Ed25519KeyPair {
        let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap()
    }

    pub(crate) const CID: &str = "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq";

    pub(crate) fn result(bench: &str, value: f64) -> ResultRecord {
        ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: CID.into(),
            model_name: "Qwen2.5-Coder-1.5B-Instruct Q4_K_M".into(),
            benchmark: bench.into(),
            benchmark_version: "1".into(),
            data_sha256: "ab".repeat(32),
            config: RunConfig {
                shots: 0,
                chain_of_thought: false,
                tools: false,
                thinking: "off".into(),
                temperature_milli: 0,
                seed: 0,
                harness: "nexus-lcb".into(),
                harness_version: "3589a9e".into(),
            },
            value_micro: to_micro(value).unwrap(),
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: 4,
            item_scores_micro: vec![],
            hardware: "cpu-avx2-16g".into(),
            created_at: "2026-12-21T09:00:00Z".into(),
            usage: None,
            sig: None,
        }
    }

    pub(crate) fn import(bench: &str, value: f64, tier: ImportTier) -> ImportRecord {
        ImportRecord {
            format: IMPORT_FORMAT.into(),
            model_id: "vendor/model-x-2026-10".into(),
            model_cid: None,
            source_benchmark: "GPQA Diamond".into(),
            benchmark: bench.into(),
            benchmark_version: "unstated".into(),
            value_micro: to_micro(value).unwrap(),
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: Some(198),
            config: StatedConfig {
                thinking: Some("high".into()),
                ..StatedConfig::default()
            },
            source: Source {
                url: "https://example.org/model-x-system-card".into(),
                publisher: "Vendor X".into(),
                title: "Model X system card".into(),
                published: Some("2026-10-02".into()),
                retrieved_at: "2026-12-21T08:00:00Z".into(),
                sha256: "cd".repeat(32),
                locator: "Table 3, row GPQA Diamond".into(),
                licence: "quote-with-citation".into(),
            },
            tier,
            created_at: "2026-12-21T08:01:00Z".into(),
            sig: None,
        }
    }

    #[test]
    fn result_round_trip_and_tamper() {
        let k = key();
        let mut r = result("livecodebench", 0.25);
        r.item_scores_micro = vec![1_000_000, 0, 0, 0];
        let bytes = r.sign(&k, None).unwrap();
        let v = verify_result(&bytes, Policy::default()).unwrap();
        assert_eq!(v.record.value_micro, 250_000);
        assert_eq!(
            v.producer_key,
            hex::encode(ring::signature::KeyPair::public_key(&k).as_ref())
        );
        // Changing the value breaks the signature.
        let t = String::from_utf8(bytes.clone())
            .unwrap()
            .replace("250000", "950000");
        assert_eq!(
            verify_result(t.as_bytes(), Policy::default()).unwrap_err(),
            "bad_signature"
        );
        // Pretty-printed (non-canonical) bytes are refused.
        let pretty =
            serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&bytes).unwrap()).unwrap();
        assert_eq!(
            verify_result(&pretty, Policy::default()).unwrap_err(),
            "not_canonical"
        );
    }

    #[test]
    fn result_checks() {
        let k = key();
        let mut r = result("livecodebench", 0.25);
        r.ci_low_micro = Some(300_000);
        r.ci_high_micro = Some(400_000);
        assert_eq!(r.sign(&k, None).unwrap_err(), "bad_value");
        let mut r = result("livecodebench", 0.25);
        r.item_scores_micro = vec![0, 0];
        assert_eq!(r.sign(&k, None).unwrap_err(), "bad_items");
        let mut r = result("livecodebench", 0.25);
        r.model_name = "bad\nname".into();
        assert_eq!(r.sign(&k, None).unwrap_err(), "bad_model_name");
        let mut r = result("livecodebench", 0.25);
        r.model_cid = "not-a-cid".into();
        assert_eq!(r.sign(&k, None).unwrap_err(), "bad_model_cid");
        assert_eq!(to_micro(f64::NAN).unwrap_err(), "bad_value");
    }

    #[test]
    fn a_repeated_prompt_run_is_flagged_and_a_cold_cached_one_refused() {
        let facts = |run_state, cached| UsageFacts {
            wall_ms: 1_000,
            prompt_tokens: 4_000,
            completion_tokens: 100,
            first_token_ms_p50: None,
            peak_memory_mib: None,
            run_state,
            cached_prompt_tokens: cached,
            min_free_memory_mib: Some(512),
        };
        assert!(facts(Some(RunState::Warm), Some(3_900)).repeated_prompt());
        // A shared system prompt (half or less) is normal reuse, not a repeat.
        assert!(!facts(Some(RunState::Warm), Some(2_000)).repeated_prompt());
        assert!(!facts(None, None).repeated_prompt());
        assert!(facts(Some(RunState::Warm), Some(3_900)).check().is_ok());
        assert!(facts(Some(RunState::Cold), Some(0)).check().is_ok());
        assert!(facts(Some(RunState::Cold), Some(1)).check().is_err());
        assert!(facts(None, Some(4_001)).check().is_err());
    }

    #[test]
    fn usage_facts_are_signed_and_checked() {
        let k = key();
        let mut r = result("livecodebench", 0.25);
        r.usage = Some(UsageFacts {
            wall_ms: 61_500,
            prompt_tokens: 4_000,
            completion_tokens: 1_200,
            first_token_ms_p50: Some(180),
            peak_memory_mib: None,
            run_state: None,
            cached_prompt_tokens: None,
            min_free_memory_mib: None,
        });
        let bytes = r.sign(&k, None).unwrap();
        let v = verify_result(&bytes, Policy::default()).unwrap();
        assert_eq!(v.record.usage.as_ref().unwrap().completion_tokens, 1_200);
        // Usage is covered by the signature.
        let t = String::from_utf8(bytes).unwrap().replace("61500", "1500");
        assert_eq!(
            verify_result(t.as_bytes(), Policy::default()).unwrap_err(),
            "bad_signature"
        );
        // Zero wall time (would divide by zero) and absurd memory are refused.
        let mut r = result("livecodebench", 0.25);
        r.usage = Some(UsageFacts {
            wall_ms: 0,
            prompt_tokens: 0,
            completion_tokens: 0,
            first_token_ms_p50: None,
            peak_memory_mib: None,
            run_state: None,
            cached_prompt_tokens: None,
            min_free_memory_mib: None,
        });
        assert_eq!(r.sign(&k, None).unwrap_err(), "bad_usage");
        let mut r = result("livecodebench", 0.25);
        r.usage = Some(UsageFacts {
            wall_ms: 1,
            prompt_tokens: 0,
            completion_tokens: 0,
            first_token_ms_p50: None,
            peak_memory_mib: Some(u64::MAX),
            run_state: None,
            cached_prompt_tokens: None,
            min_free_memory_mib: None,
        });
        assert_eq!(r.sign(&k, None).unwrap_err(), "bad_usage");
        // Unknown usage fields are refused, not ignored.
        let mut r = result("livecodebench", 0.25);
        r.usage = Some(UsageFacts {
            wall_ms: 5,
            prompt_tokens: 1,
            completion_tokens: 1,
            first_token_ms_p50: None,
            peak_memory_mib: None,
            run_state: None,
            cached_prompt_tokens: None,
            min_free_memory_mib: None,
        });
        let b = String::from_utf8(r.sign(&k, None).unwrap())
            .unwrap()
            .replace("\"wall_ms\":5", "\"wall_ms\":5,\"x\":1");
        assert!(verify_result(b.as_bytes(), Policy::default()).is_err());
    }

    #[test]
    fn import_round_trip_and_citation() {
        let k = key();
        let mut i = import("gpqa-diamond", 0.871, ImportTier::I2);
        let bytes = i.sign(&k, None).unwrap();
        let v = verify_import(&bytes, Policy::default()).unwrap();
        let c = v.record.citation();
        assert!(c.starts_with(
            "Vendor X, \"Model X system card\", published 2026-10-02, retrieved 2026-12-21"
        ));
        assert!(c.ends_with("(quote-with-citation; imported, self-reported)"));
        let mut bad = import("gpqa-diamond", 0.871, ImportTier::I2);
        bad.source.url = "http://example.org/x".into();
        assert_eq!(bad.sign(&k, None).unwrap_err(), "bad_source_url");
        let mut bad = import("gpqa-diamond", 0.871, ImportTier::I2);
        bad.source.url = "https://user@example.org/x".into();
        assert_eq!(bad.sign(&k, None).unwrap_err(), "bad_source_url");
        let mut bad = import("gpqa-diamond", 0.871, ImportTier::I2);
        bad.source.sha256 = "zz".into();
        assert_eq!(bad.sign(&k, None).unwrap_err(), "bad_source_sha256");
    }
}
