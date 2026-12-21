// =============================================================================
// File: crates/nexus-bench/src/registry.rs
// Purpose: the canonical benchmark registry (plan row NBS-1): one entry per benchmark with its version, capability
//          axis, model types (signatures), metric kind, floor and ceiling for gap-closed normalisation, an optional
//          human-expert marker, tier, harness and source URL. Compiled in from data/benchmarks-v1.json.
// Inputs / trust boundaries: the JSON is part of the source tree (trusted at build time) but is still checked at
//          load so a bad edit fails the tests instead of producing wrong scores.
// Outputs: an immutable `Registry`.
// Security controls: CWE-20 (every entry validated: id shape, finite numbers, floor != ceiling, known axis and
//          signature names, https URL), CWE-400 (bounded entry count). NIST SI-10.
// Dependencies: serde_json; nexus-share's https URL check.
// =============================================================================

//! Benchmark registry.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::profile::{AXES, SIGNATURES};

/// Registry format id.
pub const FORMAT: &str = "nexus-bench-registry-v1";
/// Most benchmarks a registry may list.
pub const MAX_BENCHMARKS: usize = 4_096;

const BUILTIN: &str = include_str!("../data/benchmarks-v1.json");

/// How a benchmark's raw value maps onto the gap-closed scale (plan section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    /// Higher is better, linear between floor and ceiling (accuracy, pass@1, nDCG, F1).
    Accuracy,
    /// Lower is better, log scale between floor (weak) and ceiling (best) (WER, FID, FAD, Chamfer).
    Error,
    /// A rating on a fixed scale, linear between floor and ceiling (judge rubric, MOS).
    Rating,
    /// Bradley-Terry / Elo rating; mapped to the mean win probability against anchors floor, middle and ceiling.
    Elo,
    /// Win rate against a reference (0.5 = indistinguishable from the reference).
    Winrate,
}

/// Benchmark tier (plan section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Core,
    Hard,
    Extreme,
    Preference,
}

/// One registry entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Benchmark {
    /// Canonical id, `[a-z0-9][a-z0-9-]{0,63}`.
    pub id: String,
    /// Benchmark version this entry's floor and ceiling were set for.
    pub version: String,
    pub title: String,
    /// Capability axis (one of [`AXES`]).
    pub axis: String,
    /// Model types it applies to (each one of [`SIGNATURES`]).
    pub signatures: Vec<String>,
    pub metric: MetricKind,
    pub floor: f64,
    pub ceiling: f64,
    /// Human-expert level, shown as a marker; not a ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human: Option<f64>,
    pub tier: Tier,
    /// Harness that runs it on the network (`import-only` when it can only be imported).
    pub harness: String,
    pub url: String,
    /// Quality factor q_b in thousandths, 250..=1000 (saturation, contamination, discrimination).
    pub quality_milli: u32,
    /// Unit the raw value is given in.
    pub unit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    scoring_version: String,
    benchmarks: Vec<Benchmark>,
}

/// The loaded registry.
#[derive(Debug, Clone)]
pub struct Registry {
    pub scoring_version: String,
    by_id: BTreeMap<String, Benchmark>,
}

/// True for a lowercase id of `a-z0-9-`, starting with a letter or digit, at most `max` bytes.
pub fn id_ok(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn check(b: &Benchmark) -> Result<(), String> {
    let e = |c: &str| Err(format!("{c}:{}", b.id));
    if !id_ok(&b.id, 64) {
        return Err("bad_id".into());
    }
    if b.version.is_empty() || b.version.len() > 32 || b.title.is_empty() || b.title.len() > 120 {
        return e("bad_text");
    }
    if !AXES.contains(&b.axis.as_str()) {
        return e("unknown_axis");
    }
    if b.signatures.is_empty()
        || b.signatures
            .iter()
            .any(|s| !SIGNATURES.contains(&s.as_str()))
    {
        return e("unknown_signature");
    }
    // SECURITY: finite numbers only; NaN or infinity would poison every score that uses them (CWE-20).
    if !b.floor.is_finite() || !b.ceiling.is_finite() || b.floor == b.ceiling {
        return e("bad_bounds");
    }
    if b.human.is_some_and(|h| !h.is_finite()) {
        return e("bad_human");
    }
    match b.metric {
        // Error metrics improve downwards and are scored on a log scale, so both bounds must be positive.
        MetricKind::Error if !(b.floor > b.ceiling && b.ceiling > 0.0) => {
            return e("bad_error_bounds")
        }
        MetricKind::Accuracy | MetricKind::Rating | MetricKind::Elo | MetricKind::Winrate
            if b.floor > b.ceiling =>
        {
            return e("bad_bounds_order")
        }
        _ => {}
    }
    if !(250..=1000).contains(&b.quality_milli) {
        return e("bad_quality");
    }
    if !nexus_share::manifest::https_url_ok(&b.url) {
        return e("bad_url");
    }
    if !id_ok(&b.harness, 48) {
        return e("bad_harness");
    }
    Ok(())
}

impl Registry {
    /// Parses and checks a registry file.
    ///
    /// # Errors
    /// `bad_json`, `bad_format`, `too_many`, `duplicate:<id>` and the per-entry codes of the checks.
    pub fn parse(text: &str) -> Result<Self, String> {
        let f: File = serde_json::from_str(text).map_err(|_| "bad_json")?;
        if f.format != FORMAT {
            return Err("bad_format".into());
        }
        if f.benchmarks.len() > MAX_BENCHMARKS {
            return Err("too_many".into());
        }
        let mut by_id = BTreeMap::new();
        for b in f.benchmarks {
            check(&b)?;
            if by_id.contains_key(&b.id) {
                return Err(format!("duplicate:{}", b.id));
            }
            by_id.insert(b.id.clone(), b);
        }
        Ok(Self {
            scoring_version: f.scoring_version,
            by_id,
        })
    }

    /// The compiled-in registry.
    ///
    /// # Panics
    /// Never in a released build: the unit tests load the same text.
    pub fn builtin() -> Self {
        Self::parse(BUILTIN).expect("built-in registry is valid")
    }

    pub fn get(&self, id: &str) -> Option<&Benchmark> {
        self.by_id.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Benchmark> {
        self.by_id.values()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_loads_and_covers_every_signature() {
        let r = Registry::builtin();
        assert!(r.len() >= 90);
        for s in SIGNATURES {
            assert!(
                r.iter().any(|b| b.signatures.iter().any(|x| x == s)),
                "no benchmark for {s}"
            );
        }
        assert_eq!(r.get("livecodebench").unwrap().axis, "coding");
    }

    #[test]
    fn bad_entries_are_refused() {
        let base = r#"{"format":"nexus-bench-registry-v1","scoring_version":"x","benchmarks":[{"id":"a","version":"1","title":"A","axis":"coding","signatures":["t2t"],"metric":"accuracy","floor":0.0,"ceiling":1.0,"tier":"core","harness":"h","url":"https://example.org/a","quality_milli":1000,"unit":"fraction"}]}"#;
        assert!(Registry::parse(base).is_ok());
        for (from, to, code) in [
            ("\"coding\"", "\"cooking\"", "unknown_axis"),
            ("[\"t2t\"]", "[\"t2x\"]", "unknown_signature"),
            ("\"ceiling\":1.0", "\"ceiling\":0.0", "bad_bounds"),
            ("https://example.org/a", "http://example.org/a", "bad_url"),
            (
                "\"quality_milli\":1000",
                "\"quality_milli\":10",
                "bad_quality",
            ),
            (
                "\"metric\":\"accuracy\"",
                "\"metric\":\"error\"",
                "bad_error_bounds",
            ),
        ] {
            let err = Registry::parse(&base.replace(from, to)).unwrap_err();
            assert!(err.starts_with(code), "{err} vs {code}");
        }
        let dup = base.replace("}]}", "},{\"id\":\"a\",\"version\":\"1\",\"title\":\"A\",\"axis\":\"coding\",\"signatures\":[\"t2t\"],\"metric\":\"accuracy\",\"floor\":0.0,\"ceiling\":1.0,\"tier\":\"core\",\"harness\":\"h\",\"url\":\"https://example.org/a\",\"quality_milli\":1000,\"unit\":\"fraction\"}]}");
        assert_eq!(Registry::parse(&dup).unwrap_err(), "duplicate:a");
    }
}
