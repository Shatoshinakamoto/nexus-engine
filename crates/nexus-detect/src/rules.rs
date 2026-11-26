// =============================================================================
// File: crates/nexus-detect/src/rules.rs
// Purpose: Stage 4 of detection, the rule engine (`UNX-DET-04`, page 04
//          section 6): applies a declarative rule pack to the facts gathered by
//          stages 1 to 3 and returns tags with confidence, trust and evidence.
// Inputs:  A rule pack (JSON) and `Facts` (format, metadata, tensor table).
// Outputs: `RuleOutcome`: chosen tags per layer, every rule hit, the pack digest
//          and a polyglot flag when unrelated rule families fire together.
// Trust boundary: A user-supplied pack is untrusted data and can only produce
//          `guessed` tags; the built-in pack is reviewed repository data. Facts
//          come from untrusted files.
// Security controls:
//   - Rules are data: conditions are a closed set (format, key exists, key
//     matches, shape at axis, rank, dtype, counts, metadata equals). A rule cannot
//     run code, read files or reach the network (page 04 section 6).
//   - CWE-1333 (ReDoS): patterns use the `regex` crate, whose finite-automaton
//     matcher runs in linear time without backtracking; pattern length and
//     compiled size are capped, and tensor names longer than 4096 bytes are not
//     matched.
//   - CWE-400: caps on rule count, condition count and emitted tags.
//   - Integrity: the pack's SHA-256 is computed at load and reported with every
//     outcome, so a Tag Record names the exact pack that produced it.
//   - Determinism (page 04 principle 6): rules run in id order; ties are broken by
//     trust, then confidence, then rule id.
// Dependencies: regex (workspace-pinned, linear-time), sha2 (workspace-pinned,
//          FIPS 180-4 SHA-256), serde, serde_json.
// =============================================================================

//! Declarative rule engine (`UNX-DET-04`).

use std::collections::{BTreeMap, BTreeSet};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sniff::Trust;
use crate::{DetectError, Result};

/// Most rules in one pack.
pub const MAX_RULES: usize = 10_000;
/// Most conditions in one rule (all kinds together).
pub const MAX_CONDITIONS: usize = 64;
/// Longest pattern, in bytes.
pub const MAX_PATTERN_LEN: usize = 512;
/// Longest tensor or metadata name a pattern is matched against.
pub const MAX_MATCHED_NAME: usize = 4096;
/// Most tags one rule may emit.
pub const MAX_EMIT: usize = 16;
/// Compiled size cap for one pattern (bytes of automaton).
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Where a pack came from. User packs can only produce `guessed` tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackOrigin {
    /// Shipped with the application and reviewed like code.
    Builtin,
    /// Supplied by the user; untrusted data.
    User,
}

/// One tensor in the normalised view rules see (safetensors dimension order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensorFact {
    /// dtype label as the format writes it.
    pub dtype: String,
    /// Shape, outermost first (GGUF shapes are reversed before they get here).
    pub shape: Vec<u64>,
}

/// The facts a rule can test.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Facts {
    /// Format id from the sniffer.
    pub format: Option<String>,
    /// Declared metadata as text (numbers and booleans rendered as text).
    pub metadata: BTreeMap<String, String>,
    /// Tensor table by name.
    pub tensors: BTreeMap<String, TensorFact>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawPack {
    pack_id: String,
    version: String,
    rules: Vec<Rule>,
}

/// Comparison for counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CountOp {
    /// Equal.
    #[serde(rename = "==")]
    Eq,
    /// Greater or equal.
    #[serde(rename = ">=")]
    Ge,
    /// Less or equal.
    #[serde(rename = "<=")]
    Le,
}

/// `shape_at`: the size of one axis of one tensor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShapeAt {
    /// Tensor name.
    pub key: String,
    /// Axis, 0 = outermost.
    pub axis: usize,
    /// Required size.
    pub equals: u64,
}

/// `rank`: the number of dimensions of one tensor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rank {
    /// Tensor name.
    pub key: String,
    /// Required number of dimensions.
    pub equals: usize,
}

/// `dtype`: the element type of one tensor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DtypeIs {
    /// Tensor name.
    pub key: String,
    /// Required dtype label.
    pub equals: String,
}

/// `count`: how many tensors match a pattern (or all tensors without one).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Count {
    /// Optional linear-time pattern over tensor names.
    #[serde(default)]
    pub pattern: Option<String>,
    /// Comparison.
    pub op: CountOp,
    /// Value compared with.
    pub value: u64,
}

/// `metadata_equals`: a declared metadata key has a given value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaEq {
    /// Metadata key.
    pub key: String,
    /// Required value (exact, case-sensitive).
    pub equals: String,
}

/// The conditions of a rule. All present conditions must hold.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    /// The format id is one of these.
    #[serde(default)]
    pub format: Vec<String>,
    /// Every listed tensor exists.
    #[serde(default)]
    pub key_exists: Vec<String>,
    /// For every pattern, at least one tensor name matches.
    #[serde(default)]
    pub key_matches: Vec<String>,
    /// Every listed axis has the given size.
    #[serde(default)]
    pub shape_at: Vec<ShapeAt>,
    /// Every listed tensor has the given rank.
    #[serde(default)]
    pub rank: Vec<Rank>,
    /// Every listed tensor has the given dtype.
    #[serde(default)]
    pub dtype: Vec<DtypeIs>,
    /// Every count comparison holds.
    #[serde(default)]
    pub count: Vec<Count>,
    /// Every listed metadata key has the given value.
    #[serde(default)]
    pub metadata_equals: Vec<MetaEq>,
}

impl When {
    /// True when the rule tests only the format and declared metadata, never the
    /// tensor structure. Such a hit is a declared fact, not a derived one
    /// (page 03 section 3, `UNX-SR-09`).
    pub fn metadata_only(&self) -> bool {
        self.key_exists.is_empty()
            && self.key_matches.is_empty()
            && self.shape_at.is_empty()
            && self.rank.is_empty()
            && self.dtype.is_empty()
            && self.count.is_empty()
    }

    fn len(&self) -> usize {
        self.format.len().min(1)
            + self.key_exists.len()
            + self.key_matches.len()
            + self.shape_at.len()
            + self.rank.len()
            + self.dtype.len()
            + self.count.len()
            + self.metadata_equals.len()
    }
}

/// A tag a rule emits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Emit {
    /// Tag layer (page 03: `modality`, `task`, `role`, `arch`, `base`, ...).
    pub layer: String,
    /// Tag value.
    pub value: String,
}

/// One rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable id.
    pub id: String,
    /// Family for the polyglot check (for example `text`, `image`, `speech`).
    pub family: String,
    /// One-line human explanation.
    pub explain: String,
    /// Conditions.
    pub when: When,
    /// Tags emitted when all conditions hold.
    pub emit: Vec<Emit>,
    /// Confidence in 0..=1.
    pub confidence: f64,
}

/// A validated, compiled rule pack.
#[derive(Debug, Clone)]
pub struct RulePack {
    /// Pack id.
    pub pack_id: String,
    /// Pack version.
    pub version: String,
    /// SHA-256 of the pack bytes, lower-case hex.
    pub sha256: String,
    /// Origin of the pack.
    pub origin: PackOrigin,
    rules: Vec<(Rule, Vec<Regex>, Vec<Option<Regex>>)>,
}

fn compile(p: &str) -> Result<Regex> {
    if p.len() > MAX_PATTERN_LEN {
        return Err(DetectError::Registry(format!(
            "pattern longer than {MAX_PATTERN_LEN} bytes"
        )));
    }
    // SECURITY: finite-automaton regex, linear time, capped size (CWE-1333, CWE-400).
    RegexBuilder::new(p)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| DetectError::Registry(format!("bad pattern: {e}")))
}

impl RulePack {
    /// Parses, validates and compiles a pack.
    ///
    /// # Errors
    /// [`DetectError::Registry`] for malformed JSON, unknown fields, too many rules or
    /// conditions, an empty rule, a duplicate id, a confidence outside 0..=1, too many
    /// emitted tags, or a bad pattern.
    pub fn from_json(json: &str, origin: PackOrigin) -> Result<Self> {
        let sha256 = Sha256::digest(json.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let raw: RawPack =
            serde_json::from_str(json).map_err(|e| DetectError::Registry(e.to_string()))?;
        if raw.rules.len() > MAX_RULES {
            return Err(DetectError::Registry("too many rules".into()));
        }
        let mut ids = BTreeSet::new();
        let mut rules = Vec::with_capacity(raw.rules.len());
        for r in raw.rules {
            if !ids.insert(r.id.clone()) {
                return Err(DetectError::Registry(format!("duplicate rule id {}", r.id)));
            }
            let n = r.when.len();
            if n == 0 || n > MAX_CONDITIONS {
                return Err(DetectError::Registry(format!(
                    "rule {} has {n} conditions",
                    r.id
                )));
            }
            if !(0.0..=1.0).contains(&r.confidence) || r.emit.is_empty() || r.emit.len() > MAX_EMIT
            {
                return Err(DetectError::Registry(format!(
                    "rule {} confidence or emit out of range",
                    r.id
                )));
            }
            let km = r
                .when
                .key_matches
                .iter()
                .map(|p| compile(p))
                .collect::<Result<Vec<_>>>()?;
            let cm = r
                .when
                .count
                .iter()
                .map(|c| c.pattern.as_deref().map(compile).transpose())
                .collect::<Result<Vec<_>>>()?;
            rules.push((r, km, cm));
        }
        // Deterministic order regardless of file order.
        rules.sort_by(|a, b| a.0.id.cmp(&b.0.id));
        Ok(Self {
            pack_id: raw.pack_id,
            version: raw.version,
            sha256,
            origin,
            rules,
        })
    }

    /// Number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when the pack has no rules.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// A rule that matched, with the evidence it saw.
#[derive(Debug, Clone, Serialize)]
pub struct RuleHit {
    /// Rule id.
    pub rule_id: String,
    /// Rule family.
    pub family: String,
    /// Human explanation.
    pub explain: String,
    /// Confidence.
    pub confidence: f64,
    /// Tags emitted.
    pub emit: Vec<Emit>,
    /// One line per condition that held.
    pub evidence: Vec<String>,
    /// True when the rule looked only at declared metadata (see [`When::metadata_only`]).
    pub metadata_only: bool,
}

/// A tag chosen for a layer.
#[derive(Debug, Clone, Serialize)]
pub struct ChosenTag {
    /// Layer.
    pub layer: String,
    /// Value.
    pub value: String,
    /// Trust (`guessed` for user packs and polyglots).
    pub trust: Trust,
    /// Confidence of the winning rule.
    pub confidence: f64,
    /// Rule that produced it.
    pub rule_id: String,
    /// Other values for the same layer from other rules (kept as evidence).
    pub alternatives: Vec<String>,
}

/// Result of applying a pack.
#[derive(Debug, Clone, Serialize)]
pub struct RuleOutcome {
    /// Pack id, version and digest, so the record names the pack exactly.
    pub pack_id: String,
    /// Pack version.
    pub pack_version: String,
    /// Pack SHA-256.
    pub pack_sha256: String,
    /// One chosen tag per (layer, value) winner, sorted by layer.
    pub tags: Vec<ChosenTag>,
    /// Every matching rule, in id order.
    pub hits: Vec<RuleHit>,
    /// True when rules of two or more families matched.
    pub polyglot: bool,
}

fn matches_name(re: &Regex, name: &str) -> bool {
    name.len() <= MAX_MATCHED_NAME && re.is_match(name)
}

fn match_rule(rule: &Rule, km: &[Regex], cm: &[Option<Regex>], f: &Facts) -> Option<Vec<String>> {
    let w = &rule.when;
    let mut ev = Vec::new();
    if !w.format.is_empty() {
        let fmt = f.format.as_deref()?;
        if !w.format.iter().any(|x| x == fmt) {
            return None;
        }
        ev.push(format!("format is {fmt}"));
    }
    for k in &w.key_exists {
        f.tensors.get(k)?;
        ev.push(format!("tensor {k} exists"));
    }
    for (p, re) in w.key_matches.iter().zip(km) {
        let hit = f.tensors.keys().find(|n| matches_name(re, n))?;
        ev.push(format!("tensor {hit} matches /{p}/"));
    }
    for s in &w.shape_at {
        let t = f.tensors.get(&s.key)?;
        if t.shape.get(s.axis) != Some(&s.equals) {
            return None;
        }
        ev.push(format!("{}[{}] = {}", s.key, s.axis, s.equals));
    }
    for r in &w.rank {
        if f.tensors.get(&r.key)?.shape.len() != r.equals {
            return None;
        }
        ev.push(format!("{} has rank {}", r.key, r.equals));
    }
    for d in &w.dtype {
        if f.tensors.get(&d.key)?.dtype != d.equals {
            return None;
        }
        ev.push(format!("{} is {}", d.key, d.equals));
    }
    for (c, re) in w.count.iter().zip(cm) {
        let n = match re {
            Some(re) => f.tensors.keys().filter(|k| matches_name(re, k)).count() as u64,
            None => f.tensors.len() as u64,
        };
        let ok = match c.op {
            CountOp::Eq => n == c.value,
            CountOp::Ge => n >= c.value,
            CountOp::Le => n <= c.value,
        };
        if !ok {
            return None;
        }
        ev.push(format!(
            "count of {} is {n}",
            c.pattern
                .as_deref()
                .map(|p| format!("/{p}/"))
                .unwrap_or_else(|| "tensors".into())
        ));
    }
    for m in &w.metadata_equals {
        if f.metadata.get(&m.key)? != &m.equals {
            return None;
        }
        ev.push(format!("metadata {} = {}", m.key, m.equals));
    }
    Some(ev)
}

/// Applies `pack` to `facts`.
///
/// # Security
/// Pure function over data: no I/O. Linear-time pattern matching; user packs yield
/// only `guessed` tags; rules of unrelated families firing together set `polyglot`
/// and cap every tag at `guessed` (page 04 section 6).
pub fn apply(pack: &RulePack, facts: &Facts) -> RuleOutcome {
    let mut hits = Vec::new();
    for (rule, km, cm) in &pack.rules {
        if let Some(evidence) = match_rule(rule, km, cm, facts) {
            hits.push(RuleHit {
                rule_id: rule.id.clone(),
                family: rule.family.clone(),
                explain: rule.explain.clone(),
                confidence: rule.confidence,
                emit: rule.emit.clone(),
                evidence,
                metadata_only: rule.when.metadata_only(),
            });
        }
    }
    let families: BTreeSet<&str> = hits.iter().map(|h| h.family.as_str()).collect();
    let polyglot = families.len() >= 2;
    let trust = if polyglot || pack.origin == PackOrigin::User {
        Trust::Guessed
    } else {
        Trust::Derived
    };
    // Per layer: the highest confidence wins, ties broken by rule id (hits are in id order).
    let mut by_layer: BTreeMap<String, Vec<(f64, String, String)>> = BTreeMap::new();
    for h in &hits {
        for e in &h.emit {
            by_layer.entry(e.layer.clone()).or_default().push((
                h.confidence,
                h.rule_id.clone(),
                e.value.clone(),
            ));
        }
    }
    let mut tags = Vec::new();
    for (layer, mut cands) in by_layer {
        cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let (conf, rule_id, value) = cands[0].clone();
        let alternatives: BTreeSet<String> = cands
            .iter()
            .skip(1)
            .map(|c| c.2.clone())
            .filter(|v| v != &value)
            .collect();
        tags.push(ChosenTag {
            layer,
            value,
            trust,
            confidence: conf,
            rule_id,
            alternatives: alternatives.into_iter().collect(),
        });
    }
    RuleOutcome {
        pack_id: pack.pack_id.clone(),
        pack_version: pack.version.clone(),
        pack_sha256: pack.sha256.clone(),
        tags,
        hits,
        polyglot,
    }
}

/// The reviewed rule pack shipped with the application (`registry/unx-rules-v1.json`,
/// `UNX-DET-05`). Compiled in, so it cannot be swapped on disk.
const BUILTIN_RULES: &str = include_str!("../../../registry/unx-rules-v1.json");

impl RulePack {
    /// The built-in rule pack v1, parsed once.
    ///
    /// # Panics
    /// Only if the compiled-in pack is malformed, which the unit tests rule out.
    pub fn builtin() -> &'static RulePack {
        static P: std::sync::OnceLock<RulePack> = std::sync::OnceLock::new();
        P.get_or_init(|| {
            RulePack::from_json(BUILTIN_RULES, PackOrigin::Builtin)
                .expect("built-in rule pack is valid (checked by tests)")
        })
    }

    /// Every `(layer, value)` the pack can emit, for vocabulary checks.
    pub fn emitted(&self) -> BTreeSet<(String, String)> {
        self.rules
            .iter()
            .flat_map(|(r, _, _)| r.emit.iter().map(|e| (e.layer.clone(), e.value.clone())))
            .collect()
    }
}

/// Joins outcomes of built-in sources (fingerprints and the built-in pack) into
/// one outcome for the Tag Record writer.
///
/// Hits are kept in input order. Per layer the highest confidence wins, ties
/// broken by rule id. The pack reference names every input: its version is the
/// inputs' versions joined by `_`, and its digest is the SHA-256 of the lines
/// `<pack id>@<version>:<sha256>`, so a record still names the exact rules.
///
/// # Security
/// Rules of two or more unrelated families (adapters excepted, as they sit beside
/// the family they modify) set `polyglot` and cap every tag at `guessed`
/// (page 04 section 6). Any `guessed` input keeps the result at `guessed`, so a
/// user pack can never be raised by combining it.
pub fn combine(outcomes: &[RuleOutcome]) -> RuleOutcome {
    let mut hits: Vec<RuleHit> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut any_guessed = false;
    for o in outcomes {
        any_guessed |= o.polyglot || o.tags.iter().any(|t| t.trust == Trust::Guessed);
        for h in &o.hits {
            // The same rule id from two inputs is kept once.
            if seen.insert(h.rule_id.clone()) {
                hits.push(h.clone());
            }
        }
    }
    let families: BTreeSet<&str> = hits
        .iter()
        .map(|h| h.family.as_str())
        .filter(|f| *f != "adapter")
        .collect();
    let polyglot = families.len() >= 2;
    let trust = if polyglot || any_guessed {
        Trust::Guessed
    } else {
        Trust::Derived
    };
    let mut by_layer: BTreeMap<String, Vec<(f64, String, String)>> = BTreeMap::new();
    for h in &hits {
        for e in &h.emit {
            by_layer.entry(e.layer.clone()).or_default().push((
                h.confidence,
                h.rule_id.clone(),
                e.value.clone(),
            ));
        }
    }
    let mut tags = Vec::new();
    for (layer, mut cands) in by_layer {
        cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let (confidence, rule_id, value) = cands[0].clone();
        let alternatives: BTreeSet<String> = cands
            .iter()
            .skip(1)
            .map(|c| c.2.clone())
            .filter(|v| v != &value)
            .collect();
        tags.push(ChosenTag {
            layer,
            value,
            trust,
            confidence,
            rule_id,
            alternatives: alternatives.into_iter().collect(),
        });
    }
    let mut digest = Sha256::new();
    for o in outcomes {
        digest.update(format!("{}@{}:{}\n", o.pack_id, o.pack_version, o.pack_sha256).as_bytes());
    }
    RuleOutcome {
        pack_id: "nexus-builtin".into(),
        pack_version: outcomes
            .iter()
            .map(|o| o.pack_version.clone())
            .collect::<Vec<_>>()
            .join("_"),
        pack_sha256: digest
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        tags,
        hits,
        polyglot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &str = r#"{
      "pack_id": "test-pack", "version": "0.1.0",
      "rules": [
        {"id": "image.denoiser.unet-ldm.cross-attention-768", "family": "image",
         "explain": "UNet blocks with 768-wide cross-attention and 4 input channels",
         "when": {"format": ["safetensors"],
                  "key_exists": ["model.diffusion_model.input_blocks.0.0.weight"],
                  "shape_at": [
                    {"key": "model.diffusion_model.input_blocks.1.1.transformer_blocks.0.attn2.to_k.weight", "axis": 1, "equals": 768},
                    {"key": "model.diffusion_model.input_blocks.0.0.weight", "axis": 1, "equals": 4}]},
         "emit": [{"layer": "role", "value": "denoiser-unet"}, {"layer": "arch", "value": "unet-ldm"}],
         "confidence": 0.9},
        {"id": "image.lora.kohya", "family": "image",
         "explain": "kohya LoRA key pairs",
         "when": {"key_matches": ["^lora_unet_.*\\.lora_down\\.weight$"],
                  "count": [{"pattern": "\\.lora_up\\.weight$", "op": ">=", "value": 1}]},
         "emit": [{"layer": "role", "value": "lora"}], "confidence": 0.8},
        {"id": "text.llama.declared", "family": "text",
         "explain": "Declared llama architecture",
         "when": {"metadata_equals": [{"key": "general.architecture", "equals": "llama"}]},
         "emit": [{"layer": "arch", "value": "llama"}], "confidence": 0.6}
      ]}"#;

    fn t(shape: &[u64]) -> TensorFact {
        TensorFact {
            dtype: "F16".into(),
            shape: shape.to_vec(),
        }
    }

    fn unet() -> Facts {
        let mut f = Facts {
            format: Some("safetensors".into()),
            ..Facts::default()
        };
        f.tensors.insert(
            "model.diffusion_model.input_blocks.0.0.weight".into(),
            t(&[320, 4, 3, 3]),
        );
        f.tensors.insert(
            "model.diffusion_model.input_blocks.1.1.transformer_blocks.0.attn2.to_k.weight".into(),
            t(&[320, 768]),
        );
        f
    }

    #[test]
    fn rules_emit_tags_with_evidence_and_pack_digest() {
        let pack = RulePack::from_json(PACK, PackOrigin::Builtin).unwrap();
        assert_eq!(pack.len(), 3);
        let out = apply(&pack, &unet());
        assert_eq!(out.pack_sha256.len(), 64);
        assert_eq!(out.hits.len(), 1);
        assert!(out.hits[0].evidence.iter().any(|e| e.contains("[1] = 768")));
        let role = out.tags.iter().find(|t| t.layer == "role").unwrap();
        assert_eq!(role.value, "denoiser-unet");
        assert_eq!(role.trust, Trust::Derived);
        assert!(!out.polyglot);

        // 8 input channels (the instruction-edit variant): the rule must not fire.
        let mut f = unet();
        f.tensors
            .get_mut("model.diffusion_model.input_blocks.0.0.weight")
            .unwrap()
            .shape[1] = 8;
        assert!(apply(&pack, &f).hits.is_empty());
    }

    #[test]
    fn user_packs_and_unrelated_families_only_guess() {
        let user = RulePack::from_json(PACK, PackOrigin::User).unwrap();
        let out = apply(&user, &unet());
        assert!(out.tags.iter().all(|t| t.trust == Trust::Guessed));

        // Image structure plus a text declaration: two families, polyglot.
        let pack = RulePack::from_json(PACK, PackOrigin::Builtin).unwrap();
        let mut f = unet();
        f.metadata
            .insert("general.architecture".into(), "llama".into());
        let out = apply(&pack, &f);
        assert!(out.polyglot);
        let arch = out.tags.iter().find(|t| t.layer == "arch").unwrap();
        assert_eq!(arch.value, "unet-ldm", "higher confidence wins");
        assert_eq!(arch.alternatives, vec!["llama".to_string()]);
        assert_eq!(arch.trust, Trust::Guessed);
    }

    #[test]
    fn hostile_names_cannot_stall_matching() {
        // SECURITY: a classic catastrophic-backtracking pattern runs in linear time (CWE-1333).
        let pack = RulePack::from_json(
            r#"{"pack_id":"p","version":"1","rules":[{"id":"r","family":"x","explain":"e",
               "when":{"key_matches":["^(a+)+$"]},"emit":[{"layer":"role","value":"v"}],"confidence":0.5}]}"#,
            PackOrigin::User,
        )
        .unwrap();
        let mut f = Facts::default();
        for i in 0..200 {
            f.tensors
                .insert(format!("{}!{i}", "a".repeat(4000)), t(&[1]));
        }
        let start = std::time::Instant::now();
        let out = apply(&pack, &f);
        assert!(out.hits.is_empty());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn malformed_packs_are_refused() {
        let wrap = |rule: &str| format!(r#"{{"pack_id":"p","version":"1","rules":[{rule}]}}"#);
        let bad = [
            // Unknown condition kind: rules cannot grow new powers.
            r#"{"id":"r","family":"x","explain":"e","when":{"exec":"rm -rf /"},"emit":[{"layer":"a","value":"b"}],"confidence":0.5}"#,
            // No conditions.
            r#"{"id":"r","family":"x","explain":"e","when":{},"emit":[{"layer":"a","value":"b"}],"confidence":0.5}"#,
            // Confidence out of range, no emit.
            r#"{"id":"r","family":"x","explain":"e","when":{"key_exists":["k"]},"emit":[{"layer":"a","value":"b"}],"confidence":1.5}"#,
            r#"{"id":"r","family":"x","explain":"e","when":{"key_exists":["k"]},"emit":[],"confidence":0.5}"#,
            // Bad and oversized patterns.
            r#"{"id":"r","family":"x","explain":"e","when":{"key_matches":["("]},"emit":[{"layer":"a","value":"b"}],"confidence":0.5}"#,
        ];
        for b in bad {
            assert!(
                RulePack::from_json(&wrap(b), PackOrigin::User).is_err(),
                "{b}"
            );
        }
        let long = format!(
            r#"{{"id":"r","family":"x","explain":"e","when":{{"key_matches":["{}"]}},"emit":[{{"layer":"a","value":"b"}}],"confidence":0.5}}"#,
            "a".repeat(MAX_PATTERN_LEN + 1)
        );
        assert!(RulePack::from_json(&wrap(&long), PackOrigin::User).is_err());
        let dup = r#"{"id":"r","family":"x","explain":"e","when":{"key_exists":["k"]},"emit":[{"layer":"a","value":"b"}],"confidence":0.5}"#;
        assert!(RulePack::from_json(&wrap(&format!("{dup},{dup}")), PackOrigin::User).is_err());
    }
}
