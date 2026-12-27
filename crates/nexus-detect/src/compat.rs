// =============================================================================
// File: crates/nexus-detect/src/compat.rs
// Purpose: Stage 5 of detection, the compatibility checker (`UNX-DET-06`,
//          page 04 section 7, page 03 section 9): decides, for a set of parts
//          (a group or a composite), which capabilities are `complete` and
//          which are `incomplete`, with a reason a person can read and the
//          missing roles. Capability rules are data
//          (`registry/unx-capabilities.json`), not code.
// Inputs:  `Part`s (component digest, roles, measured properties, base group,
//          languages, lineage tokens) and a validated capability pack.
// Outputs: `CapabilityResult`s, a per-task summary, a capability diff, and
//          `completeness` / `missing_roles` written into a Tag Record.
// Trust boundary: Part properties come from untrusted file headers; a user
//          capability pack is untrusted data. Neither can run code.
// Security controls:
//   - Fail closed (NIST SP 800-53 SI-10, CWE-1188): a check whose property,
//     base group, language or lineage is unknown makes the capability
//     `incomplete` ("cannot check ..."); only proven fits give `complete`.
//   - Lineage, not width alone (page 03 section 9.2, CWE-345): a projector of
//     the right width but without shared lineage is `incomplete`.
//   - Allow-lists (ASVS V5.1.3): roles, tasks and features in a pack must be
//     in the pinned registries; unknown fields are refused.
//   - CWE-400: caps on parts, rules, checks and pair evaluations.
//   - UNX-SR-10 / UNX-SR-11: reasons are built from registry ids and numbers;
//     string properties are display-safe and path-like values refused.
//   - Completeness is intrinsic and may be shared; machine status is not
//     produced here (page 03 section 9.1).
// Dependencies: serde, serde_json (workspace-pinned).
// =============================================================================

//! Compatibility checker (`UNX-DET-06`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::record::{looks_local, Evidence, FeatureTag, TagRecord, TaskTag, Trust, Vocabulary};
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Most parts in one group or composite.
pub const MAX_PARTS: usize = 1024;
/// Most capability rules in one pack.
pub const MAX_CAPABILITIES: usize = 1000;
/// Most checks in one capability rule.
pub const MAX_CHECKS: usize = 64;
/// Most properties on one part.
pub const MAX_PROPS: usize = 256;
/// Most pair comparisons for one check before it gives up (fails closed).
pub const MAX_PAIR_EVALS: usize = 1_000_000;

const BUILTIN_JSON: &str = include_str!("../../../registry/unx-capabilities.json");

/// A measured property value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PropValue {
    /// A number (width, channels, vocabulary size, sample rate).
    Num(u64),
    /// A short string (`true`, a symbol-table id).
    Text(String),
}

impl std::fmt::Display for PropValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PropValue::Num(n) => write!(f, "{n}"),
            PropValue::Text(s) => write!(f, "{s}"),
        }
    }
}

/// One part of a group or composite.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    /// `sha256:<hex>` of the component.
    pub component: String,
    /// Roles it plays (from its Tag Record or a binding).
    pub roles: Vec<String>,
    /// Measured properties (`hidden_width`, `vocab_size`, ...).
    #[serde(default)]
    pub props: BTreeMap<String, PropValue>,
    /// `base:<group>` when known.
    #[serde(default)]
    pub base_group: Option<String>,
    /// Languages it covers, ISO 639 codes; empty means unknown.
    #[serde(default)]
    pub languages: Vec<String>,
    /// Lineage tokens: declared base model ids, `derived-from` targets, or a
    /// pairing id the source declares (same repository or manifest).
    #[serde(default)]
    pub lineage: Vec<String>,
}

/// `UNX-DET-16`: the component ids of composite parts whose records carry
/// `subject.location == "remote"`. A remote model's bytes were never
/// inspected and its facts are provider-declared, so it never makes a local
/// composite `available`: the caller removes these parts from the capability
/// verdict (or refuses them at the composite store).
pub fn remote_part_ids<'a, I>(records: I) -> Vec<&'a str>
where
    I: IntoIterator<Item = &'a TagRecord>,
{
    records
        .into_iter()
        .filter(|r| r.subject.location.as_deref() == Some("remote"))
        .map(|r| r.subject.id.as_str())
        .collect()
}

/// A side of a check: parts having any of these roles, and optionally one property.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Side {
    /// Roles.
    pub roles: Vec<String>,
    /// Property name.
    #[serde(default)]
    pub prop: Option<String>,
}

/// Kinds of check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    /// Every `a` part's value equals the value of some `b` part.
    Equal,
    /// Every `a` part's value is at most some `b` part's value.
    AtMost,
    /// The sum over all `a` parts equals every `b` part's value (concatenated encoders).
    SumEqual,
    /// Every `b` value equals some `a` value, or that plus one of `extra`.
    EqualOrExtra,
    /// Every `a` part's property equals `value`.
    PropEquals,
    /// All parts in `a` have the same known base group.
    SameBase,
    /// All parts in `a` share at least one language.
    ShareLanguage,
    /// Every `a` part shares a lineage token with some `b` part.
    Lineage,
}

/// One check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    /// Id, unique in the rule.
    pub id: String,
    /// Kind.
    pub kind: CheckKind,
    /// First side.
    pub a: Side,
    /// Second side, for pair checks.
    #[serde(default)]
    pub b: Option<Side>,
    /// Required value for `prop_equals`.
    #[serde(default)]
    pub value: Option<String>,
    /// Allowed extra amounts for `equal_or_extra` (inpainting adds 5 channels).
    #[serde(default)]
    pub extra: Vec<u64>,
    /// Plain-language reason shown when the check fails.
    pub explain: String,
}

/// One capability rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRule {
    /// Rule id.
    pub id: String,
    /// Hub task id or `nx:` extension it grants.
    pub task: String,
    /// Role slots; each slot needs a part with any of its roles.
    pub requires: Vec<Vec<String>>,
    /// Checks.
    pub checks: Vec<Check>,
    /// Features added when complete.
    #[serde(default)]
    pub adds_features: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPack {
    schema_version: u32,
    task_id: String,
    version: String,
    capabilities: Vec<CapabilityRule>,
}

/// A validated capability pack.
#[derive(Debug, Clone)]
pub struct CapabilityPack {
    /// Pack version.
    pub version: String,
    rules: Vec<CapabilityRule>,
}

fn known_roles(roles: &[String], vocab: &Vocabulary) -> Result<()> {
    match roles.iter().find(|r| !vocab.roles.contains(*r)) {
        Some(r) => Err(DetectError::Registry(format!(
            "capability pack names unknown role `{}`",
            display_safe(r).0
        ))),
        None if roles.is_empty() => Err(DetectError::Registry("empty role list".into())),
        None => Ok(()),
    }
}

impl CapabilityPack {
    /// Parses and validates a pack.
    ///
    /// # Errors
    /// [`DetectError::Registry`] for malformed JSON, unknown fields, unknown roles,
    /// tasks or features, missing sides or values, or caps exceeded.
    pub fn from_json(json: &str, vocab: &Vocabulary) -> Result<Self> {
        let raw: RawPack = serde_json::from_str(json)
            .map_err(|e| DetectError::Registry(format!("capability pack: {e}")))?;
        if raw.schema_version != 1 || raw.task_id != "UNX-DET-06" {
            return Err(DetectError::Registry(
                "capability pack: wrong schema".into(),
            ));
        }
        if raw.capabilities.len() > MAX_CAPABILITIES {
            return Err(DetectError::Registry(
                "capability pack: too many rules".into(),
            ));
        }
        let mut ids = BTreeSet::new();
        for r in &raw.capabilities {
            let bad = |m: &str| {
                Err(DetectError::Registry(format!(
                    "capability `{}`: {m}",
                    display_safe(&r.id).0
                )))
            };
            if r.id.is_empty() || r.id.len() > 128 || !ids.insert(r.id.clone()) {
                return bad("empty, long or duplicate id");
            }
            if !vocab.tasks.contains(&r.task) {
                return bad("unknown task");
            }
            if r.requires.is_empty() || r.checks.len() > MAX_CHECKS {
                return bad("no required roles, or too many checks");
            }
            for slot in &r.requires {
                known_roles(slot, vocab)?;
            }
            if r.adds_features.iter().any(|f| !vocab.features.contains(f)) {
                return bad("unknown feature");
            }
            let mut check_ids = BTreeSet::new();
            for c in &r.checks {
                if !check_ids.insert(c.id.clone()) || c.explain.is_empty() || c.explain.len() > 200
                {
                    return bad("duplicate check id or bad explanation");
                }
                known_roles(&c.a.roles, vocab)?;
                let pair = matches!(
                    c.kind,
                    CheckKind::Equal
                        | CheckKind::AtMost
                        | CheckKind::SumEqual
                        | CheckKind::EqualOrExtra
                        | CheckKind::Lineage
                );
                let needs_prop = !matches!(
                    c.kind,
                    CheckKind::SameBase | CheckKind::ShareLanguage | CheckKind::Lineage
                );
                if pair {
                    let Some(b) = &c.b else {
                        return bad("pair check without `b`");
                    };
                    known_roles(&b.roles, vocab)?;
                    if needs_prop && b.prop.is_none() {
                        return bad("`b` needs a property");
                    }
                } else if c.b.is_some() {
                    return bad("single-side check with `b`");
                }
                if needs_prop && c.a.prop.is_none() {
                    return bad("`a` needs a property");
                }
                if (c.kind == CheckKind::PropEquals) != c.value.is_some() {
                    return bad("`value` belongs to prop_equals only");
                }
                if (c.kind == CheckKind::EqualOrExtra) != !c.extra.is_empty() {
                    return bad("`extra` belongs to equal_or_extra only");
                }
            }
        }
        Ok(Self {
            version: raw.version,
            rules: raw.capabilities,
        })
    }

    /// The pack compiled in from `registry/unx-capabilities.json`.
    pub fn builtin() -> &'static CapabilityPack {
        static P: OnceLock<CapabilityPack> = OnceLock::new();
        P.get_or_init(|| {
            CapabilityPack::from_json(BUILTIN_JSON, Vocabulary::builtin())
                .expect("built-in capability pack is validated by the tests")
        })
    }

    /// `(rule id, task)` of every rule, in pack order.
    pub fn rule_ids(&self) -> Vec<(String, String)> {
        self.rules
            .iter()
            .map(|r| (r.id.clone(), r.task.clone()))
            .collect()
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

/// Completeness of a capability (intrinsic; may be stored in a shared file).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Completeness {
    /// All required roles present and every check proven.
    Complete,
    /// A role is missing or a check failed or could not be made.
    Incomplete,
}

/// The result of one capability rule.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CapabilityResult {
    /// Rule id.
    pub rule_id: String,
    /// Task granted.
    pub task: String,
    /// Verdict.
    pub completeness: Completeness,
    /// Missing role slots, written `a|b` when any of several roles would do.
    pub missing_roles: Vec<String>,
    /// Every reason that applies, not only the first (page 03 section 9.1).
    pub reasons: Vec<String>,
    /// Proposed bindings: role -> components that fill it.
    pub bindings: BTreeMap<String, Vec<String>>,
    /// Features added when complete.
    pub adds_features: Vec<String>,
}

fn validate_parts(parts: &[Part], vocab: &Vocabulary) -> Result<()> {
    if parts.len() > MAX_PARTS {
        return Err(DetectError::Limit("too many parts".into()));
    }
    for p in parts {
        if !p.component.strip_prefix("sha256:").is_some_and(|h| {
            h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        }) {
            return Err(DetectError::Record(
                "part component must be sha256:<64 hex>".into(),
            ));
        }
        if p.roles.iter().any(|r| !vocab.roles.contains(r)) {
            return Err(DetectError::Record("part has an unknown role".into()));
        }
        if p.props.len() > MAX_PROPS || p.languages.len() > MAX_PROPS || p.lineage.len() > MAX_PROPS
        {
            return Err(DetectError::Limit("too many properties on a part".into()));
        }
        for (k, v) in &p.props {
            let text_ok = match v {
                PropValue::Num(_) => true,
                // SECURITY: string values are shown in reasons (UNX-SR-10, UNX-SR-11).
                PropValue::Text(s) => s.len() <= 128 && display_safe(s).0 == *s && !looks_local(s),
            };
            if k.is_empty() || k.len() > 64 || !text_ok {
                return Err(DetectError::Record("bad part property".into()));
            }
        }
    }
    Ok(())
}

fn parts_with<'p>(parts: &'p [Part], roles: &[String]) -> Vec<&'p Part> {
    parts
        .iter()
        .filter(|p| p.roles.iter().any(|r| roles.contains(r)))
        .collect()
}

fn side_name(s: &Side) -> String {
    let roles = s.roles.join("|");
    match &s.prop {
        Some(p) => format!("{roles}.{p}"),
        None => roles,
    }
}

/// Runs one check. Returns `None` when it passes, else the reason.
fn run_check(c: &Check, parts: &[Part]) -> Option<String> {
    let a_parts = parts_with(parts, &c.a.roles);
    let b_parts =
        c.b.as_ref()
            .map(|b| parts_with(parts, &b.roles))
            .unwrap_or_default();
    // A check about a role that is not in this set (an optional role, or the
    // other choice of a slot) does not apply.
    if a_parts.is_empty() || (c.b.is_some() && b_parts.is_empty()) {
        return None;
    }
    let cannot = |what: String| Some(format!("cannot check: {what} not known"));
    let get = |p: &Part, s: &Side| s.prop.as_ref().and_then(|k| p.props.get(k)).cloned();
    if a_parts.len().saturating_mul(b_parts.len().max(1)) > MAX_PAIR_EVALS {
        return Some("too many parts to check".into());
    }
    match c.kind {
        CheckKind::Equal | CheckKind::AtMost | CheckKind::EqualOrExtra => {
            let b = c.b.as_ref()?;
            let (outer, outer_side, inner, inner_side) = if c.kind == CheckKind::EqualOrExtra {
                (&b_parts, b, &a_parts, &c.a)
            } else {
                (&a_parts, &c.a, &b_parts, b)
            };
            for o in outer {
                let Some(ov) = get(o, outer_side) else {
                    return cannot(side_name(outer_side));
                };
                let mut any_known = false;
                let mut ok = false;
                for i in inner {
                    let Some(iv) = get(i, inner_side) else {
                        continue;
                    };
                    any_known = true;
                    ok |= match (c.kind, &ov, &iv) {
                        (CheckKind::Equal, x, y) => x == y,
                        (CheckKind::AtMost, PropValue::Num(x), PropValue::Num(y)) => x <= y,
                        (CheckKind::EqualOrExtra, PropValue::Num(bv), PropValue::Num(av)) => {
                            bv == av || c.extra.iter().any(|e| av.checked_add(*e) == Some(*bv))
                        }
                        _ => false,
                    };
                }
                if !any_known {
                    return cannot(side_name(inner_side));
                }
                if !ok {
                    return Some(format!("{} ({} is {ov})", c.explain, side_name(outer_side)));
                }
            }
            None
        }
        CheckKind::SumEqual => {
            let b = c.b.as_ref()?;
            let mut sum: u64 = 0;
            for p in &a_parts {
                match get(p, &c.a) {
                    // SECURITY: checked arithmetic on header values (CWE-190).
                    Some(PropValue::Num(n)) => match sum.checked_add(n) {
                        Some(t) => sum = t,
                        // Overflow is never a fit (fail closed).
                        None => return Some(format!("{} (values too large)", c.explain)),
                    },
                    _ => return cannot(side_name(&c.a)),
                }
            }
            for p in &b_parts {
                match get(p, b) {
                    Some(PropValue::Num(n)) if n == sum => {}
                    Some(v) => {
                        return Some(format!(
                            "{} ({} is {sum}, {} is {v})",
                            c.explain,
                            side_name(&c.a),
                            side_name(b)
                        ))
                    }
                    None => return cannot(side_name(b)),
                }
            }
            None
        }
        CheckKind::PropEquals => {
            let want = c.value.as_deref()?;
            for p in &a_parts {
                match get(p, &c.a) {
                    Some(v) if v.to_string() == want => {}
                    Some(_) => return Some(c.explain.clone()),
                    None => return cannot(side_name(&c.a)),
                }
            }
            None
        }
        CheckKind::SameBase => {
            let mut groups = BTreeSet::new();
            for p in &a_parts {
                match p.base_group.as_deref() {
                    // SECURITY: an unknown base group is not proof of a match (fail closed).
                    None | Some("base:unknown") => {
                        return cannot(format!("base group of {}", p.roles.join("|")))
                    }
                    Some(g) => {
                        groups.insert(g.to_string());
                    }
                }
            }
            (groups.len() > 1).then(|| {
                format!(
                    "{} ({})",
                    c.explain,
                    groups.into_iter().collect::<Vec<_>>().join(", ")
                )
            })
        }
        CheckKind::ShareLanguage => {
            let mut common: Option<BTreeSet<String>> = None;
            for p in &a_parts {
                if p.languages.is_empty() {
                    return cannot(format!("languages of {}", p.roles.join("|")));
                }
                let set: BTreeSet<String> =
                    p.languages.iter().map(|l| l.to_ascii_lowercase()).collect();
                common = Some(match common {
                    None => set,
                    Some(c) => c.intersection(&set).cloned().collect(),
                });
            }
            common
                .is_some_and(|c| c.is_empty())
                .then(|| c.explain.clone())
        }
        CheckKind::Lineage => {
            for a in &a_parts {
                let shared = b_parts.iter().any(|b| {
                    a.lineage
                        .iter()
                        .any(|t| !t.is_empty() && b.lineage.contains(t))
                });
                if !shared {
                    // SECURITY: width equality alone never proves a pairing (CWE-345).
                    return Some(c.explain.clone());
                }
            }
            None
        }
    }
}

/// Checks every capability rule of `pack` against `parts`.
///
/// # Errors
/// [`DetectError::Record`] / [`DetectError::Limit`] for malformed or too many parts.
///
/// # Security
/// Pure function over data. Fails closed: unknown values give `incomplete`.
pub fn check_capabilities(
    parts: &[Part],
    pack: &CapabilityPack,
    vocab: &Vocabulary,
) -> Result<Vec<CapabilityResult>> {
    validate_parts(parts, vocab)?;
    let mut out = Vec::with_capacity(pack.rules.len());
    for rule in &pack.rules {
        let mut missing = Vec::new();
        let mut bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for slot in &rule.requires {
            let filled = parts_with(parts, slot);
            if filled.is_empty() {
                missing.push(slot.join("|"));
            }
            for p in filled {
                for r in p.roles.iter().filter(|r| slot.contains(r)) {
                    let list = bindings.entry(r.clone()).or_default();
                    if !list.contains(&p.component) {
                        list.push(p.component.clone());
                    }
                }
            }
        }
        let mut reasons: Vec<String> = missing.iter().map(|m| format!("missing {m}")).collect();
        if missing.is_empty() {
            reasons.extend(rule.checks.iter().filter_map(|c| run_check(c, parts)));
        }
        out.push(CapabilityResult {
            rule_id: rule.id.clone(),
            task: rule.task.clone(),
            completeness: if reasons.is_empty() {
                Completeness::Complete
            } else {
                Completeness::Incomplete
            },
            missing_roles: missing,
            reasons,
            bindings,
            adds_features: rule.adds_features.clone(),
        });
    }
    Ok(out)
}

/// One verdict per task: complete when any rule for it is complete; otherwise the
/// incomplete rule with the fewest missing roles, then the most bound roles, then
/// the fewest reasons, which is the closest to working and so the most useful to
/// show.
pub fn summarise_by_task(results: &[CapabilityResult]) -> Vec<CapabilityResult> {
    let mut by_task: BTreeMap<&str, &CapabilityResult> = BTreeMap::new();
    for r in results {
        let better = match by_task.get(r.task.as_str()) {
            None => true,
            Some(cur) => {
                let key = |x: &CapabilityResult| {
                    (
                        x.completeness != Completeness::Complete,
                        x.missing_roles.len(),
                        // Between rules equally close, the one with more parts
                        // already bound describes what the user has.
                        std::cmp::Reverse(x.bindings.len()),
                        x.reasons.len(),
                    )
                };
                key(r) < key(cur)
            }
        };
        if better {
            by_task.insert(&r.task, r);
        }
    }
    by_task.into_values().cloned().collect()
}

/// What changed between two summaries, in plain words (page 03 section 9.3).
pub fn capability_diff(before: &[CapabilityResult], after: &[CapabilityResult]) -> Vec<String> {
    let state = |list: &[CapabilityResult]| -> BTreeMap<String, (Completeness, Vec<String>)> {
        list.iter()
            .map(|r| (r.task.clone(), (r.completeness, r.reasons.clone())))
            .collect()
    };
    let (b, a) = (state(before), state(after));
    let mut out = Vec::new();
    for (task, (now, reasons)) in &a {
        let was = b.get(task).map(|x| x.0);
        match (was, now) {
            (Some(Completeness::Complete), Completeness::Complete) => {}
            (_, Completeness::Complete) => out.push(format!("plus {task}")),
            (Some(Completeness::Complete), Completeness::Incomplete) => {
                out.push(format!("{task} is now incomplete: {}", reasons.join("; ")))
            }
            _ => {}
        }
    }
    for (task, (was, _)) in &b {
        if *was == Completeness::Complete && !a.contains_key(task) {
            out.push(format!("minus {task}"));
        }
    }
    out
}

/// Writes completeness into a record: existing tasks get `completeness` and
/// `missing_roles`; for a group or composite, a complete capability whose task is
/// not yet listed is added as `derived`, with its features.
///
/// # Errors
/// [`DetectError::Record`] when the updated record no longer validates.
pub fn annotate_record(
    record: &mut TagRecord,
    summary: &[CapabilityResult],
    vocab: &Vocabulary,
) -> Result<()> {
    use crate::record::SubjectKind;
    for r in summary {
        let complete = r.completeness == Completeness::Complete;
        if let Some(t) = record.tasks.iter_mut().find(|t| t.id == r.task) {
            t.completeness = Some(if complete { "complete" } else { "incomplete" }.into());
            t.missing_roles = (!r.missing_roles.is_empty()).then(|| r.missing_roles.clone());
        } else if complete && record.subject.kind != SubjectKind::Component {
            record.tasks.push(TaskTag {
                id: r.task.clone(),
                subtask: None,
                trust: Trust::Derived,
                confidence: None,
                completeness: Some("complete".into()),
                missing_roles: None,
                evidence: vec![Evidence {
                    rule: Some(r.rule_id.chars().take(128).collect()),
                    key: None,
                    saw: "all required roles present and every check proven".into(),
                }],
            });
        }
        if complete {
            for f in &r.adds_features {
                if !record.features.iter().any(|x| &x.id == f) {
                    record.features.push(FeatureTag {
                        id: f.clone(),
                        trust: Trust::Derived,
                        evidence: vec![Evidence {
                            rule: Some(r.rule_id.chars().take(128).collect()),
                            key: None,
                            saw: format!("capability {} is complete", r.task),
                        }],
                    });
                }
            }
        }
    }
    record.tasks.sort_by(|a, b| a.id.cmp(&b.id));
    record.features.sort_by(|a, b| a.id.cmp(&b.id));
    if !record.tasks.is_empty() {
        record.unknowns.retain(|u| u != "tasks");
    }
    crate::record::validate_record(record, vocab)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn d(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn part(c: char, roles: &[&str], props: &[(&str, u64)]) -> Part {
        Part {
            component: d(c),
            roles: roles.iter().map(|r| r.to_string()).collect(),
            props: props
                .iter()
                .map(|(k, v)| (k.to_string(), PropValue::Num(*v)))
                .collect(),
            ..Part::default()
        }
    }

    fn sd15() -> Vec<Part> {
        let mut v = vec![
            part(
                '1',
                &["text-encoder"],
                &[("output_width", 768), ("vocab_size", 49408)],
            ),
            part('2', &["tokenizer"], &[("vocab_size", 49408)]),
            part(
                '3',
                &["denoiser-unet"],
                &[("cross_attention_width", 768), ("input_channels", 4)],
            ),
            part('4', &["vae"], &[("latent_channels", 4)]),
        ];
        for p in &mut v {
            p.base_group = Some("base:sd1.5".into());
        }
        v
    }

    fn task<'a>(r: &'a [CapabilityResult], t: &str) -> &'a CapabilityResult {
        r.iter().find(|x| x.task == t).unwrap()
    }

    #[test]
    fn builtin_pack_loads() {
        assert!(CapabilityPack::builtin().len() >= 10);
    }

    #[test]
    fn image_kit_is_complete_and_breaks_readably() {
        let v = Vocabulary::builtin();
        let pack = CapabilityPack::builtin();
        let s = summarise_by_task(&check_capabilities(&sd15(), pack, v).unwrap());
        assert_eq!(
            task(&s, "text-to-image").completeness,
            Completeness::Complete,
            "{:?}",
            task(&s, "text-to-image")
        );
        assert_eq!(task(&s, "text-to-image").bindings["vae"], vec![d('4')]);

        // Inpainting UNet: 9 input channels = 4 latent + 5 extra.
        let mut inpaint = sd15();
        inpaint[2]
            .props
            .insert("input_channels".into(), PropValue::Num(9));
        let s2 = summarise_by_task(&check_capabilities(&inpaint, pack, v).unwrap());
        assert_eq!(
            task(&s2, "text-to-image").completeness,
            Completeness::Complete
        );

        // An SDXL LoRA on an SD 1.5 kit.
        let mut wrong = sd15();
        let mut lora = part('5', &["lora"], &[]);
        lora.base_group = Some("base:sdxl".into());
        wrong.push(lora);
        let s3 = summarise_by_task(&check_capabilities(&wrong, pack, v).unwrap());
        let t = task(&s3, "text-to-image");
        assert_eq!(t.completeness, Completeness::Incomplete);
        assert!(
            t.reasons[0].contains("different base models"),
            "{:?}",
            t.reasons
        );

        // Removing the autoencoder: readable diff.
        let no_vae: Vec<Part> = sd15()
            .into_iter()
            .filter(|p| !p.roles.contains(&"vae".to_string()))
            .collect();
        let s4 = summarise_by_task(&check_capabilities(&no_vae, pack, v).unwrap());
        assert_eq!(task(&s4, "text-to-image").missing_roles, vec!["vae"]);
        assert_eq!(
            capability_diff(&s, &s4),
            vec![
                // Image-to-image (rule pack v1) needs the same kit, so it goes too.
                "image-to-image is now incomplete: missing vae",
                "text-to-image is now incomplete: missing vae"
            ]
        );
        assert_eq!(
            capability_diff(&s4, &s),
            vec!["plus image-to-image", "plus text-to-image"]
        );
    }

    #[test]
    fn sdxl_concatenated_encoders_sum() {
        let v = Vocabulary::builtin();
        let mut kit = sd15();
        kit[2]
            .props
            .insert("cross_attention_width".into(), PropValue::Num(2048));
        kit[0]
            .props
            .insert("output_width".into(), PropValue::Num(1280));
        let mut te1 = part(
            '6',
            &["text-encoder"],
            &[("output_width", 768), ("vocab_size", 49408)],
        );
        te1.base_group = Some("base:sd1.5".into());
        kit.push(te1);
        let s = summarise_by_task(&check_capabilities(&kit, CapabilityPack::builtin(), v).unwrap());
        assert_eq!(
            task(&s, "text-to-image").completeness,
            Completeness::Complete
        );
    }

    #[test]
    fn projector_needs_lineage_not_just_width() {
        let v = Vocabulary::builtin();
        let mut parts = vec![
            part(
                '1',
                &["llm"],
                &[("hidden_width", 4096), ("vocab_size", 32064)],
            ),
            part('2', &["tokenizer"], &[("vocab_size", 32000)]),
            part('3', &["chat-template"], &[]),
            part('4', &["vision-encoder"], &[("output_width", 1024)]),
            part(
                '5',
                &["mm-projector"],
                &[("input_width", 1024), ("output_width", 4096)],
            ),
            part('6', &["image-processor"], &[]),
        ];
        parts[2]
            .props
            .insert("image_placeholder".into(), PropValue::Text("true".into()));
        let pack = CapabilityPack::builtin();
        let s = summarise_by_task(&check_capabilities(&parts, pack, v).unwrap());
        let t = task(&s, "image-text-to-text");
        assert_eq!(t.completeness, Completeness::Incomplete);
        assert_eq!(
            t.reasons,
            vec!["projector not proven to belong to this language model"]
        );
        parts[0].lineage = vec!["hf:example/llava-7b".into()];
        parts[4].lineage = vec!["hf:example/llava-7b".into()];
        let s = summarise_by_task(&check_capabilities(&parts, pack, v).unwrap());
        assert_eq!(
            task(&s, "image-text-to-text").completeness,
            Completeness::Complete
        );
        // Text generation also works: 32000 tokens fit in 32064 padded rows.
        assert_eq!(
            task(&s, "text-generation").completeness,
            Completeness::Complete
        );
        // A bigger tokenizer than the embedding table is refused.
        parts[1]
            .props
            .insert("vocab_size".into(), PropValue::Num(40000));
        let s = summarise_by_task(&check_capabilities(&parts, pack, v).unwrap());
        assert_eq!(
            task(&s, "text-generation").completeness,
            Completeness::Incomplete
        );
    }

    #[test]
    fn unknown_values_fail_closed() {
        let v = Vocabulary::builtin();
        let mut kit = sd15();
        kit[3].props.clear();
        kit[0].base_group = Some("base:unknown".into());
        let s = summarise_by_task(&check_capabilities(&kit, CapabilityPack::builtin(), v).unwrap());
        let t = task(&s, "text-to-image");
        assert_eq!(t.completeness, Completeness::Incomplete);
        assert!(
            t.reasons
                .iter()
                .any(|r| r.starts_with("cannot check: vae.latent_channels")),
            "{:?}",
            t.reasons
        );
        assert!(
            t.reasons.iter().any(|r| r.contains("base group")),
            "{:?}",
            t.reasons
        );
        // Voice chat with no languages declared cannot be complete.
        let parts = vec![
            part('1', &["asr"], &[]),
            part('2', &["llm"], &[]),
            part('3', &["tokenizer"], &[]),
            part('4', &["tts-end-to-end"], &[]),
        ];
        let s =
            summarise_by_task(&check_capabilities(&parts, CapabilityPack::builtin(), v).unwrap());
        assert_eq!(
            task(&s, "nx:voice-chat").completeness,
            Completeness::Incomplete
        );
    }

    #[test]
    fn hostile_parts_and_packs_are_refused() {
        let v = Vocabulary::builtin();
        let pack = CapabilityPack::builtin();
        let mut p = part('1', &["llm"], &[]);
        p.props
            .insert("name".into(), PropValue::Text("/home/alice/model".into()));
        assert!(check_capabilities(&[p], pack, v).is_err());
        let mut p = part('1', &["llm"], &[]);
        p.component = "../../etc".into();
        assert!(check_capabilities(&[p], pack, v).is_err());
        assert!(check_capabilities(&[part('1', &["made-up-role"], &[])], pack, v).is_err());
        let base =
            r#"{"schema_version":1,"task_id":"UNX-DET-06","version":"x","capabilities":[RULE]}"#;
        for rule in [
            r#"{"id":"a","task":"not-a-task","requires":[["llm"]],"checks":[]}"#,
            r#"{"id":"a","task":"text-generation","requires":[["ghost"]],"checks":[]}"#,
            r#"{"id":"a","task":"text-generation","requires":[],"checks":[]}"#,
            r#"{"id":"a","task":"text-generation","requires":[["llm"]],"checks":[],"run":"rm -rf /"}"#,
            r#"{"id":"a","task":"text-generation","requires":[["llm"]],"checks":[{"id":"c","kind":"equal","a":{"roles":["llm"],"prop":"x"},"explain":"e"}]}"#,
            r#"{"id":"a","task":"text-generation","requires":[["llm"]],"checks":[],"adds_features":["streaming"]}"#,
        ] {
            assert!(
                CapabilityPack::from_json(&base.replace("RULE", rule), v).is_err(),
                "{rule}"
            );
        }
    }

    #[test]
    fn remote_parts_are_named_by_the_det16_gate() {
        use crate::record::*;
        let v = Vocabulary::builtin();
        let mut local = {
            let bytes = vec![0u8; 64];
            let (r, _) = build_record(
                &RecordInput {
                    kind: SubjectKind::Component,
                    subject_id: &format!("sha256:{}", "a".repeat(64)),
                    display_name: None,
                    sniff: &crate::sniff::sniff_reader(
                        &mut std::io::Cursor::new(&bytes),
                        bytes.len() as u64,
                        std::path::Path::new("x.bin"),
                        crate::registry::FormatRegistry::builtin(),
                        &crate::acquire::Limits::default(),
                    )
                    .unwrap(),
                    gguf: None,
                    gguf_tensors: &[],
                    safetensors: None,
                    rules: None,
                    integrity: Integrity::NotCovered,
                    provenance: Provenance::Unknown,
                    total_bytes: Some(bytes.len() as u64),
                    location: None,
                    generated_at: UNIX_EPOCH + Duration::from_secs(1),
                },
                v,
            )
            .unwrap();
            r
        };
        assert!(
            remote_part_ids([&local]).is_empty(),
            "location None means local"
        );
        local.subject.location = Some("remote".into());
        assert_eq!(remote_part_ids([&local]), [local.subject.id.as_str()]);
        local.subject.location = Some("upstream-local".into());
        assert!(
            remote_part_ids([&local]).is_empty(),
            "upstream-local is on this machine"
        );
    }

    #[test]
    fn annotate_writes_completeness_and_validates() {
        use crate::record::*;
        use crate::registry::SafetyClass;
        let v = Vocabulary::builtin();
        let mut r = TagRecord {
            tag_record_version: 1,
            taxonomy: Taxonomy {
                nx: NX_TAXONOMY_VERSION.into(),
                hf_tasks: "0.22.27".into(),
            },
            rule_pack: RulePackRef {
                version: "none".into(),
                sha256: NO_RULE_PACK_SHA256.into(),
            },
            subject: Subject {
                kind: SubjectKind::Composite,
                id: d('9'),
                display_name: "kit".into(),
                location: None,
            },
            modality: Modality::default(),
            tasks: Vec::new(),
            features: Vec::new(),
            roles: Vec::new(),
            architecture: Architecture {
                arch: "arch:unknown".into(),
                structural_class: None,
                base_group: "base:sd1.5".into(),
                params: None,
                layers: None,
                width: None,
                context: None,
                derived_from: Vec::new(),
            },
            format: FormatInfo {
                container: "nxm-v2".into(),
                encoding: "unknown".into(),
                safety_class: SafetyClass::S0,
            },
            declared: None,
            governance: Governance {
                license: "unknown".into(),
                license_flags: vec!["unknown".into()],
                integrity: Integrity::NotCovered,
                provenance: Provenance::Unknown,
                sensitive: Vec::new(),
            },
            resources: None,
            usage: None,
            disagreements: Vec::new(),
            unknowns: vec!["tasks".into()],
            generated_at: "2026-11-25T00:00:00Z".into(),
        };
        let s =
            summarise_by_task(&check_capabilities(&sd15(), CapabilityPack::builtin(), v).unwrap());
        annotate_record(&mut r, &s, v).unwrap();
        let t = r.tasks.iter().find(|t| t.id == "text-to-image").unwrap();
        assert_eq!(t.completeness.as_deref(), Some("complete"));
        assert!(!r.unknowns.contains(&"tasks".to_string()));
        // Incomplete capabilities are not invented as tasks.
        assert!(!r.tasks.iter().any(|t| t.id == "text-generation"));
    }
}
