// =============================================================================
// File: crates/nexus-detect/src/license_aggregate.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-400 (bounded SPDX parsing, fail-closed unknown license flags).
// Purpose: Licence aggregation (`UNX-SEC-09`, page 09; the `BR-07`
//          "most-restrictive rule"): parse an SPDX licence expression, map
//          every licence id through `registry/unx-license-flags.json`, keep
//          the expression whole as evidence, and take the most restrictive
//          reading of the flags. Also aggregates across the components of a
//          composite (`UNX-CMP-06` groundwork): a composite inherits the most
//          restrictive flags of its parts and lists every licence.
//
// Contract (page 03, `license:<id>` and `license-flags` rows):
//   - GGUF `general.license` (and any other declared licence string) may be a
//     full SPDX expression combining licences with `AND` / `OR` and
//     parentheses, plus `WITH` exceptions and `LicenseRef-*` ids.
//   - The expression is kept whole as evidence; each licence id in it is
//     mapped through the licence-flag table; the AND/OR is kept, but the
//     FLAGS take the most restrictive reading: the union of every part's
//     restriction flags, regardless of the operator.
//   - The `license-flags` vocabulary is the page 03 tag set:
//     `non-commercial`, `share-alike`, `attribution`, `use-restrictions`,
//     `unknown`. Registry flags map onto it (copyleft reads as share-alike;
//     `rail` and `use-restrictions` read as use-restrictions; permissive and
//     commercial-allowed carry no restriction and are not tags).
//   - An id the table does not know, or an expression that does not parse,
//     yields the `unknown` flag and is listed explicitly - never dropped
//     silently (`CWE-20`).
//
// This module does NOT give legal advice and does not decide which branch of
// an `OR` a user may pick: it states the most restrictive reading, which is
// what NEXUS displays and enforces.
//
// Security posture:
//   - CWE-400: expression length, id length, token count and component count
//     are hard-capped; a hostile "licence" cannot blow up the parser.
//   - CWE-20: unbalanced parens, missing operators and over-long input are
//     refused with `valid: false` and the `unknown` flag, never guessed.
// =============================================================================

//! SPDX licence expression and component aggregation (`UNX-SEC-09`).

use serde::Serialize;

use crate::record::Vocabulary;

/// Largest expression length accepted (`CWE-400`).
pub const MAX_EXPRESSION_BYTES: usize = 512;
/// Largest number of tokens in one expression (`CWE-400`).
pub const MAX_TOKENS: usize = 128;
/// Largest id length accepted (`CWE-400`).
pub const MAX_ID_CHARS: usize = 128;
/// Largest number of components in one aggregate (`CWE-400`).
pub const MAX_COMPONENTS: usize = 256;

/// The page 03 `license-flags` vocabulary, in its display order.
pub const LICENSE_FLAG_VOCABULARY: [&str; 5] = [
    "non-commercial",
    "share-alike",
    "attribution",
    "use-restrictions",
    "unknown",
];

/// The result of aggregating one expression or a set of components.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LicenceAggregate {
    /// The expression (or component expressions), kept whole as evidence.
    pub expression: String,
    /// False when the expression does not parse as an SPDX subset (`CWE-20`).
    pub valid: bool,
    /// Every distinct licence id the table mapped, sorted.
    pub licenses: Vec<String>,
    /// Exception ids after `WITH`, sorted, deduplicated.
    pub exceptions: Vec<String>,
    /// Ids the table does not know, sorted - never dropped silently.
    pub unknown_parts: Vec<String>,
    /// The union of the mapped parts' raw registry flags (the vocabulary of
    /// `registry/unx-license-flags.json`), with `unknown` included when any
    /// part is unmapped. The record's `license_flags` field uses this
    /// vocabulary.
    pub registry_flags: Vec<String>,
    /// The most restrictive reading: the page 03 flag vocabulary, in display
    /// order, containing the union of every part's restrictions.
    pub restriction_flags: Vec<String>,
}

/// One token of the SPDX subset.
#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Id(String),
    And,
    Or,
    With,
    LParen,
    RParen,
}

/// Tokenizes an SPDX expression. `AND`, `OR` and `WITH` (exact upper case, as
/// the SPDX spec requires) are operators; everything else is a licence id.
fn tokenize(expression: &str) -> Result<Vec<Tok>, ()> {
    if expression.len() > MAX_EXPRESSION_BYTES {
        return Err(());
    }
    let mut toks = Vec::new();
    let chars: Vec<char> = expression.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '(' {
            toks.push(Tok::LParen);
            i += 1;
            continue;
        }
        if c == ')' {
            toks.push(Tok::RParen);
            i += 1;
            continue;
        }
        // Operators are whole upper-case words followed by a boundary.
        let rest: String = chars[i..].iter().take(5).collect();
        let boundary = |idx: usize| {
            idx >= chars.len()
                || chars[idx] == '('
                || chars[idx] == ')'
                || chars[idx].is_whitespace()
        };
        if rest.starts_with("AND") && boundary(i + 3) {
            toks.push(Tok::And);
            i += 3;
            continue;
        }
        if rest.starts_with("OR") && boundary(i + 2) {
            toks.push(Tok::Or);
            i += 2;
            continue;
        }
        if rest.starts_with("WITH") && boundary(i + 4) {
            toks.push(Tok::With);
            i += 4;
            continue;
        }
        // Otherwise: a licence id. SPDX ids: letters, digits, '.', '-', and a
        // trailing '+' version suffix; `LicenseRef-` ids keep their prefix.
        let start = i;
        while i < chars.len() && chars[i] != '(' && chars[i] != ')' && !chars[i].is_whitespace() {
            if !chars[i].is_ascii_alphanumeric()
                && chars[i] != '.'
                && chars[i] != '-'
                && chars[i] != '+'
            {
                return Err(());
            }
            i += 1;
        }
        let id: String = chars[start..i].iter().collect();
        if id.is_empty() || id.chars().count() > MAX_ID_CHARS || toks.len() >= MAX_TOKENS {
            return Err(());
        }
        toks.push(Tok::Id(id));
    }
    if toks.is_empty() || toks.len() > MAX_TOKENS {
        return Err(());
    }
    Ok(toks)
}

/// The parsed structure the validator walks: only ids are collected.
#[derive(Default)]
struct Parsed {
    ids: Vec<String>,
    exceptions: Vec<String>,
}

/// Recursive-descent check of the SPDX subset grammar:
/// `expr := and_expr (OR and_expr)*`, `and_expr := atom (AND atom)*`,
/// `atom := id [WITH id] | '(' expr ')'`. Returns false on leftovers,
/// dangling operators or unbalanced parens.
fn parse_or(toks: &[Tok], pos: &mut usize, out: &mut Parsed) -> bool {
    if !parse_and(toks, pos, out) {
        return false;
    }
    while *pos < toks.len() && toks[*pos] == Tok::Or {
        *pos += 1;
        if !parse_and(toks, pos, out) {
            return false;
        }
    }
    true
}

fn parse_and(toks: &[Tok], pos: &mut usize, out: &mut Parsed) -> bool {
    if !parse_atom(toks, pos, out) {
        return false;
    }
    while *pos < toks.len() && toks[*pos] == Tok::And {
        *pos += 1;
        if !parse_atom(toks, pos, out) {
            return false;
        }
    }
    true
}

fn parse_atom(toks: &[Tok], pos: &mut usize, out: &mut Parsed) -> bool {
    if *pos >= toks.len() {
        return false;
    }
    match &toks[*pos] {
        Tok::Id(id) => {
            out.ids.push(id.clone());
            *pos += 1;
            // Optional `WITH <exception id>`.
            if *pos < toks.len() && toks[*pos] == Tok::With {
                *pos += 1;
                match toks.get(*pos) {
                    Some(Tok::Id(ex)) => {
                        out.exceptions.push(ex.clone());
                        *pos += 1;
                    }
                    _ => return false,
                }
            }
            true
        }
        Tok::LParen => {
            *pos += 1;
            if !parse_or(toks, pos, out) {
                return false;
            }
            if *pos < toks.len() && toks[*pos] == Tok::RParen {
                *pos += 1;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Maps the registry's raw licence flags onto the page 03 `license-flags`
/// vocabulary. `permissive` and `commercial-allowed` are permissions, not
/// obligations, and carry no restriction tag; `copyleft` is the share-alike
/// family; `rail` and `use-restrictions` read as use-restrictions.
pub fn restriction_flags_for(registry_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |f: &str| {
        if !out.iter().any(|x| x == f) {
            out.push(f.to_string());
        }
    };
    for f in registry_flags {
        match *f {
            "non-commercial" => push("non-commercial"),
            "share-alike" | "copyleft" => push("share-alike"),
            "attribution" => push("attribution"),
            "use-restrictions" | "rail" => push("use-restrictions"),
            "unknown" => push("unknown"),
            // permissive, commercial-allowed: no restriction tag.
            _ => {}
        }
    }
    LICENSE_FLAG_VOCABULARY
        .iter()
        .filter(|v| out.iter().any(|f| f == *v))
        .map(|v| v.to_string())
        .collect()
}

/// Aggregates one SPDX expression: parse, map every id through the licence
/// table, keep the expression whole as evidence, take the most restrictive
/// reading. A malformed expression yields `valid: false` with the `unknown`
/// flag - it is never guessed (`CWE-20`).
pub fn aggregate_expression(vocab: &Vocabulary, expression: &str) -> LicenceAggregate {
    let trimmed = expression.trim();
    let mut agg = LicenceAggregate {
        expression: trimmed.to_string(),
        valid: false,
        licenses: Vec::new(),
        exceptions: Vec::new(),
        unknown_parts: Vec::new(),
        registry_flags: Vec::new(),
        restriction_flags: Vec::new(),
    };
    let Ok(toks) = tokenize(trimmed) else {
        agg.restriction_flags.push("unknown".to_string());
        return agg;
    };
    let mut parsed = Parsed::default();
    let mut pos = 0usize;
    if !parse_or(&toks, &mut pos, &mut parsed) || pos != toks.len() {
        agg.restriction_flags.push("unknown".to_string());
        return agg;
    }
    agg.valid = true;
    let mut registry_flags: Vec<&str> = Vec::new();
    let mut licenses = std::collections::BTreeSet::new();
    let mut unknowns = std::collections::BTreeSet::new();
    let mut any_unknown = false;
    for id in &parsed.ids {
        match vocab.licenses.get(&id.to_ascii_lowercase()) {
            Some((mapped, flags)) => {
                licenses.insert(mapped.clone());
                registry_flags.extend(flags.iter().map(String::as_str));
            }
            None => {
                unknowns.insert(id.clone());
                any_unknown = true;
            }
        }
    }
    if any_unknown {
        registry_flags.push("unknown");
    }
    agg.registry_flags = {
        let mut v: Vec<String> = registry_flags.iter().map(|f| f.to_string()).collect();
        v.sort();
        v.dedup();
        v
    };
    agg.licenses = licenses.into_iter().collect();
    agg.exceptions = {
        let s: std::collections::BTreeSet<String> = parsed.exceptions.into_iter().collect();
        s.into_iter().collect()
    };
    agg.unknown_parts = unknowns.into_iter().collect();
    agg.restriction_flags = restriction_flags_for(&registry_flags);
    agg
}

/// Aggregates the licences of a composite's components (`UNX-CMP-06`
/// groundwork, `BR-07`): the most restrictive flags of every part and every
/// mapped licence id, with each component's expression kept as evidence.
/// Refuses more than [`MAX_COMPONENTS`] components with `valid: false`.
pub fn aggregate_components(vocab: &Vocabulary, components: &[(&str, &str)]) -> LicenceAggregate {
    let mut agg = LicenceAggregate {
        expression: components
            .iter()
            .map(|(name, expr)| format!("{name}: {}", expr.trim()))
            .collect::<Vec<_>>()
            .join("; "),
        valid: true,
        licenses: Vec::new(),
        exceptions: Vec::new(),
        unknown_parts: Vec::new(),
        registry_flags: Vec::new(),
        restriction_flags: Vec::new(),
    };
    if components.is_empty() || components.len() > MAX_COMPONENTS {
        agg.valid = false;
        agg.restriction_flags.push("unknown".to_string());
        return agg;
    }
    let mut licenses = std::collections::BTreeSet::new();
    let mut exceptions = std::collections::BTreeSet::new();
    let mut unknowns = std::collections::BTreeSet::new();
    let mut flags: Vec<String> = Vec::new();
    for (name, expr) in components {
        let part = aggregate_expression(vocab, expr);
        if !part.valid {
            agg.valid = false;
        }
        licenses.extend(part.licenses.iter().cloned());
        exceptions.extend(part.exceptions.iter().cloned());
        unknowns.extend(part.unknown_parts.iter().cloned());
        for f in &part.restriction_flags {
            if !flags.iter().any(|x| x == f) {
                flags.push(f.clone());
            }
        }
        let _ = name; // evidence lives in `expression`
    }
    agg.licenses = licenses.into_iter().collect();
    agg.exceptions = exceptions.into_iter().collect();
    agg.unknown_parts = unknowns.into_iter().collect();
    // Per-component raw unions were folded into `flags` through the page 03
    // mapping; re-derive the raw union from the mapped licences so the record
    // vocabulary stays consistent.
    let mut raw: Vec<String> = Vec::new();
    for id in &agg.licenses {
        if let Some((_, f)) = vocab.licenses.get(&id.to_ascii_lowercase()) {
            raw.extend(f.iter().cloned());
        }
    }
    if !agg.unknown_parts.is_empty() {
        raw.push("unknown".to_string());
    }
    raw.sort();
    raw.dedup();
    agg.registry_flags = raw;
    agg.restriction_flags = LICENSE_FLAG_VOCABULARY
        .iter()
        .filter(|v| flags.iter().any(|f| f == *v))
        .map(|v| v.to_string())
        .collect();
    agg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vocab() -> Vocabulary {
        Vocabulary::from_json(
            crate::record::HF_TASKS_JSON,
            crate::record::FEATURES_JSON,
            crate::record::LICENSES_JSON,
        )
        .expect("built-in registries")
    }

    #[test]
    fn single_ids_map_through_the_table() {
        let v = vocab();
        let a = aggregate_expression(&v, "Apache-2.0");
        assert!(a.valid);
        assert_eq!(a.licenses, vec!["apache-2.0".to_string()]);
        assert!(a.restriction_flags.contains(&"attribution".to_string()));
        assert!(!a.restriction_flags.contains(&"non-commercial".to_string()));
        // Case-insensitive id lookup, expression kept whole as evidence.
        let m = aggregate_expression(&v, "mit");
        assert!(m.valid);
        assert_eq!(m.licenses, vec!["mit".to_string()]);
        assert_eq!(m.expression, "mit");
    }

    #[test]
    fn or_and_take_the_most_restrictive_reading() {
        let v = vocab();
        // The most restrictive part wins regardless of the operator: CC-BY-NC
        // brings non-commercial into both.
        for expr in ["MIT OR CC-BY-NC-4.0", "MIT AND CC-BY-NC-4.0"] {
            let a = aggregate_expression(&v, expr);
            assert!(a.valid, "{expr}");
            assert_eq!(a.licenses.len(), 2, "{expr}");
            assert!(
                a.restriction_flags.contains(&"non-commercial".to_string()),
                "{expr}"
            );
            assert!(
                a.restriction_flags.contains(&"attribution".to_string()),
                "{expr}"
            );
        }
        // Share-alike reads from the share-alike licences.
        let sa = aggregate_expression(&v, "Apache-2.0 OR CC-BY-SA-4.0");
        assert!(sa.restriction_flags.contains(&"share-alike".to_string()));
        // Two permissive licences produce no restriction tags at all.
        let permissive = aggregate_expression(&v, "MIT OR Apache-2.0");
        assert!(permissive.valid);
        assert!(permissive
            .restriction_flags
            .iter()
            .all(|f| f == "attribution"));
    }

    #[test]
    fn parentheses_and_nested_expressions_parse() {
        let v = vocab();
        let a = aggregate_expression(&v, "(MIT OR Apache-2.0) AND CC-BY-NC-4.0");
        assert!(a.valid);
        assert_eq!(a.licenses.len(), 3);
        assert!(a.restriction_flags.contains(&"non-commercial".to_string()));
        let b = aggregate_expression(&v, "((MIT))");
        assert!(b.valid);
        assert_eq!(b.licenses, vec!["mit".to_string()]);
    }

    #[test]
    fn with_exceptions_are_recorded_not_lost() {
        let v = vocab();
        let a = aggregate_expression(&v, "CC-BY-SA-4.0 WITH LicenseRef-foo-exception");
        assert!(a.valid);
        assert_eq!(a.exceptions, vec!["LicenseRef-foo-exception".to_string()]);
        assert!(a.restriction_flags.contains(&"share-alike".to_string()));
        // A `WITH` without an id is malformed.
        let bad = aggregate_expression(&v, "MIT WITH");
        assert!(!bad.valid);
        assert_eq!(bad.restriction_flags, vec!["unknown".to_string()]);
    }

    #[test]
    fn license_ref_and_version_suffix_ids_parse() {
        let v = vocab();
        let a = aggregate_expression(&v, "LicenseRef-CreativeML-OpenRAIL-M");
        assert!(a.valid);
        assert_eq!(a.licenses, vec!["creativeml-openrail-m".to_string()]);
        // A version-suffixed id that the table does not list stays unknown,
        // never guessed.
        let b = aggregate_expression(&v, "GPL-2.0+");
        assert!(b.valid);
        assert!(b.licenses.is_empty());
        assert_eq!(b.unknown_parts, vec!["GPL-2.0+".to_string()]);
        assert_eq!(b.restriction_flags, vec!["unknown".to_string()]);
    }

    #[test]
    fn malformed_expressions_fail_closed() {
        let v = vocab();
        for bad in [
            "",
            "   ",
            "MIT OR",
            "OR MIT",
            "(MIT",
            "MIT)",
            "MIT AND AND Apache-2.0",
            "()",
            "MIT OR OR Apache-2.0",
            "MIT; Apache-2.0",
            "MIT 'quoted'",
        ] {
            let a = aggregate_expression(&v, bad);
            assert!(!a.valid, "{bad:?} must not parse");
            assert_eq!(a.restriction_flags, vec!["unknown".to_string()], "{bad:?}");
            assert!(a.licenses.is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn hostile_expressions_are_capped_not_parsed_forever() {
        let v = vocab();
        let long: String = "MIT OR ".repeat(500);
        let a = aggregate_expression(&v, long.trim_end());
        assert!(!a.valid, "token cap must refuse");
        assert_eq!(a.restriction_flags, vec!["unknown".to_string()]);
        let huge = format!("{}!", "x".repeat(MAX_EXPRESSION_BYTES + 1));
        assert!(
            !aggregate_expression(&v, &huge).valid,
            "length cap must refuse"
        );
    }

    #[test]
    fn unknown_parts_are_listed_never_dropped() {
        let v = vocab();
        let a = aggregate_expression(&v, "MIT OR LicenseRef-not-in-table");
        assert!(a.valid);
        assert_eq!(a.licenses, vec!["mit".to_string()]);
        assert_eq!(a.unknown_parts, vec!["LicenseRef-not-in-table".to_string()]);
        assert!(a.restriction_flags.contains(&"unknown".to_string()));
    }

    #[test]
    fn component_aggregation_is_the_union_of_restrictions() {
        let v = vocab();
        let comps = [
            ("base", "Apache-2.0"),
            ("adapter", "CC-BY-NC-4.0"),
            ("dataset", "CC-BY-SA-4.0"),
        ];
        let a = aggregate_components(&v, &comps);
        assert!(a.valid);
        assert_eq!(a.licenses.len(), 3);
        for expected in ["non-commercial", "share-alike", "attribution"] {
            assert!(
                a.restriction_flags.iter().any(|f| f == expected),
                "{expected}"
            );
        }
        // An unknown part in any component poisons the whole aggregate.
        let b = aggregate_components(&v, &[("base", "MIT"), ("adapter", "LicenseRef-mystery")]);
        assert!(b.restriction_flags.contains(&"unknown".to_string()));
        assert_eq!(b.unknown_parts, vec!["LicenseRef-mystery".to_string()]);
        // Empty and oversized component sets fail closed.
        assert!(!aggregate_components(&v, &[]).valid);
        let many: Vec<(&str, &str)> = (0..MAX_COMPONENTS + 1)
            .map(|i| (Box::leak(format!("c{i}").into_boxed_str()) as &str, "MIT"))
            .collect();
        assert!(!aggregate_components(&v, &many).valid);
    }

    #[test]
    fn registry_flags_map_onto_the_page_03_vocabulary_in_order() {
        assert_eq!(
            restriction_flags_for(&["permissive", "commercial-allowed", "attribution"]),
            vec!["attribution".to_string()]
        );
        assert_eq!(
            restriction_flags_for(&["copyleft"]),
            vec!["share-alike".to_string()]
        );
        assert_eq!(
            restriction_flags_for(&["rail", "commercial-allowed"]),
            vec!["use-restrictions".to_string()]
        );
        assert_eq!(
            restriction_flags_for(&["non-commercial", "attribution", "unknown"]),
            vec![
                "non-commercial".to_string(),
                "attribution".to_string(),
                "unknown".to_string()
            ]
        );
        assert!(restriction_flags_for(&[]).is_empty());
    }
}
