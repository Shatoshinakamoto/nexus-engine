//! File: crates/nexus-mesh/src/scrubber.rs
//!
//! Purpose: the mandatory, fail-closed **pre-egress airlock scrubber** (`CAP-207`) and the
//! **raw-conversation prohibition filter** (`CAP-208`). Every dataset row, knowledge claim and
//! capsule text passes [`scrub`] before it may be queued for mesh sync or export.
//!
//! Stages (in order):
//! 1. Size and encoding gate (UTF-8 only, <= 1 MiB per item).
//! 2. Trojan-source Unicode removal (bidi overrides, zero-width, tag characters; CWE-1007).
//! 3. Path normalisation: configured workspace roots become `<workspace>`, home folders become
//!    `~` (usernames and private layouts never leave the machine, CWE-200).
//! 4. Secret patterns: private-key blocks, cloud / Git / chat / model-hub tokens, JWTs, URL
//!    credentials and `password = ...` style assignments.
//! 5. PII: e-mail addresses, phone numbers, US SSNs, Luhn-valid card numbers, IPv4 addresses.
//! 6. High-entropy tokens: >= 20 chars, letters and digits mixed, Shannon entropy above the
//!    configured threshold (catches unknown key formats).
//! 7. Code literal stripping (optional, on by default): quoted string literals of 8+ chars in code
//!    rows become `"<lit>"`. This is lexical, not a full AST pass (documented limit).
//! 8. Residue check: all detectors run again on the output; any hit is an error (fail closed).
//!
//! Trust boundary: the input is local workspace content about to leave the machine.
//!
//! Security controls: CWE-200 / CWE-312 / CWE-359 (no secrets or personal data exported), NIST
//! SC-7(10) (prevent exfiltration), AC-4 (information flow enforcement), CWE-1333 (linear-time
//! `regex` engine, compiled once with size limits), fail closed (CWE-636). Reports carry only
//! counts per kind, never the matched text (CWE-532).
//!
//! Dependencies: regex.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::{Regex, RegexBuilder};
use serde::Serialize;

use crate::{MeshError, Result};

/// Largest single item scrubbed (1 MiB).
pub const MAX_ITEM_BYTES: usize = 1024 * 1024;

/// Scrubber settings (from `[airlock]`).
#[derive(Debug, Clone)]
pub struct Policy {
    /// Entropy threshold in bits per char.
    pub entropy_threshold_bits: f64,
    /// Strip quoted literals in code items.
    pub strip_code_literals: bool,
    /// Workspace roots to normalise.
    pub workspace_roots: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            entropy_threshold_bits: 4.0,
            strip_code_literals: true,
            workspace_roots: Vec::new(),
        }
    }
}

impl Policy {
    /// Policy from the config's `[airlock]` section.
    pub fn from_config(a: &crate::config::AirlockSection) -> Self {
        Self {
            entropy_threshold_bits: a.entropy_threshold_bits,
            strip_code_literals: a.strip_code_literals,
            workspace_roots: a.workspace_roots.clone(),
        }
    }
}

/// What the scrubber removed (counts only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Redactions per kind.
    pub redactions: BTreeMap<&'static str, u32>,
}

impl Report {
    /// Total redactions.
    pub fn total(&self) -> u32 {
        self.redactions.values().sum()
    }

    /// Adds another report.
    pub fn merge(&mut self, other: &Report) {
        for (k, v) in &other.redactions {
            *self.redactions.entry(k).or_insert(0) += v;
        }
    }

    fn add(&mut self, kind: &'static str, n: usize) {
        if n > 0 {
            *self.redactions.entry(kind).or_insert(0) += n as u32;
        }
    }
}

/// Whether the item is code (enables literal stripping).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    /// Natural-language text.
    Text,
    /// Source code.
    Code,
}

fn re(p: &str) -> Regex {
    // SECURITY: bounded compiled size (CWE-1333 / CWE-400). Patterns are constants, so a failure
    // here is a programming error caught by the unit tests.
    RegexBuilder::new(p)
        .size_limit(1 << 22)
        .dfa_size_limit(1 << 22)
        .build()
        .expect("static regex")
}

struct Patterns {
    secrets: Vec<(&'static str, Regex)>,
    url_cred: Regex,
    assignment: Regex,
    pii: Vec<(&'static str, Regex)>,
    card: Regex,
    ipv4: Regex,
    home: Regex,
    token: Regex,
    literal: Regex,
    pem_any: Regex,
    role_line: Regex,
    chat_markup: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        secrets: vec![
            ("private_key", re(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)")),
            ("aws_key", re(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
            ("github_token", re(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
            ("api_key", re(r"\bsk-[A-Za-z0-9_\-]{16,}")),
            ("hf_token", re(r"\bhf_[A-Za-z0-9]{20,}")),
            ("google_key", re(r"\bAIza[0-9A-Za-z_\-]{30,}")),
            ("slack_token", re(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
            ("jwt", re(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
        ],
        url_cred: re(r"([A-Za-z][A-Za-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@"),
        assignment: re(
            r#"(?i)\b(password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|client[_\-]?secret)\b(\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s,;]+)"#,
        ),
        pii: vec![
            ("email", re(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
            ("ssn", re(r"\b\d{3}-\d{2}-\d{4}\b")),
            ("phone", re(r"(?:\+\d{1,3}[ .\-]?)?\(?\b\d{3}\)?[ .\-]\d{3}[ .\-]\d{4}\b")),
        ],
        card: re(r"\b(?:\d[ \-]?){12,18}\d\b"),
        ipv4: re(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        home: re(r"(?:/home/|/Users/|[A-Za-z]:\\Users\\)[^/\\\s]+"),
        token: re(r"[A-Za-z0-9+/=_\-]{20,}"),
        literal: re(r#""(?:[^"\\\n]|\\.){8,}"|'(?:[^'\\\n]|\\.){8,}'"#),
        pem_any: re(r"-----BEGIN [A-Z0-9 ]+-----"),
        role_line: re(r"(?im)^\s*(?:user|assistant|system|human|ai|bot)\s*:"),
        chat_markup: re(r#"<\|im_start\|>|\[INST\]|"role"\s*:\s*"(?:user|assistant|system)""#),
    })
}

/// Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    let mut n = 0u32;
    for b in s.bytes() {
        counts[b as usize] += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

fn luhn_ok(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = (*d - b'0') as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn is_trojan(c: char) -> bool {
    matches!(c as u32,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200B..=0x200F | 0xFEFF | 0x061C | 0xE0000..=0xE007F)
}

fn high_entropy(tok: &str, threshold: f64) -> bool {
    !tok.starts_with('/')
        && tok.bytes().any(|b| b.is_ascii_digit())
        && tok.bytes().any(|b| b.is_ascii_alphabetic())
        && shannon_entropy(tok) > threshold
}

/// Runs every detector; returns the first kind found (used by the residue check).
fn detect(text: &str, policy: &Policy) -> Option<&'static str> {
    let p = patterns();
    if p.pem_any.is_match(text) {
        return Some("pem");
    }
    for (k, r) in &p.secrets {
        if r.is_match(text) {
            return Some(k);
        }
    }
    if p.url_cred.is_match(text) {
        return Some("url_credential");
    }
    for c in p.assignment.captures_iter(text) {
        if !c[3].contains("[REDACTED:") {
            return Some("assignment");
        }
    }
    for (k, r) in &p.pii {
        if r.is_match(text) {
            return Some(k);
        }
    }
    for m in p.card.find_iter(text) {
        let d: Vec<u8> = m.as_str().bytes().filter(|b| b.is_ascii_digit()).collect();
        if (13..=19).contains(&d.len()) && luhn_ok(&d) {
            return Some("card");
        }
    }
    if p.ipv4.find_iter(text).any(|m| {
        m.as_str()
            .split('.')
            .all(|o| o.parse::<u16>().is_ok_and(|v| v <= 255))
    }) {
        return Some("ip");
    }
    if p.home.is_match(text) {
        return Some("home_path");
    }
    if p.token
        .find_iter(text)
        .any(|m| high_entropy(m.as_str(), policy.entropy_threshold_bits))
    {
        return Some("high_entropy");
    }
    if text.chars().any(is_trojan) {
        return Some("trojan_unicode");
    }
    None
}

/// Scrubs one item for egress.
///
/// Parameters: `text` the item; `kind` text or code; `policy` the airlock settings.
/// Returns the cleaned text and a count-only report.
/// Errors: `item_too_large`, `scrub_residue` (a detector still fires after redaction: the item
/// must not leave).
///
/// Security: see the module docs; the function is deterministic and never returns partially
/// scrubbed text on error (fail closed).
pub fn scrub(text: &str, kind: ItemKind, policy: &Policy) -> Result<(String, Report)> {
    if text.len() > MAX_ITEM_BYTES {
        return Err(MeshError("item_too_large"));
    }
    let p = patterns();
    let mut rep = Report::default();

    // Stage 2: trojan unicode.
    let before = text.chars().count();
    let mut s: String = text.chars().filter(|c| !is_trojan(*c)).collect();
    rep.add("trojan_unicode", before - s.chars().count());

    // Stage 3: paths. Longest roots first so nested roots normalise to the deepest one.
    let mut roots = policy.workspace_roots.clone();
    roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
    for r in &roots {
        let n = s.matches(r.as_str()).count();
        if n > 0 {
            s = s.replace(r.as_str(), "<workspace>");
            rep.add("workspace_path", n);
        }
    }
    let n = p.home.find_iter(&s).count();
    if n > 0 {
        s = p.home.replace_all(&s, "~").into_owned();
        rep.add("home_path", n);
    }

    // Stage 4: secrets.
    for (k, r) in &p.secrets {
        let n = r.find_iter(&s).count();
        if n > 0 {
            s = r
                .replace_all(&s, format!("[REDACTED:{k}]").as_str())
                .into_owned();
            rep.add(k, n);
        }
    }
    let n = p.url_cred.find_iter(&s).count();
    if n > 0 {
        s = p.url_cred.replace_all(&s, "${1}[REDACTED]@").into_owned();
        rep.add("url_credential", n);
    }
    let n = p
        .assignment
        .captures_iter(&s)
        .filter(|c| !c[3].contains("[REDACTED:"))
        .count();
    if n > 0 {
        s = p
            .assignment
            .replace_all(&s, |c: &regex::Captures| {
                if c[3].contains("[REDACTED:") {
                    c[0].to_string()
                } else {
                    format!("{}{}[REDACTED:assignment]", &c[1], &c[2])
                }
            })
            .into_owned();
        rep.add("assignment", n);
    }

    // Stage 5: PII.
    for (k, r) in &p.pii {
        let n = r.find_iter(&s).count();
        if n > 0 {
            s = r
                .replace_all(&s, format!("[REDACTED:{k}]").as_str())
                .into_owned();
            rep.add(k, n);
        }
    }
    let mut cards = 0usize;
    s = p
        .card
        .replace_all(&s, |c: &regex::Captures| {
            let d: Vec<u8> = c[0].bytes().filter(|b| b.is_ascii_digit()).collect();
            if (13..=19).contains(&d.len()) && luhn_ok(&d) {
                cards += 1;
                "[REDACTED:card]".to_string()
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    rep.add("card", cards);
    let mut ips = 0usize;
    s = p
        .ipv4
        .replace_all(&s, |c: &regex::Captures| {
            if c[0]
                .split('.')
                .all(|o| o.parse::<u16>().is_ok_and(|v| v <= 255))
            {
                ips += 1;
                "[REDACTED:ip]".to_string()
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    rep.add("ip", ips);

    // Stage 6: entropy.
    let mut ent = 0usize;
    let th = policy.entropy_threshold_bits;
    s = p
        .token
        .replace_all(&s, |c: &regex::Captures| {
            if high_entropy(&c[0], th) {
                ent += 1;
                "[REDACTED:high_entropy]".to_string()
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    rep.add("high_entropy", ent);

    // Stage 7: code literals.
    if kind == ItemKind::Code && policy.strip_code_literals {
        let n = p.literal.find_iter(&s).count();
        if n > 0 {
            s = p.literal.replace_all(&s, "\"<lit>\"").into_owned();
            rep.add("code_literal", n);
        }
    }

    // Stage 8: residue (fail closed).
    if detect(&s, policy).is_some() {
        return Err(MeshError("scrub_residue"));
    }
    crate::telemetry::emit(
        "mesh.scrub",
        if kind == ItemKind::Code {
            "code"
        } else {
            "text"
        },
        crate::telemetry::Kind::Progress,
        f64::from(rep.total()),
        None,
        true,
    );
    Ok((s, rep))
}

/// Refuses raw chat transcripts (`CAP-208`): two or more speaker lines (`user:`, `assistant:` ...)
/// or chat markup (`<|im_start|>`, `[INST]`, `"role": "user"`).
///
/// Errors: `raw_conversation`.
pub fn refuse_raw_conversation(text: &str) -> Result<()> {
    let p = patterns();
    if p.chat_markup.is_match(text) || p.role_line.find_iter(text).count() >= 2 {
        return Err(MeshError("raw_conversation"));
    }
    Ok(())
}

/// The only shape a dataset row may take when it leaves the node (`CAP-208`): an abstract
/// problem, a verified solution pattern and the verifier's receipt id. Never chat prose.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralizedRecord {
    /// Abstract problem statement.
    pub problem: String,
    /// Verified solution pattern (code or text).
    pub solution_pattern: String,
    /// Verifier receipt id (hex digest of the passing check).
    pub verifier_receipt: String,
    /// Domain tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// True when `text` would leave the scrubber unchanged and is not a raw conversation (the
/// ingress re-check of items received from peers).
pub fn is_clean(text: &str, policy: &Policy) -> bool {
    refuse_raw_conversation(text).is_ok()
        && matches!(scrub(text, ItemKind::Text, policy), Ok((s, r)) if s == text && r.total() == 0)
}

/// Prepares a record for export: refuses raw conversations, requires a receipt, scrubs every
/// field. Returns the scrubbed record and the combined report.
///
/// Errors: `raw_conversation`, `missing_receipt`, `bad_tag`, scrub errors.
pub fn prepare_export(
    rec: &GeneralizedRecord,
    policy: &Policy,
) -> Result<(GeneralizedRecord, Report)> {
    refuse_raw_conversation(&rec.problem)?;
    refuse_raw_conversation(&rec.solution_pattern)?;
    // SECURITY: only verified knowledge is shared; a row without a receipt never leaves (CAP-208).
    let r = rec.verifier_receipt.as_bytes();
    if r.len() < 16 || r.len() > 128 || !r.iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(MeshError("missing_receipt"));
    }
    for t in &rec.tags {
        crate::config::validate_tag(t)?;
    }
    let (problem, mut rep) = scrub(&rec.problem, ItemKind::Text, policy)?;
    let (solution_pattern, r2) = scrub(&rec.solution_pattern, ItemKind::Code, policy)?;
    rep.merge(&r2);
    Ok((
        GeneralizedRecord {
            problem,
            solution_pattern,
            verifier_receipt: rec.verifier_receipt.to_ascii_lowercase(),
            tags: rec.tags.clone(),
        },
        rep,
    ))
}
