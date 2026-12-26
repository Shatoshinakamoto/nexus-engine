// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_typed_output.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13 / AU-10, NIST SSDF PW.5, OWASP ASVS L2 V5.1,
//           CWE-20 / CWE-125 / CWE-190 / CWE-345 / CWE-347 / CWE-400 / CWE-532
// Purpose: Fourth mode Domain IX (typed output head) primitives built on 2026-12-07 by the
//          thread "Build fourth-mode typed output and provenance" (opt-in file; nothing in
//          the default generate path calls it). Each item is a deterministic host-side
//          primitive that a typed output port hands its payload to:
//            - `<COPY_SPAN>` byte-pointer gate and 12-byte descriptor (CAP-327)
//            - token-tree item copy with identifier renames (CAP-328)
//            - SHA-256-anchored search-and-replace edits + unified diff emit/apply (CAP-329)
//            - ECDSA P-256 signed proof-carrying receipts (CAP-334)
//            - multi-channel SSE multiplexing of text / state delta / citations (CAP-337)
//            - reasoning vs. visible-answer budget governor (CAP-338)
//            - exact citation span verifier (CAP-348)
//            - top-3 tradeoff table for open-ended intents (CAP-349)
//            - streaming outbound secret airlock with chunk-boundary safety (CAP-354)
//            - reasoning step-through debugger (CAP-356)
//            - per-span confidence highlighting classes (CAP-358)
//            - streaming prefix commitment with pending-suffix rollback (CAP-360)
//            - aleatoric / epistemic uncertainty decomposition over slices (CAP-361)
// Inputs:  model-proposed strings and numbers (UNTRUSTED), artifact bytes held by the
//          caller, and the caller's signing key.
// Outputs: verified values, typed errors, signed receipts.
// Security controls:
//   - CWE-20 / CWE-400: every parser has explicit length, count and depth caps.
//   - CWE-125 / CWE-190: all offsets use checked arithmetic and slice-bound checks.
//   - CWE-345 / CWE-347: edits apply only when SHA-256 anchors match; receipts are
//     ECDSA P-256 (owner decision: approved crypto only) via `ring`, never home-made.
//   - CWE-532: the stream airlock reuses `scrub_secrets_for_mesh` and holds back any
//     line that a secret could still span.
// Dependencies: `ring` 0.17.14 (ECDSA P-256, already in the tree), `sha2`, `hex`,
//          `serde`, `serde_json`. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::scrub_secrets_for_mesh;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// =============================================================================
// CAP-327: <COPY_SPAN artifact="art_..." start=N len=N> pointer gate
// =============================================================================

/// Largest span one pointer may copy (1 MiB). SECURITY: bounds output growth (CWE-400).
pub const MAX_COPY_SPAN_LEN: usize = 1 << 20;
/// Most pointers spliced into one output. SECURITY: bounds work per response (CWE-400).
pub const MAX_COPY_SPANS_PER_OUTPUT: usize = 4096;

/// A parsed `<COPY_SPAN>` pointer emitted by `H_pointer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopySpanTag {
    pub artifact_id: String,
    pub start: usize,
    pub len: usize,
}

/// Artifact ids are `art_` + 8..64 lowercase hex characters.
pub fn is_valid_artifact_id(id: &str) -> bool {
    let Some(h) = id.strip_prefix("art_") else {
        return false;
    };
    (8..=64).contains(&h.len()) && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_usize_field(s: &str) -> Result<usize> {
    // SECURITY: digits only, at most 12 of them, so no sign tricks and no overflow (CWE-190).
    if s.is_empty() || s.len() > 12 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(format!("COPY_SPAN number '{s}' is not 1..12 digits")));
    }
    s.parse::<usize>()
        .map_err(|_| bad("COPY_SPAN number out of range"))
}

impl CopySpanTag {
    /// Parses exactly one tag of the form `<COPY_SPAN artifact="art_x" start=N len=N>`.
    ///
    /// Security: strict fixed grammar (no attribute reordering, no extra attributes),
    /// artifact ids allow-listed, numbers digit-only (CWE-20).
    pub fn parse(tag: &str) -> Result<Self> {
        let body = tag
            .strip_prefix("<COPY_SPAN artifact=\"")
            .and_then(|r| r.strip_suffix('>'))
            .ok_or_else(|| bad("not a COPY_SPAN tag"))?;
        let (artifact_id, rest) = body
            .split_once('"')
            .ok_or_else(|| bad("unterminated artifact id"))?;
        let rest = rest
            .strip_prefix(" start=")
            .ok_or_else(|| bad("missing start="))?;
        let (start, len) = rest
            .split_once(" len=")
            .ok_or_else(|| bad("missing len="))?;
        if !is_valid_artifact_id(artifact_id) {
            return Err(bad("artifact id must be art_ + 8..64 lowercase hex"));
        }
        let t = Self {
            artifact_id: artifact_id.to_string(),
            start: parse_usize_field(start)?,
            len: parse_usize_field(len)?,
        };
        if t.len > MAX_COPY_SPAN_LEN {
            return Err(bad("COPY_SPAN len above 1 MiB cap"));
        }
        Ok(t)
    }

    /// Renders the canonical tag text.
    pub fn render(&self) -> String {
        format!(
            "<COPY_SPAN artifact=\"{}\" start={} len={}>",
            self.artifact_id, self.start, self.len
        )
    }

    /// Resolves the pointer to the exact bytes of the artifact.
    ///
    /// Security: checked end offset (CWE-190), bound check (CWE-125).
    pub fn resolve<'a>(&self, artifact: &'a [u8]) -> Result<&'a [u8]> {
        let end = self
            .start
            .checked_add(self.len)
            .ok_or_else(|| bad("COPY_SPAN offset overflow"))?;
        artifact.get(self.start..end).ok_or_else(|| {
            bad(format!(
                "COPY_SPAN [{}..{end}] outside artifact of {} bytes",
                self.start,
                artifact.len()
            ))
        })
    }

    /// Packs the pointer into the 12-byte wire descriptor `(artifact_index u32, start u32,
    /// len u32)`, little endian. `artifact_index` is the artifact's slot in the response's
    /// artifact table.
    pub fn to_descriptor(&self, artifact_index: u32) -> Result<[u8; 12]> {
        let start = u32::try_from(self.start).map_err(|_| bad("start does not fit u32"))?;
        let len = u32::try_from(self.len).map_err(|_| bad("len does not fit u32"))?;
        let mut d = [0u8; 12];
        d[..4].copy_from_slice(&artifact_index.to_le_bytes());
        d[4..8].copy_from_slice(&start.to_le_bytes());
        d[8..].copy_from_slice(&len.to_le_bytes());
        Ok(d)
    }

    /// Unpacks a 12-byte descriptor against the response's artifact table.
    pub fn from_descriptor(d: &[u8], artifact_table: &[String]) -> Result<Self> {
        if d.len() != 12 {
            return Err(bad("descriptor must be exactly 12 bytes"));
        }
        let word = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as usize;
        let id = artifact_table
            .get(word(0))
            .ok_or_else(|| bad("descriptor artifact index out of table"))?;
        let t = Self {
            artifact_id: id.clone(),
            start: word(4),
            len: word(8),
        };
        if t.len > MAX_COPY_SPAN_LEN || !is_valid_artifact_id(id) {
            return Err(bad("descriptor refers to an invalid span"));
        }
        Ok(t)
    }
}

/// Replaces every `<COPY_SPAN ...>` tag in `text` with the exact artifact bytes.
///
/// The copied span must be valid UTF-8 on its own (a pointer that splits a character
/// is refused rather than producing U+FFFD). Unknown artifacts, malformed tags and
/// out-of-range spans fail closed: nothing is returned.
pub fn splice_copy_spans(text: &str, artifacts: &BTreeMap<String, Vec<u8>>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut n = 0usize;
    while let Some(pos) = rest.find("<COPY_SPAN ") {
        out.push_str(&rest[..pos]);
        let close = rest[pos..]
            .find('>')
            .ok_or_else(|| bad("unterminated COPY_SPAN tag"))?;
        let tag = CopySpanTag::parse(&rest[pos..=pos + close])?;
        n += 1;
        if n > MAX_COPY_SPANS_PER_OUTPUT {
            return Err(bad("too many COPY_SPAN pointers in one output"));
        }
        let art = artifacts
            .get(&tag.artifact_id)
            .ok_or_else(|| bad(format!("unknown artifact {}", tag.artifact_id)))?;
        let bytes = tag.resolve(art)?;
        let s =
            std::str::from_utf8(bytes).map_err(|_| bad("COPY_SPAN splits a UTF-8 character"))?;
        out.push_str(s);
        rest = &rest[pos + close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

// =============================================================================
// CAP-328: token-tree item copy with identifier renames
// =============================================================================

/// Lexical token class of the Rust-like tokenizer used by the structural copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokKind {
    Ident,
    Literal,
    Comment,
    Whitespace,
    Punct,
}

/// One token with its byte range in the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tok {
    pub kind: TokKind,
    pub start: usize,
    pub end: usize,
}

/// Most tokens the structural tools accept. SECURITY: CWE-400.
pub const MAX_TOKENS: usize = 200_000;

/// Tokenizes Rust-like source: identifiers, string / raw string / char literals,
/// lifetimes, nested block comments, line comments, numbers and punctuation.
/// Unterminated strings or comments are an error (no silent mis-scan).
pub fn tokenize_rust_like(src: &str) -> Result<Vec<Tok>> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < b.len() {
        if out.len() >= MAX_TOKENS {
            return Err(bad("source has too many tokens"));
        }
        let start = i;
        let c = b[i];
        let kind = if c.is_ascii_whitespace() {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            TokKind::Whitespace
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            TokKind::Comment
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 0usize;
            loop {
                if i + 1 >= b.len() {
                    return Err(bad("unterminated block comment"));
                }
                if b[i] == b'/' && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            TokKind::Comment
        } else if c == b'r' && matches!(b.get(i + 1), Some(b'#') | Some(b'"')) && {
            let mut j = i + 1;
            while j < b.len() && b[j] == b'#' {
                j += 1;
            }
            b.get(j) == Some(&b'"')
        } {
            // Raw string r#"..."#: count hashes, find the matching close.
            let mut j = i + 1;
            let mut hashes = 0usize;
            while b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            j += 1;
            loop {
                if j >= b.len() {
                    return Err(bad("unterminated raw string"));
                }
                if b[j] == b'"'
                    && b.len() >= j + 1 + hashes
                    && b[j + 1..j + 1 + hashes].iter().all(|&h| h == b'#')
                {
                    i = j + 1 + hashes;
                    break;
                }
                j += 1;
            }
            TokKind::Literal
        } else if c == b'"' || (c == b'b' && b.get(i + 1) == Some(&b'"')) {
            i += if c == b'b' { 2 } else { 1 };
            loop {
                match b.get(i) {
                    None => return Err(bad("unterminated string literal")),
                    Some(b'\\') => i += 2,
                    Some(b'"') => {
                        i += 1;
                        break;
                    }
                    _ => i += 1,
                }
            }
            TokKind::Literal
        } else if c == b'\'' {
            // Char literal ('a', '\n', '\u{1F600}') or lifetime ('a).
            let is_char = match b.get(i + 1) {
                Some(b'\\') => true,
                Some(_) => {
                    // A char literal closes within one UTF-8 character.
                    let ch_len = src[i + 1..].chars().next().map(char::len_utf8).unwrap_or(1);
                    b.get(i + 1 + ch_len) == Some(&b'\'')
                }
                None => false,
            };
            if is_char {
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err(bad("unterminated char literal")),
                        Some(b'\\') => i += 2,
                        Some(b'\'') => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                TokKind::Literal
            } else {
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                TokKind::Punct
            }
        } else if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] >= 0x80) {
                i += 1;
            }
            TokKind::Ident
        } else if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                // Stop before a range operator `..`.
                if b[i] == b'.' && b.get(i + 1) == Some(&b'.') {
                    break;
                }
                i += 1;
            }
            TokKind::Literal
        } else {
            // One punctuation byte; a multi-byte char falls in the Ident arm above.
            i += 1;
            TokKind::Punct
        };
        out.push(Tok {
            kind,
            start,
            end: i,
        });
    }
    Ok(out)
}

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while",
];

fn is_plain_ident(s: &str) -> bool {
    let mut cs = s.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && s.len() <= 128
        && !RUST_KEYWORDS.contains(&s)
}

/// Copies the item (`fn`, `struct`, `enum`, `trait`, `mod`) named `symbol` as a token
/// tree: from the item keyword (with a preceding `pub`/`pub(..)`) to the matching
/// closing brace, then renames identifier tokens per `rename_map`. Strings, comments and
/// identifiers that merely contain a key are never touched.
///
/// Errors: symbol missing or defined twice, unbalanced braces, invalid rename targets.
pub fn copy_item_with_renames(
    src: &str,
    symbol: &str,
    rename_map: &BTreeMap<String, String>,
) -> Result<String> {
    if !is_plain_ident(symbol) {
        return Err(bad("symbol must be a plain identifier"));
    }
    for (k, v) in rename_map {
        if !is_plain_ident(k) || !is_plain_ident(v) {
            return Err(bad(format!(
                "rename {k} -> {v} is not identifier to identifier"
            )));
        }
    }
    let toks = tokenize_rust_like(src)?;
    let sig: Vec<usize> = (0..toks.len())
        .filter(|&i| !matches!(toks[i].kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    let text = |i: usize| &src[toks[i].start..toks[i].end];
    let mut hits = Vec::new();
    for w in sig.windows(2) {
        if matches!(text(w[0]), "fn" | "struct" | "enum" | "trait" | "mod")
            && toks[w[1]].kind == TokKind::Ident
            && text(w[1]) == symbol
        {
            hits.push(w[0]);
        }
    }
    let kw = match hits.as_slice() {
        [one] => *one,
        [] => return Err(bad(format!("symbol {symbol} not found"))),
        _ => return Err(bad(format!("symbol {symbol} is defined more than once"))),
    };
    // Include a directly preceding `pub` or `pub(...)`.
    let kpos = sig.iter().position(|&i| i == kw).unwrap_or(0);
    let mut first = kw;
    if kpos >= 1 && text(sig[kpos - 1]) == "pub" {
        first = sig[kpos - 1];
    } else if kpos >= 4
        && text(sig[kpos - 1]) == ")"
        && text(sig[kpos - 3]) == "("
        && text(sig[kpos - 4]) == "pub"
    {
        first = sig[kpos - 4];
    }
    let mut depth = 0i64;
    let mut last = None;
    for &i in &sig[kpos..] {
        match text(i) {
            "{" => depth += 1,
            "}" => {
                depth -= 1;
                if depth == 0 {
                    last = Some(i);
                    break;
                }
                if depth < 0 {
                    return Err(bad("unbalanced braces"));
                }
            }
            ";" if depth == 0 => {
                last = Some(i); // unit / tuple struct
                break;
            }
            _ => {}
        }
    }
    let last = last.ok_or_else(|| bad("item body is not closed"))?;
    let mut out = String::new();
    for t in &toks[first..=last] {
        let s = &src[t.start..t.end];
        match (t.kind, rename_map.get(s)) {
            (TokKind::Ident, Some(new)) => out.push_str(new),
            _ => out.push_str(s),
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-329: SHA-256 anchored search-and-replace edits + unified diff
// =============================================================================

/// One anchored edit descriptor from the patch head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoredEdit {
    pub target_artifact_id: String,
    /// SHA-256 (hex) of `exact_target`.
    pub expected_span_sha256: String,
    pub exact_target: String,
    pub replacement: String,
}

/// Why an anchored edit was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditConflict {
    FileDigestMismatch,
    SpanDigestMismatch { edit: usize },
    TargetNotFound { edit: usize },
    TargetAmbiguous { edit: usize, occurrences: usize },
    EditsOverlap { a: usize, b: usize },
    WrongArtifact { edit: usize },
    EmptyTarget { edit: usize },
}

/// Applies `edits` to `file` atomically: either every edit applies or none does.
///
/// Checks, in order: the live file's SHA-256 equals `expected_file_sha256`; every
/// edit targets `artifact_id`; every span digest matches its target text; every target
/// occurs exactly once; no two targets overlap. SECURITY: CWE-345 (stale or forged
/// edits are refused instead of corrupting the file).
pub fn apply_anchored_edits(
    artifact_id: &str,
    file: &str,
    expected_file_sha256: &str,
    edits: &[AnchoredEdit],
) -> std::result::Result<String, EditConflict> {
    if sha256_hex(file.as_bytes()) != expected_file_sha256.to_ascii_lowercase() {
        return Err(EditConflict::FileDigestMismatch);
    }
    let mut spans = Vec::with_capacity(edits.len());
    for (k, e) in edits.iter().enumerate() {
        if e.target_artifact_id != artifact_id {
            return Err(EditConflict::WrongArtifact { edit: k });
        }
        if e.exact_target.is_empty() {
            return Err(EditConflict::EmptyTarget { edit: k });
        }
        if sha256_hex(e.exact_target.as_bytes()) != e.expected_span_sha256.to_ascii_lowercase() {
            return Err(EditConflict::SpanDigestMismatch { edit: k });
        }
        let occ: Vec<usize> = file
            .match_indices(e.exact_target.as_str())
            .map(|(i, _)| i)
            .collect();
        // Overlapping occurrences (e.g. "aa" in "aaa") also make the anchor ambiguous.
        let overlapping = (1..file.len())
            .filter(|&i| file.is_char_boundary(i) && file[i..].starts_with(e.exact_target.as_str()))
            .count()
            + usize::from(file.starts_with(e.exact_target.as_str()));
        match (occ.len(), overlapping) {
            (0, _) => return Err(EditConflict::TargetNotFound { edit: k }),
            (1, 1) => spans.push((occ[0], occ[0] + e.exact_target.len(), k)),
            (_, n) => {
                return Err(EditConflict::TargetAmbiguous {
                    edit: k,
                    occurrences: n,
                })
            }
        }
    }
    spans.sort();
    for w in spans.windows(2) {
        if w[1].0 < w[0].1 {
            return Err(EditConflict::EditsOverlap {
                a: w[0].2,
                b: w[1].2,
            });
        }
    }
    let mut out = String::with_capacity(file.len());
    let mut cur = 0;
    for (s, e, k) in spans {
        out.push_str(&file[cur..s]);
        out.push_str(&edits[k].replacement);
        cur = e;
    }
    out.push_str(&file[cur..]);
    Ok(out)
}

/// Most lines per side the diff accepts (O(n*m) LCS). SECURITY: CWE-400.
pub const MAX_DIFF_LINES: usize = 4000;

fn split_lines_keep(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').collect()
}

/// Aligns two lists of lines by their longest common subsequence. Gives `(tag, index in a, index in b)` with the tag
/// ' ' (in both), '-' (only in `a`) or '+' (only in `b`).
///
/// SECURITY: time and memory grow with `a.len() * b.len()`, so every caller caps the lines first (CWE-400).
pub(crate) fn line_ops(a: &[&str], b: &[&str]) -> Vec<(char, usize, usize)> {
    let (n, m) = (a.len(), b.len());
    let mut lcs = vec![0u32; (n + 1) * (m + 1)];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i * (m + 1) + j] = if a[i] == b[j] {
                lcs[(i + 1) * (m + 1) + j + 1] + 1
            } else {
                lcs[(i + 1) * (m + 1) + j].max(lcs[i * (m + 1) + j + 1])
            };
        }
    }
    let mut ops = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            ops.push((' ', i, j));
            i += 1;
            j += 1;
        } else if i < n && (j == m || lcs[(i + 1) * (m + 1) + j] >= lcs[i * (m + 1) + j + 1]) {
            // Deletions before insertions, as `diff -u` prints them.
            ops.push(('-', i, j));
            i += 1;
        } else {
            ops.push(('+', i, j));
            j += 1;
        }
    }
    ops
}

/// Emits a unified diff (`---`/`+++`/`@@` hunks, `context` lines of context) from `old`
/// to `new`, computed from a longest-common-subsequence line alignment.
pub fn unified_diff(old: &str, new: &str, context: usize) -> Result<String> {
    let a = split_lines_keep(old);
    let b = split_lines_keep(new);
    if a.len() > MAX_DIFF_LINES || b.len() > MAX_DIFF_LINES {
        return Err(bad("diff input above line cap"));
    }
    let ops = line_ops(&a, &b);
    let mut out = String::from("--- a\n+++ b\n");
    let changed: Vec<usize> = (0..ops.len()).filter(|&k| ops[k].0 != ' ').collect();
    let mut k = 0;
    while k < changed.len() {
        let lo = changed[k].saturating_sub(context);
        let mut hi = changed[k];
        while k < changed.len() && changed[k] <= hi + 2 * context + 1 {
            hi = changed[k];
            k += 1;
        }
        let hi = (hi + context).min(ops.len() - 1);
        let seg = &ops[lo..=hi];
        let old_start = seg.first().map(|o| o.1).unwrap_or(0);
        let new_start = seg.first().map(|o| o.2).unwrap_or(0);
        let old_len = seg.iter().filter(|o| o.0 != '+').count();
        let new_len = seg.iter().filter(|o| o.0 != '-').count();
        // Unified diff convention: an empty side's start is the line before.
        let os = if old_len == 0 {
            old_start
        } else {
            old_start + 1
        };
        let ns = if new_len == 0 {
            new_start
        } else {
            new_start + 1
        };
        out.push_str(&format!("@@ -{os},{old_len} +{ns},{new_len} @@\n"));
        for &(t, oi, nj) in seg {
            let line = if t == '+' { b[nj] } else { a[oi] };
            out.push(t);
            out.push_str(line);
            if !line.ends_with('\n') {
                out.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
    Ok(out)
}

/// Applies a unified diff produced by [`unified_diff`] to `old`, verifying every
/// context and removed line against the live text (conflict-checked).
pub fn apply_unified_diff(old: &str, diff: &str) -> Result<String> {
    let a = split_lines_keep(old);
    let mut out = String::new();
    let mut cur = 0usize; // next old line to copy
    let lines: Vec<&str> = diff.split_inclusive('\n').collect();
    let mut k = 0;
    if lines.len() < 2 || !lines[0].starts_with("--- ") || !lines[1].starts_with("+++ ") {
        return Err(bad("diff header missing"));
    }
    k += 2;
    while k < lines.len() {
        let h = lines[k];
        let inner = h
            .strip_prefix("@@ -")
            .and_then(|r| r.trim_end().strip_suffix(" @@"))
            .ok_or_else(|| bad("bad hunk header"))?;
        let (old_part, _) = inner
            .split_once(" +")
            .ok_or_else(|| bad("bad hunk header"))?;
        let (os, ol) = old_part
            .split_once(',')
            .ok_or_else(|| bad("bad hunk header"))?;
        let os: usize = os.parse().map_err(|_| bad("bad hunk start"))?;
        let ol: usize = ol.parse().map_err(|_| bad("bad hunk len"))?;
        let start = if ol == 0 {
            os
        } else {
            os.checked_sub(1).ok_or_else(|| bad("bad hunk start"))?
        };
        if start < cur || start > a.len() {
            return Err(bad("hunk out of order or past end"));
        }
        for l in &a[cur..start] {
            out.push_str(l);
        }
        cur = start;
        k += 1;
        while k < lines.len() && !lines[k].starts_with("@@ ") {
            let l = lines[k];
            let (tag, body) = l.split_at(1);
            // A following "\ No newline" marker strips the newline we added on emit.
            let no_nl = lines
                .get(k + 1)
                .is_some_and(|n| n.starts_with("\\ No newline"));
            let body_owned;
            let body = if no_nl {
                body_owned = body.strip_suffix('\n').unwrap_or(body).to_string();
                body_owned.as_str()
            } else {
                body
            };
            match tag {
                " " | "-" => {
                    if a.get(cur) != Some(&body) {
                        return Err(bad(format!("context mismatch at old line {}", cur + 1)));
                    }
                    if tag == " " {
                        out.push_str(body);
                    }
                    cur += 1;
                }
                "+" => out.push_str(body),
                _ => return Err(bad("unknown diff line tag")),
            }
            k += if no_nl { 2 } else { 1 };
        }
    }
    for l in &a[cur..] {
        out.push_str(l);
    }
    Ok(out)
}

// =============================================================================
// CAP-334: ECDSA P-256 signed proof-carrying receipts
// =============================================================================

/// An ECDSA P-256 signing key held by the host (never by the model).
pub struct NxSigner {
    pair: EcdsaKeyPair,
}

impl NxSigner {
    /// Generates a fresh key from the OS random source.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| bad("key generation failed"))?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// Loads a PKCS#8 key (the caller keeps the bytes in owner-only storage).
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            &SystemRandom::new(),
        )
        .map_err(|_| bad("malformed PKCS#8 key"))?;
        Ok(Self { pair })
    }

    /// Uncompressed SEC1 public key, hex (130 chars).
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.pair.public_key().as_ref())
    }

    /// First 16 hex chars of SHA-256(public key).
    pub fn key_id(&self) -> String {
        sha256_hex(self.pair.public_key().as_ref())[..16].to_string()
    }

    /// Signs `msg`; returns the 64-byte fixed signature, hex.
    pub fn sign_hex(&self, msg: &[u8]) -> Result<String> {
        let sig = self
            .pair
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| bad("signing failed"))?;
        Ok(hex::encode(sig.as_ref()))
    }
}

/// Verifies an ECDSA P-256 signature (hex) over `msg` with a hex public key.
pub fn verify_p256_hex(public_key_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let (Ok(pk), Ok(sig)) = (hex::decode(public_key_hex), hex::decode(sig_hex)) else {
        return false;
    };
    pk.len() == 65
        && sig.len() == 64
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pk)
            .verify(msg, &sig)
            .is_ok()
}

/// Oracles a receipt may name.
pub const PROOF_ORACLES: &[&str] = &[
    "cargo_check",
    "sqlite_explain",
    "ast_parse",
    "math_trap",
    "regex_verify",
    "json_patch",
    "copy_span",
    "unit_trap",
    "sat_solver",
    "citation_verify",
    "diagram_verify",
    "hash_trap",
    "temporal_trap",
    "custom_trap",
];

/// A signed `nexus_proof_receipt` attached to a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofReceipt {
    pub verified: bool,
    pub oracle: String,
    pub artifact_id: String,
    /// SHA-256 of the exact bytes the oracle checked.
    pub subject_sha256: String,
    pub detail: String,
    pub issued_unix: u64,
    pub key_id: String,
    pub public_key: String,
    pub signature: String,
}

impl ProofReceipt {
    fn canonical(&self) -> Vec<u8> {
        // Length-prefixed fields: no boundary ambiguity between fields (CWE-345).
        let mut m = b"NEXUS_PROOF_RECEIPT_V2".to_vec();
        for f in [
            if self.verified { "1" } else { "0" },
            &self.oracle,
            &self.artifact_id,
            &self.subject_sha256,
            &self.detail,
            &self.issued_unix.to_string(),
            &self.key_id,
            &self.public_key,
        ] {
            m.extend_from_slice(&(f.len() as u64).to_le_bytes());
            m.extend_from_slice(f.as_bytes());
        }
        m
    }

    /// Builds and signs a receipt for `subject` checked by `oracle`.
    pub fn issue(
        signer: &NxSigner,
        verified: bool,
        oracle: &str,
        artifact_id: &str,
        subject: &[u8],
        detail: &str,
        issued_unix: u64,
    ) -> Result<Self> {
        if !PROOF_ORACLES.contains(&oracle) {
            return Err(bad(format!("unknown oracle {oracle}")));
        }
        if detail.len() > 4096 {
            return Err(bad("receipt detail above 4 KiB"));
        }
        let mut r = Self {
            verified,
            oracle: oracle.into(),
            artifact_id: artifact_id.into(),
            subject_sha256: sha256_hex(subject),
            detail: detail.into(),
            issued_unix,
            key_id: signer.key_id(),
            public_key: signer.public_key_hex(),
            signature: String::new(),
        };
        r.signature = signer.sign_hex(&r.canonical())?;
        Ok(r)
    }

    /// Checks the signature, that the key is `trusted_public_key`, and (when given) that
    /// `subject` is the exact checked bytes.
    pub fn verify(&self, trusted_public_key: &str, subject: Option<&[u8]>) -> bool {
        self.public_key == trusted_public_key
            && sha256_hex(&hex::decode(&self.public_key).unwrap_or_default())[..16] == self.key_id
            && subject.is_none_or(|s| sha256_hex(s) == self.subject_sha256)
            && verify_p256_hex(&self.public_key, &self.canonical(), &self.signature)
    }
}

/// Attaches receipts to an OpenAI-style chat completion JSON as `nexus_proof_receipts`.
pub fn attach_proof_receipts(
    response: &mut serde_json::Value,
    receipts: &[ProofReceipt],
) -> Result<()> {
    let obj = response
        .as_object_mut()
        .ok_or_else(|| bad("response is not a JSON object"))?;
    obj.insert(
        "nexus_proof_receipts".into(),
        serde_json::to_value(receipts).map_err(|e| bad(e.to_string()))?,
    );
    Ok(())
}

// =============================================================================
// CAP-337: multi-channel output multiplexing over SSE
// =============================================================================

/// Physical output channels of one streamed response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputChannel {
    Text,
    StateDelta,
    Citation,
    Epistemic,
}

impl OutputChannel {
    fn event(self) -> &'static str {
        match self {
            Self::Text => "nexus.text",
            Self::StateDelta => "nexus.state_delta",
            Self::Citation => "nexus.citation",
            Self::Epistemic => "nexus.epistemic",
        }
    }
}

/// One multiplexed chunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MuxChunk {
    pub seq: u64,
    pub channel: OutputChannel,
    pub payload: serde_json::Value,
}

/// Encodes chunks as SSE frames: `event: nexus.<channel>` + one `data:` line of JSON.
/// JSON encoding escapes newlines, so a payload can never forge a frame boundary.
pub fn mux_sse(chunks: &[MuxChunk]) -> String {
    let mut s = String::new();
    for c in chunks {
        s.push_str("event: ");
        s.push_str(c.channel.event());
        s.push_str("\ndata: ");
        s.push_str(&serde_json::to_string(c).unwrap_or_else(|_| "{}".into()));
        s.push_str("\n\n");
    }
    s
}

/// Parses SSE back into per-channel ordered chunk lists. The `event:` line must match the
/// chunk's own channel (a frame that disagrees is refused).
pub fn demux_sse(stream: &str) -> Result<BTreeMap<OutputChannel, Vec<MuxChunk>>> {
    let mut out: BTreeMap<OutputChannel, Vec<MuxChunk>> = BTreeMap::new();
    for frame in stream.split("\n\n").filter(|f| !f.trim().is_empty()) {
        let mut ev = None;
        let mut data = None;
        for line in frame.lines() {
            if let Some(e) = line.strip_prefix("event: ") {
                ev = Some(e);
            } else if let Some(d) = line.strip_prefix("data: ") {
                data = Some(d);
            } else {
                return Err(bad("unexpected SSE line"));
            }
        }
        let c: MuxChunk = serde_json::from_str(data.ok_or_else(|| bad("frame without data"))?)
            .map_err(|e| bad(e.to_string()))?;
        if ev != Some(c.channel.event()) {
            return Err(bad("event name does not match chunk channel"));
        }
        out.entry(c.channel).or_default().push(c);
    }
    Ok(out)
}

// =============================================================================
// CAP-338: reasoning vs. visible-answer budget governor
// =============================================================================

/// What the decoder must do with the next token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetAction {
    /// Keep the token on its current channel.
    Accept,
    /// Reasoning budget spent: close the thinking block and switch to `H_text`.
    ForceAnswer,
    /// Visible-answer budget spent: stop.
    Stop,
}

/// Separates `reasoning_budget_tokens` from `visible_answer_budget_tokens` so thinking can
/// never consume the answer's share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputBudgetGovernor {
    pub reasoning_budget: u32,
    pub answer_budget: u32,
    pub reasoning_used: u32,
    pub answer_used: u32,
    pub in_answer: bool,
}

impl OutputBudgetGovernor {
    /// Splits `max_tokens` into a reasoning share and a reserved visible-answer share
    /// (`min_answer` at least, refused if `max_tokens` cannot hold it).
    pub fn split(max_tokens: u32, requested_reasoning: u32, min_answer: u32) -> Result<Self> {
        if min_answer == 0 || max_tokens < min_answer {
            return Err(bad("max_tokens cannot hold the minimum visible answer"));
        }
        let reasoning = requested_reasoning.min(max_tokens - min_answer);
        Ok(Self {
            reasoning_budget: reasoning,
            answer_budget: max_tokens - reasoning,
            reasoning_used: 0,
            answer_used: 0,
            in_answer: false,
        })
    }

    /// Accounts one token the model wants to emit; `is_reasoning` = the model's thinking channel.
    pub fn on_token(&mut self, is_reasoning: bool) -> BudgetAction {
        if !self.in_answer && is_reasoning {
            if self.reasoning_used >= self.reasoning_budget {
                self.in_answer = true;
                return BudgetAction::ForceAnswer;
            }
            self.reasoning_used += 1;
            return BudgetAction::Accept;
        }
        self.in_answer = true;
        if self.answer_used >= self.answer_budget {
            return BudgetAction::Stop;
        }
        self.answer_used += 1;
        BudgetAction::Accept
    }

    /// Final check: refuses a finished response with no visible answer (non-empty guarantee).
    pub fn finish(&self) -> Result<()> {
        if self.answer_used == 0 {
            return Err(bad("empty visible answer"));
        }
        Ok(())
    }
}

// =============================================================================
// CAP-348: exact citation span verifier
// =============================================================================

/// A direct quote found in generated text with its cited artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteCheck {
    pub quote: String,
    pub artifact_id: String,
    pub exact: bool,
    /// Byte offset of the quote in the artifact when exact.
    pub found_at: Option<usize>,
}

/// Finds every `"quote" [art_x]` (straight or curly quotes) in `text` and checks the
/// quote is a byte-exact substring of the cited artifact. A quote whose artifact is not
/// supplied is reported as not exact (fail closed).
pub fn verify_citation_spans(
    text: &str,
    artifacts: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<QuoteCheck>> {
    if text.len() > 4 << 20 {
        return Err(bad("text above 4 MiB"));
    }
    let mut out = Vec::new();
    let mut rest = text;
    loop {
        let open = match (rest.find('"'), rest.find('\u{201C}')) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        let curly = rest[open..].starts_with('\u{201C}');
        let body_start = open + if curly { 3 } else { 1 };
        let close_ch = if curly { '\u{201D}' } else { '"' };
        let Some(rel) = rest[body_start..].find(close_ch) else {
            break;
        };
        let quote = &rest[body_start..body_start + rel];
        let after = &rest[body_start + rel + close_ch.len_utf8()..];
        let cite = after
            .trim_start()
            .strip_prefix("[")
            .and_then(|r| r.split_once(']'))
            .map(|(id, _)| id);
        if let Some(id) = cite.filter(|id| is_valid_artifact_id(id)) {
            let found_at = artifacts.get(id).and_then(|a| {
                let q = quote.as_bytes();
                if q.is_empty() || q.len() > a.len() {
                    None
                } else {
                    a.windows(q.len()).position(|w| w == q)
                }
            });
            out.push(QuoteCheck {
                quote: quote.into(),
                artifact_id: id.into(),
                exact: found_at.is_some(),
                found_at,
            });
        }
        rest = after;
    }
    Ok(out)
}

// =============================================================================
// CAP-349: top-3 tradeoff table when intent is open-ended
// =============================================================================

/// One candidate solution with its score and tradeoffs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub name: String,
    pub score: f64,
    pub pros: String,
    pub cons: String,
    pub budget: String,
}

fn md_cell(s: &str) -> String {
    // SECURITY: escape the table delimiter and drop newlines so a field cannot add columns or rows.
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
}

/// Normalised entropy (0..1) of softmax(scores): 1 = all equally likely.
pub fn normalized_score_entropy(scores: &[f64]) -> f64 {
    if scores.len() < 2 || scores.iter().any(|s| !s.is_finite()) {
        return 0.0;
    }
    let m = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let e: Vec<f64> = scores.iter().map(|s| (s - m).exp()).collect();
    let z: f64 = e.iter().sum();
    -e.iter()
        .map(|x| x / z)
        .filter(|p| *p > 0.0)
        .map(|p| p * p.ln())
        .sum::<f64>()
        / (scores.len() as f64).ln()
}

/// Returns `Some(markdown table of the top 3)` when the score entropy is at least
/// `open_ended_threshold` (several answers are comparably good), else `None` (one clear winner).
pub fn tradeoff_table(hypotheses: &[Hypothesis], open_ended_threshold: f64) -> Option<String> {
    let scores: Vec<f64> = hypotheses.iter().map(|h| h.score).collect();
    if hypotheses.len() < 2 || normalized_score_entropy(&scores) < open_ended_threshold {
        return None;
    }
    let mut idx: Vec<usize> = (0..hypotheses.len()).collect();
    idx.sort_by(|&a, &b| {
        hypotheses[b]
            .score
            .total_cmp(&hypotheses[a].score)
            .then(a.cmp(&b))
    });
    let mut t = String::from(
        "| Rank | Option | Score | Pros | Cons | Budget |\n|---|---|---|---|---|---|\n",
    );
    for (r, &i) in idx.iter().take(3).enumerate() {
        let h = &hypotheses[i];
        t.push_str(&format!(
            "| {} | {} | {:.3} | {} | {} | {} |\n",
            r + 1,
            md_cell(&h.name),
            h.score,
            md_cell(&h.pros),
            md_cell(&h.cons),
            md_cell(&h.budget)
        ));
    }
    Some(t)
}

// =============================================================================
// CAP-354: streaming outbound secret airlock
// =============================================================================

/// Holds back the part of a streamed answer that a secret could still span, and
/// scrubs what is released. Concatenating every release equals scrubbing the whole
/// answer at once (the release cut is always at a newline outside any open PEM block,
/// and the scrubber's markers never span a newline).
#[derive(Debug, Default, Clone)]
pub struct StreamAirlock {
    buf: String,
}

/// Buffer size at which the airlock releases even without a safe cut (fail closed: an
/// unterminated PEM block is then redacted to the end). SECURITY: CWE-400.
pub const AIRLOCK_MAX_HOLD: usize = 64 * 1024;

impl StreamAirlock {
    pub fn new() -> Self {
        Self::default()
    }

    fn safe_cut(&self) -> usize {
        let b = &self.buf;
        let mut limit = b.len();
        let mut from = 0;
        while let Some(rel) = b[from..].find("-----BEGIN ") {
            let begin = from + rel;
            let closed = b[begin..]
                .find("-----END ")
                .and_then(|e| b[begin + e..].find('\n').map(|n| begin + e + n + 1));
            match closed {
                Some(end) => from = end,
                None => {
                    limit = begin;
                    break;
                }
            }
        }
        b[..limit].rfind('\n').map(|i| i + 1).unwrap_or(0)
    }

    /// Adds a chunk; returns the scrubbed text that is safe to flush now.
    pub fn push(&mut self, chunk: &str) -> String {
        self.buf.push_str(chunk);
        let cut = if self.buf.len() > AIRLOCK_MAX_HOLD {
            self.buf.len()
        } else {
            self.safe_cut()
        };
        let released: String = self.buf.drain(..cut).collect();
        scrub_secrets_for_mesh(&released)
    }

    /// End of stream: scrubs and returns everything still held.
    pub fn finish(&mut self) -> String {
        scrub_secrets_for_mesh(&std::mem::take(&mut self.buf))
    }
}

// =============================================================================
// CAP-358: per-span confidence highlighting
// =============================================================================

/// Where a span of the answer came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpanOrigin {
    CopySpan,
    ComputeTrap,
    VerifiedTool,
    /// Neural inference with `H_epistemic` support probability.
    Inferred {
        p_supported: f32,
    },
}

/// UI colour class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Highlight {
    Green,
    Yellow,
    Red,
}

/// Green = proven or copied; Yellow = inferred with `p_supported >= yellow_min`;
/// Red = speculative (below `yellow_min`, or a non-finite score: fail closed).
pub fn highlight_for(origin: &SpanOrigin, yellow_min: f32) -> Highlight {
    match origin {
        SpanOrigin::CopySpan | SpanOrigin::ComputeTrap | SpanOrigin::VerifiedTool => {
            Highlight::Green
        }
        SpanOrigin::Inferred { p_supported }
            if p_supported.is_finite() && *p_supported >= yellow_min =>
        {
            Highlight::Yellow
        }
        SpanOrigin::Inferred { .. } => Highlight::Red,
    }
}

/// Streams `(text, origin)` spans as multiplexed chunks: each text chunk is followed by an
/// epistemic chunk naming its byte range in the visible text and its colour.
pub fn highlight_stream(spans: &[(String, SpanOrigin)], yellow_min: f32) -> Vec<MuxChunk> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for (seq, (text, origin)) in spans.iter().enumerate() {
        let h = highlight_for(origin, yellow_min);
        out.push(MuxChunk {
            seq: seq as u64 * 2,
            channel: OutputChannel::Text,
            payload: serde_json::json!({"text": text}),
        });
        out.push(MuxChunk {
            seq: seq as u64 * 2 + 1,
            channel: OutputChannel::Epistemic,
            payload: serde_json::json!({"start": off, "end": off + text.len(), "highlight": h, "origin": origin}),
        });
        off += text.len();
    }
    out
}

// =============================================================================
// CAP-360: streaming prefix commitment
// =============================================================================

/// Commits proven tokens at once and holds unproven ones until the verifier decides.
/// Invariant: committed output only grows; a rejected suffix is discarded, never shown.
#[derive(Debug, Default, Clone)]
pub struct PrefixCommitter {
    committed: Vec<String>,
    pending: Vec<String>,
}

impl PrefixCommitter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a token. A proven token commits immediately only when nothing is pending
    /// (order is preserved); returns the tokens released for streaming.
    pub fn push(&mut self, token: &str, proven: bool) -> Vec<String> {
        if proven && self.pending.is_empty() {
            self.committed.push(token.into());
            return vec![token.into()];
        }
        self.pending.push(token.into());
        Vec::new()
    }

    /// Verifier verdict on everything pending: accept releases it, reject drops it.
    pub fn verdict(&mut self, accept: bool) -> Vec<String> {
        let p = std::mem::take(&mut self.pending);
        if accept {
            self.committed.extend(p.iter().cloned());
            p
        } else {
            Vec::new()
        }
    }

    pub fn committed(&self) -> &[String] {
        &self.committed
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

// =============================================================================
// CAP-356: reasoning step-through debugger
// =============================================================================

/// A breakpoint on the typed output stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "on", rename_all = "snake_case")]
pub enum Breakpoint {
    ComputeTrap,
    StateDeltaKey { key: String },
    EpistemicAbove { threshold: f32 },
    CellActivation { cell_id: u32 },
}

/// One reasoning step as the debugger sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugStep {
    pub text: String,
    pub compute_trap: Option<String>,
    pub state_delta: BTreeMap<String, String>,
    pub sigma_epistemic: f32,
    pub active_cells: Vec<u32>,
}

/// Where the debugger stopped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Paused {
    pub step_index: usize,
    pub breakpoint: Breakpoint,
}

/// Pauses a reasoning pass on breakpoints and lets the developer edit working memory
/// before continuing. Working memory = the merged `state_delta` of every executed step.
#[derive(Debug, Clone, Default)]
pub struct ReasoningDebugger {
    pub breakpoints: Vec<Breakpoint>,
    pub working_memory: BTreeMap<String, String>,
    /// Indices of executed steps, in order.
    pub executed: Vec<usize>,
    next: usize,
    /// True right after a pause: the next `run` executes the paused step instead of
    /// stopping on it again.
    resume: bool,
}

impl ReasoningDebugger {
    pub fn new(breakpoints: Vec<Breakpoint>) -> Self {
        Self {
            breakpoints,
            ..Self::default()
        }
    }

    fn hit(&self, s: &DebugStep) -> Option<Breakpoint> {
        self.breakpoints
            .iter()
            .find(|b| match b {
                Breakpoint::ComputeTrap => s.compute_trap.is_some(),
                Breakpoint::StateDeltaKey { key } => s.state_delta.contains_key(key),
                Breakpoint::EpistemicAbove { threshold } => s.sigma_epistemic > *threshold,
                Breakpoint::CellActivation { cell_id } => s.active_cells.contains(cell_id),
            })
            .cloned()
    }

    /// Runs from the current position. Stops BEFORE executing a step that hits a
    /// breakpoint, returning `Some(Paused)` so memory can be inspected and edited;
    /// returns `None` at the end. Calling `run` again executes the paused step.
    pub fn run(&mut self, steps: &[DebugStep]) -> Option<Paused> {
        while self.next < steps.len() {
            let s = &steps[self.next];
            if !self.resume {
                if let Some(bp) = self.hit(s) {
                    self.resume = true;
                    return Some(Paused {
                        step_index: self.next,
                        breakpoint: bp,
                    });
                }
            }
            self.resume = false;
            for (k, v) in &s.state_delta {
                self.working_memory.insert(k.clone(), v.clone());
            }
            self.executed.push(self.next);
            self.next += 1;
        }
        None
    }

    /// Edits one working-memory key while paused.
    pub fn set_memory(&mut self, key: &str, value: &str) {
        self.working_memory.insert(key.into(), value.into());
    }
}

// =============================================================================
// CAP-361: aleatoric vs. epistemic uncertainty decomposition
// =============================================================================

/// Uncertainty of a next-token prediction split by source (nats).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct UncertaintySplit {
    /// Entropy of the averaged distribution.
    pub total: f64,
    /// Mean entropy of the members: phrasing ambiguity every member agrees on.
    pub aleatoric: f64,
    /// Mutual information (total - aleatoric): disagreement between members, i.e. not knowing.
    pub epistemic: f64,
}

fn entropy(p: &[f64]) -> f64 {
    -p.iter()
        .filter(|x| **x > 0.0)
        .map(|x| x * x.ln())
        .sum::<f64>()
}

/// Decomposes uncertainty over `members` (one probability vector per slice / ensemble
/// member, all the same length). Inputs are validated: finite, non-negative, each sums
/// to 1 within 1e-6.
pub fn decompose_uncertainty(members: &[Vec<f64>]) -> Result<UncertaintySplit> {
    let k = members.len();
    let v = members.first().map(Vec::len).unwrap_or(0);
    if k == 0 || v == 0 || k > 4096 || v > 1 << 20 {
        return Err(bad("need 1..4096 members of 1..2^20 probabilities"));
    }
    for m in members {
        if m.len() != v
            || m.iter().any(|x| !x.is_finite() || *x < 0.0)
            || (m.iter().sum::<f64>() - 1.0).abs() > 1e-6
        {
            return Err(bad(
                "each member must be a probability vector of the same length",
            ));
        }
    }
    let mean: Vec<f64> = (0..v)
        .map(|i| members.iter().map(|m| m[i]).sum::<f64>() / k as f64)
        .collect();
    let total = entropy(&mean);
    let aleatoric = members.iter().map(|m| entropy(m)).sum::<f64>() / k as f64;
    Ok(UncertaintySplit {
        total,
        aleatoric,
        epistemic: (total - aleatoric).max(0.0),
    })
}
