// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_swe_audit.rs
// @security NIST SP 800-53 SA-11 / SA-15 / SI-10 / SC-13 / CM-6 / IA-5, NIST SSDF PW.7 / PW.8 / PS.1,
//           OWASP ASVS L2 V1 / V5 / V6 / V7 / V14, CWE-22 / CWE-78 / CWE-89 / CWE-190 / CWE-209 /
//           CWE-327 / CWE-329 / CWE-338 / CWE-362 / CWE-367 / CWE-532 / CWE-561 / CWE-776 / CWE-789 /
//           CWE-798 / CWE-1333
// Purpose: Fourth Model Mode Domain XIII static auditors over source text (thread "Build
//          fourth-mode world state and software agents", 2026-12-07). OPT-IN: nothing in the
//          default runtime path calls this module. Each auditor is a deterministic pass over
//          `path -> text` maps (the "Project Twin" is approximated by line- and token-level
//          extraction; there is no full parser for every language):
//            CAP-483 CSR taint-flow graph, source -> sink paths that skip every sanitizer
//            CAP-485 unchecked arithmetic feeding allocations / slices (CWE-190 / CWE-789)
//            CAP-486 TOCTOU check-then-use and non-atomic file publication (CWE-367 / CWE-362)
//            CAP-487 public API extraction and SemVer bump classification
//            CAP-492 dead functions (zero in-degree) and unused Cargo dependencies
//            CAP-493 I/O, regex compilation and queries inside loops; nested loops (O(N^2))
//            CAP-494 docs vs code drift for CLI flags, HTTP routes and env vars
//            CAP-496 portability (hard-coded separators / roots, `sh -c`, unix-only APIs)
//            CAP-501 state-machine extraction from `match (state, event)` arms -> stateDiagram-v2
//            CAP-502 SQL WHERE / JOIN index coverage and heavy work inside transactions
//            CAP-505 error-message leaks (paths, traces, Debug) and actionability
//            CAP-507 env-var default single source of truth across Rust / TS / Docker / Markdown
//            CAP-508 ReDoS analyzer (nested / overlapping quantifiers) + bounded backtracking probe
//            CAP-509 parser-bomb guards (JSON depth, XML entity expansion, archive ratio) + audit
//            CAP-510 cryptographic primitive misuse (MD5, SHA-1, DES, RC4, ECB, static IV, Math.random)
//            CAP-511 secret / credential blocker over staged diffs (patterns + entropy)
//            CAP-512 lockfile drift (`npm install`, `cargo` without `--locked`, missing lockfiles)
//            CAP-513 Dockerfile / compose least-privilege linter
//            CAP-515 PR walkthrough with `file://` line links
//            CAP-516 flaky-test patterns (fixed sleeps, fixed ports) + rerun flakiness detector
//            CAP-518 security header normalizer for new .rs / .py / .ts files
//            CAP-519 broken relative links and orphan docs (reachability from docs/README.md)
// Inputs:  source and doc text, diffs, lockfiles (UNTRUSTED repository content).
// Outputs: findings (rule id, CWE, file, line, message, fix hint); never the matched secret.
// Security controls:
//   - CWE-1333: no regex here is built from input; the few literal regexes use the `regex`
//     crate (linear time). Untrusted patterns are only analyzed structurally or run on the
//     bounded probe matcher with a step budget.
//   - CWE-532 / CWE-200: secret findings carry a redacted preview only.
//   - CWE-22: walkthrough and link checker refuse paths that leave the repository root.
//   - CWE-400: every pass caps file count and file size.
// Dependencies: regex (workspace pin; linear-time), sha2/hex, serde. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Files handed to an auditor: repository-relative path -> text.
pub type SourceMap = BTreeMap<String, String>;

/// One audit finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub cwe: String,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub fix: String,
}

pub(crate) fn finding(
    rule: &str,
    cwe: &str,
    file: &str,
    line: usize,
    message: impl Into<String>,
    fix: &str,
) -> Finding {
    Finding {
        rule: rule.into(),
        cwe: cwe.into(),
        file: file.into(),
        line,
        message: message.into(),
        fix: fix.into(),
    }
}

/// Caps applied to every auditor input (CWE-400).
pub(crate) fn check_caps(files: &SourceMap) -> Result<()> {
    if files.len() > 50_000 || files.values().any(|t| t.len() > 8 * 1024 * 1024) {
        return Err(bad("audit: too many or too large files"));
    }
    Ok(())
}

/// Lines with `//` line comments and `#` comments removed (strings kept), for code scans.
pub(crate) fn code_lines(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| {
            let t = l.trim_start();
            let code = if t.starts_with("//")
                || t.starts_with('#') && !t.starts_with("#[") && !t.starts_with("#!")
            {
                String::new()
            } else if let Some(p) = l.find(" //") {
                l[..p].to_string()
            } else {
                l.to_string()
            };
            (i + 1, code)
        })
        .collect()
}

pub(crate) fn ext(path: &str) -> &str {
    path.rsplit_once('.').map(|(_, e)| e).unwrap_or("")
}

// =============================================================================
// CAP-483 CSR taint-flow graph
// =============================================================================

/// Role of a node in the taint graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaintRole {
    Source,
    /// A sink of a kind: "sql", "shell", "fs", "html", "deserialize", "ssrf".
    Sink(String),
    /// A sanitizer that clears the listed sink kinds.
    Sanitizer(Vec<String>),
    Plain,
}

/// Compressed sparse row data-flow graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaintGraph {
    pub names: Vec<String>,
    pub roles: Vec<TaintRole>,
    pub row_ptr: Vec<usize>,
    pub col_idx: Vec<usize>,
}

/// An unsanitized source-to-sink path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintViolation {
    pub sink_kind: String,
    pub cwe: String,
    pub path: Vec<String>,
}

/// CWE for a sink kind (CWE Top 25 mapping).
pub fn sink_cwe(kind: &str) -> &'static str {
    match kind {
        "sql" => "CWE-89",
        "shell" => "CWE-78",
        "fs" => "CWE-22",
        "html" => "CWE-79",
        "deserialize" => "CWE-502",
        "ssrf" => "CWE-918",
        _ => "CWE-20",
    }
}

impl TaintGraph {
    /// Builds the CSR form from named nodes and edges (from, to).
    pub fn build(nodes: &[(&str, TaintRole)], edges: &[(&str, &str)]) -> Result<Self> {
        if nodes.len() > 1_000_000 || edges.len() > 10_000_000 {
            return Err(bad("taint: graph too large"));
        }
        let idx: BTreeMap<&str, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, (n, _))| (*n, i))
            .collect();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
        for (a, b) in edges {
            let (Some(&ia), Some(&ib)) = (idx.get(a), idx.get(b)) else {
                return Err(bad("taint: edge names an unknown node"));
            };
            adj[ia].push(ib);
        }
        let mut row_ptr = vec![0];
        let mut col_idx = Vec::new();
        for a in adj {
            col_idx.extend(a);
            row_ptr.push(col_idx.len());
        }
        Ok(Self {
            names: nodes.iter().map(|(n, _)| n.to_string()).collect(),
            roles: nodes.iter().map(|(_, r)| r.clone()).collect(),
            row_ptr,
            col_idx,
        })
    }

    fn succ(&self, n: usize) -> &[usize] {
        &self.col_idx[self.row_ptr[n]..self.row_ptr[n + 1]]
    }

    /// For every (source, sink kind) finds a path that avoids every sanitizer clearing that
    /// kind (BFS on the graph with those sanitizers removed); returns one witness per sink.
    pub fn violations(&self) -> Vec<TaintViolation> {
        let mut out = Vec::new();
        let kinds: BTreeSet<String> = self
            .roles
            .iter()
            .filter_map(|r| {
                if let TaintRole::Sink(k) = r {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        for kind in kinds {
            let blocked =
                |n: usize| matches!(&self.roles[n], TaintRole::Sanitizer(ks) if ks.contains(&kind));
            let mut prev = vec![usize::MAX; self.names.len()];
            let mut seen = vec![false; self.names.len()];
            let mut q = VecDeque::new();
            for (i, r) in self.roles.iter().enumerate() {
                if *r == TaintRole::Source {
                    seen[i] = true;
                    q.push_back(i);
                }
            }
            while let Some(n) = q.pop_front() {
                for &m in self.succ(n) {
                    if !seen[m] && !blocked(m) {
                        seen[m] = true;
                        prev[m] = n;
                        q.push_back(m);
                    }
                }
            }
            for (i, r) in self.roles.iter().enumerate() {
                if matches!(r, TaintRole::Sink(k) if *k == kind) && seen[i] {
                    let mut path = vec![self.names[i].clone()];
                    let mut c = i;
                    while prev[c] != usize::MAX {
                        c = prev[c];
                        path.push(self.names[c].clone());
                    }
                    path.reverse();
                    out.push(TaintViolation {
                        cwe: sink_cwe(&kind).into(),
                        sink_kind: kind.clone(),
                        path,
                    });
                }
            }
        }
        out
    }
}

// =============================================================================
// CAP-485 Unchecked allocation / slice arithmetic
// =============================================================================

/// Flags arithmetic (`*`, `+`, `<<`) inside allocation sizes (`with_capacity`, `vec![x; n]`,
/// `reserve`, `resize`, `alloc`) or slice bounds (`[a..b]`) that is not routed through
/// `checked_*`, `saturating_*` or capped with `.min(`.
pub fn audit_alloc_arithmetic(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    let safe = |s: &str| {
        s.contains("checked_")
            || s.contains("saturating_")
            || s.contains(".min(")
            || s.contains("MAX_")
    };
    let has_arith = |s: &str| {
        s.contains(" * ")
            || s.contains(" + ")
            || s.contains("<<")
            || s.contains('*') && !s.contains("*const") && !s.contains("*mut")
    };
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        for (ln, l) in code_lines(text) {
            for key in ["with_capacity(", ".reserve(", ".resize(", "alloc(", "vec!["] {
                if let Some(p) = l.find(key) {
                    // Take the balanced argument (so `(w * h).min(MAX)` stays whole) up to the
                    // call's own closing bracket.
                    let close = if key == "vec![" { ']' } else { ')' };
                    let arg = balanced_until(&l[p + key.len()..], close);
                    let arg = if key == "vec![" {
                        arg.split(';').nth(1).unwrap_or("")
                    } else {
                        arg
                    };
                    if has_arith(arg) && !safe(arg) {
                        out.push(finding(
                            "CAP-485",
                            "CWE-190",
                            path,
                            ln,
                            format!("unchecked arithmetic in allocation size: {}", arg.trim()),
                            "use checked_mul/checked_add and cap with MAX_ALLOC_BYTES",
                        ));
                    }
                }
            }
            if let Some(p) = l.find("[") {
                let inner = &l[p + 1..];
                if let Some(e) = inner.find(']') {
                    let idx = &inner[..e];
                    if idx.contains("..") && has_arith(idx) && !safe(idx) {
                        out.push(finding(
                            "CAP-485",
                            "CWE-190",
                            path,
                            ln,
                            format!("unchecked arithmetic in slice bound: [{idx}]"),
                            "compute bounds with checked_add and use .get(..)",
                        ));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Returns the prefix of `s` up to (not including) the first `close` bracket at nesting
/// depth 0, counting `()`, `[]` and `{}`; the whole string when none closes.
fn balanced_until(s: &str, close: char) -> &str {
    let mut depth = 0i32;
    for (i, c) in s.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 && c == close => return &s[..i],
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    s
}

// =============================================================================
// CAP-486 TOCTOU and atomic publication
// =============================================================================

/// Flags (1) a path checked with `.exists()` / `metadata(` and then created or written
/// within the next 8 lines without `create_new(true)` (CWE-367), and (2) direct writes to a
/// final path (`fs::write`, `File::create`) in a function that never renames a temp file
/// into place (CWE-362, non-atomic publication).
pub fn audit_toctou(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        let lines = code_lines(text);
        for (i, (ln, l)) in lines.iter().enumerate() {
            let checked_var = l.find(".exists()").map(|p| {
                l[..p]
                    .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .next()
                    .unwrap_or("")
                    .to_string()
            });
            if let Some(var) = checked_var.filter(|v| !v.is_empty()) {
                for (_, nl) in lines.iter().skip(i + 1).take(8) {
                    let uses = nl.contains(&format!("({var}")) || nl.contains(&format!("(&{var}"));
                    if uses
                        && (nl.contains("File::create")
                            || nl.contains("fs::write")
                            || nl.contains("create_dir"))
                        && !nl.contains("create_new(true)")
                    {
                        out.push(finding("CAP-486", "CWE-367", path, *ln, format!("`{var}` is checked with .exists() then created/written: race window"), "open with OpenOptions::new().write(true).create_new(true) instead of checking first"));
                        break;
                    }
                }
            }
        }
        // Function-level: direct final-path writes without temp + rename.
        let mut fn_start = 0usize;
        let mut body = String::new();
        let mut first_write: Option<usize> = None;
        let flush = |body: &str, first_write: Option<usize>, out: &mut Vec<Finding>| {
            if let Some(w) = first_write {
                if !(body.contains("rename(")
                    && (body.contains(".tmp") || body.contains("tmp") || body.contains("temp")))
                    && !body.contains("create_new(true)")
                {
                    out.push(finding("CAP-486", "CWE-362", path, w, "file published by writing the final path in place; a crash leaves a torn file", "write a sibling temp file, sync_all(), then fs::rename into place"));
                }
            }
        };
        for (ln, l) in &lines {
            if l.trim_start().starts_with("fn ") || l.contains(" fn ") && l.contains('(') {
                flush(&body, first_write, &mut out);
                body.clear();
                first_write = None;
                fn_start = *ln;
            }
            body.push_str(l);
            body.push('\n');
            if first_write.is_none() && (l.contains("fs::write(") || l.contains("File::create(")) {
                first_write = Some(*ln);
            }
        }
        let _ = fn_start;
        flush(&body, first_write, &mut out);
    }
    Ok(out)
}

// =============================================================================
// CAP-487 Public API SemVer verifier
// =============================================================================

/// A public item's normalized signature.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ApiItem {
    pub kind: String,
    pub name: String,
    pub signature: String,
    /// For enums without `#[non_exhaustive]`: the variant list (adding one is breaking).
    pub exhaustive_variants: Option<Vec<String>>,
}

fn norm_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extracts `pub fn`, `pub struct` (with public fields), `pub enum`, `pub trait`, `pub const`
/// and `pub type` items from Rust source (top level of each file).
pub fn extract_public_api(files: &SourceMap) -> Result<BTreeMap<String, ApiItem>> {
    check_caps(files)?;
    let mut out = BTreeMap::new();
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            let non_exhaustive = i > 0 && lines[i - 1].trim() == "#[non_exhaustive]";
            let mut take_until = |end: &dyn Fn(&str) -> bool| -> String {
                let mut s = String::new();
                while i < lines.len() {
                    s.push_str(lines[i].trim());
                    s.push(' ');
                    if end(lines[i]) {
                        break;
                    }
                    i += 1;
                }
                norm_ws(&s)
            };
            for kind in ["fn", "struct", "enum", "trait", "const", "type"] {
                let Some(rest) = t.strip_prefix(&format!("pub {kind} ")) else {
                    continue;
                };
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                let key = format!("{path}::{kind} {name}");
                let item = match kind {
                    "fn" => {
                        let sig =
                            take_until(&|l: &str| l.contains('{') || l.trim_end().ends_with(';'));
                        let sig = sig
                            .split('{')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .trim_end_matches(';')
                            .to_string();
                        ApiItem {
                            kind: kind.into(),
                            name: name.clone(),
                            signature: sig,
                            exhaustive_variants: None,
                        }
                    }
                    "struct" | "enum" => {
                        let body =
                            take_until(&|l: &str| l.trim() == "}" || l.trim_end().ends_with(';'));
                        let inner = body
                            .split_once('{')
                            .map(|(_, b)| b.trim_end_matches('}').to_string())
                            .unwrap_or_default();
                        if kind == "struct" {
                            let fields: Vec<String> = inner
                                .split(',')
                                .map(str::trim)
                                .filter(|f| f.starts_with("pub "))
                                .map(norm_ws)
                                .collect();
                            ApiItem {
                                kind: kind.into(),
                                name: name.clone(),
                                signature: fields.join(", "),
                                exhaustive_variants: None,
                            }
                        } else {
                            let vars: Vec<String> = inner
                                .split(',')
                                .map(str::trim)
                                .filter(|v| !v.is_empty())
                                .map(norm_ws)
                                .collect();
                            ApiItem {
                                kind: kind.into(),
                                name: name.clone(),
                                signature: vars.join(", "),
                                exhaustive_variants: (!non_exhaustive).then(|| vars.clone()),
                            }
                        }
                    }
                    _ => ApiItem {
                        kind: kind.into(),
                        name: name.clone(),
                        signature: norm_ws(t),
                        exhaustive_variants: None,
                    },
                };
                out.insert(key, item);
                break;
            }
            i += 1;
        }
    }
    Ok(out)
}

/// The SemVer bump a patch needs and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemverVerdict {
    /// "major", "minor" or "patch".
    pub bump: String,
    pub breaking: Vec<String>,
    pub additions: Vec<String>,
}

/// Classifies before -> after: removed / changed items and new variants of exhaustive enums
/// are breaking (major); new items are minor; otherwise patch.
pub fn semver_verdict(
    before: &BTreeMap<String, ApiItem>,
    after: &BTreeMap<String, ApiItem>,
) -> SemverVerdict {
    let mut breaking = Vec::new();
    let mut additions = Vec::new();
    for (k, b) in before {
        match after.get(k) {
            None => breaking.push(format!("removed {k}")),
            Some(a) if a.kind == "enum" => {
                let bv: BTreeSet<&String> = b.exhaustive_variants.iter().flatten().collect();
                let av: BTreeSet<&String> = a.exhaustive_variants.iter().flatten().collect();
                if !bv.is_subset(&av)
                    || (b.exhaustive_variants.is_some() && av.len() > bv.len())
                    || (b.exhaustive_variants.is_none() && a.exhaustive_variants.is_some())
                {
                    breaking.push(format!("changed variants of exhaustive {k}"));
                } else if b.signature != a.signature {
                    additions.push(format!("new variants of non_exhaustive {k}"));
                }
            }
            Some(a) if a.kind == "struct" => {
                let bf: BTreeSet<&str> =
                    b.signature.split(", ").filter(|s| !s.is_empty()).collect();
                let af: BTreeSet<&str> =
                    a.signature.split(", ").filter(|s| !s.is_empty()).collect();
                if !bf.is_subset(&af) {
                    breaking.push(format!("changed public fields of {k}"));
                } else if af.len() > bf.len() {
                    // A new pub field breaks struct-literal construction outside the crate.
                    breaking.push(format!("added public field to {k}"));
                }
            }
            Some(a) if a.signature != b.signature => {
                breaking.push(format!("changed signature of {k}"))
            }
            _ => {}
        }
    }
    for k in after.keys() {
        if !before.contains_key(k) {
            additions.push(format!("added {k}"));
        }
    }
    let bump = if !breaking.is_empty() {
        "major"
    } else if !additions.is_empty() {
        "minor"
    } else {
        "patch"
    };
    SemverVerdict {
        bump: bump.into(),
        breaking,
        additions,
    }
}

// =============================================================================
// CAP-492 Dead code and unused dependencies
// =============================================================================

/// Functions never called anywhere (zero in-degree in the name-level call graph), excluding
/// `pub` items, `main`, tests and trait-impl methods.
pub fn dead_functions(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut defs: Vec<(String, String, usize)> = Vec::new();
    let mut all_code = String::new();
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        let lines: Vec<&str> = text.lines().collect();
        let mut in_impl_trait = 0i32;
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            if t.starts_with("impl ") && t.contains(" for ") {
                in_impl_trait = 1;
            }
            let attr_test = i > 0
                && (lines[i - 1].contains("#[test]") || lines[i - 1].contains("#[tokio::test]"));
            if let Some(rest) = t.strip_prefix("fn ") {
                if in_impl_trait == 0 && !attr_test {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if name != "main" {
                        defs.push((name, path.clone(), i + 1));
                    }
                }
            }
            if in_impl_trait > 0 && t == "}" && !l.starts_with(' ') {
                in_impl_trait = 0;
            }
        }
        for (_, c) in code_lines(text) {
            all_code.push_str(&c);
            all_code.push('\n');
        }
    }
    let mut out = Vec::new();
    for (name, path, ln) in defs {
        let decl = format!("fn {name}");
        let uses =
            all_code.matches(name.as_str()).count() - all_code.matches(decl.as_str()).count();
        if uses == 0 {
            out.push(finding(
                "CAP-492",
                "CWE-561",
                &path,
                ln,
                format!("function `{name}` is never called"),
                "delete it, or make it pub / add a test if it is intended API",
            ));
        }
    }
    Ok(out)
}

/// `[dependencies]` names in a Cargo.toml that no source file references (`name::` or
/// `use name`), with `-` mapped to `_`.
pub fn unused_dependencies(cargo_toml: &str, files: &SourceMap) -> Result<Vec<String>> {
    check_caps(files)?;
    let mut deps = Vec::new();
    let mut in_deps = false;
    for l in cargo_toml.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]";
            continue;
        }
        if in_deps && !t.starts_with('#') {
            if let Some((name, _)) = t.split_once('=') {
                let name = name.trim().split('.').next().unwrap_or("").trim();
                if !name.is_empty() {
                    deps.push(name.to_string());
                }
            }
        }
    }
    let code: String = files.values().cloned().collect::<Vec<_>>().join("\n");
    Ok(deps
        .into_iter()
        .filter(|d| {
            let u = d.replace('-', "_");
            !(code.contains(&format!("{u}::"))
                || code.contains(&format!("use {u}"))
                || code.contains(&format!("extern crate {u}")))
        })
        .collect())
}

// =============================================================================
// CAP-493 Complexity traps
// =============================================================================

/// Flags expensive calls inside loop bodies (regex compilation, file / network I/O, SQL
/// queries, allocation of large buffers) and loops nested 2+ deep that iterate collections.
pub fn audit_loop_complexity(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    const EXPENSIVE: [(&str, &str); 8] = [
        ("Regex::new(", "regex compiled on every iteration"),
        ("File::open(", "file opened on every iteration"),
        ("read_to_string(", "file read on every iteration"),
        (".query(", "query on every iteration (N+1)"),
        (".execute(", "statement executed on every iteration"),
        ("prepare(", "statement prepared on every iteration"),
        ("reqwest::", "HTTP request on every iteration"),
        (
            "TcpStream::connect(",
            "connection opened on every iteration",
        ),
    ];
    let mut out = Vec::new();
    for (path, text) in files
        .iter()
        .filter(|(p, _)| matches!(ext(p), "rs" | "ts" | "js" | "py"))
    {
        // Stack of (brace depth where loop body opened, is_loop).
        let mut depth = 0i32;
        let mut loops: Vec<i32> = Vec::new();
        for (ln, l) in code_lines(text) {
            let t = l.trim_start();
            let is_loop = t.starts_with("for ")
                || t.starts_with("while ")
                || t.starts_with("loop ")
                || t == "loop {"
                || t.contains(".for_each(");
            if is_loop {
                if !loops.is_empty() && (t.contains(".iter()") || t.contains(" in ")) {
                    out.push(finding(
                        "CAP-493",
                        "CWE-407",
                        path,
                        ln,
                        format!(
                            "nested loop at depth {} over a collection: O(N^{})",
                            loops.len() + 1,
                            loops.len() + 1
                        ),
                        "index the inner collection (HashMap/BTreeMap) or join once",
                    ));
                }
                loops.push(depth + 1);
            }
            if !loops.is_empty() && !is_loop {
                for (pat, why) in EXPENSIVE {
                    if l.contains(pat) {
                        out.push(finding(
                            "CAP-493",
                            "CWE-1050",
                            path,
                            ln,
                            why.to_string(),
                            "hoist it out of the loop (compile / open / prepare once)",
                        ));
                    }
                }
            }
            for c in l.chars() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        while loops.last().map(|d| depth < *d).unwrap_or(false) {
                            loops.pop();
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-494 Docs vs code drift
// =============================================================================

/// The interface facts extracted from code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceFacts {
    pub flags: BTreeSet<String>,
    pub routes: BTreeSet<String>,
    pub env_vars: BTreeSet<String>,
}

fn quoted_after<'a>(l: &'a str, key: &str) -> Vec<&'a str> {
    let mut v = Vec::new();
    let mut rest = l;
    while let Some(p) = rest.find(key) {
        let s = &rest[p + key.len()..];
        if let Some(e) = s.find('"') {
            v.push(&s[..e]);
            rest = &s[e..];
        } else {
            break;
        }
    }
    v
}

/// Extracts long CLI flags (`long = "x"`, `long("x")`, `"--x"` literals), HTTP routes
/// (`.route("/...")`) and env vars (`env::var("X")`, `process.env.X`).
pub fn extract_interface(files: &SourceMap) -> Result<InterfaceFacts> {
    check_caps(files)?;
    let mut f = InterfaceFacts::default();
    let flag_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    for text in files.values() {
        for (_, l) in code_lines(text) {
            for s in quoted_after(&l, "long = \"")
                .into_iter()
                .chain(quoted_after(&l, "long(\""))
            {
                if flag_ok(s) {
                    f.flags.insert(format!("--{s}"));
                }
            }
            for s in quoted_after(&l, "\"--") {
                if flag_ok(s) {
                    f.flags.insert(format!("--{s}"));
                }
            }
            for s in quoted_after(&l, ".route(\"") {
                f.routes.insert(s.to_string());
            }
            for s in quoted_after(&l, "env::var(\"")
                .into_iter()
                .chain(quoted_after(&l, "var_os(\""))
            {
                f.env_vars.insert(s.to_string());
            }
            let mut rest = l.as_str();
            while let Some(p) = rest.find("process.env.") {
                let s = &rest[p + 12..];
                let name: String = s
                    .chars()
                    .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    f.env_vars.insert(name);
                }
                rest = s;
            }
        }
    }
    Ok(f)
}

/// Compares code facts with docs text: undocumented items (in code, not in docs) and stale
/// docs (a `--flag` or `/v1/...` route the docs mention that the code no longer has).
pub fn docs_drift(code: &InterfaceFacts, docs: &SourceMap) -> Vec<Finding> {
    let all: String = docs.values().cloned().collect::<Vec<_>>().join("\n");
    let mut out = Vec::new();
    for (set, what) in [
        (&code.flags, "flag"),
        (&code.routes, "route"),
        (&code.env_vars, "env var"),
    ] {
        for item in set {
            // A parameterised route (`/v1/models/{id}`) counts as documented when the docs
            // show any concrete path it matches (`/v1/models/abc`).
            let documented = all.contains(item.as_str())
                || (what == "route"
                    && item.contains('{')
                    && all
                        .split(|c: char| c.is_whitespace() || c == '`')
                        .any(|t| route_matches(item, t.trim_end_matches(['.', ',', ':', ';']))));
            if !documented {
                out.push(finding(
                    "CAP-494",
                    "CWE-1059",
                    "docs",
                    0,
                    format!("{what} `{item}` is not documented"),
                    "add it to docs/commands or docs/configuration",
                ));
            }
        }
    }
    for (path, text) in docs {
        for (i, l) in text.lines().enumerate() {
            for tok in l.split(|c: char| {
                c.is_whitespace() || c == '`' || c == '|' || c == ',' || c == '(' || c == ')'
            }) {
                let tok = tok.trim_end_matches(['.', ':', ';']);
                let flag = tok.starts_with("--")
                    && tok.len() > 2
                    && tok[2..]
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                let flag_name = tok.split('=').next().unwrap_or(tok);
                if flag && !code.flags.contains(flag_name) {
                    out.push(finding(
                        "CAP-494",
                        "CWE-1059",
                        path,
                        i + 1,
                        format!("docs mention flag `{flag_name}` that the code does not accept"),
                        "remove it from the docs or restore the flag",
                    ));
                }
                if tok.starts_with("/v1/")
                    && !code.routes.contains(tok)
                    && !code
                        .routes
                        .iter()
                        .any(|r| r.contains('{') && route_matches(r, tok))
                {
                    out.push(finding(
                        "CAP-494",
                        "CWE-1059",
                        path,
                        i + 1,
                        format!("docs mention route `{tok}` that the code does not serve"),
                        "remove it from the docs or restore the route",
                    ));
                }
            }
        }
    }
    out
}

fn route_matches(pattern: &str, path: &str) -> bool {
    let (a, b): (Vec<&str>, Vec<&str>) = (pattern.split('/').collect(), path.split('/').collect());
    a.len() == b.len()
        && a.iter().zip(&b).all(|(p, s)| {
            p == s || (p.starts_with('{') && p.ends_with('}')) || (p.starts_with(':'))
        })
}

// =============================================================================
// CAP-496 Portability
// =============================================================================

/// Flags hard-coded path roots and separators, POSIX shells, unix-only APIs without a
/// `cfg`, and CRLF assumptions.
pub fn audit_portability(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files
        .iter()
        .filter(|(p, _)| matches!(ext(p), "rs" | "ts" | "js" | "py"))
    {
        let has_cfg = text.contains("cfg(unix)")
            || text.contains("cfg(target_os")
            || text.contains("cfg(windows)")
            || text.contains("process.platform")
            || text.contains("sys.platform");
        for (ln, l) in code_lines(text) {
            let rules: [(&str, bool, &str, &str); 6] = [
                (
                    "\"/tmp/",
                    true,
                    "hard-coded /tmp",
                    "use std::env::temp_dir() / os.tmpdir() / tempfile",
                ),
                (
                    "\"C:\\\\",
                    true,
                    "hard-coded Windows drive root",
                    "derive paths from config or known folders",
                ),
                (
                    "Command::new(\"sh\")",
                    !has_cfg,
                    "POSIX shell on all platforms",
                    "call the program directly with args, or add a cfg(windows) branch",
                ),
                (
                    "Command::new(\"bash\")",
                    !has_cfg,
                    "bash on all platforms",
                    "call the program directly with args, or add a cfg(windows) branch",
                ),
                (
                    "std::os::unix",
                    !has_cfg,
                    "unix-only API without a cfg gate",
                    "gate with #[cfg(unix)] and add the Windows branch",
                ),
                (
                    "\\r\\n\"",
                    true,
                    "hard-coded CRLF line ending",
                    "split with .lines() and write \\n; let git handle EOL",
                ),
            ];
            for (pat, on, why, fix) in rules {
                if on && l.contains(pat) {
                    out.push(finding("CAP-496", "CWE-474", path, ln, why, fix));
                }
            }
            if (l.contains("format!(\"{}/{}\"")
                || l.contains("+ \"/\" +")
                || l.contains("`${") && l.contains("}/${"))
                && !l.contains("http")
            {
                out.push(finding(
                    "CAP-496",
                    "CWE-474",
                    path,
                    ln,
                    "path built by joining with '/'",
                    "use Path::join / path.join",
                ));
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-501 State machine extraction
// =============================================================================

/// An extracted finite-state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedFsm {
    pub states: BTreeSet<String>,
    pub events: BTreeSet<String>,
    pub transitions: BTreeSet<(String, String, String)>,
    pub unreachable: BTreeSet<String>,
    /// (state, event) pairs with no arm and no wildcard for that state.
    pub unhandled: BTreeSet<(String, String)>,
}

impl ExtractedFsm {
    /// Mermaid `stateDiagram-v2` text.
    pub fn mermaid(&self, initial: &str) -> String {
        let mut s = format!("stateDiagram-v2\n    [*] --> {initial}\n");
        for (a, e, b) in &self.transitions {
            s.push_str(&format!("    {a} --> {b} : {e}\n"));
        }
        s
    }
}

/// Extracts transitions from match arms of the form
/// `(State::A, Event::X) => State::B` (also `Self::`, `S::` etc. for any `Enum::Variant`)
/// and `(State::A, _) => ...` wildcards; finds states unreachable from `initial` and
/// (state, event) pairs that no arm handles.
pub fn extract_state_machine(
    source: &str,
    state_enum: &str,
    event_enum: &str,
    initial: &str,
) -> Result<ExtractedFsm> {
    if source.len() > 8 * 1024 * 1024 {
        return Err(bad("fsm: source too large"));
    }
    let sp = format!("{state_enum}::");
    let ep = format!("{event_enum}::");
    let ident = |s: &str| -> String {
        s.chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect()
    };
    let mut fsm = ExtractedFsm {
        states: BTreeSet::new(),
        events: BTreeSet::new(),
        transitions: BTreeSet::new(),
        unreachable: BTreeSet::new(),
        unhandled: BTreeSet::new(),
    };
    let mut wild: BTreeSet<String> = BTreeSet::new();
    let mut wild_targets: Vec<(String, String)> = Vec::new();
    // Variants declared in the enum bodies (a variant no arm ever names, such as a dead
    // state, still exists and must show up as unreachable).
    for (name, set) in [(state_enum, &mut fsm.states), (event_enum, &mut fsm.events)] {
        let decl = format!("enum {name}");
        if let Some(p) = source.find(decl.as_str()) {
            let rest = &source[p + decl.len()..];
            if let (Some(o), Some(c)) = (rest.find('{'), rest.find('}')) {
                if o < c {
                    for v in rest[o + 1..c].split(',') {
                        let v = v.trim();
                        let v = v
                            .rsplit(|ch: char| ch == ']' || ch == '\n')
                            .next()
                            .unwrap_or(v)
                            .trim();
                        let id = ident(v);
                        if !id.is_empty() {
                            set.insert(id);
                        }
                    }
                }
            }
        }
    }
    for l in source.lines() {
        let t = l.trim();
        // Every mention declares a state / event variant (enum bodies and arms).
        for (pfx, set) in [(&sp, &mut fsm.states), (&ep, &mut fsm.events)] {
            let mut r = t;
            while let Some(p) = r.find(pfx.as_str()) {
                let id = ident(&r[p + pfx.len()..]);
                if !id.is_empty() {
                    set.insert(id);
                }
                r = &r[p + pfx.len()..];
            }
        }
        let Some((lhs, rhs)) = t.split_once("=>") else {
            continue;
        };
        let lhs = lhs.trim().trim_start_matches('(').trim_end_matches(')');
        let Some((sa, ev)) = lhs.split_once(',') else {
            continue;
        };
        let (sa, ev) = (sa.trim(), ev.trim());
        let Some(s_from) = sa.strip_prefix(sp.as_str()).map(ident) else {
            continue;
        };
        let target = rhs.trim().strip_prefix(sp.as_str()).map(ident);
        if ev == "_" {
            wild.insert(s_from.clone());
            if let Some(to) = target {
                // Expanded once every event is known (after the scan).
                wild_targets.push((s_from, to));
            }
        } else if let (Some(e), Some(to)) = (ev.strip_prefix(ep.as_str()).map(ident), target) {
            fsm.transitions.insert((s_from, e, to));
        }
    }
    for (from, to) in wild_targets {
        for e in fsm.events.clone() {
            if !fsm
                .transitions
                .iter()
                .any(|(a, x, _)| *a == from && *x == e)
            {
                fsm.transitions.insert((from.clone(), e, to.clone()));
            }
        }
    }
    // Reachability from the initial state.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut q = VecDeque::from([initial.to_string()]);
    while let Some(s) = q.pop_front() {
        if seen.insert(s.clone()) {
            for (a, _, b) in &fsm.transitions {
                if *a == s {
                    q.push_back(b.clone());
                }
            }
        }
    }
    fsm.unreachable = fsm.states.difference(&seen).cloned().collect();
    for s in &fsm.states {
        if wild.contains(s) {
            continue;
        }
        for e in &fsm.events {
            if !fsm.transitions.iter().any(|(a, x, _)| a == s && x == e) {
                fsm.unhandled.insert((s.clone(), e.clone()));
            }
        }
    }
    Ok(fsm)
}

// =============================================================================
// CAP-502 SQL index coverage and transaction scope
// =============================================================================

/// Index coverage findings for a schema and a set of queries.
pub fn sql_index_coverage(schema: &str, queries: &[&str]) -> Result<Vec<Finding>> {
    if schema.len() > 4 * 1024 * 1024 || queries.len() > 100_000 {
        return Err(bad("sql: input too large"));
    }
    // table -> list of indexes, each the ordered column list (PRIMARY KEY / UNIQUE columns
    // are one-column indexes; CREATE INDEX keeps its full column order).
    let mut indexes: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    let low = schema.to_ascii_lowercase();
    for stmt in low.split(';') {
        let s = norm_ws(stmt);
        if let Some(r) = s
            .strip_prefix("create table ")
            .map(|r| r.trim_start_matches("if not exists "))
        {
            let table: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let body = r.split_once('(').map(|(_, b)| b).unwrap_or("");
            for col in body.split(',') {
                let c = col.trim();
                let name: String = c
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if c.contains("primary key") || c.contains(" unique") {
                    indexes.entry(table.clone()).or_default().push(vec![name]);
                }
            }
        } else if let Some(p) = s.find(" index ") {
            if s.starts_with("create") {
                let r = &s[p + 7..];
                if let Some((_, on)) = r.split_once(" on ") {
                    let table: String = on
                        .trim()
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    let cols: Vec<String> = on
                        .split_once('(')
                        .map(|(_, c)| {
                            c.split(')')
                                .next()
                                .unwrap_or("")
                                .split(',')
                                .map(|x| {
                                    x.trim().split_whitespace().next().unwrap_or("").to_string()
                                })
                                .filter(|x| !x.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();
                    if !cols.is_empty() {
                        indexes.entry(table).or_default().push(cols);
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (qi, q) in queries.iter().enumerate() {
        let s = norm_ws(&q.to_ascii_lowercase());
        let table = ["from ", "update ", "delete from "]
            .iter()
            .find_map(|k| {
                s.find(k).map(|p| {
                    s[p + k.len()..]
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect::<String>()
                })
            })
            .unwrap_or_default();
        // Table aliases: `FROM users u`, `JOIN orgs AS o`.
        let mut alias: BTreeMap<String, String> = BTreeMap::new();
        {
            let words: Vec<&str> = s.split_whitespace().collect();
            const KW: [&str; 9] = [
                "where", "join", "on", "set", "left", "inner", "group", "order", "limit",
            ];
            for (i, w) in words.iter().enumerate() {
                if matches!(*w, "from" | "join" | "update") && i + 1 < words.len() {
                    let t = words[i + 1].trim_end_matches(',');
                    let mut j = i + 2;
                    if words.get(j) == Some(&"as") {
                        j += 1;
                    }
                    if let Some(a) = words.get(j) {
                        if !KW.contains(a) && a.chars().all(|c| c.is_alphanumeric() || c == '_') {
                            alias.insert(a.to_string(), t.to_string());
                        }
                    }
                }
            }
        }
        let resolve = |t: &str| alias.get(t).cloned().unwrap_or_else(|| t.to_string());
        let mut cols: Vec<(String, String)> = Vec::new();
        if let Some((_, w)) = s.split_once(" where ") {
            for cond in w.split(" and ") {
                let c = cond.trim();
                let lhs: String = c
                    .chars()
                    .take_while(|ch| ch.is_alphanumeric() || *ch == '_' || *ch == '.')
                    .collect();
                if c[lhs.len()..].trim_start().starts_with(['=', '<', '>'])
                    || c[lhs.len()..].trim_start().starts_with("in ")
                {
                    let (t, col) = lhs
                        .split_once('.')
                        .map(|(a, b)| (resolve(a), b.to_string()))
                        .unwrap_or((table.clone(), lhs.clone()));
                    cols.push((t, col));
                }
            }
        }
        let mut rest = s.as_str();
        while let Some(p) = rest.find(" join ") {
            let r = &rest[p + 6..];
            let jt: String = r
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if let Some((_, on)) = r.split_once(" on ") {
                for side in on.split('=').take(2) {
                    let side = side.trim().split_whitespace().next().unwrap_or("");
                    if let Some((t, c)) = side.split_once('.') {
                        if resolve(t) == jt {
                            cols.push((jt.clone(), c.to_string()));
                        }
                    }
                }
            }
            rest = r;
        }
        // A column is covered when some index on its table has it at position k and the
        // query also constrains every index column before k (leftmost-prefix rule).
        let filtered: BTreeSet<(String, String)> = cols.iter().cloned().collect();
        for (t, c) in cols.iter().cloned().collect::<BTreeSet<_>>() {
            let covered = c == "rowid"
                || indexes
                    .get(&t)
                    .map(|ix| {
                        ix.iter().any(|cols_i| {
                            cols_i
                                .iter()
                                .position(|x| *x == c)
                                .map(|k| {
                                    cols_i[..k]
                                        .iter()
                                        .all(|p| filtered.contains(&(t.clone(), p.clone())))
                                })
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false);
            if !covered {
                out.push(finding(
                    "CAP-502",
                    "CWE-1067",
                    "query",
                    qi,
                    format!("`{t}.{c}` is filtered or joined without an index (full scan)"),
                    "CREATE INDEX on that column, or lead an existing index with it",
                ));
            }
        }
    }
    Ok(out)
}

/// Flags heavy work (network, file reads, sleeps, awaits, hashing large inputs) between a
/// transaction start and its commit, which holds the write lock for that long.
pub fn audit_transaction_scope(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    const HEAVY: [&str; 7] = [
        "reqwest::",
        ".await",
        "thread::sleep",
        "read_to_string(",
        "File::open(",
        "fs::read(",
        "Command::new(",
    ];
    let mut out = Vec::new();
    for (path, text) in files {
        let mut open: Option<usize> = None;
        for (ln, l) in code_lines(text) {
            let lo = l.to_ascii_lowercase();
            if l.contains(".transaction()")
                || l.contains("transaction_with_behavior(")
                || lo.contains("\"begin")
            {
                open = Some(ln);
            } else if l.contains(".commit()")
                || lo.contains("\"commit")
                || l.contains(".rollback()")
            {
                open = None;
            } else if let Some(start) = open {
                if let Some(h) = HEAVY.iter().find(|h| l.contains(**h)) {
                    out.push(finding(
                        "CAP-502",
                        "CWE-833",
                        path,
                        ln,
                        format!("`{h}` inside the write transaction opened at line {start}"),
                        "do the heavy work before BEGIN and keep the transaction to the writes",
                    ));
                }
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-505 Error messages: no leaks, actionable
// =============================================================================

/// Audits user-facing error strings (literals passed to error constructors, `bail!`,
/// `anyhow!`, HTTP error bodies): leaks of absolute paths, stack traces, `{:?}` of internals;
/// and messages with no remediation hint.
pub fn audit_error_messages(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    const SINKS: [&str; 9] = [
        "bail!(",
        "anyhow!(",
        "Err(format!(",
        "Err(bad(",
        "InvalidInput(",
        "StatusCode::",
        "json!({\"error\"",
        "eprintln!(",
        "res.status(",
    ];
    const HINTS: [&str; 10] = [
        "try ",
        "set ",
        "check ",
        "run ",
        "use ",
        "must ",
        "expected ",
        "pass ",
        "see ",
        "allowed",
    ];
    let mut out = Vec::new();
    for (path, text) in files {
        for (ln, l) in code_lines(text) {
            if !SINKS.iter().any(|s| l.contains(s)) {
                continue;
            }
            let lit = l.split('"').nth(1).unwrap_or("");
            let lo = lit.to_ascii_lowercase();
            if lit.contains("/home/")
                || lit.contains("/etc/")
                || lit.contains("C:\\\\")
                || lit.contains("/Users/")
            {
                out.push(finding(
                    "CAP-505",
                    "CWE-209",
                    path,
                    ln,
                    "error message contains an absolute path",
                    "name the setting or file kind, not the host path",
                ));
            }
            if lo.contains("backtrace") || lo.contains("panicked at") || lo.contains("stack trace")
            {
                out.push(finding(
                    "CAP-505",
                    "CWE-209",
                    path,
                    ln,
                    "error message exposes a stack trace",
                    "log the trace server-side; return an error code",
                ));
            }
            if lit.contains("{:?}") || lit.contains(":?}") {
                out.push(finding(
                    "CAP-505",
                    "CWE-209",
                    path,
                    ln,
                    "error message formats an internal value with Debug",
                    "map to a stable public error code",
                ));
            }
            if !lit.is_empty()
                && lit.len() > 3
                && !HINTS.iter().any(|h| lo.contains(h))
                && !lit.contains(':')
            {
                out.push(finding(
                    "CAP-505",
                    "CWE-1059",
                    path,
                    ln,
                    format!(
                        "error message gives no remediation: \"{}\"",
                        lit.chars().take(60).collect::<String>()
                    ),
                    "say what the user can change (e.g. 'must be 1..64', 'set NEXUS_X')",
                ));
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-507 Env-var default single source of truth
// =============================================================================

/// Every (env var -> {default literal -> [file:line]}) found in Rust, TS/JS, Dockerfiles and
/// Markdown; returns the vars with more than one distinct default.
pub fn divergent_env_defaults(
    files: &SourceMap,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<String>>>> {
    check_caps(files)?;
    let mut seen: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    let var_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    };
    for (path, text) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        for (i, l) in text.lines().enumerate() {
            let at = format!("{path}:{}", i + 1);
            let mut add = |v: &str, d: &str| {
                if var_ok(v) {
                    seen.entry(v.into())
                        .or_default()
                        .entry(d.trim().into())
                        .or_default()
                        .push(at.clone());
                }
            };
            // Rust: env::var("X").unwrap_or("d") / unwrap_or_else(|_| "d".into())
            if let Some(v) = quoted_after(l, "env::var(\"").first() {
                for k in ["unwrap_or(\"", "unwrap_or_else(|_| \""] {
                    if let Some(d) = quoted_after(l, k).first() {
                        add(v, d);
                    }
                }
            }
            // TS/JS: process.env.X ?? "d" / || "d" / || 'd'
            if let Some(p) = l.find("process.env.") {
                let v: String = l[p + 12..]
                    .chars()
                    .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                    .collect();
                let tail = &l[p + 12 + v.len()..];
                for op in ["?? \"", "|| \"", "?? '", "|| '"] {
                    if let Some(q) = tail.find(op) {
                        let quote = op.chars().last().unwrap_or('"');
                        let s = &tail[q + op.len()..];
                        if let Some(e) = s.find(quote) {
                            add(&v, &s[..e]);
                        }
                    }
                }
            }
            // Dockerfile: ENV X=d / ARG X=d
            if name.starts_with("Dockerfile") || name.ends_with(".dockerfile") {
                let t = l.trim();
                if let Some(r) = t.strip_prefix("ENV ").or_else(|| t.strip_prefix("ARG ")) {
                    for kv in r.split_whitespace() {
                        if let Some((k, d)) = kv.split_once('=') {
                            add(k, d.trim_matches('"'));
                        }
                    }
                }
            }
            // Markdown: `X` ... default `d`  (table row or prose)
            if ext(path) == "md" {
                let ticks: Vec<&str> = l.split('`').skip(1).step_by(2).collect();
                if let (Some(v), Some(dp)) = (ticks.first(), l.to_ascii_lowercase().find("default"))
                {
                    if let Some(d) = l[dp..].split('`').nth(1) {
                        add(v, d);
                    }
                }
            }
        }
    }
    seen.retain(|_, m| m.len() > 1);
    Ok(seen)
}

// =============================================================================
// CAP-508 ReDoS analyzer + bounded backtracking probe
// =============================================================================

/// A minimal regex AST for analysis and the probe matcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Re {
    Char(char),
    Any,
    Class(Vec<(char, char)>, bool),
    Seq(Vec<Re>),
    Alt(Vec<Re>),
    Repeat(Box<Re>, u32, Option<u32>),
}

struct ReParser<'a> {
    c: Vec<char>,
    i: usize,
    depth: u32,
    _s: std::marker::PhantomData<&'a ()>,
}

impl ReParser<'_> {
    fn alt(&mut self) -> Result<Re> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(bad("regex: nesting too deep"));
        }
        let mut branches = vec![self.seq()?];
        while self.c.get(self.i) == Some(&'|') {
            self.i += 1;
            branches.push(self.seq()?);
        }
        self.depth -= 1;
        Ok(if branches.len() == 1 {
            branches.pop().unwrap_or(Re::Seq(vec![]))
        } else {
            Re::Alt(branches)
        })
    }
    fn seq(&mut self) -> Result<Re> {
        let mut v = Vec::new();
        while let Some(&ch) = self.c.get(self.i) {
            if ch == '|' || ch == ')' {
                break;
            }
            let mut atom = self.atom()?;
            loop {
                match self.c.get(self.i) {
                    Some('*') => atom = Re::Repeat(Box::new(atom), 0, None),
                    Some('+') => atom = Re::Repeat(Box::new(atom), 1, None),
                    Some('?') => atom = Re::Repeat(Box::new(atom), 0, Some(1)),
                    Some('{') => {
                        let close = self.c[self.i..]
                            .iter()
                            .position(|c| *c == '}')
                            .ok_or_else(|| bad("regex: unterminated {"))?
                            + self.i;
                        let body: String = self.c[self.i + 1..close].iter().collect();
                        let (a, b) = body
                            .split_once(',')
                            .map(|(a, b)| (a.to_string(), Some(b.to_string())))
                            .unwrap_or((body.clone(), None));
                        let lo: u32 = a.trim().parse().map_err(|_| bad("regex: bad {n}"))?;
                        let hi = match b {
                            None => Some(lo),
                            Some(b) if b.trim().is_empty() => None,
                            Some(b) => Some(b.trim().parse().map_err(|_| bad("regex: bad {n,m}"))?),
                        };
                        atom = Re::Repeat(Box::new(atom), lo.min(1000), hi.map(|h| h.min(1000)));
                        self.i = close;
                    }
                    _ => break,
                }
                self.i += 1;
                if self.c.get(self.i) == Some(&'?') {
                    self.i += 1; // lazy modifier: same ambiguity
                }
            }
            v.push(atom);
        }
        Ok(Re::Seq(v))
    }
    fn atom(&mut self) -> Result<Re> {
        let ch = self.c[self.i];
        self.i += 1;
        Ok(match ch {
            '(' => {
                if self.c.get(self.i) == Some(&'?') {
                    self.i += 2; // (?: ...)
                }
                let r = self.alt()?;
                if self.c.get(self.i) != Some(&')') {
                    return Err(bad("regex: missing )"));
                }
                self.i += 1;
                r
            }
            '.' => Re::Any,
            '^' | '$' => Re::Seq(vec![]),
            '[' => {
                let neg = self.c.get(self.i) == Some(&'^');
                if neg {
                    self.i += 1;
                }
                let mut ranges = Vec::new();
                while let Some(&c) = self.c.get(self.i) {
                    self.i += 1;
                    if c == ']' {
                        return Ok(Re::Class(ranges, neg));
                    }
                    let c = if c == '\\' {
                        let e = *self
                            .c
                            .get(self.i)
                            .ok_or_else(|| bad("regex: dangling \\"))?;
                        self.i += 1;
                        match e {
                            'd' => {
                                ranges.push(('0', '9'));
                                continue;
                            }
                            'w' => {
                                ranges.extend([('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')]);
                                continue;
                            }
                            's' => {
                                ranges.extend([(' ', ' '), ('\t', '\t'), ('\n', '\n')]);
                                continue;
                            }
                            o => o,
                        }
                    } else {
                        c
                    };
                    if self.c.get(self.i) == Some(&'-')
                        && self.c.get(self.i + 1).map(|c| *c != ']').unwrap_or(false)
                    {
                        let hi = self.c[self.i + 1];
                        self.i += 2;
                        ranges.push((c, hi));
                    } else {
                        ranges.push((c, c));
                    }
                }
                return Err(bad("regex: unterminated ["));
            }
            '\\' => {
                let e = *self
                    .c
                    .get(self.i)
                    .ok_or_else(|| bad("regex: dangling \\"))?;
                self.i += 1;
                match e {
                    'd' => Re::Class(vec![('0', '9')], false),
                    'w' => Re::Class(vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')], false),
                    's' => Re::Class(vec![(' ', ' '), ('\t', '\t'), ('\n', '\n')], false),
                    'D' => Re::Class(vec![('0', '9')], true),
                    'W' => Re::Class(vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')], true),
                    'S' => Re::Class(vec![(' ', ' '), ('\t', '\t'), ('\n', '\n')], true),
                    o => Re::Char(o),
                }
            }
            c => Re::Char(c),
        })
    }
}

/// Parses the supported regex subset (literals, `.`, classes, `\d\w\s`, groups, `|`,
/// `* + ? {n,m}`). Patterns over 1,024 chars are refused.
pub fn parse_regex(p: &str) -> Result<Re> {
    if p.len() > 1024 {
        return Err(bad("regex: pattern too long"));
    }
    let mut ps = ReParser {
        c: p.chars().collect(),
        i: 0,
        depth: 0,
        _s: std::marker::PhantomData,
    };
    let r = ps.alt()?;
    if ps.i != ps.c.len() {
        return Err(bad("regex: unbalanced )"));
    }
    Ok(r)
}

/// Can the node match the empty string?
fn nullable(r: &Re) -> bool {
    match r {
        Re::Char(_) | Re::Any | Re::Class(..) => false,
        Re::Seq(v) => v.iter().all(nullable),
        Re::Alt(v) => v.iter().any(nullable),
        Re::Repeat(x, lo, _) => *lo == 0 || nullable(x),
    }
}

/// A sample of characters a node can start with (enough to test overlap).
fn first_chars(r: &Re, out: &mut BTreeSet<char>) {
    match r {
        Re::Char(c) => {
            out.insert(*c);
        }
        Re::Any => {
            out.extend(['a', 'A', '0', ' ', '_', '-', '.']);
        }
        Re::Class(rs, neg) => {
            if *neg {
                out.extend(
                    ['a', 'A', '0', ' ', '_', '-', '.']
                        .into_iter()
                        .filter(|c| !rs.iter().any(|(a, b)| *a <= *c && *c <= *b)),
                );
            } else {
                for (a, b) in rs {
                    out.insert(*a);
                    out.insert(*b);
                    for probe in ['a', 'A', '0', ' ', '_', '-', '.'] {
                        if *a <= probe && probe <= *b {
                            out.insert(probe);
                        }
                    }
                }
            }
        }
        Re::Seq(v) => {
            for x in v {
                first_chars(x, out);
                if !nullable(x) {
                    break;
                }
            }
        }
        Re::Alt(v) => v.iter().for_each(|x| first_chars(x, out)),
        Re::Repeat(x, _, _) => first_chars(x, out),
    }
}

fn has_unbounded(r: &Re) -> bool {
    match r {
        Re::Repeat(x, _, hi) => hi.is_none() || has_unbounded(x),
        Re::Seq(v) | Re::Alt(v) => v.iter().any(has_unbounded),
        _ => false,
    }
}

/// Structural ReDoS findings: (1) an unbounded repeat whose body itself contains an
/// unbounded repeat (`(a+)+`), (2) an unbounded repeat over an alternation whose branches
/// can start with the same character (`(a|ab)*`), (3) adjacent unbounded repeats with
/// overlapping first characters (`\w*\w*`, `.*.*x`).
pub fn redos_findings(pattern: &str) -> Result<Vec<String>> {
    let re = parse_regex(pattern)?;
    let mut out = Vec::new();
    fn walk(r: &Re, out: &mut Vec<String>) {
        match r {
            Re::Repeat(x, _, None) => {
                if has_unbounded(x) {
                    out.push("nested unbounded quantifier (exponential backtracking)".into());
                }
                if let Re::Alt(bs) = x.as_ref() {
                    for i in 0..bs.len() {
                        for j in i + 1..bs.len() {
                            let (mut a, mut b) = (BTreeSet::new(), BTreeSet::new());
                            first_chars(&bs[i], &mut a);
                            first_chars(&bs[j], &mut b);
                            if a.intersection(&b).next().is_some() {
                                out.push("quantified alternation with overlapping branches".into());
                            }
                        }
                    }
                }
                walk(x, out);
            }
            Re::Repeat(x, _, _) => walk(x, out),
            Re::Seq(v) => {
                // Two unbounded repeats count as adjacent only when everything between them
                // can match empty (`\d*\d*`, `a+b?a+`); a required literal in between
                // (`[a-z]+@[a-z]+`) splits the input unambiguously.
                for i in 0..v.len() {
                    if !matches!(v[i], Re::Repeat(_, _, None)) {
                        continue;
                    }
                    for j in i + 1..v.len() {
                        if matches!(v[j], Re::Repeat(_, _, None)) {
                            let (mut a, mut b) = (BTreeSet::new(), BTreeSet::new());
                            first_chars(&v[i], &mut a);
                            first_chars(&v[j], &mut b);
                            if a.intersection(&b).next().is_some() {
                                out.push("adjacent unbounded quantifiers over overlapping characters (polynomial backtracking)".into());
                            }
                            break;
                        }
                        if !matches!(v[j], Re::Repeat(_, 0, _)) {
                            break;
                        }
                    }
                }
                v.iter().for_each(|x| walk(x, out));
            }
            Re::Alt(v) => v.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(&re, &mut out);
    out.dedup();
    Ok(out)
}

fn class_has(rs: &[(char, char)], neg: bool, c: char) -> bool {
    rs.iter().any(|(a, b)| *a <= c && c <= *b) != neg
}

/// A naive backtracking matcher (like PCRE / JS / Python `re`) with a step budget, used to
/// demonstrate the cost of a pattern on adversarial input. Returns (full match?, steps).
/// Stops with `Err` when the budget is spent.
pub fn backtracking_probe(pattern: &str, input: &str, budget: u64) -> Result<(bool, u64)> {
    let re = parse_regex(pattern)?;
    let s: Vec<char> = input.chars().take(10_000).collect();
    let mut steps = 0u64;
    // Continuation-passing matcher: m(node, pos, k) -> bool.
    fn m(
        r: &Re,
        s: &[char],
        i: usize,
        steps: &mut u64,
        budget: u64,
        k: &mut dyn FnMut(usize, &mut u64) -> Option<bool>,
    ) -> Option<bool> {
        *steps += 1;
        if *steps > budget {
            return None;
        }
        match r {
            Re::Char(c) => {
                if s.get(i) == Some(c) {
                    k(i + 1, steps)
                } else {
                    Some(false)
                }
            }
            Re::Any => {
                if i < s.len() && s[i] != '\n' {
                    k(i + 1, steps)
                } else {
                    Some(false)
                }
            }
            Re::Class(rs, neg) => {
                if i < s.len() && class_has(rs, *neg, s[i]) {
                    k(i + 1, steps)
                } else {
                    Some(false)
                }
            }
            Re::Seq(v) => seq(v, s, i, steps, budget, k),
            Re::Alt(v) => {
                for b in v {
                    if m(b, s, i, steps, budget, k)? {
                        return Some(true);
                    }
                }
                Some(false)
            }
            Re::Repeat(x, lo, hi) => rep(x, *lo, *hi, 0, s, i, steps, budget, k),
        }
    }
    fn seq(
        v: &[Re],
        s: &[char],
        i: usize,
        steps: &mut u64,
        budget: u64,
        k: &mut dyn FnMut(usize, &mut u64) -> Option<bool>,
    ) -> Option<bool> {
        match v.split_first() {
            None => k(i, steps),
            Some((h, t)) => m(h, s, i, steps, budget, &mut |j, st| {
                seq(t, s, j, st, budget, k)
            }),
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn rep(
        x: &Re,
        lo: u32,
        hi: Option<u32>,
        n: u32,
        s: &[char],
        i: usize,
        steps: &mut u64,
        budget: u64,
        k: &mut dyn FnMut(usize, &mut u64) -> Option<bool>,
    ) -> Option<bool> {
        // Greedy: try one more iteration first (if allowed and it consumes input), then stop.
        if hi.map(|h| n < h).unwrap_or(true) {
            let r = m(x, s, i, steps, budget, &mut |j, st| {
                if j == i {
                    Some(false)
                } else {
                    rep(x, lo, hi, n + 1, s, j, st, budget, k)
                }
            })?;
            if r {
                return Some(true);
            }
        }
        if n >= lo {
            k(i, steps)
        } else {
            Some(false)
        }
    }
    let r = m(&re, &s, 0, &mut steps, budget, &mut |j, _| {
        Some(j == s.len())
    });
    match r {
        Some(b) => Ok((b, steps)),
        None => Err(bad(format!("regex probe: step budget {budget} exhausted"))),
    }
}

// =============================================================================
// CAP-509 Parser-bomb guards and audit
// =============================================================================

/// Checks JSON nesting depth and size WITHOUT parsing (string- and escape-aware).
pub fn json_bomb_guard(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<usize> {
    if bytes.len() > max_bytes {
        return Err(bad("json guard: body larger than the cap"));
    }
    let (mut depth, mut max_seen, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &b in bytes {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                max_seen = max_seen.max(depth);
                if depth > max_depth {
                    return Err(bad("json guard: nesting deeper than the cap"));
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(max_seen)
}

/// Estimates the expanded size of a DTD's internal entities (billion laughs) and refuses
/// external entities. Returns the largest expansion in bytes, or an error over `max_expand`.
pub fn xml_entity_bomb_guard(xml: &str, max_expand: u64) -> Result<u64> {
    if xml.len() > 16 * 1024 * 1024 {
        return Err(bad("xml guard: document too large"));
    }
    let mut ents: BTreeMap<String, String> = BTreeMap::new();
    let mut rest = xml;
    while let Some(p) = rest.find("<!ENTITY") {
        let r = &rest[p + 8..];
        let e = r.find('>').ok_or_else(|| bad("xml guard: bad ENTITY"))?;
        let decl = r[..e].trim();
        if decl.contains(" SYSTEM ") || decl.contains(" PUBLIC ") {
            return Err(bad("xml guard: external entity refused (XXE)"));
        }
        let name = decl.split_whitespace().next().unwrap_or("").to_string();
        let val = decl.split('"').nth(1).unwrap_or("").to_string();
        ents.insert(name, val);
        rest = &r[e..];
    }
    // Expanded size with memo; cycles count as infinite.
    fn size(
        n: &str,
        ents: &BTreeMap<String, String>,
        memo: &mut BTreeMap<String, u64>,
        stack: &mut BTreeSet<String>,
    ) -> u64 {
        if let Some(v) = memo.get(n) {
            return *v;
        }
        if !stack.insert(n.to_string()) {
            return u64::MAX;
        }
        let v = &ents[n];
        let mut total: u64 = 0;
        let mut rest = v.as_str();
        while let Some(p) = rest.find('&') {
            total = total.saturating_add(p as u64);
            let r = &rest[p + 1..];
            let e = r.find(';').unwrap_or(r.len());
            let child = &r[..e];
            total = total.saturating_add(if ents.contains_key(child) {
                size(child, ents, memo, stack)
            } else {
                e as u64 + 2
            });
            rest = r.get(e + 1..).unwrap_or("");
        }
        total = total.saturating_add(rest.len() as u64);
        stack.remove(n);
        memo.insert(n.to_string(), total);
        total
    }
    let mut memo = BTreeMap::new();
    let mut worst = 0u64;
    for n in ents.keys() {
        let s = size(n, &ents, &mut memo, &mut BTreeSet::new());
        worst = worst.max(s);
        if s > max_expand {
            return Err(bad(format!(
                "xml guard: entity &{n}; expands past {max_expand} bytes"
            )));
        }
    }
    Ok(worst)
}

/// Archive-bomb guard from declared sizes: refuses an entry whose compression ratio or the
/// archive's total uncompressed size exceeds the caps.
pub fn archive_ratio_guard(entries: &[(u64, u64)], max_ratio: u64, max_total: u64) -> Result<u64> {
    let mut total = 0u64;
    for (c, u) in entries {
        if *u > c.saturating_mul(max_ratio).max(1024) {
            return Err(bad(
                "archive guard: compression ratio over the cap (zip bomb)",
            ));
        }
        total = total
            .checked_add(*u)
            .ok_or_else(|| bad("archive guard: size overflow"))?;
        if total > max_total {
            return Err(bad("archive guard: total uncompressed size over the cap"));
        }
    }
    Ok(total)
}

/// Audits parser entry points: `from_slice` / `from_str` / `from_reader` on request data
/// without a nearby size cap, and `with_capacity(n)` / `vec![..; n]` where `n` was read from
/// input without `.min(`.
pub fn audit_parser_entrypoints(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        let lines = code_lines(text);
        for (i, (ln, l)) in lines.iter().enumerate() {
            let window: String = lines[i.saturating_sub(6)..=i]
                .iter()
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            if (l.contains("serde_json::from_slice(")
                || l.contains("serde_json::from_reader(")
                || l.contains("serde_yaml::from_"))
                && !(window.contains(".len() >")
                    || window.contains("MAX_")
                    || window.contains("take(")
                    || window.contains("DefaultBodyLimit")
                    || window.contains("limit"))
            {
                out.push(finding(
                    "CAP-509",
                    "CWE-400",
                    path,
                    *ln,
                    "untrusted bytes parsed without a size cap",
                    "check len() against a MAX_* cap (and json_bomb_guard depth) first",
                ));
            }
            if (l.contains("with_capacity(") || l.contains("vec![0"))
                && (window.contains("from_le_bytes")
                    || window.contains("from_be_bytes")
                    || window.contains("read_u32")
                    || window.contains("read_u64"))
                && !l.contains(".min(")
            {
                out.push(finding(
                    "CAP-509",
                    "CWE-789",
                    path,
                    *ln,
                    "pre-allocation sized by a count read from input",
                    "use with_capacity(count.min(4096)) and grow as data arrives",
                ));
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-510 Cryptographic primitive misuse
// =============================================================================

/// Flags banned primitives across Rust, Python, JS/TS, Go, Java and shell.
pub fn audit_crypto_misuse(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    const RULES: [(&str, &str, &str, &str); 17] = [
        (
            "md5",
            "CWE-327",
            "MD5 used",
            "SHA-256 (or BLAKE3 outside FIPS)",
        ),
        ("Md5::", "CWE-327", "MD5 used", "SHA-256"),
        (
            "createHash('md5'",
            "CWE-327",
            "MD5 used",
            "createHash('sha256')",
        ),
        ("hashlib.md5", "CWE-327", "MD5 used", "hashlib.sha256"),
        ("Sha1::", "CWE-327", "SHA-1 used", "SHA-256"),
        ("hashlib.sha1", "CWE-327", "SHA-1 used", "hashlib.sha256"),
        (
            "createHash('sha1'",
            "CWE-327",
            "SHA-1 used",
            "createHash('sha256')",
        ),
        ("DES", "CWE-327", "DES / 3DES used", "AES-256-GCM"),
        (
            "Rc4",
            "CWE-327",
            "RC4 used",
            "AES-256-GCM or ChaCha20-Poly1305",
        ),
        (
            "RC4",
            "CWE-327",
            "RC4 used",
            "AES-256-GCM or ChaCha20-Poly1305",
        ),
        (
            "ECB",
            "CWE-327",
            "ECB mode used",
            "AES-GCM with a random 96-bit nonce",
        ),
        (
            "Ecb",
            "CWE-327",
            "ECB mode used",
            "AES-GCM with a random 96-bit nonce",
        ),
        (
            "Math.random()",
            "CWE-338",
            "Math.random() is not a CSPRNG",
            "crypto.getRandomValues / crypto.randomBytes",
        ),
        (
            "random.random(",
            "CWE-338",
            "random.random() is not a CSPRNG",
            "secrets.token_bytes",
        ),
        (
            "rand::rngs::SmallRng",
            "CWE-338",
            "SmallRng is not a CSPRNG",
            "rand::rngs::OsRng / ring::rand::SystemRandom",
        ),
        (
            "StdRng::seed_from_u64",
            "CWE-338",
            "seeded RNG used where secrets may be made",
            "OsRng for keys, nonces and tokens",
        ),
        (
            "verify=False",
            "CWE-295",
            "TLS verification disabled",
            "keep verification on; pin a CA bundle",
        ),
    ];
    let mut out = Vec::new();
    for (path, text) in files {
        for (ln, l) in code_lines(text) {
            for (pat, cwe, why, fix) in RULES {
                let hit = match pat {
                    // Word-boundary checks so "DESCRIPTION" or "md5sum.txt" in strings do not match.
                    "DES" => l.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
                        w == "DES" || w == "TripleDES" || w == "DESede" || w == "des_ede3"
                    }),
                    "md5" => l
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .any(|w| w == "md5" || w == "md5_digest"),
                    "ECB" | "Ecb" => l
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .any(|w| {
                            w == pat
                                || w == "MODE_ECB"
                                || w.ends_with("_ecb")
                                || w.starts_with("Ecb")
                        }),
                    _ => l.contains(pat),
                };
                if hit {
                    out.push(finding("CAP-510", cwe, path, ln, why, fix));
                }
            }
            let lo = l.to_ascii_lowercase();
            if (lo.contains("let iv")
                || lo.contains("const iv")
                || lo.contains("iv =")
                || lo.contains("nonce ="))
                && (l.contains("[0u8;")
                    || l.contains("[0; ")
                    || l.contains("b\"")
                    || l.contains("= \"")
                    || l.contains("= '"))
            {
                out.push(finding(
                    "CAP-510",
                    "CWE-329",
                    path,
                    ln,
                    "static / hard-coded IV or nonce",
                    "generate a fresh random nonce per message (CSPRNG)",
                ));
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-511 Secret pre-commit blocker
// =============================================================================

/// Shannon entropy (bits per char) of a string.
pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    let n = s.chars().count().max(1) as f64;
    counts
        .values()
        .map(|c| *c as f64 / n)
        .map(|p| -p * p.log2())
        .sum()
}

fn redact(s: &str) -> String {
    let keep: String = s.chars().take(4).collect();
    format!(
        "{keep}…[{} chars redacted]",
        s.chars().count().saturating_sub(4)
    )
}

/// Scans the ADDED lines of a unified diff for credentials. Findings carry only a redacted
/// preview (CWE-532). Returns `Err` (commit blocked) when anything is found.
pub fn block_secrets_in_diff(diff: &str) -> std::result::Result<usize, Vec<Finding>> {
    let re = |p: &str| regex::Regex::new(p).ok();
    let patterns: Vec<(&str, Option<regex::Regex>)> = vec![
        ("AWS access key id", re(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
        (
            "private key block",
            re(r"-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
        ),
        (
            "GitHub token",
            re(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
        ),
        (
            "GitHub fine-grained token",
            re(r"\bgithub_pat_[A-Za-z0-9_]{60,90}\b"),
        ),
        ("Slack token", re(r"\bxox[abprs]-[A-Za-z0-9-]{10,72}\b")),
        (
            "Anthropic / OpenAI style key",
            re(r"\bsk-[A-Za-z0-9_-]{20,120}\b"),
        ),
        ("Google API key", re(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ];
    let assign = re(
        r#"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*["']([^"'\s]{12,200})["']"#,
    );
    let mut file = String::from("?");
    let mut new_line = 0usize;
    let mut found = Vec::new();
    let mut scanned = 0usize;
    for l in diff.lines().take(2_000_000) {
        if let Some(f) = l.strip_prefix("+++ b/") {
            file = f.to_string();
            continue;
        }
        if let Some(h) = l.strip_prefix("@@ ") {
            // @@ -a,b +c,d @@
            new_line = h
                .split('+')
                .nth(1)
                .and_then(|s| s.split([',', ' ']).next())
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(1);
            continue;
        }
        if l.starts_with("+++") || l.starts_with("---") {
            continue;
        }
        if let Some(added) = l.strip_prefix('+') {
            scanned += 1;
            for (name, r) in &patterns {
                if let Some(m) = r.as_ref().and_then(|r| r.find(added)) {
                    found.push(finding(
                        "CAP-511",
                        "CWE-798",
                        &file,
                        new_line,
                        format!("{name}: {}", redact(m.as_str())),
                        "remove it, rotate the credential, load it from env / a secrets manager",
                    ));
                }
            }
            if let Some(c) = assign.as_ref().and_then(|r| r.captures(added)) {
                let v = c.get(2).map(|m| m.as_str()).unwrap_or("");
                let placeholder = v.contains("example")
                    || v.contains("changeme")
                    || v.contains("${")
                    || v.starts_with('<')
                    || v.chars().all(|c| c == 'x' || c == '*');
                if !placeholder && shannon_entropy(v) >= 3.5 {
                    found.push(finding(
                        "CAP-511",
                        "CWE-798",
                        &file,
                        new_line,
                        format!(
                            "high-entropy value assigned to a credential name: {}",
                            redact(v)
                        ),
                        "remove it, rotate the credential, load it from env / a secrets manager",
                    ));
                }
            }
            new_line += 1;
        } else if !l.starts_with('-') {
            new_line += 1;
        }
    }
    if found.is_empty() {
        Ok(scanned)
    } else {
        Err(found)
    }
}

// =============================================================================
// CAP-512 Lockfile drift enforcer
// =============================================================================

/// Flags non-locked installs/builds in scripts, CI and Dockerfiles, and manifests without
/// their lockfile.
pub fn audit_lockfile_drift(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        let scriptish = matches!(ext(path), "sh" | "ps1" | "yml" | "yaml" | "bat" | "cmd")
            || name.starts_with("Dockerfile")
            || name == "Makefile"
            || name == "justfile";
        if !scriptish {
            continue;
        }
        for (i, l) in text.lines().enumerate() {
            let t = l.trim();
            if t.starts_with('#') {
                continue;
            }
            let words: Vec<&str> = t.split_whitespace().collect();
            for w in words.windows(2) {
                if w[0] == "npm"
                    && (w[1] == "install" || w[1] == "i")
                    && !t.contains("-g ")
                    && !t.contains("--global")
                {
                    out.push(finding(
                        "CAP-512",
                        "CWE-1357",
                        path,
                        i + 1,
                        "`npm install` can rewrite package-lock.json",
                        "use `npm ci`",
                    ));
                }
                if w[0] == "cargo"
                    && matches!(
                        w[1],
                        "build" | "test" | "run" | "check" | "clippy" | "install"
                    )
                    && !(t.contains("--locked") || t.contains("--frozen"))
                {
                    out.push(finding(
                        "CAP-512",
                        "CWE-1357",
                        path,
                        i + 1,
                        format!("`cargo {}` without --locked", w[1]),
                        "add --locked (or --frozen offline)",
                    ));
                }
                if (w[0] == "pip" || w[0] == "pip3")
                    && w[1] == "install"
                    && !t.contains("--require-hashes")
                    && !t.contains("-e .")
                {
                    out.push(finding(
                        "CAP-512",
                        "CWE-1357",
                        path,
                        i + 1,
                        "`pip install` without --require-hashes",
                        "pin with hashes and use --require-hashes",
                    ));
                }
                if w[0] == "yarn"
                    && w[1] == "install"
                    && !t.contains("--frozen-lockfile")
                    && !t.contains("--immutable")
                {
                    out.push(finding(
                        "CAP-512",
                        "CWE-1357",
                        path,
                        i + 1,
                        "`yarn install` without --frozen-lockfile",
                        "add --frozen-lockfile / --immutable",
                    ));
                }
            }
        }
    }
    for path in files.keys() {
        let dir = path
            .rsplit_once('/')
            .map(|(d, _)| format!("{d}/"))
            .unwrap_or_default();
        let name = path.rsplit('/').next().unwrap_or(path);
        let lock = match name {
            "package.json" => Some(vec!["package-lock.json", "yarn.lock", "pnpm-lock.yaml"]),
            "Cargo.toml"
                if files[path].contains("[workspace]")
                    || !files.keys().any(|k| {
                        k.ends_with("/Cargo.toml")
                            && k != path
                            && path.starts_with(&k[..k.len() - 10])
                    }) =>
            {
                Some(vec!["Cargo.lock"])
            }
            _ => None,
        };
        if let Some(locks) = lock {
            if !locks
                .iter()
                .any(|l| files.contains_key(&format!("{dir}{l}")))
            {
                out.push(finding(
                    "CAP-512",
                    "CWE-1357",
                    path,
                    0,
                    "manifest committed without a lockfile",
                    "commit the lockfile so builds are reproducible",
                ));
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-513 Container least-privilege linter
// =============================================================================

/// Lints Dockerfiles / Containerfiles and docker-compose files.
pub fn audit_containers(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        if name.starts_with("Dockerfile") || name.starts_with("Containerfile") {
            let mut last_user: Option<(usize, String)> = None;
            let mut healthcheck = false;
            for (i, l) in text.lines().enumerate() {
                let t = l.trim();
                let up = t.to_ascii_uppercase();
                if let Some(img) = t.strip_prefix("FROM ").or_else(|| t.strip_prefix("from ")) {
                    let img = img.split_whitespace().next().unwrap_or("");
                    if img != "scratch" && !img.contains("@sha256:") {
                        out.push(finding(
                            "CAP-513",
                            "CWE-1357",
                            path,
                            i + 1,
                            format!("base image `{img}` is not pinned by digest"),
                            "pin FROM image@sha256:<digest>",
                        ));
                    }
                    if img.ends_with(":latest")
                        || (!img.contains(':') && !img.contains('@') && img != "scratch")
                    {
                        out.push(finding(
                            "CAP-513",
                            "CWE-1357",
                            path,
                            i + 1,
                            "mutable `latest` tag",
                            "use an explicit version tag plus digest",
                        ));
                    }
                }
                if let Some(u) = up.strip_prefix("USER ") {
                    last_user = Some((i + 1, u.trim().to_string()));
                }
                if up.starts_with("HEALTHCHECK") && !up.contains("NONE") {
                    healthcheck = true;
                }
                if up.starts_with("ADD ") && (t.contains("http://") || t.contains("https://")) {
                    out.push(finding(
                        "CAP-513",
                        "CWE-494",
                        path,
                        i + 1,
                        "ADD from a URL (no integrity check)",
                        "download in a build stage with a checksum, then COPY",
                    ));
                }
                if (t.contains("curl") || t.contains("wget"))
                    && (t.contains("| sh")
                        || t.contains("| bash")
                        || t.contains("|sh")
                        || t.contains("|bash"))
                {
                    out.push(finding(
                        "CAP-513",
                        "CWE-494",
                        path,
                        i + 1,
                        "pipe-to-shell install",
                        "download, verify checksum/signature, then run",
                    ));
                }
                if t.contains("chmod 777") || t.contains("chmod -R 777") {
                    out.push(finding(
                        "CAP-513",
                        "CWE-732",
                        path,
                        i + 1,
                        "world-writable permissions",
                        "grant the runtime UID only what it needs",
                    ));
                }
            }
            match last_user {
                None => out.push(finding(
                    "CAP-513",
                    "CWE-250",
                    path,
                    0,
                    "no USER: the container runs as root",
                    "add a non-root USER (e.g. 10001)",
                )),
                Some((ln, u)) if u == "ROOT" || u == "0" || u.starts_with("0:") => {
                    out.push(finding(
                        "CAP-513",
                        "CWE-250",
                        path,
                        ln,
                        "final USER is root",
                        "end with a non-root USER (e.g. 10001)",
                    ))
                }
                _ => {}
            }
            if !healthcheck {
                out.push(finding(
                    "CAP-513",
                    "CWE-1059",
                    path,
                    0,
                    "no HEALTHCHECK",
                    "add a HEALTHCHECK that probes the service",
                ));
            }
        } else if name.starts_with("docker-compose") || name.starts_with("compose.") {
            let mut svc: Option<(String, usize, BTreeSet<String>)> = None;
            let mut services: Vec<(String, usize, BTreeSet<String>)> = Vec::new();
            for (i, l) in text.lines().enumerate() {
                let indent = l.len() - l.trim_start().len();
                let t = l.trim();
                if indent == 2 && t.ends_with(':') && !t.starts_with('-') {
                    if let Some(s) = svc.take() {
                        services.push(s);
                    }
                    svc = Some((t.trim_end_matches(':').to_string(), i + 1, BTreeSet::new()));
                } else if let Some((_, _, keys)) = svc.as_mut() {
                    if indent == 4 {
                        keys.insert(t.split(':').next().unwrap_or("").to_string());
                    }
                }
                if t.starts_with("privileged:") && t.contains("true") {
                    out.push(finding(
                        "CAP-513",
                        "CWE-250",
                        path,
                        i + 1,
                        "privileged container",
                        "remove privileged; add only the capability needed",
                    ));
                }
                if t.starts_with("- ") && indent >= 6 {
                    let p = t[2..].trim().trim_matches('"').trim_matches('\'');
                    let parts: Vec<&str> = p.split(':').collect();
                    if parts.len() == 2
                        && parts.iter().all(|x| x.chars().all(|c| c.is_ascii_digit()))
                    {
                        out.push(finding(
                            "CAP-513",
                            "CWE-668",
                            path,
                            i + 1,
                            format!("port `{p}` binds on all interfaces"),
                            "bind loopback: \"127.0.0.1:HOST:CONTAINER\"",
                        ));
                    }
                }
                if t.starts_with("- ")
                    && (t.contains("SYS_ADMIN") || t.contains("NET_ADMIN") || t.contains("ALL"))
                    && indent >= 6
                {
                    out.push(finding(
                        "CAP-513",
                        "CWE-250",
                        path,
                        i + 1,
                        "dangerous capability added",
                        "drop ALL and add back only what is needed",
                    ));
                }
            }
            if let Some(s) = svc.take() {
                services.push(s);
            }
            for (name, ln, keys) in services
                .iter()
                .filter(|(n, _, _)| !["services", "volumes", "networks"].contains(&n.as_str()))
            {
                for (k, why) in [
                    ("user", "no non-root user"),
                    ("read_only", "root filesystem not read-only"),
                    ("healthcheck", "no healthcheck"),
                ] {
                    if !keys.contains(k) {
                        out.push(finding(
                            "CAP-513",
                            "CWE-250",
                            path,
                            *ln,
                            format!("service `{name}`: {why}"),
                            "set user: \"10001\", read_only: true and a healthcheck",
                        ));
                    }
                }
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-515 PR walkthrough generator
// =============================================================================

/// Generates a Markdown walkthrough from a unified diff: per file, each hunk's new line
/// range as a clickable `file://` link, the functions it touches, the tests that mention
/// them, and any `SECURITY:` rationale added in the hunk.
///
/// # Security
/// Diff paths are UNTRUSTED: absolute paths and `..` are refused (CWE-22); link text is
/// limited to `[A-Za-z0-9_./-]`.
pub fn pr_walkthrough(diff: &str, repo_root: &str, tests: &SourceMap) -> Result<String> {
    if diff.len() > 16 * 1024 * 1024 || !repo_root.starts_with('/') || repo_root.contains("..") {
        return Err(bad("walkthrough: bad input"));
    }
    let safe = |p: &str| {
        !p.is_empty()
            && !p.starts_with('/')
            && !p.split('/').any(|s| s == ".." || s.is_empty())
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
    };
    let mut md = String::from("# Walkthrough\n");
    let mut file = String::new();
    let mut hunk: Option<(usize, usize, Vec<String>, Vec<String>)> = None;
    let flush =
        |file: &str, h: &mut Option<(usize, usize, Vec<String>, Vec<String>)>, md: &mut String| {
            if let Some((start, len, fns, sec)) = h.take() {
                let end = start + len.saturating_sub(1);
                md.push_str(&format!(
                    "- [{file}#L{start}-L{end}](file://{repo_root}/{file}#L{start}-L{end})"
                ));
                if !fns.is_empty() {
                    md.push_str(&format!(" changes `{}`", fns.join("`, `")));
                    let covering: BTreeSet<&String> = tests
                        .iter()
                        .filter(|(_, t)| fns.iter().any(|f| t.contains(f.as_str())))
                        .map(|(p, _)| p)
                        .collect();
                    if !covering.is_empty() {
                        md.push_str(&format!(
                            "; verified by {}",
                            covering
                                .into_iter()
                                .map(|p| format!("[{p}](file://{repo_root}/{p})"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    } else {
                        md.push_str("; **no test mentions it**");
                    }
                }
                md.push('\n');
                for s in sec {
                    md.push_str(&format!("  - security: {s}\n"));
                }
            }
        };
    for l in diff.lines() {
        if let Some(f) = l.strip_prefix("+++ b/") {
            flush(&file, &mut hunk, &mut md);
            if !safe(f) {
                return Err(bad("walkthrough: unsafe path in diff"));
            }
            file = f.to_string();
            md.push_str(&format!("\n## `{file}`\n"));
        } else if let Some(h) = l.strip_prefix("@@ ") {
            flush(&file, &mut hunk, &mut md);
            let plus = h.split('+').nth(1).unwrap_or("1,1");
            let mut nums = plus.split([',', ' ']);
            let start = nums.next().and_then(|n| n.parse().ok()).unwrap_or(1);
            let len = nums.next().and_then(|n| n.parse().ok()).unwrap_or(1);
            let ctx_fn = h.split("@@").nth(1).unwrap_or("").trim();
            let mut fns = Vec::new();
            if let Some(p) = ctx_fn.find("fn ") {
                fns.push(
                    ctx_fn[p + 3..]
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect(),
                );
            }
            hunk = Some((start, len, fns, Vec::new()));
        } else if let (Some(added), Some((_, _, fns, sec))) = (l.strip_prefix('+'), hunk.as_mut()) {
            if let Some(p) = added.find("fn ") {
                let n: String = added[p + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !n.is_empty() && !fns.contains(&n) {
                    fns.push(n);
                }
            }
            if let Some(p) = added.find("SECURITY:") {
                sec.push(added[p + 9..].trim().chars().take(160).collect());
            }
        }
    }
    flush(&file, &mut hunk, &mut md);
    Ok(md)
}

// =============================================================================
// CAP-516 Flaky tests
// =============================================================================

/// Lints test code for fixed sleeps and hard-coded ports.
pub fn audit_flaky_patterns(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    let port_re = regex::Regex::new(r#"(127\.0\.0\.1|localhost|0\.0\.0\.0):([1-9][0-9]{1,4})\b"#)
        .map_err(|_| bad("internal regex"))?;
    for (path, text) in files {
        let is_test = path.contains("/tests/")
            || path.contains("test")
            || text.contains("#[test]")
            || text.contains("describe(");
        if !is_test {
            continue;
        }
        for (ln, l) in code_lines(text) {
            if l.contains("thread::sleep(")
                || l.contains("time::sleep(")
                || l.contains("setTimeout(")
                || l.contains("time.sleep(")
            {
                out.push(finding(
                    "CAP-516",
                    "CWE-362",
                    path,
                    ln,
                    "fixed sleep in a test (timing race)",
                    "wait on an event / readiness barrier with a deadline",
                ));
            }
            if let Some(c) = port_re.captures(&l) {
                out.push(finding(
                    "CAP-516",
                    "CWE-362",
                    path,
                    ln,
                    format!("hard-coded port {}", &c[2]),
                    "bind 127.0.0.1:0 and read the assigned port",
                ));
            }
        }
    }
    Ok(out)
}

/// Given repeated results of the same tests on the same code (test -> [pass?...]), returns
/// tests that both passed and failed (flaky), with their failure rate.
pub fn detect_flaky(results: &BTreeMap<String, Vec<bool>>) -> BTreeMap<String, f64> {
    results
        .iter()
        .filter(|(_, r)| r.iter().any(|x| *x) && r.iter().any(|x| !*x))
        .map(|(k, r)| {
            (
                k.clone(),
                r.iter().filter(|x| !**x).count() as f64 / r.len() as f64,
            )
        })
        .collect()
}

// =============================================================================
// CAP-518 Security header normalizer
// =============================================================================

/// Controls cited for a file, picked from what the code does.
pub fn citations_for(text: &str) -> Vec<&'static str> {
    let mut c = vec!["NIST SSDF PW.5"];
    let has = |ks: &[&str]| ks.iter().any(|k| text.contains(k));
    if has(&[
        "Sha256",
        "sha256",
        "ring::",
        "aes",
        "Aead",
        "hmac",
        "signature",
    ]) {
        c.extend(["NIST SP 800-53 SC-13", "FIPS 140-3"]);
    }
    if has(&[
        "axum",
        "Router",
        "fetch(",
        "express",
        "flask",
        "StatusCode",
        "http",
    ]) {
        c.extend(["OWASP ASVS L2 V5", "NIST SP 800-53 SI-10"]);
    }
    if has(&["rusqlite", "SELECT", "sqlite3", "execute("]) {
        c.push("CWE-89");
    }
    if has(&["std::fs", "fs::", "open(", "Path"]) {
        c.push("CWE-22");
    }
    if has(&["Command::new", "subprocess", "child_process"]) {
        c.push("CWE-78");
    }
    if has(&["password", "token", "secret"]) {
        c.extend(["CWE-798", "NIST SP 800-53 IA-5"]);
    }
    c
}

/// Returns the file with a security header (inserted if missing; unchanged if one exists).
/// Supports `.rs`, `.ts`/`.js` (`//`) and `.py`/`.sh` (`#`, after a shebang).
pub fn normalize_security_header(path: &str, text: &str) -> Result<String> {
    let mark = match ext(path) {
        "rs" | "ts" | "tsx" | "js" | "mjs" => "//",
        "py" | "sh" => "#",
        _ => return Err(bad("header: unsupported file type")),
    };
    if text.lines().take(15).any(|l| l.contains("@security")) {
        return Ok(text.to_string());
    }
    let header = format!(
        "{m} =============================================================================\n{m} File: {path}\n{m} @security {}\n{m} Purpose: TODO(security): describe the file, its inputs, outputs and trust boundaries.\n{m} =============================================================================\n",
        citations_for(text).join(" / "),
        m = mark
    );
    let (shebang, rest) = if text.starts_with("#!") {
        text.split_at(text.find('\n').map(|p| p + 1).unwrap_or(text.len()))
    } else {
        ("", text)
    };
    Ok(format!("{shebang}{header}{rest}"))
}

// =============================================================================
// CAP-519 Broken relative links and orphan docs
// =============================================================================

fn heading_anchor(h: &str) -> String {
    h.trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
        .collect::<String>()
        .replace(' ', "-")
}

fn resolve(base: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = base
        .rsplit_once('/')
        .map(|(d, _)| d.split('/').collect())
        .unwrap_or_default();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?; // SECURITY: refuse links that climb above the repository root (CWE-22)
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

/// Checks every relative Markdown link (`[t](path)`, `[t](path#anchor)`) in `docs`
/// resolves to a file in `all_files` (and the anchor to a heading when the target is in
/// `docs`), and lists docs pages not reachable by links from `index`.
pub fn audit_doc_links(
    docs: &SourceMap,
    all_files: &BTreeSet<String>,
    index: &str,
) -> Result<(Vec<Finding>, Vec<String>)> {
    check_caps(docs)?;
    let mut out = Vec::new();
    let mut graph: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (path, text) in docs {
        let mut in_code = false;
        for (i, l) in text.lines().enumerate() {
            if l.trim_start().starts_with("```") {
                in_code = !in_code;
            }
            if in_code {
                continue;
            }
            let mut rest = l;
            while let Some(p) = rest.find("](") {
                let r = &rest[p + 2..];
                let Some(e) = r.find(')') else { break };
                let target = r[..e].split_whitespace().next().unwrap_or("");
                rest = &r[e..];
                if target.is_empty()
                    || target.contains("://")
                    || target.starts_with("mailto:")
                    || target.starts_with('#')
                        && target.len() > 1
                        && docs
                            .get(path)
                            .map(|t| {
                                t.lines().any(|h| {
                                    h.starts_with('#')
                                        && heading_anchor(h.trim_start_matches('#')) == target[1..]
                                })
                            })
                            .unwrap_or(false)
                {
                    continue;
                }
                let (file, anchor) = target
                    .split_once('#')
                    .map(|(f, a)| (f, Some(a)))
                    .unwrap_or((target, None));
                if file.is_empty() {
                    out.push(finding(
                        "CAP-519",
                        "CWE-1059",
                        path,
                        i + 1,
                        format!("anchor `{target}` has no matching heading"),
                        "fix the anchor or the heading",
                    ));
                    continue;
                }
                match resolve(path, file) {
                    None => out.push(finding(
                        "CAP-519",
                        "CWE-22",
                        path,
                        i + 1,
                        format!("link `{target}` climbs above the repository root"),
                        "use a path inside the repository",
                    )),
                    Some(r)
                        if !all_files.contains(&r)
                            && !all_files.iter().any(|f| f.starts_with(&format!("{r}/"))) =>
                    {
                        out.push(finding(
                            "CAP-519",
                            "CWE-1059",
                            path,
                            i + 1,
                            format!("broken link `{target}` (resolves to {r})"),
                            "point it at an existing file",
                        ))
                    }
                    Some(r) => {
                        if let (Some(a), Some(t)) = (anchor, docs.get(&r)) {
                            if !t.lines().any(|h| {
                                h.starts_with('#') && heading_anchor(h.trim_start_matches('#')) == a
                            }) {
                                out.push(finding(
                                    "CAP-519",
                                    "CWE-1059",
                                    path,
                                    i + 1,
                                    format!("anchor `#{a}` not found in {r}"),
                                    "fix the anchor or the heading",
                                ));
                            }
                        }
                        graph.entry(path.as_str()).or_default().push(r);
                    }
                }
            }
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut q = VecDeque::from([index.to_string()]);
    while let Some(n) = q.pop_front() {
        if seen.insert(n.clone()) {
            for m in graph.get(n.as_str()).cloned().unwrap_or_default() {
                q.push_back(m);
            }
        }
    }
    let orphans = docs
        .keys()
        .filter(|k| !seen.contains(*k) && k.ends_with(".md"))
        .cloned()
        .collect();
    Ok((out, orphans))
}
