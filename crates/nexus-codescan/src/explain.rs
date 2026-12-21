//! File: crates/nexus-codescan/src/explain.rs
//!
//! Security references in this file: CWE-22, CWE-59, CWE-400, CWE-116, CWE-1333 (cited in the comments below).
//!
//! Purpose: NTI-108 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), the explain outline for a large diff, built
//! from the NTI-53 prototype (`examples/nti53_explain_diff.rs`, study docs/research/nti53-explain-layer-study.md).
//! It turns a unified diff into a dependency-ordered outline of the changed code symbols and marks each one so a
//! reviewer knows where to look first:
//!
//! - `checked`: a test (changed in this diff, or already in the same crate's `tests/`) names the symbol.
//! - `reached`: no test names it, but a checked changed symbol uses it (directly or through others).
//! - `assumed`: no test reaches it, but it is explained (doc comment on it, the commit message, or changed docs).
//! - `unexplained`: neither; review these first.
//!
//! Files are ordered so that a file comes after the files whose changed code it uses (callees first).
//!
//! Differences from the prototype (same marks; see the parity check in the NTI-108 test run):
//! - deterministic: symbols are taken in scan order (the prototype iterated a HashMap), so the outline is the same
//!   on every run;
//! - linear-ish: identifier sets are built once per text, so "does test T name symbol S" and "does S use R" are hash
//!   lookups instead of substring scans (the prototype was O(symbols^2 x text));
//! - bounded: at most [`MAX_CODE_FILES`] code files and [`MAX_SYMBOLS`] changed symbols are marked; the rest is
//!   counted in [`Outline::cut`] instead of silently dropped;
//! - errors instead of panics; the tree is read through the [`Tree`] trait so the caller decides where the new side
//!   comes from (a folder on disk, or git objects in `nexus explain`).
//!
//! Inputs and trust boundaries: the diff, the tree and the message are untrusted data (often written by a model).
//! Nothing is executed here (no git, no build). Paths from the diff are accepted only when relative, without `..`,
//! a root or a prefix (CWE-22) and are resolved by the [`Tree`]; [`DirTree`] never follows links and caps each
//! file (CWE-59, CWE-400). Output text is escaped for Markdown table cells so a crafted name cannot break the
//! outline (CWE-116). The scanners have no regular expressions (CWE-1333).
//!
//! Dependencies: the scanners in this crate; serde (the outline is serialised by `nexus explain --json`).

use crate::{clean, scan, Lang, Symbol};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, PathBuf};

/// Largest file read from the tree (bytes).
pub const MAX_FILE: u64 = 4 << 20;
/// Largest diff accepted (bytes).
pub const MAX_DIFF: usize = 64 << 20;
/// Most code files whose symbols are marked; more are listed as "not marked (outline cut)".
pub const MAX_CODE_FILES: usize = 2_000;
/// Most changed code symbols marked.
pub const MAX_SYMBOLS: usize = 5_000;
/// Most existing test files read per unit (crate or package).
pub const MAX_TEST_FILES_PER_UNIT: usize = 500;

/// Names too generic to count as "the test names this symbol" without the parent type also appearing.
const GENERIC: &[&str] = &[
    "new", "open", "run", "get", "set", "from", "into", "default", "fmt", "drop", "len",
    "is_empty", "main", "name", "parse", "read", "write", "list", "add", "remove", "load", "save",
    "build", "init", "close",
];

/// Where the new side of the diff is read from.
pub trait Tree {
    /// The bytes of a regular file at `rel` (already checked by [`safe_rel`]), or None when it is missing, a link,
    /// too big or unreadable.
    fn read(&self, rel: &str) -> Option<Vec<u8>>;
    /// The relative paths of the regular files directly inside the folder `rel_dir` (not recursive), at most
    /// `limit`. Used to find the existing tests of a crate (`<unit>/tests/`).
    fn list(&self, rel_dir: &str, limit: usize) -> Vec<String>;
}

/// A [`Tree`] that reads a folder on disk (the checkout at the new side).
pub struct DirTree {
    root: PathBuf,
}

impl DirTree {
    /// A tree rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        DirTree { root: root.into() }
    }
}

impl Tree for DirTree {
    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        let full = self.root.join(safe_rel(rel)?);
        // SECURITY: symlink_metadata never follows a link out of the tree (CWE-59); the size cap bounds memory
        // (CWE-400). Parent folders are plain names from safe_rel, so `..` cannot climb out (CWE-22).
        let md = fs::symlink_metadata(&full).ok()?;
        if !md.is_file() || md.len() > MAX_FILE {
            return None;
        }
        fs::read(full).ok()
    }

    fn list(&self, rel_dir: &str, limit: usize) -> Vec<String> {
        let Some(dir) = safe_rel(rel_dir) else {
            return Vec::new();
        };
        let full = self.root.join(dir);
        // SECURITY: the folder itself must be a real folder, not a link to somewhere else (CWE-59).
        if !fs::symlink_metadata(&full)
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            return Vec::new();
        }
        let Ok(rd) = fs::read_dir(&full) else {
            return Vec::new();
        };
        let mut out: Vec<String> = rd
            .flatten()
            .take(limit)
            .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
            .filter_map(|e| e.file_name().to_str().map(|n| format!("{rel_dir}/{n}")))
            .collect();
        out.sort();
        out
    }
}

/// SECURITY: accepts only plain relative paths (no root, no `..`, no prefix, not empty) before any join (CWE-22).
pub fn safe_rel(p: &str) -> Option<PathBuf> {
    let pb = PathBuf::from(p);
    if p.is_empty()
        || p.contains('\0')
        || pb.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return None;
    }
    Some(pb)
}

/// One changed file from the diff: new-side changed line numbers (None when the file was deleted) and the text of
/// the added lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub lines: Option<BTreeSet<usize>>,
    pub added_text: String,
}

/// Parses a unified diff (`--unified=0` or more context) into per-file new-side changed lines and added text.
/// A file whose new side is `/dev/null` is recorded as deleted under its old path. Paths are taken from the
/// `---`/`+++` lines (the `a/`/`b/` prefixes are removed); they are checked later, before any read.
pub fn parse_diff(text: &str) -> Vec<FileChange> {
    let mut out: Vec<FileChange> = Vec::new();
    let mut old_path = String::new();
    let mut cur_line = 0usize;
    let mut in_file = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("--- ") {
            old_path = strip_side(rest, "a/");
            in_file = false;
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let new_path = strip_side(rest, "b/");
            if new_path == "/dev/null" {
                out.push(FileChange {
                    path: old_path.clone(),
                    lines: None,
                    added_text: String::new(),
                });
                in_file = false;
            } else {
                out.push(FileChange {
                    path: new_path,
                    lines: Some(BTreeSet::new()),
                    added_text: String::new(),
                });
                in_file = true;
            }
        } else if let Some(h) = line.strip_prefix("@@ ") {
            // `@@ -a,b +c,d @@`: c is the first new-side line of the hunk.
            if let Some(plus) = h.split_whitespace().find(|t| t.starts_with('+')) {
                cur_line = plus[1..]
                    .split(',')
                    .next()
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
            }
        } else if in_file {
            let Some(last) = out.last_mut() else { continue };
            if let Some(added) = line.strip_prefix('+') {
                if let Some(ls) = last.lines.as_mut() {
                    ls.insert(cur_line);
                }
                last.added_text.push_str(added);
                last.added_text.push('\n');
                cur_line += 1;
            } else if line.starts_with(' ') {
                cur_line += 1;
            }
        }
    }
    out
}

/// Removes the `a/` or `b/` side prefix and a trailing tab + timestamp (`diff -u` style headers).
fn strip_side(rest: &str, side: &str) -> String {
    let rest = rest.split('\t').next().unwrap_or(rest);
    rest.strip_prefix(side).unwrap_or(rest).to_string()
}

/// The set of identifiers (maximal runs of ASCII letters, digits and `_`) in a text.
fn idents(text: &str) -> HashSet<&str> {
    let b = text.as_bytes();
    let mut out = HashSet::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() || b[i] == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.insert(&text[s..i]);
        } else {
            i += 1;
        }
    }
    out
}

/// True if `word` occurs in `hay` as a whole identifier (fallback for names with other characters, such as `$`).
fn has_word(hay: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let hb = hay.as_bytes();
    let mut start = 0;
    while let Some(i) = hay[start..].find(word) {
        let a = start + i;
        let b = a + word.len();
        let ok_l = a == 0 || !(hb[a - 1].is_ascii_alphanumeric() || hb[a - 1] == b'_');
        let ok_r = b >= hb.len() || !(hb[b].is_ascii_alphanumeric() || hb[b] == b'_');
        if ok_l && ok_r {
            return true;
        }
        start = a + 1;
    }
    false
}

/// A text with its identifier set, so "does this text name X" is a hash lookup.
struct Words<'a> {
    text: &'a str,
    set: HashSet<&'a str>,
}

impl<'a> Words<'a> {
    fn new(text: &'a str) -> Self {
        Words {
            text,
            set: idents(text),
        }
    }
    /// Same answer as `has_word(text, w)`.
    fn has(&self, w: &str) -> bool {
        if !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            self.set.contains(w)
        } else {
            has_word(self.text, w)
        }
    }
}

/// Is this symbol a test? (`#[test]`-style attribute above it, a `tests` module parent, a test file, or test_ name)
fn is_test(sym: &Symbol, lines: &[&str]) -> bool {
    let p = &sym.path;
    if p.contains("/tests/")
        || p.starts_with("tests/")
        || p.ends_with("_test.go")
        || p.contains(".test.")
        || p.contains("/test_")
        || sym.name.starts_with("test_")
        || sym
            .parent
            .as_deref()
            .map(|x| x == "tests" || x.ends_with("::tests"))
            .unwrap_or(false)
    {
        return true;
    }
    let s = sym.start_line.saturating_sub(1);
    (s.saturating_sub(4)..s).any(|i| {
        lines
            .get(i)
            .map(|l| l.contains("#[test]") || l.contains("::test]"))
            .unwrap_or(false)
    })
}

/// Does a doc comment sit directly above the symbol (skipping attributes and decorators)?
fn has_doc(sym: &Symbol, lines: &[&str]) -> bool {
    let mut i = sym.start_line.saturating_sub(1);
    while i > 0 {
        i -= 1;
        let t = lines.get(i).map(|l| l.trim_start()).unwrap_or("");
        if t.starts_with("#[") || t.starts_with('@') {
            continue;
        }
        return t.starts_with("///")
            || t.starts_with("//!")
            || t.starts_with("/**")
            || t.starts_with("* ")
            || t.starts_with("*/")
            || t.starts_with("# ")
            || t.starts_with("// ");
    }
    // Python docstring as the first body line.
    lines
        .get(sym.start_line)
        .map(|l| l.trim_start().starts_with("\"\"\""))
        .unwrap_or(false)
}

/// Crate or package folder of a path: the part before `/src/`, `/tests/`, `/examples/`, `/benches/`, else its
/// first two parts.
pub fn unit_of(p: &str) -> String {
    for k in ["/src/", "/tests/", "/examples/", "/benches/"] {
        if let Some(i) = p.find(k) {
            return p[..i].to_string();
        }
    }
    p.split('/').take(2).collect::<Vec<_>>().join("/")
}

/// Markdown table-cell escaping (`|`, backticks, newlines) so names cannot break the outline (CWE-116).
pub fn md(s: &str) -> String {
    s.replace('|', "\\|")
        .replace('`', "'")
        .replace(['\n', '\r'], " ")
}

/// How well a changed symbol is covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mark {
    Checked,
    Reached,
    Assumed,
    Unexplained,
}

impl Mark {
    /// The word used in the outline and JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Mark::Checked => "checked",
            Mark::Reached => "reached",
            Mark::Assumed => "assumed",
            Mark::Unexplained => "unexplained",
        }
    }
}

/// One changed code symbol with its mark.
#[derive(Debug, Clone, Serialize)]
pub struct Marked {
    pub handle: String,
    pub path: String,
    pub name: String,
    pub kind: String,
    /// 1-based first and last line at the new side.
    pub start: usize,
    pub end: usize,
    /// Changed (added) lines inside the symbol.
    pub lines: usize,
    pub mark: Mark,
    /// Tests that name it (at most 3 from the diff, else at most 2 existing test files).
    pub tests: Vec<String>,
    /// Handles of the other changed symbols it uses (all of them; the Markdown shows 5 names).
    pub uses: Vec<String>,
    /// True when a doc comment sits on it, or the commit message or changed docs name it.
    pub explained: bool,
}

/// A changed file that has no marked symbols (docs, deleted, other languages, refused paths, ...).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OtherFile {
    pub path: String,
    /// `deleted`, `docs`, `other`, `refused path`, `unreadable`, `file-level lines`, `not marked (outline cut)`.
    pub kind: &'static str,
    pub lines: usize,
}

/// The explain outline of one diff.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Outline {
    /// Changed code symbols (not tests), in file order then line order.
    pub symbols: Vec<Marked>,
    /// Code files in reading order (a file after the files whose changed code it uses).
    pub order: Vec<String>,
    pub other_files: Vec<OtherFile>,
    /// Changed test symbols.
    pub tests_changed: usize,
    /// Code files or symbols left out by the caps (0 when the whole diff was marked).
    pub cut: usize,
}

/// A changed symbol before marking.
struct Changed {
    sym: Symbol,
    changed_lines: usize,
    is_test: bool,
    text: String,
    doc_comment: bool,
}

/// Builds the explain outline of `diff` with the new side read from `tree` and `message` (the commit messages of
/// the range, may be empty) counted as an explanation.
///
/// Errors: the diff is larger than [`MAX_DIFF`].
///
/// Security: every path is checked with [`safe_rel`] before the tree is asked for it; the tree decides how to read
/// (see [`DirTree`]); nothing is executed. Work is bounded by [`MAX_CODE_FILES`] and [`MAX_SYMBOLS`] (CWE-400).
pub fn explain(diff: &str, tree: &dyn Tree, message: &str) -> Result<Outline, &'static str> {
    if diff.len() > MAX_DIFF {
        return Err("the diff is larger than 64 MiB");
    }
    let files = parse_diff(diff);
    let mut docs_added = String::new();
    let mut other_files: Vec<OtherFile> = Vec::new();
    let mut changed: Vec<Changed> = Vec::new();
    let mut code_files = 0usize;
    let mut cut = 0usize;
    for f in &files {
        let Some(lines) = &f.lines else {
            other_files.push(OtherFile {
                path: f.path.clone(),
                kind: "deleted",
                lines: 0,
            });
            continue;
        };
        if f.path.ends_with(".md") {
            docs_added.push_str(&f.added_text);
            other_files.push(OtherFile {
                path: f.path.clone(),
                kind: "docs",
                lines: lines.len(),
            });
            continue;
        }
        let Some(lang) = Lang::from_path(&f.path) else {
            other_files.push(OtherFile {
                path: f.path.clone(),
                kind: "other",
                lines: lines.len(),
            });
            continue;
        };
        if safe_rel(&f.path).is_none() {
            // SECURITY: absolute, `..` or prefixed paths from a crafted diff are listed, never read (CWE-22).
            other_files.push(OtherFile {
                path: f.path.clone(),
                kind: "refused path",
                lines: 0,
            });
            continue;
        }
        if code_files >= MAX_CODE_FILES || changed.len() >= MAX_SYMBOLS {
            other_files.push(OtherFile {
                path: f.path.clone(),
                kind: "not marked (outline cut)",
                lines: lines.len(),
            });
            cut += 1;
            continue;
        }
        let Some(src) = tree.read(&f.path) else {
            other_files.push(OtherFile {
                path: f.path.clone(),
                kind: "unreadable",
                lines: lines.len(),
            });
            continue;
        };
        code_files += 1;
        let text = String::from_utf8_lossy(&src).to_string();
        let tl: Vec<&str> = text.lines().collect();
        let syms = scan(&f.path, &src, lang);
        // Innermost symbol per changed line; lines outside any symbol count as file level.
        let mut per: BTreeMap<usize, usize> = BTreeMap::new();
        let mut file_level = 0usize;
        for &ln in lines {
            let best = syms
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    s.start_line <= ln && ln <= s.end_line && s.kind != "impl" && s.kind != "mod"
                })
                .min_by_key(|(_, s)| s.end_line - s.start_line);
            match best {
                Some((i, _)) => *per.entry(i).or_default() += 1,
                None => file_level += 1,
            }
        }
        if file_level > 0 {
            other_files.push(OtherFile {
                path: f.path.clone(),
                kind: "file-level lines",
                lines: file_level,
            });
        }
        let cleaned = clean(&src, lang);
        for (i, n) in per {
            if changed.len() >= MAX_SYMBOLS {
                cut += 1;
                break;
            }
            let s = syms[i].clone();
            let a = s.start_byte.min(cleaned.len());
            let b = s.end_byte.min(cleaned.len()).max(a);
            changed.push(Changed {
                is_test: is_test(&s, &tl),
                doc_comment: has_doc(&s, &tl),
                changed_lines: n,
                text: String::from_utf8_lossy(&cleaned[a..b]).to_string(),
                sym: s,
            });
        }
    }

    // Existing tests of the same units (crates) at the new side: files directly under each unit's tests/.
    let units: BTreeSet<String> = changed
        .iter()
        .filter(|c| !c.is_test)
        .map(|c| unit_of(&c.sym.path))
        .collect();
    let mut existing_tests: Vec<(String, String)> = Vec::new(); // (path, cleaned text)
    for u in &units {
        if safe_rel(u).is_none() {
            continue;
        }
        for rel in tree.list(&format!("{u}/tests"), MAX_TEST_FILES_PER_UNIT) {
            let Some(lang) = Lang::from_path(&rel) else {
                continue;
            };
            if let Some(src) = tree.read(&rel) {
                let c = clean(&src, lang);
                existing_tests.push((rel, String::from_utf8_lossy(&c).to_string()));
            }
        }
    }
    let diff_tests: Vec<&Changed> = changed.iter().filter(|c| c.is_test).collect();
    let diff_test_words: Vec<Words> = diff_tests.iter().map(|t| Words::new(&t.text)).collect();
    let existing_words: Vec<Words> = existing_tests.iter().map(|(_, t)| Words::new(t)).collect();
    let message_words = Words::new(message);
    let docs_words = Words::new(&docs_added);

    let code: Vec<usize> = (0..changed.len())
        .filter(|&i| !changed[i].is_test)
        .collect();
    let names_by_test = |c: &Changed, t: &Words| -> bool {
        let n = &c.sym.name;
        if !t.has(n) {
            return false;
        }
        if GENERIC.contains(&n.as_str()) || n.len() < 4 {
            // Generic method names need their parent type in the same test text.
            return c
                .sym
                .parent
                .as_deref()
                .map(|p| t.has(p.rsplit("::").next().unwrap_or(p)))
                .unwrap_or(false);
        }
        true
    };
    // Names that can count as "used": long enough and not generic.
    let usable: Vec<bool> = code
        .iter()
        .map(|&j| {
            let n = &changed[j].sym.name;
            n.len() >= 4 && !GENERIC.contains(&n.as_str())
        })
        .collect();

    struct Work {
        idx: usize,
        mark: Mark,
        tests: Vec<String>,
        uses: Vec<usize>, // indices into `changed`
        explained: bool,
    }
    let mut marks: Vec<Work> = Vec::new();
    for &i in &code {
        let c = &changed[i];
        let mut tests: Vec<String> = diff_tests
            .iter()
            .zip(&diff_test_words)
            .filter(|(_, w)| names_by_test(c, w))
            .map(|(t, _)| t.sym.handle.clone())
            .take(3)
            .collect();
        if tests.is_empty() {
            tests = existing_tests
                .iter()
                .zip(&existing_words)
                .filter(|(_, w)| names_by_test(c, w))
                .map(|((h, _), _)| h.clone())
                .take(2)
                .collect();
        }
        let explained =
            c.doc_comment || message_words.has(&c.sym.name) || docs_words.has(&c.sym.name);
        let mark = if !tests.is_empty() {
            Mark::Checked
        } else if explained {
            Mark::Assumed
        } else {
            Mark::Unexplained
        };
        let body = Words::new(&c.text);
        let uses: Vec<usize> = code
            .iter()
            .zip(&usable)
            .filter(|(&j, &ok)| ok && j != i && body.has(&changed[j].sym.name))
            .map(|(&j, _)| j)
            .collect();
        marks.push(Work {
            idx: i,
            mark,
            tests,
            uses,
            explained,
        });
    }

    // `reached`: not named by a test, but a checked symbol uses it (transitively), so a test runs it indirectly.
    let mark_of: HashMap<usize, usize> =
        marks.iter().enumerate().map(|(k, m)| (m.idx, k)).collect();
    let mut queue: Vec<usize> = (0..marks.len())
        .filter(|&k| marks[k].mark == Mark::Checked)
        .collect();
    let mut seen: BTreeSet<usize> = queue.iter().copied().collect();
    while let Some(k) = queue.pop() {
        for u in marks[k].uses.clone() {
            if let Some(&ku) = mark_of.get(&u) {
                if seen.insert(ku) {
                    if marks[ku].mark != Mark::Checked {
                        marks[ku].mark = Mark::Reached;
                    }
                    queue.push(ku);
                }
            }
        }
    }

    // Reading order of files: a file comes after the files whose changed symbols it uses (Kahn; ties by path;
    // a cycle is broken at the first path).
    let mut file_of: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (k, m) in marks.iter().enumerate() {
        file_of
            .entry(changed[m.idx].sym.path.clone())
            .or_default()
            .push(k);
    }
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in &marks {
        let f = &changed[m.idx].sym.path;
        for &u in &m.uses {
            let g = &changed[u].sym.path;
            if g != f {
                deps.entry(f.clone()).or_default().insert(g.clone());
            }
        }
    }
    let mut order: Vec<String> = Vec::new();
    let mut left: BTreeSet<String> = file_of.keys().cloned().collect();
    while let Some(first) = left.iter().next().cloned() {
        let ready: Vec<String> = left
            .iter()
            .filter(|f| {
                deps.get(*f)
                    .map(|d| d.iter().all(|g| !left.contains(g)))
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        let pick = if ready.is_empty() { vec![first] } else { ready };
        for f in pick {
            left.remove(&f);
            order.push(f);
        }
    }

    let rank: HashMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(i, f)| (f.as_str(), i))
        .collect();
    let mut symbols: Vec<Marked> = marks
        .iter()
        .map(|m| {
            let c = &changed[m.idx];
            Marked {
                handle: c.sym.handle.clone(),
                path: c.sym.path.clone(),
                name: c.sym.name.clone(),
                kind: c.sym.kind.clone(),
                start: c.sym.start_line,
                end: c.sym.end_line,
                lines: c.changed_lines,
                mark: m.mark,
                tests: m.tests.clone(),
                uses: m
                    .uses
                    .iter()
                    .map(|&u| changed[u].sym.handle.clone())
                    .collect(),
                explained: m.explained,
            }
        })
        .collect();
    symbols.sort_by(|a, b| {
        let ra = rank.get(a.path.as_str()).copied().unwrap_or(usize::MAX);
        let rb = rank.get(b.path.as_str()).copied().unwrap_or(usize::MAX);
        ra.cmp(&rb)
            .then(a.start.cmp(&b.start))
            .then(a.handle.cmp(&b.handle))
    });
    Ok(Outline {
        symbols,
        order,
        other_files,
        tests_changed: diff_tests.len(),
        cut,
    })
}

impl Outline {
    /// Number of symbols with mark `m`.
    pub fn count(&self, m: Mark) -> usize {
        self.symbols.iter().filter(|s| s.mark == m).count()
    }

    /// Changed lines inside symbols with mark `m`.
    pub fn lines_of(&self, m: Mark) -> usize {
        self.symbols
            .iter()
            .filter(|s| s.mark == m)
            .map(|s| s.lines)
            .sum()
    }

    /// The outline as Markdown (the layout of the NTI-53 prototype, reviewed as `NTI-PC-53`). Every name and path
    /// is escaped with [`md`].
    pub fn to_markdown(&self) -> String {
        let mut o = String::new();
        let total_lines: usize = self.symbols.iter().map(|s| s.lines).sum();
        o.push_str("# Explain outline\n\n");
        o.push_str(&format!(
            "Changed code symbols: {} ({} changed lines); tests changed: {}.\n\n",
            self.symbols.len(),
            total_lines,
            self.tests_changed
        ));
        if self.cut > 0 {
            o.push_str(&format!(
                "**Outline cut:** {} files or symbols were not marked (limits: {} code files, {} symbols); they \
                 are listed under Other changed files.\n\n",
                self.cut, MAX_CODE_FILES, MAX_SYMBOLS
            ));
        }
        o.push_str("| Mark | Symbols | Changed lines | Meaning |\n|---|---:|---:|---|\n");
        for (m, meaning) in [
            (Mark::Checked, "a test names it (read the test)"),
            (
                Mark::Reached,
                "no test names it, but a checked symbol uses it (tests run it indirectly)",
            ),
            (
                Mark::Assumed,
                "explained (doc comment, commit message or docs) but no test names it",
            ),
            (Mark::Unexplained, "neither: review these first"),
        ] {
            o.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                m.as_str(),
                self.count(m),
                self.lines_of(m),
                meaning
            ));
        }
        o.push('\n');
        o.push_str("Files are ordered so that a file comes after the changed code it uses.\n\n");
        let name_of: HashMap<&str, &str> = self
            .symbols
            .iter()
            .map(|s| (s.handle.as_str(), s.name.as_str()))
            .collect();
        for f in &self.order {
            o.push_str(&format!("## `{}`\n\n", md(f)));
            o.push_str("| Mark | Kind | Symbol | Lines | Uses | Named by test |\n|---|---|---|---:|---|---|\n");
            for s in self.symbols.iter().filter(|s| &s.path == f) {
                let uses: Vec<String> = s
                    .uses
                    .iter()
                    .take(5)
                    .map(|h| md(name_of.get(h.as_str()).copied().unwrap_or(h)))
                    .collect();
                o.push_str(&format!(
                    "| {} | {} | `{}` (L{}-{}) | {} | {} | {} |\n",
                    s.mark.as_str(),
                    md(&s.kind),
                    md(&s.handle),
                    s.start,
                    s.end,
                    s.lines,
                    uses.join(", "),
                    s.tests.iter().map(|t| md(t)).collect::<Vec<_>>().join(", ")
                ));
            }
            o.push('\n');
        }
        if !self.other_files.is_empty() {
            o.push_str("## Other changed files\n\n| File | Kind | Lines |\n|---|---|---:|\n");
            for f in &self.other_files {
                o.push_str(&format!(
                    "| `{}` | {} | {} |\n",
                    md(&f.path),
                    f.kind,
                    f.lines
                ));
            }
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An in-memory tree for tests.
    struct MemTree(BTreeMap<String, String>);
    impl Tree for MemTree {
        fn read(&self, rel: &str) -> Option<Vec<u8>> {
            self.0.get(rel).map(|s| s.as_bytes().to_vec())
        }
        fn list(&self, rel_dir: &str, limit: usize) -> Vec<String> {
            let pre = format!("{rel_dir}/");
            self.0
                .keys()
                .filter(|k| k.starts_with(&pre) && !k[pre.len()..].contains('/'))
                .take(limit)
                .cloned()
                .collect()
        }
    }

    fn tree(files: &[(&str, &str)]) -> MemTree {
        MemTree(
            files
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
        )
    }

    /// A diff that adds every line of each file (new files).
    fn add_all(files: &[(&str, &str)]) -> String {
        let mut d = String::new();
        for (p, t) in files {
            let n = t.lines().count();
            d.push_str(&format!("--- /dev/null\n+++ b/{p}\n@@ -0,0 +1,{n} @@\n"));
            for l in t.lines() {
                d.push_str(&format!("+{l}\n"));
            }
        }
        d
    }

    const LIB: &str = "/// Adds tax.\npub fn add_tax(x: u32) -> u32 {\n    round_cents(x) + 1\n}\n\npub fn round_cents(x: u32) -> u32 {\n    x\n}\n\npub fn lonely_helper() -> u32 {\n    7\n}\n\npub fn documented_alone() -> u32 {\n    8\n}\n";
    const TEST: &str = "#[test]\nfn adds_tax() {\n    assert_eq!(shop::add_tax(1), 2);\n}\n";

    #[test]
    fn marks_checked_reached_assumed_unexplained() {
        let files = [
            ("crates/shop/src/lib.rs", LIB),
            ("crates/shop/tests/tax.rs", TEST),
        ];
        let o = explain(
            &add_all(&files),
            &tree(&files),
            "documented_alone explains itself",
        )
        .unwrap();
        let mark = |n: &str| o.symbols.iter().find(|s| s.name == n).map(|s| s.mark);
        assert_eq!(mark("add_tax"), Some(Mark::Checked));
        assert_eq!(mark("round_cents"), Some(Mark::Reached));
        assert_eq!(mark("documented_alone"), Some(Mark::Assumed));
        assert_eq!(mark("lonely_helper"), Some(Mark::Unexplained));
        assert_eq!(o.tests_changed, 1);
        let md = o.to_markdown();
        assert!(md.contains("| checked | 1 |"), "{md}");
        assert!(md.contains("| unexplained | 1 |"), "{md}");
    }

    #[test]
    fn existing_tests_of_the_crate_count_as_checks() {
        // Only the library changes; the test file already exists at the new side.
        let lib = [("crates/shop/src/lib.rs", LIB)];
        let all = [
            ("crates/shop/src/lib.rs", LIB),
            ("crates/shop/tests/tax.rs", TEST),
        ];
        let o = explain(&add_all(&lib), &tree(&all), "").unwrap();
        let s = o.symbols.iter().find(|s| s.name == "add_tax").unwrap();
        assert_eq!(s.mark, Mark::Checked);
        assert_eq!(s.tests, vec!["crates/shop/tests/tax.rs".to_string()]);
    }

    #[test]
    fn callees_come_first_in_reading_order() {
        let a = "pub fn caller_one() -> u32 {\n    callee_two()\n}\n";
        let b = "pub fn callee_two() -> u32 {\n    2\n}\n";
        let files = [("a/src/a.rs", a), ("b/src/b.rs", b)];
        let o = explain(&add_all(&files), &tree(&files), "").unwrap();
        assert_eq!(
            o.order,
            vec!["b/src/b.rs".to_string(), "a/src/a.rs".to_string()]
        );
        assert_eq!(o.symbols[0].name, "callee_two");
    }

    #[test]
    fn crafted_paths_are_listed_never_read() {
        let d = "--- /dev/null\n+++ b/../../etc/passwd.rs\n@@ -0,0 +1 @@\n+fn x() {}\n--- /dev/null\n+++ /abs/x.rs\n@@ -0,0 +1 @@\n+fn y() {}\n";
        struct Panics;
        impl Tree for Panics {
            fn read(&self, rel: &str) -> Option<Vec<u8>> {
                panic!("read asked for {rel}");
            }
            fn list(&self, _: &str, _: usize) -> Vec<String> {
                Vec::new()
            }
        }
        let o = explain(d, &Panics, "").unwrap();
        assert!(o.symbols.is_empty());
        assert_eq!(
            o.other_files
                .iter()
                .filter(|f| f.kind == "refused path")
                .count(),
            2
        );
    }

    #[test]
    fn names_cannot_break_the_markdown_table() {
        let o = Outline {
            other_files: vec![OtherFile {
                path: "x|y`z\nw.txt".into(),
                kind: "other",
                lines: 1,
            }],
            ..Default::default()
        };
        let m = o.to_markdown();
        assert!(m.contains("`x\\|y'z w.txt`"), "{m}");
    }

    #[test]
    fn generic_names_need_their_type_in_the_test() {
        let lib = "pub struct Cart;\nimpl Cart {\n    pub fn new() -> Self {\n        Cart\n    }\n}\npub struct Other;\nimpl Other {\n    pub fn new() -> Self {\n        Other\n    }\n}\n";
        let test = "#[test]\nfn makes() {\n    let _ = Cart::new();\n}\n";
        let files = [("k/src/lib.rs", lib), ("k/tests/t.rs", test)];
        let o = explain(&add_all(&files), &tree(&files), "").unwrap();
        let marks: Vec<(Option<String>, Mark)> = o
            .symbols
            .iter()
            .filter(|s| s.name == "new")
            .map(|s| (s.handle.split("::").next().map(String::from), s.mark))
            .collect();
        assert!(
            marks
                .iter()
                .any(|(h, m)| h.as_deref().unwrap_or("").ends_with("Cart") && *m == Mark::Checked),
            "{marks:?}"
        );
        assert!(
            marks
                .iter()
                .any(|(h, m)| h.as_deref().unwrap_or("").ends_with("Other") && *m != Mark::Checked),
            "{marks:?}"
        );
    }

    #[test]
    fn deleted_and_docs_files_are_listed() {
        let d = "--- a/old.rs\n+++ /dev/null\n@@ -1 +0,0 @@\n-fn gone() {}\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-x\n+lonely_helper is explained here\n";
        let o = explain(d, &tree(&[]), "").unwrap();
        assert_eq!(
            o.other_files[0],
            OtherFile {
                path: "old.rs".into(),
                kind: "deleted",
                lines: 0
            }
        );
        assert_eq!(o.other_files[1].kind, "docs");
    }

    #[test]
    fn same_outline_on_every_run() {
        let files = [
            ("crates/shop/src/lib.rs", LIB),
            ("crates/shop/tests/tax.rs", TEST),
        ];
        let a = explain(&add_all(&files), &tree(&files), "")
            .unwrap()
            .to_markdown();
        for _ in 0..5 {
            assert_eq!(
                explain(&add_all(&files), &tree(&files), "")
                    .unwrap()
                    .to_markdown(),
                a
            );
        }
    }

    #[test]
    fn the_diff_size_is_capped() {
        let big = "x".repeat(MAX_DIFF + 1);
        assert!(explain(&big, &tree(&[]), "").is_err());
    }

    #[test]
    fn identifier_sets_agree_with_the_substring_scan() {
        let text = "let a_b = foo(bar_baz) + $q + x1;";
        let w = Words::new(text);
        for n in [
            "a_b", "foo", "bar_baz", "bar", "baz", "x1", "x", "$q", "q", "oo",
        ] {
            assert_eq!(w.has(n), has_word(text, n), "{n}");
        }
    }

    #[test]
    fn dir_tree_never_follows_links() {
        let d = std::env::temp_dir().join(format!("nti108-dirtree-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("src")).unwrap();
        fs::write(d.join("src/a.rs"), "fn a() {}\n").unwrap();
        let t = DirTree::new(&d);
        assert!(t.read("src/a.rs").is_some());
        assert!(t.read("../x").is_none());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", d.join("src/link.rs")).unwrap();
            assert!(t.read("src/link.rs").is_none());
            assert_eq!(t.list("src", 10), vec!["src/a.rs".to_string()]);
        }
        let _ = fs::remove_dir_all(&d);
    }
}
