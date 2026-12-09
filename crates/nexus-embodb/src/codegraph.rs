//! File: crates/nexus-embodb/src/codegraph.rs
//!
//! Purpose: EMB-3 code graph workspace (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.3). Programming
//! without driving an editor and without re-reading whole files: a project root is indexed into files,
//! symbols (functions, types, classes, methods, modules) and references; an agent outlines a file, finds a
//! symbol, reads just that symbol, finds where its name is used, and replaces just that symbol with a SHA-256
//! precondition, an atomic write and an undo journal.
//!
//! Languages: Rust (`.rs`), Python (`.py`), JavaScript/TypeScript (`.js .jsx .mjs .cjs .ts .tsx`), Go (`.go`).
//! Scanners are hand-written: strings and comments are blanked first (same byte offsets), then declarations
//! are found per line and their extent by brace matching (Rust, JS/TS, Go) or indentation (Python). No regex
//! backtracking (CWE-1333) and no new parser dependency. Spans start at the declaration line; doc comments
//! and attributes above it are not part of the span. A symbol handle is `path:Parent::name` (plus `#n` for
//! duplicates), stable across re-indexing as long as the code keeps its names.
//!
//! Inputs and trust boundaries: the root folder is chosen by the owner; handles, paths and replacement text
//! come from an agent or a model (untrusted). File contents are data; nothing here runs code.
//!
//! Security controls:
//! - Root confinement (CWE-22, CWE-59): relative paths only, no `..`, canonical path must stay under the
//!   canonical root, symlinks are never followed while indexing, edits only touch indexed regular files.
//! - Optimistic concurrency (CWE-367): a replace needs the SHA-256 of the symbol text the agent read; the file
//!   hash is re-checked just before writing; undo only restores when the file is exactly what the edit wrote.
//! - Atomic writes: new content goes to a temp file in the same folder (created exclusively, then fsync) and is
//!   renamed over the original, so a crash never leaves half a file.
//! - Bounds (CWE-400, CWE-770): file <= 2 MiB, files <= 50,000, depth <= 32, replacement <= 1 MiB, undo journal
//!   <= 64 MiB (oldest dropped), refs <= 200,000 rows.
//! - Every SQL value bound (CWE-89).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, random_token, sha256_hex, sq, EmbError};

/// `meta.kind` of a code graph file.
pub const KIND: &str = "nexus-embodb-codegraph-v1";
/// Largest source file indexed or edited.
pub const MAX_FILE_BYTES: usize = 2 << 20;
/// Most files indexed.
pub const MAX_FILES: usize = 50_000;
/// Largest replacement text.
pub const MAX_REPLACEMENT_BYTES: usize = 1 << 20;
/// Undo journal budget.
pub const MAX_JOURNAL_BYTES: i64 = 64 << 20;
/// Most reference rows kept.
pub const MAX_REFS: i64 = 200_000;
const MAX_DEPTH: usize = 32;
const SKIP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    "venv",
    "vendor",
];

const SCHEMA: &str = "
CREATE TABLE files(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, lang TEXT NOT NULL);
CREATE TABLE symbols(handle TEXT PRIMARY KEY, path TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
  parent TEXT, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, start_byte INTEGER NOT NULL,
  end_byte INTEGER NOT NULL, sha256 TEXT NOT NULL);
CREATE INDEX symbols_name ON symbols(name);
CREATE INDEX symbols_path ON symbols(path, start_byte);
CREATE TABLE refs(name TEXT NOT NULL, path TEXT NOT NULL, line INTEGER NOT NULL, PRIMARY KEY(name, path, line));
CREATE TABLE edits(id INTEGER PRIMARY KEY, path TEXT NOT NULL, before BLOB NOT NULL, before_sha TEXT NOT NULL,
  after_sha TEXT NOT NULL, handle TEXT NOT NULL, at_ms INTEGER NOT NULL, undone INTEGER NOT NULL DEFAULT 0);
";

/// Source language of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Rust,
    Python,
    Js,
    Go,
}

impl Lang {
    /// Language from a file name, or None for files that are not indexed.
    pub fn from_path(p: &str) -> Option<Lang> {
        let ext = p.rsplit_once('.')?.1;
        Some(match ext {
            "rs" => Lang::Rust,
            "py" => Lang::Python,
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => Lang::Js,
            "go" => Lang::Go,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Lang::Rust => "rust",
            Lang::Python => "python",
            Lang::Js => "js",
            Lang::Go => "go",
        }
    }
}

/// A symbol found by a scanner.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Symbol {
    /// Stable handle `path:Parent::name` (`#n` suffix for duplicates).
    pub handle: String,
    pub path: String,
    pub name: String,
    /// `fn`, `method`, `struct`, `enum`, `trait`, `impl`, `mod`, `type`, `const`, `static`, `macro`,
    /// `class`, `function`, `interface`, `def`.
    pub kind: String,
    pub parent: Option<String>,
    /// 1-based first and last line.
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    /// SHA-256 of the symbol text: the precondition for [`CodeGraph::replace`].
    pub sha256: String,
}

/// Text of one symbol, as read now from disk.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SymbolText {
    pub symbol: Symbol,
    pub text: String,
}

/// Result of an edit.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EditResult {
    pub edit: i64,
    pub path: String,
    /// The symbol at the edited place after re-indexing, if it still has a name the scanner knows.
    pub symbol: Option<Symbol>,
}

/// Index counts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct IndexStats {
    pub files: i64,
    pub symbols: i64,
    pub refs: i64,
    pub skipped: i64,
}

/// Bytes an agent reads: symbol-level vs whole-file (EMB-3 measurement).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BenchReport {
    pub files: i64,
    pub symbols: i64,
    /// Sum over symbols of the whole file's size (an agent that re-reads the file to see each symbol).
    pub whole_file_bytes: u64,
    /// Sum over symbols of the symbol's own size.
    pub symbol_bytes: u64,
    /// Median over symbols of file size / symbol size.
    pub median_ratio: f64,
    /// whole_file_bytes / symbol_bytes.
    pub total_ratio: f64,
    /// Mean outline size per file (JSON of names/kinds/lines) vs mean file size.
    pub mean_outline_bytes: f64,
    pub mean_file_bytes: f64,
}

/// The code graph over one root folder.
pub struct CodeGraph {
    con: Connection,
    root: PathBuf,
}

// ---------------------------------------------------------------------------------------------------------
// Cleaning: blank strings and comments, keeping byte offsets and newlines.
// ---------------------------------------------------------------------------------------------------------

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn blank(out: &mut [u8], from: usize, to: usize) {
    for b in out.iter_mut().take(to).skip(from) {
        if *b != b'\n' {
            *b = b' ';
        }
    }
}

/// Skips a quoted string starting at `i` (the quote) with backslash escapes; returns the index after it.
fn skip_quoted(s: &[u8], i: usize, q: u8, stop_at_newline: bool) -> usize {
    let mut j = i + 1;
    while j < s.len() {
        match s[j] {
            b'\\' => j += 2,
            b'\n' if stop_at_newline => return j,
            c if c == q => return j + 1,
            _ => j += 1,
        }
    }
    s.len()
}

/// Returns a copy of `src` with strings and comments replaced by spaces (newlines kept).
pub fn clean(src: &[u8], lang: Lang) -> Vec<u8> {
    let mut out = src.to_vec();
    let s = src;
    let n = s.len();
    let mut i = 0;
    while i < n {
        let c = s[i];
        let next = if i + 1 < n { s[i + 1] } else { 0 };
        if lang == Lang::Python {
            if c == b'#' {
                let e = s[i..].iter().position(|&b| b == b'\n').map_or(n, |p| i + p);
                blank(&mut out, i, e);
                i = e;
                continue;
            }
            if c == b'"' || c == b'\'' {
                if i + 2 < n && s[i + 1] == c && s[i + 2] == c {
                    // Triple-quoted string.
                    let mut j = i + 3;
                    while j + 2 < n && !(s[j] == c && s[j + 1] == c && s[j + 2] == c) {
                        j += if s[j] == b'\\' { 2 } else { 1 };
                    }
                    let e = (j + 3).min(n);
                    blank(&mut out, i, e);
                    i = e;
                } else {
                    let e = skip_quoted(s, i, c, true).min(n);
                    blank(&mut out, i, e);
                    i = e;
                }
                continue;
            }
            i += 1;
            continue;
        }
        // C-like languages.
        if c == b'/' && next == b'/' {
            let e = s[i..].iter().position(|&b| b == b'\n').map_or(n, |p| i + p);
            blank(&mut out, i, e);
            i = e;
            continue;
        }
        if c == b'/' && next == b'*' {
            let mut depth = 1;
            let mut j = i + 2;
            while j < n && depth > 0 {
                if lang == Lang::Rust && s[j] == b'/' && j + 1 < n && s[j + 1] == b'*' {
                    depth += 1;
                    j += 2;
                } else if s[j] == b'*' && j + 1 < n && s[j + 1] == b'/' {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j.min(n));
            i = j;
            continue;
        }
        if lang == Lang::Rust
            && c == b'r'
            && (i == 0
                || !ident_byte(s[i - 1])
                || (s[i - 1] == b'b' && (i < 2 || !ident_byte(s[i - 2]))))
        {
            // Raw string r"..." / r#"..."#.
            let mut j = i + 1;
            let mut hashes = 0;
            while j < n && s[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && s[j] == b'"' && (hashes > 0 || next == b'"') {
                let mut k = j + 1;
                'outer: while k < n {
                    if s[k] == b'"' {
                        let mut h = 0;
                        while h < hashes && k + 1 + h < n && s[k + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            k += 1 + hashes;
                            break 'outer;
                        }
                    }
                    k += 1;
                }
                let e = k.min(n);
                blank(&mut out, i, e);
                i = e;
                continue;
            }
        }
        if lang == Lang::Js && c == b'/' && js_regex_allowed(&out, i) {
            // EMB-16 study fix: a regex literal (e.g. /`+/g, /[{]/) is blanked so its quotes, backticks and braces
            // cannot open a string or shift brace matching. A line break before the closing slash means it was a
            // division after all: leave it.
            if let Some(e) = js_regex_end(s, i) {
                blank(&mut out, i, e);
                i = e;
                continue;
            }
        }
        if c == b'"' || (lang == Lang::Js && c == b'\'') {
            // JS quoted strings end at the line (an apostrophe in JSX text must not swallow the file); Rust and Go
            // strings may span lines.
            let e = skip_quoted(s, i, c, lang == Lang::Js).min(n);
            blank(&mut out, i, e);
            i = e;
            continue;
        }
        if c == b'`' && (lang == Lang::Js || lang == Lang::Go) {
            let e = if lang == Lang::Go {
                s[i + 1..]
                    .iter()
                    .position(|&b| b == b'`')
                    .map_or(n, |p| i + 2 + p)
            } else {
                // Template literal with `${ .. }` parts, which may hold strings, regexes and nested templates.
                js_template_end(s, i, 0)
            }
            .min(n);
            blank(&mut out, i, e);
            i = e;
            continue;
        }
        if c == b'\'' && (lang == Lang::Rust || lang == Lang::Go) {
            // Char literal ('a', '\n', '\u{1F600}', multi-byte) vs Rust lifetime ('a).
            let end = if next == b'\\' {
                s[i + 2..n.min(i + 14)]
                    .iter()
                    .position(|&b| b == b'\'')
                    .map(|p| i + 3 + p)
            } else {
                let w = match next {
                    0x00..=0x7f => 1,
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    _ => 4,
                };
                if i + 1 + w < n && s[i + 1 + w] == b'\'' {
                    Some(i + 2 + w)
                } else {
                    None
                }
            };
            if let Some(e) = end {
                blank(&mut out, i, e.min(n));
                i = e;
                continue;
            }
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// Scanning.
// ---------------------------------------------------------------------------------------------------------

/// Splits leading identifier words off a line: returns (word, rest).
fn word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let end = s
        .bytes()
        .position(|b| !(ident_byte(b) || b == b'$'))
        .unwrap_or(s.len());
    if end == 0 {
        None
    } else {
        Some((&s[..end], &s[end..]))
    }
}

fn ident_at_start(s: &str) -> Option<String> {
    let (w, _) = word(s)?;
    if w.as_bytes()[0].is_ascii_digit() {
        None
    } else {
        Some(w.to_string())
    }
}

/// True when a `/` at `i` can start a JS regex literal: the previous significant byte (in already-cleaned text) is an
/// operator or opening bracket, or a keyword after which an expression starts. `<` and `>` are left out so JSX
/// closing tags (`</div>`) are never read as regexes; `)` and `]` mean division.
fn js_regex_allowed(cleaned: &[u8], i: usize) -> bool {
    let mut k = i;
    while k > 0 && cleaned[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    if k == 0 {
        return true;
    }
    let p = cleaned[k - 1];
    if b"(,=:[!&|?{};+-*%~^".contains(&p) {
        return true;
    }
    if ident_byte(p) {
        let mut st = k - 1;
        while st > 0 && ident_byte(cleaned[st - 1]) {
            st -= 1;
        }
        return matches!(
            &cleaned[st..k],
            b"return"
                | b"typeof"
                | b"case"
                | b"do"
                | b"else"
                | b"in"
                | b"of"
                | b"void"
                | b"yield"
                | b"await"
                | b"throw"
                | b"delete"
                | b"new"
        );
    }
    false
}

/// True when `a` (a value's text, trimmed) starts with an arrow function head.
fn js_arrow_head(a: &str) -> bool {
    let b = a.as_bytes();
    let mut i = 0;
    // Optional generic parameters `<T, U>`.
    if b.first() == Some(&b'<') {
        let mut d = 0i32;
        while i < b.len() {
            match b[i] {
                b'<' => d += 1,
                b'>' => {
                    d -= 1;
                    if d == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    let rest = a[i.min(a.len())..].trim_start();
    if let Some(r) = rest.strip_prefix('(') {
        // Matching `)` of the parameter list, then `=>` or a return type `: T =>`.
        let mut d = 1i32;
        for (k, ch) in r.char_indices() {
            match ch {
                '(' => d += 1,
                ')' => {
                    d -= 1;
                    if d == 0 {
                        let after = r[k + 1..].trim_start();
                        return after.starts_with("=>")
                            || (after.starts_with(':') && after.contains("=>"));
                    }
                }
                _ => {}
            }
        }
        // Parameter list continues on the next line: count it (the common multi-line arrow).
        return true;
    }
    // Single parameter without parentheses: `x => ...`.
    let id_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .unwrap_or(rest.len());
    id_end > 0 && rest[id_end..].trim_start().starts_with("=>")
}

/// Deepest template / `${}` nesting followed; deeper input is blanked to the end (bounded recursion, CWE-674).
const MAX_JS_NESTING: usize = 32;

/// End (exclusive) of the JS template literal whose backtick is at `i`.
fn js_template_end(s: &[u8], i: usize, depth: usize) -> usize {
    let n = s.len();
    if depth > MAX_JS_NESTING {
        return n;
    }
    let mut j = i + 1;
    while j < n {
        match s[j] {
            b'\\' => j += 2,
            b'`' => return j + 1,
            b'$' if j + 1 < n && s[j + 1] == b'{' => j = js_expr_end(s, j + 2, depth + 1),
            _ => j += 1,
        }
    }
    n
}

/// End (exclusive, after the closing `}`) of a `${ .. }` expression that starts at `j`.
fn js_expr_end(s: &[u8], mut j: usize, depth: usize) -> usize {
    let n = s.len();
    let mut braces = 1usize;
    while j < n {
        match s[j] {
            b'`' => j = js_template_end(s, j, depth),
            q @ (b'"' | b'\'') => j = skip_quoted(s, j, q, true),
            b'/' if j + 1 < n && s[j + 1] == b'/' => {
                j = s[j..].iter().position(|&b| b == b'\n').map_or(n, |p| j + p)
            }
            b'/' if js_regex_allowed(s, j) => j = js_regex_end(s, j).unwrap_or(j + 1),
            b'{' => {
                braces += 1;
                j += 1
            }
            b'}' => {
                braces -= 1;
                j += 1;
                if braces == 0 {
                    return j;
                }
            }
            _ => j += 1,
        }
    }
    n
}

/// End (exclusive) of a JS regex literal starting at `i`, flags included; `None` if a line ends first.
fn js_regex_end(s: &[u8], i: usize) -> Option<usize> {
    let n = s.len();
    let mut j = i + 1;
    let mut in_class = false;
    while j < n {
        match s[j] {
            b'\\' => j += 2,
            b'\n' | b'\r' => return None,
            b'[' => {
                in_class = true;
                j += 1
            }
            b']' => {
                in_class = false;
                j += 1
            }
            b'/' if !in_class => {
                if j == i + 1 {
                    return None;
                }
                j += 1;
                while j < n && s[j].is_ascii_alphabetic() {
                    j += 1;
                }
                return Some(j);
            }
            _ => j += 1,
        }
    }
    None
}

/// Rust: (kind, name) for a declaration line.
fn rust_decl(line: &str) -> Option<(String, String)> {
    let mut rest = line.trim_start();
    loop {
        let (w, r) = word(rest)?;
        match w {
            "pub" => {
                rest = r.trim_start();
                if rest.starts_with('(') {
                    let close = rest.find(')')?;
                    rest = &rest[close + 1..];
                }
            }
            "async" | "unsafe" | "default" | "extern" => rest = r,
            "const"
                if word(r)
                    .is_some_and(|(w2, _)| matches!(w2, "fn" | "unsafe" | "async" | "extern")) =>
            {
                rest = r
            }
            "fn" | "struct" | "enum" | "trait" | "mod" | "type" | "const" | "static" | "union" => {
                let name = ident_at_start(r)?;
                return Some((w.to_string(), name));
            }
            "macro_rules" => {
                let r = r.trim_start().strip_prefix('!')?;
                return Some(("macro".into(), ident_at_start(r)?));
            }
            "impl" => {
                // `impl<T> Trait for Type<T> {` -> name "Type"; `impl Type {` -> "Type".
                let mut r = r.trim_start();
                if r.starts_with('<') {
                    let mut d = 0i32;
                    let mut cut = r.len();
                    for (k, ch) in r.char_indices() {
                        match ch {
                            '<' => d += 1,
                            '>' => {
                                d -= 1;
                                if d == 0 {
                                    cut = k + 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    r = &r[cut..];
                }
                let head = r.split(['{', ';']).next().unwrap_or("");
                let head = head.split(" where ").next().unwrap_or(head);
                let ty = head.rsplit(" for ").next().unwrap_or(head).trim();
                let ty = ty.split('<').next().unwrap_or(ty);
                let ty = ty
                    .rsplit("::")
                    .next()
                    .unwrap_or(ty)
                    .trim()
                    .trim_start_matches('&')
                    .trim_start_matches("mut ")
                    .trim();
                let name = ident_at_start(ty)?;
                return Some(("impl".into(), name));
            }
            _ => return None,
        }
    }
}

const JS_NOT_METHODS: &[&str] = &[
    "if", "for", "while", "switch", "catch", "return", "function", "with", "else", "do", "new",
    "typeof", "await",
];

/// JS/TS: (kind, name) for a declaration line; `in_class` enables method detection.
fn js_decl(line: &str, in_class: bool) -> Option<(String, String)> {
    let mut rest = line.trim_start();
    let mut saw_mod = false;
    loop {
        let (w, r) = word(rest)?;
        match w {
            "export" | "default" | "async" | "declare" | "abstract" | "static" | "public"
            | "private" | "protected" | "readonly" | "get" | "set" | "override"
                if word(r).is_some() || r.trim_start().starts_with('*') =>
            {
                saw_mod = true;
                rest = r;
            }
            "function" => {
                let r = r.trim_start().trim_start_matches('*');
                return Some(("function".into(), ident_at_start(r)?));
            }
            "class" | "interface" | "enum" => {
                return Some((
                    if w == "enum" { "enum" } else { w }.into(),
                    ident_at_start(r)?,
                ))
            }
            "type" => {
                let name = ident_at_start(r)?;
                return if word(r).is_some_and(|(_, r2)| {
                    r2.trim_start().starts_with('=') || r2.trim_start().starts_with('<')
                }) {
                    Some(("type".into(), name))
                } else {
                    None
                };
            }
            "const" | "let" | "var" => {
                let name = ident_at_start(r)?;
                let after = word(r)?.1;
                let after = after.trim_start();
                let after = if let Some(a) = after.strip_prefix(':') {
                    a.split('=').skip(1).collect::<Vec<_>>().join("=")
                } else {
                    after.strip_prefix('=')?.to_string()
                };
                let a = after.trim_start();
                // EMB-16 study fix: only a value that IS a function counts (`function`, `async`, or an arrow head
                // `x =>` / `(..) =>` / `<T>(..): R =>`), not any value that merely contains an arrow somewhere
                // (`lazy(() => ..)`, `Math.max(.., (m) => ..)`).
                let is_fn = a.starts_with("function") || a.starts_with("async") || js_arrow_head(a);
                return if is_fn {
                    Some(("function".into(), name))
                } else {
                    None
                };
            }
            _ => {
                // Method: `name(args) {` inside a class body.
                // EMB-16 study fix: class methods with a one-line body (`pause() { .. }`) count too; the head test is
                // shared with object-literal shorthand below.
                if in_class && !JS_NOT_METHODS.contains(&w) && js_shorthand_method(r) {
                    return Some(("method".into(), w.to_string()));
                }
                // EMB-16 study fix: object-literal method shorthand (`async start(id) {`, `stop(): void {`) outside a
                // class. Calls that open a block on the same line (`describe("x", () => {`, `useEffect(() => {`)
                // look alike, so the parameter list must close on this line and be followed only by an optional
                // return type and `{`; an arrow anywhere after the name rules it out.
                if !in_class && !JS_NOT_METHODS.contains(&w) && js_shorthand_method(r) {
                    return Some(("method".into(), w.to_string()));
                }
                let _ = saw_mod;
                return None;
            }
        }
    }
}

/// True when `r` (the text after a name) is a method head: `(params)` closed on this line (generic `<T>(..)` allowed),
/// then an optional `: ReturnType`, then a body that is either `{` at the end of the line or a whole one-line
/// `{ .. }`. An arrow in the parameters or return type rules it out (`describe("x", () => {` is a call).
fn js_shorthand_method(r: &str) -> bool {
    let t = r.trim();
    let t = if t.starts_with('<') {
        match t.find('(') {
            Some(i) => &t[i..],
            None => return false,
        }
    } else {
        t
    };
    if !t.starts_with('(') {
        return false;
    }
    let mut depth = 0usize;
    for (i, ch) in t.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    if t[..i].contains("=>") {
                        return false;
                    }
                    let tail = t[i + 1..].trim_start();
                    if tail.starts_with('{') {
                        // `{` alone (multi-line body) or a one-line body `{ .. }`.
                        return tail == "{" || tail.ends_with('}');
                    }
                    // `: ReturnType {` / `: ReturnType { .. }`; the type part may not hold an arrow.
                    let Some(ty) = tail.strip_prefix(':') else {
                        return false;
                    };
                    if tail.ends_with('{') {
                        return !ty.contains("=>");
                    }
                    return tail.ends_with('}')
                        && ty.find('{').is_some_and(|b| !ty[..b].contains("=>"));
                }
            }
            _ => {}
        }
    }
    false
}

/// Go: (kind, name, receiver type) for a declaration line.
fn go_decl(line: &str) -> Option<(String, String, Option<String>)> {
    if !line.starts_with("func") && !line.starts_with("type") {
        return None;
    }
    let (w, r) = word(line)?;
    match w {
        "func" => {
            let r = r.trim_start();
            if let Some(rr) = r.strip_prefix('(') {
                let close = rr.find(')')?;
                let recv = &rr[..close];
                let ty = recv.split_whitespace().last()?.trim_start_matches('*');
                let ty = ty.split('[').next().unwrap_or(ty).to_string();
                Some(("method".into(), ident_at_start(&rr[close + 1..])?, Some(ty)))
            } else {
                Some(("func".into(), ident_at_start(r)?, None))
            }
        }
        "type" => Some(("type".into(), ident_at_start(r)?, None)),
        _ => None,
    }
}

/// Python: (kind, name, indent) for a declaration line.
fn py_decl(line: &str) -> Option<(String, String, usize)> {
    let indent = line.len() - line.trim_start().len();
    let (w, r) = word(line)?;
    let (w, r) = if w == "async" { word(r)? } else { (w, r) };
    match w {
        "def" | "class" => Some((w.into(), ident_at_start(r)?, indent)),
        _ => None,
    }
}

/// From `start` in cleaned text, finds the end of a brace-delimited item: the first `{` or `;` at
/// paren/bracket depth 0 (Go: also a newline at depth 0), then the matching `}`.
fn brace_end(c: &[u8], start: usize, lang: Lang) -> usize {
    let n = c.len();
    let mut d = 0i32;
    let mut i = start;
    while i < n {
        match c[i] {
            b'(' | b'[' => d += 1,
            b')' | b']' => d -= 1,
            b';' if d <= 0 => return i + 1,
            b'\n' if d <= 0 && lang == Lang::Go => return i,
            b'{' if d <= 0 => {
                let mut b = 0i32;
                let mut j = i;
                while j < n {
                    match c[j] {
                        b'{' => b += 1,
                        b'}' => {
                            b -= 1;
                            if b == 0 {
                                return j + 1;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                return n;
            }
            _ => {}
        }
        i += 1;
    }
    n
}

/// Python: end of a def/class starting at `start` with `indent`.
fn py_end(c: &[u8], start: usize, indent: usize) -> usize {
    let n = c.len();
    // Find end of header: first ':' at depth 0, then the end of that line.
    let mut d = 0i32;
    let mut i = start;
    while i < n {
        match c[i] {
            b'(' | b'[' | b'{' => d += 1,
            b')' | b']' | b'}' => d -= 1,
            b':' if d <= 0 => break,
            _ => {}
        }
        i += 1;
    }
    let mut line_start = match c[i.min(n)..].iter().position(|&b| b == b'\n') {
        Some(p) => i + p + 1,
        None => return n,
    };
    let mut last_code_end = line_start - 1;
    while line_start < n {
        let le = c[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(n, |p| line_start + p);
        let line = &c[line_start..le];
        let ws = line
            .iter()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count();
        if ws < line.len() && line[ws] != b'\r' {
            if ws <= indent {
                break;
            }
            last_code_end = le;
        }
        line_start = le + 1;
    }
    last_code_end.min(n)
}

fn line_of(starts: &[usize], byte: usize) -> usize {
    match starts.binary_search(&byte) {
        Ok(i) => i + 1,
        Err(i) => i,
    }
}

/// Scans one file. `path` is the stored relative path.
pub fn scan(path: &str, src: &[u8], lang: Lang) -> Vec<Symbol> {
    let c = clean(src, lang);
    let mut starts = vec![0usize];
    for (i, &b) in c.iter().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    let mut found: Vec<(usize, usize, String, String, Option<String>)> = Vec::new();
    for (li, &ls) in starts.iter().enumerate() {
        let le = starts.get(li + 1).map_or(c.len(), |&e| e - 1);
        let line = String::from_utf8_lossy(&c[ls..le]);
        // Innermost enclosing symbol (for parent and class detection).
        let enclosing = found.iter().rev().find(|f| f.0 < ls && f.1 > ls);
        match lang {
            Lang::Rust => {
                if let Some((kind, name)) = rust_decl(&line) {
                    let end = brace_end(&c, ls, lang);
                    let parent = enclosing.map(|f| f.3.clone());
                    let kind = if kind == "fn"
                        && enclosing.is_some_and(|f| f.2 == "impl" || f.2 == "trait")
                    {
                        "method".to_string()
                    } else {
                        kind
                    };
                    found.push((ls, end, kind, name, parent));
                }
            }
            Lang::Js => {
                let in_class = enclosing.is_some_and(|f| f.2 == "class");
                if let Some((kind, name)) = js_decl(&line, in_class) {
                    let end = brace_end(&c, ls, lang);
                    found.push((ls, end, kind, name, enclosing.map(|f| f.3.clone())));
                }
            }
            Lang::Go => {
                if let Some((kind, name, recv)) = go_decl(&line) {
                    let end = brace_end(&c, ls, lang);
                    found.push((ls, end, kind, name, recv));
                }
            }
            Lang::Python => {
                if let Some((kind, name, indent)) = py_decl(&line) {
                    let end = py_end(&c, ls, indent);
                    let parent = enclosing.map(|f| f.3.clone());
                    let kind = if kind == "def" && enclosing.is_some_and(|f| f.2 == "class") {
                        "method".to_string()
                    } else {
                        kind
                    };
                    found.push((ls, end, kind, name, parent));
                }
            }
        }
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    found
        .into_iter()
        .filter(|f| f.1 > f.0 && f.1 <= src.len())
        .map(|(sb, eb, kind, name, parent)| {
            let qual = match &parent {
                Some(p) => format!("{p}::{name}"),
                None => name.clone(),
            };
            let k = seen.entry(qual.clone()).or_insert(0);
            *k += 1;
            let handle = if *k == 1 {
                format!("{path}:{qual}")
            } else {
                format!("{path}:{qual}#{k}")
            };
            Symbol {
                handle,
                path: path.to_string(),
                name,
                kind,
                parent,
                start_line: line_of(&starts, sb),
                end_line: line_of(&starts, eb.saturating_sub(1).max(sb)),
                start_byte: sb,
                end_byte: eb,
                sha256: sha256_hex(&src[sb..eb]),
            }
        })
        .collect()
}

/// Identifiers in cleaned code with their 1-based lines.
fn idents(c: &[u8]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while i < c.len() {
        let b = c[i];
        if b == b'\n' {
            line += 1;
            i += 1;
        } else if (b.is_ascii_alphabetic() || b == b'_') && (i == 0 || !ident_byte(c[i - 1])) {
            let s = i;
            while i < c.len() && ident_byte(c[i]) {
                i += 1;
            }
            out.push((String::from_utf8_lossy(&c[s..i]).into_owned(), line));
        } else {
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// The workspace.
// ---------------------------------------------------------------------------------------------------------

/// Writes a model-supplied path or handle with `/` separators. Agents on Windows often send `src\lib.rs`; the index
/// always stores `/` (PC check EMB-PC-3, 2026-12-09). `safe_rel` still refuses `..`, roots and drive prefixes after this.
pub fn norm_sep(rel: &str) -> String {
    rel.replace('\\', "/")
}

/// Checks a model-supplied relative path: no absolute path, no `..`, no drive or UNC prefix, no empty or odd
/// components. Backslashes are read as `/` first (see [`norm_sep`]).
///
/// Security: first half of root confinement (CWE-22); the canonical check in `resolve` is the second. The `:`
/// refusal keeps `C:/x` (a relative-looking path on Unix, a drive on Windows) and NTFS streams (`a.rs:x`) out.
pub fn safe_rel(rel: &str) -> Result<PathBuf, EmbError> {
    let rel = norm_sep(rel);
    if rel.is_empty() || rel.len() > 1024 || rel.contains('\0') || rel.contains(':') {
        return Err(EmbError("bad_path"));
    }
    let p = Path::new(&rel);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(x) => out.push(x),
            _ => return Err(EmbError("bad_path")),
        }
    }
    Ok(out)
}

impl CodeGraph {
    /// Opens a code graph for `root`, keeping the index in `db` (a file) or in memory (`None`).
    ///
    /// Errors: `bad_root` when the root is not a directory.
    pub fn open(root: impl AsRef<Path>, db: Option<&Path>) -> Result<Self, EmbError> {
        let root = std::fs::canonicalize(root.as_ref()).map_err(|_| EmbError("bad_root"))?;
        if !root.is_dir() {
            return Err(EmbError("bad_root"));
        }
        let con = match db {
            Some(p) => open_db(p, KIND, SCHEMA)?,
            None => open_memory(KIND, SCHEMA)?,
        };
        Ok(CodeGraph { con, root })
    }

    /// The canonical root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a stored relative path to a regular file under the root.
    ///
    /// Security: canonical path must stay under the canonical root and be a regular file, not a link
    /// (CWE-22, CWE-59).
    fn resolve(&self, rel: &str) -> Result<PathBuf, EmbError> {
        let p = self.root.join(safe_rel(rel)?);
        let m = std::fs::symlink_metadata(&p).map_err(|_| EmbError("unknown_file"))?;
        if !m.file_type().is_file() {
            return Err(EmbError("unknown_file"));
        }
        let canon = std::fs::canonicalize(&p).map_err(|_| EmbError("unknown_file"))?;
        if !canon.starts_with(&self.root) {
            return Err(EmbError("bad_path"));
        }
        Ok(canon)
    }

    /// Lists indexable files under the root (relative, '/'-separated), skipping links and build folders.
    fn walk(&self) -> Result<(Vec<String>, i64), EmbError> {
        let mut out = Vec::new();
        let mut skipped = 0i64;
        let mut stack = vec![(self.root.clone(), String::new(), 0usize)];
        while let Some((dir, rel, depth)) = stack.pop() {
            let mut entries: Vec<_> = match std::fs::read_dir(&dir) {
                Ok(r) => r.filter_map(|e| e.ok()).collect(),
                Err(_) => continue,
            };
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let name = match e.file_name().into_string() {
                    Ok(n) => n,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                // SECURITY: symlink_metadata never follows links; links are skipped (CWE-59).
                let ft = match std::fs::symlink_metadata(e.path()) {
                    Ok(m) => m.file_type(),
                    Err(_) => continue,
                };
                let r = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                if ft.is_dir() {
                    if name.starts_with('.')
                        || SKIP_DIRS.contains(&name.as_str())
                        || depth + 1 > MAX_DEPTH
                    {
                        continue;
                    }
                    stack.push((e.path(), r, depth + 1));
                } else if ft.is_file() && Lang::from_path(&name).is_some() {
                    if out.len() >= MAX_FILES {
                        skipped += 1;
                        continue;
                    }
                    out.push(r);
                }
            }
        }
        out.sort();
        Ok((out, skipped))
    }

    fn read_file(&self, rel: &str) -> Result<Vec<u8>, EmbError> {
        let p = self.resolve(rel)?;
        let m = std::fs::metadata(&p).map_err(|_| EmbError("io"))?;
        if m.len() as usize > MAX_FILE_BYTES {
            return Err(EmbError("file_too_big"));
        }
        std::fs::read(&p).map_err(|_| EmbError("io"))
    }

    fn index_one(
        &self,
        rel: &str,
        src: &[u8],
        names: Option<&HashSet<String>>,
    ) -> Result<usize, EmbError> {
        let lang = Lang::from_path(rel).ok_or(EmbError("unknown_file"))?;
        let tx = self.con.unchecked_transaction().map_err(sq)?;
        tx.execute("DELETE FROM symbols WHERE path=?1", [rel])
            .map_err(sq)?;
        tx.execute("DELETE FROM refs WHERE path=?1", [rel])
            .map_err(sq)?;
        tx.execute(
            "INSERT OR REPLACE INTO files(path, sha256, size, lang) VALUES(?1,?2,?3,?4)",
            params![rel, sha256_hex(src), src.len() as i64, lang.name()],
        )
        .map_err(sq)?;
        let syms = scan(rel, src, lang);
        for s in &syms {
            tx.execute(
                "INSERT OR REPLACE INTO symbols(handle, path, name, kind, parent, start_line, end_line, start_byte, end_byte, sha256)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![s.handle, s.path, s.name, s.kind, s.parent, s.start_line as i64, s.end_line as i64, s.start_byte as i64, s.end_byte as i64, s.sha256],
            )
            .map_err(sq)?;
        }
        if let Some(names) = names {
            let refs_now: i64 = tx
                .query_row("SELECT COUNT(*) FROM refs", [], |r| r.get(0))
                .map_err(sq)?;
            let mut budget = (MAX_REFS - refs_now).max(0);
            let defs: HashSet<(String, usize)> = syms
                .iter()
                .map(|s| (s.name.clone(), s.start_line))
                .collect();
            let c = clean(src, lang);
            for (name, line) in idents(&c) {
                if budget == 0 {
                    break;
                }
                if names.contains(&name) && !defs.contains(&(name.clone(), line)) {
                    let n = tx
                        .execute(
                            "INSERT OR IGNORE INTO refs(name, path, line) VALUES(?1,?2,?3)",
                            params![name, rel, line as i64],
                        )
                        .map_err(sq)?;
                    budget -= n as i64;
                }
            }
        }
        tx.commit().map_err(sq)?;
        Ok(syms.len())
    }

    fn all_names(&self) -> Result<HashSet<String>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT DISTINCT name FROM symbols")
            .map_err(sq)?;
        let v = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(sq)?
            .collect::<Result<HashSet<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// (Re)indexes the whole root. Files that vanished are dropped from the index.
    pub fn index(&self) -> Result<IndexStats, EmbError> {
        let (files, mut skipped) = self.walk()?;
        self.con
            .execute_batch("DELETE FROM symbols; DELETE FROM refs; DELETE FROM files;")
            .map_err(sq)?;
        let mut kept = Vec::new();
        for f in &files {
            match self.read_file(f) {
                Ok(src) => {
                    self.index_one(f, &src, None)?;
                    kept.push((f, src));
                }
                Err(_) => skipped += 1,
            }
        }
        // Second pass: references to any defined name.
        let names = self.all_names()?;
        for (f, src) in &kept {
            self.index_one(f, src, Some(&names))?;
        }
        let mut s = self.stats()?;
        s.skipped = skipped;
        Ok(s)
    }

    /// Index counts.
    pub fn stats(&self) -> Result<IndexStats, EmbError> {
        self.con
            .query_row(
                "SELECT (SELECT COUNT(*) FROM files), (SELECT COUNT(*) FROM symbols), (SELECT COUNT(*) FROM refs)",
                [],
                |r| Ok(IndexStats { files: r.get(0)?, symbols: r.get(1)?, refs: r.get(2)?, skipped: 0 }),
            )
            .map_err(sq)
    }

    fn row_symbol(r: &rusqlite::Row<'_>) -> rusqlite::Result<Symbol> {
        Ok(Symbol {
            handle: r.get(0)?,
            path: r.get(1)?,
            name: r.get(2)?,
            kind: r.get(3)?,
            parent: r.get(4)?,
            start_line: r.get::<_, i64>(5)? as usize,
            end_line: r.get::<_, i64>(6)? as usize,
            start_byte: r.get::<_, i64>(7)? as usize,
            end_byte: r.get::<_, i64>(8)? as usize,
            sha256: r.get(9)?,
        })
    }

    const COLS: &'static str =
        "handle, path, name, kind, parent, start_line, end_line, start_byte, end_byte, sha256";

    /// Symbols of one file in order (the file's outline).
    pub fn outline(&self, rel: &str) -> Result<Vec<Symbol>, EmbError> {
        safe_rel(rel)?;
        let rel = norm_sep(rel);
        let rel = rel.as_str();
        let mut st = self
            .con
            .prepare(&format!(
                "SELECT {} FROM symbols WHERE path=?1 ORDER BY start_byte",
                Self::COLS
            ))
            .map_err(sq)?;
        let v = st
            .query_map([rel], Self::row_symbol)
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        if v.is_empty() {
            // A file that does not exist is an error, not an empty outline (PC check EMB-PC-3).
            self.read_file(rel)?;
        }
        Ok(v)
    }

    /// Symbols named `name` (exact), at most `limit`.
    pub fn find(&self, name: &str, limit: usize) -> Result<Vec<Symbol>, EmbError> {
        if name.is_empty() || name.len() > 256 {
            return Err(EmbError("bad_name"));
        }
        let mut st = self
            .con
            .prepare(&format!(
                "SELECT {} FROM symbols WHERE name=?1 ORDER BY path, start_byte LIMIT ?2",
                Self::COLS
            ))
            .map_err(sq)?;
        let v = st
            .query_map(params![name, limit.min(500) as i64], Self::row_symbol)
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    fn get(&self, handle: &str) -> Result<Option<Symbol>, EmbError> {
        // Symbol names never hold `\\`, so normalising the whole handle only touches its path part.
        let handle = norm_sep(handle);
        let handle = handle.as_str();
        self.con
            .query_row(
                &format!("SELECT {} FROM symbols WHERE handle=?1", Self::COLS),
                [handle],
                Self::row_symbol,
            )
            .optional()
            .map_err(sq)
    }

    /// Re-indexes `rel` if its bytes changed on disk; returns the current bytes.
    fn fresh(&self, rel: &str) -> Result<Vec<u8>, EmbError> {
        let src = self.read_file(rel)?;
        let known: Option<String> = self
            .con
            .query_row("SELECT sha256 FROM files WHERE path=?1", [rel], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sq)?;
        if known.as_deref() != Some(&sha256_hex(&src)) {
            let names = self.all_names()?;
            self.index_one(rel, &src, Some(&names))?;
        }
        Ok(src)
    }

    /// Reads one symbol's current text. The file is re-indexed first if it changed, so the text is never
    /// stale. Errors: `unknown_symbol`, `bad_path`, `io`.
    pub fn read(&self, handle: &str) -> Result<SymbolText, EmbError> {
        let s = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        let src = self.fresh(&s.path)?;
        let s = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        let text = String::from_utf8_lossy(&src[s.start_byte..s.end_byte]).into_owned();
        Ok(SymbolText { symbol: s, text })
    }

    /// Lines where `name` is used (definitions excluded), at most `limit`.
    pub fn refs(&self, name: &str, limit: usize) -> Result<Vec<(String, usize)>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT path, line FROM refs WHERE name=?1 ORDER BY path, line LIMIT ?2")
            .map_err(sq)?;
        let v = st
            .query_map(params![name, limit.min(2000) as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Writes `bytes` to `rel` atomically (temp file in the same folder, fsync, rename), keeping the
    /// original permissions.
    fn atomic_write(&self, rel: &str, bytes: &[u8]) -> Result<(), EmbError> {
        let target = self.resolve(rel)?;
        let dir = target.parent().ok_or(EmbError("bad_path"))?;
        let perms = std::fs::metadata(&target)
            .map_err(|_| EmbError("io"))?
            .permissions();
        let tmp = dir.join(format!(".embodb-{}.tmp", random_token()?));
        let res = (|| -> std::io::Result<()> {
            // SECURITY: create_new refuses an existing file or link at the temp name (CWE-59, CWE-377).
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.set_permissions(perms)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &target)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(EmbError("io"));
        }
        Ok(())
    }

    /// Replaces one symbol's text.
    ///
    /// * `handle` - from `find` / `outline`;
    /// * `expected_sha256` - the `sha256` the agent read; refused with `changed_since` when the symbol
    ///   on disk is different (another agent or the person edited it);
    /// * `new_text` - the full new text of the symbol, 1 B..=1 MiB.
    ///
    /// Errors: `unknown_symbol`, `changed_since`, `bad_text`, `file_too_big`, `io`.
    pub fn replace(
        &self,
        handle: &str,
        expected_sha256: &str,
        new_text: &str,
    ) -> Result<EditResult, EmbError> {
        if new_text.is_empty() || new_text.len() > MAX_REPLACEMENT_BYTES || new_text.contains('\0')
        {
            return Err(EmbError("bad_text"));
        }
        let s0 = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        let src = self.fresh(&s0.path)?;
        let s = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        // SECURITY: optimistic concurrency, never overwrite a change the agent has not seen (CWE-367).
        if sha256_hex(&src[s.start_byte..s.end_byte]) != expected_sha256 {
            return Err(EmbError("changed_since"));
        }
        // Keep the file's line endings: an all-CRLF file stays CRLF, an all-LF file stays LF; a file that already
        // mixes them gets the text as sent (PC check EMB-PC-3: LF text into a CRLF file left it mixed).
        let crlf = src.windows(2).filter(|w| w == b"\r\n").count();
        let lf = src.iter().filter(|&&b| b == b'\n').count();
        let unix = new_text.replace("\r\n", "\n");
        let new_text = if crlf > 0 && crlf == lf {
            unix.replace('\n', "\r\n")
        } else if crlf == 0 && lf > 0 {
            unix
        } else {
            new_text.to_string()
        };
        let mut out = Vec::with_capacity(src.len() + new_text.len());
        out.extend_from_slice(&src[..s.start_byte]);
        out.extend_from_slice(new_text.as_bytes());
        out.extend_from_slice(&src[s.end_byte..]);
        if out.len() > MAX_FILE_BYTES {
            return Err(EmbError("file_too_big"));
        }
        // Re-check the whole file right before writing (narrows the read-to-write window).
        if self.read_file(&s.path)? != src {
            return Err(EmbError("changed_since"));
        }
        self.atomic_write(&s.path, &out)?;
        self.con
            .execute(
                "INSERT INTO edits(path, before, before_sha, after_sha, handle, at_ms) VALUES(?1,?2,?3,?4,?5,?6)",
                params![s.path, src, sha256_hex(&src), sha256_hex(&out), s.handle, now_ms()],
            )
            .map_err(sq)?;
        let edit = self.con.last_insert_rowid();
        self.trim_journal()?;
        let names = self.all_names()?;
        self.index_one(&s.path, &out, Some(&names))?;
        let symbol = self
            .outline(&s.path)?
            .into_iter()
            .find(|x| x.start_byte == s.start_byte);
        Ok(EditResult {
            edit,
            path: s.path,
            symbol,
        })
    }

    /// Drops the oldest journal entries beyond the budget.
    fn trim_journal(&self) -> Result<(), EmbError> {
        loop {
            let total: i64 = self
                .con
                .query_row(
                    "SELECT COALESCE(SUM(length(before)),0) FROM edits",
                    [],
                    |r| r.get(0),
                )
                .map_err(sq)?;
            if total <= MAX_JOURNAL_BYTES {
                return Ok(());
            }
            self.con
                .execute("DELETE FROM edits WHERE id=(SELECT MIN(id) FROM edits)", [])
                .map_err(sq)?;
        }
    }

    /// Undoes edit `id` when the file is still exactly what that edit wrote.
    ///
    /// Errors: `unknown_edit`, `already_undone`, `changed_since`.
    pub fn undo(&self, id: i64) -> Result<String, EmbError> {
        let (path, before, after_sha, undone): (String, Vec<u8>, String, i64) = self
            .con
            .query_row(
                "SELECT path, before, after_sha, undone FROM edits WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("unknown_edit"))?;
        if undone != 0 {
            return Err(EmbError("already_undone"));
        }
        let now = self.read_file(&path)?;
        if sha256_hex(&now) != after_sha {
            return Err(EmbError("changed_since"));
        }
        self.atomic_write(&path, &before)?;
        self.con
            .execute("UPDATE edits SET undone=1 WHERE id=?1", [id])
            .map_err(sq)?;
        let names = self.all_names()?;
        self.index_one(&path, &before, Some(&names))?;
        Ok(path)
    }

    /// EMB-3 measurement: bytes read per symbol vs re-reading the whole file, over the indexed root.
    pub fn bench(&self) -> Result<BenchReport, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT s.end_byte - s.start_byte, f.size FROM symbols s JOIN files f ON f.path = s.path")
            .map_err(sq)?;
        let rows: Vec<(i64, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        let mut ratios: Vec<f64> = rows
            .iter()
            .filter(|r| r.0 > 0)
            .map(|(s, f)| *f as f64 / *s as f64)
            .collect();
        ratios.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median = if ratios.is_empty() {
            0.0
        } else {
            ratios[ratios.len() / 2]
        };
        let whole: u64 = rows.iter().map(|r| r.1 as u64).sum();
        let sym: u64 = rows.iter().map(|r| r.0 as u64).sum();
        let files: Vec<(String, i64)> = {
            let mut st = self
                .con
                .prepare("SELECT path, size FROM files")
                .map_err(sq)?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            v
        };
        let mut outline_total = 0usize;
        for (p, _) in &files {
            let o: Vec<serde_json::Value> = self
                .outline(p)?
                .iter()
                .map(|s| serde_json::json!({"name": s.name, "kind": s.kind, "lines": [s.start_line, s.end_line]}))
                .collect();
            outline_total += serde_json::to_vec(&o).map(|v| v.len()).unwrap_or(0);
        }
        let nf = files.len().max(1) as f64;
        Ok(BenchReport {
            files: files.len() as i64,
            symbols: rows.len() as i64,
            whole_file_bytes: whole,
            symbol_bytes: sym,
            median_ratio: median,
            total_ratio: if sym == 0 {
                0.0
            } else {
                whole as f64 / sym as f64
            },
            mean_outline_bytes: outline_total as f64 / nf,
            mean_file_bytes: files.iter().map(|f| f.1 as f64).sum::<f64>() / nf,
        })
    }
}
