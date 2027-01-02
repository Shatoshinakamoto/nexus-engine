//! File: crates/nexus-codescan/src/lib.rs
//!
//! Purpose: the code scanners of the EMB-3 code graph (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.3),
//! moved out of `nexus-embodb::codegraph` on 2026-12-12 (NTI-74, docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md)
//! so that `nexus pack` (claude-rust core) can shrink code to signatures with the same scanner, without the
//! SQLite store. `nexus-embodb::codegraph` re-exports everything here unchanged.
//!
//! - [`clean`]: blanks strings and comments (same byte offsets, newlines kept).
//! - [`scan`]: finds declarations (functions, methods, types, traits, impls, modules, classes, ...) per line and
//!   their extent by brace matching (Rust, JS/TS, Go) or indentation (Python).
//! - [`signature_spans`] (NTI-74): for each symbol, the byte range of its declaration header (from the start
//!   of the declaration line to the body's opening brace, a `;`, or Python's `:`), multi-line headers included.
//!
//! - [`explain`] (NTI-108): the explain outline of a diff (checked / reached / assumed / unexplained marks per
//!   changed symbol, callees first), used by `nexus explain`. Its `DirTree` is the only file reading in this
//!   crate: inside one folder, links not followed, each file capped.
//!
//! Inputs and trust boundaries: source bytes (untrusted data); nothing here runs or writes anything.
//!
//! Security controls: hand-written scanners, no regular expressions (no ReDoS, CWE-1333); every loop is bounded by
//! the input length; JS template/expression nesting capped at 32 (CWE-674); lossy UTF-8 decoding never panics.
//!
//! Dependencies: sha2 (symbol text hash, FIPS 180-4), serde (Symbol is serialised by the code graph MCP tools).

pub mod explain;
pub mod explain_view;
pub mod merge_risk;
pub mod pentest_catalog;

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Lower-case hex SHA-256 of bytes.
fn sha256_hex(b: &[u8]) -> String {
    let d = Sha256::digest(b);
    let mut s = String::with_capacity(64);
    for x in d {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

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

    /// Short language name stored with each indexed file (`rust`, `python`, `js`, `go`).
    pub fn name(self) -> &'static str {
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

// ---------------------------------------------------------------------------------------------------------
// Signature headers (NTI-74): what `nexus pack --signatures` keeps of each declaration.
// ---------------------------------------------------------------------------------------------------------

/// One kept piece of a file in signature form: `text` starts at byte `at` of the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigPiece {
    /// Byte offset of the piece in the source (pieces are returned in source order).
    pub at: usize,
    /// The kept text without a trailing newline: doc lines, attributes and the declaration header, with
    /// ` { ... }` in place of a brace body.
    pub text: String,
}

/// How a declaration header ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderEnd {
    /// At a body's opening `{` (Rust, JS/TS, Go): rendered as ` { ... }`.
    Brace,
    /// At a `;` (Rust `mod x;`, `struct S;`, `type T = U;`, trait methods): kept.
    Semicolon,
    /// At an `=` of a Rust const/static: rendered as ` = ...;`.
    Assign,
    /// At Python's `:` that ends the header: kept.
    Colon,
    /// Nothing found before the symbol's end (kept whole up to the end of its first line).
    Line,
}

/// Finds the end of a declaration header in cleaned text from `start` (the declaration line start) up to
/// `limit` (the symbol's end): the first body `{`, `;`, Rust const/static `=`, or Python `:` at bracket depth 0.
///
/// # Security
/// Linear in `limit - start`; depth counters saturate, so unbalanced input cannot underflow or loop.
fn header_end(c: &[u8], start: usize, limit: usize, lang: Lang, kind: &str) -> (usize, HeaderEnd) {
    let mut depth = 0usize;
    let assign_ends = lang == Lang::Rust && (kind == "const" || kind == "static");
    let mut i = start;
    let limit = limit.min(c.len());
    while i < limit {
        match c[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'{' if depth == 0 => return (i, HeaderEnd::Brace),
            b';' if depth == 0 && lang != Lang::Python => return (i + 1, HeaderEnd::Semicolon),
            b'=' if depth == 0
                && assign_ends
                && c.get(i + 1) != Some(&b'>')
                && c.get(i + 1) != Some(&b'=') =>
            {
                return (i, HeaderEnd::Assign)
            }
            // Python: the header's colon is the first `:` outside brackets (annotations and defaults sit inside).
            b':' if depth == 0 && lang == Lang::Python => return (i + 1, HeaderEnd::Colon),
            _ => {}
        }
        i += 1;
    }
    let line_end = c[start..limit]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(limit, |p| start + p);
    (line_end, HeaderEnd::Line)
}

/// True when a source line (trimmed) is documentation or an attribute that belongs to the next declaration.
fn is_doc_line(t: &str, lang: Lang) -> bool {
    match lang {
        Lang::Rust => {
            t.starts_with("///")
                || t.starts_with("#[")
                || t.starts_with("/**")
                || t.starts_with("*/")
        }
        Lang::Python => t.starts_with('@'),
        Lang::Js => {
            t.starts_with("/**")
                || t.starts_with("* ")
                || t == "*"
                || t.starts_with("*/")
                || t.starts_with('@')
        }
        Lang::Go => t.starts_with("//"),
    }
}

/// True for import-like lines kept in signature form (they say what a file depends on).
fn is_import_line(t: &str, lang: Lang) -> bool {
    let w = |p: &str| t.starts_with(p);
    match lang {
        Lang::Rust => {
            let r = t
                .strip_prefix("pub ")
                .or_else(|| t.strip_prefix("pub(crate) "))
                .unwrap_or(t);
            r.starts_with("use ") || t.starts_with("//!") || t.starts_with("extern crate ")
        }
        Lang::Python => w("import ") || (w("from ") && t.contains(" import ")),
        Lang::Js => w("import ") || (w("export ") && (t.contains(" from ") || w("export *"))),
        Lang::Go => w("package ") || w("import "),
    }
}

/// Signature form of a file: import lines, then for every declaration [`scan`] finds (in source order) its
/// doc comments / attributes and its whole header, multi-line headers included, with brace bodies replaced by
/// ` { ... }` and Rust const/static values by ` = ...;`.
///
/// # Security
/// Pure function of the bytes; every scan is bounded by the input length; output is never longer than the
/// input plus a few bytes per declaration.
pub fn signature_pieces(src: &[u8], lang: Lang) -> Vec<SigPiece> {
    let c = clean(src, lang);
    let mut starts = vec![0usize];
    for (i, &b) in src.iter().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    let line_text = |li: usize| -> &[u8] {
        let s = starts[li];
        let e = starts.get(li + 1).map_or(src.len(), |&e| e - 1);
        &src[s..e]
    };
    let mut pieces: Vec<SigPiece> = Vec::new();
    let mut taken_lines: HashSet<usize> = HashSet::new();
    // Import lines.
    for li in 0..starts.len() {
        let raw = String::from_utf8_lossy(line_text(li));
        // Only lines whose start is code (not inside a string or comment) count.
        let cl = &c[starts[li]..starts.get(li + 1).map_or(c.len(), |&e| e - 1)];
        let indent = cl
            .iter()
            .take_while(|b| **b == b' ' || **b == b'\t')
            .count();
        let t = raw.trim();
        let code_start = indent < cl.len() && cl[indent] != b' ';
        if (code_start || t.starts_with("//!")) && is_import_line(t, lang) {
            pieces.push(SigPiece {
                at: starts[li],
                text: raw.trim_end().to_string(),
            });
            taken_lines.insert(li);
        }
    }
    for sym in scan("", src, lang) {
        let li = sym.start_line - 1;
        if taken_lines.contains(&li) {
            continue;
        }
        // Doc lines and attributes directly above the declaration.
        let mut first = li;
        while first > 0 && !taken_lines.contains(&(first - 1)) {
            let t = String::from_utf8_lossy(line_text(first - 1))
                .trim()
                .to_string();
            if t.is_empty() || !is_doc_line(&t, lang) {
                break;
            }
            first -= 1;
        }
        let (end, how) = header_end(
            &c,
            sym.start_byte,
            sym.end_byte.max(sym.start_byte + 1),
            lang,
            &sym.kind,
        );
        let mut text = String::new();
        if first < li {
            text.push_str(
                String::from_utf8_lossy(&src[starts[first]..starts[li]])
                    .trim_end_matches(['\n', '\r']),
            );
            text.push('\n');
        }
        let head = String::from_utf8_lossy(&src[sym.start_byte..end.min(src.len())]);
        text.push_str(head.trim_end());
        match how {
            HeaderEnd::Brace => text.push_str(" { ... }"),
            HeaderEnd::Assign => text.push_str(" = ...;"),
            _ => {}
        }
        for l in first..=li {
            taken_lines.insert(l);
        }
        pieces.push(SigPiece {
            at: starts[first],
            text,
        });
    }
    pieces.sort_by_key(|p| p.at);
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(src: &str, lang: Lang) -> String {
        signature_pieces(src.as_bytes(), lang)
            .into_iter()
            .map(|p| p.text + "\n")
            .collect()
    }

    #[test]
    fn rust_multi_line_headers_are_kept_whole() {
        let src = "use std::io;\n/// Adds.\n#[inline]\npub fn add<T: Copy>(\n    a: T,\n    b: T,\n) -> T\nwhere\n    T: std::ops::Add<Output = T>,\n{\n    let s = \"{ not a body\";\n    a + b\n}\npub const MAX: usize = 4 * 1024;\nmod inner;\nimpl<T> Foo for Bar<T> {\n    fn go(&self) {}\n}\nstruct Unit;\n";
        assert_eq!(
            sig(src, Lang::Rust),
            "use std::io;\n/// Adds.\n#[inline]\npub fn add<T: Copy>(\n    a: T,\n    b: T,\n) -> T\nwhere\n    T: std::ops::Add<Output = T>, { ... }\npub const MAX: usize = ...;\nmod inner;\nimpl<T> Foo for Bar<T> { ... }\n    fn go(&self) { ... }\nstruct Unit;\n"
        );
    }

    #[test]
    fn python_js_go_headers() {
        assert_eq!(
            sig("import os\n@dec\ndef f(a: int,\n      b: str = ':') -> int:\n    return 1\nclass A(B):\n    def m(self): pass\n", Lang::Python),
            "import os\n@dec\ndef f(a: int,\n      b: str = ':') -> int:\nclass A(B):\n    def m(self):\n"
        );
        assert_eq!(
            sig("import x from \"y\";\n/** Doc. */\nexport function f(a,\n  b) {\n  return \"}\";\n}\nclass C {\n  m(a) { return a; }\n}\n", Lang::Js),
            "import x from \"y\";\n/** Doc. */\nexport function f(a,\n  b) { ... }\nclass C { ... }\n  m(a) { ... }\n"
        );
        assert_eq!(
            sig(
                "package p\n// F does.\nfunc (r *T) F(a int,\n\tb int) (int, error) {\n\treturn 0, nil\n}\n",
                Lang::Go
            ),
            "package p\n// F does.\nfunc (r *T) F(a int,\n\tb int) (int, error) { ... }\n"
        );
    }

    #[test]
    fn hostile_input_never_panics() {
        let mut s: u64 = 0x2545F4914F6CDD1D;
        let alphabet: &[&str] = &[
            "fn ", "def ", "{", "}", "(", ")", ";", ":", "=", "\n", "\"", "'", "/*", "*/", "//",
            "x", "é", "class ", "impl ", "<", ">",
        ];
        for _ in 0..5_000 {
            let mut src = String::new();
            for _ in 0..(s % 60) {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                src.push_str(alphabet[(s % alphabet.len() as u64) as usize]);
            }
            for lang in [Lang::Rust, Lang::Python, Lang::Js, Lang::Go] {
                let _ = signature_pieces(src.as_bytes(), lang);
            }
        }
    }
}
