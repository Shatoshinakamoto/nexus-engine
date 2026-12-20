// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_type_trap.rs
// @security NIST SP 800-53 SI-10 / SA-11, NIST SSDF PW.7, OWASP ASVS L2 V5.1, CWE-20 / CWE-400
// Purpose: Fourth mode CAP-330 (2026-12-08, opt-in file): an incremental symbol / type checker
//          that runs alongside code generation. A `ProjectTwin` indexes the methods, associated
//          functions and fields of every `struct` / `enum` / `impl` in a set of Rust sources
//          (the project twin of CAP-246, built here from source text without a compiler).
//          `TypeTrapChecker` is fed generated code one chunk at a time; every time a statement
//          or block closes it checks each `value.method(..)`, `Type::function(..)` and
//          `value.field` whose receiver type it knows, and raises
//          `<TYPE_TRAP: method foo not found on NexusStore; did you mean artifact_exists?>`
//          on the line where the unknown name appears, before any later line is accepted.
// Inputs:  project sources (trusted, local) and generated code (UNTRUSTED model output).
// Outputs: trap records (line, receiver type, missing name, suggestion).
// Security controls:
//   - CWE-400: sources, generated code, symbol counts and suggestion search are size-capped.
//   - No code is compiled or executed here; the checker only reads text.
// Dependencies: none beyond std (a light Rust lexer lives in this file).
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Largest project source the twin indexes per file (2 MiB). SECURITY: CWE-400.
pub const MAX_TWIN_FILE_BYTES: usize = 2 << 20;
/// Largest generated buffer the checker keeps (1 MiB). SECURITY: CWE-400.
pub const MAX_GENERATED_BYTES: usize = 1 << 20;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Lexical token used by the twin and the checker (comments and string contents dropped).
#[derive(Debug, Clone, PartialEq, Eq)]
enum T {
    Ident(String),
    Punct(String),
    Lit,
}

/// Tokens with their 1-based line numbers. Strings, chars and comments become `Lit` or vanish,
/// so an identifier inside a string never counts as a symbol use.
fn lex(src: &str) -> Vec<(T, usize)> {
    let b = src.as_bytes();
    let (mut i, mut line) = (0usize, 1usize);
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else if c == b'"' {
            let l0 = line;
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                if i < b.len() && b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i += 1;
            out.push((T::Lit, l0));
        } else if c == b'\'' && b.get(i + 2) == Some(&b'\'') {
            out.push((T::Lit, line));
            i += 3;
        } else if c == b'\'' && b.get(i + 1) == Some(&b'\\') {
            while i < b.len() && !(b[i] == b'\'' && i > 0 && b[i - 1] != b'\\' && b[i - 1] != b'\'')
            {
                i += 1;
            }
            i += 1;
            out.push((T::Lit, line));
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push((T::Ident(src[s..i].to_string()), line));
        } else if c.is_ascii_digit() {
            while i < b.len()
                && (b[i].is_ascii_alphanumeric()
                    || b[i] == b'_'
                    || (b[i] == b'.' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit())))
            {
                i += 1;
            }
            out.push((T::Lit, line));
        } else if c == b':' && b.get(i + 1) == Some(&b':') {
            out.push((T::Punct("::".into()), line));
            i += 2;
        } else if c == b'-' && b.get(i + 1) == Some(&b'>') {
            out.push((T::Punct("->".into()), line));
            i += 2;
        } else {
            // Multi-byte UTF-8 outside strings is skipped byte by byte (never part of an identifier).
            out.push((T::Punct((c as char).to_string()), line));
            i += 1;
        }
    }
    out
}

/// Members of one type in the twin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeEntry {
    /// `fn name(&self ..)` / `fn name(self ..)`.
    pub methods: BTreeSet<String>,
    /// `fn name(..)` without a self receiver, and enum variants.
    pub assoc: BTreeSet<String>,
    /// Named struct fields.
    pub fields: BTreeSet<String>,
    /// Return type names of methods / associated functions when they are a plain path (for
    /// `let x = Type::new()` inference); `Self` is resolved to the type itself.
    pub returns: BTreeMap<String, String>,
    /// Source files that define or implement the type (for citations).
    pub files: BTreeSet<String>,
}

/// Symbol index over project sources (the CAP-246 twin, built from text).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectTwin {
    pub types: BTreeMap<String, TypeEntry>,
    /// Types whose members are open-ended (trait objects, generics, macros): never trapped.
    pub opaque: BTreeSet<String>,
}

fn ident(t: &T) -> Option<&str> {
    match t {
        T::Ident(s) => Some(s),
        _ => None,
    }
}
fn is_p(t: &T, p: &str) -> bool {
    matches!(t, T::Punct(x) if x == p)
}

impl ProjectTwin {
    pub fn new() -> Self {
        Self::default()
    }

    /// Indexes one source file. Repeated calls add to the twin (re-index a file by building a
    /// new twin; this is cheap at project scale).
    pub fn index_source(&mut self, path: &str, src: &str) -> Result<()> {
        if src.len() > MAX_TWIN_FILE_BYTES {
            return Err(bad("source file above 2 MiB"));
        }
        let toks: Vec<T> = lex(src).into_iter().map(|(t, _)| t).collect();
        let mut i = 0;
        while i < toks.len() {
            match ident(&toks[i]) {
                Some("struct") => {
                    if let Some(name) = toks.get(i + 1).and_then(ident) {
                        let name = name.to_string();
                        let e = self.types.entry(name.clone()).or_default();
                        e.files.insert(path.into());
                        // Skip generics, then read `{ field: Type, .. }` at depth 1.
                        let mut j = i + 2;
                        while j < toks.len()
                            && !is_p(&toks[j], "{")
                            && !is_p(&toks[j], ";")
                            && !is_p(&toks[j], "(")
                        {
                            j += 1;
                        }
                        if j < toks.len() && is_p(&toks[j], "{") {
                            let mut depth = 0i32;
                            let mut k = j;
                            while k < toks.len() {
                                if is_p(&toks[k], "{")
                                    || is_p(&toks[k], "(")
                                    || is_p(&toks[k], "<")
                                    || is_p(&toks[k], "[")
                                {
                                    depth += 1;
                                } else if is_p(&toks[k], "}")
                                    || is_p(&toks[k], ")")
                                    || is_p(&toks[k], ">")
                                    || is_p(&toks[k], "]")
                                {
                                    depth -= 1;
                                    if depth == 0 {
                                        break;
                                    }
                                } else if depth == 1
                                    && is_p(&toks[k], ":")
                                    && !is_p(toks.get(k + 1).unwrap_or(&T::Lit), ":")
                                {
                                    if let Some(f) = toks.get(k - 1).and_then(ident) {
                                        e.fields.insert(f.to_string());
                                    }
                                }
                                k += 1;
                            }
                            i = k;
                        }
                    }
                }
                Some("enum") => {
                    if let Some(name) = toks.get(i + 1).and_then(ident) {
                        let name = name.to_string();
                        let mut j = i + 2;
                        while j < toks.len() && !is_p(&toks[j], "{") {
                            j += 1;
                        }
                        let mut depth = 0i32;
                        let mut k = j;
                        let mut variants = Vec::new();
                        let mut expect = true;
                        while k < toks.len() {
                            if is_p(&toks[k], "{") || is_p(&toks[k], "(") {
                                depth += 1;
                            } else if is_p(&toks[k], "}") || is_p(&toks[k], ")") {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            } else if depth == 1 && is_p(&toks[k], ",") {
                                expect = true;
                            } else if depth == 1 && expect {
                                if let Some(v) = ident(&toks[k]) {
                                    variants.push(v.to_string());
                                    expect = false;
                                } else if is_p(&toks[k], "#") {
                                    // attribute: skip `#[...]`
                                    let mut d = 0;
                                    k += 1;
                                    while k < toks.len() {
                                        if is_p(&toks[k], "[") {
                                            d += 1;
                                        } else if is_p(&toks[k], "]") {
                                            d -= 1;
                                            if d == 0 {
                                                break;
                                            }
                                        }
                                        k += 1;
                                    }
                                }
                            }
                            k += 1;
                        }
                        let e = self.types.entry(name).or_default();
                        e.files.insert(path.into());
                        e.assoc.extend(variants);
                        i = k;
                    }
                }
                Some("impl") => {
                    // `impl<..> Trait for Type {` or `impl<..> Type<..> {`.
                    let mut j = i + 1;
                    if toks.get(j).is_some_and(|t| is_p(t, "<")) {
                        let mut d = 0;
                        while j < toks.len() {
                            if is_p(&toks[j], "<") {
                                d += 1;
                            } else if is_p(&toks[j], ">") {
                                d -= 1;
                                if d == 0 {
                                    j += 1;
                                    break;
                                }
                            }
                            j += 1;
                        }
                    }
                    let mut path_idents: Vec<String> = Vec::new();
                    let mut is_trait_impl = false;
                    let mut d = 0;
                    while j < toks.len() && !(d == 0 && is_p(&toks[j], "{")) {
                        if is_p(&toks[j], "<") {
                            d += 1;
                        } else if is_p(&toks[j], ">") {
                            d -= 1;
                        } else if d == 0 {
                            if let Some(s) = ident(&toks[j]) {
                                if s == "for" {
                                    is_trait_impl = true;
                                    path_idents.clear();
                                } else if s != "where" && s != "dyn" {
                                    path_idents.push(s.to_string());
                                }
                            }
                        }
                        j += 1;
                    }
                    let _ = is_trait_impl;
                    let Some(ty) = path_idents.last().cloned() else {
                        i = j;
                        continue;
                    };
                    let e = self.types.entry(ty.clone()).or_default();
                    e.files.insert(path.into());
                    // Walk the impl body at depth 1 collecting `fn name(`.
                    let mut depth = 0i32;
                    let mut k = j;
                    while k < toks.len() {
                        if is_p(&toks[k], "{") {
                            depth += 1;
                        } else if is_p(&toks[k], "}") {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        } else if depth == 1 && ident(&toks[k]) == Some("fn") {
                            if let Some(name) = toks.get(k + 1).and_then(ident) {
                                let name = name.to_string();
                                // Find '(' then look for `self` before the first ',' or ')'.
                                let mut m = k + 2;
                                while m < toks.len() && !is_p(&toks[m], "(") {
                                    m += 1;
                                }
                                let mut has_self = false;
                                let mut n = m + 1;
                                while n < toks.len() && !is_p(&toks[n], ",") && !is_p(&toks[n], ")")
                                {
                                    if ident(&toks[n]) == Some("self") {
                                        has_self = true;
                                    }
                                    n += 1;
                                }
                                // Return type: tokens after `->` up to `{`/`where`/`;`.
                                let mut pd = 0;
                                let mut r = m;
                                while r < toks.len() {
                                    if is_p(&toks[r], "(") {
                                        pd += 1;
                                    } else if is_p(&toks[r], ")") {
                                        pd -= 1;
                                        if pd == 0 {
                                            break;
                                        }
                                    }
                                    r += 1;
                                }
                                if toks.get(r + 1).is_some_and(|t| is_p(t, "->")) {
                                    let mut ret: Vec<&str> = Vec::new();
                                    let mut q = r + 2;
                                    while q < toks.len()
                                        && !is_p(&toks[q], "{")
                                        && !is_p(&toks[q], ";")
                                        && ident(&toks[q]) != Some("where")
                                    {
                                        if let Some(s) = ident(&toks[q]) {
                                            ret.push(s);
                                        }
                                        q += 1;
                                    }
                                    // `Result<Self>` / `Option<Self>` / `Self` / `Type` / `Result<Type>`.
                                    let pick = match ret.as_slice() {
                                        [one] => Some(*one),
                                        ["Result" | "Option", inner, ..] => Some(*inner),
                                        _ => None,
                                    };
                                    if let Some(p) = pick {
                                        let p = if p == "Self" { ty.as_str() } else { p };
                                        if p.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                                        {
                                            e.returns.insert(name.clone(), p.to_string());
                                        }
                                    }
                                }
                                if has_self {
                                    e.methods.insert(name);
                                } else {
                                    e.assoc.insert(name);
                                }
                            }
                        }
                        k += 1;
                    }
                    i = k;
                }
                Some("trait") => {
                    if let Some(name) = toks.get(i + 1).and_then(ident) {
                        self.opaque.insert(name.to_string());
                    }
                }
                _ => {}
            }
            i += 1;
        }
        Ok(())
    }

    /// Closest known member names (Levenshtein, case-insensitive), best first, at most 3.
    pub fn suggest(&self, ty: &str, name: &str, kind: MemberKind) -> Vec<String> {
        let Some(e) = self.types.get(ty) else {
            return vec![];
        };
        let set: Vec<&String> = match kind {
            MemberKind::Method => e.methods.iter().collect(),
            MemberKind::Assoc => e.assoc.iter().collect(),
            MemberKind::Field => e.fields.iter().collect(),
        };
        let lname = name.to_lowercase();
        // Rank by edit distance, then by shared word pieces (`artifact` in `get_artifact`), then name.
        let mut scored: Vec<(usize, std::cmp::Reverse<usize>, &String)> = set
            .into_iter()
            .take(10_000)
            .map(|c| {
                let lc = c.to_lowercase();
                let shared = lname
                    .split('_')
                    .filter(|w| w.len() >= 3 && lc.split('_').any(|x| x == *w))
                    .count();
                (levenshtein(&lname, &lc), std::cmp::Reverse(shared), c)
            })
            .filter(|(d, _, c)| *d <= (c.len().max(name.len()) / 2).max(2))
            .collect();
        scored.sort();
        scored
            .into_iter()
            .take(3)
            .map(|(_, _, c)| c.clone())
            .collect()
    }
}

/// Optimal-string-alignment distance (Levenshtein plus adjacent transpositions, which are the
/// most common typing slip).
fn levenshtein(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) =
        (a.chars().take(128).collect(), b.chars().take(128).collect());
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for j in 0..=m {
        d[0][j] = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[n][m]
}

/// Which member table a use refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    Method,
    Assoc,
    Field,
}

/// One raised trap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeTrap {
    /// 1-based line in the generated code.
    pub line: usize,
    pub receiver_type: String,
    pub name: String,
    pub kind: MemberKind,
    pub suggestions: Vec<String>,
    /// Files that define the receiver type (citations).
    pub defined_in: Vec<String>,
}

impl TypeTrap {
    /// The interrupt text injected into the stream.
    pub fn interrupt(&self) -> String {
        let what = match self.kind {
            MemberKind::Method => "method",
            MemberKind::Assoc => "associated item",
            MemberKind::Field => "field",
        };
        match self.suggestions.first() {
            Some(s) => format!(
                "<TYPE_TRAP: {what} {} not found on {}; did you mean {s}?>",
                self.name, self.receiver_type
            ),
            None => format!(
                "<TYPE_TRAP: {what} {} not found on {}>",
                self.name, self.receiver_type
            ),
        }
    }
}

/// Incremental checker: feed generated text in any chunking; each closed statement / block
/// is checked once, in order.
#[derive(Debug, Clone)]
pub struct TypeTrapChecker<'a> {
    twin: &'a ProjectTwin,
    buf: String,
    /// Bytes of `buf` already checked (always at a statement boundary).
    checked: usize,
    /// Lines before `checked`.
    line_base: usize,
    /// Variable -> type bindings seen so far (`let x: T`, `let x = T::f()`, `x: T` params).
    bindings: BTreeMap<String, String>,
    traps: Vec<TypeTrap>,
}

impl<'a> TypeTrapChecker<'a> {
    pub fn new(twin: &'a ProjectTwin) -> Self {
        Self {
            twin,
            buf: String::new(),
            checked: 0,
            line_base: 0,
            bindings: BTreeMap::new(),
            traps: Vec::new(),
        }
    }

    /// Appends generated text; returns traps raised by statements this chunk completed.
    pub fn push(&mut self, chunk: &str) -> Result<Vec<TypeTrap>> {
        if self.buf.len() + chunk.len() > MAX_GENERATED_BYTES {
            return Err(bad("generated code above 1 MiB"));
        }
        self.buf.push_str(chunk);
        // A statement / block boundary is the last `;`, `{` or `}` outside strings and comments.
        let pending = &self.buf[self.checked..];
        let mut cut = None;
        let (mut in_str, mut in_line_comment, mut esc) = (false, false, false);
        for (i, c) in pending.char_indices() {
            if in_line_comment {
                if c == '\n' {
                    in_line_comment = false;
                }
                continue;
            }
            if in_str {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    in_str = false;
                }
                continue;
            }
            match c {
                '"' => in_str = true,
                '/' if pending[i..].starts_with("//") => in_line_comment = true,
                ';' | '{' | '}' => cut = Some(i + 1),
                _ => {}
            }
        }
        let Some(cut) = cut else { return Ok(vec![]) };
        let segment = self.buf[self.checked..self.checked + cut].to_string();
        let new = self.check_segment(&segment);
        self.line_base += segment.matches('\n').count();
        self.checked += cut;
        self.traps.extend(new.clone());
        Ok(new)
    }

    /// Every trap raised so far.
    pub fn traps(&self) -> &[TypeTrap] {
        &self.traps
    }

    fn known(&self, ty: &str) -> Option<&TypeEntry> {
        if self.twin.opaque.contains(ty) {
            return None;
        }
        self.twin.types.get(ty)
    }

    fn check_segment(&mut self, seg: &str) -> Vec<TypeTrap> {
        let toks = lex(seg);
        let mut out = Vec::new();
        let n = toks.len();
        let mut i = 0;
        while i < n {
            let (t, l) = &toks[i];
            let line = self.line_base + l;
            // Bindings: `let [mut] x: Type`, `let [mut] x = Type::f(..)` / `Type { .. }`, `x: Type` in params.
            if ident(t) == Some("let") {
                let mut j = i + 1;
                if toks.get(j).and_then(|x| ident(&x.0)) == Some("mut") {
                    j += 1;
                }
                if let Some(var) = toks.get(j).and_then(|x| ident(&x.0)) {
                    let var = var.to_string();
                    if toks.get(j + 1).is_some_and(|x| is_p(&x.0, ":")) {
                        if let Some(ty) = toks
                            .get(j + 2)
                            .and_then(|x| ident(&x.0))
                            .filter(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
                        {
                            self.bindings.insert(var, ty.to_string());
                        }
                    } else if toks.get(j + 1).is_some_and(|x| is_p(&x.0, "=")) {
                        let ty = toks
                            .get(j + 2)
                            .and_then(|x| ident(&x.0))
                            .map(str::to_string);
                        if let Some(ty) =
                            ty.filter(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
                        {
                            if toks.get(j + 3).is_some_and(|x| is_p(&x.0, "::")) {
                                if let Some(f) = toks.get(j + 4).and_then(|x| ident(&x.0)) {
                                    if let Some(r) = self.known(&ty).and_then(|e| e.returns.get(f))
                                    {
                                        self.bindings.insert(var, r.clone());
                                    }
                                }
                            } else if toks.get(j + 3).is_some_and(|x| is_p(&x.0, "{")) {
                                self.bindings.insert(var, ty);
                            }
                        }
                    }
                }
            } else if let (Some(var), Some((p, _)), Some(ty)) = (
                ident(t),
                toks.get(i + 1),
                toks.get(i + 2).and_then(|x| ident(&x.0)),
            ) {
                // fn parameter `x: Type` or `x: &Type` handled below; plain form here.
                if is_p(p, ":")
                    && !toks.get(i + 2).is_some_and(|x| is_p(&x.0, ":"))
                    && ty.starts_with(|c: char| c.is_ascii_uppercase())
                    && i > 0
                    && (is_p(&toks[i - 1].0, "(") || is_p(&toks[i - 1].0, ","))
                {
                    self.bindings.insert(var.to_string(), ty.to_string());
                }
            }
            if let (Some(var), Some((p, _)), Some((amp, _)), Some(ty)) = (
                ident(t),
                toks.get(i + 1),
                toks.get(i + 2),
                toks.get(i + 3).and_then(|x| ident(&x.0)),
            ) {
                if is_p(p, ":")
                    && is_p(amp, "&")
                    && i > 0
                    && (is_p(&toks[i - 1].0, "(") || is_p(&toks[i - 1].0, ","))
                {
                    let ty = if ty == "mut" {
                        toks.get(i + 4).and_then(|x| ident(&x.0)).unwrap_or("")
                    } else {
                        ty
                    };
                    if ty.starts_with(|c: char| c.is_ascii_uppercase()) {
                        self.bindings.insert(var.to_string(), ty.to_string());
                    }
                }
            }
            // `Type::name` uses.
            if let (Some(ty), Some((cc, _)), Some(name)) = (
                ident(t),
                toks.get(i + 1),
                toks.get(i + 2).and_then(|x| ident(&x.0)),
            ) {
                if is_p(cc, "::")
                    && ty.starts_with(|c: char| c.is_ascii_uppercase())
                    && !toks.get(i + 3).is_some_and(|x| is_p(&x.0, "::"))
                {
                    if let Some(e) = self.known(ty) {
                        if !e.assoc.contains(name) && !e.methods.contains(name) {
                            out.push(self.trap(line, ty, name, MemberKind::Assoc));
                        }
                    }
                }
            }
            // `var.name(` and `var.name` uses (one level; chained calls use the return map).
            if let (Some(var), Some((dot, _)), Some(name)) = (
                ident(t),
                toks.get(i + 1),
                toks.get(i + 2).and_then(|x| ident(&x.0)),
            ) {
                if is_p(dot, ".") && !(i > 0 && is_p(&toks[i - 1].0, ".")) {
                    let recv = if var == "self" {
                        self.bindings.get("self").cloned()
                    } else {
                        self.bindings.get(var).cloned()
                    };
                    if let Some(ty) = recv {
                        if let Some(e) = self.known(&ty) {
                            let is_call = toks.get(i + 3).is_some_and(|x| is_p(&x.0, "("));
                            let ok = if is_call {
                                e.methods.contains(name)
                            } else {
                                e.fields.contains(name) || e.methods.contains(name)
                            };
                            if !ok && !name.chars().all(|c| c.is_ascii_digit()) {
                                let kind = if is_call {
                                    MemberKind::Method
                                } else {
                                    MemberKind::Field
                                };
                                out.push(self.trap(line, &ty, name, kind));
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        out
    }

    fn trap(&self, line: usize, ty: &str, name: &str, kind: MemberKind) -> TypeTrap {
        TypeTrap {
            line,
            receiver_type: ty.into(),
            name: name.into(),
            kind,
            suggestions: self.twin.suggest(ty, name, kind),
            defined_in: self
                .twin
                .types
                .get(ty)
                .map(|e| e.files.iter().cloned().collect())
                .unwrap_or_default(),
        }
    }
}
