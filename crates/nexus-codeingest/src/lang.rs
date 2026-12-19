// =============================================================================
// File: crates/nexus-codeingest/src/lang.rs
// Purpose: GitHub-linguist-style language classification and byte breakdown: which file is which language, which
//          files are skipped (vendored, generated, binary), and what share of the repository each language holds.
// Inputs:  a relative path and the first bytes of the file (UNTRUSTED data). Nothing is read or executed here.
// Security: pure functions over bytes; no regular expressions (no ReDoS, CWE-1333); all work bounded by the input.
// =============================================================================

use serde::Serialize;
use std::collections::BTreeMap;

/// What a language is for (as in linguist): only `Programming` and `Markup` count in the percentage breakdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Programming,
    Markup,
    Data,
    Prose,
}

/// Why a file is not learned from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Skip {
    Vendored,
    Generated,
    Binary,
    Unknown,
}

/// Result of classifying one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    Lang(&'static str, Kind),
    Skip(Skip),
}

const EXT: &[(&str, &str, Kind)] = &[
    ("rs", "Rust", Kind::Programming),
    ("py", "Python", Kind::Programming),
    ("pyi", "Python", Kind::Programming),
    ("js", "JavaScript", Kind::Programming),
    ("mjs", "JavaScript", Kind::Programming),
    ("cjs", "JavaScript", Kind::Programming),
    ("jsx", "JavaScript", Kind::Programming),
    ("ts", "TypeScript", Kind::Programming),
    ("tsx", "TypeScript", Kind::Programming),
    ("go", "Go", Kind::Programming),
    ("c", "C", Kind::Programming),
    ("h", "C", Kind::Programming),
    ("cc", "C++", Kind::Programming),
    ("cpp", "C++", Kind::Programming),
    ("cxx", "C++", Kind::Programming),
    ("hpp", "C++", Kind::Programming),
    ("hh", "C++", Kind::Programming),
    ("cs", "C#", Kind::Programming),
    ("java", "Java", Kind::Programming),
    ("kt", "Kotlin", Kind::Programming),
    ("kts", "Kotlin", Kind::Programming),
    ("scala", "Scala", Kind::Programming),
    ("swift", "Swift", Kind::Programming),
    ("m", "Objective-C", Kind::Programming),
    ("mm", "Objective-C++", Kind::Programming),
    ("rb", "Ruby", Kind::Programming),
    ("php", "PHP", Kind::Programming),
    ("pl", "Perl", Kind::Programming),
    ("pm", "Perl", Kind::Programming),
    ("lua", "Lua", Kind::Programming),
    ("r", "R", Kind::Programming),
    ("jl", "Julia", Kind::Programming),
    ("hs", "Haskell", Kind::Programming),
    ("ml", "OCaml", Kind::Programming),
    ("ex", "Elixir", Kind::Programming),
    ("exs", "Elixir", Kind::Programming),
    ("erl", "Erlang", Kind::Programming),
    ("clj", "Clojure", Kind::Programming),
    ("dart", "Dart", Kind::Programming),
    ("zig", "Zig", Kind::Programming),
    ("nim", "Nim", Kind::Programming),
    ("v", "V", Kind::Programming),
    ("sol", "Solidity", Kind::Programming),
    ("sh", "Shell", Kind::Programming),
    ("bash", "Shell", Kind::Programming),
    ("zsh", "Shell", Kind::Programming),
    ("ps1", "PowerShell", Kind::Programming),
    ("bat", "Batchfile", Kind::Programming),
    ("cmd", "Batchfile", Kind::Programming),
    ("sql", "SQL", Kind::Programming),
    ("asm", "Assembly", Kind::Programming),
    ("s", "Assembly", Kind::Programming),
    ("cu", "Cuda", Kind::Programming),
    ("cuh", "Cuda", Kind::Programming),
    ("wgsl", "WGSL", Kind::Programming),
    ("glsl", "GLSL", Kind::Programming),
    ("hlsl", "HLSL", Kind::Programming),
    ("metal", "Metal", Kind::Programming),
    ("cl", "OpenCL", Kind::Programming),
    ("vhd", "VHDL", Kind::Programming),
    ("sv", "SystemVerilog", Kind::Programming),
    ("html", "HTML", Kind::Markup),
    ("htm", "HTML", Kind::Markup),
    ("css", "CSS", Kind::Markup),
    ("scss", "SCSS", Kind::Markup),
    ("less", "Less", Kind::Markup),
    ("vue", "Vue", Kind::Markup),
    ("svelte", "Svelte", Kind::Markup),
    ("xml", "XML", Kind::Markup),
    ("xsl", "XSLT", Kind::Markup),
    ("tex", "TeX", Kind::Markup),
    ("json", "JSON", Kind::Data),
    ("yaml", "YAML", Kind::Data),
    ("yml", "YAML", Kind::Data),
    ("toml", "TOML", Kind::Data),
    ("csv", "CSV", Kind::Data),
    ("ini", "INI", Kind::Data),
    ("proto", "Protocol Buffer", Kind::Data),
    ("graphql", "GraphQL", Kind::Data),
    ("md", "Markdown", Kind::Prose),
    ("markdown", "Markdown", Kind::Prose),
    ("rst", "reStructuredText", Kind::Prose),
    ("txt", "Text", Kind::Prose),
    ("adoc", "AsciiDoc", Kind::Prose),
];

const NAMES: &[(&str, &str, Kind)] = &[
    ("makefile", "Makefile", Kind::Programming),
    ("gnumakefile", "Makefile", Kind::Programming),
    ("dockerfile", "Dockerfile", Kind::Programming),
    ("cmakelists.txt", "CMake", Kind::Programming),
    ("rakefile", "Ruby", Kind::Programming),
    ("gemfile", "Ruby", Kind::Programming),
    ("justfile", "Just", Kind::Programming),
];

const VENDORED_DIRS: &[&str] = &[
    "node_modules",
    "vendor",
    "third_party",
    "thirdparty",
    "external",
    "target",
    "dist",
    "build",
    "out",
    "bower_components",
    "__pycache__",
    "site-packages",
    ".git",
    ".venv",
    "venv",
    "deps",
    "Pods",
    ".gradle",
];

const GENERATED_SUFFIXES: &[&str] = &[
    ".min.js",
    ".min.css",
    ".lock",
    "-lock.json",
    ".pb.go",
    ".pb.rs",
    "_pb2.py",
    ".map",
    ".snap",
];

/// `true` when a path lies inside a vendored or build-output folder.
pub fn is_vendored(path: &str) -> bool {
    path.split(['/', '\\'])
        .any(|seg| VENDORED_DIRS.contains(&seg))
}

/// `true` when the file is machine-generated (name or header says so).
pub fn is_generated(path: &str, head: &[u8]) -> bool {
    let lower = path.to_ascii_lowercase();
    if GENERATED_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    let top = &head[..head.len().min(1024)];
    let text = String::from_utf8_lossy(top).to_ascii_lowercase();
    text.contains("@generated")
        || text.contains("do not edit")
        || text.contains("code generated by")
        || text.contains("auto-generated")
}

/// `true` when the head holds a NUL byte (not text).
pub fn is_binary(head: &[u8]) -> bool {
    head.iter().take(8192).any(|&b| b == 0)
}

fn shebang_lang(head: &[u8]) -> Option<&'static str> {
    if !head.starts_with(b"#!") {
        return None;
    }
    let line = head.split(|&b| b == b'\n').next()?;
    let line = String::from_utf8_lossy(line).to_ascii_lowercase();
    for (needle, lang) in [
        ("python", "Python"),
        ("node", "JavaScript"),
        ("deno", "TypeScript"),
        ("ruby", "Ruby"),
        ("perl", "Perl"),
        ("lua", "Lua"),
        ("bash", "Shell"),
        ("/sh", "Shell"),
        ("zsh", "Shell"),
        ("pwsh", "PowerShell"),
    ] {
        if line.contains(needle) {
            return Some(lang);
        }
    }
    None
}

/// Classifies a file by path and first bytes: vendored, generated and binary files are skipped first.
pub fn classify(path: &str, head: &[u8]) -> Class {
    if is_vendored(path) {
        return Class::Skip(Skip::Vendored);
    }
    if is_binary(head) {
        return Class::Skip(Skip::Binary);
    }
    if is_generated(path, head) {
        return Class::Skip(Skip::Generated);
    }
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower = file.to_ascii_lowercase();
    if let Some((_, n, k)) = NAMES.iter().find(|(f, _, _)| *f == lower) {
        return Class::Lang(n, *k);
    }
    if let Some((_, ext)) = lower.rsplit_once('.') {
        if let Some((_, n, k)) = EXT.iter().find(|(e, _, _)| *e == ext) {
            return Class::Lang(n, *k);
        }
    }
    if let Some(n) = shebang_lang(head) {
        return Class::Lang(n, Kind::Programming);
    }
    Class::Skip(Skip::Unknown)
}

/// Per-language totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LangStat {
    pub files: u64,
    pub bytes: u64,
    pub kind: Option<Kind>,
}

/// Byte breakdown of a repository.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Breakdown {
    pub langs: BTreeMap<String, LangStat>,
    pub skipped: BTreeMap<String, u64>,
}

impl Breakdown {
    pub fn add(&mut self, name: &str, kind: Kind, bytes: u64) {
        let e = self.langs.entry(name.to_string()).or_default();
        e.files += 1;
        e.bytes = e.bytes.saturating_add(bytes);
        e.kind = Some(kind);
    }

    pub fn skip(&mut self, why: Skip) {
        let key = serde_json::to_value(why)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        *self.skipped.entry(key).or_default() += 1;
    }

    /// GitHub-style shares: percent of bytes among programming and markup languages, largest first.
    pub fn percentages(&self) -> Vec<(String, f64)> {
        let counted = |s: &LangStat| matches!(s.kind, Some(Kind::Programming) | Some(Kind::Markup));
        let total: u64 = self
            .langs
            .values()
            .filter(|s| counted(s))
            .map(|s| s.bytes)
            .sum();
        if total == 0 {
            return Vec::new();
        }
        let mut v: Vec<(String, f64)> = self
            .langs
            .iter()
            .filter(|(_, s)| counted(s))
            .map(|(n, s)| (n.clone(), s.bytes as f64 * 100.0 / total as f64))
            .collect();
        v.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_and_skips() {
        assert_eq!(
            classify("src/main.rs", b"fn main(){}"),
            Class::Lang("Rust", Kind::Programming)
        );
        assert_eq!(
            classify("a/Dockerfile", b"FROM x"),
            Class::Lang("Dockerfile", Kind::Programming)
        );
        assert_eq!(
            classify("run", b"#!/usr/bin/env python3\nprint()"),
            Class::Lang("Python", Kind::Programming)
        );
        assert_eq!(
            classify("node_modules/x/index.js", b"x"),
            Class::Skip(Skip::Vendored)
        );
        assert_eq!(classify("a.png", b"\x89PNG\0\0"), Class::Skip(Skip::Binary));
        assert_eq!(
            classify("api.pb.go", b"package x"),
            Class::Skip(Skip::Generated)
        );
        assert_eq!(
            classify("x.rs", b"// Code generated by tool. DO NOT EDIT.\n"),
            Class::Skip(Skip::Generated)
        );
        assert_eq!(classify("noext", b"hello"), Class::Skip(Skip::Unknown));
    }

    #[test]
    fn percentages_ignore_data_and_prose() {
        let mut b = Breakdown::default();
        b.add("Rust", Kind::Programming, 750);
        b.add("Python", Kind::Programming, 250);
        b.add("JSON", Kind::Data, 100_000);
        b.add("Markdown", Kind::Prose, 5000);
        let p = b.percentages();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].0, "Rust");
        assert!((p[0].1 - 75.0).abs() < 1e-9);
    }
}
