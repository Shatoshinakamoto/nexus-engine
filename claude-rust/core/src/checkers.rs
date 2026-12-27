//! File: claude-rust/core/src/checkers.rs
//!
//! Purpose: the checker registry for agents (plan row OMS-E6, docs/roadmap/OMASHEET-CONCEPTS-PLAN.md;
//! docs/features/file-checkers.md). A structured file has one checker, picked by its name or its content; a checker
//! reads the text and lists every problem with its line and what to write instead. The `nexus` agent
//! (crate::agent_cli) checks each such file it writes at once and can't finish while one has a problem. A person, a
//! script or another program gets the same answer from `nexus check FILE...`.
//!
//! Inputs and trust boundaries: file text written by a model or found in a project (UNTRUSTED). It is parsed, never
//! run or followed.
//! Outputs: problems as `line:column: message` with an optional hint. `nexus check --json` prints them in the
//! `nxs-checkers-v1` shape that other NEXUS programs read (docs/files/checker-results.md).
//!
//! Security controls: no checker starts a program, opens another file or uses the network (CWE-78, CWE-22, CWE-918).
//! Size is capped by [`MAX_BYTES`], YAML goes through the event parser, so an alias is never expanded (CWE-400,
//! CWE-776), nesting is capped (CWE-674), messages have control characters removed and are shortened (CWE-117,
//! CWE-150), and at most [`MAX_PROBLEMS`] are kept per file. NIST SI-10, SSDF PW.8.
//!
//! Dependencies: nexus-sheet (`.nxs`), serde_json, yaml-rust2 (event parser); the licence pool rule is the runtime's
//! own source file, so there is one rule and not two.

use std::path::Path;

use serde_json::{json, Value};
use yaml_rust2::parser::{Event, Parser};

/// The one licence pool rule (nexus-p2p-profile). Included as source: the crate itself would bring the HTTP server.
#[path = "../../../crates/nexus-p2p-profile/src/licence_pool.rs"]
#[allow(dead_code)]
mod licence_pool;

/// Largest file that is checked.
pub const MAX_BYTES: u64 = 4 << 20;
/// Most problems kept per file.
pub const MAX_PROBLEMS: usize = 50;
/// Most files of one `nexus check`.
pub const MAX_FILES: usize = 1_000;
/// Deepest nesting of a YAML document.
const MAX_DEPTH: usize = 64;
/// Most YAML parser events read.
const MAX_EVENTS: usize = 500_000;

/// One problem in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// 1-based; 0 when the problem has no place (a missing key).
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub help: Option<String>,
}

impl Problem {
    /// SECURITY: file text can appear in a message, so it is cleaned and shortened here (CWE-117, CWE-150).
    fn new(line: usize, column: usize, message: impl AsRef<str>, help: Option<&str>) -> Self {
        let clean = |s: &str| s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect::<String>();
        Problem { line, column, message: clean(message.as_ref()), help: help.map(clean) }
    }

    /// `12:4: message` and the hint on its own line.
    pub fn text(&self) -> String {
        let place = if self.line > 0 { format!("{}:{}: ", self.line, self.column) } else { String::new() };
        match &self.help {
            Some(h) => format!("{place}{}\n  help: {h}", self.message),
            None => format!("{place}{}", self.message),
        }
    }
}

/// One checker of the registry.
pub struct Checker {
    /// Stable name, shown to people and written in results.
    pub name: &'static str,
    /// What it covers, in one line.
    pub covers: &'static str,
    /// True for a file name (lower case, without folders) it checks. First match in [`REGISTRY`] wins.
    takes: fn(&str) -> bool,
    run: fn(&str) -> Vec<Problem>,
}

/// Every checker, most specific first.
pub const REGISTRY: &[Checker] = &[
    Checker { name: "sheet", covers: "`.nxs` sheets: units, formulas and every cell", takes: |n| n.ends_with(".nxs"), run: sheet },
    Checker {
        name: "model-file",
        covers: "`.nxm`, `.gguf`, `.safetensors`, `.nexus`: a model file is binary, so text is never one",
        takes: |n| [".nxm", ".gguf", ".safetensors", ".nexus"].iter().any(|e| n.ends_with(e)),
        run: model_file,
    },
    Checker {
        name: "sweep-settings",
        covers: "`retrieval-settings.json`: sweep mode, order and limits",
        takes: |n| n == "retrieval-settings.json",
        run: |t| parsed_json(t, sweep_settings),
    },
    Checker {
        name: "json",
        covers: "`.json`: syntax, and the licence pool in it when there is one",
        // Editors allow comments in these files, so plain JSON rules would refuse good ones.
        takes: |n| n.ends_with(".json") && !n.starts_with("tsconfig") && !n.starts_with("jsconfig") && n != "devcontainer.json" && !JSON_WITH_COMMENTS.contains(&n),
        run: |t| parsed_json(t, licence_pools),
    },
    Checker { name: "yaml", covers: "`.yaml`, `.yml`: syntax", takes: |n| n.ends_with(".yaml") || n.ends_with(".yml"), run: yaml },
];

/// VS Code's own settings files.
const JSON_WITH_COMMENTS: [&str; 6] = ["settings.json", "launch.json", "tasks.json", "extensions.json", "keybindings.json", "c_cpp_properties.json"];

/// The checker of a file name, if there is one.
pub fn checker_for(path: &str) -> Option<&'static Checker> {
    let name = path.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    REGISTRY.iter().find(|c| (c.takes)(&name))
}

/// Checks `text` as the file `path`. `None` when no checker covers it; an empty list means it is clean.
pub fn check_text(path: &str, text: &str) -> Option<Vec<Problem>> {
    let c = checker_for(path)?;
    if text.len() as u64 > MAX_BYTES {
        return Some(vec![Problem::new(0, 0, format!("larger than {} MiB, not checked", MAX_BYTES >> 20), None)]);
    }
    let mut found = (c.run)(text.strip_prefix('\u{feff}').unwrap_or(text));
    found.truncate(MAX_PROBLEMS);
    Some(found)
}

/// Reads and checks one file. `Ok(None)` when no checker covers it.
///
/// # Errors
/// Not a plain file (links are refused, CWE-59), too large or not UTF-8 text.
pub fn check_file(path: &Path) -> Result<Option<Vec<Problem>>, String> {
    let name = path.to_string_lossy();
    if checker_for(&name).is_none() {
        return Ok(None);
    }
    let m = std::fs::symlink_metadata(path).map_err(|_| "cannot be read".to_string())?;
    if !m.is_file() || m.len() > MAX_BYTES {
        return Err(format!("not a plain file of at most {} MiB", MAX_BYTES >> 20));
    }
    let bytes = std::fs::read(path).map_err(|_| "cannot be read".to_string())?;
    match String::from_utf8(bytes) {
        Ok(t) => Ok(check_text(&name, &t)),
        // A real model file is binary: that is what it should be, and its own tools check it.
        Err(_) if checker_for(&name).is_some_and(|c| c.name == "model-file") => Ok(None),
        Err(_) => Err("not UTF-8 text".into()),
    }
}

fn sheet(text: &str) -> Vec<Problem> {
    let mut book = nexus_sheet::Book::parse(text);
    book.calculate().iter().map(|d| Problem::new(d.line, d.col, &d.msg, d.help.as_deref())).collect()
}

fn model_file(_: &str) -> Vec<Problem> {
    vec![Problem::new(0, 0, "a model file is binary and can't be written as text", Some("make it with `nexus-runtime` or `nexus-weightpack`, and remove this file"))]
}

/// Syntax first; `more` looks at the content of a file that parses.
fn parsed_json(text: &str, more: fn(&Value) -> Vec<Problem>) -> Vec<Problem> {
    // serde_json refuses nesting deeper than 128 by itself (CWE-674).
    match serde_json::from_str::<Value>(text) {
        Ok(v) => more(&v),
        Err(e) => {
            // The place is its own field, so it is cut from serde's sentence.
            let msg = e.to_string();
            let msg = msg.split(" at line ").next().unwrap_or("not valid JSON");
            vec![Problem::new(e.line(), e.column(), format!("not valid JSON: {msg}"), Some("JSON has no comments and no comma after the last item; names and texts are in double quotes"))]
        }
    }
}

/// Checks every `nexus_licence_pool` in the file with the rule the server uses.
fn licence_pools(v: &Value) -> Vec<Problem> {
    let mut out = vec![];
    let mut open = vec![v];
    while let Some(v) = open.pop() {
        match v {
            Value::Object(m) => {
                if let Some(Err(e)) = m.get("nexus_licence_pool").map(licence_pool::parse_licence_pool) {
                    out.push(Problem::new(0, 0, e, None));
                }
                open.extend(m.values());
            }
            Value::Array(a) => open.extend(a),
            _ => {}
        }
        if out.len() >= MAX_PROBLEMS {
            break;
        }
    }
    out
}

/// What a sweep setting may hold.
enum Rule {
    Bool,
    Whole(u64, u64),
    OneOf(&'static [&'static str]),
}

/// The keys of `profile` in `retrieval-settings.json`. A test keeps this equal to
/// docs/configuration/retrieval-settings.md; the runtime's own reader (retrieval_settings.rs) has the last word.
const SWEEP_KEYS: &[(&str, Rule)] = &[
    ("mode", Rule::OneOf(&["full", "cycles", "until_answered", "incremental"])),
    ("order", Rule::OneOf(&["ranked", "sequential", "stratified", "random", "hotspot", "antithetic"])),
    ("schedule", Rule::OneOf(&["fixed", "doubling"])),
    ("slices_per_cycle", Rule::Whole(1, 64)),
    ("cycles", Rule::Whole(1, 256)),
    ("max_cycles", Rule::Whole(1, 256)),
    ("max_new_tokens", Rule::Whole(16, 1024)),
    ("confirm", Rule::Bool),
    ("carry_notes", Rule::Bool),
    ("carry_state", Rule::Bool),
    ("max_prompt_tokens", Rule::Whole(256, 1_048_576)),
];

fn sweep_settings(v: &Value) -> Vec<Problem> {
    let mut out = vec![];
    let mut say = |m: String, h: Option<&str>| out.push(Problem::new(0, 0, m, h));
    let Some(top) = v.as_object() else {
        return vec![Problem::new(0, 0, "the file must be one JSON object", None)];
    };
    for (k, v) in top {
        match (k.as_str(), v) {
            ("allow_model_defaults", Value::Bool(_)) | ("profile", Value::Object(_)) => {}
            ("allow_model_defaults", _) => say("`allow_model_defaults` must be true or false".into(), None),
            ("profile", _) => say("`profile` must be an object".into(), None),
            _ => say(format!("unknown key `{k}`"), Some("the keys are `profile` and `allow_model_defaults`")),
        }
    }
    let empty = serde_json::Map::new();
    let profile = top.get("profile").and_then(Value::as_object).unwrap_or(&empty);
    let known: Vec<&str> = SWEEP_KEYS.iter().map(|(k, _)| *k).collect();
    for (k, v) in profile {
        let Some((_, rule)) = SWEEP_KEYS.iter().find(|(n, _)| n == k) else {
            say(format!("unknown key `profile.{k}`"), Some(&format!("the keys are {}", known.join(", "))));
            continue;
        };
        match rule {
            Rule::Bool if !v.is_boolean() => say(format!("`profile.{k}` must be true or false"), None),
            Rule::Whole(lo, hi) if !v.as_u64().is_some_and(|n| (*lo..=*hi).contains(&n)) => {
                say(format!("`profile.{k}` must be a whole number from {lo} to {hi}"), None);
            }
            Rule::OneOf(names) if !v.as_str().is_some_and(|s| names.contains(&s)) => {
                say(format!("`profile.{k}` must be one of {}", names.join(", ")), None);
            }
            _ => {}
        }
    }
    if profile.get("mode").and_then(Value::as_str) == Some("cycles") && !profile.contains_key("cycles") {
        say("mode `cycles` needs `profile.cycles`".into(), None);
    }
    out
}

fn yaml(text: &str) -> Vec<Problem> {
    let mut p = Parser::new_from_str(text);
    let mut depth = 0usize;
    for _ in 0..MAX_EVENTS {
        match p.next_token() {
            Err(e) => {
                let m = e.marker();
                return vec![Problem::new(m.line(), m.col() + 1, format!("not valid YAML: {}", e.info()), None)];
            }
            Ok((Event::StreamEnd, _)) => return vec![],
            Ok((Event::MappingStart(..) | Event::SequenceStart(..), m)) => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return vec![Problem::new(m.line(), m.col() + 1, format!("nested deeper than {MAX_DEPTH} levels"), None)];
                }
            }
            Ok((Event::MappingEnd | Event::SequenceEnd, _)) => depth = depth.saturating_sub(1),
            Ok(_) => {}
        }
    }
    vec![Problem::new(0, 0, "too long to check", None)]
}

/// The results of `nexus check --json`.
fn to_json(results: &[(String, &str, Vec<Problem>)]) -> Value {
    json!({
        "format": "nxs-checkers-v1",
        "clean": results.iter().all(|(_, _, p)| p.is_empty()),
        "files": results.iter().map(|(f, c, p)| json!({
            "file": f, "checker": c,
            "problems": p.iter().map(|p| json!({
                "line": p.line, "column": p.column, "message": p.message, "help": p.help,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

const USAGE: &str = "usage:\n  nexus check FILE... [--json]   check structured files; every problem with its line and what to write instead\n  nexus check --list              the checkers and what each covers\nExit codes: 0 clean, 1 a file has problems or could not be read, 2 usage error. A file no checker covers is named\nand does not fail the check.";

/// `nexus check`: returns the exit code.
pub fn cli_main(args: &[String]) -> u8 {
    let json = args.iter().any(|a| a == "--json");
    let files: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let options: Vec<&str> = args.iter().map(String::as_str).filter(|a| a.starts_with("--")).collect();
    if options == ["--list"] && files.is_empty() {
        for c in REGISTRY {
            println!("{:<15} {}", c.name, c.covers);
        }
        return 0;
    }
    if options == ["--help"] {
        println!("{USAGE}");
        return 0;
    }
    if files.is_empty() || files.len() > MAX_FILES || options.iter().any(|o| *o != "--json") {
        eprintln!("{USAGE}");
        return 2;
    }
    let mut results: Vec<(String, &str, Vec<Problem>)> = vec![];
    for f in files {
        match check_file(Path::new(f)) {
            Ok(Some(p)) => results.push((f.clone(), checker_for(f).map_or("", |c| c.name), p)),
            Ok(None) => eprintln!("{f}: no checker for this kind of file"),
            Err(e) => results.push((f.clone(), checker_for(f).map_or("", |c| c.name), vec![Problem::new(0, 0, e, None)])),
        }
    }
    let clean = results.iter().all(|(_, _, p)| p.is_empty());
    if json {
        println!("{}", to_json(&results));
    } else {
        for (f, c, p) in &results {
            if p.is_empty() {
                println!("{f}: clean ({c})");
            }
            for p in p {
                println!("{f}:{}", p.text());
            }
        }
    }
    u8::from(!clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs(path: &str, text: &str) -> Vec<String> {
        check_text(path, text).unwrap().iter().map(Problem::text).collect()
    }

    #[test]
    fn each_kind_of_file_has_its_checker() {
        let name = |p: &str| checker_for(p).map(|c| c.name);
        assert_eq!(name("a/b/Runs.NXS"), Some("sheet"));
        assert_eq!(name("x\\retrieval-settings.json"), Some("sweep-settings"));
        assert_eq!(name("package.json"), Some("json"));
        assert_eq!(name("m.nxm"), Some("model-file"));
        assert_eq!(name(".github/workflows/ci.yml"), Some("yaml"));
        for none in ["tsconfig.json", "tsconfig.base.json", ".vscode/settings.json", "main.rs", "README.md", "json"] {
            assert_eq!(name(none), None, "{none}");
        }
    }

    #[test]
    fn problems_have_a_place_and_a_hint() {
        let m = msgs("t.nxs", "sheet S\n\nA : Number ms\nB : Number GB\n\n| A | B | C |\n| - | - | - |\n| 5 | 1 | * |\n\nC := A + B\n");
        assert!(m[0].starts_with("10:8: ") && m[0].contains("Time and Data"), "{m:?}");
        let m = msgs("a.json", "{\n  \"a\": 1,\n}");
        assert!(m[0].starts_with("3:1: not valid JSON") && m[0].contains("help:"), "{m:?}");
        let m = msgs("a.yml", "a: 1\nb: [1, 2\nc: 3\n");
        assert!(m[0].contains("not valid YAML") && !m[0].starts_with("0:"), "{m:?}");
        assert_eq!(msgs("m.nxm", "{}").len(), 1);
        for (f, ok) in [("a.json", "\u{feff}{\"a\": [1]}"), ("a.yml", "a: &x 1\nb: *x\n---\nc: 2\n"), ("a.nxs", "const A = 1s\n")] {
            assert_eq!(msgs(f, ok), Vec::<String>::new(), "{f}");
        }
    }

    #[test]
    fn licence_pools_and_sweep_settings_are_checked_by_content() {
        assert!(msgs("r.json", r#"{"x":[{"nexus_licence_pool":{"exclude":["a"]}}]}"#).is_empty());
        assert_eq!(msgs("r.json", r#"{"x":[{"nexus_licence_pool":{"include":["a"]}}]}"#).len(), 1);
        let f = "retrieval-settings.json";
        assert!(msgs(f, r#"{"profile":{"mode":"until_answered","slices_per_cycle":3,"confirm":false},"allow_model_defaults":true}"#).is_empty());
        let m = msgs(f, r#"{"profile":{"mode":"all","slices_per_cycle":65,"confirm":1,"cylces":2},"more":1}"#);
        assert_eq!(m.len(), 5, "{m:?}");
        assert_eq!(msgs(f, r#"{"profile":{"mode":"cycles"}}"#).len(), 1);
    }

    /// The table above and the documented keys are the same set.
    #[test]
    fn sweep_keys_match_the_documentation() {
        let doc = include_str!("../../../docs/configuration/retrieval-settings.md");
        let mut in_doc: Vec<&str> = doc.lines().filter_map(|l| l.strip_prefix("| `profile.")?.split('`').next()).collect();
        let mut here: Vec<&str> = SWEEP_KEYS.iter().map(|(k, _)| *k).collect();
        in_doc.sort_unstable();
        here.sort_unstable();
        assert_eq!(here, in_doc);
    }

    /// Hostile files end quickly and their text can't reach a terminal as escapes (CWE-150, CWE-400, CWE-776).
    #[test]
    fn hostile_files_are_bounded_and_cleaned() {
        assert_eq!(msgs("d.json", &"[".repeat(100_000)).len(), 1);
        assert_eq!(msgs("d.yml", &"[".repeat(100_000)).len(), 1);
        // The alias bomb parses as events only: no memory grows, so it is simply valid text.
        let mut bomb = String::from("a0: &a0 [x]\n");
        for i in 1..60 {
            bomb.push_str(&format!("a{i}: &a{i} [*a{p}, *a{p}, *a{p}]\n", p = i - 1));
        }
        assert!(msgs("b.yml", &bomb).is_empty());
        assert!(msgs("e.nxs", "\u{1b}[2J oops\n").iter().all(|m| !m.contains('\u{1b}')));
        let many = "x\n".repeat(5_000);
        assert!(msgs("m.nxs", &many).len() <= MAX_PROBLEMS);
        assert_eq!(msgs("big.json", &" ".repeat(MAX_BYTES as usize + 1)).len(), 1);
    }
}
