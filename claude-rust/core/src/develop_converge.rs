//! File: claude-rust/core/src/develop_converge.rs
//!
//! Purpose: NTI-82, the Develop board's "Converge" step (idea from spec-kit's converge, BMAD's planning depth and
//! superpowers' test-first rule; ideas only, no code taken). It compares the code in a project's attached folder
//! with the project's plan, todo, goal and roadmap items and their **acceptance lines**, and appends what is left as
//! new triage items, so a board that says "done" cannot drift away from the code unnoticed.
//!
//! Acceptance lines live in an item's detail or checklist, one per line, in a small fixed grammar:
//! - `file: PATH` - a file at that path (relative to the folder) exists;
//! - `symbol: NAME` - a definition of NAME exists in a code file (`fn`, `def`, `class`, `function`, `struct`, `enum`,
//!   `trait`, `interface`, `type`, `const`, `static`, `let`, `var`, `mod`, `func` followed by NAME);
//! - `test: NAME` or `test: "NAME"` - a test named NAME exists (a definition in a test file or right after a test
//!   attribute, or a `test("NAME"` / `it("NAME"` / `describe("NAME"` call);
//! - `text: "LITERAL" in PATH` - that file contains the literal text;
//! - `check: NAME` - the project's board check NAME last passed with the command the person approved.
//!
//! An item is **built** when every acceptance line holds, **left** when one does not, and **unchecked** when it has
//! no acceptance lines (never added: converge adds only what it can show is missing). For each left item without an
//! open "Left: ..." item yet, converge adds one (kind todo, state triage, parent = the item) whose checklist lists the
//! missing lines; with "require a failing test" and no `test:` line, its first line asks for a failing test. The
//! report also gives the change size: `none`, `fast` (at most 2 items and 3 files) or `full`; the person picks.
//!
//! Inputs: the board (owner-only file), the attached folder (untrusted content), options. Outputs: a report and new
//! board items. Trust boundaries: folder content -> this module (read only) -> board.
//!
//! Security controls:
//! - Read only and no execution (CWE-78, CWE-94): converge never runs a command, a build or a test; `check:` lines
//!   read the board's recorded, person-approved runs (crate::develop::check_passed).
//! - Folder reads use crate::workspace's walker and reader: no links followed, secret files skipped, text only, every
//!   read inside the folder (CWE-22, CWE-59); counts and bytes are capped (CWE-400).
//! - Acceptance paths must be plain relative paths (no `..`, no absolute paths, no backslashes) and names must be
//!   identifiers; anything else is not an acceptance line (CWE-20). No pattern is built from input: matching is token
//!   and substring comparison (no ReDoS, CWE-1333).
//! - New items go through crate::develop::apply("itemAdd") as the calling actor, so every board rule, cap and log
//!   line applies (NIST AC-3, AU-2); converge never changes or closes an existing item.
//!
//! Dependencies: crate::develop, crate::workspace, serde_json.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use serde_json::{json, Value};

use crate::develop::{self, Actor, Board, DevelopStore, Item, R};

/// Title prefix of the items converge adds; items with it are not checked again (they carry their parent's lines).
pub const LEFT_PREFIX: &str = "Left: ";
/// Most acceptance lines read from one item.
pub const MAX_ACCEPT_PER_ITEM: usize = 32;
/// Most items checked in one converge.
pub const MAX_ITEMS_CHECKED: usize = 2_000;
/// Most file names the folder walk looks at.
pub const MAX_FILES: usize = 100_000;
/// Most bytes of code read to find definitions and tests.
pub const MAX_SCAN_BYTES: usize = 48 * 1024 * 1024;
/// Most characters in an acceptance path or literal.
const MAX_ACCEPT_CHARS: usize = 400;
/// Item kinds converge looks at.
const KINDS: [&str; 4] = ["plan", "todo", "goal", "roadmap"];
/// Words that introduce a definition when followed by its name.
const DEF_WORDS: [&str; 15] = [
    "fn", "def", "class", "function", "struct", "enum", "trait", "interface", "type", "const", "static", "let", "var",
    "mod", "func",
];
/// File endings read for definitions and tests.
const CODE_EXTS: [&str; 22] = [
    "rs", "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "go", "java", "kt", "swift", "cs", "c", "h", "cc", "cpp",
    "hpp", "rb", "php", "sh", "zig",
];

/// One acceptance line.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Accept {
    File(String),
    Symbol(String),
    Test(String),
    Text { needle: String, path: String },
    Check(String),
}

impl Accept {
    /// The line in its canonical form (shown in reports and checklists).
    pub fn line(&self) -> String {
        match self {
            Accept::File(p) => format!("file: {p}"),
            Accept::Symbol(n) => format!("symbol: {n}"),
            Accept::Test(n) if valid_ident(n) => format!("test: {n}"),
            Accept::Test(n) => format!("test: \"{n}\""),
            Accept::Text { needle, path } => format!("text: \"{needle}\" in {path}"),
            Accept::Check(n) => format!("check: {n}"),
        }
    }

    /// The folder file this line names, if any (for the change size).
    fn path(&self) -> Option<&str> {
        match self {
            Accept::File(p) | Accept::Text { path: p, .. } => Some(p),
            _ => None,
        }
    }
}

/// A plain relative path: `/`-separated, no empty, `.` or `..` parts, no backslash, no leading `/`, no control
/// characters, at most 400 characters.
///
/// Security: keeps every acceptance path inside the folder before the reader's own checks (CWE-22).
pub fn valid_rel(p: &str) -> bool {
    !p.is_empty()
        && p.chars().count() <= MAX_ACCEPT_CHARS
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.chars().any(char::is_control)
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
}

/// An identifier: a letter or `_`, then letters, digits or `_`, at most 128 characters.
pub fn valid_ident(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f.is_ascii_alphabetic() || f == '_')
        && s.len() <= 128
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// Parses one line of an item's detail or checklist. None when it is not an acceptance line.
pub fn parse_line(line: &str) -> Option<Accept> {
    let mut t = line.trim();
    // List and checkbox markers in front are fine: "- file: x", "* [ ] test: y", "[x] symbol: z".
    for p in ["- ", "* ", "+ "] {
        if let Some(r) = t.strip_prefix(p) {
            t = r.trim_start();
        }
    }
    for p in ["[ ] ", "[x] ", "[X] "] {
        if let Some(r) = t.strip_prefix(p) {
            t = r.trim_start();
        }
    }
    let (key, rest) = t.split_once(':')?;
    let rest = rest.trim().trim_matches('`').trim();
    match key.trim().to_ascii_lowercase().as_str() {
        "file" => valid_rel(rest).then(|| Accept::File(rest.to_string())),
        "symbol" => valid_ident(rest).then(|| Accept::Symbol(rest.to_string())),
        // A test name is an identifier, or a quoted name for `test("...")`-style tests.
        "test" => match rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            Some(q) => {
                (!q.is_empty() && q.chars().count() <= 200 && !q.chars().any(char::is_control) && !q.contains('"'))
                    .then(|| Accept::Test(q.to_string()))
            }
            None => valid_ident(rest).then(|| Accept::Test(rest.to_string())),
        },
        "check" => {
            let name = rest.trim_matches('"');
            (!name.is_empty() && name.chars().count() <= 200 && !name.chars().any(char::is_control))
                .then(|| Accept::Check(name.to_string()))
        }
        "text" => {
            // text: "LITERAL" in PATH  (the literal is between the first and the last quote before " in ").
            let body = rest.strip_prefix('"')?;
            let close = body.rfind("\" in ")?;
            let needle = &body[..close];
            let path = body[close + 5..].trim().trim_matches('`');
            (!needle.is_empty()
                && needle.chars().count() <= MAX_ACCEPT_CHARS
                && !needle.chars().any(char::is_control)
                && valid_rel(path))
            .then(|| Accept::Text {
                needle: needle.to_string(),
                path: path.to_string(),
            })
        }
        _ => None,
    }
}

/// The acceptance lines of an item (detail lines, then checklist lines), without repeats, at most 32.
pub fn acceptance(it: &Item) -> Vec<Accept> {
    let mut out: Vec<Accept> = Vec::new();
    for line in it.detail.lines().chain(it.checklist.iter().map(|l| l.text.as_str())) {
        if let Some(a) = parse_line(line) {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        if out.len() >= MAX_ACCEPT_PER_ITEM {
            break;
        }
    }
    out
}

/// What converge learned from the folder.
#[derive(Debug, Default)]
pub struct CodeIndex {
    pub files: HashSet<String>,
    pub defs: HashSet<String>,
    pub tests: HashSet<String>,
    pub files_read: usize,
    /// Code files not read: over the 1 MiB per-file cap, or not readable as text (their names are not definitions).
    pub not_read: usize,
    pub truncated: bool,
}

/// Splits a line into identifier tokens.
fn idents(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
}

/// True for a path that looks like a test file or lives in a test folder.
fn testish(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    low.split('/').any(|s| s.contains("test") || s.contains("spec"))
}

/// Adds the string names of `test("..."`, `it("..."` and `describe("..."` calls on one line.
fn string_tests(line: &str, tests: &mut HashSet<String>) {
    for call in ["test(", "it(", "describe("] {
        let mut from = 0;
        while let Some(i) = line[from..].find(call) {
            let at = from + i;
            from = at + call.len();
            // The call name must start a word (so `submit(` is not `it(`).
            if line[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                continue;
            }
            let rest = &line[from..];
            let Some(q) = rest.chars().next().filter(|c| matches!(c, '"' | '\'' | '`')) else {
                continue;
            };
            if let Some(end) = rest[1..].find(q) {
                let name = &rest[1..1 + end];
                if !name.is_empty() && name.len() <= 200 {
                    tests.insert(name.to_string());
                }
            }
        }
    }
}

/// Reads one code file's definitions and tests into the index.
fn scan_code(rel: &str, text: &str, idx: &mut CodeIndex) {
    let test_file = testish(rel);
    // Lines left in which a definition counts as a test because a test attribute came just before it.
    let mut after_attr = 0u8;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("#[test]")
            || t.starts_with("#[tokio::test")
            || t.starts_with("@Test")
            || t.starts_with("@pytest")
            || t.starts_with("[Test]")
            || t.starts_with("[Fact]")
        {
            after_attr = 4;
            continue;
        }
        let toks: Vec<&str> = idents(line).take(64).collect();
        for w in toks.windows(2) {
            if DEF_WORDS.contains(&w[0]) && valid_ident(w[1]) {
                idx.defs.insert(w[1].to_string());
                if test_file || after_attr > 0 {
                    idx.tests.insert(w[1].to_string());
                }
            }
        }
        string_tests(line, &mut idx.tests);
        after_attr = after_attr.saturating_sub(1);
    }
}

/// Lists the folder (and, when `need_code`, reads its code files for definitions and tests).
///
/// Security: crate::workspace's walker and reader (no links, secret files skipped, text only, 1 MiB per file);
/// file count and total bytes capped (CWE-400).
pub fn index(root: &Path, need_code: bool) -> CodeIndex {
    let mut idx = CodeIndex::default();
    let mut code: Vec<(String, usize)> = Vec::new();
    let mut seen = 0usize;
    crate::workspace::walk_files(root, &mut |rel, bytes| {
        seen += 1;
        if seen > MAX_FILES {
            idx.truncated = true;
            return false;
        }
        idx.files.insert(rel.to_string());
        let ext = rel
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        if need_code && CODE_EXTS.contains(&ext.as_str()) {
            if (bytes as usize) <= crate::workspace::MAX_READ_BYTES {
                code.push((rel.to_string(), bytes as usize));
            } else {
                // Counted so the report says that a "no definition found" may come from a file too large to read.
                idx.not_read += 1;
            }
        }
        true
    });
    let mut total = 0usize;
    for (rel, bytes) in code {
        if total + bytes > MAX_SCAN_BYTES {
            idx.truncated = true;
            break;
        }
        total += bytes;
        // SECURITY: workspace::read keeps the read inside the folder and refuses links and non-text (CWE-22, CWE-59).
        match crate::workspace::read(root, &rel) {
            Ok(doc) => {
                idx.files_read += 1;
                scan_code(&rel, doc["text"].as_str().unwrap_or(""), &mut idx);
            }
            Err(_) => idx.not_read += 1,
        }
    }
    idx
}

/// Whether one acceptance line holds, with a short reason when it does not.
pub fn holds(a: &Accept, root: &Path, idx: &CodeIndex, b: &Board, project: &str) -> Result<(), &'static str> {
    match a {
        Accept::File(p) => idx.files.contains(p).then_some(()).ok_or("file not found"),
        Accept::Symbol(n) => idx.defs.contains(n).then_some(()).ok_or("no definition found"),
        Accept::Test(n) => idx.tests.contains(n).then_some(()).ok_or("no test with this name"),
        Accept::Text { needle, path } => {
            if !idx.files.contains(path) {
                return Err("file not found");
            }
            match crate::workspace::read(root, path) {
                Ok(doc) if doc["text"].as_str().is_some_and(|t| t.contains(needle.as_str())) => Ok(()),
                Ok(_) => Err("text not in the file"),
                Err(_) => Err("file not readable as text"),
            }
        }
        Accept::Check(n) => match b.checks.iter().find(|c| c.project_id == project && &c.name == n) {
            Some(c) if develop::check_passed(c) => Ok(()),
            Some(_) => Err("check has not passed with its approved command"),
            None => Err("no check with this name"),
        },
    }
}

/// Converge options.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Ask for a failing test first on left items that name no `test:` line.
    pub require_failing_test: bool,
    /// Report only; add nothing.
    pub dry_run: bool,
}

/// One left item, before it is written.
struct Left {
    id: String,
    title: String,
    missing: Vec<(String, &'static str)>,
    has_test_line: bool,
}

/// The open "Left: ..." item converge added under `parent` earlier, if any (not done, not cancelled).
fn open_left_child<'a>(b: &'a Board, parent: &str) -> Option<&'a Item> {
    b.items.iter().find(|x| {
        x.parent_id.as_deref() == Some(parent)
            && x.title.starts_with(LEFT_PREFIX)
            && x.state != "done"
            && x.state != "cancelled"
    })
}

/// The change size: `none`, `fast` (at most 2 items and 3 files) or `full`.
pub fn lane(items: usize, files: usize) -> &'static str {
    match (items, files) {
        (0, _) => "none",
        (i, f) if i <= 2 && f <= 3 => "fast",
        _ => "full",
    }
}

/// Runs converge for one project against `root` and, unless `dry_run`, adds the left items to the board.
/// @param root the attached folder in canonical form (links resolved); the file checks refuse every file otherwise.
/// @returns the report and the board revision.
/// @throws a fixed error text when the project does not exist or the board cannot be read or written.
///
/// Security: read-only on the folder; items are added through develop::apply as `actor` (see the file header).
pub fn converge(store: &DevelopStore, actor: Actor, project: &str, root: &Path, opt: Options) -> R<(Value, u64)> {
    let b = store.load()?;
    develop::project_exists(&b, project)?;
    let items: Vec<&Item> = b
        .items
        .iter()
        .filter(|it| {
            it.project_id == project
                && KINDS.contains(&it.kind.as_str())
                && it.state != "cancelled"
                && !it.title.starts_with(LEFT_PREFIX)
        })
        .take(MAX_ITEMS_CHECKED)
        .collect();
    let lines: Vec<Vec<Accept>> = items.iter().map(|it| acceptance(it)).collect();
    let need_code = lines
        .iter()
        .flatten()
        .any(|a| matches!(a, Accept::Symbol(_) | Accept::Test(_)));
    let idx = index(root, need_code);

    let (mut built, mut unchecked, mut left) = (Vec::new(), Vec::new(), Vec::<Left>::new());
    let mut files: BTreeSet<String> = BTreeSet::new();
    for (it, acc) in items.iter().zip(&lines) {
        if acc.is_empty() {
            unchecked.push(json!({ "id": it.id, "title": it.title, "state": it.state }));
            continue;
        }
        let failed: Vec<(&Accept, &'static str)> = acc
            .iter()
            .filter_map(|a| holds(a, root, &idx, &b, project).err().map(|why| (a, why)))
            .collect();
        if failed.is_empty() {
            // A "Left:" item from an earlier converge stays open until the person closes it; the report names it.
            let open_left = open_left_child(&b, &it.id).map(|c| c.id.clone());
            built.push(json!({
                "id": it.id, "title": it.title, "state": it.state, "lines": acc.len(), "openLeft": open_left,
            }));
        } else {
            files.extend(failed.iter().filter_map(|(a, _)| a.path().map(str::to_string)));
            let missing = failed.iter().map(|(a, why)| (a.line(), *why)).collect();
            left.push(Left {
                id: it.id.clone(),
                title: it.title.clone(),
                missing,
                has_test_line: acc.iter().any(|a| matches!(a, Accept::Test(_))),
            });
        }
    }
    let lane_ = lane(left.len(), files.len());

    // Writes happen under the board lock on a fresh copy; an item removed meanwhile is skipped.
    let write = |b: &mut Board, now: f64| -> R<Vec<Value>> {
        let mut out = Vec::new();
        for l in &left {
            let state = b.items.iter().find(|x| x.id == l.id).map(|x| x.state.clone());
            let open_child = open_left_child(b, &l.id);
            let mut row = json!({
                "id": l.id,
                "title": l.title,
                "state": state,
                "missing": l.missing.iter().map(|(line, why)| json!({ "line": line, "why": why })).collect::<Vec<_>>(),
                "added": Value::Null,
                "alreadyListed": open_child.map(|c| c.id.clone()),
            });
            if opt.dry_run || state.is_none() || open_child.is_some() {
                out.push(row);
                continue;
            }
            let mut checklist: Vec<Value> = Vec::new();
            if opt.require_failing_test && !l.has_test_line {
                checklist.push(json!(
                    "Write a test that fails until this is built, and add a test: line for it"
                ));
            }
            checklist.extend(l.missing.iter().map(|(line, _)| json!(line)));
            checklist.truncate(develop::MAX_LIST);
            let title: String = format!("{LEFT_PREFIX}{}", l.title)
                .chars()
                .take(develop::MAX_TITLE)
                .collect();
            let detail =
                format!(
                "Converge found acceptance lines of \u{201c}{}\u{201d} that the attached folder does not meet yet:\n{}",
                l.title.chars().take(200).collect::<String>(),
                l.missing.iter().map(|(line, why)| format!("- {line} ({why})")).collect::<Vec<_>>().join("\n")
            );
            let payload = json!({
                "projectId": project, "kind": "todo", "state": "triage", "title": title,
                "detail": detail.chars().take(develop::MAX_DETAIL).collect::<String>(),
                "parentId": l.id, "checklist": checklist,
            });
            let v = develop::apply(b, actor, "itemAdd", &payload, now)?;
            row["added"] = v["id"].clone();
            out.push(row);
        }
        Ok(out)
    };
    let adds_any = !opt.dry_run && !left.is_empty();
    let (left_rows, rev) = if adds_any {
        store.update_as(actor, "converge", project, write)?
    } else {
        let mut copy = b.clone();
        (write(&mut copy, develop::now_ms())?, b.rev)
    };
    let added = left_rows.iter().filter(|r| !r["added"].is_null()).count();
    Ok((
        json!({
            "projectId": project,
            "checked": items.len(),
            "built": built,
            "left": left_rows,
            "unchecked": unchecked,
            "added": added,
            "lane": lane_,
            "size": { "items": left.len(), "files": files.len() },
            "filesRead": idx.files_read,
            "codeNotRead": idx.not_read,
            "truncated": idx.truncated,
            "dryRun": opt.dry_run,
        }),
        rev,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acceptance_lines_follow_the_grammar_only() {
        assert_eq!(parse_line("file: src/a.rs"), Some(Accept::File("src/a.rs".into())));
        assert_eq!(
            parse_line("- [ ] symbol: parse_header"),
            Some(Accept::Symbol("parse_header".into()))
        );
        assert_eq!(
            parse_line("* Test: `it_parses`"),
            Some(Accept::Test("it_parses".into()))
        );
        assert_eq!(
            parse_line("check: unit tests"),
            Some(Accept::Check("unit tests".into()))
        );
        assert_eq!(
            parse_line("test: \"sums the cart\""),
            Some(Accept::Test("sums the cart".into()))
        );
        assert_eq!(Accept::Test("sums the cart".into()).line(), "test: \"sums the cart\"");
        assert_eq!(
            parse_line("text: \"retry: 3\" in config/app.toml"),
            Some(Accept::Text {
                needle: "retry: 3".into(),
                path: "config/app.toml".into()
            })
        );
        for bad in [
            "file: ../etc/passwd",
            "file: /etc/passwd",
            "file: a\\b",
            "file: a//b",
            "symbol: a-b",
            "symbol: 9x",
            "test: x y",
            "text: retry in a.toml",
            "text: \"\" in a.toml",
            "Note: something",
            "file:",
        ] {
            assert_eq!(parse_line(bad), None, "{bad}");
        }
        assert_eq!(
            Accept::Text {
                needle: "a".into(),
                path: "b".into()
            }
            .line(),
            "text: \"a\" in b"
        );
    }

    #[test]
    fn definitions_and_tests_are_found_by_tokens() {
        let mut idx = CodeIndex::default();
        scan_code(
            "src/lib.rs",
            "pub fn parse_header(x: u8) {}\nstruct Frame;\n#[test]\nfn it_parses() {}\nlet total = 1;\nsubmit('x')\n",
            &mut idx,
        );
        scan_code(
            "tests/test_api.py",
            "async def test_login():\n    pass\nclass Api:\n",
            &mut idx,
        );
        scan_code(
            "web/a.test.ts",
            "describe(\"cart\", () => { it('adds one', () => {}) })\nexport function total() {}\n",
            &mut idx,
        );
        for d in ["parse_header", "Frame", "it_parses", "total", "test_login", "Api"] {
            assert!(idx.defs.contains(d), "{d}");
        }
        for t in ["it_parses", "test_login", "Api", "cart", "adds one", "total"] {
            assert!(idx.tests.contains(t), "{t}");
        }
        assert!(
            !idx.tests.contains("parse_header") && !idx.tests.contains("x"),
            "{:?}",
            idx.tests
        );
    }

    #[test]
    fn the_change_size_is_a_plain_rule() {
        assert_eq!(lane(0, 0), "none");
        assert_eq!(lane(2, 3), "fast");
        assert_eq!(lane(3, 1), "full");
        assert_eq!(lane(1, 4), "full");
    }
}
