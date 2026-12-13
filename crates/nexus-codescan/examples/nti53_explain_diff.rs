//! File: crates/nexus-codescan/examples/nti53_explain_diff.rs
//!
//! Purpose: NTI-53 study (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): an "explain layer" for a large
//! machine-made diff. It turns a unified diff into a dependency-ordered outline of the changed symbols and marks
//! each one so a reviewer knows where to look first:
//!
//! - `checked`: a test (changed in this diff, or already in the same crate) names the symbol.
//! - `reached`: no test names it, but a checked changed symbol uses it (directly or through others), so the
//!   tests run it indirectly (added after the first mutation check: 8 of 10 unmarked symbols were caught anyway).
//! - `assumed`: no test names it, but the author explained it (doc comment on it, the commit message, or a
//!   changed Markdown page names it).
//! - `unexplained`: neither; the reviewer has only the code.
//!
//! Callees come before callers (a symbol is listed after the changed symbols it uses), so the outline can be read
//! top to bottom.
//!
//! Usage: cargo run -p nexus-codescan --example nti53_explain_diff --release -- \
//!          --diff FILE.patch --root HEAD_TREE [--message FILE] [--json OUT.json] > outline.md
//!   FILE.patch   `git diff --unified=0 BASE HEAD` (the tool never runs git itself)
//!   HEAD_TREE    the checkout at HEAD (files are read to find the symbols around each changed line)
//!   --message    the commit message(s) of the range, plain text
//!   --json       optional machine-readable marks for the study's spot checks
//!
//! Inputs and trust boundaries: the diff, the tree and the message are untrusted data. Nothing is executed (no
//! git, no build: running git on an untrusted repository can execute filters, CWE-94). Paths from the diff are
//! accepted only if relative, without `..` or a leading `/` (CWE-22), and resolved under HEAD_TREE; links are not
//! followed; each file is capped at 4 MiB and the diff at 64 MiB (CWE-400). Output text is escaped for Markdown
//! table cells (`|` and backticks) so a crafted symbol name cannot break the outline.
//!
//! Dependencies: nexus-codescan only (the same scanners as the EMB-3 code graph and `nexus pack`).

use nexus_codescan::{clean, scan, Lang, Symbol};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const MAX_FILE: u64 = 4 << 20;
const MAX_DIFF: u64 = 64 << 20;
/// Names too generic to count as "the test names this symbol" without the parent type also appearing.
const GENERIC: &[&str] = &[
    "new", "open", "run", "get", "set", "from", "into", "default", "fmt", "drop", "len",
    "is_empty", "main", "name", "parse", "read", "write", "list", "add", "remove", "load", "save",
    "build", "init", "close",
];

/// One changed file from the diff: new-side changed line numbers, or None when the file was deleted.
struct FileChange {
    path: String,
    lines: Option<BTreeSet<usize>>,
    added_text: String,
}

/// SECURITY: accept only plain relative paths (no root, no `..`, no prefix) before joining (CWE-22).
fn safe_rel(p: &str) -> Option<PathBuf> {
    let pb = PathBuf::from(p);
    if p.is_empty() || pb.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(pb)
}

/// Reads a regular file (not a link) under `root`, capped; None if missing, too big or not a plain file.
fn read_capped(root: &Path, rel: &str) -> Option<Vec<u8>> {
    let full = root.join(safe_rel(rel)?);
    let md = fs::symlink_metadata(&full).ok()?; // SECURITY: never follow links out of the tree
    if !md.is_file() || md.len() > MAX_FILE {
        return None;
    }
    fs::read(full).ok()
}

/// Parses a unified diff (`--unified=0` or more) into per-file new-side changed lines and added text.
/// A file whose new side is `/dev/null` is recorded as deleted (lines None) under its old path.
fn parse_diff(text: &str) -> Vec<FileChange> {
    let mut out: Vec<FileChange> = Vec::new();
    let mut old_path = String::new();
    let mut cur_line = 0usize;
    let mut in_file = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("--- ") {
            old_path = rest.strip_prefix("a/").unwrap_or(rest).to_string();
            in_file = false;
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let new_path = rest.strip_prefix("b/").unwrap_or(rest).to_string();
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
            let last = out.last_mut().expect("in_file implies a file");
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

/// True if `word` occurs in `hay` as a whole identifier.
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

/// A changed symbol with its marks.
struct Changed {
    sym: Symbol,
    changed_lines: usize,
    is_test: bool,
    text: String,
    doc_comment: bool,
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

/// Does a doc comment sit directly above the symbol (skipping attributes)?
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

/// Crate or package folder of a path: the part before `/src/`, `/tests/`, `/examples/`, else its first two parts.
fn unit_of(p: &str) -> String {
    for k in ["/src/", "/tests/", "/examples/", "/benches/"] {
        if let Some(i) = p.find(k) {
            return p[..i].to_string();
        }
    }
    p.split('/').take(2).collect::<Vec<_>>().join("/")
}

/// Markdown table-cell escaping (`|`, backticks, newlines) so names cannot break the outline.
fn md(s: &str) -> String {
    s.replace('|', "\\|").replace('`', "'").replace('\n', " ")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let (Some(diff_p), Some(root)) = (get("--diff"), get("--root")) else {
        eprintln!("usage: --diff FILE.patch --root HEAD_TREE [--message FILE] [--json OUT]");
        std::process::exit(2);
    };
    let root = PathBuf::from(root);
    let mut diff = String::new();
    fs::File::open(&diff_p)
        .expect("diff")
        .take(MAX_DIFF)
        .read_to_string(&mut diff)
        .expect("diff utf-8");
    let message = get("--message")
        .and_then(|m| fs::read_to_string(m).ok())
        .unwrap_or_default();
    let files = parse_diff(&diff);

    // Docs text added in the diff (explanations) and the set of changed non-code files.
    let mut docs_added = String::new();
    let mut other_files: Vec<(String, &'static str, usize)> = Vec::new();
    let mut changed: Vec<Changed> = Vec::new();
    for f in &files {
        let Some(lines) = &f.lines else {
            other_files.push((f.path.clone(), "deleted", 0));
            continue;
        };
        if f.path.ends_with(".md") {
            docs_added.push_str(&f.added_text);
            other_files.push((f.path.clone(), "docs", lines.len()));
            continue;
        }
        let Some(lang) = Lang::from_path(&f.path) else {
            other_files.push((f.path.clone(), "other", lines.len()));
            continue;
        };
        if safe_rel(&f.path).is_none() {
            other_files.push((f.path.clone(), "refused path", 0));
            continue;
        }
        let Some(src) = read_capped(&root, &f.path) else {
            other_files.push((f.path.clone(), "unreadable", lines.len()));
            continue;
        };
        let text = String::from_utf8_lossy(&src).to_string();
        let tl: Vec<&str> = text.lines().collect();
        let syms = scan(&f.path, &src, lang);
        // Innermost symbol per changed line; lines outside any symbol count as file level.
        let mut per: HashMap<usize, usize> = HashMap::new();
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
            other_files.push((f.path.clone(), "file-level lines", file_level));
        }
        let cleaned = clean(&src, lang);
        for (i, n) in per {
            let s = syms[i].clone();
            let body =
                String::from_utf8_lossy(&cleaned[s.start_byte..s.end_byte.min(cleaned.len())])
                    .to_string();
            changed.push(Changed {
                is_test: is_test(&s, &tl),
                doc_comment: has_doc(&s, &tl),
                changed_lines: n,
                text: body,
                sym: s,
            });
        }
    }

    // Existing tests of the same units (crates) at HEAD: scan test files and test modules under each unit's tests/.
    let units: BTreeSet<String> = changed
        .iter()
        .filter(|c| !c.is_test)
        .map(|c| unit_of(&c.sym.path))
        .collect();
    let mut existing_tests: Vec<(String, String)> = Vec::new(); // (handle, cleaned text)
    for u in &units {
        let Some(ur) = safe_rel(u) else { continue };
        let dir = root.join(ur).join("tests");
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten().take(500) {
                let p = e.path();
                let rel = format!("{u}/tests/{}", e.file_name().to_string_lossy());
                let Some(lang) = Lang::from_path(&rel) else {
                    continue;
                };
                if fs::symlink_metadata(&p)
                    .map(|m| !m.is_file() || m.len() > MAX_FILE)
                    .unwrap_or(true)
                {
                    continue;
                }
                if let Ok(src) = fs::read(&p) {
                    let c = clean(&src, lang);
                    existing_tests.push((rel, String::from_utf8_lossy(&c).to_string()));
                }
            }
        }
    }
    let diff_tests: Vec<&Changed> = changed.iter().filter(|c| c.is_test).collect();

    // Marks.
    struct Mark {
        idx: usize,
        mark: &'static str,
        tests: Vec<String>,
        uses: Vec<usize>,
    }
    let code: Vec<usize> = (0..changed.len())
        .filter(|&i| !changed[i].is_test)
        .collect();
    let names_by_test = |c: &Changed, t: &str| -> bool {
        let n = &c.sym.name;
        if !has_word(t, n) {
            return false;
        }
        if GENERIC.contains(&n.as_str()) || n.len() < 4 {
            // Generic method names need their parent type in the same test text.
            return c
                .sym
                .parent
                .as_deref()
                .map(|p| has_word(t, p.rsplit("::").next().unwrap_or(p)))
                .unwrap_or(false);
        }
        true
    };
    let mut marks: Vec<Mark> = Vec::new();
    for &i in &code {
        let c = &changed[i];
        let mut tests: Vec<String> = diff_tests
            .iter()
            .filter(|t| names_by_test(c, &t.text))
            .map(|t| t.sym.handle.clone())
            .take(3)
            .collect();
        if tests.is_empty() {
            tests = existing_tests
                .iter()
                .filter(|(_, t)| names_by_test(c, t))
                .map(|(h, _)| h.clone())
                .take(2)
                .collect();
        }
        let explained =
            c.doc_comment || has_word(&message, &c.sym.name) || has_word(&docs_added, &c.sym.name);
        let mark = if !tests.is_empty() {
            "checked"
        } else if explained {
            "assumed"
        } else {
            "unexplained"
        };
        let uses: Vec<usize> = code
            .iter()
            .copied()
            .filter(|&j| {
                let n = &changed[j].sym.name;
                j != i && n.len() >= 4 && !GENERIC.contains(&n.as_str()) && has_word(&c.text, n)
            })
            .collect();
        marks.push(Mark {
            idx: i,
            mark,
            tests,
            uses,
        });
    }

    // `reached`: not named by a test, but a checked symbol uses it (transitively), so a test runs it indirectly.
    // `uses` holds indices into `changed`; map them back to marks.
    let mark_of: HashMap<usize, usize> =
        marks.iter().enumerate().map(|(k, m)| (m.idx, k)).collect();
    let mut queue: Vec<usize> = (0..marks.len())
        .filter(|&k| marks[k].mark == "checked")
        .collect();
    let mut seen: BTreeSet<usize> = queue.iter().copied().collect();
    while let Some(k) = queue.pop() {
        for u in marks[k].uses.clone() {
            if let Some(&ku) = mark_of.get(&u) {
                if seen.insert(ku) {
                    if marks[ku].mark != "checked" {
                        marks[ku].mark = "reached";
                    }
                    queue.push(ku);
                }
            }
        }
    }

    // Dependency order of files: a file comes after the files whose changed symbols it uses (Kahn; ties by path).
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
    while !left.is_empty() {
        let ready: Vec<String> = left
            .iter()
            .filter(|f| {
                deps.get(*f)
                    .map(|d| d.iter().all(|g| !left.contains(g)))
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        let pick = if ready.is_empty() {
            vec![left.iter().next().unwrap().clone()]
        } else {
            ready
        }; // cycle: break by path
        for f in pick {
            left.remove(&f);
            order.push(f);
        }
    }

    // Outline.
    let count = |m: &str| marks.iter().filter(|x| x.mark == m).count();
    let lines_of = |m: &str| {
        marks
            .iter()
            .filter(|x| x.mark == m)
            .map(|x| changed[x.idx].changed_lines)
            .sum::<usize>()
    };
    println!("# Explain outline\n");
    println!(
        "Changed code symbols: {} ({} changed lines); tests changed: {}.\n",
        marks.len(),
        marks
            .iter()
            .map(|m| changed[m.idx].changed_lines)
            .sum::<usize>(),
        diff_tests.len()
    );
    println!("| Mark | Symbols | Changed lines | Meaning |\n|---|---:|---:|---|");
    println!(
        "| checked | {} | {} | a test names it (read the test) |",
        count("checked"),
        lines_of("checked")
    );
    println!(
        "| reached | {} | {} | no test names it, but a checked symbol uses it (tests run it indirectly) |",
        count("reached"),
        lines_of("reached")
    );
    println!(
        "| assumed | {} | {} | explained (doc comment, commit message or docs) but no test names it |",
        count("assumed"),
        lines_of("assumed")
    );
    println!(
        "| unexplained | {} | {} | neither: review these first |\n",
        count("unexplained"),
        lines_of("unexplained")
    );
    println!("Files are ordered so that a file comes after the changed code it uses.\n");
    for f in &order {
        println!("## `{}`\n", md(f));
        println!(
            "| Mark | Kind | Symbol | Lines | Uses | Named by test |\n|---|---|---|---:|---|---|"
        );
        let mut ks = file_of[f].clone();
        ks.sort_by_key(|&k| changed[marks[k].idx].sym.start_line);
        for k in ks {
            let m = &marks[k];
            let c = &changed[m.idx];
            let uses: Vec<String> = m
                .uses
                .iter()
                .map(|&u| md(&changed[u].sym.name))
                .take(5)
                .collect();
            println!(
                "| {} | {} | `{}` (L{}-{}) | {} | {} | {} |",
                m.mark,
                c.sym.kind,
                md(&c.sym.handle),
                c.sym.start_line,
                c.sym.end_line,
                c.changed_lines,
                uses.join(", "),
                m.tests.iter().map(|t| md(t)).collect::<Vec<_>>().join(", ")
            );
        }
        println!();
    }
    if !other_files.is_empty() {
        println!("## Other changed files\n\n| File | Kind | Lines |\n|---|---|---:|");
        for (p, k, n) in &other_files {
            println!("| `{}` | {} | {} |", md(p), k, n);
        }
    }
    if let Some(out) = get("--json") {
        let mut s = String::from("[\n");
        for (n, m) in marks.iter().enumerate() {
            let c = &changed[m.idx];
            let esc = |x: &str| x.replace('\\', "\\\\").replace('"', "\\\"");
            s.push_str(&format!(
                "{{\"handle\":\"{}\",\"path\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\",\"start\":{},\"end\":{},\"lines\":{},\"mark\":\"{}\",\"tests\":[{}]}}{}\n",
                esc(&c.sym.handle), esc(&c.sym.path), esc(&c.sym.name), c.sym.kind, c.sym.start_line, c.sym.end_line,
                c.changed_lines, m.mark, m.tests.iter().map(|t| format!("\"{}\"", esc(t))).collect::<Vec<_>>().join(","),
                if n + 1 < marks.len() { "," } else { "" }));
        }
        s.push_str("]\n");
        // SECURITY: create_new so an existing file is never overwritten.
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)
            .expect("json out exists");
        std::io::Write::write_all(&mut f, s.as_bytes()).expect("write json");
    }
}
