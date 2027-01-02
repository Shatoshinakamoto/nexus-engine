//! File: claude-rust/core/src/output_filter.rs
// @security CWE-20, CWE-400, CWE-1333; NIST SI-10: command output is untrusted data, only read and shortened.
//!
//! Purpose: TWF-03 (monorepo docs/roadmap/project-plans/TOKENWISE-FASTCODE-PLAN.md): shorten the output of known
//! commands (git, grep, file lists, cargo, go test, pytest, package managers) before the `nexus` agent's model reads
//! it. Ideas follow HKUDS/TokenWise (MIT); no code is copied.
//!
//! Inputs and trust boundaries: the argv of a command the person approved and its output (untrusted). Output: a
//! shorter text, or `None` to keep the original.
//!
//! Security and safety rules, enforced in [`filter`]:
//! - The filter is chosen from the program that ran, never from what the text looks like.
//! - Every line naming an error, failure or warning must still be there word for word, else the original is kept.
//! - The result is strictly shorter than the original, else the original is kept.
//! - Commands that print file contents (cat, sed, head and any unknown program) are never changed.
//! - No regular expressions and one pass per line, so no input can make a filter slow (CWE-1333).
//!
//! TWF-04: [`OutputStore`] keeps the originals of shortened outputs in memory for the run, so the model can ask for
//! them again (`RECALL:`). Nothing is written to disk, so no other session can read them and nothing outlives the run;
//! a resumed session has none and runs the command again. Recalled text passes the log redactor (CWE-200, CWE-532).
//!
//! Dependencies (all already used): serde_json for `go test -json`, sha2 for ids, nexus-redact for recalled text.

use std::collections::VecDeque;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// Most originals kept, and most bytes of them; the oldest go first (CWE-400, CWE-770).
const MAX_STORED: usize = 32;
const MAX_STORED_BYTES: usize = 4 << 20;
/// Most bytes one recall returns.
pub const MAX_RECALL_BYTES: usize = 8 * 1024;

/// Originals of shortened command outputs, by id.
#[derive(Clone, Debug, Default)]
pub struct OutputStore {
    items: VecDeque<(String, String)>,
}

impl OutputStore {
    /// Keeps `text` and returns its id (`o-` and 12 hex digits of its SHA-256).
    pub fn put(&mut self, text: &str) -> String {
        let hash = Sha256::digest(text.as_bytes());
        let id = hash.iter().take(6).fold(String::from("o-"), |mut id, b| {
            let _ = write!(id, "{b:02x}");
            id
        });
        self.items.retain(|(known, _)| known != &id);
        self.items.push_back((id.clone(), text.to_string()));
        while self.items.len() > MAX_STORED || self.items.iter().map(|(_, t)| t.len()).sum::<usize>() > MAX_STORED_BYTES
        {
            if self.items.pop_front().is_none() {
                break;
            }
        }
        id
    }

    /// `RECALL: <id> [text | first-last]`: the whole output, the lines holding `text`, or a line range, with at most
    /// [`MAX_RECALL_BYTES`] bytes.
    pub fn recall(&self, request: &str) -> Result<String, String> {
        let request = request.trim();
        let (id, query) = request.split_once(char::is_whitespace).unwrap_or((request, ""));
        let (_, text) = self
            .items
            .iter()
            .find(|(known, _)| known == id)
            .ok_or_else(|| format!("{id}: no such output in this run; run the command again"))?;
        let query = query.trim();
        let range = query
            .split_once('-')
            .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)));
        let mut out = String::new();
        for (number, line) in text.lines().enumerate().map(|(i, l)| (i + 1, l)) {
            let wanted = match range {
                Some((a, b)) => number >= a && number <= b,
                None => line.contains(query),
            };
            if !wanted {
                continue;
            }
            let line = if query.is_empty() {
                format!("{line}\n")
            } else {
                format!("{number}: {line}\n")
            };
            if out.len() + line.len() > MAX_RECALL_BYTES {
                let _ = writeln!(
                    out,
                    "[stopped before line {number}; ask for `RECALL: {id} {number}-{}`]",
                    number + 100
                );
                break;
            }
            out.push_str(&line);
        }
        if out.is_empty() {
            return Err(format!("{id}: no line matches"));
        }
        Ok(nexus_redact::redact(&out))
    }
}

/// Largest output a filter looks at; longer output keeps its original form (CWE-400).
const MAX_FILTER_BYTES: usize = 512 * 1024;

/// Words that make a line one the model must see.
const IMPORTANT: [&str; 9] = [
    "error",
    "failed",
    "failure",
    "panicked",
    "fatal",
    "traceback",
    "exception",
    "warning",
    "warn",
];

/// True when the line names an error, a failure or a warning (whole ASCII words, any case).
pub fn is_important(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| IMPORTANT.iter().any(|k| word.eq_ignore_ascii_case(k)))
}

/// Download and install progress: long, and never what the model needs.
fn is_progress(line: &str) -> bool {
    let t = line.trim_start();
    let t = t.strip_prefix("[INFO] ").unwrap_or(t);
    [
        "Downloading",
        "Downloaded",
        "Progress (",
        "npm http ",
        "Requirement already satisfied",
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

/// Program name without folder and `.exe`.
fn program(argv: &[String]) -> String {
    let first = argv.first().map(String::as_str).unwrap_or("");
    let name = first.rsplit(['/', '\\']).next().unwrap_or(first).to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

fn has(argv: &[String], flags: &[&str]) -> bool {
    argv.iter().skip(1).any(|a| flags.contains(&a.as_str()))
}

/// A short flag, alone or in a group such as `-rn`.
fn short_flag(argv: &[String], flag: char) -> bool {
    argv.iter()
        .skip(1)
        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(flag))
}

/// Shortens `output` of the command `argv`, or returns `None` to keep it as it is.
pub fn filter(argv: &[String], output: &str) -> Option<String> {
    if output.len() > MAX_FILTER_BYTES {
        return None;
    }
    let sub = argv
        .iter()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("");
    // `go test -json` is judged on the messages inside the events, not on the JSON around them.
    let mut base = None;
    let out = match program(argv).as_str() {
        "git" => match sub {
            "status" => git_status(argv, output)?,
            "log" => git_log(argv, output)?,
            "diff" | "show" => drop_lines(output, |l| l.starts_with("index ") && l.contains("..")),
            "ls-files" => group_paths(output)?,
            "grep" if short_flag(argv, 'n') => group_matches(output)?,
            _ => return None,
        },
        "grep" | "egrep" | "fgrep" | "rg" if short_flag(argv, 'n') => group_matches(output)?,
        "find" if !has(argv, &["-exec", "-execdir", "-printf", "-ls", "-print0"]) => group_paths(output)?,
        "ls" if short_flag(argv, 'l') => long_list(output),
        "cargo" => cargo(output),
        "go" if sub == "test" => {
            if has(argv, &["-json", "--json"]) {
                let text = go_events(output)?;
                let short = go_test(&text);
                base = Some(text);
                short
            } else {
                go_test(output)
            }
        }
        "pytest" => pytest(output),
        "python" | "python3" | "py" if has(argv, &["pytest"]) => pytest(output),
        "npm" | "pnpm" | "yarn" | "mvn" | "gradle" | "gradlew" | "pip" | "pip3" => drop_lines(output, is_progress),
        _ => return None,
    };
    let checked = base.as_deref().unwrap_or(output);
    let kept_all = checked
        .lines()
        .filter(|l| is_important(l) && !is_progress(l))
        .all(|l| out.contains(l.trim()));
    (kept_all && out.len() < output.len()).then_some(out)
}

/// What the model is shown when `text` is longer than `cap` bytes: the important lines of the part that is cut off
/// (at most a third of the room) and then the end of the text. Shorter text is returned whole.
pub fn window(text: &str, cap: usize) -> String {
    if text.len() <= cap {
        return text.to_string();
    }
    let mut start = text.len() - cap * 2 / 3;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let mut head = String::new();
    for line in text[..start].lines().filter(|l| is_important(l)) {
        let line: String = line.chars().take(300).collect();
        if head.len() + line.len() + 1 > cap / 3 {
            break;
        }
        head.push_str(&line);
        head.push('\n');
    }
    format!("{head}[... cut ...]\n{}", &text[start..])
}

fn drop_lines(text: &str, unwanted: impl Fn(&str) -> bool) -> String {
    let mut out = String::new();
    let mut left = 0usize;
    for line in text.lines() {
        if unwanted(line) && !is_important_unless_progress(line) {
            left += 1;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if left > 0 {
        let _ = writeln!(out, "({left} progress or header lines left out)");
    }
    out
}

fn is_important_unless_progress(line: &str) -> bool {
    is_important(line) && !is_progress(line)
}

/// `git status`: the "(use ...)" hints and empty lines go. Short and porcelain formats stay as they are.
fn git_status(argv: &[String], text: &str) -> Option<String> {
    if has(argv, &["-s", "--short", "--porcelain", "-z", "-v", "--verbose"]) {
        return None;
    }
    Some(
        text.lines()
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with("(use "))
            .map(|l| format!("{l}\n"))
            .collect(),
    )
}

/// `git log` in its default format: one line per commit (`hash subject`), body lines indented under it. Any other
/// format, or a patch or statistics, keeps the original.
fn git_log(argv: &[String], text: &str) -> Option<String> {
    let plain = argv.iter().skip(1).all(|a| {
        a == "log"
            || a == "-n"
            || a == "--no-color"
            || a == "--no-decorate"
            || a.parse::<u32>().is_ok()
            || a.strip_prefix('-').is_some_and(|n| n.parse::<u32>().is_ok())
            || a.starts_with("--max-count=")
    });
    if !plain {
        return None;
    }
    let mut out = String::new();
    let mut hash = "";
    let mut subject_seen = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("commit ") {
            hash = rest.get(..9).unwrap_or(rest);
            subject_seen = false;
        } else if let Some(body) = line.strip_prefix("    ") {
            if body.trim().is_empty() {
                continue;
            }
            if subject_seen {
                let _ = writeln!(out, "  {body}");
            } else {
                let _ = writeln!(out, "{hash} {body}");
                subject_seen = true;
            }
        } else if !(line.is_empty()
            || line.starts_with("Author:")
            || line.starts_with("Date:")
            || line.starts_with("Merge:"))
        {
            return None;
        }
    }
    Some(out)
}

/// `path:line:text` matches: the path once, then `  line:text`. Any other line keeps its place.
fn group_matches(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut last = "";
    for line in text.lines() {
        let parts = line.split_once(':').and_then(|(path, rest)| {
            let (number, _) = rest.split_once(':')?;
            (!path.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) && !number.is_empty())
                .then_some((path, rest))
        });
        match parts {
            // SECURITY: a line naming an error stays whole, with its path, so it is read as it was printed.
            Some((path, rest)) if !is_important(line) => {
                if path != last {
                    let _ = writeln!(out, "{path}:");
                    last = path;
                }
                let _ = writeln!(out, "  {rest}");
            }
            _ => {
                let _ = writeln!(out, "{line}");
                last = "";
            }
        }
    }
    Some(out)
}

/// File lists: `folder/: a b c`. A name with white space would be ambiguous, so such output is kept.
fn group_paths(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut last: Option<&str> = None;
    for line in text.lines().filter(|l| !l.is_empty()) {
        if line.contains(char::is_whitespace) {
            return None;
        }
        let (folder, name) = line.rsplit_once('/').unwrap_or((".", line));
        if last == Some(folder) {
            let _ = write!(out, " {name}");
        } else {
            if last.is_some() {
                out.push('\n');
            }
            let _ = write!(out, "{folder}/: {name}");
            last = Some(folder);
        }
    }
    out.push('\n');
    Some(out)
}

/// `ls -l`: name and size for files, `name/` for folders; lines of another shape stay.
fn long_list(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let kind = line.chars().next().unwrap_or(' ');
        if line.starts_with("total ") {
            continue;
        }
        if fields.len() < 9 || !matches!(kind, '-' | 'd' | 'l') || fields[0].len() < 10 {
            let _ = writeln!(out, "{line}");
            continue;
        }
        // The name is everything after the eighth field, so names with spaces stay whole.
        let mut rest = line;
        for _ in 0..8 {
            rest = rest.trim_start();
            rest = rest.find(char::is_whitespace).map_or("", |i| &rest[i..]);
        }
        let name = rest.trim_start();
        if name == "." || name == ".." {
            continue;
        }
        match kind {
            'd' => {
                let _ = writeln!(out, "{name}/");
            }
            'l' => {
                let _ = writeln!(out, "{name}");
            }
            _ => {
                let _ = writeln!(out, "{name} {}", fields[4]);
            }
        }
    }
    out
}

/// cargo build, check, clippy and test: progress lines go and passing tests become a count.
fn cargo(text: &str) -> String {
    const NOISE: [&str; 9] = [
        "Compiling ",
        "Checking ",
        "Downloading ",
        "Downloaded ",
        "Locking ",
        "Adding ",
        "Updating ",
        "Fresh ",
        "Running ",
    ];
    let mut out = String::new();
    let mut passed = 0usize;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("test ") && t.ends_with(" ... ok") {
            passed += 1;
        } else if !(line.starts_with(' ') && NOISE.iter().any(|n| t.starts_with(n))) && !line.is_empty() {
            out.push_str(line);
            out.push('\n');
        }
    }
    if passed > 0 {
        let _ = writeln!(out, "({passed} passing tests left out)");
    }
    out
}

/// The messages of `go test -json` events, joined as `go test` would have printed them.
fn go_events(text: &str) -> Option<String> {
    let mut out = String::new();
    for line in text.lines() {
        if !line.starts_with('{') {
            // Build errors arrive outside the events.
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let event: serde_json::Value = serde_json::from_str(line).ok()?;
        if let Some(message) = event.get("Output").and_then(|v| v.as_str()) {
            out.push_str(message);
        }
    }
    Some(out)
}

/// `go test -v`: what a passing test printed goes; everything of a failing or unfinished test stays.
fn go_test(text: &str) -> String {
    let mut out = String::new();
    let mut held = String::new();
    let mut passed = 0usize;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("=== RUN ") || t.starts_with("=== PAUSE ") || t.starts_with("=== CONT ") {
            out.push_str(&std::mem::take(&mut held));
        } else if t.starts_with("--- PASS: ") {
            passed += 1;
            // Lines naming an error stay even when the test passed.
            for kept in held.lines().filter(|l| is_important(l)) {
                let _ = writeln!(out, "{kept}");
            }
            held.clear();
        } else if t.starts_with("--- FAIL: ") {
            let _ = writeln!(out, "{line}");
            out.push_str(&std::mem::take(&mut held));
        } else {
            let _ = writeln!(held, "{line}");
        }
    }
    out.push_str(&held);
    if passed > 0 {
        let _ = writeln!(out, "({passed} passing tests left out)");
    }
    out
}

/// pytest: lines of passing tests go.
fn pytest(text: &str) -> String {
    let mut out = String::new();
    let mut passed = 0usize;
    for line in text.lines() {
        if line.contains(" PASSED") && line.trim_end().ends_with("%]") && !is_important(line) {
            passed += 1;
        } else if !line.is_empty() {
            out.push_str(line);
            out.push('\n');
        }
    }
    if passed > 0 {
        let _ = writeln!(out, "({passed} passing tests left out)");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(command: &str, output: &str) -> Option<String> {
        filter(&command.split(' ').map(str::to_string).collect::<Vec<_>>(), output)
    }

    #[test]
    fn file_contents_and_unknown_programs_are_never_changed() {
        let source = "// a\n// a\n// a\n";
        for command in ["cat src/a.rs", "sed -n 1,3p a", "head a", "mytool --x", "git blame a"] {
            assert_eq!(run(command, source), None, "{command}");
        }
    }

    #[test]
    fn a_filter_that_would_drop_an_error_line_keeps_the_original() {
        // A status hint that names an error must stay, so the filtered form is refused.
        let text = "On branch main\n  (use \"x\" after the fatal error)\n\nnothing\n";
        assert_eq!(run("git status", text), None);
    }

    #[test]
    fn cargo_test_keeps_the_failure_and_counts_the_rest() {
        let mut text = String::from("   Compiling toy v0.1.0\nrunning 31 tests\n");
        for i in 0..30 {
            let _ = writeln!(text, "test tests::ok_{i} ... ok");
        }
        text.push_str(
            "test tests::bad ... FAILED\nthread 'tests::bad' panicked at src/lib.rs:9:9:\ntest result: FAILED.\n",
        );
        let short = run("cargo test", &text).unwrap();
        assert!(
            short.contains("tests::bad ... FAILED") && short.contains("panicked at src/lib.rs:9:9"),
            "{short}"
        );
        assert!(
            short.contains("30 passing tests left out") && !short.contains("ok_7 "),
            "{short}"
        );
    }

    #[test]
    fn go_test_json_keeps_what_the_failing_test_said() {
        let text = concat!(
            "{\"Action\":\"output\",\"Output\":\"=== RUN   TestOk\\n\"}\n",
            "{\"Action\":\"output\",\"Output\":\"    t.go:3: fine\\n\"}\n",
            "{\"Action\":\"output\",\"Output\":\"--- PASS: TestOk (0.00s)\\n\"}\n",
            "{\"Action\":\"output\",\"Output\":\"=== RUN   TestBad\\n\"}\n",
            "{\"Action\":\"output\",\"Output\":\"    t.go:9: want 7 got 8\\n\"}\n",
            "{\"Action\":\"output\",\"Output\":\"--- FAIL: TestBad (0.00s)\\n\"}\n",
        );
        let short = run("go test -json ./...", text).unwrap();
        assert!(short.contains("want 7 got 8") && !short.contains("fine"), "{short}");
    }

    #[test]
    fn grep_matches_and_file_lists_are_grouped_without_losing_names() {
        let hits = "src/long_name.rs:1:one\nsrc/long_name.rs:2:two\nsrc/long_name.rs:3:three\n";
        assert_eq!(
            run("grep -rn o src", hits).unwrap(),
            "src/long_name.rs:\n  1:one\n  2:two\n  3:three\n"
        );
        let files = "web/components/a.tsx\nweb/components/b.tsx\nREADME.md\n";
        assert_eq!(
            run("git ls-files", files).unwrap(),
            "web/components/: a.tsx b.tsx\n./: README.md\n"
        );
        assert_eq!(run("find web", "web/my file.txt\nweb/b\n"), None);
    }

    #[test]
    fn window_keeps_early_errors_and_the_end() {
        let text = format!("error[E1]: first\n{}last line\n", "filler line\n".repeat(500));
        let shown = window(&text, 600);
        assert!(
            shown.starts_with("error[E1]: first\n[... cut ...]") && shown.ends_with("last line\n") && shown.len() < 700,
            "{shown}"
        );
        assert_eq!(window("short", 600), "short");
    }

    #[test]
    fn recall_returns_the_original_and_only_from_the_same_store() {
        let mut store = OutputStore::default();
        let id = store.put("one\ntwo\nthree\n");
        assert_eq!(store.recall(&id).unwrap(), "one\ntwo\nthree\n");
        assert_eq!(store.recall(&format!("{id} tw")).unwrap(), "2: two\n");
        assert_eq!(store.recall(&format!("{id} 2-3")).unwrap(), "2: two\n3: three\n");
        assert!(OutputStore::default().recall(&id).is_err());
        assert!(store.recall("o-000000000000").is_err());
    }

    #[test]
    fn recall_is_bounded_and_masks_secrets() {
        let mut store = OutputStore::default();
        let long = store.put(&"0123456789 line\n".repeat(2000));
        assert!(store.recall(&long).unwrap().len() < MAX_RECALL_BYTES + 100);
        let secret = store.put("PASSWORD=hunter22\n");
        assert!(!store.recall(&secret).unwrap().contains("hunter22"));
        for i in 0..100 {
            store.put(&format!("{i}"));
        }
        assert!(store.recall(&long).is_err(), "old originals are dropped");
    }

    #[test]
    fn hostile_input_does_not_panic() {
        for command in [
            "ls -la",
            "git log",
            "git diff",
            "grep -n x",
            "cargo build",
            "go test -json",
            "pytest",
            "npm test",
        ] {
            for text in [
                "",
                "\n\n",
                "d\u{e9}\u{4e2d} :::: ::1:",
                "commit é\n    x",
                "{",
                "total 0\n-rw é",
            ] {
                let _ = run(command, text);
                let _ = window(text, 3);
            }
        }
    }
}
