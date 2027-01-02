//! File: crates/nexus-codescan/src/merge_risk.rs
//!
//! Purpose: the merge-risk note of `nexus explain` and of the Develop card "Explain the changes" (NTI-165, video row
//! VID-10). Fixed rules look at a diff and name what makes it risky to merge (tests taken away, build workflows,
//! locks, database migrations, access and key code, switched-off checks, size), each with the lines it rests on. No
//! model is asked, so the same change always gives the same note and it costs no model call.
//!
//! Inputs: the [`Outline`] and the [`DiffView`] that `nexus explain` already made. Output: a [`MergeRisk`].
//! Trust boundary: the diff is untrusted text, often written by a model. Nothing is executed or read from disk.
//!
//! Security: plain text matching without regular expressions (CWE-1333); places and signals are capped (CWE-400);
//! paths are written as Markdown code, cleaned by [`crate::explain::md`] (CWE-79, CWE-116); a line's text is never copied into the
//! note, so a secret in the diff cannot leak through it (CWE-532). What the caps of the view left out is a signal of
//! its own, so a cut diff never looks safe. The note helps a review and replaces none (NIST SP 800-53 CM-3, CM-4;
//! SSDF PW.7): "low" only says that no rule matched, and the text says so.
//!
//! Dependencies: serde (the note goes into `nexus explain --json` and the desktop bridge's answer).

use crate::explain::{md, Mark, Outline};
use crate::explain_view::{DiffView, FileDiff};
use serde::Serialize;

/// Most places named for one signal; the rest is only counted.
pub const MAX_PLACES: usize = 8;
/// Changed lines (locks and generated files left out) from which a change counts as large.
pub const LARGE_LINES: usize = 400;
/// Changed files from which a change counts as wide.
pub const LARGE_FILES: usize = 25;

/// How much care a change needs before it is merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Low,
    Medium,
    High,
}

impl Level {
    /// The word shown to a person.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Low => "low",
            Level::Medium => "medium",
            Level::High => "high",
        }
    }
}

/// One reason for care.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signal {
    /// Stable id of the rule, for example `tests-removed`.
    pub rule: &'static str,
    pub level: Level,
    /// One plain sentence: what was found and what to check.
    pub why: String,
    /// `path` or `path:line`, at most [`MAX_PLACES`].
    pub places: Vec<String>,
    /// How many more places there were.
    pub more: usize,
}

/// The whole note: the highest level of its signals, and the signals, highest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct MergeRisk {
    pub level: Level,
    pub signals: Vec<Signal>,
}

/// One added or removed line with its number on its own side of the change.
struct Line<'a> {
    added: bool,
    no: usize,
    text: &'a str,
}

/// The changed lines of one file's hunks. A removed line gets the number of the new side where it was taken out.
fn lines_of(f: &FileDiff) -> Vec<Line<'_>> {
    let mut out = Vec::new();
    // `split_files` wrote this text from counted hunks; `left` keeps the same rule, so a changed line that looks
    // like a hunk header is still read as a changed line.
    let (mut no, mut old_left, mut new_left) = (0usize, 0usize, 0usize);
    for l in f.text.lines() {
        if old_left == 0 && new_left == 0 {
            if let Some((old, start, new)) = crate::explain_view::hunk_header(l) {
                (no, old_left, new_left) = (start, old, new);
            }
            continue;
        }
        match l.as_bytes().first() {
            Some(b'+') => {
                out.push(Line {
                    added: true,
                    no,
                    text: &l[1..],
                });
                no = no.saturating_add(1);
                new_left = new_left.saturating_sub(1);
            }
            Some(b'-') => {
                out.push(Line {
                    added: false,
                    no,
                    text: &l[1..],
                });
                old_left = old_left.saturating_sub(1);
            }
            Some(b'\\') => {}
            _ => {
                no = no.saturating_add(1);
                old_left = old_left.saturating_sub(1);
                new_left = new_left.saturating_sub(1);
            }
        }
    }
    out
}

/// The last part of a path, in lower case.
fn file_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase()
}

/// Lock files: generated, but they decide which third-party code runs.
fn is_lock(path: &str) -> bool {
    matches!(
        file_name(path).as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "poetry.lock"
            | "uv.lock"
            | "pipfile.lock"
            | "go.sum"
            | "gemfile.lock"
            | "composer.lock"
    )
}

/// Files that name the dependencies a person chose.
fn is_manifest(path: &str) -> bool {
    let n = file_name(path);
    matches!(
        n.as_str(),
        "cargo.toml"
            | "package.json"
            | "pyproject.toml"
            | "pipfile"
            | "go.mod"
            | "gemfile"
            | "composer.json"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
    ) || (n.starts_with("requirements") && n.ends_with(".txt"))
}

/// Programs, scripts and settings that build, test or publish the project.
fn is_pipeline(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let n = file_name(path);
    p.starts_with(".github/workflows/")
        || p.starts_with(".github/actions/")
        || p.starts_with(".circleci/")
        || matches!(
            n.as_str(),
            ".gitlab-ci.yml"
                | "jenkinsfile"
                | "azure-pipelines.yml"
                | "dockerfile"
                | "containerfile"
        )
}

/// A file of tests, by the usual names and folders.
fn is_test_file(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let n = file_name(path);
    p.split('/')
        .rev()
        .skip(1)
        .any(|d| matches!(d, "test" | "tests" | "__tests__" | "spec" | "e2e"))
        || n.starts_with("test_")
        || ["_test.", ".test.", ".spec.", "_spec."]
            .iter()
            .any(|m| n.contains(m))
}

/// The path split into words, so that `auth` matches `src/auth/login.rs` and `user_auth.py` but not `author.rs`.
fn has_word(path: &str, words: &[&str]) -> bool {
    path.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| words.contains(&w))
}

/// Code files, where a missing test matters.
fn is_code(path: &str) -> bool {
    const EXT: &[&str] = &[
        "rs", "py", "js", "jsx", "mjs", "cjs", "ts", "tsx", "go", "c", "h", "cc", "cpp", "hpp",
        "java", "kt", "cs", "rb", "php", "swift", "sh", "ps1", "sql", "scala", "lua",
    ];
    path.rsplit_once('.')
        .is_some_and(|(_, e)| EXT.contains(&e.to_ascii_lowercase().as_str()))
}

/// A line that declares one test, in the common test tools.
fn declares_test(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("#[test]")
        || t.starts_with("#[tokio::test")
        || t.starts_with("def test_")
        || t.starts_with("async def test_")
        || t.starts_with("func Test")
        || t.starts_with("@Test")
        || ["it(", "test(", "it.each(", "test.each("]
            .iter()
            .any(|m| t.starts_with(m))
}

/// A line that switches a test off.
fn skips_test(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("#[ignore")
        || [
            "pytest.mark.skip",
            "pytest.skip(",
            "unittest.skip",
            "@Disabled",
            "@Ignore",
            "t.Skip(",
        ]
        .iter()
        .any(|m| t.contains(m))
        || [
            "it.skip(",
            "test.skip(",
            "describe.skip(",
            "xit(",
            "xtest(",
            "xdescribe(",
        ]
        .iter()
        .any(|m| t.starts_with(m))
}

/// A line that switches a protection off.
fn weakens_protection(line: &str) -> bool {
    let t: String = line
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    [
        "verify=false",
        "rejectunauthorized:false",
        "insecureskipverify:true",
        "danger_accept_invalid_certs(true)",
        "node_tls_reject_unauthorized",
        "--no-verify",
        "--privileged",
        "setenforce0",
        "no_sandbox:true",
        "--no-sandbox",
        "strict-ssl=false",
        "seccomp=unconfined",
    ]
    .iter()
    .any(|m| t.contains(m))
}

/// A line that runs text as code or as a shell command.
fn runs_text(line: &str) -> bool {
    let t: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    let word = |m: &str| {
        t.match_indices(m)
            .any(|(i, _)| !t[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '.'))
    };
    t.contains("shell=True")
        || t.contains("os.system(")
        || t.contains("pickle.load")
        || t.contains("dangerouslySetInnerHTML")
        || t.contains("child_process.exec(")
        || word("eval(")
        || word("exec(")
        || word("newFunction(")
        || t.contains("unsafe{")
}

/// Collects places for one rule.
#[derive(Default)]
struct Places {
    shown: Vec<String>,
    total: usize,
}

impl Places {
    fn add(&mut self, path: &str, line: Option<usize>) {
        self.total += 1;
        if self.shown.len() < MAX_PLACES {
            self.shown
                .push(line.map_or_else(|| path.to_string(), |n| format!("{path}:{n}")));
        }
    }

    fn signal(self, out: &mut Vec<Signal>, rule: &'static str, level: Level, why: &str) {
        if self.total > 0 {
            let more = self.total - self.shown.len();
            out.push(Signal {
                rule,
                level,
                why: why.to_string(),
                places: self.shown,
                more,
            });
        }
    }
}

/// Works out the merge-risk note of a change.
///
/// `outline` and `view` must come from the same diff. An empty diff gives level `low` with no signal.
///
/// Security: see the module header; the result holds paths and line numbers, never the text of a line.
pub fn assess(outline: &Outline, view: &DiffView) -> MergeRisk {
    let mut s: Vec<Signal> = Vec::new();
    let [mut gone, mut skipped, mut pipeline, mut migration, mut access] = <[Places; 5]>::default();
    let [mut weaker, mut runs, mut locks, mut manifests, mut binary, mut deleted, mut unread] =
        <[Places; 7]>::default();
    let (mut lines, mut code_changed, mut tests_touched) =
        (0usize, Places::default(), outline.tests_changed > 0);

    for f in &view.files {
        let p = f.path.as_str();
        let test_file = is_test_file(p);
        tests_touched |= test_file && f.status != "deleted";
        if f.status == "binary" {
            binary.add(p, None);
        }
        if f.cut {
            unread.add(p, None);
        }
        if is_lock(p) {
            locks.add(p, None);
            continue; // Generated text: no line rule says anything useful about it.
        }
        lines += f.added + f.removed;
        if is_manifest(p) {
            manifests.add(p, None);
        }
        if is_pipeline(p) {
            pipeline.add(p, None);
        }
        if has_word(p, &["migration", "migrations", "migrate"]) {
            migration.add(p, None);
        }
        if !test_file
            && is_code(p)
            && has_word(
                p,
                &[
                    "auth",
                    "authn",
                    "authz",
                    "oauth",
                    "login",
                    "session",
                    "sessions",
                    "crypto",
                    "keystore",
                    "secret",
                    "secrets",
                    "permission",
                    "permissions",
                    "approval",
                    "approvals",
                    "sandbox",
                    "token",
                    "tokens",
                ],
            )
        {
            access.add(p, None);
        }
        if f.status == "deleted" {
            if test_file {
                gone.add(p, None);
            } else if is_code(p) {
                deleted.add(p, None);
            }
            continue; // The lines went with the file; its own signal says so once.
        }
        if is_code(p) && !test_file {
            code_changed.add(p, None);
        }
        let changed = lines_of(f);
        // A test that only moved inside the file is added as often as it is removed.
        let declared = |added: bool| {
            changed
                .iter()
                .filter(|l| l.added == added && declares_test(l.text))
                .count()
        };
        if declared(false) > declared(true) {
            if let Some(l) = changed.iter().find(|l| !l.added && declares_test(l.text)) {
                gone.add(p, Some(l.no));
            }
        }
        for l in changed.iter().filter(|l| l.added) {
            if skips_test(l.text) {
                skipped.add(p, Some(l.no));
            }
            // Documents and tests name these words on purpose; only code, scripts and settings are judged.
            let judged = !test_file && !p.to_ascii_lowercase().ends_with(".md");
            if judged && weakens_protection(l.text) {
                weaker.add(p, Some(l.no));
            }
            if judged && is_code(p) && runs_text(l.text) {
                runs.add(p, Some(l.no));
            }
        }
    }

    use Level::{High, Medium};
    gone.signal(
        &mut s,
        "tests-removed",
        High,
        "Tests were taken away. Check that what they covered is still tested.",
    );
    skipped.signal(
        &mut s,
        "tests-skipped",
        High,
        "Tests were switched off. Ask for the reason and for who switches them on again.",
    );
    weaker.signal(
        &mut s,
        "protection-off",
        High,
        "A new line switches a protection off (certificate check, sandbox or hook).",
    );
    pipeline.signal(&mut s, "build-pipeline", High, "Files that build, test or publish the project changed. They run with the project's own rights.");
    migration.signal(
        &mut s,
        "database-migration",
        High,
        "A database migration changed. Check how to go back, and how long it blocks the tables.",
    );
    access.signal(&mut s, "access-code", High, "Code for sign-in, permissions, keys or isolation changed. Someone who knows it should read it.");
    runs.signal(&mut s, "runs-text", Medium, "A new line runs text as code or as a command, or switches the compiler's memory checks off. Check where the text comes from.");
    let only_lock = manifests.total == 0;
    locks.signal(
        &mut s,
        "dependency-lock",
        Medium,
        if only_lock {
            "The lock file changed but no file that names dependencies did. Check that the new versions were meant."
        } else {
            "Locked versions of third-party code changed. Check the new packages for known vulnerabilities."
        },
    );
    if !only_lock {
        manifests.signal(
            &mut s,
            "dependency-list",
            Medium,
            "The list of dependencies or the build settings changed.",
        );
    }
    binary.signal(
        &mut s,
        "binary-file",
        Medium,
        "A binary file changed. A diff cannot show what is in it.",
    );
    deleted.signal(
        &mut s,
        "code-deleted",
        Medium,
        "Code files were deleted. Check that nothing still uses them.",
    );
    if !tests_touched {
        code_changed.signal(
            &mut s,
            "no-test-changed",
            Medium,
            "Code changed and no test did.",
        );
    }
    let mut open = Places::default();
    for m in outline
        .symbols
        .iter()
        .filter(|m| m.mark == Mark::Unexplained)
    {
        open.add(&m.path, Some(m.start));
    }
    open.signal(
        &mut s,
        "unexplained",
        Medium,
        "Changed functions that no test names and nothing explains. Read these first.",
    );
    if lines >= LARGE_LINES || view.files.len() + view.files_cut >= LARGE_FILES {
        let why = format!(
            "The change is large: {lines} lines in {} files. Mistakes hide in large changes; ask for it in parts.",
            view.files.len() + view.files_cut
        );
        s.push(Signal {
            rule: "large",
            level: Medium,
            why,
            places: Vec::new(),
            more: 0,
        });
    }
    // SECURITY: a part that no rule could read must never look safe (fail closed, CWE-693).
    // The view is empty when git failed a second time; the outline then still knows that something changed.
    let no_view =
        view.files.is_empty() && !(outline.symbols.is_empty() && outline.other_files.is_empty());
    if view.files_cut > 0 || unread.total > 0 || outline.cut > 0 || no_view {
        unread.total += view.files_cut;
        let more = unread.total - unread.shown.len();
        s.push(Signal {
            rule: "not-read",
            level: High,
            why: "Part of the change was too long to read here, so this note does not cover it."
                .into(),
            places: unread.shown,
            more,
        });
    }
    // Stable sort: inside one level the order of the rules above stays.
    s.sort_by_key(|x| std::cmp::Reverse(x.level));
    MergeRisk {
        level: s.first().map_or(Level::Low, |x| x.level),
        signals: s,
    }
}

impl MergeRisk {
    /// The note as Markdown for `nexus explain`. Security: paths are code spans without backticks
    /// or line breaks of their own, so HTML in a file name stays text (CWE-79, CWE-116).
    pub fn to_markdown(&self) -> String {
        let mut t = format!("\n## Merge risk: {}\n\n", self.level.as_str());
        if self.signals.is_empty() {
            t.push_str("No rule matched. That is not a proof that the change is safe.\n");
            return t;
        }
        for s in &self.signals {
            t.push_str(&format!("- **{}** {}", s.level.as_str(), s.why));
            if !s.places.is_empty() {
                let list: Vec<String> = s.places.iter().map(|p| format!("`{}`", md(p))).collect();
                t.push_str(&format!(" ({}", list.join(", ")));
                if s.more > 0 {
                    t.push_str(&format!(" and {} more", s.more));
                }
                t.push(')');
            } else if s.more > 0 {
                t.push_str(&format!(" ({} files)", s.more));
            }
            t.push('\n');
        }
        t.push_str(
            "\nFixed rules made this note; no model was asked. It does not replace a review.\n",
        );
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explain_view::split_files;

    /// One `git diff` file entry with the given body lines.
    fn file(path: &str, body: &[&str]) -> String {
        let plus = body.iter().filter(|l| l.starts_with('+')).count();
        let minus = body.iter().filter(|l| l.starts_with('-')).count();
        let same = body.len() - plus - minus;
        format!(
            "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -10,{} +10,{} @@\n{}\n",
            minus + same,
            plus + same,
            body.join("\n")
        )
    }

    fn risk(diff: &str) -> MergeRisk {
        assess(&Outline::default(), &split_files(diff))
    }

    fn rules(r: &MergeRisk) -> Vec<&str> {
        r.signals.iter().map(|s| s.rule).collect()
    }

    #[test]
    fn a_small_documented_change_is_low_and_says_what_low_means() {
        let r = risk(&file(
            "docs/a.md",
            &[" x", "+curl --no-verify and eval( are words here"],
        ));
        assert_eq!((r.level, r.signals.len()), (Level::Low, 0), "{r:?}");
        assert!(r.to_markdown().contains("not a proof"));
        assert_eq!(risk("").level, Level::Low);
    }

    #[test]
    fn removed_and_skipped_tests_are_high_and_moved_ones_are_not() {
        let r = risk(&file(
            "src/a.rs",
            &[" fn x() {}", "-    #[test]", "-    fn adds() {}"],
        ));
        assert_eq!(r.level, Level::High);
        assert_eq!(r.signals[0].rule, "tests-removed");
        assert_eq!(r.signals[0].places, ["src/a.rs:11"]);
        let moved = risk(&file("tests/a.rs", &["-#[test]", " x", "+#[test]"]));
        assert!(moved.signals.is_empty(), "{moved:?}");
        let skip = risk(&file(
            "tests/a.py",
            &[" x", "+@pytest.mark.skip(reason='later')"],
        ));
        assert_eq!(rules(&skip), ["tests-skipped"]);
        let gone = risk("diff --git a/tests/t.py b/tests/t.py\ndeleted file mode 100644\n--- a/tests/t.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-def test_x(): pass\n");
        assert_eq!(rules(&gone), ["tests-removed"]);
    }

    #[test]
    fn files_that_decide_about_trust_are_named() {
        let d = [
            file(".github/workflows/ci.yml", &["+x: 1"]),
            file("db/migrations/7.sql", &["+drop table a;"]),
            file("src/auth/login.rs", &["+let a = 1;"]),
            file("src/author.rs", &["+let a = 1;"]),
            file("Cargo.lock", &["+version = \"2\""]),
        ]
        .concat();
        let r = risk(&d);
        assert_eq!(
            rules(&r),
            [
                "build-pipeline",
                "database-migration",
                "access-code",
                "dependency-lock",
                "no-test-changed"
            ]
        );
        assert_eq!(
            r.signals[2].places,
            ["src/auth/login.rs"],
            "author.rs is not access code"
        );
        assert!(r.signals[3].why.contains("no file that names dependencies"));
        let both = risk(&[file("Cargo.lock", &["+a"]), file("Cargo.toml", &["+b"])].concat());
        assert_eq!(rules(&both), ["dependency-lock", "dependency-list"]);
    }

    #[test]
    fn dangerous_lines_are_found_in_code_only_and_never_quoted() {
        let secret = concat!("tok", "en-123");
        let r = risk(&file(
            "src/net.py",
            &[
                " x",
                &format!("+requests.get(u, verify = False, h='{secret}')"),
                "+eval(text)",
                "+model.eval()",
                "+my_exec(1)",
            ],
        ));
        assert_eq!(
            rules(&r),
            ["protection-off", "runs-text", "no-test-changed"]
        );
        assert_eq!(r.signals[0].places, ["src/net.py:11"]);
        assert_eq!(
            (r.signals[1].places.len(), r.signals[1].more),
            (1, 0),
            "model.eval() and my_exec() are other functions"
        );
        assert!(!r.to_markdown().contains(secret) && !serde_json_like(&r).contains(secret));
        // A removed line is no new danger.
        assert!(!rules(&risk(&file("src/net.py", &["-eval(text)", " x"]))).contains(&"runs-text"));
    }

    /// The debug form stands for the serialised one here: both hold every field.
    fn serde_json_like(r: &MergeRisk) -> String {
        format!("{r:?}")
    }

    #[test]
    fn a_diff_that_was_cut_never_looks_safe() {
        let mut v = split_files(&file("docs/a.md", &["+x"]));
        v.files[0].cut = true;
        let r = assess(&Outline::default(), &v);
        assert_eq!((r.level, r.signals[0].rule), (Level::High, "not-read"));
        let known = Outline {
            other_files: vec![crate::explain::OtherFile {
                path: "a".into(),
                kind: "other",
                lines: 1,
            }],
            ..Outline::default()
        };
        assert_eq!(assess(&known, &DiffView::default()).level, Level::High);
        let v = DiffView {
            files: vec![],
            files_cut: 3,
        };
        let r = assess(&Outline::default(), &v);
        assert_eq!((r.level, r.signals[0].more), (Level::High, 3));
    }

    #[test]
    fn places_are_capped_and_hostile_paths_are_escaped() {
        let many: String = (0..30)
            .map(|i| file(&format!("src/auth/f{i}.rs"), &["+let a = 1;"]))
            .collect();
        let r = risk(&many);
        let a = r.signals.iter().find(|s| s.rule == "access-code").unwrap();
        assert_eq!((a.places.len(), a.more), (MAX_PLACES, 30 - MAX_PLACES));
        assert!(rules(&r).contains(&"large"), "30 files");
        let bad = risk(&file("src/auth/<img src=x>.rs", &["+let a = 1;"]));
        assert!(bad.to_markdown().contains("(`src/auth/<img src=x>.rs`)"));
        // A changed line that looks like a hunk header does not move the line numbers.
        let r = risk(&file("src/b.py", &[" x", "+@@ -1,1 +900,1 @@", "+eval(x)"]));
        assert_eq!(r.signals[0].places, ["src/b.py:12"]);
    }
}
