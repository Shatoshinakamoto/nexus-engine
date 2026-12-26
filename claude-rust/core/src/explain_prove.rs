//! File: claude-rust/core/src/explain_prove.rs
//!
//! Purpose: NTI-108 "prove the marks" (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md, feature page
//! docs/features/explain-outline.md): the opt-in mutation check of an explain outline. For every changed Rust
//! function marked checked or reached (and a few assumed / unexplained ones), it puts `panic!` as the first
//! statement of the body, runs the person's test command once, and restores the file. A mark is worth trusting when
//! its mutants are caught (a test fails). The study (NTI-53) and the gate runs used the same rule.
//! Used by `nexus explain RANGE --prove --test CMD` and by the Develop card's "Prove the marks" button
//! (develop.act `explainProve`, person only).
//!
//! Inputs and trust boundaries: the outline (from explain_diff over the folder), the folder's files, and the test
//! command the person typed. Running the tests RUNS THE PROJECT'S CODE (build scripts, tests): that is the point,
//! and why it never happens by itself.
//!
//! Security controls:
//! - Never automatic: only the person's explicit switch or button starts it, with a command they typed (NIST AC-3);
//!   the desktop asks again in a native dialog and refuses a model actor (develop_bridge.rs).
//! - The folder must be the person's own (Unix owner check), a plain repository (explain_diff::check_repo_config,
//!   CWE-94), checked out at the range end with no uncommitted edits (explain_diff::check_clean_at), so git can
//!   always restore a file too.
//! - Each mutated file is restored from a byte copy by a drop guard (also on errors and panics); paths come from
//!   the outline, are relative with no `..` (safe_rel, CWE-22), and links are never written (CWE-59).
//! - The command is an argument vector, no shell (CWE-78); per-run time limit; the process is killed on timeout
//!   (CWE-400); output is read only to tell "did not build" from "a test failed" (1 MiB per stream) and is never shown
//!   or stored (it may hold secrets, CWE-532).
//! - The desktop passes only an allow-listed environment (develop::CHECK_ENV_ALLOW, CWE-526).
//!
//! Dependencies: nexus-codescan (outline types, safe_rel), explain_diff (repository checks), std only.

use crate::explain_diff;
use nexus_codescan::explain::{safe_rel, Mark, Outline};
use serde::Serialize;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Most assumed/unexplained functions sampled in addition to every checked and reached one.
pub const MAX_SAMPLE: usize = 100;
/// Largest per-run time limit (seconds).
pub const MAX_RUN_SECS: u64 = 7200;

/// What to run and how.
#[derive(Debug, Clone)]
pub struct ProveOptions {
    /// The test command as an argument vector (the first item is the program).
    pub argv: Vec<String>,
    /// Assumed/unexplained functions also mutated (capped at [`MAX_SAMPLE`]).
    pub sample: usize,
    /// Time per test run.
    pub limit: Duration,
    /// Relative path prefixes the command really builds and runs (empty = every changed Rust file).
    pub only: Vec<String>,
    /// `Some(list)`: start the command with exactly these variables (the desktop's allow-list); `None`: inherit
    /// (the CLI, where the person started `nexus` with their own environment).
    pub env: Option<Vec<(String, String)>>,
}

/// One mutant and what happened to it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Mutant {
    /// The outline symbol (`path:Name`).
    pub handle: String,
    pub mark: Mark,
    /// `caught`, `survived`, `no-build` (the mutant did not compile), `timeout`, `no-body` (no function body found).
    pub result: &'static str,
    pub seconds: f64,
}

/// Per-mark counts: mutants that ran to a verdict (caught or survived) and those caught.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MarkCount {
    pub mark: Mark,
    pub run: usize,
    pub caught: usize,
}

/// The report of one mutation check.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ProveReport {
    pub mutants: Vec<Mutant>,
    pub by_mark: Vec<MarkCount>,
    /// checked + reached caught / run, in percent (None when none ran): the NTI-108 gate measure.
    pub checked_and_reached_caught_pct: Option<f64>,
}

/// Runs the mutation check of `outline` in `folder` (the new side of a range ending at `head`).
///
/// Errors: `bad-test-command`, `bad-prove-path`, `not-owned`, the repository texts of
/// [`explain_diff::check_clean_at`], `baseline-failed` (the tests fail before any mutation), `baseline-timeout`.
///
/// Security: see the module header. This runs the person's build and tests once per mutant.
pub fn prove(folder: &Path, head: &str, outline: &Outline, opts: &ProveOptions) -> Result<ProveReport, String> {
    let argv = &opts.argv;
    if argv.is_empty() || argv[0].is_empty() || argv[0].starts_with('-') || argv.len() > 64 {
        return Err("bad-test-command".into());
    }
    // SECURITY: path filters are plain relative prefixes (no `..`, not absolute; CWE-22); they only narrow the pick.
    if opts.only.len() > 32 || opts.only.iter().any(|p| safe_rel(p.trim_end_matches('/')).is_none()) {
        return Err("bad-prove-path".into());
    }
    if !owned_by_me(folder) {
        return Err("not-owned".into());
    }
    explain_diff::check_clean_at(folder, head)?;
    let limit = opts.limit.min(Duration::from_secs(MAX_RUN_SECS));
    match run_tests(folder, opts, limit) {
        RunOutcome::Passed => {}
        RunOutcome::Timeout => return Err("baseline-timeout".into()),
        RunOutcome::Failed | RunOutcome::NoBuild => return Err("baseline-failed".into()),
    }
    let fns: Vec<_> = outline
        .symbols
        .iter()
        .filter(|r| matches!(r.kind.as_str(), "fn" | "method") && r.path.ends_with(".rs"))
        // A test command covers only some of a multi-crate or multi-workspace diff; `only` keeps the mutants inside
        // the code it really builds and runs, so a function it never compiles is not counted as "survived".
        .filter(|r| opts.only.is_empty() || opts.only.iter().any(|p| in_prefix(&r.path, p)))
        .collect();
    let mut pick: Vec<_> = fns
        .iter()
        .filter(|r| matches!(r.mark, Mark::Checked | Mark::Reached))
        .collect();
    pick.extend(
        fns.iter()
            .filter(|r| matches!(r.mark, Mark::Assumed | Mark::Unexplained))
            .take(opts.sample.min(MAX_SAMPLE)),
    );
    let mut mutants = Vec::new();
    for r in pick {
        let Some(rel) = safe_rel(&r.path) else {
            continue;
        };
        let path = folder.join(rel);
        // SECURITY: only a regular file is read and written back; a link is never followed (CWE-59).
        let plain = std::fs::symlink_metadata(&path).map(|m| m.is_file()).unwrap_or(false);
        let Some(orig) = plain.then(|| std::fs::read(&path).ok()).flatten() else {
            continue;
        };
        let src = String::from_utf8_lossy(&orig).into_owned();
        let Some(at) = body_brace(&src, r.start, &r.name) else {
            mutants.push(Mutant {
                handle: r.handle.clone(),
                mark: r.mark,
                result: "no-body",
                seconds: 0.0,
            });
            continue;
        };
        let t0 = Instant::now();
        let outcome = {
            // SECURITY/integrity: the original bytes go back when this guard drops, whatever happens below.
            let _restore = Restore {
                path: &path,
                bytes: orig.clone(),
            };
            let mutated = format!("{} panic!(\"nexus-explain-mutant\"); {}", &src[..at], &src[at..]);
            if std::fs::write(&path, mutated).is_err() {
                continue;
            }
            run_tests(folder, opts, limit)
        };
        let result = match outcome {
            RunOutcome::Failed => "caught",
            RunOutcome::Passed => "survived",
            RunOutcome::NoBuild => "no-build",
            RunOutcome::Timeout => "timeout",
        };
        mutants.push(Mutant {
            handle: r.handle.clone(),
            mark: r.mark,
            result,
            seconds: (t0.elapsed().as_secs_f64() * 10.0).round() / 10.0,
        });
    }
    Ok(report(mutants))
}

/// Builds the per-mark counts and the gate measure from the mutants.
pub fn report(mutants: Vec<Mutant>) -> ProveReport {
    let by_mark: Vec<MarkCount> = [Mark::Checked, Mark::Reached, Mark::Assumed, Mark::Unexplained]
        .into_iter()
        .map(|m| {
            let ran: Vec<_> = mutants
                .iter()
                .filter(|x| x.mark == m && matches!(x.result, "caught" | "survived"))
                .collect();
            MarkCount {
                mark: m,
                run: ran.len(),
                caught: ran.iter().filter(|x| x.result == "caught").count(),
            }
        })
        .collect();
    let (run, caught) = by_mark
        .iter()
        .filter(|c| matches!(c.mark, Mark::Checked | Mark::Reached))
        .fold((0, 0), |(r, c), m| (r + m.run, c + m.caught));
    let pct = (run > 0).then(|| (caught as f64 * 1000.0 / run as f64).round() / 10.0);
    ProveReport {
        mutants,
        by_mark,
        checked_and_reached_caught_pct: pct,
    }
}

/// Splits a typed test command on whitespace into an argument vector (no shell, no quoting rules: CWE-78).
pub fn split_command(cmd: &str) -> Vec<String> {
    cmd.split_whitespace().map(str::to_string).collect()
}

/// `true` when `path` is `prefix` itself or lies under it (`a/b` covers `a/b/c.rs`, not `a/bc.rs`).
pub fn in_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    p.is_empty() || path == p || path.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
}

/// `true` when the folder is a directory owned by this user (Unix); any directory elsewhere.
fn owned_by_me(folder: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        std::fs::symlink_metadata(folder)
            .map(|m| m.is_dir() && m.uid() == me)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        std::fs::symlink_metadata(folder).map(|m| m.is_dir()).unwrap_or(false)
    }
}

/// Byte offset just after the opening brace of `fn name` declared at 1-based `start_line` (the NTI-53 rule: the
/// `fn` must be within 6 lines of the symbol start; a `;` before the brace means no body).
pub fn body_brace(src: &str, start_line: usize, name: &str) -> Option<usize> {
    let off: usize = src
        .split('\n')
        .take(start_line.saturating_sub(1))
        .map(|l| l.len() + 1)
        .sum();
    let b = src.as_bytes();
    let mut from = off.min(src.len());
    let at = loop {
        let i = from + src.get(from..)?.find("fn")?;
        let before_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        let mut j = i + 2;
        let ws = j < b.len() && b[j].is_ascii_whitespace();
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        let after = j + name.len();
        if before_ok
            && ws
            && src.get(j..after) == Some(name)
            && (after >= b.len() || !(b[after].is_ascii_alphanumeric() || b[after] == b'_'))
        {
            break after;
        }
        from = i + 2;
    };
    if src[off..at].matches('\n').count() > 6 {
        return None;
    }
    let mut depth: i64 = 0;
    for i in at..b.len().min(at + 4000) {
        match b[i] {
            b'(' | b'<' | b'[' => depth += 1,
            b'>' if b[i - 1] == b'-' => {}
            b')' | b'>' | b']' => depth -= 1,
            b';' if depth <= 0 => return None,
            b'{' if depth <= 0 => return Some(i + 1),
            _ => {}
        }
    }
    None
}

/// Restores a file's original bytes when dropped (also on a panic or an early return).
struct Restore<'a> {
    path: &'a Path,
    bytes: Vec<u8>,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        // SECURITY/integrity: the person's file always gets its original bytes back.
        let _ = std::fs::write(self.path, &self.bytes);
    }
}

/// Outcome of one test run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunOutcome {
    Passed,
    Failed,
    /// The code did not build (cargo's "could not compile" / `error[E...]`): not a test catching the mutant.
    NoBuild,
    Timeout,
}

/// Runs the test command in `folder`; reads up to 1 MiB of each output stream (to tell a build failure from a
/// failing test) and throws the rest away. The output is never shown or kept (CWE-532).
fn run_tests(folder: &Path, opts: &ProveOptions, limit: Duration) -> RunOutcome {
    let mut cmd = Command::new(&opts.argv[0]);
    cmd.args(&opts.argv[1..])
        // The plain `C:\...` form on Windows; a batch file refuses the `\\?\` form that `canonicalize` gives.
        .current_dir(crate::fsutil::plain_path(folder))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(env) = &opts.env {
        // SECURITY: only the allow-listed variables reach the tests (CWE-526).
        cmd.env_clear().envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
    let Ok(mut child) = cmd.spawn() else {
        return RunOutcome::Failed;
    };
    let drain = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let _ = (&mut r).take(1 << 20).read_to_end(&mut buf);
                let _ = std::io::copy(&mut r, &mut std::io::sink());
            }
            buf
        })
    };
    let out = drain(child.stdout.take().map(|x| Box::new(x) as Box<dyn Read + Send>));
    let err = drain(child.stderr.take().map(|x| Box::new(x) as Box<dyn Read + Send>));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() > limit => {
                // SECURITY: a hung test is killed at the limit (CWE-400).
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(_) => break None,
        }
    };
    let text = [out.join().unwrap_or_default(), err.join().unwrap_or_default()].concat();
    let text = String::from_utf8_lossy(&text);
    match status {
        None => RunOutcome::Timeout,
        Some(s) if s.success() => RunOutcome::Passed,
        Some(_) if text.contains("could not compile") || text.contains("error[E") => RunOutcome::NoBuild,
        Some(_) => RunOutcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_brace_finds_the_body_not_the_signature() {
        let src = "/// d\npub fn add_one(x: Vec<u8>) -> Result<u8, ()> {\n    Ok(1)\n}\ntrait T {\n    fn decl(&self) -> u8;\n}\n";
        let at = body_brace(src, 2, "add_one").unwrap();
        assert_eq!(&src[at - 1..at + 6], "{\n    O");
        assert_eq!(body_brace(src, 6, "decl"), None);
        assert_eq!(body_brace(src, 2, "add"), None);
    }

    #[test]
    fn prove_paths_are_prefixes_of_whole_segments() {
        assert!(in_prefix("crates/a/src/lib.rs", "crates/a"));
        assert!(in_prefix("crates/a/src/lib.rs", "crates/a/"));
        assert!(!in_prefix("crates/ab/src/lib.rs", "crates/a"));
        assert!(in_prefix("x.rs", ""));
    }

    #[test]
    fn report_counts_only_verdicts_and_the_gate_measure() {
        let m = |mark, result| Mutant {
            handle: "a.rs:f".into(),
            mark,
            result,
            seconds: 0.0,
        };
        let r = report(vec![
            m(Mark::Checked, "caught"),
            m(Mark::Reached, "survived"),
            m(Mark::Reached, "no-build"),
            m(Mark::Assumed, "caught"),
        ]);
        assert_eq!(
            r.by_mark[0],
            MarkCount {
                mark: Mark::Checked,
                run: 1,
                caught: 1
            }
        );
        assert_eq!(
            r.by_mark[1],
            MarkCount {
                mark: Mark::Reached,
                run: 1,
                caught: 0
            }
        );
        assert_eq!(r.checked_and_reached_caught_pct, Some(50.0));
        assert_eq!(report(vec![]).checked_and_reached_caught_pct, None);
    }

    #[test]
    fn refuses_bad_commands_paths_and_unclean_folders_before_running_anything() {
        let o = Outline::default();
        let base = ProveOptions {
            argv: vec![],
            sample: 0,
            limit: Duration::from_secs(10),
            only: vec![],
            env: None,
        };
        let d = std::env::temp_dir().join(format!("nti108-prove-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(prove(&d, "HEAD", &o, &base).unwrap_err(), "bad-test-command");
        let opt = ProveOptions {
            argv: vec!["--x".into()],
            ..base.clone()
        };
        assert_eq!(prove(&d, "HEAD", &o, &opt).unwrap_err(), "bad-test-command");
        let ok_cmd = ProveOptions {
            argv: vec!["true".into()],
            ..base.clone()
        };
        for bad in ["../x", "/etc"] {
            let opt = ProveOptions {
                only: vec![bad.into()],
                ..ok_cmd.clone()
            };
            assert_eq!(prove(&d, "HEAD", &o, &opt).unwrap_err(), "bad-prove-path", "{bad}");
        }
        // Not a git repository: refused by the repository check, the command never runs.
        assert!(prove(&d, "HEAD", &o, &ok_cmd)
            .unwrap_err()
            .contains("not a git repository"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// git on a scratch folder only, with an empty HOME and no system config.
    fn sh_git(dir: &Path, args: &[&str]) -> bool {
        // On Windows git also needs the system folder and a temporary folder.
        crate::fsutil::test_os::windows_basics(Command::new("git").env_clear())
            .args(args)
            .current_dir(dir)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@invalid")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// End to end on a real scratch crate: the checked and reached functions are caught, the untested one survives,
    /// every file is restored byte for byte, and a dirty folder or a range that does not end at HEAD is refused.
    #[test]
    fn proves_a_real_crate_and_restores_every_file() {
        use crate::explain_diff::{run, Source};
        let d = std::env::temp_dir().join(format!("nti108-prove-crate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("tests")).unwrap();
        if !sh_git(&d, &["init", "-q"]) || Command::new("cargo").arg("--version").output().is_err() {
            eprintln!("git or cargo not available: skipped");
            return;
        }
        std::fs::write(
            d.join("Cargo.toml"),
            "[package]\nname = \"shop\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(d.join(".gitignore"), "/target\n").unwrap();
        std::fs::write(d.join("src/lib.rs"), "").unwrap();
        assert!(sh_git(&d, &["add", "."]) && sh_git(&d, &["commit", "-qm", "base"]));
        let lib = "/// Adds tax.\npub fn add_tax(x: u32) -> u32 {\n    round_cents(x) + 1\n}\n\npub fn round_cents(x: u32) -> u32 {\n    x\n}\n\npub fn lonely_helper() -> u32 {\n    7\n}\n";
        std::fs::write(d.join("src/lib.rs"), lib).unwrap();
        std::fs::write(
            d.join("tests/tax.rs"),
            "#[test]\nfn adds_tax() {\n    assert_eq!(shop::add_tax(1), 2);\n}\n",
        )
        .unwrap();
        assert!(sh_git(&d, &["add", "."]) && sh_git(&d, &["commit", "-qm", "tax"]));
        let (outline, _) = run(&Source::Range {
            root: d.clone(),
            base: "HEAD~1".into(),
            head: "HEAD".into(),
        })
        .unwrap();
        let target = d.join("target");
        let opts = ProveOptions {
            argv: split_command(&format!("cargo test -q --offline --target-dir {}", target.display())),
            sample: 5,
            limit: Duration::from_secs(300),
            only: vec!["src".into()],
            env: None,
        };
        let r = prove(&d, "HEAD", &outline, &opts).unwrap();
        let res = |n: &str| r.mutants.iter().find(|m| m.handle.ends_with(n)).map(|m| m.result);
        assert_eq!(res(":add_tax"), Some("caught"), "{r:?}");
        assert_eq!(res(":round_cents"), Some("caught"));
        assert_eq!(res(":lonely_helper"), Some("survived"));
        assert_eq!(r.checked_and_reached_caught_pct, Some(100.0));
        assert_eq!(
            std::fs::read_to_string(d.join("src/lib.rs")).unwrap(),
            lib,
            "file restored byte for byte"
        );
        // A range that does not end at the checked-out commit, and a dirty folder, are refused before any run.
        assert!(prove(&d, "HEAD~1", &outline, &opts)
            .unwrap_err()
            .contains("must end at the commit"));
        std::fs::write(d.join("src/lib.rs"), format!("{lib}// edit\n")).unwrap();
        assert!(prove(&d, "HEAD", &outline, &opts)
            .unwrap_err()
            .contains("uncommitted edits"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn split_command_never_uses_a_shell() {
        assert_eq!(
            split_command(" cargo  test -q ; rm -rf / "),
            ["cargo", "test", "-q", ";", "rm", "-rf", "/"]
        );
    }
}
