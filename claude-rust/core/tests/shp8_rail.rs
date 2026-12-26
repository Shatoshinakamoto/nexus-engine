//! File: claude-rust/core/tests/shp8_rail.rs
//!
//! Purpose: SHP-8, `nexus rail` end to end with the real program: output passes through unchanged, the exit code is the
//! command's own, the state file changes while the command runs, two rails at once do not disturb each other, a stop or
//! a killed rail does not leave the command running, and an agent's environment is refused.
//! Inputs/outputs: a private temp folder; this test program itself is the "test command" (libtest prints real cargo
//! output). Trust boundary: child processes of the test only.
//! Security: covers CWE-862 / NIST AC-6 (agent refused), CWE-404 (no orphan), CWE-532 (redaction) and CWE-150.
//! Dependencies: std, serde_json, claude_rust_core (names and fsutil).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus-shp8-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rail(data: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus"));
    c.arg("rail")
        .env_remove(claude_rust_core::rail::AGENT_ENV)
        .stdin(Stdio::null());
    c.env("NEXUS_SHP8_CHILD", "1").env("NO_COLOR", "1");
    c.current_dir(data);
    c
}

fn run_args(c: &mut Command, data: &Path, extra: &[&str]) {
    c.arg("run")
        .args(extra)
        .arg(format!("--nexus-data-dir={}", data.display()))
        .arg("--");
}

/// Adds this test program with one `child_...` test as the command.
fn me(c: &mut Command, tests: &[&str]) {
    c.arg(std::env::current_exe().unwrap())
        .arg("--exact")
        .args(tests)
        .arg("--test-threads=1");
}

fn states(data: &Path) -> Vec<Value> {
    std::fs::read_dir(data.join("rail"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_str(&std::fs::read_to_string(e.path()).ok()?).ok())
        .collect()
}

fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let t = Instant::now();
    loop {
        if let Some(x) = f() {
            return x;
        }
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "waited too long for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn is_child() -> bool {
    std::env::var_os("NEXUS_SHP8_CHILD").is_some()
}

// ---- what the rail runs; without the marker these do nothing ----

#[test]
fn child_ok() {}

#[test]
fn child_fails() {
    assert!(
        !is_child(),
        "wrong on purpose, key sk-ant-api03-{}",
        "Ab1".repeat(20)
    );
}

#[test]
fn child_waits() {
    if is_child() {
        std::fs::write("child.pid", std::process::id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(120));
    }
}

// ---- the tests ----

#[test]
fn output_and_exit_code_are_the_commands_own() {
    let d = tmp("own");
    let mut plain = Command::new(std::env::current_exe().unwrap());
    let plain = plain
        .args(["--exact", "child_ok", "child_fails", "--test-threads=1"])
        .env("NEXUS_SHP8_CHILD", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let mut c = rail(&d);
    run_args(&mut c, &d, &["--lines", "all"]);
    me(&mut c, &["child_ok", "child_fails"]);
    let o = c.output().unwrap();
    let text = |b: &[u8]| {
        // Times, thread ids and the like differ from run to run.
        String::from_utf8_lossy(b)
            .lines()
            .filter(|l| !l.contains("finished in") && !l.contains("panicked"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(o.status.code(), plain.status.code());
    assert_eq!(o.status.code(), Some(101));
    assert_eq!(text(&o.stdout), text(&plain.stdout));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("rail passed  child_ok") && err.contains("rail failed  child_fails"),
        "{err}"
    );
    assert!(
        err.contains("rail: 1 passed, 1 failed, 0 skipped; the command failed (exit code 101)"),
        "{err}"
    );

    let s = states(&d);
    assert_eq!(s.len(), 1);
    assert_eq!(
        (&s[0]["state"], &s[0]["exitCode"], &s[0]["format"]),
        (&"failed".into(), &101.into(), &"cargo".into())
    );
    // SECURITY: the key of the failing test went to the terminal, as without a rail, and not into the file (CWE-532).
    let all = s[0].to_string();
    assert!(
        all.contains("wrong on purpose") && !all.contains("Ab1Ab1Ab1"),
        "{all}"
    );

    // list and show read it back.
    let dir = format!("--nexus-data-dir={}", d.display());
    let o = rail(&d).args(["list", "--json", &dir]).output().unwrap();
    let l: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(l["runs"][0]["counts"]["failed"], 1);
    let o = rail(&d).args(["show", &dir]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("failed     child_fails"));
    let o = rail(&d)
        .args(["show", "../../etc/passwd", &dir])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn unknown_output_still_runs_and_a_missing_program_is_said() {
    let d = tmp("plain");
    let mut c = rail(&d);
    run_args(&mut c, &d, &[]);
    c.args([env!("CARGO_BIN_EXE_nexus"), "--version"]);
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    // The version line also names the commit when the build knows it.
    assert!(
        String::from_utf8_lossy(&o.stdout).starts_with(&format!("nexus {}", env!("CARGO_PKG_VERSION")))
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("no test results recognised"));
    assert!(states(&d)[0]["tail"]
        .as_str()
        .unwrap()
        .starts_with("nexus "));

    let mut c = rail(&d);
    run_args(&mut c, &d, &[]);
    let o = c.arg("no-such-program-shp8").output().unwrap();
    assert_eq!(o.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not found"));
    // Wrong usage starts nothing.
    for bad in [
        &["run"][..],
        &["run", "--format", "x", "--", "true"],
        &["run", "true"],
        &["frob"],
        &["run", "--nexus-data-dir=rel", "--", "true"],
    ] {
        assert_eq!(
            rail(&d).args(bad).output().unwrap().status.code(),
            Some(2),
            "{bad:?}"
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn an_agent_may_not_start_a_rail() {
    let d = tmp("agent");
    let mut c = rail(&d);
    run_args(&mut c, &d, &[]);
    me(&mut c, &["child_ok"]);
    let o = c
        .env(claude_rust_core::rail::AGENT_ENV, "1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(127));
    assert!(o.stdout.is_empty() && states(&d).is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("only the person"));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn two_rails_at_once_keep_their_own_file_and_show_running_tests() {
    let d = tmp("two");
    let mut kids: Vec<_> = (0..2)
        .map(|_| {
            let mut c = rail(&d);
            run_args(&mut c, &d, &[]);
            me(&mut c, &["child_ok", "child_waits"]);
            c.stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    // Both are seen live: one test done, one running.
    wait_for("two running rails", || {
        let s = states(&d);
        (s.len() == 2
            && s.iter().all(|v| {
                v["state"] == "running" && v["counts"]["passed"] == 1 && v["counts"]["running"] == 1
            }))
        .then_some(())
    });
    for k in &mut kids {
        k.kill().unwrap();
        k.wait().unwrap();
    }
    let _ = std::fs::remove_dir_all(d);
}

#[cfg(unix)]
fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process exists. A zombie of init counts as gone below.
    let there = unsafe { libc::kill(pid, 0) } == 0;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    there && !stat.contains(") Z ")
}

/// Starts a rail around `child_waits` and returns it with the process id of the command.
#[cfg(unix)]
fn waiting(d: &Path) -> (std::process::Child, i32) {
    let mut c = rail(d);
    run_args(&mut c, d, &[]);
    me(&mut c, &["child_waits"]);
    let k = c
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = wait_for("the command", || {
        std::fs::read_to_string(d.join("child.pid"))
            .ok()?
            .parse()
            .ok()
    });
    (k, pid)
}

#[cfg(unix)]
#[test]
fn a_stop_reaches_the_command() {
    let d = tmp("stop");
    let (mut k, pid) = waiting(&d);
    // SAFETY: the rail is this test's own child and not reaped yet.
    unsafe { libc::kill(k.id() as i32, libc::SIGTERM) };
    let st = k.wait().unwrap();
    assert_eq!(st.code(), Some(128 + libc::SIGTERM));
    wait_for("the command to end", || (!alive(pid)).then_some(()));
    let s = states(&d);
    assert_eq!(
        (s[0]["state"].as_str(), s[0]["tests"][0]["state"].as_str()),
        (Some("stopped"), Some("unfinished"))
    );
    let _ = std::fs::remove_dir_all(d);
}

#[cfg(target_os = "linux")]
#[test]
fn a_killed_rail_takes_the_command_with_it() {
    let d = tmp("kill");
    let (mut k, pid) = waiting(&d);
    k.kill().unwrap(); // SIGKILL: the rail cannot clean up
    k.wait().unwrap();
    wait_for("the command to end", || (!alive(pid)).then_some(()));
    let _ = std::fs::remove_dir_all(d);
}
