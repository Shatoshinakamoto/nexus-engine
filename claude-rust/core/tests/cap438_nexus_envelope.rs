//! File: claude-rust/core/tests/cap438_nexus_envelope.rs
//!
//! Purpose: CAP-438 through the shipped `nexus` program: `envelope keygen`, `envelope sign`, then a run with
//! `--envelope` against a stand-in model server on loopback that answers with scripted actions.
//! Inputs: the built binary (CARGO_BIN_EXE_nexus) and temporary folders. Outputs: test results.
//! Security: proves the refusals by their effect on disk and on the stand-in (no file changed, no model call), not
//! by the program's own words alone (NIST AC-3, AC-6; CWE-347, CWE-862).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const BROKEN: &str = "def add(a, b):\n    return a - b\n";
const FIX: &str = "EDIT: add.py\n```\n<<<<<<< SEARCH\n    return a - b\n=======\n    return a + b\n>>>>>>> REPLACE\n```\n";

/// An OpenAI-compatible endpoint that gives `answers` in order (the last one repeats) and counts the calls.
fn stand_in(answers: Vec<String>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut len, mut line) = (0usize, String::new());
            while reader.read_line(&mut line).unwrap_or(0) > 2 {
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
                line.clear();
            }
            let mut body = vec![0; len];
            let _ = reader.read_exact(&mut body);
            let n = seen.fetch_add(1, Ordering::SeqCst);
            let text = &answers[n.min(answers.len() - 1)];
            let reply = serde_json::json!({"choices": [{"message": {"role": "assistant", "content": text}}]}).to_string();
            let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len());
        }
    });
    (url, calls)
}

fn folder(name: &str, branch: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cap438-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("work/.git")).unwrap();
    std::fs::write(d.join("work/.git/HEAD"), format!("ref: refs/heads/{branch}\n")).unwrap();
    std::fs::write(d.join("work/add.py"), BROKEN).unwrap();
    std::fs::write(d.join("work/check.py"), "from add import add\nassert add(1, 2) == 3\n").unwrap();
    d
}

fn nexus(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nexus")).args(args).env_remove("NEXUS_API_KEY").stdin(Stdio::null()).output().expect("run nexus")
}

fn text(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Makes a key and a signed envelope in `d`; returns (envelope file, public key).
fn signed(d: &Path, max_steps: u32, tools: &[&str]) -> (PathBuf, String) {
    let (key, policy, out) = (d.join("owner.key"), d.join("policy.json"), d.join("signed.json"));
    let made = nexus(&["envelope", "keygen", text(&key)]);
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let body = serde_json::json!({"goal": "make add return the sum", "max_wall_hours": 1.0, "max_watt_hours": 500.0,
        "max_steps": max_steps, "allowed_tools": tools, "staging_branch_only": true, "stop_on_all_tests_green": true});
    std::fs::write(&policy, body.to_string()).unwrap();
    let done = nexus(&["envelope", "sign", text(&key), text(&policy), text(&out)]);
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    (out, String::from_utf8(made.stdout).unwrap().trim().to_string())
}

fn run(d: &Path, url: &str, envelope: &Path, key: &str) -> String {
    let work = d.join("work");
    let out = nexus(&[
        "--envelope", text(envelope), "--envelope-key", key, "--watts", "100", "--endpoint", url, "--model", "stand-in",
        "--mode", "auto-edit", "--root", text(&work), "--check", r#"["python3","-B","check.py"]"#, "--no-save",
    ]);
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

const TOOLS: [&str; 3] = ["readonly", "sandbox_test", "edit_staging"];

fn add_py(d: &Path) -> String {
    std::fs::read_to_string(d.join("work/add.py")).unwrap()
}

#[test]
fn a_signed_envelope_runs_on_staging_and_stops_when_the_check_passes() {
    let d = folder("green", "staging/fix-add");
    let (envelope, key) = signed(&d, 10, &TOOLS);
    let (url, calls) = stand_in(vec![format!("{FIX}READ: add.py")]);
    let log = run(&d, &url, &envelope, &key);
    assert!(add_py(&d).contains("a + b"), "{log}");
    assert!(log.contains("all tests are green"), "{log}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "{log}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn outside_the_envelope_nothing_is_changed_or_run() {
    // Another branch: the edit does not happen.
    let d = folder("main", "main");
    let (envelope, key) = signed(&d, 10, &TOOLS);
    let (url, calls) = stand_in(vec![format!("{FIX}READ: add.py")]);
    let log = run(&d, &url, &envelope, &key);
    assert_eq!(add_py(&d), BROKEN, "{log}");
    assert!(log.contains("only staging/ branches"), "{log}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "{log}");

    // A command the envelope does not allow ends the run before it runs.
    let (url, _) = stand_in(vec![r#"RUN: ["touch","ran"]"#.into()]);
    std::fs::write(d.join("work/.git/HEAD"), "ref: refs/heads/staging/x\n").unwrap();
    let log = run(&d, &url, &envelope, &key);
    assert!(log.contains("not allowed (shell)") && !d.join("work/ran").exists(), "{log}");
    let _ = std::fs::remove_dir_all(&d);

    // Even when the envelope allows `shell`, it approves nothing: nobody is at the keyboard, so nothing runs.
    let d = folder("shell", "staging/x");
    let (envelope, key) = signed(&d, 2, &["readonly", "sandbox_test", "shell"]);
    let (url, _) = stand_in(vec![r#"RUN: ["touch","ran"]"#.into()]);
    let log = run(&d, &url, &envelope, &key);
    assert!(!d.join("work/ran").exists(), "{log}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_wrong_key_a_changed_envelope_and_the_step_budget_are_enforced() {
    let d = folder("sig", "staging/x");
    let (envelope, key) = signed(&d, 1, &TOOLS);
    let (url, calls) = stand_in(vec!["READ: add.py".into(), format!("{FIX}READ: add.py")]);
    let wrong = "0".repeat(64);
    assert!(run(&d, &url, &envelope, &wrong).contains("untrusted signer"));
    let changed = d.join("changed.json");
    let raw = std::fs::read_to_string(&envelope).unwrap().replace("\"max_steps\": 1", "\"max_steps\": 50");
    std::fs::write(&changed, raw).unwrap();
    assert!(run(&d, &url, &changed, &key).contains("changed since it was signed"));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a refused envelope never reaches the model");
    let log = run(&d, &url, &envelope, &key);
    assert!(log.contains("the step budget is used up"), "{log}");
    assert_eq!((calls.load(Ordering::SeqCst), add_py(&d)), (1, BROKEN.to_string()), "{log}");
    let _ = std::fs::remove_dir_all(&d);
}
