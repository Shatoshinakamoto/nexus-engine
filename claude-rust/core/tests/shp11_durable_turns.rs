//! File: claude-rust/core/tests/shp11_durable_turns.rs
//!
//! Purpose: SHP-11 end to end with the real programs: `nexus` and `nexus-develop runner` are killed (SIGKILL /
//! TerminateProcess) after the model server got the question and before it answered. The turn must be held as
//! `dispatch uncertain`, nothing may be sent again by itself, and `sessions resend` / `sessions drop` must do what they
//! say. The server counts every request, so "not sent" is measured at the receiving side.
//! Inputs/outputs: a private temp folder and a loopback HTTP server inside the test.
//! Security: CWE-694 (no double sending), CWE-362 (two programs, one session), CWE-532 (no prompt in the journal).
//! Dependencies: std, serde_json, claude_rust_core.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// A model server that counts questions and answers `DONE` only while `answers` is true.
struct Server {
    url: String,
    asked: Arc<AtomicUsize>,
    answers: Arc<AtomicBool>,
    last: Arc<Mutex<String>>,
}

fn read_request(s: &mut TcpStream) -> Option<String> {
    let mut r = BufReader::new(s);
    let mut len = 0;
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).ok()? == 0 {
            return None;
        }
        if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().ok()?;
        }
        if l == "\r\n" {
            break;
        }
    }
    let mut b = vec![0; len];
    r.read_exact(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

fn server() -> Server {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let s = Server {
        url: format!("http://{}/v1", l.local_addr().unwrap()),
        asked: Default::default(),
        answers: Default::default(),
        last: Default::default(),
    };
    let (asked, answers, last) = (s.asked.clone(), s.answers.clone(), s.last.clone());
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let (asked, answers, last) = (asked.clone(), answers.clone(), last.clone());
            std::thread::spawn(move || {
                let mut c = c;
                let Some(body) = read_request(&mut c) else {
                    return;
                };
                *last.lock().unwrap() = body;
                asked.fetch_add(1, Ordering::SeqCst);
                if !answers.load(Ordering::SeqCst) {
                    // The question arrived and no answer comes: the time in which the program is killed.
                    std::thread::sleep(Duration::from_secs(120));
                    return;
                }
                let b = json!({"choices": [{"message": {"role": "assistant", "content": "DONE: all good"}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).to_string();
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
            });
        }
    });
    s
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

fn tmp(name: &str) -> (PathBuf, PathBuf) {
    let d = std::env::temp_dir().join(format!("nexus-shp11-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let project = d.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("notes.md"), "hello\n").unwrap();
    (d.join("data"), project)
}

fn nexus(data: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus"));
    c.args(args)
        .arg(format!("--nexus-data-dir={}", data.display()));
    c.stdin(Stdio::null()).env_remove("NEXUS_API_KEY");
    c
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn held(data: &Path) -> Vec<Value> {
    let o = nexus(data, &["sessions", "held", "--json"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    serde_json::from_slice::<Value>(&o.stdout).unwrap()["held"]
        .as_array()
        .unwrap()
        .clone()
}

/// Starts `c`, waits until the server has question number `n`, and kills the program.
fn kill_after_question(mut c: Command, s: &Server, n: usize) {
    let mut k: Child = c
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("the question", || {
        (s.asked.load(Ordering::SeqCst) >= n).then_some(())
    });
    k.kill().unwrap();
    k.wait().unwrap();
}

#[test]
fn a_killed_run_is_held_and_sent_again_only_when_the_person_says_so() {
    let (data, project) = tmp("run");
    let s = server();
    let secret_task = "read @notes.md and tell me my private plan";
    let root = project.to_string_lossy().into_owned();
    let run = nexus(
        &data,
        &[
            "--endpoint",
            &s.url,
            "--model",
            "m",
            "--mode",
            "plan",
            "--root",
            &root,
            secret_task,
        ],
    );
    kill_after_question(run, &s, 1);

    let h = held(&data);
    assert_eq!(h.len(), 1, "{h:?}");
    assert_eq!(
        (
            &h[0]["uncertain"],
            &h[0]["state"],
            &h[0]["origin"],
            &h[0]["kind"]
        ),
        (
            &json!(true),
            &json!("sent"),
            &json!("person"),
            &json!("model")
        )
    );
    assert_eq!(h[0]["files"], json!(["notes.md"]));
    let id = h[0]["id"].as_str().unwrap().to_string();
    let session = h[0]["session"].as_str().unwrap().to_string();
    let journal =
        std::fs::read_to_string(data.join("cli/turns").join(format!("{session}.jsonl"))).unwrap();
    assert!(!journal.contains("private plan"), "{journal}");
    assert!(!project.join("cli").exists());

    // Looking, listing and even --resume send nothing.
    s.answers.store(true, Ordering::SeqCst);
    let o = nexus(&data, &["sessions", "held"]).output().unwrap();
    assert!(text(&o).contains("dispatch uncertain"), "{}", text(&o));
    let o = nexus(&data, &["--resume", &session]).output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o).contains(&format!("nexus sessions resend {session}")),
        "{}",
        text(&o)
    );
    assert_eq!(s.asked.load(Ordering::SeqCst), 1);

    // The person's yes sends it once, the model hears of the interruption, and the run ends normally.
    let o = nexus(&data, &["sessions", "resend", &id]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(s.asked.load(Ordering::SeqCst), 2);
    assert!(s
        .last
        .lock()
        .unwrap()
        .contains("NEXUS note: the program stopped"));
    assert!(held(&data).is_empty());
    let o = nexus(&data, &["sessions", "resend", &id]).output().unwrap();
    assert_eq!(o.status.code(), Some(2), "decided once");
    assert_eq!(s.asked.load(Ordering::SeqCst), 2);
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}

/// What the next test starts as its own process: a command recorded in the journal that never ends.
#[test]
fn child_runs_a_command() {
    use claude_rust_core::turn_journal::{step, with, Origin, TurnStore};
    let Some(d) = std::env::var_os("NEXUS_SHP11_CHILD").map(PathBuf::from) else {
        return;
    };
    let j = TurnStore::new(&d)
        .open("0123456789abcdef", Origin::Person)
        .unwrap();
    let _ = with(Some(j), || {
        step("command", "[\"make\",\"deploy\"]", || {
            std::fs::write(d.join("started"), "").unwrap();
            std::thread::sleep(Duration::from_secs(120));
            Ok(())
        })
    });
}

#[test]
fn a_command_that_was_running_is_held_as_uncertain() {
    let (data, _) = tmp("command");
    std::fs::create_dir_all(&data).unwrap();
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", "child_runs_a_command"])
        .env("NEXUS_SHP11_CHILD", &data);
    let mut k = c
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("the command", || {
        data.join("started").exists().then_some(())
    });
    assert!(held(&data).is_empty(), "it is still running");
    k.kill().unwrap();
    k.wait().unwrap();
    let h = held(&data);
    assert_eq!(
        (h.len(), &h[0]["uncertain"], &h[0]["text"]),
        (1, &json!(true), &json!("[\"make\",\"deploy\"]"))
    );
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}

#[test]
fn a_dropped_turn_sends_nothing_and_two_programs_do_not_share_a_session() {
    let (data, project) = tmp("drop");
    let s = server();
    let root = project.to_string_lossy().into_owned();
    let mut c = nexus(
        &data,
        &[
            "--endpoint",
            &s.url,
            "--model",
            "m",
            "--mode",
            "plan",
            "--root",
            &root,
            "say hi",
        ],
    );
    let mut k = c
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("the question", || {
        (s.asked.load(Ordering::SeqCst) == 1).then_some(())
    });
    // While the program lives, its turn is on its way, not held, and nobody else may use the session.
    assert!(held(&data).is_empty());
    let session = std::fs::read_dir(data.join("cli/sessions"))
        .unwrap()
        .flatten()
        // The folder also holds lock files, in no fixed order: only `<16 hex>.json` names a session.
        .find_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".json")?;
            (id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_string())
        })
        .unwrap();
    for args in [
        &["--resume", session.as_str()][..],
        &["sessions", "rm", session.as_str()],
    ] {
        let o = nexus(&data, args).output().unwrap();
        assert!(
            text(&o).contains("in use by another nexus program"),
            "{}",
            text(&o)
        );
    }
    k.kill().unwrap();
    k.wait().unwrap();
    let o = nexus(&data, &["sessions", "drop", &session])
        .output()
        .unwrap();
    assert!(o.status.success() && held(&data).is_empty(), "{}", text(&o));
    assert_eq!(s.asked.load(Ordering::SeqCst), 1);
    assert!(nexus(&data, &["sessions", "rm", &session])
        .status()
        .unwrap()
        .success());
    assert!(!data
        .join("cli/turns")
        .join(format!("{session}.jsonl"))
        .exists());
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}

#[test]
fn a_killed_scheduled_run_does_not_start_again_with_the_next_tick() {
    let (data, project) = tmp("schedule");
    let s = server();
    let root = project.to_string_lossy().into_owned();
    let o = nexus(
        &data,
        &[
            "schedule",
            "add",
            "--every",
            "1h",
            "--endpoint",
            &s.url,
            "--model",
            "m",
            "--mode",
            "plan",
            "--root",
            &root,
            "--now",
            "look around",
        ],
    )
    .output()
    .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    kill_after_question(nexus(&data, &["schedule", "run-due"]), &s, 1);
    s.answers.store(true, Ordering::SeqCst);
    let o = nexus(&data, &["schedule", "run-due"]).output().unwrap();
    assert!(text(&o).contains("0 ran"), "{}", text(&o));
    assert_eq!(s.asked.load(Ordering::SeqCst), 1);
    let h = held(&data);
    assert_eq!((h.len(), &h[0]["origin"]), (1, &json!("schedule")));
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}

#[test]
fn a_killed_background_turn_keeps_its_messages_for_the_person() {
    use claude_rust_core::coord::{unread_count, CoordStore, Who};
    let (data, _) = tmp("runner");
    let s = server();
    let (pj, co, t) = (
        "pj_00000000000000aa",
        "th_000000000000000c",
        "th_0000000000000001",
    );
    let c = CoordStore::new(data.join("develop"));
    c.act(
        &Who::Person,
        "roleSet",
        &json!({"projectId": pj, "threadId": co, "role": "coordinator", "title": "main"}),
    )
    .unwrap();
    c.act(
        &Who::Model { thread: t.into() },
        "roleSet",
        &json!({"projectId": pj, "title": "w"}),
    )
    .unwrap();
    c.act(
        &Who::Model { thread: co.into() },
        "send",
        &json!({"to": t, "text": "do the job"}),
    )
    .unwrap();
    let runner = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-develop"));
        c.arg(format!("--nexus-data-dir={}", data.display()));
        c.args([
            "runner",
            "--project",
            pj,
            "--threads",
            t,
            "--endpoint",
            &s.url,
            "--model",
            "m",
            "--once",
        ]);
        c.stdin(Stdio::null()).env_remove("NEXUS_WORK_API_KEY");
        c
    };
    kill_after_question(runner(), &s, 1);
    s.answers.store(true, Ordering::SeqCst);
    let h = held(&data);
    assert_eq!(
        (
            h.len(),
            &h[0]["session"],
            &h[0]["origin"],
            &h[0]["uncertain"]
        ),
        (1, &json!(t), &json!("message"), &json!(true))
    );
    // The next runner finds the message taken and asks nothing.
    assert!(runner().output().unwrap().status.success());
    assert_eq!(s.asked.load(Ordering::SeqCst), 1);
    // The person sends it again: unread first, then answered by the next runner, once.
    let o = nexus(&data, &["sessions", "resend", h[0]["id"].as_str().unwrap()])
        .output()
        .unwrap();
    assert!(text(&o).contains("1 message(s)"), "{}", text(&o));
    assert_eq!(unread_count(&c.load().unwrap(), t), 1);
    assert!(runner().output().unwrap().status.success());
    assert!(s.last.lock().unwrap().contains("do the job"));
    assert_eq!(s.asked.load(Ordering::SeqCst), 2);
    assert!(held(&data).is_empty());
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}
