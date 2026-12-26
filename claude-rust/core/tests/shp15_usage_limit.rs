//! File: claude-rust/core/tests/shp15_usage_limit.rs
//!
//! Purpose: SHP-15 end to end with the real `nexus` program and two loopback model servers. The first one answers one
//! step and then says "insufficient_quota". The run must end cleanly and hold the question as not sent; nothing may go to
//! any server until the person says so; `sessions switch` must bring the saved context to the second server, once, and
//! without the first server's key. Every request is counted and kept at the receiving side.
//! Inputs/outputs: a private temp folder and HTTP servers on 127.0.0.1 inside the test.
//! Security: CWE-694 (no double sending), CWE-522 (a key stays with its provider), OWASP LLM06 (no switch by itself).
//! Dependencies: std, serde_json, claude_rust_core.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

/// A server that gives the prepared replies in order (the last one again and again) and keeps head and body of each
/// request.
struct Server {
    url: String,
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

fn server(replies: Vec<String>) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let s = Server {
        url: format!("http://{}/v1", l.local_addr().unwrap()),
        seen: Default::default(),
    };
    let seen = s.seen.clone();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut head, mut len) = (String::new(), 0);
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).unwrap_or(0) == 0 || l == "\r\n" {
                    break;
                }
                if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                head.push_str(&l);
            }
            let mut b = vec![0; len];
            if r.read_exact(&mut b).is_err() || head.is_empty() {
                continue;
            }
            let n = {
                let mut s = seen.lock().unwrap();
                s.push((head, String::from_utf8_lossy(&b).into_owned()));
                s.len()
            };
            let _ = c.write_all(replies[(n - 1).min(replies.len() - 1)].as_bytes());
        }
    });
    s
}

fn answer(text: &str) -> String {
    let b = json!({"choices": [{"message": {"role": "assistant", "content": text}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).to_string();
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
}

fn refusal(code: &str) -> String {
    let b = json!({"error": {"message": "\u{1b}[2Jbuy more", "code": code}}).to_string();
    format!("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7200\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
}

fn tmp(name: &str) -> (PathBuf, String) {
    let d = std::env::temp_dir().join(format!("nexus-shp15-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let project = d.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("notes.md"), "the first step read this line\n").unwrap();
    (d.join("data"), project.to_string_lossy().into_owned())
}

/// Runs `nexus` with a made-up key in the environment.
fn nexus(data: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nexus"))
        .args(args)
        .arg(format!("--nexus-data-dir={}", data.display()))
        .stdin(Stdio::null())
        .env("NEXUS_API_KEY", "first-key")
        .env("SECOND_KEY", "second-key")
        .env_remove("NEXUS_BUDGET_ID")
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn held(data: &Path) -> Vec<Value> {
    let o = nexus(data, &["sessions", "held", "--json"]);
    serde_json::from_slice::<Value>(&o.stdout).unwrap()["held"]
        .as_array()
        .unwrap()
        .clone()
}

/// A run that reads a file with the first model and then meets its usage limit. Returns the session.
fn limited(data: &Path, root: &str, s: &Server) -> String {
    let o = nexus(
        data,
        &[
            "--endpoint",
            &s.url,
            "--model",
            "one",
            "--mode",
            "plan",
            "--root",
            root,
            "look at the notes",
        ],
    );
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let t = text(&o);
    assert!(
        t.contains("usage limit is reached (insufficient_quota)") && t.contains("2 hours"),
        "{t}"
    );
    assert!(
        t.contains("nexus sessions switch") && t.contains("nexus sessions resend"),
        "{t}"
    );
    assert!(!t.contains("buy more") && !t.contains("first-key"), "{t}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        v["usageLimit"],
        json!({"code": "insufficient_quota", "retryAfter": 7200})
    );
    v["session"].as_str().unwrap().to_string()
}

#[test]
fn the_context_goes_to_the_new_model_once_and_the_key_stays() {
    let (data, root) = tmp("switch");
    let one = server(vec![
        answer("READ: notes.md"),
        refusal("insufficient_quota"),
    ]);
    let two = server(vec![answer("DONE: all good")]);
    let id = limited(&data, &root, &one);
    let h = held(&data);
    assert_eq!(h.len(), 1, "{h:?}");
    assert_eq!(
        (&h[0]["uncertain"], &h[0]["limit"]["code"]),
        (&json!(false), &json!("insufficient_quota"))
    );

    // Nothing goes on by itself, and a switch must name both the endpoint and the model.
    for args in [
        &["--resume", id.as_str()][..],
        &[
            "--resume",
            id.as_str(),
            "--endpoint",
            &two.url,
            "--model",
            "two",
        ],
        &["sessions", "switch", id.as_str()],
        &["sessions", "switch", id.as_str(), "--endpoint", &two.url],
        &[
            "sessions",
            "switch",
            id.as_str(),
            "--endpoint",
            &two.url,
            "--model",
            "two",
            "--no-save",
        ],
        &[
            "sessions",
            "switch",
            id.as_str(),
            "--endpoint",
            &two.url,
            "--model",
            "two",
            "--key-env",
            "NOT_SET_ANYWHERE",
        ],
        &[
            "sessions",
            "switch",
            id.as_str(),
            "--endpoint",
            "http://two.example",
            "--model",
            "two",
        ],
    ] {
        let o = nexus(&data, args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o));
    }
    assert_eq!(
        (
            one.seen.lock().unwrap().len(),
            two.seen.lock().unwrap().len()
        ),
        (2, 0)
    );
    assert_eq!(held(&data).len(), 1, "still for the person to decide");

    let o = nexus(
        &data,
        &[
            "sessions",
            "switch",
            &id,
            "--endpoint",
            &two.url,
            "--model",
            "two",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    {
        let seen = two.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let (head, body) = &seen[0];
        assert!(
            !head.to_ascii_lowercase().contains("authorization"),
            "the first key went to the second server"
        );
        assert!(
            body.contains("look at the notes") && body.contains("the first step read this line"),
            "{body}"
        );
        assert!(!body.contains("NEXUS note: the program stopped"), "{body}");
    }
    assert_eq!(
        one.seen.lock().unwrap().len(),
        2,
        "the first server is not asked again"
    );
    assert!(held(&data).is_empty());
    let o = nexus(
        &data,
        &[
            "sessions",
            "switch",
            &id,
            "--endpoint",
            &two.url,
            "--model",
            "two",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "decided once");
    // The session stays with the new model.
    let shown = nexus(&data, &["sessions", "show", &id]);
    assert_eq!(
        serde_json::from_slice::<Value>(&shown.stdout).unwrap()["model"],
        "two"
    );
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}

#[test]
fn a_named_key_goes_along_and_staying_sends_the_turn_again() {
    let (data, root) = tmp("stay");
    let one = server(vec![
        answer("READ: notes.md"),
        refusal("insufficient_quota"),
        answer("DONE: later"),
    ]);
    let id = limited(&data, &root, &one);
    let o = nexus(&data, &["sessions", "resend", &id]);
    assert!(o.status.success(), "{}", text(&o));
    let seen = one.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert!(
        seen[2].0.contains("Bearer first-key") || seen[2].0.contains("bearer first-key"),
        "{}",
        seen[2].0
    );

    let one = server(vec![
        answer("READ: notes.md"),
        refusal("insufficient_quota"),
    ]);
    let two = server(vec![answer("DONE: ok")]);
    let id = limited(&data, &root, &one);
    let o = nexus(
        &data,
        &[
            "sessions",
            "switch",
            &id,
            "--endpoint",
            &two.url,
            "--model",
            "two",
            "--key-env",
            "SECOND_KEY",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let head = two.seen.lock().unwrap()[0].0.clone();
    assert!(
        head.contains("second-key") && !head.contains("first-key"),
        "{head}"
    );
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}

#[test]
fn a_plain_rate_limit_offers_no_switch() {
    let (data, root) = tmp("rate");
    let one = server(vec![refusal("rate_limit_exceeded")]);
    let o = nexus(
        &data,
        &[
            "--endpoint",
            &one.url,
            "--model",
            "one",
            "--mode",
            "plan",
            "--root",
            &root,
            "hi",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!text(&o).contains("sessions switch"), "{}", text(&o));
    assert!(held(&data).is_empty());
    let _ = std::fs::remove_dir_all(data.parent().unwrap());
}
