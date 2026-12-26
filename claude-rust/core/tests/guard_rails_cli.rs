//! End-to-end checks of the agent guard rails (SHP-1 path locks) with the real `nexus` and `nexus-develop` programs, as
//! separate processes, against a small OpenAI-compatible server in this test.
//!
//! Inputs: the binaries cargo built for this test, a fresh data folder and project folder per test.
//! Trust boundary: tool calls on the MCP server's stdin and the model answers of the fake server are untrusted.
//! Security checks covered: two processes never both get a path (CWE-362), a thread acts only as itself and only in its
//! own project (CWE-639, NIST AC-3), a killed process leaves a lease that only time or the person ends, a deadlock is
//! refused (CWE-833).
//! Dependencies: std and serde_json (already used by the crate).

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const A: &str = "th_00000000000000aa";
const B: &str = "th_00000000000000bb";

/// A data folder and a project folder, removed at the end.
struct Dirs {
    root: PathBuf,
    data: PathBuf,
    proj: PathBuf,
}
impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("nexus-guards-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (data, proj) = (root.join("data"), root.join("proj"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/a.py"), "x = 1\n").unwrap();
        Dirs { root, data, proj }
    }
    fn cmd(&self, exe: &str) -> Command {
        let mut c = Command::new(exe);
        c.arg(format!("--nexus-data-dir={}", self.data.display()))
            .current_dir(&self.proj)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }
    fn develop(&self, args: &[&str]) -> (Option<i32>, String, String) {
        finish(
            self.cmd(env!("CARGO_BIN_EXE_nexus-develop"))
                .args(args)
                .spawn()
                .unwrap(),
        )
    }
    /// `nexus` in auto-edit mode against `url`.
    fn nexus(&self, url: &str, more: &[&str]) -> Child {
        self.cmd(env!("CARGO_BIN_EXE_nexus"))
            .args([
                "--endpoint",
                url,
                "--model",
                "m",
                "--mode",
                "auto-edit",
                "--max-steps",
                "4",
            ])
            .args(more)
            .arg("change src/a.py")
            .spawn()
            .unwrap()
    }
    /// A project whose folder is `proj`, with threads A and B as its workers.
    fn project(&self) -> String {
        let p = json!({ "name": "P", "workspaces": [self.proj.to_string_lossy()] }).to_string();
        let (c, out, err) = self.develop(&["act", "projectCreate", &p]);
        assert_eq!(c, Some(0), "{err}");
        let v: Value = serde_json::from_str(out.trim()).unwrap();
        let id = v["value"]["id"].as_str().unwrap().to_string();
        for t in [A, B] {
            let r = json!({ "projectId": id, "threadId": t, "role": "worker" }).to_string();
            assert_eq!(self.develop(&["coord", "act", "roleSet", &r]).0, Some(0));
        }
        id
    }
}
impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn finish(c: Child) -> (Option<i32>, String, String) {
    let o = c.wait_with_output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// One MCP server process bound to a thread.
struct Mcp {
    child: Child,
    out: BufReader<std::process::ChildStdout>,
}
impl Mcp {
    fn start(d: &Dirs, thread: Option<&str>) -> Mcp {
        let mut c = d.cmd(env!("CARGO_BIN_EXE_nexus-develop"));
        if let Some(t) = thread {
            c.arg(format!("--thread={t}"));
        }
        let mut child = c.arg("mcp").stdin(Stdio::piped()).spawn().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Mcp { child, out }
    }
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
    /// One `path_locks` call: (is an error, first text, all texts).
    fn locks(&mut self, args: Value) -> (bool, String, String) {
        let v = self.rpc(
            "tools/call",
            json!({ "name": "path_locks", "arguments": args }),
        );
        let r = &v["result"];
        let texts: Vec<&str> = r["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["text"].as_str())
            .collect();
        (r["isError"] == true, texts[0].to_string(), texts.join("\n"))
    }
}
impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What the fake server does with one request.
#[allow(dead_code)]
enum Reply {
    Say(&'static str),
    Status(u16),
    Hang,
}

/// A fake OpenAI-compatible server: request number `n` (from 0) gets `script(n)`. Returns the URL and the request bodies.
fn server(
    script: impl Fn(usize) -> Reply + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (s2, script) = (Arc::clone(&seen), Arc::new(script));
    std::thread::spawn(move || {
        for c in l.incoming() {
            let (mut c, seen, script) = (c.unwrap(), Arc::clone(&s2), Arc::clone(&script));
            std::thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let (mut line, mut len) = (String::new(), 0usize);
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let n = {
                    let mut s = seen.lock().unwrap();
                    s.push(String::from_utf8_lossy(&body).into_owned());
                    s.len() - 1
                };
                let (code, out) = match script(n) {
                    Reply::Say(t) => (
                        200,
                        json!({ "choices": [{ "message": { "content": t } }],
                                "usage": { "prompt_tokens": 100, "completion_tokens": 20 } })
                        .to_string(),
                    ),
                    Reply::Status(s) => (s, "{}".to_string()),
                    Reply::Hang => {
                        std::thread::sleep(Duration::from_secs(120));
                        return;
                    }
                };
                let _ = write!(
                    c,
                    "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}",
                    out.len()
                );
            });
        }
    });
    (url, seen)
}

const WRITE: &str = "FILE: src/a.py\n```\nx = 2\n```\nLIST: .";

fn leases(d: &Dirs) -> Vec<Value> {
    let (c, out, err) = d.develop(&["locks", "show", "--json"]);
    assert_eq!(c, Some(0), "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    v["leases"].as_array().unwrap().clone()
}

#[test]
fn of_many_processes_claiming_one_path_exactly_one_gets_it() {
    let d = Dirs::new("race");
    let pj = d.project();
    let ids: Vec<String> = (1..=6)
        .map(|i| format!("th_00000000000001{i:02}"))
        .collect();
    for t in &ids {
        let r = json!({ "projectId": pj, "threadId": t, "role": "worker" }).to_string();
        assert_eq!(d.develop(&["coord", "act", "roleSet", &r]).0, Some(0));
    }
    let mut servers: Vec<Mcp> = ids.iter().map(|t| Mcp::start(&d, Some(t))).collect();
    for round in 0..5 {
        let path = format!("src/f{round}.rs");
        let got: Vec<bool> = std::thread::scope(|s| {
            let hs: Vec<_> = servers
                .iter_mut()
                .map(|m| {
                    let p = path.clone();
                    s.spawn(move || {
                        m.locks(json!({ "op": "claim", "paths": [p] }))
                            .1
                            .contains("\"held\"")
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(
            got.iter().filter(|g| **g).count(),
            1,
            "round {round}: {got:?}"
        );
    }
    assert_eq!(leases(&d).len(), 5);
}

#[test]
fn a_bound_model_acts_only_as_its_thread_and_waits_without_polling() {
    let d = Dirs::new("mcp");
    d.project();
    // Off for a model that is not bound to a thread.
    let mut free = Mcp::start(&d, None);
    let tools = free.rpc("tools/list", json!({})).to_string();
    assert!(!tools.contains("path_locks"), "{tools}");
    let v = free.rpc(
        "tools/call",
        json!({ "name": "path_locks", "arguments": { "op": "list" } }),
    );
    assert!(v["error"].is_object(), "{v}");

    let (mut a, mut b) = (Mcp::start(&d, Some(A)), Mcp::start(&d, Some(B)));
    assert!(a
        .locks(json!({ "op": "claim", "paths": ["src/a.py"] }))
        .1
        .contains("held"));
    // Naming another holder, a foreign folder, an escape or too much changes nothing.
    for bad in [
        json!({ "op": "claim", "paths": ["../data"] }),
        json!({ "op": "claim", "paths": ["/etc"] }),
        json!({ "op": "claim", "paths": ["x"], "folder": d.data.to_string_lossy() }),
        json!({ "op": "claim", "paths": vec!["x"; 1000] }),
        json!({ "op": "claim", "paths": "x" }),
        json!({ "op": "claim", "paths": ["x"], "minutes": 100000 }),
        json!({ "op": "unlock", "paths": ["src/a.py"] }),
        json!({}),
    ] {
        assert!(b.locks(bad.clone()).0, "{bad}");
    }
    b.locks(json!({ "op": "release", "holder": A, "thread": A }));
    let l = leases(&d);
    assert!(l.len() == 1 && l[0]["holder"] == A, "{l:?}");
    let no = b
        .locks(json!({ "op": "claim", "paths": ["src"], "holder": "person" }))
        .1;
    assert!(no.contains("refused") && no.contains(A), "{no}");
    // B waits; A's release grants it, and B hears so with its next tool result, once.
    assert!(b
        .locks(json!({ "op": "claim", "paths": ["src"], "wait": true }))
        .1
        .contains("waiting"));
    a.locks(json!({ "op": "release" }));
    assert!(b
        .locks(json!({ "op": "list" }))
        .2
        .contains("It is your turn; you now hold: src until"));
    assert!(!b.locks(json!({ "op": "list" })).2.contains("your turn"));
    // A deadlock is refused and names both.
    assert!(a
        .locks(json!({ "op": "claim", "paths": ["docs"] }))
        .1
        .contains("held"));
    assert!(b
        .locks(json!({ "op": "claim", "paths": ["docs"], "wait": true }))
        .1
        .contains("waiting"));
    let dead = a
        .locks(json!({ "op": "claim", "paths": ["src/a.py"], "wait": true }))
        .1;
    assert!(
        dead.contains("never end") && dead.contains(A) && dead.contains(B),
        "{dead}"
    );
}

#[test]
fn nexus_leaves_a_held_file_alone_and_gives_its_own_locks_back() {
    let d = Dirs::new("run");
    d.project();
    let mut a = Mcp::start(&d, Some(A));
    a.locks(json!({ "op": "claim", "paths": ["src"] }));
    let script = |n: usize| match n {
        0 => Reply::Say(WRITE),
        _ => Reply::Say("DONE: ok"),
    };
    let (url, seen) = server(script);
    let (c, out, err) = finish(d.nexus(&url, &[]));
    assert_eq!(c, Some(0), "{err}");
    assert_eq!(
        std::fs::read_to_string(d.proj.join("src/a.py")).unwrap(),
        "x = 1\n"
    );
    assert!(out.contains("held by thread") && out.contains(A), "{out}");
    let told = seen.lock().unwrap()[1].clone();
    assert!(
        told.contains("Work on something else") && told.contains(A),
        "the model is told: {told}"
    );
    a.locks(json!({ "op": "release" }));

    let (url, _) = server(script);
    let (c, _, err) = finish(d.nexus(&url, &[]));
    assert_eq!(c, Some(0), "{err}");
    assert_eq!(
        std::fs::read_to_string(d.proj.join("src/a.py")).unwrap(),
        "x = 2\n"
    );
    assert!(leases(&d).is_empty(), "the run gave its lock back");
    // The same when the run ends with an error.
    std::fs::write(d.proj.join("src/a.py"), "x = 1\n").unwrap();
    let (url, _) = server(|n| {
        if n == 0 {
            Reply::Say(WRITE)
        } else {
            Reply::Status(500)
        }
    });
    assert_eq!(finish(d.nexus(&url, &[])).0, Some(2));
    assert_eq!(
        std::fs::read_to_string(d.proj.join("src/a.py")).unwrap(),
        "x = 2\n"
    );
    assert!(leases(&d).is_empty());
}

#[test]
fn a_killed_run_leaves_a_lock_that_the_person_can_take_away() {
    let d = Dirs::new("kill");
    let (url, seen) = server(|n| {
        if n == 0 {
            Reply::Say(WRITE)
        } else {
            Reply::Hang
        }
    });
    let mut run = d.nexus(&url, &["--no-save"]);
    while seen.lock().unwrap().len() < 2 {
        assert!(run.try_wait().unwrap().is_none(), "the run ended early");
        std::thread::sleep(Duration::from_millis(50));
    }
    run.kill().unwrap();
    run.wait().unwrap();
    let l = leases(&d);
    assert!(
        l.len() == 1 && l[0]["holder"].as_str().unwrap().starts_with("run_"),
        "{l:?}"
    );
    let (c, _, err) = d.develop(&["locks", "claim", "src/a.py"]);
    assert!(c == Some(1) && err.contains("nexus run"), "{err}");
    let (c, _, err) = d.develop(&["locks", "claim", "--wait", "1", "src/a.py"]);
    assert!(c == Some(1) && err.contains("gave up waiting"), "{err}");
    let (c, out, err) = d.develop(&["locks", "unlock", l[0]["id"].as_str().unwrap()]);
    assert!(
        c == Some(0) && out.contains("unlocked src/a.py"),
        "{out}{err}"
    );
    assert_eq!(d.develop(&["locks", "claim", "src/a.py"]).0, Some(0));
    assert_eq!(d.develop(&["locks", "release"]).0, Some(0));
    assert!(leases(&d).is_empty());
    // Wrong use says so with exit code 2.
    for bad in [
        &["locks"][..],
        &["locks", "unlock"],
        &["locks", "claim", "--minutes", "999", "x"],
        &["locks", "show", "--force"],
    ] {
        assert_eq!(d.develop(bad).0, Some(2), "{bad:?}");
    }
    assert_eq!(d.develop(&["locks", "claim", "../x"]).0, Some(1));
}

#[test]
fn a_damaged_lock_table_stops_writes_until_the_person_resets_it() {
    let d = Dirs::new("damage");
    assert_eq!(d.develop(&["locks", "claim", "docs"]).0, Some(0));
    let table = std::fs::read_dir(d.data.join("develop/path-locks"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p: &PathBuf| p.to_string_lossy().ends_with(".json"))
        .unwrap();
    std::fs::write(&table, "{").unwrap();
    let (url, _) = server(|n| {
        if n == 0 {
            Reply::Say(WRITE)
        } else {
            Reply::Say("DONE: ok")
        }
    });
    let (_, out, _) = finish(d.nexus(&url, &[]));
    assert!(out.contains("lock table is damaged"), "{out}");
    assert_eq!(
        std::fs::read_to_string(d.proj.join("src/a.py")).unwrap(),
        "x = 1\n"
    );
    assert_eq!(
        std::fs::read_to_string(&table).unwrap(),
        "{",
        "not reset by itself"
    );
    assert_eq!(d.develop(&["locks", "reset"]).0, Some(0));
    assert!(leases(&d).is_empty());
    assert!(Path::new(&table.with_extension("damaged.json")).is_file());
}

/// The one budget in the ledger.
fn budget(d: &Dirs) -> Value {
    let (c, out, err) = d.develop(&["budget", "show", "--json"]);
    assert_eq!(c, Some(0), "{err}");
    serde_json::from_str::<Value>(&out).unwrap()[0].clone()
}
/// Makes a budget with `n` turns and returns its id.
fn turns(d: &Dirs, n: &str) -> String {
    let (c, out, err) = d.develop(&["budget", "create", "--turns", n]);
    assert_eq!(c, Some(0), "{err}");
    out.split(' ').next().unwrap().to_string()
}

#[test]
fn a_run_stops_at_its_budget_and_goes_on_after_an_extension() {
    let d = Dirs::new("budget");
    let (url, seen) = server(|n| match n {
        0 | 1 => Reply::Say(["LIST: .", "READ: src/a.py"][n]),
        _ => Reply::Say("DONE: ok"),
    });
    let (c, out, err) = finish(d.nexus(&url, &["--budget-turns", "2"]));
    assert_eq!(c, Some(1), "{err}");
    assert_eq!(seen.lock().unwrap().len(), 2, "no third call");
    let b = budget(&d);
    let id = b["id"].as_str().unwrap();
    assert_eq!(
        (
            &b["used"]["turns"],
            &b["used"]["tokens"],
            &b["used"]["estimated"]
        ),
        (&json!(2), &json!(240), &json!(0))
    );
    let rep: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        (&rep["budget"]["id"], &rep["steps"]),
        (&json!(id), &json!(2))
    );
    // The message has the two commands to go on with; they work as printed.
    let extend = format!("nexus-develop budget extend {id} --turns N");
    let resume = format!(
        "nexus --resume {} --budget {id}",
        rep["session"].as_str().unwrap()
    );
    assert!(err.contains(&extend) && err.contains(&resume), "{err}");
    let again = |d: &Dirs| {
        // Without --budget: the session remembers it.
        let mut c = d.cmd(env!("CARGO_BIN_EXE_nexus"));
        finish(
            c.args(["--resume", rep["session"].as_str().unwrap()])
                .spawn()
                .unwrap(),
        )
    };
    let (c, _, err) = again(&d);
    assert!(c == Some(2) && err.contains("used up"), "{err}");
    assert_eq!(
        d.develop(&["budget", "extend", id, "--turns", "1"]).0,
        Some(0)
    );
    assert_eq!(again(&d).0, Some(0));
    assert!(seen.lock().unwrap().len() == 3 && budget(&d)["used"]["turns"] == 3);
}

#[test]
fn a_nested_run_spends_from_the_root_budget_and_cannot_make_its_own() {
    let d = Dirs::new("nested");
    // The outer run says DONE; its check starts an inner `nexus`, which must pay from the same budget.
    let (url, seen) = server(|_| Reply::Say("DONE: ok"));
    let id = turns(&d, "5");
    let data = format!("--nexus-data-dir={}", d.data.display());
    let outer = |inner: &[&str]| {
        let mut argv = vec![
            env!("CARGO_BIN_EXE_nexus"),
            &data,
            "--endpoint",
            &url,
            "--model",
            "m",
            "--no-save",
        ];
        argv.extend(inner);
        argv.push("inner");
        let check = serde_json::to_string(&argv).unwrap();
        finish(d.nexus(
            &url,
            &[
                "--sandbox",
                "off",
                "--max-steps",
                "1",
                "--budget",
                &id,
                "--check",
                &check,
            ],
        ))
    };
    assert_eq!(outer(&[]).0, Some(0));
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(
        budget(&d)["used"]["turns"],
        2,
        "both calls are on the one ledger"
    );
    // A fresh or another budget is refused, so the inner run calls no model.
    let other = turns(&d, "9");
    for try_it in [&["--budget-turns", "99"][..], &["--budget", &other]] {
        let before = seen.lock().unwrap().len();
        assert_eq!(outer(try_it).0, Some(1), "{try_it:?}");
        assert_eq!(
            seen.lock().unwrap().len(),
            before + 1,
            "only the outer call"
        );
    }
    // The person's commands do not work from inside.
    let inside = |exe: &str, args: &[&str]| {
        finish(
            d.cmd(exe)
                .env("NEXUS_BUDGET_ID", &id)
                .args(args)
                .spawn()
                .unwrap(),
        )
    };
    let dev = env!("CARGO_BIN_EXE_nexus-develop");
    for a in [
        &["budget", "create", "--turns", "9"][..],
        &["budget", "extend", &id, "--turns", "9"],
        &["budget", "close", &id],
    ] {
        assert_eq!(inside(dev, a).0, Some(1), "{a:?}");
    }
    assert_eq!(inside(dev, &["budget", "show"]).0, Some(0));
    let (c, _, err) = inside(env!("CARGO_BIN_EXE_nexus"), &["schedule", "run-due"]);
    assert!(c == Some(2) && err.contains("cannot spend"), "{err}");
    // An inherited id that is not in this ledger: no call.
    let n = seen.lock().unwrap().len();
    let mut c = d.cmd(env!("CARGO_BIN_EXE_nexus"));
    c.env("NEXUS_BUDGET_ID", "bg_00000000000000ff")
        .args(["--endpoint", &url, "--model", "m", "x"]);
    assert_eq!(finish(c.spawn().unwrap()).0, Some(2));
    assert_eq!(seen.lock().unwrap().len(), n);
}

#[test]
fn processes_that_spend_at_the_same_time_never_go_over() {
    let d = Dirs::new("spend");
    let (url, seen) = server(|_| Reply::Say("LIST: ."));
    let id = turns(&d, "7");
    let runs: Vec<Child> = (0..4)
        .map(|i| {
            let r = d.root.join(format!("p{i}"));
            std::fs::create_dir_all(&r).unwrap();
            let r = r.to_string_lossy().into_owned();
            d.nexus(&url, &["--budget", &id, "--root", &r])
        })
        .collect();
    for r in runs {
        // Each ends by the budget, by its own limits, or did not start any more.
        let c = finish(r).0;
        assert!(matches!(c, Some(1 | 2)), "{c:?}");
    }
    assert_eq!(seen.lock().unwrap().len(), 7);
    let b = budget(&d);
    assert_eq!(
        (&b["used"]["turns"], &b["inFlight"]),
        (&json!(7), &json!(0))
    );
}

#[test]
fn refused_calls_come_back_and_broken_or_killed_ones_do_not() {
    let d = Dirs::new("giveback");
    let id = turns(&d, "3");
    let (url, _) = server(|_| Reply::Status(404));
    assert_eq!(finish(d.nexus(&url, &["--budget", &id])).0, Some(2));
    assert_eq!(
        finish(d.nexus("http://127.0.0.1:9", &["--budget", &id])).0,
        Some(2)
    );
    assert_eq!(budget(&d)["used"]["turns"], 0);
    let (url, _) = server(|_| Reply::Status(500));
    assert_eq!(finish(d.nexus(&url, &["--budget", &id])).0, Some(2));
    let b = budget(&d);
    assert!(
        b["used"]["turns"] == 1 && b["used"]["estimated"].as_u64().unwrap() > 2048,
        "{b}"
    );
    // A killed run: its call stays reserved, so nobody else can have that turn.
    let (url, seen) = server(|_| Reply::Hang);
    let mut run = d.nexus(&url, &["--budget", &id]);
    while seen.lock().unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(50));
    }
    run.kill().unwrap();
    run.wait().unwrap();
    assert_eq!(budget(&d)["inFlight"], 1);
    let (url, seen) = server(|_| Reply::Say("LIST: ."));
    let mut run = d.nexus(&url, &["--budget", &id]);
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        run.try_wait().unwrap().is_none(),
        "it waits for the call in flight"
    );
    assert_eq!(d.develop(&["budget", "pause", &id]).0, Some(0));
    let (c, _, err) = finish(run);
    assert!(
        c == Some(1) && err.contains("paused"),
        "a pause ends the wait: {err}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_time_budget_cuts_a_call_off() {
    let d = Dirs::new("seconds");
    let (url, _) = server(|_| Reply::Hang);
    let t = std::time::Instant::now();
    let (c, _, err) = finish(d.nexus(&url, &["--budget-seconds", "2"]));
    assert!(t.elapsed() < Duration::from_secs(30));
    assert!(
        c == Some(1) && err.contains("of 2 seconds of model time"),
        "{err}"
    );
}

#[test]
fn the_work_loop_and_the_runner_spend_from_a_budget() {
    let d = Dirs::new("work");
    let pj = d.project();
    let act = |a: &str, p: Value| {
        let (c, out, err) = d.develop(&["act", a, &p.to_string()]);
        assert_eq!(c, Some(0), "{err}");
        serde_json::from_str::<Value>(out.trim()).unwrap()["value"].clone()
    };
    let ck = act(
        "checkAdd",
        json!({ "projectId": pj, "name": "c", "argv": ["cargo", "--version"] }),
    );
    let ck = ck["id"].as_str().unwrap().to_string();
    // Approve the check the way the window's dialog does: with the digest of its command.
    let file = d.data.join("develop/board.json");
    let mut b: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let digest = claude_rust_core::develop::check_digest(&["cargo".into(), "--version".into()], "");
    b["checks"][0]["approvedDigest"] = json!(digest);
    std::fs::write(&file, b.to_string()).unwrap();

    let (url, seen) = server(|n| match n {
        0 => Reply::Say(
            r#"{"items":[{"title":"one","files":["one.txt"],"instructions":""},{"title":"two","files":["two.txt"],"instructions":""}]}"#,
        ),
        1 => Reply::Say("FILE: one.txt\n```\n1\n```\n"),
        _ => Reply::Say("ok"),
    });
    let id = turns(&d, "2");
    let root = d.proj.to_string_lossy().into_owned();
    let work = |budget: &str| {
        d.develop(&[
            "work",
            "--project",
            &pj,
            "--check",
            &ck,
            "--root",
            &root,
            "--goal",
            "g",
            "--endpoint",
            &url,
            "--model",
            "m",
            "--budget",
            budget,
        ])
    };
    let (c, out, err) = work(&id);
    assert_eq!(c, Some(1), "{err}");
    let rep: Value = serde_json::from_str(out.trim()).unwrap();
    assert!(
        rep["stopped"].as_str().unwrap().contains("2 of 2 turns") && rep["modelCalls"] == 2,
        "{rep}"
    );
    assert!(d.proj.join("one.txt").is_file() && !d.proj.join("two.txt").exists());
    assert!(err.contains("budget extend"), "{err}");
    let b = budget(&d);
    assert!(
        b["spenders"].to_string().contains("\"by\":\"th_"),
        "the worker is listed: {b}"
    );
    let mine: Value =
        serde_json::from_str(&d.develop(&["show", "--project", &pj, "--json"]).1).unwrap();
    assert!(mine.to_string().contains("\"state\":\"blocked\""), "{mine}");

    // The runner: with nothing left it takes no message out of the inbox.
    let say = json!({ "projectId": pj, "to": A, "text": "hello" }).to_string();
    assert_eq!(d.develop(&["coord", "act", "personSay", &say]).0, Some(0));
    let run = |b: &str| {
        d.develop(&[
            "runner",
            "--project",
            &pj,
            "--threads",
            A,
            "--endpoint",
            &url,
            "--model",
            "m",
            "--once",
            "--budget",
            b,
        ])
    };
    let n = seen.lock().unwrap().len();
    assert_eq!(run(&id).0, Some(1));
    assert_eq!(seen.lock().unwrap().len(), n);
    assert_eq!(
        d.develop(&["budget", "extend", &id, "--turns", "1"]).0,
        Some(0)
    );
    let (c, out, err) = run(&id);
    assert!(c == Some(0) && out.contains("\"turns\":1"), "{out}{err}");
    assert!(
        seen.lock().unwrap().last().unwrap().contains("hello"),
        "the message was still there"
    );
}
