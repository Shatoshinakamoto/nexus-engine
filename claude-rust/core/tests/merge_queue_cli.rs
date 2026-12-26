//! File: claude-rust/core/tests/merge_queue_cli.rs
//!
//! Purpose: SHP-24 end to end with real processes and real temporary git repositories: `nexus-develop queue
//! offer|list|run|land|withdraw` as the person, the MCP tool `merge_queue` as a bound thread, two processes that offer
//! at once and two runners at once (crate::merge_queue).
//! Security: a model cannot run or land (NIST AC-6), only one runner works (CWE-362), no offer is lost under
//! concurrency, no remote is contacted (the planted remote is a folder that must stay empty). Everything lives in a
//! private folder under the system temp folder and is removed at the end.
//! Dependencies: the built `nexus-develop` binary, git, a POSIX shell (Unix only), serde_json.
#![cfg(unix)]

use claude_rust_core::develop::{check_digest, DevelopStore};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const A: &str = "th_00000000000000aa";

struct Fix {
    d: PathBuf,
    repo: PathBuf,
    pj: String,
    check: String,
}

impl Fix {
    /// A repository with a check script, a project with that folder and an approved check.
    fn new(tag: &str, script: &str) -> Fix {
        let d = std::env::temp_dir().join(format!("nexus-queue-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("repo")).unwrap();
        let d = std::fs::canonicalize(d).unwrap();
        let mut f = Fix {
            repo: d.join("repo"),
            d,
            pj: String::new(),
            check: String::new(),
        };
        f.git(&["init", "-q", "-b", "main"]);
        std::fs::write(f.repo.join("a.txt"), "a\n").unwrap();
        std::fs::write(f.repo.join("check.sh"), script).unwrap();
        f.git(&["add", "-A"]);
        f.git(&["commit", "-q", "-m", "main"]);
        f.pj = f.act(&[
            "act",
            "projectCreate",
            &json!({"name": "Q", "workspaces": [f.repo]}).to_string(),
        ]);
        f.check = f.act(&[
            "act",
            "checkAdd",
            &json!({"projectId": f.pj, "name": "t", "argv": ["sh", "check.sh"]}).to_string(),
        ]);
        f.act(&[
            "coord",
            "act",
            "roleSet",
            &json!({"projectId": f.pj, "threadId": A, "role": "coordinator"}).to_string(),
        ]);
        // Approving is a dialog of the desktop; the test records the same digest.
        let id = f.check.clone();
        DevelopStore::new(f.d.join("develop"))
            .update(move |b, _| {
                let c = b.checks.iter_mut().find(|c| c.id == id).unwrap();
                c.approved_digest = Some(check_digest(&c.argv, &c.workdir));
                Ok(())
            })
            .unwrap();
        f
    }

    fn git(&self, args: &[&str]) -> String {
        let o = Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.repo)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    fn branch(&self, name: &str, file: &str, body: &str) {
        self.git(&["checkout", "-q", "-b", name, "main"]);
        std::fs::write(self.repo.join(file), body).unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", name]);
        self.git(&["checkout", "-q", "main"]);
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-develop"));
        c.arg(format!("--nexus-data-dir={}", self.d.display()))
            .args(args)
            .current_dir(&self.repo);
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    /// An `act` command that must work; returns the new record's id (or nothing).
    fn act(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice::<Value>(&o.stdout).unwrap()["value"]["id"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    /// A `queue` command with `--json`; returns (exit code, answer).
    fn queue(&self, args: &[&str]) -> (i32, Value) {
        let o = self.run(&[&["queue"], args, &["--json"]].concat());
        let v = serde_json::from_slice(&o.stdout)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&o.stderr)));
        (o.status.code().unwrap(), v)
    }

    fn offer(&self, name: &str) -> String {
        let (code, v) = self.queue(&[
            "offer",
            "--project",
            &self.pj,
            "--repo",
            ".",
            "--commit",
            name,
            "--title",
            name,
        ]);
        assert_eq!(code, 0, "{v}");
        v["offer"]["id"].as_str().unwrap().to_string()
    }

    /// One MCP call of `merge_queue`; returns the result object (or the error).
    fn mcp(&self, args: &[&str], arguments: Value) -> Value {
        self.call("merge_queue", args, arguments)
    }

    /// One MCP call of any tool.
    fn call(&self, tool: &str, args: &[&str], arguments: Value) -> Value {
        let mut c = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let m = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}});
        writeln!(c.stdin.take().unwrap(), "{m}").unwrap();
        serde_json::from_slice::<Value>(&c.wait_with_output().unwrap().stdout).unwrap()
    }
}

impl Drop for Fix {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.d);
    }
}

fn text(v: &Value) -> Value {
    serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn empty(p: &Path) -> bool {
    std::fs::read_dir(p).unwrap().next().is_none()
}

/// The plan's done-line: three offers, one conflicts, one breaks the check, from the command line.
#[test]
fn offer_run_and_land_from_the_command_line_and_as_a_model() {
    let f = Fix::new("flow", "[ ! -e bad ] || { echo found bad; exit 1; }\n");
    // A remote that would show any contact.
    let remote = f.d.join("remote");
    std::fs::create_dir(&remote).unwrap();
    f.git(&["remote", "add", "origin", &remote.to_string_lossy()]);
    f.branch("good", "a.txt", "good\n");
    f.branch("clash", "a.txt", "clash\n");
    f.branch("breaks", "bad", "x\n");
    // The good one comes from a bound thread, the others from the person.
    let bound = format!("--thread={A}");
    let r = f.mcp(
        &["mcp", &bound],
        json!({"action": "offer", "commit": "good", "title": "Good"}),
    );
    assert_eq!(r["result"]["isError"], false, "{r}");
    let good = text(&r)["offer"]["id"].as_str().unwrap().to_string();
    let (clash, breaks) = (f.offer("clash"), f.offer("breaks"));

    // The model can neither run nor land, and an unbound server has no such tool.
    for a in ["run", "land"] {
        assert_eq!(
            f.mcp(&["mcp", &bound], json!({"action": a}))["result"]["isError"],
            true
        );
    }
    assert!(f.mcp(&["mcp"], json!({"action": "list"}))["error"].is_object());

    let (code, v) = f.queue(&["run", "--repo", ".", "--check", &f.check]);
    assert_eq!(code, 3, "{v}");
    assert_eq!(v["run"]["ready"], json!([good]));
    let returned = v["run"]["returned"].as_array().unwrap();
    assert!(
        returned.len() == 2
            && returned.contains(&json!(clash))
            && returned.contains(&json!(breaks)),
        "{v}"
    );
    let (_, l) = f.queue(&["list", "--project", &f.pj]);
    let get = |id: &str| {
        l["queues"][0]["offers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(get(&clash)["files"], json!(["a.txt"]));
    assert!(get(&breaks)["tail"].as_str().unwrap().contains("found bad"));

    let (code, v) = f.queue(&["land", "--repo", "."]);
    assert_eq!(code, 0, "{v}");
    let to = f.git(&["rev-parse", "main"]);
    assert_eq!(v["landed"]["to"], to.as_str());
    assert!(v["landed"]["push"]
        .as_str()
        .unwrap()
        .contains(&format!("push origin {to}:refs/heads/main")));
    assert_eq!(
        std::fs::read_to_string(f.repo.join("a.txt")).unwrap(),
        "good\n"
    );
    assert!(empty(&remote) && !f.repo.join("bad").exists());
    // The thread hears of it and waits with events_wait, not by polling.
    let o = f.run(&["events", "list", "--thread", A, "--json"]);
    let e: Value = serde_json::from_slice(&o.stdout).unwrap();
    let kinds: Vec<&str> = e["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for k in ["offered", "ready", "landed", "message"] {
        assert!(kinds.contains(&k), "{k} in {kinds:?}");
    }
    assert_eq!(f.queue(&["land", "--repo", "."]).0, 1);
    for bad in [
        &["queue"][..],
        &["queue", "push"],
        &["queue", "run", "--repo", ".", "--sandbox", "off"],
        &["queue", "run", "--repo", ".", "--max-checks", "0"],
        &["queue", "withdraw", "../x"],
        &["queue", "land", "--force"],
    ] {
        assert_eq!(f.run(bad).status.code(), Some(2), "{bad:?}");
    }
}

/// SHP-3: a thread that owns a worktree means that folder when it names none, for offers and for path locks.
#[test]
fn a_thread_with_its_own_worktree_offers_and_locks_there() {
    let f = Fix::new("own", "true\n");
    let o = Command::new(env!("CARGO_BIN_EXE_nexus"))
        .args(["worktree", "new", "builder", "--thread", A])
        .arg(format!("--nexus-data-dir={}", f.d.display()))
        .current_dir(&f.repo)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let wt = claude_rust_core::agent_worktrees::folders_of(
        &f.d.join("develop"),
        &[f.repo.to_string_lossy().into()],
        A,
    );
    assert_eq!(wt.len(), 1);
    std::fs::write(Path::new(&wt[0]).join("own.txt"), "x\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-q", "-m", "own"]] {
        f.git(&[&["-C", &wt[0]], args].concat());
    }
    let own = f.git(&["-C", &wt[0], "rev-parse", "HEAD"]);
    let bound = format!("--thread={A}");
    let r = f.mcp(
        &[&bound, "mcp"],
        json!({"action": "offer", "commit": "HEAD", "title": "own"}),
    );
    assert_eq!(text(&r)["offer"]["commit"], own.as_str(), "{r}");
    let store = DevelopStore::new(f.d.join("develop"));
    let folders = claude_rust_core::guards_cli::folders_of_thread(
        &store,
        &claude_rust_core::coord::CoordStore::new(f.d.join("develop")),
        A,
    );
    assert_eq!(folders, [wt[0].clone(), f.repo.to_string_lossy().into_owned()]);

    // SHP-4: a claim there is announced; another thread in the main checkout hears it, without the person's folders,
    // and cannot act for the first one.
    let list = text(&f.call("path_locks", &[&bound, "mcp"], json!({"op": "list"})));
    assert_eq!(list["folder"], wt[0].as_str());
    f.call("path_locks", &[&bound, "mcp"], json!({"op": "claim", "paths": ["src"]}));
    let b = "th_00000000000000bb";
    f.act(&[
        "coord",
        "act",
        "roleSet",
        &json!({"projectId": f.pj, "threadId": b, "role": "worker"}).to_string(),
    ]);
    let bound = format!("--thread={b}");
    let said = f.call(
        "overlap",
        &[&bound, "mcp"],
        json!({"op": "announce", "paths": ["src/a.rs"], "holder": A}),
    );
    let v = text(&said);
    assert_eq!((v["overlaps"][0]["other"].as_str(), v["overlaps"][0]["path"].as_str()), (Some(A), Some("src/a.rs")), "{said}");
    assert!(!said.to_string().contains(&*f.d.to_string_lossy()), "{said}");
    let claim = text(&f.call("path_locks", &[&bound, "mcp"], json!({"op": "claim", "paths": ["src/b.rs"]})));
    assert_eq!(claim["overlaps"][0]["other"], A, "{claim}");
    f.call("overlap", &[&bound, "mcp"], json!({"op": "withdraw"}));
    let r = text(&f.call("overlap", &[&bound, "mcp"], json!({"op": "report"})));
    assert!(r["announcers"].as_array().unwrap().iter().all(|a| a["holder"] == A), "{r}");
}

#[test]
fn processes_that_offer_at_once_lose_nothing_and_only_one_runs() {
    let f = Fix::new("race", "sleep 2\n");
    const EACH: usize = 6;
    for w in 0..2 {
        for i in 0..EACH {
            f.branch(&format!("b{w}-{i}"), &format!("f{w}-{i}"), "x\n");
        }
    }
    std::thread::scope(|s| {
        for w in 0..2 {
            let f = &f;
            s.spawn(move || (0..EACH).for_each(|i| drop(f.offer(&format!("b{w}-{i}")))));
        }
    });
    let (_, l) = f.queue(&["list"]);
    assert_eq!(l["queues"][0]["offers"].as_array().unwrap().len(), 2 * EACH);
    let args = ["queue", "run", "--repo", ".", "--check", &f.check, "--json"];
    let runs: Vec<Output> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..2).map(|_| s.spawn(|| f.run(&args))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut codes: Vec<_> = runs.iter().map(|o| o.status.code().unwrap()).collect();
    codes.sort_unstable();
    let said: String = runs
        .iter()
        .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        .collect();
    assert_eq!(codes, [0, 1], "{said}");
    assert!(said.contains("Another run"), "{said}");
    assert_eq!(
        f.queue(&["land", "--repo", "."]).1["landed"]["offers"]
            .as_array()
            .unwrap()
            .len(),
        2 * EACH
    );
}

/// A runner that is killed in the middle: the next one starts over and the offer is not lost.
#[test]
fn a_killed_run_is_cleaned_up_by_the_next() {
    let f = Fix::new("kill", "sleep 3\n");
    f.branch("b", "f", "x\n");
    let id = f.offer("b");
    let mut c = f
        .cmd(&["queue", "run", "--repo", ".", "--check", &f.check])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = std::time::Instant::now();
    while f.queue(&["list"]).1["queues"][0]["offers"][0]["state"] != "testing" {
        assert!(t.elapsed().as_secs() < 20, "the run never started");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    c.kill().unwrap();
    c.wait().unwrap();
    assert_eq!(
        f.queue(&["list"]).1["queues"][0]["offers"][0]["state"],
        "waiting"
    );
    let (code, v) = f.queue(&["run", "--repo", "."]);
    assert_eq!((code, &v["run"]["ready"]), (0, &json!([id])), "{v}");
}
