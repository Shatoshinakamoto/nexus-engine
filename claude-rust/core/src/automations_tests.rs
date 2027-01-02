//! File: claude-rust/core/src/automations_tests.rs
//!
//! Purpose: unit tests of crate::automations with real folders, real git repositories and a scripted model: approval,
//! limits, the plan, nudges, the queue, logs and hostile definitions.
//! Security: every rule of the module header has a case here (CWE-345, CWE-367, CWE-400, CWE-532, CWE-770, CWE-862; NIST
//! SP 800-53 AC-6, CM-5). Nothing uses the network.
#![cfg(unix)]

use super::*;
use crate::fsutil::test_dir;
use crate::git_run::testing::TestRepo;

/// Looks like a key and is none; put together here so that no scanner takes this file for a leak.
fn fake_key() -> String {
    format!("ghp{}abcdefghijklmnopqrstuvwxyz0123456789", '_')
}

/// Gives its answers in order, says how many tokens each took, and may take its time.
struct Script {
    answers: Vec<String>,
    tokens: u64,
    used: u64,
    wait: Duration,
}

impl Model for Script {
    fn chat(&mut self, _: &str, _: &str) -> R<String> {
        std::thread::sleep(self.wait);
        self.used += self.tokens;
        Ok(if self.answers.is_empty() {
            "DONE: nothing left".into()
        } else {
            self.answers.remove(0)
        })
    }
    fn usage(&self) -> (u64, u64) {
        (self.used, 0)
    }
}

fn script(
    answers: &[&str],
    tokens: u64,
    wait_ms: u64,
) -> impl FnMut(&AgentStep) -> R<Box<dyn Model>> {
    let answers: Vec<String> = answers.iter().map(|s| s.to_string()).collect();
    move |_| {
        Ok(Box::new(Script {
            answers: answers.clone(),
            tokens,
            used: 0,
            wait: Duration::from_millis(wait_ms),
        }))
    }
}

struct Fix {
    dir: PathBuf,
    folder: PathBuf,
    all: Automations,
    board: DevelopStore,
    pj: String,
}

impl Fix {
    fn new(tag: &str) -> Fix {
        let dir = test_dir(tag);
        let folder = dir.join("proj");
        std::fs::create_dir_all(&folder).unwrap();
        let data = dir.join("data");
        let board = DevelopStore::new(data.join("develop"));
        let pj = board
            .act(Actor::Person, "projectCreate", &json!({ "name": "P" }))
            .unwrap()
            .0["id"]
            .as_str()
            .unwrap()
            .to_string();
        Fix {
            dir,
            folder,
            all: Automations::new(&data),
            board,
            pj,
        }
    }
    /// A check, approved when `ok`.
    fn check(&self, argv: &[&str], ok: bool) -> String {
        let id = self
            .board
            .act(
                Actor::Person,
                "checkAdd",
                &json!({ "projectId": self.pj, "name": "unit", "argv": argv }),
            )
            .unwrap()
            .0["id"]
            .as_str()
            .unwrap()
            .to_string();
        if ok {
            self.board
                .update(|b, _| {
                    let c = b.checks.iter_mut().find(|c| c.id == id).unwrap();
                    c.approved_digest = Some(develop::check_digest(&c.argv, &c.workdir));
                    Ok(())
                })
                .unwrap();
        }
        id
    }
    fn text(&self, steps: Value, more: Value) -> String {
        let mut v = json!({ "version": 1, "name": "N", "project": self.pj, "folder": self.folder, "steps": steps, "caps": { "tokens": 100_000, "seconds": 60 } });
        for (k, x) in more.as_object().unwrap() {
            v[k] = x.clone();
        }
        v.to_string()
    }
    /// Saved and approved.
    fn ready(&self, steps: Value, more: Value) -> String {
        let a = self.all.save(None, &self.text(steps, more)).unwrap();
        self.all.approve(&a.id, &a.definition.sha256()).unwrap();
        a.id
    }
    fn run(&self, id: &str) -> Run {
        self.all
            .run(id, Trigger::Person, &mut script(&[], 10, 0))
            .unwrap()
    }
    /// Moves the planned time.
    fn due_since(&self, id: &str, secs: u64) -> u64 {
        self.all
            .on("test", id, |a| {
                a.next_at = now() - secs;
                Ok(a.next_at)
            })
            .unwrap()
    }
}

impl Drop for Fix {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn agent(prompt: &str) -> Value {
    json!({ "agent": { "prompt": prompt, "endpoint": "http://127.0.0.1:9", "model": "m" } })
}

#[test]
fn hostile_and_incomplete_definitions_are_refused() {
    let f = Fix::new("au-parse");
    let pull = json!([{ "pull": {} }]);
    assert!(Definition::parse(&f.text(pull.clone(), json!({}))).is_ok());
    for (steps, more, why) in [
        (json!([]), json!({}), "steps"),
        (
            json!([{ "shell": "rm -rf /" }]),
            json!({}),
            "not an automation",
        ),
        (
            json!([{ "pull": { "url": "https://x" } }]),
            json!({}),
            "not an automation",
        ),
        (json!([{ "check": "../x" }]), json!({}), "check id"),
        (
            json!([{ "check": "it_0123456789abcdef" }]),
            json!({}),
            "check id",
        ),
        (json!([agent("")]), json!({}), "prompt"),
        (
            json!([agent(&"x".repeat(MAX_PROMPT + 1))]),
            json!({}),
            "prompt",
        ),
        (
            json!([{ "agent": { "prompt": "p", "endpoint": "http://example.com", "model": "m" } }]),
            json!({}),
            "https",
        ),
        (
            json!([{ "agent": { "prompt": "p", "endpoint": "http://127.0.0.1", "model": "m", "mode": "ask" } }]),
            json!({}),
            "mode",
        ),
        (
            json!([{ "agent": { "prompt": "p", "endpoint": "http://127.0.0.1", "model": "m", "allowNet": true } }]),
            json!({}),
            "not an automation",
        ),
        (
            json!([agent(&format!("use {}", fake_key()))]),
            json!({}),
            "Not saved",
        ),
        (
            pull.clone(),
            json!({ "caps": { "tokens": 5000 } }),
            "not an automation",
        ),
        (
            pull.clone(),
            json!({ "caps": { "seconds": 50 } }),
            "not an automation",
        ),
        (
            pull.clone(),
            json!({ "caps": { "tokens": 0, "seconds": 50 } }),
            "caps",
        ),
        (
            pull.clone(),
            json!({ "caps": { "tokens": u64::MAX, "seconds": 50 } }),
            "caps",
        ),
        (pull.clone(), json!({ "version": 2 }), "version"),
        (pull.clone(), json!({ "name": "a\nb" }), "name"),
        (pull.clone(), json!({ "folder": "relative" }), "absolute"),
        (
            pull.clone(),
            json!({ "folder": "/does/not/exist" }),
            "exist",
        ),
        (pull.clone(), json!({ "every": "1m" }), "every"),
        (
            pull.clone(),
            json!({ "every": "5m", "caps": { "tokens": 1000, "seconds": 3600 } }),
            "shorter",
        ),
        (pull.clone(), json!({ "resource": "x" }), "resource"),
        (pull.clone(), json!({ "extra": 1 }), "not an automation"),
    ] {
        let e = Definition::parse(&f.text(steps.clone(), more.clone()))
            .expect_err(&format!("{steps} {more}"));
        assert!(e.contains(why), "{steps} {more}: {e}");
    }
    assert!(Definition::parse(&" ".repeat(MAX_TEXT + 1)).is_err());
    assert!(f
        .all
        .save(
            None,
            &f.text(pull, json!({ "project": "pj_ffffffffffffffff" }))
        )
        .unwrap_err()
        .contains("project"));
}

#[test]
fn only_the_approved_text_runs() {
    let f = Fix::new("au-approve");
    let ck = f.check(&["true"], true);
    let a = f
        .all
        .save(None, &f.text(json!([{ "check": ck }]), json!({})))
        .unwrap();
    let mut make = script(&[], 1, 0);
    assert!(f
        .all
        .run(&a.id, Trigger::Person, &mut make)
        .unwrap_err()
        .contains("Approve"));
    assert!(f.all.approve(&a.id, &"0".repeat(64)).is_err());
    f.all.approve(&a.id, &a.definition.sha256()).unwrap();
    assert_eq!(f.run(&a.id).result, "passed");
    // The same text with other spaces keeps the approval; one changed number takes it away.
    let same = f
        .text(json!([{ "check": ck }]), json!({}))
        .replace(':', " : ");
    assert!(f.all.save(Some(&a.id), &same).unwrap().is_approved());
    let b = f
        .all
        .save(
            Some(&a.id),
            &f.text(
                json!([{ "check": ck }]),
                json!({ "caps": { "tokens": 100_001, "seconds": 60 } }),
            ),
        )
        .unwrap();
    assert!(!b.is_approved());
    assert!(f.all.run(&a.id, Trigger::Person, &mut make).is_err());
    assert_eq!(f.all.get(&a.id).unwrap().runs.len(), 1);
    // No budget is left open by a refused start.
    assert!(Budgets::open(&f.all.dir())
        .load()
        .unwrap()
        .budgets
        .iter()
        .all(|b| b.state == task_budget::State::Closed));
}

#[test]
fn a_check_needs_its_own_approval_and_a_failure_ends_the_run() {
    let f = Fix::new("au-check");
    let (no, bad) = (
        f.check(&["true"], false),
        f.check(&[&f.folder.join("fail.sh").to_string_lossy()], true),
    );
    std::fs::write(
        f.folder.join("fail.sh"),
        format!(
            "#!/bin/sh\necho token {}; printf '\\033[31mred\\n'; exit 3\n",
            fake_key()
        ),
    )
    .unwrap();
    // A script of its own: `sh fail.sh` is refused, as for every check without the person's dialog.
    std::fs::set_permissions(
        f.folder.join("fail.sh"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let r = f.run(&f.ready(json!([{ "check": no }]), json!({})));
    assert_eq!(r.result, "failed");
    assert!(r.steps[0].note.contains("not approved"), "{r:?}");
    let r = f.run(&f.ready(json!([{ "check": bad }, { "check": bad }]), json!({})));
    assert_eq!((r.result.as_str(), r.steps.len()), ("failed", 1));
    assert!(r.steps[0].note.contains("exit code 3"), "{r:?}");
    assert!(
        r.log.contains("red") && !r.log.contains("ghp_") && !r.log.contains('\u{1b}'),
        "{}",
        r.log
    );
}

#[test]
fn an_agent_step_changes_files_runs_no_command_and_pays_from_the_budget() {
    let f = Fix::new("au-agent");
    let mut step = agent("write it");
    step["agent"]["mode"] = json!("auto-edit");
    let id = f.ready(json!([step]), json!({}));
    let mut make = script(
        &[
            "FILE: new.txt\n```\nhello\n```\n",
            "RUN: [\"touch\",\"ran\"]",
            "DONE: written",
        ],
        100,
        0,
    );
    let r = f.all.run(&id, Trigger::Person, &mut make).unwrap();
    assert_eq!(r.result, "passed", "{r:?}");
    assert_eq!(
        std::fs::read_to_string(f.folder.join("new.txt"))
            .unwrap()
            .trim(),
        "hello"
    );
    assert!(!f.folder.join("ran").exists());
    assert_eq!(r.tokens, 300);
    let b = Budgets::open(&f.all.dir()).get(&r.budget).unwrap();
    assert_eq!(
        (b.state, b.limits.tokens, b.limits.seconds),
        (task_budget::State::Closed, Some(100_000), Some(60))
    );
    assert!(SessionStore::new(f.all.data.join("cli/sessions"))
        .load(r.session.as_ref().unwrap())
        .is_ok());
    assert!(TurnStore::new(&f.all.data).held().is_empty());
}

#[test]
fn the_token_and_time_limits_end_a_run() {
    let f = Fix::new("au-caps");
    let id = f.ready(
        json!([agent("go")]),
        json!({ "caps": { "tokens": 5_000, "seconds": 60 } }),
    );
    let look = "LIST: ."; // never done
    let mut make = script(&[look; 60], 3_000, 0);
    let r = f.all.run(&id, Trigger::Person, &mut make).unwrap();
    assert_eq!(r.result, "capped", "{r:?}");
    assert!(r.tokens < 12_000);
    let slow = f.check(&["sleep", "60"], true);
    let id = f.ready(
        json!([{ "check": slow }, { "check": slow }]),
        json!({ "caps": { "tokens": 5_000, "seconds": 10 } }),
    );
    let t = Instant::now();
    let r = f.run(&id);
    assert_eq!((r.result.as_str(), r.steps.len()), ("capped", 1), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_nudge_and_a_missed_run_ask_and_start_nothing() {
    let f = Fix::new("au-nudge");
    let ck = f.check(&["touch", "ran"], true);
    let id = f.ready(json!([{ "check": ck }]), json!({ "every": "5m" }));
    let ran = || f.folder.join("ran").exists();
    let mut make = script(&[], 1, 0);
    f.all.nudge(&id, "please\u{1b}[2J run\nnow").unwrap();
    f.all.nudge(&id, "second").unwrap();
    let q = f.all.get(&id).unwrap().question.unwrap();
    assert_eq!(q.kind, "nudge");
    assert!(q.note.starts_with("please") && !q.note.contains(['\n', '\u{1b}']));
    assert!(f.all.run_due(&mut make).unwrap().is_empty() && !ran());
    f.all.dismiss(&id).unwrap();
    // Missed by more than one interval: asked once for that time, not made up for.
    let planned = f.due_since(&id, 700);
    assert!(f.all.run_due(&mut make).unwrap().is_empty() && !ran());
    let a = f.all.get(&id).unwrap();
    assert_eq!(
        a.question,
        Some(Question {
            kind: "missed".into(),
            key: planned,
            note: String::new()
        })
    );
    assert!(a.next_at > now());
    f.all.dismiss(&id).unwrap();
    assert!(f.all.run_due(&mut make).unwrap().is_empty());
    assert!(
        f.all.get(&id).unwrap().question.is_none(),
        "the same missed run is asked once"
    );
    // On time: it runs, once.
    f.due_since(&id, 5);
    assert_eq!(f.all.run_due(&mut make).unwrap()[0].1.trigger, "plan");
    assert!(ran() && f.all.run_due(&mut make).unwrap().is_empty());
    // Paused, or changed after the approval: nothing.
    f.all.pause(&id, true).unwrap();
    f.due_since(&id, 5);
    assert!(f.all.run_due(&mut make).unwrap().is_empty());
    f.all.pause(&id, false).unwrap();
    f.all
        .save(
            Some(&id),
            &f.text(json!([{ "check": ck }]), json!({ "every": "10m" })),
        )
        .unwrap();
    f.due_since(&id, 5);
    assert!(f.all.run_due(&mut make).unwrap().is_empty());
    assert_eq!(f.all.get(&id).unwrap().question.unwrap().kind, "approval");
}

#[test]
fn the_last_fifty_runs_are_kept_and_a_broken_off_run_shows() {
    let f = Fix::new("au-runs");
    let id = f.ready(json!([{ "check": f.check(&["true"], true) }]), json!({}));
    let first = f.run(&id);
    f.all
        .on("test", &id, |a| {
            for _ in 0..60 {
                a.runs.push(first.clone());
            }
            a.runs.last_mut().unwrap().result = "running".into();
            Ok(())
        })
        .unwrap();
    assert_eq!(
        f.all.get(&id).unwrap().runs.last().unwrap().result,
        "broken-off"
    );
    let last = f.run(&id);
    let runs = f.all.get(&id).unwrap().runs;
    assert_eq!((runs.len(), &runs[MAX_RUNS - 1]), (MAX_RUNS, &last));
    assert_eq!(runs[MAX_RUNS - 2].result, "broken-off");
    // One run at a time.
    let _held = f.all.run_lock(&id).unwrap();
    assert!(f
        .all
        .run(&id, Trigger::Person, &mut script(&[], 1, 0))
        .unwrap_err()
        .contains("running"));
    assert!(f.all.remove(&id).is_err());
}

#[test]
fn pause_stops_a_run_on_its_way() {
    let f = Fix::new("au-pause");
    let id = f.ready(json!([agent("go"), agent("more")]), json!({}));
    std::thread::scope(|s| {
        let run = s.spawn(|| {
            // Two answers in turn: the agent loop ends a run by itself after the same answer three times in a
            // row, which would be over before the pause arrives.
            let turns: Vec<&str> = ["LIST: .", "SEARCH: nothing-here"].repeat(30);
            f.all
                .run(&id, Trigger::Person, &mut script(&turns, 1, 100))
                .unwrap()
        });
        std::thread::sleep(Duration::from_millis(400));
        f.all.pause(&id, true).unwrap();
        let r = run.join().unwrap();
        assert_eq!((r.result.as_str(), r.steps.len()), ("stopped", 1), "{r:?}");
    });
}

#[test]
fn a_resource_is_held_as_automation_behind_others() {
    let f = Fix::new("au-queue");
    let coord = CoordStore::new(f.all.dir());
    let rs = coord
        .act(
            &Who::Person,
            "resourceCreate",
            &json!({ "projectId": f.pj, "name": "PC" }),
        )
        .unwrap()
        .0["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id = f.ready(
        json!([{ "check": f.check(&["true"], true) }]),
        json!({ "resource": rs, "caps": { "tokens": 1000, "seconds": 10 } }),
    );
    let r = f.run(&id);
    assert_eq!(r.result, "passed", "{r:?}");
    assert_eq!(r.steps[0].kind, "queue");
    let free = || {
        let c = coord.load().unwrap();
        c.resources[0].holders.is_empty() && c.resources[0].queue.is_empty()
    };
    assert!(free());
    // The person holds it: the run waits behind, as automation, and gives up at its limit.
    coord
        .act(&Who::Person, "queueJoin", &json!({ "resourceId": rs }))
        .unwrap();
    std::thread::scope(|s| {
        let run = s.spawn(|| f.run(&id));
        std::thread::sleep(Duration::from_millis(1_500));
        assert_eq!(
            coord.load().unwrap().resources[0].queue[0].class,
            "automation"
        );
        let r = run.join().unwrap();
        assert_eq!(r.result, "capped", "{r:?}");
    });
    coord
        .act(&Who::Person, "release", &json!({ "resourceId": rs }))
        .unwrap();
    assert!(free());
    let threads = f.board.load().unwrap().threads;
    assert_eq!(
        threads
            .iter()
            .filter(|t| t.title.starts_with("Automation: "))
            .count(),
        1,
        "one thread for all runs"
    );
}

#[test]
fn pull_moves_forward_only() {
    let f = Fix::new("au-pull");
    let up = TestRepo::new(f.dir.join("up"));
    up.git(&["clone", "-q", ".", "../work"]);
    let work = f.dir.join("work");
    let w = TestRepo { dir: work.clone() };
    // The hardened git has no local transport; only this test allows it.
    let local = ["protocol.file.allow=always"];
    assert!(pull(&work, &[]).unwrap_err().contains("fetch"));
    assert_eq!(pull(&work, &local).unwrap(), "Already up to date.");
    up.commit("new", &[("a.txt", "a2\n")]);
    // An uncommitted change is not overwritten.
    std::fs::write(work.join("a.txt"), "mine\n").unwrap();
    assert!(pull(&work, &local).unwrap_err().contains("uncommitted"));
    assert_eq!(
        std::fs::read_to_string(work.join("a.txt")).unwrap(),
        "mine\n"
    );
    w.git(&["checkout", "-q", "a.txt"]);
    assert!(pull(&work, &local).unwrap().starts_with("Moved main"));
    assert_eq!(std::fs::read_to_string(work.join("a.txt")).unwrap(), "a2\n");
    // Both sides have commits: nothing is merged.
    up.commit("theirs", &[("c.txt", "c\n")]);
    let mine = w.commit("mine", &[("d.txt", "d\n")]);
    assert!(pull(&work, &local).unwrap_err().contains("apart"));
    assert_eq!(w.git(&["rev-parse", "HEAD"]), mine);
}

#[test]
fn a_damaged_store_is_not_used() {
    let f = Fix::new("au-damaged");
    let id = f.ready(json!([{ "pull": {} }]), json!({}));
    let file = f.all.dir().join(FILE);
    let text = std::fs::read_to_string(&file).unwrap();
    for bad in [
        "{",
        &text.replace(&id, "../../../../etc/x"),
        &text.replace("\"seconds\": 60", "\"seconds\": 0"),
    ] {
        std::fs::write(&file, bad).unwrap();
        assert!(f.all.list(None).is_err());
        assert!(f.all.nudge(&id, "").is_err());
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            *bad,
            "a damaged file is left for the person"
        );
    }
}

#[test]
fn a_long_log_is_cut_at_a_line_and_redacted_first() {
    use std::io::Write;
    let mut l = Log::default();
    for i in 0..20_000 {
        writeln!(l, "line {i} key {}", fake_key()).unwrap();
    }
    assert!(l.0.len() <= 2 * LOG_BUFFER);
    let t = l.finish();
    assert!(
        t.len() <= MAX_LOG + 200 && t.contains("19999") && !t.contains("abcdefghijkl"),
        "{t}"
    );
}
