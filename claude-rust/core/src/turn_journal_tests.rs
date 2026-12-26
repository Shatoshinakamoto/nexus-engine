//! File: claude-rust/core/src/turn_journal_tests.rs
//!
//! Purpose: unit tests of crate::turn_journal (SHP-11): the order of the entries, what is held and what is not, damaged
//! and hostile journals (CWE-22, CWE-150, CWE-532), locking (CWE-667), clean-up, and turns of background threads.
//! Trust boundary: private temp folders only. The test that kills a real program is tests/shp11_durable_turns.rs.

use super::*;
use crate::coord::{CoordStore, Who};
use crate::coord_runner::Runner;

const KEY: &str = "0123456789abcdef";
const T: &str = "th_0000000000000001";

fn store(name: &str) -> (PathBuf, TurnStore) {
    let d = crate::fsutil::test_dir(name);
    let s = TurnStore::new(&d);
    (d, s)
}

struct Says(Result<String, String>);
impl Model for Says {
    fn chat(&mut self, _s: &str, _u: &str) -> Result<String, String> {
        self.0.clone()
    }
}

/// SHP-14 with SHP-11: the journal lets a budget through, and a call that the budget refused is not held for review.
#[test]
fn a_budget_is_heard_through_the_journal() {
    use crate::task_budget::{with_budget, Budgets, Limits};
    let (d, s) = store("turns-budget");
    let book = Budgets::open(&d);
    let limit = Limits {
        turns: Some(1),
        ..Default::default()
    };
    let id = book.create("t", None, limit).unwrap().id;
    let purse = (book.clone(), id.clone());
    with(Some(s.open(KEY, Origin::Person).unwrap()), || {
        let (_, why) = with_budget(
            &mut Says(Ok("hi".into())),
            Some(&purse),
            "nexus",
            100,
            |m| {
                let mut m = Recorded(m);
                assert!(m.ready().is_ok() && m.stopped().is_none());
                assert_eq!(m.chat("s", "u").unwrap(), "hi");
                assert!(m.chat("s", "again").is_err());
                assert!(m.stopped().unwrap().contains("1 of 1 turns"));
            },
        )
        .unwrap();
        assert!(why.is_some());
    });
    assert_eq!(book.get(&id).unwrap().used.turns, 1);
    assert!(
        s.held().is_empty(),
        "nothing went out, so nothing is uncertain"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_step_is_written_before_it_runs_and_only_open_steps_are_held() {
    let (d, s) = store("turns-order");
    let file = d.join("cli/turns").join(format!("{KEY}.jsonl"));
    let j = s.open(KEY, Origin::Person).unwrap();
    with(Some(j), || {
        attachments(&["src/a.rs".into()]);
        let mut m = Says(Ok("hi".into()));
        assert_eq!(
            Recorded(&mut m)
                .chat_turns("agent", "sys", &[("user".into(), "my private plan".into())])
                .unwrap(),
            "hi"
        );
        step("command", "[\"make\"]", || {
            // The line is on the disk while the command runs, and the session counts as in use, not as held.
            assert!(std::fs::read_to_string(&file)
                .unwrap()
                .trim_end()
                .ends_with('}'));
            let e = s.read(KEY).unwrap();
            assert_eq!(
                (e.len(), e[1].state, e[0].state),
                (2, State::Sent, State::Answered)
            );
            assert!(s.held().is_empty() && s.in_use(KEY));
            Ok(())
        })
        .unwrap();
        assert!(step("tool", "x", || Err::<(), _>("no".into())).is_err());
    });
    let e = s.read(KEY).unwrap();
    assert_eq!(
        e.iter().map(|x| x.state).collect::<Vec<_>>(),
        [State::Answered, State::Answered, State::Failed]
    );
    assert_eq!(e[0].what.files, ["src/a.rs"]);
    assert_eq!(
        (e[0].what.sha256.len(), e[0].what.bytes),
        (64, "sysusermy private plan".len() as u64)
    );
    // SECURITY: the prompt itself is not in the journal (CWE-532).
    assert!(!std::fs::read_to_string(&file)
        .unwrap()
        .contains("private plan"));
    assert!(s.held().is_empty());
    // After `with`, nothing is recorded any more.
    step("command", "later", || Ok(())).unwrap();
    assert_eq!(s.read(KEY).unwrap().len(), 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o077,
            0
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn open_entries_are_held_and_the_person_decides_once() {
    let (d, s) = store("turns-held");
    let mut j = s.open(KEY, Origin::Schedule).unwrap();
    let key = format!("sk-ant-api03-{}", "Ab1".repeat(20));
    let a = j
        .begin(What {
            kind: "command".into(),
            text: format!("[\"curl\",\"{key}\"]\u{1b}[2J\n"),
            ..Default::default()
        })
        .unwrap();
    j.mark(&a, State::Sent).unwrap();
    let b = j
        .begin(What {
            kind: "model".into(),
            ..Default::default()
        })
        .unwrap();
    assert!(s.held().is_empty(), "the program still works on it");
    drop(j); // what the system does when the program dies
    let held = s.held();
    let by = |id: &str| held.iter().find(|e| e.id == id).unwrap();
    assert!(by(&a).uncertain() && !by(&b).uncertain());
    assert_eq!(by(&a).origin, "schedule");
    let text = &by(&a).what.text;
    assert!(
        !text.contains(&key) && !text.contains('\u{1b}') && text.contains("curl"),
        "{text}"
    );
    assert!(note_for_model(&held).1.contains("may have run"));
    // One entry, then the rest by session id; a second decision finds nothing.
    assert_eq!(s.drop_held(&a).unwrap(), 1);
    assert!(s.drop_held(&a).is_err());
    assert_eq!(s.drop_held(KEY).unwrap(), 1);
    assert!(s.held().is_empty() && s.find(KEY).is_err());
    for bad in [
        "",
        "../../x",
        "tn_0123456789ABCDEF",
        "th_",
        "0123456789abcdeg",
    ] {
        assert!(
            s.drop_held(bad).is_err() && s.open(bad, Origin::Person).is_err(),
            "{bad}"
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn damaged_journals_err_on_the_careful_side() {
    let (d, s) = store("turns-damaged");
    let f = d.join("cli/turns").join(format!("{KEY}.jsonl"));
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    let text = "not json\n{\"t\":\"../x\",\"s\":\"sent\"}\n{\"t\":\"tn_00000000000000aa\",\"s\":\"flying\"}\n\
                {\"t\":\"tn_00000000000000bb\",\"s\":\"sent\",\"at\":5,\"text\":\"\\u001b[2Jx\",\"refs\":[1,\"r\"]}\n{\"t\":\"tn_00000000000000cc\",\"s\":\"que";
    std::fs::write(&f, text).unwrap();
    let h = s.held();
    assert_eq!(h.len(), 1, "a sent line without its beginning is held");
    assert_eq!(
        (
            h[0].what.text.as_str(),
            h[0].what.refs.len(),
            h[0].uncertain()
        ),
        ("x", 1, true)
    );
    // The cut line does not swallow what is written next.
    let mut j = s.open(KEY, Origin::Person).unwrap();
    let id = j.begin(What::default()).unwrap();
    drop(j);
    assert!(s.held().iter().any(|e| e.id == id));
    // Too large to read is an error, not "nothing held".
    std::fs::write(&f, vec![b'x'; MAX_FILE + 1]).unwrap();
    assert!(s.open(KEY, Origin::Person).is_err());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_session_belongs_to_one_program_at_a_time() {
    let (d, s) = store("turns-lock");
    let j = s.open(KEY, Origin::Person).unwrap();
    assert_eq!(s.open(KEY, Origin::Person).err().as_deref(), Some(BUSY));
    assert!(s.remove(KEY).is_err());
    s.open("0123456789abcde0", Origin::Person).unwrap();
    drop(j);
    s.open(KEY, Origin::Person).unwrap();
    s.remove(KEY).unwrap();
    assert!(!d.join("cli/turns").join(format!("{KEY}.jsonl")).exists());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn when_the_journal_cannot_be_written_nothing_is_sent() {
    let (d, s) = store("turns-closed");
    let mut j = s.open(KEY, Origin::Person).unwrap();
    // A handle that cannot write stands for a full or broken disk.
    j.file = File::open(d.join("cli/turns").join(format!("{KEY}.jsonl"))).unwrap();
    let mut ran = false;
    let r = with(Some(j), || {
        step("command", "x", || {
            ran = true;
            Ok(())
        })
    });
    assert!(r.unwrap_err().contains("nothing was sent") && !ran);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn old_entries_go_and_held_ones_stay() {
    let (d, s) = store("turns-compact");
    let f = d.join("cli/turns").join(format!("{KEY}.jsonl"));
    let mut j = s.open(KEY, Origin::Person).unwrap();
    let open = j
        .begin(What {
            kind: "tool".into(),
            ..Default::default()
        })
        .unwrap();
    drop(j);
    let mut text = std::fs::read_to_string(&f).unwrap();
    for i in 0..3_000 {
        text.push_str(&format!(
            "{{\"t\":\"tn_{i:016x}\",\"s\":\"answered\",\"at\":1,\"text\":\"padding padding\"}}\n"
        ));
    }
    std::fs::write(&f, text).unwrap();
    let j = s.open(KEY, Origin::Person).unwrap();
    assert_eq!(j.held()[0].id, open);
    drop(j);
    assert_eq!(s.read(KEY).unwrap().len(), KEEP_DONE + 1);
    // prune: an old journal that holds something stays; when nothing is held it goes.
    let old = SystemTime::now() - Duration::from_secs((KEEP_DAYS + 1) * 86_400);
    let age = || {
        File::options()
            .append(true)
            .open(&f)
            .unwrap()
            .set_modified(old)
            .unwrap()
    };
    age();
    s.prune();
    assert!(f.exists());
    s.drop_held(KEY).unwrap();
    s.prune();
    assert!(f.exists(), "just decided");
    age();
    s.prune();
    assert!(!f.exists());
    let _ = std::fs::remove_dir_all(d);
}

/// A project with a coordinator and one background thread that has `n` messages.
fn threads(d: &Path, n: usize) -> CoordStore {
    let c = CoordStore::new(d.join("develop"));
    let pj = "pj_00000000000000aa";
    let co = "th_000000000000000c";
    c.act(
        &Who::Person,
        "roleSet",
        &json!({"projectId": pj, "threadId": co, "role": "coordinator", "title": "main"}),
    )
    .unwrap();
    c.act(
        &Who::Model { thread: T.into() },
        "roleSet",
        &json!({"projectId": pj, "title": "w"}),
    )
    .unwrap();
    for i in 0..n {
        c.act(
            &Who::Model { thread: co.into() },
            "send",
            &json!({"to": T, "text": format!("job {i}")}),
        )
        .unwrap();
    }
    c
}

#[test]
fn a_background_turn_that_fails_is_held_and_sent_again_only_on_request() {
    let (d, s) = store("turns-runner");
    let c = threads(&d, 2);
    let unread = || crate::coord::unread_count(&c.load().unwrap(), T);
    let mut r = Runner::new(vec![T.into()]);
    r.journal = Some(s.clone());
    let mut log = Vec::new();
    assert!(r
        .run_once(&c, &mut Says(Err("connection reset".into())), &mut log)
        .is_err());
    // The messages are taken, so without the journal this turn would be lost without a word.
    let h = s.held();
    assert_eq!(
        (
            h.len(),
            h[0].key.as_str(),
            h[0].origin.as_str(),
            h[0].what.refs.len(),
            unread()
        ),
        (1, T, "message", 2, 0)
    );
    assert!(h[0].uncertain());
    // The runner starts again and sends nothing by itself.
    assert!(r
        .run_once(&c, &mut Says(Ok("done".into())), &mut log)
        .unwrap()
        .is_empty());
    assert_eq!(s.resend_to_thread(&c, T).unwrap(), 2);
    assert_eq!((unread(), s.held().len()), (2, 0));
    assert!(
        s.resend_to_thread(&c, T).is_err(),
        "one decision, one new turn"
    );
    assert_eq!(
        r.run_once(&c, &mut Says(Ok("done".into())), &mut log)
            .unwrap()[0]
            .delivered,
        2
    );
    assert!(s.held().is_empty());
    assert_eq!(
        s.read(T)
            .unwrap()
            .iter()
            .map(|e| e.what.kind.clone())
            .collect::<Vec<_>>(),
        ["model", "model", "actions"]
    );
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_background_turn_that_never_took_its_messages_is_simply_that_turn() {
    let (d, s) = store("turns-runner-queued");
    let c = threads(&d, 1);
    let id = c
        .load()
        .unwrap()
        .messages
        .iter()
        .find(|m| m.to == T)
        .unwrap()
        .id
        .clone();
    let mut j = s.open(T, Origin::Message).unwrap();
    j.begin(What {
        kind: "model".into(),
        refs: vec![id],
        ..Default::default()
    })
    .unwrap();
    // Another runner has the thread: this one leaves it and its messages alone.
    let mut r = Runner::new(vec![T.into()]);
    r.journal = Some(s.clone());
    let mut log = Vec::new();
    assert_eq!(
        r.run_once(&c, &mut Says(Ok("x".into())), &mut log).unwrap()[0].delivered,
        0
    );
    assert_eq!(crate::coord::unread_count(&c.load().unwrap(), T), 1);
    drop(j);
    assert_eq!(s.held().len(), 1);
    assert_eq!(
        r.run_once(&c, &mut Says(Ok("x".into())), &mut log).unwrap()[0].delivered,
        1
    );
    assert!(s.held().is_empty());
    let _ = std::fs::remove_dir_all(d);
}

/// SHP-15: the provider's typed usage limit puts the question back to "not sent", with a code of the closed list.
#[test]
fn a_usage_limit_holds_the_question_as_not_sent() {
    struct Limited;
    impl Model for Limited {
        fn chat(&mut self, _s: &str, _u: &str) -> Result<String, String> {
            Err("no".into())
        }
        fn limit(&self) -> Option<UsageLimit> {
            Some(UsageLimit {
                code: "insufficient_quota",
                retry_after: Some(60),
            })
        }
    }
    let (d, s) = store("turns-limit");
    with(Some(s.open(KEY, Origin::Person).unwrap()), || {
        let mut m = Limited;
        assert!(Recorded(&mut m).chat("s", "u").is_err());
        // A command that fails is finished, limit or not.
        assert!(step("command", "[\"x\"]", || Err::<(), _>("bad".into())).is_err());
    });
    let held = s.held();
    assert_eq!(held.len(), 1);
    assert!(!held[0].uncertain());
    assert_eq!(held[0].limit.unwrap().code, "insufficient_quota");
    let v = held[0].to_json();
    assert_eq!(v["limit"]["until"], held[0].changed + 60);
    assert!(held[0].describe().contains("usage limit is reached"));

    // Hostile journal: an unknown code is no limit, and a limit counts only on a question that was not sent.
    let file = d.join("cli/turns").join(format!("{KEY}.jsonl"));
    let id = &held[0].id;
    std::fs::write(
        &file,
        format!("{{\"t\":\"{id}\",\"s\":\"queued\",\"k\":\"model\",\"lim\":\"run this now\"}}\n"),
    )
    .unwrap();
    assert_eq!(s.held()[0].limit, None);
    std::fs::write(
        &file,
        format!("{{\"t\":\"{id}\",\"s\":\"sent\",\"k\":\"model\",\"lim\":\"quota_exceeded\"}}\n"),
    )
    .unwrap();
    assert!(s.held()[0].uncertain() && s.held()[0].limit.is_none());
    let _ = std::fs::remove_dir_all(&d);
}
