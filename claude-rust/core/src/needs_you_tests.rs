//! File: claude-rust/core/src/needs_you_tests.rs
//! Purpose: unit tests of crate::needs_you (SHP-19): the order of the list, answers from a row, snoozes that end with a
//! new question, another machine's rows, hostile texts and files (CWE-150, CWE-20, CWE-400), and notifications without text
//! (CWE-200). Private temp folders only.

use super::*;

const PJ: &str = "pj_00000000000000aa";
const A: &str = "th_0000000000000001";
const B: &str = "th_0000000000000002";

fn setup(name: &str) -> (PathBuf, CoordStore) {
    let d = crate::fsutil::test_dir(name);
    let c = CoordStore::new(d.join("develop"));
    for (t, title) in [(A, "Builder"), (B, "Writer")] {
        act(&c, t, "roleSet", json!({"projectId": PJ, "title": title}));
    }
    (d, c)
}

fn act(c: &CoordStore, thread: &str, action: &str, p: Value) -> Value {
    c.act(
        &Who::Model {
            thread: thread.into(),
        },
        action,
        &p,
    )
    .unwrap()
    .0
}

fn keys(v: &Value) -> Vec<String> {
    v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["key"].as_str().unwrap().to_string())
        .collect()
}

fn ask(c: &CoordStore, thread: &str, text: &str) {
    // Later than anything before it, also on a coarse clock.
    std::thread::sleep(std::time::Duration::from_millis(5));
    act(
        c,
        thread,
        "send",
        json!({"to": "person", "text": text, "reason": "question"}),
    );
}

#[test]
fn waiting_comes_first_and_is_answered_from_the_row() {
    let (d, c) = setup("needs-order");
    act(&c, B, "statusSet", json!({"status": "done"}));
    ask(&c, A, "Which colour?");
    let v = list(&d, None, false);
    let k = keys(&v);
    assert!(k[0].starts_with("question:"), "{k:?}");
    assert_eq!(k[1], format!("thread:{B}"));
    assert_eq!(
        (v["waiting"].as_u64(), v["rows"][0]["title"].as_str()),
        (Some(1), Some("Builder"))
    );
    assert_eq!(v["unread"], json!([]));

    answer(&d, &k[0], "Blue").unwrap();
    let last = c.load().unwrap().messages.last().unwrap().clone();
    assert_eq!(
        (last.to.as_str(), last.text.as_str(), last.trust.as_str()),
        (A, "Blue", "person")
    );
    let v = list(&d, None, false);
    assert_eq!((v["waiting"].as_u64(), keys(&v).len()), (Some(0), 2));
    assert!(answer(&d, &k[0], "Red").is_err(), "a row is answered once");

    // A decision: only the number of an option counts, and what cannot be undone says so.
    let dc = act(
        &c,
        A,
        "decisionAsk",
        json!({"question": "Delete it?", "options": [{"label": "Yes", "consequence": "gone"}, {"label": "No", "consequence": "kept"}], "recommended": 1}),
    );
    let key = format!("decision:{}", dc["id"].as_str().unwrap());
    let v = list(&d, Some(PJ), false);
    assert_eq!(v["rows"][0]["options"], json!(["Yes", "No"]));
    assert!(v["rows"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("Cannot be undone"));
    for bad in ["", "0", "3", "yes", "-1", "1 2"] {
        assert!(answer(&d, &key, bad).is_err(), "{bad}");
    }
    assert_eq!(answer(&d, &key, "2").unwrap(), "answered: No");
    assert_eq!(c.load().unwrap().decisions[0].chosen, Some(1));
    // Another project does not see any of it.
    assert_eq!(
        list(&d, Some("pj_00000000000000bb"), false)["rows"],
        json!([])
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_snoozed_chat_comes_back_with_its_next_question() {
    let (d, c) = setup("needs-snooze");
    ask(&c, A, "First?");
    let k = keys(&list(&d, None, false))[0].clone();
    snooze(&d, &k, None).unwrap();
    let v = list(&d, None, false);
    assert_eq!(
        (v["waiting"].as_u64(), v["snoozed"].as_u64()),
        (Some(0), Some(1))
    );
    assert_eq!(list(&d, None, true)["rows"][0]["snoozed"], true);
    // A new status is no question: it stays quiet.
    act(&c, A, "statusSet", json!({"status": "working"}));
    assert_eq!(list(&d, None, false)["waiting"], 0);
    ask(&c, A, "Second?");
    assert_eq!(list(&d, None, false)["waiting"], 1);
    // For a time, and shown again by hand.
    let k = keys(&list(&d, None, false))[0].clone();
    snooze(&d, &k, Some(3_600)).unwrap();
    assert_eq!(list(&d, None, false)["waiting"], 0);
    wake(&d, &k).unwrap();
    assert_eq!(list(&d, None, false)["waiting"], 1);
    assert!(snooze(&d, &k, Some(0)).is_err() && snooze(&d, &k, Some(u64::MAX)).is_err());
    assert!(snooze(&d, "question:ms_ffffffffffffffff", None).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_snooze_ends_and_a_bad_file_hides_nothing() {
    let z = |since, until| Snooze {
        subject: A.into(),
        since,
        until,
    };
    let r = row(State::Running, "thread", A, "t", "", 5).of(PJ, A);
    assert!(z(10, 0).hides(&r, 20));
    assert!(!z(10, 0).hides(&r, 10 + SNOOZE_MAX_MS + 1), "not for ever");
    assert!(!z(10, 15).hides(&r, 15) && z(10, 15).hides(&r, 14));
    assert!(
        !z(100, 0).hides(&r, 50),
        "a snooze from the future does not count"
    );

    let (d, c) = setup("needs-bad");
    ask(&c, A, "Well?");
    for bad in [
        "",
        "{",
        "[]",
        "{\"snoozes\": 7}",
        "{\"snoozes\":[{\"subject\":1}]}",
    ] {
        std::fs::write(file(&d), bad).unwrap();
        assert_eq!(list(&d, None, false)["waiting"], 1, "{bad}");
    }
    // A damaged store is named, and the rest still shows.
    std::fs::write(d.join("develop/coord.json"), "{").unwrap();
    assert_eq!(list(&d, None, false)["unread"], json!(["coordinator"]));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn hostile_text_is_cleaned_and_a_notice_says_only_a_number() {
    let (d, c) = setup("needs-hostile");
    let key = format!("sk-{}", "a1".repeat(24));
    ask(
        &c,
        A,
        &format!("line one\nline two {key} {}", "x".repeat(2_000)),
    );
    let v = list(&d, None, false);
    let detail = v["rows"][0]["detail"].as_str().unwrap();
    assert!(
        detail.chars().count() <= MAX_TEXT && !detail.contains('\n') && !detail.contains(&key),
        "{detail}"
    );
    assert_eq!(v["notice"], "One thing needs you.");
    assert_eq!(
        (notice(0), notice(7)),
        (String::new(), "7 things need you.".into())
    );
    for bad in [
        "",
        "x",
        ":",
        "a:",
        "Thread:1",
        "thread:a b",
        "thread:\u{1b}[2J",
        &format!("thread:{}", "a".repeat(300)),
    ] {
        assert!(!is_key(bad), "{bad:?}");
        assert!(snooze(&d, bad, None).is_err());
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// The interface for other machines: a second source is merged into the same order and keeps its name.
#[test]
fn rows_of_another_machine_fit_in() {
    struct Other;
    impl Source for Other {
        fn rows(&self, now: u64, out: &mut Vec<Row>, unread: &mut Vec<String>) {
            for n in 0..(MAX_ROWS as u64 + 5) {
                let mut r = row(
                    State::Running,
                    "thread",
                    &format!("th_{n:016x}"),
                    "far",
                    "",
                    now - n,
                );
                r.machine = "laptop".into();
                out.push(r);
            }
            unread.push("laptop: board".into());
        }
    }
    let (d, c) = setup("needs-other");
    ask(&c, A, "Me first?");
    let v = list_from(
        &[&Other, &Local(&d)],
        &Snoozes::default(),
        develop::now_ms() as u64,
        None,
        false,
    );
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), MAX_ROWS);
    assert_eq!(
        (rows[0]["machine"].as_str(), rows[1]["machine"].as_str()),
        (Some(""), Some("laptop"))
    );
    assert_eq!(v["unread"], json!(["laptop: board"]));
    let _ = std::fs::remove_dir_all(&d);
}
