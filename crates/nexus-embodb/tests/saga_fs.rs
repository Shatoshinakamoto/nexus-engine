//! File: crates/nexus-embodb/tests/saga_fs.rs
//!
//! Purpose: EMB-18b file saga journal tests: exact undo of file and settings actions, conflict stop (the person's later
//! change is kept), the approval gate for irreversible actions, compensations, and hostile paths.
//!
//! Security: the gate tests prove an irreversible action cannot be recorded or performed without an approval bound
//! to its exact intent (CWE-862, OWASP LLM06); path tests prove root confinement (CWE-22, CWE-59).

use std::collections::BTreeMap;
use std::path::Path;

use nexus_embodb::saga_fs::{Class, FileSaga as Saga, MAX_COPY};
use serde_json::json;

fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, None);
                walk(base, &p, out);
            } else {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("embodb-saga-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn undo_restores_files_and_settings_exactly() {
    let d = scratch("exact");
    std::fs::write(d.join("a.txt"), b"alpha").unwrap();
    std::fs::write(d.join("b.txt"), b"bravo").unwrap();
    std::fs::write(d.join("gone.txt"), b"delete me").unwrap();
    std::fs::write(
        d.join("settings.json"),
        br#"{"theme":"light","font":{"size":12}}"#,
    )
    .unwrap();
    let before = tree(&d);
    let settings_before: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("settings.json")).unwrap()).unwrap();

    let s = Saga::open(None, &d).unwrap();
    let g = s.begin("tidy up").unwrap();
    s.write(g, "a.txt", b"alpha v2", None).unwrap();
    s.write(g, "new.txt", b"fresh", None).unwrap();
    s.mkdir(g, "archive").unwrap();
    s.move_path(g, "b.txt", "archive/b.txt").unwrap();
    s.delete(g, "gone.txt", None).unwrap();
    s.set_json(g, "settings.json", "theme", &json!("dark"))
        .unwrap();
    s.set_json(g, "settings.json", "font.size", &json!(14))
        .unwrap();
    s.set_json(g, "settings.json", "editor.tabs.width", &json!(4))
        .unwrap();
    s.set_json(g, "settings.json", "new_key", &json!([1, 2]))
        .unwrap();
    assert!(s.steps(g).unwrap().iter().all(|x| x.class == "undoable"));

    let rep = s.undo(g).unwrap();
    assert_eq!(rep.restored.len(), 9, "{rep:?}");
    assert!(rep.stopped_at.is_none() && rep.irreversible.is_empty());
    let after = tree(&d);
    // Every file except the settings file is byte-identical; settings are equal as JSON (rewritten pretty).
    let strip = |t: &BTreeMap<String, Option<Vec<u8>>>| {
        let mut t = t.clone();
        t.remove("settings.json");
        t
    };
    assert_eq!(strip(&before), strip(&after));
    let settings_after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("settings.json")).unwrap()).unwrap();
    assert_eq!(settings_before, settings_after);
    assert!(s.steps(g).unwrap().iter().all(|x| x.status == "undone"));
    // Undo again is a no-op.
    assert!(s.undo(g).unwrap().restored.is_empty());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn undo_stops_at_the_persons_later_change() {
    let d = scratch("conflict");
    std::fs::write(d.join("notes.txt"), b"v1").unwrap();
    std::fs::write(d.join("conf.json"), br#"{"a":1,"b":1}"#).unwrap();
    let s = Saga::open(None, &d).unwrap();
    let g = s.begin("edit").unwrap();
    s.write(g, "other.txt", b"x", None).unwrap();
    s.set_json(g, "conf.json", "a", &json!(2)).unwrap();
    s.write(g, "notes.txt", b"v2", None).unwrap();
    // The person edits notes.txt after the agent and changes key b by hand.
    std::fs::write(d.join("notes.txt"), b"v3 by the person").unwrap();
    let mut conf: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("conf.json")).unwrap()).unwrap();
    conf["b"] = json!(9);
    std::fs::write(d.join("conf.json"), serde_json::to_vec(&conf).unwrap()).unwrap();

    let rep = s.undo(g).unwrap();
    assert!(rep.restored.is_empty());
    assert!(rep.stopped_at.is_some());
    assert_eq!(
        std::fs::read(d.join("notes.txt")).unwrap(),
        b"v3 by the person"
    );
    assert!(
        d.join("other.txt").exists(),
        "earlier steps are not undone past a conflict"
    );

    // Per-key settings undo keeps the person's key b while restoring a.
    let s2 = Saga::open(None, &d).unwrap();
    let g2 = s2.begin("settings").unwrap();
    s2.set_json(g2, "conf.json", "a", &json!(5)).unwrap();
    let mut conf: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("conf.json")).unwrap()).unwrap();
    conf["b"] = json!(10);
    std::fs::write(d.join("conf.json"), serde_json::to_vec(&conf).unwrap()).unwrap();
    assert_eq!(s2.undo(g2).unwrap().restored.len(), 1);
    let conf: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("conf.json")).unwrap()).unwrap();
    assert_eq!(conf, json!({"a": 2, "b": 10}));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn irreversible_actions_need_an_exact_approval_and_compensations_are_listed() {
    let d = scratch("gate");
    let s = Saga::open(None, &d).unwrap();
    let g = s.begin("email").unwrap();
    // Irreversible without approval: refused, and a request appears for the person.
    let e = s
        .external(g, Class::Irreversible, "send email to team", None, None)
        .unwrap_err();
    assert_eq!(e.0, "needs_approval");
    // Asking twice does not pile up requests.
    let _ = s.external(g, Class::Irreversible, "send email to team", None, None);
    let pending = s.pending().unwrap();
    assert_eq!(pending.len(), 1);
    let req = pending[0].id;
    // Not approved yet: refused.
    assert_eq!(
        s.external(
            g,
            Class::Irreversible,
            "send email to team",
            None,
            Some(req)
        )
        .unwrap_err()
        .0,
        "approval_mismatch"
    );
    s.approve(req).unwrap();
    assert_eq!(s.approve(req).unwrap_err().0, "not_pending");
    // An approval for one intent cannot be used for another.
    assert_eq!(
        s.external(
            g,
            Class::Irreversible,
            "send email to everyone",
            None,
            Some(req)
        )
        .unwrap_err()
        .0,
        "approval_mismatch"
    );
    // ... or in another saga.
    let g_other = s.begin("other").unwrap();
    assert_eq!(
        s.external(
            g_other,
            Class::Irreversible,
            "send email to team",
            None,
            Some(req)
        )
        .unwrap_err()
        .0,
        "approval_mismatch"
    );
    let done = s
        .external(
            g,
            Class::Irreversible,
            "send email to team",
            None,
            Some(req),
        )
        .unwrap();
    assert_eq!(done.status, "done");
    // Used once.
    assert_eq!(
        s.external(
            g,
            Class::Irreversible,
            "send email to team",
            None,
            Some(req)
        )
        .unwrap_err()
        .0,
        "approval_mismatch"
    );
    // Compensable needs a compensation; undoable externals are refused.
    assert_eq!(
        s.external(g, Class::Compensable, "create draft", None, None)
            .unwrap_err()
            .0,
        "needs_compensation"
    );
    assert_eq!(
        s.external(g, Class::Undoable, "x", None, None)
            .unwrap_err()
            .0,
        "bad_class"
    );
    let draft = s
        .external(
            g,
            Class::Compensable,
            "create draft 7",
            Some("delete draft 7"),
            None,
        )
        .unwrap();
    let rep = s.undo(g).unwrap();
    assert_eq!(
        rep.compensations_due,
        vec![(draft.id, "delete draft 7".to_string())]
    );
    assert_eq!(rep.irreversible.len(), 1);
    s.compensated(draft.id).unwrap();
    assert_eq!(s.compensated(draft.id).unwrap_err().0, "not_due");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn large_files_become_irreversible_and_gated() {
    let d = scratch("large");
    std::fs::write(d.join("big.bin"), vec![7u8; MAX_COPY + 1]).unwrap();
    let s = Saga::open(None, &d).unwrap();
    let g = s.begin("big").unwrap();
    assert_eq!(
        s.delete(g, "big.bin", None).unwrap_err().0,
        "needs_approval"
    );
    assert_eq!(
        s.write(g, "big.bin", b"small", None).unwrap_err().0,
        "needs_approval"
    );
    assert!(d.join("big.bin").exists());
    let req = s
        .pending()
        .unwrap()
        .iter()
        .find(|p| p.intent.starts_with("delete"))
        .unwrap()
        .id;
    s.approve(req).unwrap();
    s.delete(g, "big.bin", Some(req)).unwrap();
    assert!(!d.join("big.bin").exists());
    let rep = s.undo(g).unwrap();
    assert_eq!(rep.irreversible.len(), 1);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn hostile_paths_and_overwrites_refused() {
    let d = scratch("hostile");
    let outside = scratch("outside");
    std::fs::write(d.join("a.txt"), b"a").unwrap();
    std::fs::write(d.join("b.txt"), b"b").unwrap();
    let s = Saga::open(None, &d).unwrap();
    let g = s.begin("x").unwrap();
    for p in [
        "../x",
        "/etc/passwd",
        "C:/x",
        "a.txt:stream",
        "",
        "sub/../../x",
    ] {
        assert!(s.write(g, p, b"x", None).is_err(), "{p}");
    }
    assert_eq!(
        s.write(g, "missing/x.txt", b"x", None).unwrap_err().0,
        "no_parent"
    );
    assert_eq!(s.move_path(g, "a.txt", "b.txt").unwrap_err().0, "exists");
    assert_eq!(s.mkdir(g, "a.txt").unwrap_err().0, "exists");
    assert_eq!(
        s.set_json(g, "a.txt", "k", &json!(1)).unwrap_err().0,
        "bad_json"
    );
    assert_eq!(
        s.set_json(g, "n.json", "bad key", &json!(1)).unwrap_err().0,
        "bad_key"
    );
    assert_eq!(s.begin("").unwrap_err().0, "bad_text");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, d.join("link")).unwrap();
        std::os::unix::fs::symlink(outside.join("t.txt"), d.join("ln.txt")).unwrap();
        assert_eq!(
            s.write(g, "link/x.txt", b"x", None).unwrap_err().0,
            "bad_path"
        );
        assert_eq!(s.write(g, "ln.txt", b"x", None).unwrap_err().0, "bad_path");
        assert!(!outside.join("x.txt").exists() && !outside.join("t.txt").exists());
    }
    assert!(s.steps(g).unwrap().is_empty());
    std::fs::remove_dir_all(&d).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
}

#[test]
fn undo_since_walks_across_sagas() {
    let d = scratch("since");
    let s = Saga::open(None, &d).unwrap();
    let g1 = s.begin("one").unwrap();
    s.write(g1, "keep.txt", b"k", None).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let t = nexus_embodb::store::now_ms();
    let g2 = s.begin("two").unwrap();
    s.write(g2, "x.txt", b"x", None).unwrap();
    let g3 = s.begin("three").unwrap();
    s.move_path(g3, "x.txt", "y.txt").unwrap();
    let rep = s.undo_since(t).unwrap();
    assert_eq!(rep.restored.len(), 2);
    assert!(d.join("keep.txt").exists() && !d.join("x.txt").exists() && !d.join("y.txt").exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn journal_file_reopens_and_refuses_other_kinds() {
    let d = scratch("file");
    let db = d.join("saga.db");
    let root = d.join("root");
    std::fs::create_dir(&root).unwrap();
    {
        let s = Saga::open(Some(&db), &root).unwrap();
        let g = s.begin("persist").unwrap();
        s.write(g, "a.txt", b"1", None).unwrap();
    }
    let s = Saga::open(Some(&db), &root).unwrap();
    assert_eq!(s.undo(1).unwrap().restored.len(), 1);
    assert!(!root.join("a.txt").exists());
    let other = d.join("ledger.db");
    nexus_embodb::ledger::Ledger::open(&other).unwrap();
    assert_eq!(
        Saga::open(Some(&other), &root).err().unwrap().0,
        "wrong_kind"
    );
    assert_eq!(s.undo(99).unwrap_err().0, "unknown_saga");
    // Close the journal before deleting its folder: Windows refuses to delete an open file (error 32).
    drop(s);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn bench_small_run_undoes_everything_and_keeps_the_persons_edit() {
    let d = scratch("bench");
    let r = nexus_embodb::saga_fs::bench(&d, 60, 3).unwrap();
    assert_eq!(r.restored, 60);
    assert!(
        r.tree_identical && r.conflict_kept_person_edit && r.conflict_stopped_at_agents_write,
        "{r:?}"
    );
    // A non-empty scratch folder is refused (the bench never mixes with real files).
    assert_eq!(
        nexus_embodb::saga_fs::bench(&d, 10, 1).unwrap_err().0,
        "bad_root"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn mcp_journal_tools_never_include_approval() {
    let d = scratch("mcp");
    let mut srv = nexus_embodb::mcp::Server {
        journal: Some(Saga::open(None, &d).unwrap()),
        allow_write: true,
        ..Default::default()
    };
    let tools = srv.tools().to_string();
    assert!(tools.contains("journal_undo") && tools.contains("journal_external"));
    assert!(!tools.contains("journal_approve"));
    let args = |v: serde_json::Value| v.as_object().unwrap().clone();
    let g = srv
        .call("journal_begin", &args(json!({"label": "t"})))
        .unwrap()["saga"]
        .as_i64()
        .unwrap();
    srv.call(
        "journal_write",
        &args(json!({"saga": g, "path": "a.txt", "text": "hi"})),
    )
    .unwrap();
    let e = srv
        .call(
            "journal_external",
            &args(json!({"saga": g, "class": "irreversible", "intent": "pay 10"})),
        )
        .unwrap_err();
    assert_eq!(e.0, "needs_approval");
    assert_eq!(
        srv.call("journal_approve", &args(json!({"step": 2})))
            .unwrap_err()
            .0,
        "unknown_tool"
    );
    let st = srv
        .call("journal_status", &args(json!({"saga": g})))
        .unwrap();
    assert_eq!(st["pending_approvals"].as_array().unwrap().len(), 1);
    let u = srv.call("journal_undo", &args(json!({"saga": g}))).unwrap();
    assert_eq!(u["restored"].as_array().unwrap().len(), 1);
    assert!(!d.join("a.txt").exists());
    // Read-only server: only saga_status.
    srv.allow_write = false;
    assert_eq!(
        srv.call(
            "journal_write",
            &args(json!({"saga": g, "path": "b", "text": "x"}))
        )
        .unwrap_err()
        .0,
        "unknown_tool"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn mcp_saga_record_refuses_model_self_approval() {
    // EMB-18 (saga.rs) gate: a model must not be able to approve its own irreversible step through the tool.
    let mut srv = nexus_embodb::mcp::Server {
        saga: Some(nexus_embodb::saga::SagaJournal::memory().unwrap()),
        allow_write: true,
        ..Default::default()
    };
    let args = |v: serde_json::Value| v.as_object().unwrap().clone();
    let e = srv
        .call(
            "saga_record",
            &args(
                json!({"session": "s1", "action_kind": "send_email", "target": "team",
                         "reversibility": "irreversible", "approved_by_person": true}),
            ),
        )
        .unwrap_err();
    assert_eq!(e.0, "approval_not_from_model");
    let e = srv
        .call(
            "saga_record",
            &args(
                json!({"session": "s1", "action_kind": "send_email", "target": "team",
                         "reversibility": "irreversible"}),
            ),
        )
        .unwrap_err();
    assert_eq!(e.0, "needs_approval");
    // Reversible steps still record normally.
    srv.call(
        "saga_record",
        &args(json!({"session": "s1", "action_kind": "move_file", "target": "a", "reversibility": "compensable",
                     "comp_kind": "move_file", "comp_target": "b"})),
    )
    .unwrap();
}
