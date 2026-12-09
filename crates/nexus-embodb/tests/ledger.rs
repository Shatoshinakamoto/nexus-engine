//! File: crates/nexus-embodb/tests/ledger.rs
//!
//! Purpose: EMB-2 task ledger tests: dependency order, inherited dependencies, cycle refusal, leases
//! (wrong token refused), crash recovery, retries then failure, blocked dependents, parent auto-finish,
//! checklist rendering, hash-chain tamper detection, input bounds.
//!
//! Security tests: CWE-639 (finish needs the lease token), CWE-835 (cycles refused), NIST AU-9/AU-10
//! (edited event detected), CWE-400 (bounded text).

use nexus_embodb::ledger::Ledger;

#[test]
fn dependency_order_and_parent_finish() {
    let l = Ledger::memory().unwrap();
    let build = l.add(None, "Build feature", None, 3).unwrap();
    let design = l.add(Some(build), "Design", None, 3).unwrap();
    let code = l.add(Some(build), "Code", Some("cargo test"), 3).unwrap();
    let docs = l.add(Some(build), "Docs", None, 3).unwrap();
    l.add_dep(code, design).unwrap();
    l.add_dep(docs, code).unwrap();
    let ready: Vec<i64> = l.next_ready(10).unwrap().iter().map(|t| t.id).collect();
    assert_eq!(ready, vec![design]);
    for id in [design, code, docs] {
        assert_eq!(l.next_ready(10).unwrap()[0].id, id);
        let lease = l.start(id, 60_000).unwrap();
        assert_eq!(
            l.start(id, 60_000).err().unwrap().0,
            "not_ready",
            "a running step cannot start twice"
        );
        l.finish(id, &lease.token, true, "ok").unwrap();
    }
    assert_eq!(
        l.get(build).unwrap().status,
        "done",
        "parent finishes when all children are done"
    );
    assert!(l.next_ready(10).unwrap().is_empty());
    assert_eq!(
        l.add(Some(build), "late", None, 3).err().unwrap().0,
        "parent_not_open"
    );
    assert_eq!(
        l.render_checklist().unwrap(),
        "✓ Build feature\n  ✓ Design\n  ✓ Code\n  ✓ Docs\n"
    );
}

#[test]
fn inherited_dependencies() {
    let l = Ledger::memory().unwrap();
    let a = l.add(None, "A", None, 1).unwrap();
    let b = l.add(None, "B", None, 1).unwrap();
    let b1 = l.add(Some(b), "B1", None, 1).unwrap();
    l.add_dep(b, a).unwrap();
    assert_eq!(
        l.get(b1).unwrap().waiting_on,
        vec![a],
        "children wait for their parent's dependencies"
    );
    assert_eq!(
        l.next_ready(10)
            .unwrap()
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![a]
    );
}

#[test]
fn cycles_refused() {
    let l = Ledger::memory().unwrap();
    let a = l.add(None, "A", None, 1).unwrap();
    let b = l.add(None, "B", None, 1).unwrap();
    let c = l.add(None, "C", None, 1).unwrap();
    l.add_dep(b, a).unwrap();
    l.add_dep(c, b).unwrap();
    assert_eq!(l.add_dep(a, c).err().unwrap().0, "cycle");
    assert_eq!(l.add_dep(a, a).err().unwrap().0, "self_dependency");
    let p = l.add(None, "P", None, 1).unwrap();
    let ch = l.add(Some(p), "child", None, 1).unwrap();
    assert_eq!(l.add_dep(ch, p).err().unwrap().0, "ancestor_dependency");
    assert_eq!(
        l.add_dep(p, ch).err().unwrap().0,
        "cycle",
        "a parent cannot wait on its own child"
    );
}

#[test]
fn leases_recovery_retries_and_blocking() {
    let l = Ledger::memory().unwrap();
    let a = l.add(None, "flaky", None, 2).unwrap();
    let b = l.add(None, "after flaky", None, 2).unwrap();
    l.add_dep(b, a).unwrap();
    let lease = l.start(a, 1_000).unwrap();
    assert_eq!(
        l.finish(a, "00000000000000000000000000000000", true, "")
            .err()
            .unwrap()
            .0,
        "bad_lease"
    );
    assert_eq!(lease.token.len(), 32);
    // Crash: the lease expires, recover puts the step back.
    assert_eq!(l.recover(lease.until_ms + 1).unwrap(), 1);
    assert_eq!(l.get(a).unwrap().status, "pending");
    assert_eq!(
        l.finish(a, &lease.token, true, "").err().unwrap().0,
        "not_running",
        "stale worker cannot finish"
    );
    // Second attempt fails -> attempts (2) reached max -> failed.
    let lease2 = l.start(a, 60_000).unwrap();
    assert_ne!(lease.token, lease2.token);
    let t = l.finish(a, &lease2.token, false, "test failed").unwrap();
    assert_eq!(t.status, "failed");
    let tb = l.get(b).unwrap();
    assert!(tb.blocked);
    let p = l.progress().unwrap();
    assert_eq!((p.failed, p.blocked), (1, 1));
    assert_eq!(l.render_checklist().unwrap(), "✗ flaky\n⊘ after flaky\n");
}

#[test]
fn retry_then_success() {
    let l = Ledger::memory().unwrap();
    let a = l.add(None, "retry me", None, 3).unwrap();
    let x = l.start(a, 60_000).unwrap();
    assert_eq!(
        l.finish(a, &x.token, false, "first try failed")
            .unwrap()
            .status,
        "pending"
    );
    let y = l.start(a, 60_000).unwrap();
    let t = l.finish(a, &y.token, true, "fixed").unwrap();
    assert_eq!((t.status.as_str(), t.attempts), ("done", 2));
}

#[test]
fn hash_chain_detects_edits() {
    let dir = std::env::temp_dir().join(format!("embodb-ledger-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("t.ledger");
    let _ = std::fs::remove_file(&path);
    let l = Ledger::open(&path).unwrap();
    let a = l.add(None, "step", None, 1).unwrap();
    let s = l.start(a, 60_000).unwrap();
    l.finish(a, &s.token, true, "all good").unwrap();
    assert_eq!(l.verify_chain().unwrap(), 3);
    l.connection()
        .execute(
            "UPDATE events SET detail='nothing happened' WHERE kind='done'",
            [],
        )
        .unwrap();
    assert_eq!(l.verify_chain().err().unwrap().0, "chain_broken");
    drop(l);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deleted_event_detected() {
    let l = Ledger::memory().unwrap();
    l.add(None, "one", None, 1).unwrap();
    l.add(None, "two", None, 1).unwrap();
    l.add(None, "three", None, 1).unwrap();
    l.connection()
        .execute("DELETE FROM events WHERE seq=2", [])
        .unwrap();
    assert_eq!(l.verify_chain().err().unwrap().0, "chain_broken");
}

#[test]
fn bounds() {
    let l = Ledger::memory().unwrap();
    assert_eq!(l.add(None, "", None, 1).err().unwrap().0, "bad_text");
    assert_eq!(
        l.add(None, &"x".repeat(513), None, 1).err().unwrap().0,
        "bad_text"
    );
    assert_eq!(l.add(None, "ok", None, 0).err().unwrap().0, "bad_attempts");
    assert_eq!(
        l.add(None, "bell\u{7}", None, 1).err().unwrap().0,
        "bad_text"
    );
    let a = l.add(None, "ok", None, 1).unwrap();
    assert_eq!(l.start(a, 10).err().unwrap().0, "bad_lease");
    assert_eq!(
        l.add(Some(999), "orphan", None, 1).err().unwrap().0,
        "unknown_task"
    );
}

#[test]
fn inherited_cycles_refused() {
    let l = Ledger::memory().unwrap();
    let a = l.add(None, "A", None, 1).unwrap();
    let a1 = l.add(Some(a), "A1", None, 1).unwrap();
    let b = l.add(None, "B", None, 1).unwrap();
    // B waits for A's child; then A waiting for B would deadlock A1 (it inherits A's dependency).
    l.add_dep(b, a1).unwrap();
    assert_eq!(l.add_dep(a, b).err().unwrap().0, "cycle");
    // A sibling waiting on B is fine.
    let c = l.add(None, "C", None, 1).unwrap();
    l.add_dep(c, b).unwrap();
}
