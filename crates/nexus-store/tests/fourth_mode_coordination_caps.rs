//! Fourth mode contract tests for multi-agent coordination on the task graph (FM-V, 2026-12-07).
//!
//! Each test's first doc line names the CAP ids it verifies (read by
//! `scripts/fourth_mode_cap_evidence.py`). Concurrency is real: separate threads with separate
//! SQLite connections to one WAL database file, as separate agent processes would have.
//!
//! Security: temp databases live under the OS temp folder with a per-process name and are removed.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_store::coordination::*;
use nexus_store::{NexusStore, TaskNode};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn temp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nexus_fmv_coord_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("state.db")
}

fn counter_node(n: u64) -> TaskNode {
    TaskNode {
        id: "plan-counter".into(),
        session_id: "swarm".into(),
        node_type: "Subgoal".into(),
        status: "active".into(),
        summary: n.to_string(),
        provenance_id: None,
    }
}

/// CAP-418: shared blackboard with optimistic concurrency (compare-and-swap on node_version).
/// 8 agents on 8 SQLite connections each add 1 to a counter in a task node 40 times, with a
/// deliberate 1 ms gap between read and write. With CAS no update is lost (320 = final value,
/// version 321) and conflicts really happened; the same workload with plain upserts loses updates.
#[test]
fn cap418_occ_blackboard_no_lost_updates() {
    let path = temp_db("occ");
    let store = NexusStore::open(&path).unwrap();
    assert_eq!(
        store.cas_task_node(&counter_node(0), 0).unwrap(),
        CasOutcome::Committed(1)
    );
    assert_eq!(
        store.cas_task_node(&counter_node(9), 0).unwrap(),
        CasOutcome::Conflict { current_version: 1 }
    );

    const AGENTS: usize = 8;
    const STEPS: u64 = 40;
    let conflicts = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(AGENTS));
    let handles: Vec<_> = (0..AGENTS)
        .map(|_| {
            let (path, conflicts, barrier) = (path.clone(), conflicts.clone(), barrier.clone());
            std::thread::spawn(move || {
                let s = NexusStore::open(&path).unwrap();
                barrier.wait();
                for _ in 0..STEPS {
                    loop {
                        let (node, v) = s.get_task_node_versioned("plan-counter").unwrap().unwrap();
                        let n: u64 = node.summary.parse().unwrap();
                        std::thread::sleep(Duration::from_millis(1));
                        match s.cas_task_node(&counter_node(n + 1), v).unwrap() {
                            CasOutcome::Committed(_) => break,
                            CasOutcome::Conflict { .. } => {
                                conflicts.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let (node, v) = store
        .get_task_node_versioned("plan-counter")
        .unwrap()
        .unwrap();
    assert_eq!(node.summary, (AGENTS as u64 * STEPS).to_string());
    assert_eq!(v, AGENTS as u64 * STEPS + 1);
    assert!(
        conflicts.load(Ordering::Relaxed) > 0,
        "the workload must actually contend"
    );

    // Negative control: read-modify-write without CAS loses updates under the same contention.
    store.upsert_task_node(&counter_node(0)).unwrap();
    let barrier = Arc::new(Barrier::new(AGENTS));
    let handles: Vec<_> = (0..AGENTS)
        .map(|_| {
            let (path, barrier) = (path.clone(), barrier.clone());
            std::thread::spawn(move || {
                let s = NexusStore::open(&path).unwrap();
                barrier.wait();
                for _ in 0..10 {
                    let n: u64 = s
                        .get_task_node("plan-counter")
                        .unwrap()
                        .unwrap()
                        .summary
                        .parse()
                        .unwrap();
                    std::thread::sleep(Duration::from_millis(1));
                    s.upsert_task_node(&counter_node(n + 1)).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let naive: u64 = store
        .get_task_node("plan-counter")
        .unwrap()
        .unwrap()
        .summary
        .parse()
        .unwrap();
    assert!(
        naive < AGENTS as u64 * 10,
        "plain upserts lost no update ({naive}); control is not contending"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// CAP-419: deadlock-free hierarchical read/write lease broker across concurrent agents.
/// File and AST-symbol leases conflict along the hierarchy, readers share, expired leases free
/// themselves, bad paths are refused; two agents taking [A, B] and [B, A] 150 times each on
/// separate connections always finish (all-or-nothing acquisition, no hold-and-wait) and never
/// hold an overlapping write at the same time.
#[test]
fn cap419_deadlock_free_lease_broker() {
    use LeaseMode::*;
    let path = temp_db("lease");
    let s = NexusStore::open(&path).unwrap();
    let now = 1_000;
    let granted = |o: LeaseOutcome| matches!(o, LeaseOutcome::Granted(_));

    // Hierarchy: a write lease on a file blocks a symbol inside it and its folder, not a sibling.
    assert!(granted(
        s.acquire_leases("agent-a", &[("wt/src/lib.rs", Write)], 60_000, now)
            .unwrap()
    ));
    for r in ["wt/src/lib.rs::parse", "wt/src", "wt"] {
        assert_eq!(
            s.acquire_leases("agent-b", &[(r, Read)], 60_000, now)
                .unwrap(),
            LeaseOutcome::Busy {
                resource: r.into(),
                held_by: "agent-a".into()
            }
        );
    }
    assert!(granted(
        s.acquire_leases("agent-b", &[("wt/src/lib.rsx", Write)], 60_000, now)
            .unwrap()
    ));
    // All-or-nothing: one busy resource means none of the request is granted.
    assert!(!granted(
        s.acquire_leases(
            "agent-c",
            &[("wt/docs", Write), ("wt/src/lib.rs::x", Write)],
            60_000,
            now
        )
        .unwrap()
    ));
    assert!(
        granted(
            s.acquire_leases("agent-c", &[("wt/docs", Write)], 60_000, now)
                .unwrap()
        ),
        "nothing was left behind"
    );
    // Re-entrant for the same holder; readers share.
    assert!(granted(
        s.acquire_leases("agent-a", &[("wt/src/lib.rs::parse", Write)], 60_000, now)
            .unwrap()
    ));
    assert_eq!(s.release_leases("agent-a").unwrap(), 2);
    assert!(granted(
        s.acquire_leases("r1", &[("wt/README.md", Read)], 60_000, now)
            .unwrap()
    ));
    assert!(granted(
        s.acquire_leases("r2", &[("wt/README.md", Read)], 60_000, now)
            .unwrap()
    ));
    assert!(!granted(
        s.acquire_leases("w1", &[("wt/README.md", Write)], 60_000, now)
            .unwrap()
    ));
    // Expiry: a crashed holder's lease stops blocking after its TTL.
    assert!(granted(
        s.acquire_leases("crashed", &[("wt/Cargo.toml", Write)], 50, now)
            .unwrap()
    ));
    assert!(!granted(
        s.acquire_leases("w2", &[("wt/Cargo.toml", Write)], 50, now + 49)
            .unwrap()
    ));
    assert!(granted(
        s.acquire_leases("w2", &[("wt/Cargo.toml", Write)], 50, now + 50)
            .unwrap()
    ));
    // Input validation.
    for bad in [
        "",
        "../etc",
        "wt//x",
        "wt/./x",
        "wt\\x",
        "wt/x::",
        "wt/x::a::b",
        "/abs",
    ] {
        assert!(
            s.acquire_leases("agent-z", &[(bad, Read)], 1000, now)
                .is_err(),
            "{bad:?}"
        );
    }
    assert!(s
        .acquire_leases("agent z", &[("wt/a", Read)], 1000, now)
        .is_err());
    assert!(s
        .acquire_leases("agent-z", &[("wt/a", Read)], 0, now)
        .is_err());
    let _ = s.release_leases("agent-b");

    // Opposite-order contention on two resources from two connections.
    let occupancy = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let max_seen = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let handles: Vec<_> = [("x", ["pair/A", "pair/B"]), ("y", ["pair/B", "pair/A"])]
        .into_iter()
        .map(|(who, order)| {
            let (path, occupancy, max_seen) = (path.clone(), occupancy.clone(), max_seen.clone());
            std::thread::spawn(move || {
                let st = NexusStore::open(&path).unwrap();
                let holder = format!("agent-{who}");
                for i in 0..150 {
                    let t = 10_000 + i;
                    loop {
                        match st
                            .acquire_leases(
                                &holder,
                                &[(order[0], Write), (order[1], Write)],
                                60_000,
                                t,
                            )
                            .unwrap()
                        {
                            LeaseOutcome::Granted(_) => break,
                            LeaseOutcome::Busy { .. } => std::thread::yield_now(),
                        }
                    }
                    for slot in occupancy.iter() {
                        let n = slot.fetch_add(1, Ordering::SeqCst) + 1;
                        max_seen.fetch_max(n, Ordering::SeqCst);
                    }
                    std::thread::sleep(Duration::from_micros(200));
                    for slot in occupancy.iter() {
                        slot.fetch_sub(1, Ordering::SeqCst);
                    }
                    st.release_leases(&holder).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(
        max_seen.load(Ordering::SeqCst),
        1,
        "two writers held overlapping leases"
    );
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "contention did not finish: deadlock or livelock"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// CAP-420: hypothesis -> minimal repro -> confirm/refute gate before any source mutation.
/// Out-of-order steps are refused; a refuted hypothesis needs a new one; write leases for the fix
/// are granted only after confirmation; the repro output is kept only as a SHA-256.
#[test]
fn cap420_hypothesis_experiment_falsification_gate() {
    let path = temp_db("sci");
    let s = NexusStore::open(&path).unwrap();
    let t = 5_000;
    assert!(s.permit_mutation("bug-17").is_err(), "no task, no permit");
    assert!(
        s.record_repro_run("bug-17", "cargo test parse", 101, b"x", t)
            .is_err(),
        "repro before hypothesis"
    );
    s.formulate_hypothesis("bug-17", "off-by-one in header length check", t)
        .unwrap();
    assert!(s
        .formulate_hypothesis("bug-17", "second hypothesis while one is open", t)
        .is_err());
    assert!(s
        .conclude_hypothesis("bug-17", true, "skipped the experiment", t)
        .is_err());
    assert!(s.permit_mutation("bug-17").is_err());
    assert!(s
        .acquire_mutation_leases("bug-17", "fixer", &["wt/src/header.rs"], 60_000, t)
        .is_err());

    s.record_repro_run("bug-17", "cargo test header_len", 0, b"test passed", t + 1)
        .unwrap();
    s.conclude_hypothesis(
        "bug-17",
        false,
        "repro passes: the length check is fine",
        t + 2,
    )
    .unwrap();
    assert_eq!(
        s.debug_state("bug-17").unwrap(),
        Some(DebugState::HypothesisRefuted)
    );
    assert!(
        s.permit_mutation("bug-17").is_err(),
        "refuted hypothesis grants nothing"
    );

    let hyp = "parser drops the last byte when the payload ends on a page boundary";
    s.formulate_hypothesis("bug-17", hyp, t + 3).unwrap();
    let out = b"thread 'page_boundary' panicked: left 4095 right 4096";
    s.record_repro_run("bug-17", "cargo test page_boundary", 101, out, t + 4)
        .unwrap();
    assert_eq!(
        s.debug_state("bug-17").unwrap(),
        Some(DebugState::MinimalReproTestRun)
    );
    s.conclude_hypothesis("bug-17", true, "repro fails exactly at 4096 bytes", t + 5)
        .unwrap();
    let permit = s.permit_mutation("bug-17").unwrap();
    use sha2::{Digest, Sha256};
    assert_eq!(
        permit.hypothesis_sha256,
        hex::encode(Sha256::digest(hyp.as_bytes()))
    );
    assert_eq!(permit.repro_output_sha256, hex::encode(Sha256::digest(out)));
    assert_eq!(permit.attempts, 2);
    assert!(matches!(
        s.acquire_mutation_leases(
            "bug-17",
            "fixer",
            &["wt/src/header.rs::parse"],
            60_000,
            t + 6
        )
        .unwrap(),
        LeaseOutcome::Granted(_)
    ));
    // Bounds.
    assert!(s.formulate_hypothesis("bug-18", "", t).is_err());
    assert!(s
        .formulate_hypothesis("bug-18", &"x".repeat(MAX_DEBUG_TEXT + 1), t)
        .is_err());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
