// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_profiles.rs
// @security NIST SP 800-53 SC-5 / CP-10 / SI-4 / AU-10 / SC-4, CWE-20 / CWE-345 / CWE-400
// Purpose: FM-V contract tests for the fourth mode Domain IX / X extended profile rows that were
//          still open on 2026-12-08: the four older profiles (binary frames, pre-execution
//          gate, lineage binding, canary) for the six bases added that day, and the six newer
//          profiles (SLA, savepoint rollback, telemetry to desktop / CLI, tenant isolation,
//          power-budget scaling, cross-slice divergence) for all sixteen bases. Each test runs
//          the real base primitive (fixture in fm_ix_x_common) and checks the quality against
//          an independent reference (re-derivation, torn-write simulation, the live HTTP
//          telemetry routes, AES-GCM sealing, the documented power policy, closed-form
//          divergence).
// Dependencies: the crate under test, tokio / reqwest / axum (dev-dependencies).
// =============================================================================

mod fm_ix_x_common;

use fm_ix_x_common::*;
use nexus_runtime::fourth_mode_profile_qualities::*;
use nexus_runtime::fourth_mode_profiles::*;
use nexus_runtime::fourth_mode_typed_output::NxSigner;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------- heap meter
// Counts live heap bytes per thread so a test can measure an operation's peak heap use.
struct Meter;
thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = LIVE.try_with(|c| {
            let v = c.get() + l.size() as isize;
            c.set(v);
            let _ = PEAK.try_with(|p| {
                if v > p.get() {
                    p.set(v)
                }
            });
        });
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let _ = LIVE.try_with(|c| c.set(c.get() - l.size() as isize));
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static GLOBAL: Meter = Meter;

fn meter_reset() {
    LIVE.with(|c| c.set(0));
    PEAK.with(|p| p.set(0));
}
fn meter_peak() -> usize {
    PEAK.with(|p| p.get().max(0) as usize)
}

fn kinds(evs: &[TypedEvent]) -> Vec<&'static str> {
    evs.iter().map(|e| e.kind_name()).collect()
}

/// CAP-1401 CAP-1405 CAP-1407 CAP-1478 CAP-1479 CAP-1482: binary frames for the interrupt engine, type-checker co-loop, contrastive step, abstention, EC-05 and unlearning events: 64-byte-aligned CBOR frames with zero-copy views that round-trip exactly and refuse every bit flip, truncation and extension.
#[test]
fn profile_new_bases_binary_frames() {
    let evs = honest_new();
    assert_eq!(
        kinds(&evs),
        [
            "interrupt",
            "type_trap",
            "contrastive",
            "abstain",
            "ec05",
            "unlearn"
        ]
    );
    for ev in &evs {
        let f = encode_frame(ev).unwrap();
        assert_eq!(f.len() % FRAME_ALIGN, 0);
        let v = view_frame(&f).unwrap();
        assert_eq!(v.payload[0] >> 5, 5, "payload is a CBOR map");
        let (base, p) = (f.as_ptr() as usize, v.payload.as_ptr() as usize);
        assert!(
            p >= base + 64 && p + v.payload.len() <= base + f.len(),
            "zero-copy view"
        );
        assert_eq!(&decode_frame(&f).unwrap(), ev);
        for bit in 0..f.len() * 8 {
            let mut g = f.clone();
            g[bit / 8] ^= 1 << (bit % 8);
            if let Ok(d) = decode_frame(&g) {
                assert_eq!(
                    &d,
                    ev,
                    "bit {bit} changed a {} event undetected",
                    ev.kind_name()
                );
            }
        }
        assert!(decode_frame(&f[..f.len() - 1]).is_err());
        let mut longer = f.clone();
        longer.push(0);
        assert!(decode_frame(&longer).is_err());
    }
}

/// CAP-1409 CAP-1413 CAP-1415 CAP-1486 CAP-1487 CAP-1490: the deterministic pre-execution gate re-derives the six new bases (re-evaluates the interrupt, re-runs the type checker, recomputes the contrastive argmax, re-runs the epistemic head, re-applies the EC-05 rule, recomputes unlearning) and commits honest events while refusing every forged one without touching the log.
#[test]
fn profile_new_bases_pre_execution_gate() {
    let arts = artifacts();
    let mut g = PreExecGate::default();
    for ev in honest_new() {
        g.submit(ev, &arts).unwrap();
    }
    assert_eq!(g.committed.len(), 6);
    let before = g.committed.clone();
    for ev in forged_new() {
        let k = ev.kind_name();
        assert!(g.submit(ev, &arts).is_err(), "forged {k} accepted");
    }
    assert_eq!(g.committed, before, "refusals must not change the log");
    assert_eq!(g.refused, 6);
    // EC-05 rule cases (mirror of nexus-proxy Verifier::verify_task_update).
    let known = vec!["a1".to_string()];
    assert!(ec05_accepts("completed", Some("a1"), &known));
    assert!(!ec05_accepts("completed", Some(" "), &known));
    assert!(!ec05_accepts("completed", None, &known));
    assert!(!ec05_accepts("completed", Some("zz"), &known));
    assert!(ec05_accepts("in_progress", None, &known));
}

/// CAP-1417 CAP-1421 CAP-1423 CAP-1494 CAP-1495 CAP-1498: lineage binding for the six new bases: the SHA-256 lineage digest with an ECDSA P-256 signature verifies only for the same inputs, slices, event and key, and fails for the forged event, another key, a changed slice list or a moved input byte.
#[test]
fn profile_new_bases_lineage_binding() {
    let signer = NxSigner::generate().unwrap();
    let other = NxSigner::generate().unwrap();
    let key = signer.public_key_hex();
    let inputs: [&[u8]; 2] = [b"prompt: check the store", b"context: src/store.rs"];
    let slices = [3u32, 17, 42];
    for (ev, bad) in honest_new().iter().zip(forged_new().iter()) {
        let l = bind_lineage(&inputs, &slices, ev, Some(&signer)).unwrap();
        assert!(verify_lineage(&l, &inputs, &slices, ev, Some(&key)));
        assert!(!verify_lineage(
            &l,
            &inputs,
            &slices,
            ev,
            Some(&other.public_key_hex())
        ));
        assert!(!verify_lineage(&l, &inputs, &slices, bad, Some(&key)));
        assert!(!verify_lineage(&l, &inputs, &[3, 17], ev, Some(&key)));
        assert!(!verify_lineage(
            &l,
            &[b"prompt: check the stor", b"econtext: src/store.rs"],
            &slices,
            ev,
            Some(&key)
        ));
    }
}

/// CAP-1457 CAP-1461 CAP-1463 CAP-1534 CAP-1535 CAP-1538: canary regression guard for the six new bases: each primitive is wrapped in a canary guard with held-out probes; a regressed candidate is never promoted (the active version keeps serving), and a faithful candidate is promoted.
#[test]
fn profile_new_bases_canary() {
    use nexus_runtime::fourth_mode::eval_deterministic_compute_trap;
    use nexus_runtime::fourth_mode_audit_slices::{argmax, contrastive_scores, ContrastConfig};
    // Interrupt engine
    let probes: Vec<(String, f64)> = ["1+2", "2*21", "7%4", "(1+2)*3"]
        .iter()
        .map(|e| (e.to_string(), eval_deterministic_compute_trap(e).unwrap()))
        .collect();
    let mut g = CanaryGuard::new(
        "v1",
        Box::new(|e: &String| eval_deterministic_compute_trap(e).unwrap()),
        probes,
    )
    .unwrap();
    assert!(
        !g.try_promote(
            "bad",
            Box::new(|e: &String| eval_deterministic_compute_trap(e).unwrap() + 1e-9)
        )
        .promoted
    );
    assert_eq!(g.call(&"2*21".to_string()), 42.0);
    assert!(
        g.try_promote(
            "v2",
            Box::new(|e: &String| eval_deterministic_compute_trap(e).unwrap())
        )
        .promoted
    );
    // Type checker
    let twin = vec![("src/store.rs".to_string(), TWIN_FILE.to_string())];
    let t2 = twin.clone();
    let probes = vec![
        (
            GENERATED.to_string(),
            type_traps_for(&twin, GENERATED).unwrap(),
        ),
        (
            "fn f() {\n let s = Store::new();\n let x = s.artifact_exists(1);\n}\n".to_string(),
            vec![],
        ),
    ];
    let mut g = CanaryGuard::new(
        "v1",
        Box::new(move |c: &String| type_traps_for(&t2, c).unwrap()),
        probes,
    )
    .unwrap();
    assert!(
        !g.try_promote("silent", Box::new(|_c: &String| vec![]))
            .promoted
    );
    // Contrastive step
    let cfg = ContrastConfig {
        alpha: 0.5,
        beta: 0.5,
    };
    let pick = move |(e, a): &(Vec<f32>, Vec<f32>)| {
        argmax(&contrastive_scores(e, a, cfg).unwrap()).unwrap()
    };
    let probes = vec![
        ((vec![2.0, 1.9, 0.0], vec![3.0, 0.5, 0.0]), 1usize),
        ((vec![0.0, 5.0, 0.0], vec![0.0, 5.0, 0.0]), 1),
    ];
    let mut g = CanaryGuard::new("v1", Box::new(pick), probes).unwrap();
    assert!(
        !g.try_promote(
            "greedy",
            Box::new(|(e, _): &(Vec<f32>, Vec<f32>)| argmax(e).unwrap())
        )
        .promoted
    );
    // Abstention, EC-05, unlearning: candidate flips one decision.
    let ab = |h: &Vec<f32>| {
        nexus_runtime::fourth_mode::TypedOutputPorts::evaluate_step(
            h,
            "x",
            None,
            Default::default(),
            None,
            0.1,
        )
        .unwrap()
        .h_epistemic
        .should_abstain_and_ask
    };
    let probes = vec![
        (vec![5.0, -5.0, 5.0, -5.0], ab(&vec![5.0, -5.0, 5.0, -5.0])),
        (vec![0.5; 4], ab(&vec![0.5; 4])),
    ];
    let mut g = CanaryGuard::new("v1", Box::new(ab), probes).unwrap();
    assert!(
        !g.try_promote("never", Box::new(|_h: &Vec<f32>| false))
            .promoted
    );
    let known = vec!["a1".to_string()];
    let k2 = known.clone();
    let probes = vec![
        (("completed".to_string(), Some("a1".to_string())), true),
        (("completed".to_string(), None), false),
    ];
    let mut g = CanaryGuard::new(
        "v1",
        Box::new(move |(s, p): &(String, Option<String>)| ec05_accepts(s, p.as_deref(), &k2)),
        probes,
    )
    .unwrap();
    assert!(
        !g.try_promote("lax", Box::new(|_: &(String, Option<String>)| true))
            .promoted
    );
    let unl = |(rows, rev): &(Vec<(String, String)>, String)| {
        rows.iter()
            .filter(|r| &r.1 != rev)
            .map(|r| r.0.clone())
            .collect::<Vec<_>>()
    };
    let probes = vec![(
        (
            vec![
                ("r1".to_string(), "L1".to_string()),
                ("r2".to_string(), "L2".to_string()),
            ],
            "L1".to_string(),
        ),
        vec!["r2".to_string()],
    )];
    let mut g = CanaryGuard::new("v1", Box::new(unl), probes).unwrap();
    assert!(
        !g.try_promote(
            "noop",
            Box::new(|(rows, _): &(Vec<(String, String)>, String)| rows
                .iter()
                .map(|r| r.0.clone())
                .collect())
        )
        .promoted
    );
    assert_eq!(g.active_name, "v1");
}

/// CAP-1424 CAP-1425 CAP-1426 CAP-1427 CAP-1428 CAP-1429 CAP-1430 CAP-1431 CAP-1501 CAP-1502 CAP-1503 CAP-1504 CAP-1505 CAP-1506 CAP-1507 CAP-1508: bounded memory and worst-case latency SLA for all sixteen bases: each primitive runs under a per-request contract, oversized input is refused before it runs, a stalled run is answered with a latency breach at the deadline, an oversized result is a breach, and the measured peak heap of every primitive stays inside its budget.
#[test]
fn profile_sla_all_bases() {
    let signer = Arc::new(NxSigner::generate().unwrap());
    let n = honest16(&signer).len();
    assert_eq!(
        n, 17,
        "11 older events (two for the SAT/regex base) + 6 new"
    );
    let c = SlaContract {
        max_input_bytes: 64 * 1024,
        max_output_bytes: 64 * 1024,
        max_latency: Duration::from_secs(5),
    };
    for i in 0..n {
        let s = Arc::clone(&signer);
        let out = run_under_sla(&c, 1024, move || {
            meter_reset();
            // Run the primitive (the fixture builds each event by running it).
            let ev = honest16(&s).swap_remove(i);
            let peak = meter_peak();
            assert!(
                peak < 4 << 20,
                "event {i}: peak heap {peak} B over the 4 MiB budget"
            );
            Ok(ev)
        });
        match out {
            SlaOutcome::Ok {
                event,
                latency_us,
                frame_bytes,
            } => {
                assert!(
                    verify_event(&event, &artifacts()).is_ok(),
                    "{}",
                    event.kind_name()
                );
                assert!(frame_bytes <= c.max_output_bytes);
                assert!(latency_us < 5_000_000);
            }
            other => panic!("event {i}: {other:?}"),
        }
        // Oversized input: refused, never run.
        let ran = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&ran);
        let s = Arc::clone(&signer);
        let out = run_under_sla(&c, c.max_input_bytes + 1, move || {
            r2.store(true, Ordering::SeqCst);
            Ok(honest16(&s).swap_remove(i))
        });
        assert!(matches!(out, SlaOutcome::Refused { .. }));
        assert!(
            !ran.load(Ordering::SeqCst),
            "operation ran despite the refusal"
        );
        // Output over the contract.
        let tight = SlaContract {
            max_output_bytes: 63,
            ..c
        };
        let s = Arc::clone(&signer);
        assert!(
            matches!(run_under_sla(&tight, 10, move || Ok(honest16(&s).swap_remove(i))), SlaOutcome::Breach { ref kind, .. } if kind == "output")
        );
        // Stalled: the caller is answered at the deadline.
        let fast = SlaContract {
            max_latency: Duration::from_millis(50),
            ..c
        };
        let s = Arc::clone(&signer);
        let t = Instant::now();
        let out = run_under_sla(&fast, 10, move || {
            std::thread::sleep(Duration::from_millis(400));
            Ok(honest16(&s).swap_remove(i))
        });
        let waited = t.elapsed();
        assert!(
            matches!(out, SlaOutcome::Breach { ref kind, .. } if kind == "latency"),
            "{out:?}"
        );
        assert!(
            waited < Duration::from_millis(300),
            "caller waited {waited:?} past a 50 ms deadline"
        );
    }
}

/// CAP-1432 CAP-1433 CAP-1434 CAP-1435 CAP-1436 CAP-1437 CAP-1438 CAP-1439 CAP-1509 CAP-1510 CAP-1511 CAP-1512 CAP-1513 CAP-1514 CAP-1515 CAP-1516: transactional rollback and crash-recovery savepoints for all sixteen bases: events are journaled as checksummed frames with fsync'd savepoints; a crash at ANY byte after a savepoint (torn write) or a corrupted record recovers exactly the events up to the last intact savepoint, and an explicit rollback returns to an earlier savepoint.
#[test]
fn profile_rollback_savepoints_all_bases() {
    let signer = NxSigner::generate().unwrap();
    let evs = honest16(&signer);
    let dir = std::env::temp_dir().join(format!("fm_ixx_journal_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.nxj");
    let (mut j, rec) = EventJournal::open(&path).unwrap();
    assert!(rec.events.is_empty());
    let half = evs.len() / 2;
    for e in &evs[..half] {
        j.append(e).unwrap();
    }
    let sp0 = j.savepoint().unwrap();
    let after_sp0 = std::fs::metadata(&path).unwrap().len();
    for e in &evs[half..] {
        j.append(e).unwrap();
    }
    let sp1 = j.savepoint().unwrap();
    drop(j);
    let full = std::fs::read(&path).unwrap();
    // Crash anywhere between the two savepoints: every truncation point recovers the first half.
    let step = ((full.len() as u64 - after_sp0) / 97).max(1);
    let mut cut = after_sp0;
    while cut < full.len() as u64 {
        std::fs::write(&path, &full[..cut as usize]).unwrap();
        let r = EventJournal::recover(&path).unwrap();
        assert_eq!(r.events, evs[..half], "torn at byte {cut}");
        assert_eq!(r.savepoint, Some(sp0));
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            after_sp0,
            "tail cut off"
        );
        cut += step;
    }
    // Intact file: everything, at the second savepoint.
    std::fs::write(&path, &full).unwrap();
    let r = EventJournal::recover(&path).unwrap();
    assert_eq!(r.events, evs);
    assert_eq!(r.savepoint, Some(sp1));
    // A flipped byte inside the second half: back to the first savepoint, never a wrong event.
    let mut bad = full.clone();
    bad[(after_sp0 as usize + full.len()) / 2] ^= 0x40;
    std::fs::write(&path, &bad).unwrap();
    assert_eq!(EventJournal::recover(&path).unwrap().events, evs[..half]);
    // Explicit rollback, then new work continues from there.
    std::fs::write(&path, &full).unwrap();
    let (mut j, _) = EventJournal::open(&path).unwrap();
    j.rollback_to(sp0).unwrap();
    j.append(&evs[0]).unwrap();
    j.savepoint().unwrap();
    drop(j);
    let mut want = evs[..half].to_vec();
    want.push(evs[0].clone());
    assert_eq!(EventJournal::recover(&path).unwrap().events, want);
    assert!(EventJournal::open(&path)
        .unwrap()
        .0
        .rollback_to(99)
        .is_err());
    #[cfg(unix)]
    {
        let link = dir.join("link.nxj");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            EventJournal::recover(&link).is_err(),
            "symlinked journal refused"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// CAP-1440 CAP-1441 CAP-1442 CAP-1443 CAP-1444 CAP-1445 CAP-1446 CAP-1447 CAP-1517 CAP-1518 CAP-1519 CAP-1520 CAP-1521 CAP-1522 CAP-1523 CAP-1524: real-time desktop and CLI telemetry for all sixteen bases: every event committed by the pre-execution gate is published on the shared telemetry bus and is read back over HTTP by the desktop Live telemetry panel route (GET /v1/nexus/telemetry/recent, management token), streamed over SSE, and printed by the CLI tail.
#[test]
fn profile_telemetry_desktop_and_cli_all_bases() {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use nexus_runtime::telemetry_tail::{tail, TailOptions};
    const TOKEN: &str = "fm-ixx-tel";
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!("fm_ixx_tel_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some(TOKEN.into());
        let app = build_router(Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = nexus_tls::http_client();
        let recent = format!("{base}/v1/nexus/telemetry/recent");
        assert_eq!(
            client
                .get(&recent)
                .query(&[("topics", TELEMETRY_TOPIC)])
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        let page: serde_json::Value = client
            .get(&recent)
            .query(&[("topics", TELEMETRY_TOPIC)])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let after = page["last_seq"].as_u64().unwrap_or(0);
        // SSE subscriber first, then commit all sixteen bases through the gate.
        let mut sse = client
            .get(format!("{base}/v1/nexus/telemetry/stream"))
            .query(&[("topics", TELEMETRY_TOPIC)])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(sse.status().as_u16(), 200);
        tokio::time::sleep(Duration::from_millis(100)).await;
        tokio::task::spawn_blocking(|| {
            let signer = NxSigner::generate().unwrap();
            let mut g = PreExecGate::default();
            for ev in honest16(&signer) {
                g.submit(ev, &artifacts()).unwrap();
            }
            // A refused event is not published.
            let other = NxSigner::generate().unwrap();
            for ev in forged16(&signer, &other) {
                assert!(g.submit(ev, &artifacts()).is_err());
            }
        })
        .await
        .unwrap();
        let page: serde_json::Value = client
            .get(&recent)
            .query(&[("topics", TELEMETRY_TOPIC), ("after", &after.to_string())])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let evs = page["events"].as_array().unwrap();
        let ids: std::collections::BTreeSet<&str> = evs
            .iter()
            .filter(|e| e["seq"].as_u64().unwrap() > after)
            .map(|e| e["id"].as_str().unwrap())
            .collect();
        for k in [
            "head",
            "math",
            "sat",
            "regex",
            "copy_span",
            "proof",
            "uncertainty",
            "contradicts",
            "firewall",
            "bisect",
            "supply_guard",
            "interrupt",
            "type_trap",
            "contrastive",
            "abstain",
            "ec05",
            "unlearn",
        ] {
            assert!(
                ids.contains(k),
                "{k} missing from the desktop telemetry feed: {ids:?}"
            );
        }
        assert!(evs.iter().all(|e| e["topic"] == TELEMETRY_TOPIC));
        // SSE stream delivered at least one of them.
        let mut buf = String::new();
        let got = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let chunk = sse.chunk().await.unwrap().expect("stream ended");
                buf.push_str(&String::from_utf8_lossy(&chunk));
                if buf.contains("event: telemetry") && buf.contains(TELEMETRY_TOPIC) {
                    return true;
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(got, "no SSE telemetry frame");
        // CLI tail prints them.
        let opts = TailOptions {
            url: base.clone(),
            topics: TELEMETRY_TOPIC.into(),
            interval_ms: 100,
            polls: Some(1),
            stats: false,
        };
        let mut out = Vec::new();
        let n = tail(&opts, Some(TOKEN), &mut out).await.unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            n >= 17 && text.contains("fourth_mode_ix_x type_trap"),
            "{text}"
        );
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// CAP-1448 CAP-1449 CAP-1450 CAP-1451 CAP-1452 CAP-1453 CAP-1454 CAP-1455 CAP-1525 CAP-1526 CAP-1527 CAP-1528 CAP-1529 CAP-1530 CAP-1531 CAP-1532: multi-tenant namespace and key isolation for all sixteen bases: each tenant's typed-event log is sealed with AES-256-GCM under its own derived key in an HMAC-namespaced slot; another tenant or workspace reads nothing, a blob moved across tenants or altered does not open, and the root key file is 0600.
#[test]
fn profile_tenant_isolation_all_bases() {
    use nexus_runtime::tenancy::*;
    let dir = std::env::temp_dir().join(format!("fm_ixx_tenant_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let kp = dir.join("tenancy.key");
    let root = RootKey::load_or_create(&kp).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&kp).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let a = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1").unwrap());
    let b = ScopeKeys::derive(&root, &TenantScope::new("globex", "ws-1").unwrap());
    let c = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-2").unwrap());
    let signer = NxSigner::generate().unwrap();
    let evs = honest16(&signer);
    let mut log = TenantEventLog::new();
    for (i, e) in evs.iter().enumerate() {
        log.append(&a, e).unwrap();
        if i % 2 == 0 {
            log.append(&b, e).unwrap();
        }
    }
    assert_eq!(log.read(&a).unwrap(), evs);
    assert_eq!(log.read(&b).unwrap().len(), evs.len().div_ceil(2));
    assert!(
        log.read(&c).unwrap().is_empty(),
        "another workspace sees nothing"
    );
    let (na, nb) = (
        a.namespaced("fourth_mode_ix_x/events").unwrap(),
        b.namespaced("fourth_mode_ix_x/events").unwrap(),
    );
    assert_ne!(na, nb);
    let blob = log.vault().raw(&na).unwrap().to_vec();
    assert!(b.open(&blob).is_err(), "A's log does not open under B");
    let mut flipped = blob.clone();
    flipped[blob.len() / 2] ^= 1;
    assert!(a.open(&flipped).is_err());
    // Reloaded root key derives the same slot.
    let again = ScopeKeys::derive(&RootKey::load_or_create(&kp).unwrap(), a.scope());
    assert_eq!(again.namespaced("fourth_mode_ix_x/events").unwrap(), na);
    let _ = std::fs::remove_dir_all(&dir);
}

fn fake_root(
    tag: &str,
    avail_kb: u64,
    temp_mc: i64,
    battery: Option<(&str, u8)>,
) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("fm_ixx_power_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("proc")).unwrap();
    std::fs::write(
        root.join("proc/meminfo"),
        format!("MemTotal: 16000000 kB\nMemAvailable: {avail_kb} kB\n"),
    )
    .unwrap();
    let z = root.join("sys/class/thermal/thermal_zone0");
    std::fs::create_dir_all(&z).unwrap();
    std::fs::write(z.join("temp"), temp_mc.to_string()).unwrap();
    std::fs::write(z.join("trip_point_0_type"), "passive").unwrap();
    std::fs::write(z.join("trip_point_0_temp"), "85000").unwrap();
    if let Some((status, pct)) = battery {
        let b = root.join("sys/class/power_supply/BAT0");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("type"), "Battery").unwrap();
        std::fs::write(b.join("status"), status).unwrap();
        std::fs::write(b.join("capacity"), pct.to_string()).unwrap();
    }
    root
}

/// CAP-1464 CAP-1465 CAP-1466 CAP-1467 CAP-1468 CAP-1469 CAP-1470 CAP-1471 CAP-1541 CAP-1542 CAP-1543 CAP-1544 CAP-1545 CAP-1546 CAP-1547 CAP-1548: adaptive hardware proprioception and power-budget scaling for all sixteen bases: a batch of base operations runs at exactly the width the shared power policy allows on ample, low-RAM, warm, hot, discharging and charging machines (fake sysfs trees), in waves no wider than the allowed concurrency, and every event produced verifies.
#[test]
fn profile_power_scaled_batches_all_bases() {
    use nexus_runtime::power_budget::*;
    let cases = [
        ("ok", 12_000_000u64, 50_000i64, None, 1.0f32),
        ("ram", 1_000_000, 50_000, None, 0.25),
        ("warm", 12_000_000, 81_000, None, 0.5),
        ("hot", 12_000_000, 86_000, None, 0.25),
        ("batt", 12_000_000, 50_000, Some(("Discharging", 15u8)), 0.5),
        ("ac", 12_000_000, 50_000, Some(("Charging", 5u8)), 1.0),
    ];
    let signer = Arc::new(NxSigner::generate().unwrap());
    for (tag, avail, temp, bat, want) in cases {
        let root = fake_root(tag, avail, temp, bat);
        let s = scale(&read_headroom_from(&root), 8);
        assert_eq!(s.width_factor, want, "{tag}: {:?}", s.reasons);
        let requested = honest16(&signer).len();
        let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ops: Vec<Box<dyn FnOnce() -> nexus_runtime::Result<TypedEvent> + Send>> = (0
            ..requested)
            .map(|i| {
                let (sg, r, m) = (
                    Arc::clone(&signer),
                    Arc::clone(&running),
                    Arc::clone(&max_seen),
                );
                Box::new(move || {
                    let now = r.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    let ev = honest16(&sg).swap_remove(i);
                    r.fetch_sub(1, Ordering::SeqCst);
                    Ok(ev)
                }) as Box<dyn FnOnce() -> nexus_runtime::Result<TypedEvent> + Send>
            })
            .collect();
        let out = run_power_scaled(&s, ops).unwrap();
        let expect = ((requested as f32 * want) as usize).clamp(1, requested);
        assert_eq!(out.len(), expect, "{tag}");
        assert!(
            max_seen.load(Ordering::SeqCst) <= s.max_concurrency,
            "{tag}: wave wider than allowed"
        );
        for e in &out {
            assert!(verify_event(e, &artifacts()).is_ok());
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

fn entropy(counts: &[usize]) -> f64 {
    let n: usize = counts.iter().sum();
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.ln()
        })
        .sum()
}

/// CAP-1472 CAP-1473 CAP-1474 CAP-1475 CAP-1476 CAP-1549 CAP-1550 CAP-1551 CAP-1552 CAP-1553: cross-slice epistemic divergence for the 6-port head, interrupt engine, math trap, SAT trap, COPY_SPAN, uncertainty split, abstention, EC-05, CONTRADICTS and firewall: agreeing slices score zero, disagreeing slices score the closed-form value (between-slice variance for numeric outputs, vote entropy = mutual information for discrete claims), and mixed kinds are refused.
#[test]
fn profile_divergence_ten_bases() {
    let signer = NxSigner::generate().unwrap();
    let other = NxSigner::generate().unwrap();
    let h = honest16(&signer);
    let f = forged16(&signer, &other);
    let pick =
        |name: &str, v: &[TypedEvent]| v.iter().find(|e| e.kind_name() == name).unwrap().clone();
    for name in [
        "head",
        "interrupt",
        "math",
        "sat",
        "copy_span",
        "uncertainty",
        "abstain",
        "ec05",
        "contradicts",
        "firewall",
    ] {
        let good = pick(name, &h);
        let bad = pick(name, &f);
        // 5 agreeing slices: no epistemic disagreement.
        let same = vec![good.clone(); 5];
        let d = event_divergence(&same).unwrap();
        assert!(
            d.epistemic.abs() < 1e-12 && d.agreement == 1.0,
            "{name}: {d:?}"
        );
        // 3 vs 2 split.
        let mixed = vec![
            good.clone(),
            good.clone(),
            good.clone(),
            bad.clone(),
            bad.clone(),
        ];
        let d = event_divergence(&mixed).unwrap();
        assert!((d.agreement - 0.6).abs() < 1e-12, "{name}");
        match (event_vector(&good), event_vector(&bad)) {
            (Some(a), Some(b)) if a != b && a.len() == b.len() => {
                assert_eq!(d.method, "vector");
                let k = 5.0;
                let mut epi = 0f64;
                for j in 0..a.len() {
                    let xs = [a[j], a[j], a[j], b[j], b[j]].map(|x| x as f64);
                    let m = xs.iter().sum::<f64>() / k;
                    epi += xs.iter().map(|x| (x - m).powi(2)).sum::<f64>() / k;
                }
                let want = epi / a.len() as f64;
                assert!(
                    (d.epistemic - want).abs() < 1e-9,
                    "{name}: {} vs {want}",
                    d.epistemic
                );
            }
            (Some(_), Some(_)) => {
                // forged variant changed only a non-vector field: vector divergence is zero
                assert_eq!(d.method, "vector");
            }
            _ => {
                assert_eq!(d.method, "votes", "{name}");
                let want = entropy(&[3, 2]);
                assert!(
                    (d.epistemic - want).abs() < 1e-6,
                    "{name}: {} vs {want}",
                    d.epistemic
                );
            }
        }
    }
    // The six-port head with different hidden states per slice: positive divergence.
    let hs: Vec<TypedEvent> = (0..4)
        .map(|i| match pick("head", &h) {
            TypedEvent::Head {
                ports,
                candidate_text,
                abstain_threshold,
                ..
            } => TypedEvent::Head {
                ports,
                hidden_state: vec![i as f32; 8],
                candidate_text,
                abstain_threshold,
            },
            _ => unreachable!(),
        })
        .collect();
    let d = event_divergence(&hs).unwrap();
    assert!(
        (d.epistemic - 1.25).abs() < 1e-9,
        "variance of 0,1,2,3 = 1.25: {d:?}"
    );
    assert!(
        event_divergence(&[h[0].clone(), h[1].clone()]).is_err(),
        "mixed kinds refused"
    );
    assert!(event_divergence(&[h[0].clone()]).is_err());
}
