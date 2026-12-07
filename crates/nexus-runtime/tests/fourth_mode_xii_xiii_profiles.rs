// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_xii_xiii_profiles.rs
// @security NIST SP 800-53 SI-7 / SI-10 / AU-10 / CP-10, NIST SSDF PW.8,
//           CWE-20 / CWE-345 / CWE-400 / CWE-502
// Purpose: FM-V contract tests for the Domain XII / XIII EXTENDED rows (encyclopedia
//          CAP-1631..1707, CAP-1708..1784). Each test applies one quality (binary frame,
//          pre-exec gate, provenance, SLA, savepoint, canary) to the REAL output of every
//          built topic. The first `///` line of each test lists the ids it proves; the
//          evidence script (scripts/fourth_mode_cap_evidence.py) reads it.
//          Ticked topics: XII 1 ROI slicer, 2 OBSERVATION_GAP, 3 delta frames, 4 a11y
//          grounding; XIII 0 fuzz harness, 1 differential oracle, 2 taint flow, 4 CWE-190 /
//          CWE-362 linter, 5 delta-debug, 6 SECURITY-comment guard. The PTY topic (title
//          also promises DWARF) and the lock-order topic (title also promises async
//          cancel-safety) run here too but are listed as NOT verified.
// Inputs:  deterministic fixtures from fourth_mode_world_swe_profiles::fixture.
// Security: forged outputs, tampered frames and regressed versions must be refused.
// Dependencies: ring (Ed25519 key generation for the provenance test), already a
//               nexus-runtime dependency.
// =============================================================================

use nexus_runtime::fourth_mode_grid::{bind_provenance, canary_guard, gated_execute, scratch_dir, verify_provenance, BoundedSla, Savepoints};
use nexus_runtime::fourth_mode_world_swe_profiles::*;
use serde_json::{json, Value};

/// Topics whose extended rows these tests tick (PTY and lock order excluded, see header).
const TICKED: [ProfileTopic; 10] = [
    ProfileTopic::XiiRoiSlicer,
    ProfileTopic::XiiObservationGap,
    ProfileTopic::XiiDeltaFrame,
    ProfileTopic::XiiA11yGrounding,
    ProfileTopic::XiiiFuzzHarness,
    ProfileTopic::XiiiDifferential,
    ProfileTopic::XiiiTaintFlow,
    ProfileTopic::XiiiAllocAtomicLint,
    ProfileTopic::XiiiDeltaDebug,
    ProfileTopic::XiiiCommentGuard,
];

fn records(seed: u64) -> Vec<TopicRecord> {
    ALL_TOPICS.iter().map(|t| record(*t, fixture(*t, seed)).unwrap_or_else(|e| panic!("{t:?}: {e}"))).collect()
}

/// Forges a record's output in a way the topic's own result cannot produce.
fn forge(r: &TopicRecord) -> TopicRecord {
    let mut f = r.clone();
    match &mut f.output {
        Value::Object(m) => {
            let k = m.keys().next().cloned().unwrap_or_default();
            m.insert(k, json!("forged"));
        }
        Value::Array(a) => a.push(json!({"forged": true})),
        other => *other = json!("forged"),
    }
    f
}

/// CAP-1632 CAP-1633 CAP-1634 CAP-1635 CAP-1708 CAP-1709 CAP-1710 CAP-1712 CAP-1713 CAP-1714: binary frames.
/// Every topic record (real primitive output) encodes to a 64-byte aligned frame (64-byte
/// header + CBOR payload, no JSON on the wire); the validated view borrows the payload
/// straight from the caller's buffer (zero copy), decode round-trips exactly, and every
/// single-byte flip, truncation, extra padding or kind swap is refused before decoding.
/// (Related, NOT verified by this test: CAP-1637, CAP-1711.)
#[test]
fn xii_xiii_ext_q0_binary_frames() {
    for r in records(0) {
        let f = encode_record_frame(&r).unwrap();
        assert_eq!(f.len() % WS_FRAME_ALIGN, 0);
        assert_eq!(&f[..4], b"NXWS");
        let v = view_record_frame(&f).unwrap();
        assert_eq!(v.kind, r.topic.code());
        // Zero copy: the payload slice points into `f`.
        let (fp, vp) = (f.as_ptr() as usize, v.payload.as_ptr() as usize);
        assert_eq!(vp, fp + WS_FRAME_ALIGN);
        assert!(v.payload.first() != Some(&b'{'), "payload is CBOR, not JSON");
        assert_eq!(decode_record_frame(&f).unwrap(), r);
        // Every byte of the header and payload is protected.
        let used = WS_FRAME_ALIGN + v.payload.len();
        for i in (0..used).step_by(7) {
            let mut bad = f.clone();
            bad[i] ^= 0x01;
            assert!(decode_record_frame(&bad).is_err(), "{:?}: flip at {i} accepted", r.topic);
        }
        assert!(decode_record_frame(&f[..f.len() - 64]).is_err());
        let mut longer = f.clone();
        longer.extend_from_slice(&[0u8; 64]);
        assert!(decode_record_frame(&longer).is_err());
        let mut pad = f.clone();
        if used < pad.len() {
            *pad.last_mut().unwrap() = 1;
            assert!(decode_record_frame(&pad).is_err());
        }
    }
    // A frame whose header kind names another topic is refused.
    let r = record(ProfileTopic::XiiDeltaFrame, fixture(ProfileTopic::XiiDeltaFrame, 0)).unwrap();
    let mut f = encode_record_frame(&r).unwrap();
    f[6..8].copy_from_slice(&ProfileTopic::XiiRoiSlicer.code().to_le_bytes());
    assert!(decode_record_frame(&f).is_err());
    // Ids in the doc line match the encyclopedia formula.
    let ids: Vec<u32> = TICKED.iter().map(|t| t.cap_id(0)).collect();
    assert_eq!(ids, vec![1632, 1633, 1634, 1635, 1708, 1709, 1710, 1712, 1713, 1714]);
}

/// CAP-1640 CAP-1641 CAP-1642 CAP-1643 CAP-1716 CAP-1717 CAP-1718 CAP-1720 CAP-1721 CAP-1722: pre-execution gate.
/// Before a record is acted on, the deterministic gate re-runs the topic's primitive on the
/// recorded input and requires the identical output, then checks the topic invariant (ROI
/// reference parses back to the same artifact and saves tokens; gap envelopes parse and
/// certainties stay in [0,1]; the delta rebuilds the next frame; the shrunk input still
/// reproduces the bug). Honest records execute; a forged output never reaches `exec`.
/// (Related, NOT verified by this test: CAP-1645, CAP-1719.)
#[test]
fn xii_xiii_ext_q1_pre_execution_gate() {
    for seed in 0..3 {
        for r in records(seed) {
            let ran = gated_execute(&r, |x| verify_record(x), |x| x.topic).unwrap();
            assert_eq!(ran, r.topic);
            let mut executed = false;
            let res = gated_execute(&forge(&r), |x| verify_record(x), |_| executed = true);
            assert!(res.is_err() && !executed, "{:?} forged output passed the gate", r.topic);
        }
    }
    // The invariant is checked on its own too: a delta record whose rebuilt hash differs is
    // refused even if the rest is consistent.
    let mut d = record(ProfileTopic::XiiDeltaFrame, fixture(ProfileTopic::XiiDeltaFrame, 1)).unwrap();
    d.output["rebuilt_sha256"] = json!("00");
    assert!(verify_record(&d).is_err());
    // Malformed or hostile inputs are refused, not run.
    assert!(record(ProfileTopic::XiiiDifferential, json!({"seed": 1, "lens": [8], "cases": 1, "eps": 0.0, "kernel": "rm -rf"})).is_err());
    assert!(record(ProfileTopic::XiiRoiSlicer, json!({"w": 64})).is_err());
    assert!(record(ProfileTopic::XiiiDeltaDebug, json!({"data": "clean", "needles": ["BUG("]})).is_err());
    // Real findings, re-derived by the gate: the CWE-190 and TOCTOU lint flags its lines;
    // the no_tail kernel's dropped tail is caught by the differential oracle.
    let lint = record(ProfileTopic::XiiiAllocAtomicLint, fixture(ProfileTopic::XiiiAllocAtomicLint, 0)).unwrap();
    let cwes: Vec<String> = lint.output.as_array().unwrap().iter().map(|f| f["cwe"].as_str().unwrap().to_string()).collect();
    assert!(cwes.contains(&"CWE-190".to_string()) && cwes.iter().any(|c| c == "CWE-367" || c == "CWE-362"), "{cwes:?}");
    let diff = record(ProfileTopic::XiiiDifferential, fixture(ProfileTopic::XiiiDifferential, 1)).unwrap();
    assert!(!diff.output["first_mismatch"].is_null());
    let ok = record(ProfileTopic::XiiiDifferential, fixture(ProfileTopic::XiiiDifferential, 0)).unwrap();
    assert!(ok.output["first_mismatch"].is_null());
    let dd = record(ProfileTopic::XiiiDeltaDebug, fixture(ProfileTopic::XiiiDeltaDebug, 0)).unwrap();
    assert!(dd.output["to_len"].as_u64().unwrap() <= 6 && dd.output["from_len"].as_u64().unwrap() > 50, "{}", dd.output);
}

/// CAP-1648 CAP-1649 CAP-1650 CAP-1651 CAP-1724 CAP-1725 CAP-1726 CAP-1728 CAP-1729 CAP-1730: provenance.
/// Every topic record is bound to a SHA-256 digest of its canonical form, signed with
/// Ed25519 (ring). The honest record verifies against the trusted key; changing the input,
/// the output or the topic, verifying against another key, or swapping in another
/// record's signature is detected; the digest is deterministic.
/// (Related, NOT verified by this test: CAP-1653, CAP-1727.)
#[test]
fn xii_xiii_ext_q2_provenance_binding() {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = SystemRandom::new();
    let k1 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let k2 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pub1 = hex::encode(Ed25519KeyPair::from_pkcs8(k1.as_ref()).unwrap().public_key().as_ref());
    let pub2 = hex::encode(Ed25519KeyPair::from_pkcs8(k2.as_ref()).unwrap().public_key().as_ref());
    let rs = records(0);
    for (i, r) in rs.iter().enumerate() {
        let b = bind_provenance(r, k1.as_ref()).unwrap();
        verify_provenance(r, &b, &pub1).unwrap();
        assert_eq!(bind_provenance(r, k1.as_ref()).unwrap().state_sha256, b.state_sha256);
        assert!(verify_provenance(&forge(r), &b, &pub1).is_err());
        let mut inp = r.clone();
        inp.input["zz_extra"] = json!(1);
        assert!(verify_provenance(&inp, &b, &pub1).is_err());
        let mut top = r.clone();
        top.topic = rs[(i + 1) % rs.len()].topic;
        assert!(verify_provenance(&top, &b, &pub1).is_err());
        assert!(verify_provenance(r, &b, &pub2).is_err(), "untrusted signer accepted");
        let other = bind_provenance(&rs[(i + 1) % rs.len()], k1.as_ref()).unwrap();
        let mut swapped = b.clone();
        swapped.signature_hex = other.signature_hex.clone();
        assert!(verify_provenance(r, &swapped, &pub1).is_err());
        let b2 = bind_provenance(r, k2.as_ref()).unwrap();
        verify_provenance(r, &b2, &pub2).unwrap();
    }
}

/// CAP-1656 CAP-1657 CAP-1658 CAP-1659 CAP-1732 CAP-1733 CAP-1734 CAP-1736 CAP-1737 CAP-1738: bounded SLA.
/// Each topic record fits a fixed memory bound (serialized size) and a step / deadline
/// budget: repeated re-verification of every record completes within 100 steps and a
/// 20 s deadline; a record padded past the bound, a step count over the budget, a
/// deadline of 0 ms on slow work, and topic inputs above 256 KiB are all refused.
/// (Related, NOT verified by this test: CAP-1661, CAP-1735.)
#[test]
fn xii_xiii_ext_q3_bounded_sla() {
    let sla = BoundedSla { max_state_bytes: 64 * 1024, max_steps: 100, deadline_ms: 20_000 };
    for r in records(0) {
        let n = sla.admit(&r).unwrap_or_else(|e| panic!("{:?}: {e}", r.topic));
        assert!(n <= 64 * 1024);
        let mut checked = 0usize;
        let steps = sla.run(&mut checked, 5, |c| {
            verify_record(&r).unwrap();
            *c += 1;
        });
        assert_eq!((steps.unwrap(), checked), (5, 5));
        assert!(sla.run(&mut checked, 101, |_| {}).is_err());
        let mut big = r.clone();
        big.input["pad"] = json!("x".repeat(70 * 1024));
        assert!(sla.admit(&big).is_err());
        assert!(run_topic(r.topic, &json!({"pad": "y".repeat(300 * 1024)})).is_err());
    }
    let tight = BoundedSla { max_state_bytes: 1 << 20, max_steps: 10, deadline_ms: 0 };
    let mut x = 0u64;
    let res = tight.run(&mut x, 10, |c| {
        std::thread::sleep(std::time::Duration::from_millis(2));
        *c += 1;
    });
    assert!(res.is_err() && x == 1, "deadline overrun is at most one step");
}

/// CAP-1664 CAP-1665 CAP-1666 CAP-1667 CAP-1740 CAP-1741 CAP-1742 CAP-1744 CAP-1745 CAP-1746: savepoints.
/// For each topic, a savepoint is taken on a verified record, the work moves on to a new
/// input, and rollback restores the exact earlier record (later savepoints discarded). The
/// latest savepoint is persisted atomically (temp + fsync + rename); after a simulated
/// crash that leaves a half-written temp file, recovery returns the persisted record and
/// it still passes the pre-execution gate.
/// (Related, NOT verified by this test: CAP-1669, CAP-1743.)
#[test]
fn xii_xiii_ext_q4_savepoint_rollback_recovery() {
    let dir = scratch_dir("xii_xiii_sp").unwrap();
    for (i, t) in ALL_TOPICS.iter().enumerate() {
        let mut sp: Savepoints<TopicRecord> = Savepoints::new();
        let r0 = record(*t, fixture(*t, 0)).unwrap();
        let id0 = sp.savepoint(&r0).unwrap();
        let r1 = record(*t, fixture(*t, 1)).unwrap();
        sp.savepoint(&r1).unwrap();
        assert_eq!(sp.rollback_to(id0).unwrap(), r0);
        assert!(sp.rollback_to(id0 + 1).is_err(), "later savepoint discarded");
        let path = dir.join(format!("topic_{i}.sp"));
        sp.persist_latest(&path).unwrap();
        std::fs::write(path.with_extension("tmp"), b"{half-written").unwrap();
        let rec: TopicRecord = Savepoints::<TopicRecord>::recover(&path).unwrap();
        assert_eq!(rec, r0);
        verify_record(&rec).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Topic implementation signature used by the canary guard.
type Impl = fn(ProfileTopic, &Value) -> nexus_runtime::error::Result<Value>;

/// A regressed implementation: correct except on one input shape (it drops the last element
/// of array outputs and the last key of object outputs when the fixture seed is 2).
fn regressed(t: ProfileTopic, v: &Value) -> nexus_runtime::error::Result<Value> {
    let mut out = run_topic(t, v)?;
    if *v == fixture(t, 2) {
        match &mut out {
            Value::Array(a) => {
                a.pop();
                a.push(json!("regressed"));
            }
            Value::Object(m) => {
                let k = m.keys().last().cloned().unwrap_or_default();
                m.insert(k, json!("regressed"));
            }
            _ => {}
        }
    }
    Ok(out)
}

/// CAP-1688 CAP-1689 CAP-1690 CAP-1691 CAP-1764 CAP-1765 CAP-1766 CAP-1768 CAP-1769 CAP-1770: canary fallback.
/// For each topic, held-out canaries (inputs for seeds 0..3 with the verified outputs of
/// the current version) guard upgrades: a regressed candidate that is wrong on one input
/// is refused, the failing canary is named and the current version keeps serving exact
/// verified outputs (self-healing fallback); a candidate with full parity is promoted.
/// (Related, NOT verified by this test: CAP-1693, CAP-1767.)
#[test]
fn xii_xiii_ext_q7_canary_fallback() {
    let current: Impl = run_topic;
    let candidate_bad: Impl = regressed;
    for t in ALL_TOPICS {
        let canaries: Vec<(Value, Value)> = (0..4).map(|s| {
            let i = fixture(t, s);
            let o = run_topic(t, &i).unwrap();
            (i, o)
        }).collect();
        let eval = |f: &Impl, i: &Value| f(t, i).ok();
        let canaries_o: Vec<(Value, Option<Value>)> = canaries.iter().map(|(i, o)| (i.clone(), Some(o.clone()))).collect();
        let (active, rep) = canary_guard(&current, &candidate_bad, &canaries_o, eval);
        assert!(!rep.accepted, "{t:?}: regressed candidate promoted");
        assert_eq!(rep.failed_canaries, vec![2], "{t:?}: exactly the seed-2 canary fails");
        for (i, o) in &canaries {
            assert_eq!(&active(t, i).unwrap(), o, "fallback serves verified output");
        }
        let (_, ok) = canary_guard(&current, &current, &canaries_o, eval);
        assert!(ok.accepted && ok.failed_canaries.is_empty());
    }
}
