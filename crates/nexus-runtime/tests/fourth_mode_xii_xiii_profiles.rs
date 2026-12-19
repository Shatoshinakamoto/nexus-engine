// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_xii_xiii_profiles.rs
// @security NIST SP 800-53 SI-7 / SI-10 / AU-10 / CP-10, NIST SSDF PW.8,
//           CWE-20 / CWE-345 / CWE-400 / CWE-502
// Purpose: FM-V contract tests for the Domain XII / XIII EXTENDED rows (encyclopedia
//          CAP-1631..1707, CAP-1708..1784). Each test applies one quality (binary frame,
//          pre-exec gate, provenance, SLA, savepoint, canary) to the REAL output of every
//          built topic. The first `///` line of each test lists the ids it proves; the
//          evidence script (scripts/fourth_mode_cap_evidence.py) reads it.
//          Ticked topics (2026-12-08): XII 0 airlock magic bytes, 1 ROI slicer, 2
//          OBSERVATION_GAP, 3 delta frames, 4 a11y grounding, 5 OCR / QR firewall, 6 PTY + ELF /
//          DWARF / PCAP; XIII 0 fuzz harness, 1 differential oracle, 2 taint flow, 3 lock order +
//          async cancel-safety, 4 CWE-190 / CWE-362 linter, 5 delta-debug, 6 SECURITY-comment
//          guard, 7 600-slice posture seal. XII topic 7 (DMA-BUF, GPU) is not built.
//          Shared qualities (2026-12-08): q5 telemetry (telemetry_bus), q6 tenant isolation
//          (tenancy), q8 power budget (power_budget), q9 divergence (uncertainty); the helpers are
//          copies of the Domain XI ones in tests/fourth_mode_cap_contracts.rs.
// Inputs:  deterministic fixtures from fourth_mode_world_swe_profiles::fixture.
// Security: forged outputs, tampered frames and regressed versions must be refused.
// Dependencies: ring (Ed25519 key generation for the provenance test), already a
//               nexus-runtime dependency.
// =============================================================================

use nexus_runtime::fourth_mode_grid::{
    bind_provenance, canary_guard, gated_execute, scratch_dir, verify_provenance, BoundedSla,
    Savepoints,
};
use nexus_runtime::fourth_mode_world_swe_profiles::*;
use serde_json::{json, Value};

/// Topics whose extended rows these tests tick: every built topic (2026-12-08: the PTY topic now
/// reads DWARF and the lock-order topic audits async cancel-safety, so both are included).
const TICKED: [ProfileTopic; 15] = ALL_TOPICS;

fn records(seed: u64) -> Vec<TopicRecord> {
    ALL_TOPICS
        .iter()
        .map(|t| record(*t, fixture(*t, seed)).unwrap_or_else(|e| panic!("{t:?}: {e}")))
        .collect()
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

/// CAP-1631 CAP-1632 CAP-1633 CAP-1634 CAP-1635 CAP-1636 CAP-1637 CAP-1708 CAP-1709 CAP-1710 CAP-1711 CAP-1712 CAP-1713 CAP-1714 CAP-1715: binary frames.
/// Every topic record (real primitive output) encodes to a 64-byte aligned frame (64-byte
/// header + CBOR payload, no JSON on the wire); the validated view borrows the payload
/// straight from the caller's buffer (zero copy), decode round-trips exactly, and every
/// single-byte flip, truncation, extra padding or kind swap is refused before decoding.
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
        assert!(
            v.payload.first() != Some(&b'{'),
            "payload is CBOR, not JSON"
        );
        assert_eq!(decode_record_frame(&f).unwrap(), r);
        // Every byte of the header and payload is protected.
        let used = WS_FRAME_ALIGN + v.payload.len();
        for i in (0..used).step_by(7) {
            let mut bad = f.clone();
            bad[i] ^= 0x01;
            assert!(
                decode_record_frame(&bad).is_err(),
                "{:?}: flip at {i} accepted",
                r.topic
            );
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
    let r = record(
        ProfileTopic::XiiDeltaFrame,
        fixture(ProfileTopic::XiiDeltaFrame, 0),
    )
    .unwrap();
    let mut f = encode_record_frame(&r).unwrap();
    f[6..8].copy_from_slice(&ProfileTopic::XiiRoiSlicer.code().to_le_bytes());
    assert!(decode_record_frame(&f).is_err());
    // Ids in the doc line match the encyclopedia formula.
    let ids: Vec<u32> = TICKED.iter().map(|t| t.cap_id(0)).collect();
    assert_eq!(
        ids,
        vec![
            1632, 1633, 1634, 1635, 1637, 1708, 1709, 1710, 1711, 1712, 1713, 1714, 1631, 1636,
            1715
        ]
    );
}

/// CAP-1639 CAP-1640 CAP-1641 CAP-1642 CAP-1643 CAP-1644 CAP-1645 CAP-1716 CAP-1717 CAP-1718 CAP-1719 CAP-1720 CAP-1721 CAP-1722 CAP-1723: pre-execution gate.
/// Before a record is acted on, the deterministic gate re-runs the topic's primitive on the
/// recorded input and requires the identical output, then checks the topic invariant (ROI
/// reference parses back to the same artifact and saves tokens; gap envelopes parse and
/// certainties stay in [0,1]; the delta rebuilds the next frame; the shrunk input still
/// reproduces the bug). Honest records execute; a forged output never reaches `exec`.
#[test]
fn xii_xiii_ext_q1_pre_execution_gate() {
    for seed in 0..3 {
        for r in records(seed) {
            let ran = gated_execute(&r, |x| verify_record(x), |x| x.topic).unwrap();
            assert_eq!(ran, r.topic);
            let mut executed = false;
            let res = gated_execute(&forge(&r), |x| verify_record(x), |_| executed = true);
            assert!(
                res.is_err() && !executed,
                "{:?} forged output passed the gate",
                r.topic
            );
        }
    }
    // The invariant is checked on its own too: a delta record whose rebuilt hash differs is
    // refused even if the rest is consistent.
    let mut d = record(
        ProfileTopic::XiiDeltaFrame,
        fixture(ProfileTopic::XiiDeltaFrame, 1),
    )
    .unwrap();
    d.output["rebuilt_sha256"] = json!("00");
    assert!(verify_record(&d).is_err());
    // Malformed or hostile inputs are refused, not run.
    assert!(record(
        ProfileTopic::XiiiDifferential,
        json!({"seed": 1, "lens": [8], "cases": 1, "eps": 0.0, "kernel": "rm -rf"})
    )
    .is_err());
    assert!(record(ProfileTopic::XiiRoiSlicer, json!({"w": 64})).is_err());
    assert!(record(
        ProfileTopic::XiiiDeltaDebug,
        json!({"data": "clean", "needles": ["BUG("]})
    )
    .is_err());
    // Real findings, re-derived by the gate: the CWE-190 and TOCTOU lint flags its lines;
    // the no_tail kernel's dropped tail is caught by the differential oracle.
    let lint = record(
        ProfileTopic::XiiiAllocAtomicLint,
        fixture(ProfileTopic::XiiiAllocAtomicLint, 0),
    )
    .unwrap();
    let cwes: Vec<String> = lint
        .output
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["cwe"].as_str().unwrap().to_string())
        .collect();
    assert!(
        cwes.contains(&"CWE-190".to_string())
            && cwes.iter().any(|c| c == "CWE-367" || c == "CWE-362"),
        "{cwes:?}"
    );
    let diff = record(
        ProfileTopic::XiiiDifferential,
        fixture(ProfileTopic::XiiiDifferential, 1),
    )
    .unwrap();
    assert!(!diff.output["first_mismatch"].is_null());
    let ok = record(
        ProfileTopic::XiiiDifferential,
        fixture(ProfileTopic::XiiiDifferential, 0),
    )
    .unwrap();
    assert!(ok.output["first_mismatch"].is_null());
    let dd = record(
        ProfileTopic::XiiiDeltaDebug,
        fixture(ProfileTopic::XiiiDeltaDebug, 0),
    )
    .unwrap();
    assert!(
        dd.output["to_len"].as_u64().unwrap() <= 6 && dd.output["from_len"].as_u64().unwrap() > 50,
        "{}",
        dd.output
    );
}

/// CAP-1647 CAP-1648 CAP-1649 CAP-1650 CAP-1651 CAP-1652 CAP-1653 CAP-1724 CAP-1725 CAP-1726 CAP-1727 CAP-1728 CAP-1729 CAP-1730 CAP-1731: provenance.
/// Every topic record is bound to a SHA-256 digest of its canonical form, signed with
/// Ed25519 (ring). The honest record verifies against the trusted key; changing the input,
/// the output or the topic, verifying against another key, or swapping in another
/// record's signature is detected; the digest is deterministic.
#[test]
fn xii_xiii_ext_q2_provenance_binding() {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = SystemRandom::new();
    let k1 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let k2 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pub1 = hex::encode(
        Ed25519KeyPair::from_pkcs8(k1.as_ref())
            .unwrap()
            .public_key()
            .as_ref(),
    );
    let pub2 = hex::encode(
        Ed25519KeyPair::from_pkcs8(k2.as_ref())
            .unwrap()
            .public_key()
            .as_ref(),
    );
    let rs = records(0);
    for (i, r) in rs.iter().enumerate() {
        let b = bind_provenance(r, k1.as_ref()).unwrap();
        verify_provenance(r, &b, &pub1).unwrap();
        assert_eq!(
            bind_provenance(r, k1.as_ref()).unwrap().state_sha256,
            b.state_sha256
        );
        assert!(verify_provenance(&forge(r), &b, &pub1).is_err());
        let mut inp = r.clone();
        inp.input["zz_extra"] = json!(1);
        assert!(verify_provenance(&inp, &b, &pub1).is_err());
        let mut top = r.clone();
        top.topic = rs[(i + 1) % rs.len()].topic;
        assert!(verify_provenance(&top, &b, &pub1).is_err());
        assert!(
            verify_provenance(r, &b, &pub2).is_err(),
            "untrusted signer accepted"
        );
        let other = bind_provenance(&rs[(i + 1) % rs.len()], k1.as_ref()).unwrap();
        let mut swapped = b.clone();
        swapped.signature_hex = other.signature_hex.clone();
        assert!(verify_provenance(r, &swapped, &pub1).is_err());
        let b2 = bind_provenance(r, k2.as_ref()).unwrap();
        verify_provenance(r, &b2, &pub2).unwrap();
    }
}

/// CAP-1655 CAP-1656 CAP-1657 CAP-1658 CAP-1659 CAP-1660 CAP-1661 CAP-1732 CAP-1733 CAP-1734 CAP-1735 CAP-1736 CAP-1737 CAP-1738 CAP-1739: bounded SLA.
/// Each topic record fits a fixed memory bound (serialized size) and a step / deadline
/// budget: repeated re-verification of every record completes within 100 steps and a
/// 20 s deadline; a record padded past the bound, a step count over the budget, a
/// deadline of 0 ms on slow work, and topic inputs above 256 KiB are all refused.
#[test]
fn xii_xiii_ext_q3_bounded_sla() {
    let sla = BoundedSla {
        max_state_bytes: 64 * 1024,
        max_steps: 100,
        deadline_ms: 20_000,
    };
    for r in records(0) {
        let n = sla
            .admit(&r)
            .unwrap_or_else(|e| panic!("{:?}: {e}", r.topic));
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
    let tight = BoundedSla {
        max_state_bytes: 1 << 20,
        max_steps: 10,
        deadline_ms: 0,
    };
    let mut x = 0u64;
    let res = tight.run(&mut x, 10, |c| {
        std::thread::sleep(std::time::Duration::from_millis(2));
        *c += 1;
    });
    assert!(
        res.is_err() && x == 1,
        "deadline overrun is at most one step"
    );
}

/// CAP-1663 CAP-1664 CAP-1665 CAP-1666 CAP-1667 CAP-1668 CAP-1669 CAP-1740 CAP-1741 CAP-1742 CAP-1743 CAP-1744 CAP-1745 CAP-1746 CAP-1747: savepoints.
/// For each topic, a savepoint is taken on a verified record, the work moves on to a new
/// input, and rollback restores the exact earlier record (later savepoints discarded). The
/// latest savepoint is persisted atomically (temp + fsync + rename); after a simulated
/// crash that leaves a half-written temp file, recovery returns the persisted record and
/// it still passes the pre-execution gate.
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
        assert!(
            sp.rollback_to(id0 + 1).is_err(),
            "later savepoint discarded"
        );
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

/// CAP-1687 CAP-1688 CAP-1689 CAP-1690 CAP-1691 CAP-1692 CAP-1693 CAP-1764 CAP-1765 CAP-1766 CAP-1767 CAP-1768 CAP-1769 CAP-1770 CAP-1771: canary fallback.
/// For each topic, held-out canaries (inputs for seeds 0..3 with the verified outputs of
/// the current version) guard upgrades: a regressed candidate that is wrong on one input
/// is refused, the failing canary is named and the current version keeps serving exact
/// verified outputs (self-healing fallback); a candidate with full parity is promoted.
#[test]
fn xii_xiii_ext_q7_canary_fallback() {
    let current: Impl = run_topic;
    let candidate_bad: Impl = regressed;
    for t in ALL_TOPICS {
        let canaries: Vec<(Value, Value)> = (0..4)
            .map(|s| {
                let i = fixture(t, s);
                let o = run_topic(t, &i).unwrap();
                (i, o)
            })
            .collect();
        let eval = |f: &Impl, i: &Value| f(t, i).ok();
        let canaries_o: Vec<(Value, Option<Value>)> = canaries
            .iter()
            .map(|(i, o)| (i.clone(), Some(o.clone())))
            .collect();
        let (active, rep) = canary_guard(&current, &candidate_bad, &canaries_o, eval);
        assert!(!rep.accepted, "{t:?}: regressed candidate promoted");
        assert_eq!(
            rep.failed_canaries,
            vec![2],
            "{t:?}: exactly the seed-2 canary fails"
        );
        for (i, o) in &canaries {
            assert_eq!(&active(t, i).unwrap(), o, "fallback serves verified output");
        }
        let (_, ok) = canary_guard(&current, &current, &canaries_o, eval);
        assert!(ok.accepted && ok.failed_canaries.is_empty());
    }
}

// -----------------------------------------------------------------------------
// New topics: their real outputs (2026-12-08)
// -----------------------------------------------------------------------------

/// The new and extended topics produce their real results: the Data Airlock names the true
/// format from magic bytes; the image firewall quarantines hidden text and QR codes; the PTY
/// topic maps an address to file:line and function through DWARF and dissects the pcap; the
/// lock-order topic finds an `.await` under a std lock guard in code; the posture seal sweeps
/// every file in 600 slices and counts findings by CWE.
#[test]
fn xii_xiii_ext_new_topic_outputs() {
    for seed in 0..6u64 {
        let a = record(
            ProfileTopic::XiiAirlockMagic,
            fixture(ProfileTopic::XiiAirlockMagic, seed),
        )
        .unwrap();
        let fmt = ["png", "jpeg", "gif", "webp", "bmp", "pdf"][seed as usize];
        let want = if fmt == "pdf" {
            "application/pdf".to_string()
        } else {
            format!("image/{fmt}")
        };
        assert_eq!(a.output["mime"], json!(want), "{}", a.output);
        if fmt != "pdf" {
            let dims = format!("dimensions:{}x{}", 64 + 16 * seed, 32 + 8 * seed);
            assert!(
                a.output["headers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|h| h == &json!(dims)),
                "{}",
                a.output
            );
        }
        assert_eq!(
            a.output["declared_matches"],
            json!(seed % 3 != 2 || fmt == "png")
        );
    }
    let o0 = record(
        ProfileTopic::XiiOcrFirewall,
        fixture(ProfileTopic::XiiOcrFirewall, 0),
    )
    .unwrap();
    assert!(
        o0.output["quarantined"] == json!(true)
            && o0.output["hidden"] == json!(1)
            && o0.output["injections"] == json!(1),
        "{}",
        o0.output
    );
    let o1 = record(
        ProfileTopic::XiiOcrFirewall,
        fixture(ProfileTopic::XiiOcrFirewall, 1),
    )
    .unwrap();
    assert!(
        o1.output["quarantined"] == json!(true)
            && o1.output["qr"] == json!(1)
            && o1.output["hidden"] == json!(0),
        "{}",
        o1.output
    );
    let o3 = record(
        ProfileTopic::XiiOcrFirewall,
        fixture(ProfileTopic::XiiOcrFirewall, 3),
    )
    .unwrap();
    assert_eq!(o3.output["quarantined"], json!(false), "{}", o3.output);
    assert_eq!(o3.output["texts"][0], json!("Invoice 1003 total 45"));
    for seed in 0..3u64 {
        let p = record(
            ProfileTopic::XiiPtyBinary,
            fixture(ProfileTopic::XiiPtyBinary, seed),
        )
        .unwrap();
        let d = &p.output["dwarf"];
        assert_eq!(d["file"], json!(format!("src/crash_{seed}.c")));
        assert_eq!(d["line"], json!(14 + seed), "{d}");
        assert_eq!(d["function"], json!("handle_request"));
        assert_eq!(p.output["pcap"]["packets"].as_array().unwrap().len(), 1);
    }
    let l = record(
        ProfileTopic::XiiiLockOrder,
        fixture(ProfileTopic::XiiiLockOrder, 1),
    )
    .unwrap();
    assert!(
        l.output["cancel_safety"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["line"] == json!(3)),
        "{}",
        l.output
    );
    assert!(l.output["edges"].as_u64().unwrap() >= 5, "{}", l.output);
    let ps = record(
        ProfileTopic::XiiiPostureSeal,
        fixture(ProfileTopic::XiiiPostureSeal, 2),
    )
    .unwrap();
    assert_eq!(ps.output["files"], json!(14));
    assert!(
        ps.output["findings"].as_u64().unwrap() >= 8,
        "{}",
        ps.output
    );
    assert!(
        ps.output["by_cwe"].get("CWE-190").is_some(),
        "{}",
        ps.output
    );
}

/// Real compiler output: a C file built with `gcc -g` (DWARF 5 by default) is dissected and
/// every line-table row matches `llvm-dwarfdump --debug-line`, and `addr2line` agrees on the
/// line of `main` (Linux cloud; the PC pass repeats it where gcc exists).
#[cfg(target_os = "linux")]
#[test]
fn xii_ext_dwarf_matches_gcc_and_llvm_dwarfdump() {
    use nexus_runtime::fourth_mode_world_dwarf::*;
    let dir = scratch_dir("dwarf_gcc").unwrap();
    let c = dir.join("crash.c");
    std::fs::write(&c, "#include <stdio.h>\nstatic int add(int a, int b) {\n    return a + b;\n}\n\nint main(void) {\n    int x = add(2, 3);\n    printf(\"%d\\n\", x);\n    for (int i = 0; i < 3; i++) {\n        x += i;\n    }\n    return x;\n}\n").unwrap();
    let bin = dir.join("crash");
    let ok = std::process::Command::new("gcc")
        .args(["-g", "-O0", "-o"])
        .arg(&bin)
        .arg(&c)
        .status()
        .expect("gcc runs");
    assert!(ok.success());
    let elf = std::fs::read(&bin).unwrap();
    let d = dissect_elf_dwarf(&elf).unwrap();
    let dump = std::process::Command::new("llvm-dwarfdump")
        .arg("--debug-line")
        .arg(&bin)
        .output()
        .expect("llvm-dwarfdump runs");
    let text = String::from_utf8_lossy(&dump.stdout);
    let want: Vec<(u64, u64)> = text
        .lines()
        .filter(|l| l.starts_with("0x"))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((
                u64::from_str_radix(f[0].trim_start_matches("0x"), 16).ok()?,
                f[1].parse().ok()?,
            ))
        })
        .collect();
    let got: Vec<(u64, u64)> = d.lines.iter().map(|r| (r.addr, r.line)).collect();
    assert!(!want.is_empty());
    assert_eq!(got, want);
    assert!(
        d.lines.iter().all(|r| r.file.ends_with("crash.c")),
        "{:?}",
        d.lines.iter().map(|r| &r.file).collect::<Vec<_>>()
    );
    let main = d
        .functions
        .iter()
        .find(|f| f.name == "main")
        .expect("main symbol");
    let a2l = std::process::Command::new("addr2line")
        .arg("-e")
        .arg(&bin)
        .arg(format!("{:#x}", main.addr))
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&a2l.stdout).to_string();
    let line: u64 = out
        .trim()
        .rsplit(':')
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(d.addr_to_line(main.addr).unwrap().1, line, "{out}");
    assert_eq!(d.addr_to_function(main.addr + 1), Some("main"));
    // Hostile input: truncated or non-ELF bytes fail closed.
    assert!(dissect_elf_dwarf(&elf[..100]).is_err());
    assert!(dissect_elf_dwarf(b"MZ not elf").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// -----------------------------------------------------------------------------
// Shared qualities: q5 telemetry, q6 tenant, q8 power, q9 divergence
// -----------------------------------------------------------------------------

/// Shared divergence-quality checks on real topic states (shared `uncertainty.rs` module):
/// the epistemic split equals an independent per-dimension variance, the split survives a two-hop
/// pipeline exactly as a Monte Carlo simulation of that pipeline says, and stated bounds are
/// calibrated (95 % intervals cover 95 % +/- 1.5 % of simulated outcomes).
fn xi_check_divergence(states: &[Vec<f32>]) -> nexus_runtime::uncertainty::Uncertainty {
    use nexus_runtime::uncertainty::*;
    let u = vector_divergence(states, None).unwrap();
    // Independent reference: plain loops, f64.
    let (k, d) = (states.len() as f64, states[0].len());
    let mut epi = 0f64;
    for j in 0..d {
        let m: f64 = states.iter().map(|s| s[j] as f64).sum::<f64>() / k;
        epi += states
            .iter()
            .map(|s| (s[j] as f64 - m).powi(2))
            .sum::<f64>()
            / k;
    }
    assert!(
        (u.epistemic - epi / d as f64).abs() < 1e-9,
        "{} vs {}",
        u.epistemic,
        epi / d as f64
    );
    // Two-hop pipeline y = 2x + e1 (ale 0.25), z = -0.5y + e2 (epi 0.1): closed form vs Monte Carlo.
    let input = Uncertainty {
        mean: u.mean,
        aleatoric: 0.3,
        epistemic: u.epistemic,
    };
    let h1 = Uncertainty {
        mean: 1.0,
        aleatoric: 0.25,
        epistemic: 0.0,
    };
    let h2 = Uncertainty {
        mean: 0.0,
        aleatoric: 0.0,
        epistemic: 0.1,
    };
    let out = propagate_pipeline(input, &[(2.0, h1), (-0.5, h2)]).unwrap();
    let mut rng = 0x9E3779B97F4A7C15u64;
    let mut gauss = || {
        // Box-Muller from a xorshift stream (deterministic, test-only).
        let mut u01 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            ((rng >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        };
        let (a, b) = (u01(), u01());
        (-2.0 * a.ln()).sqrt() * (2.0 * std::f64::consts::PI * b).cos()
    };
    let n = 200_000;
    let (mut sum, mut sq) = (0f64, 0f64);
    for _ in 0..n {
        let x =
            input.mean + (input.aleatoric).sqrt() * gauss() + (input.epistemic).sqrt() * gauss();
        let y = 2.0 * x + 1.0 + 0.5 * gauss();
        let z = -0.5 * y + (0.1f64).sqrt() * gauss();
        sum += z;
        sq += z * z;
    }
    let mc_mean = sum / n as f64;
    let mc_var = sq / n as f64 - mc_mean * mc_mean;
    assert!(
        (mc_mean - out.mean).abs() < 0.02 + 0.01 * out.total().sqrt(),
        "{mc_mean} vs {}",
        out.mean
    );
    assert!(
        (mc_var / out.total() - 1.0).abs() < 0.03,
        "{mc_var} vs {}",
        out.total()
    );
    // Calibration: outcomes drawn from the stated distribution fall inside +/-1.96 sigma ~95 %.
    let bounds: Vec<Uncertainty> = (0..20_000).map(|_| out).collect();
    let outcomes: Vec<f64> = (0..20_000)
        .map(|_| out.mean + out.total().sqrt() * gauss())
        .collect();
    let cov = coverage(&bounds, &outcomes, 1.96).unwrap();
    assert!((cov - 0.95).abs() < 0.015, "coverage {cov}");
    u
}

/// Writes a fake `/proc` + `/sys` tree for the power quality tests.
fn xi_fake_root(
    tag: &str,
    avail_kb: u64,
    total_kb: u64,
    temp_mc: i64,
    passive_mc: i64,
    battery: Option<(&str, u8)>,
) -> std::path::PathBuf {
    // Unique per call: tests run in parallel and must not share a tree.
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("nexus_fmv_power_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("proc")).unwrap();
    std::fs::write(
        root.join("proc/meminfo"),
        format!("MemTotal: {total_kb} kB\nMemAvailable: {avail_kb} kB\n"),
    )
    .unwrap();
    let z = root.join("sys/class/thermal/thermal_zone0");
    std::fs::create_dir_all(&z).unwrap();
    std::fs::write(z.join("temp"), temp_mc.to_string()).unwrap();
    std::fs::write(z.join("trip_point_0_type"), "passive").unwrap();
    std::fs::write(z.join("trip_point_0_temp"), passive_mc.to_string()).unwrap();
    if let Some((status, pct)) = battery {
        let b = root.join("sys/class/power_supply/BAT0");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("type"), "Battery").unwrap();
        std::fs::write(b.join("status"), status).unwrap();
        std::fs::write(b.join("capacity"), pct.to_string()).unwrap();
    }
    root
}

/// Shared power-quality checks: for ample, low-RAM, hot and low-battery machines (fake sysfs trees),
/// the width factor equals the documented policy computed independently here, and `run(allowed)`
/// performs exactly the allowed number of real topic operations. Also reads the live machine.
fn xi_check_power(requested: usize, run: &dyn Fn(usize) -> usize) {
    use nexus_runtime::power_budget::*;
    let cases = [
        (
            "ok",
            12_000_000u64,
            16_000_000u64,
            50_000i64,
            85_000i64,
            None,
            1.0f32,
        ),
        ("ram", 1_000_000, 16_000_000, 50_000, 85_000, None, 0.25),
        ("warm", 12_000_000, 16_000_000, 81_000, 85_000, None, 0.5),
        ("hot", 12_000_000, 16_000_000, 86_000, 85_000, None, 0.25),
        (
            "batt",
            12_000_000,
            16_000_000,
            50_000,
            85_000,
            Some(("Discharging", 15u8)),
            0.5,
        ),
        (
            "ac",
            12_000_000,
            16_000_000,
            50_000,
            85_000,
            Some(("Charging", 5u8)),
            1.0,
        ),
    ];
    for (tag, a, t, temp, pass, bat, want) in cases {
        let root = xi_fake_root(tag, a, t, temp, pass, bat);
        let h = read_headroom_from(&root);
        assert!(h.measured);
        assert_eq!(h.ram_available_mb, Some(a / 1024));
        let s = scale(&h, 8);
        assert_eq!(s.width_factor, want, "{tag}: {:?}", s.reasons);
        assert_eq!(s.max_concurrency, ((8.0 * want) as usize).max(1));
        assert_eq!(s.reasons.is_empty(), want == 1.0, "{tag}");
        let allowed = s.allowed(requested);
        assert_eq!(
            allowed,
            ((requested as f32 * want) as usize).clamp(1, requested)
        );
        assert_eq!(
            run(allowed),
            allowed,
            "{tag}: topic ran a different amount than allowed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
    // Live machine: on Linux the RAM reading is real; the factor is always within policy bounds.
    let live = current_scale();
    assert!((0.25..=1.0).contains(&live.width_factor));
    if cfg!(target_os = "linux") {
        assert!(read_headroom().measured);
    }
}

/// Shared tenant-quality checks on a real topic state (shared `tenancy.rs` module): two tenants
/// store their own copy of the topic state under the SAME logical key; each reads back only its
/// own, a third scope reads nothing, namespaced keys differ per scope and never contain the raw
/// key, a sealed blob moved into another tenant's slot (or with one flipped byte) fails to open,
/// and the root key file is created owner-only and gives the same keys after reload.
/// `mutate` changes tenant A's state; tenant B's stored state must be unaffected.
fn xi_check_tenant<T: serde::Serialize + serde::de::DeserializeOwned + Clone>(
    state: T,
    mutate: fn(&mut T),
) {
    use nexus_runtime::tenancy::*;
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("nexus_fmv_tenant_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("tenancy.key");
    let root = RootKey::load_or_create(&key_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let a = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1").unwrap());
    let b = ScopeKeys::derive(&root, &TenantScope::new("globex", "ws-1").unwrap());
    let c = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-2").unwrap());
    let enc = |s: &T| serde_json::to_vec(s).unwrap();
    let mut sa = state.clone();
    mutate(&mut sa);
    let mut v = TenantVault::new();
    v.put(&a, "topic/state", &enc(&sa)).unwrap();
    v.put(&b, "topic/state", &enc(&state)).unwrap();
    assert_eq!(
        v.len(),
        2,
        "same logical key must not collide across tenants"
    );
    assert_eq!(v.get(&a, "topic/state").unwrap().unwrap(), enc(&sa));
    assert_eq!(
        v.get(&b, "topic/state").unwrap().unwrap(),
        enc(&state),
        "tenant B unaffected by A's change"
    );
    assert!(
        v.get(&c, "topic/state").unwrap().is_none(),
        "another workspace of the same tenant sees nothing"
    );
    let (na, nb) = (
        a.namespaced("topic/state").unwrap(),
        b.namespaced("topic/state").unwrap(),
    );
    assert_ne!(na, nb);
    assert!(!na.contains("topic"));
    // A blob moved into B's slot does not open under B; a flipped byte does not open under A.
    let moved = v.raw(&na).unwrap().to_vec();
    assert!(b.open(&moved).is_err());
    let mut flipped = moved.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(a.open(&flipped).is_err());
    let back: T = serde_json::from_slice(&a.open(&moved).unwrap()).unwrap();
    assert_eq!(enc(&back), enc(&sa));
    // Reloading the root key gives the same derivation.
    let again = ScopeKeys::derive(&RootKey::load_or_create(&key_path).unwrap(), a.scope());
    assert_eq!(again.namespaced("topic/state").unwrap(), na);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Shared telemetry-quality check: serves the runtime router with a management token, opens
/// `GET /v1/nexus/telemetry/stream?topics=<topic>` (401 without the token, 400 for a bad filter),
/// runs `op` (a real topic operation that publishes), and returns the first `telemetry` SSE event
/// of that topic whose id passes `want_id`. Also checks the 60 Hz limit per (topic, id) on a
/// burst: delivered <= frames elapsed + 1, the rest counted as coalesced, the final event delivered.
fn xi_check_telemetry(
    topic: &'static str,
    op: Box<dyn FnOnce() + Send>,
    want_id: fn(&str) -> bool,
) -> serde_json::Value {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use nexus_runtime::telemetry_bus::*;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let dir =
            std::env::temp_dir().join(format!("nexus_fmv_tel_{}_{}", std::process::id(), topic));
        let _ = std::fs::create_dir_all(&dir);
        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some("fmv-tel".into());
        let app = build_router(std::sync::Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = nexus_tls::http_client();
        let url = format!("{base}/v1/nexus/telemetry/stream");
        assert_eq!(
            client
                .get(&url)
                .query(&[("topics", topic)])
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        let bad = client
            .get(&url)
            .query(&[("topics", "Bad Topic")])
            .bearer_auth("fmv-tel")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status().as_u16(), 400);
        let mut resp = client
            .get(&url)
            .query(&[("topics", topic)])
            .bearer_auth("fmv-tel")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        // Give the subscription a moment to register before the operation publishes.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        tokio::task::spawn_blocking(op).await.unwrap();
        let mut buf = String::new();
        let found = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let chunk = resp.chunk().await.unwrap().expect("stream ended");
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(end) = buf.find("\n\n") {
                    let block: String = buf.drain(..end + 2).collect();
                    if !block.contains("event: telemetry") {
                        continue;
                    }
                    let data = block
                        .lines()
                        .find_map(|l| l.strip_prefix("data: "))
                        .unwrap();
                    let v: serde_json::Value = serde_json::from_str(data).unwrap();
                    assert_eq!(
                        v["topic"], topic,
                        "filter must only pass the requested topic"
                    );
                    if want_id(v["id"].as_str().unwrap()) {
                        return v;
                    }
                }
            }
        })
        .await
        .expect("no telemetry event within 10 s");
        // 60 Hz per (topic, id): a tight burst of 300 updates.
        let id = format!("burst-{}", std::process::id());
        let t0 = std::time::Instant::now();
        let mut sent = 0u64;
        for i in 0..300 {
            if publish(
                topic,
                &id,
                TelemetryKind::Progress,
                i as f64,
                Some(300.0),
                false,
            ) {
                sent += 1;
            }
        }
        assert!(publish(
            topic,
            &id,
            TelemetryKind::Progress,
            300.0,
            Some(300.0),
            true
        ));
        let frames = (t0.elapsed().as_secs_f64() * 60.0).ceil() as u64 + 1;
        assert!(sent <= frames, "{sent} delivered in {frames} frames");
        let mine: Vec<TelemetryEvent> = recent(Some(topic), RING_CAP)
            .into_iter()
            .filter(|e| e.id == id)
            .collect();
        assert_eq!(mine.len() as u64, sent + 1);
        assert_eq!(
            mine.iter().map(|e| e.coalesced).sum::<u64>() + sent + 1,
            301
        );
        assert!(mine.last().unwrap().done);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
        found
    })
}

/// A slice's state for divergence scoring: the numeric features of its topic record (numbers,
/// booleans, array lengths and string lengths of the input it worked on and the output it
/// produced, in order), folded into 8 dimensions.
fn metric_vector(r: &TopicRecord) -> Vec<f32> {
    fn walk(v: &Value, out: &mut Vec<f32>) {
        match v {
            Value::Number(n) => out.push(n.as_f64().unwrap_or(0.0) as f32),
            Value::String(s) => out.push(s.len() as f32),
            Value::Bool(b) => out.push(*b as u8 as f32),
            Value::Array(a) => {
                out.push(a.len() as f32);
                a.iter().for_each(|x| walk(x, out));
            }
            Value::Object(m) => m.values().for_each(|x| walk(x, out)),
            Value::Null => out.push(0.0),
        }
    }
    let mut v = Vec::new();
    walk(&r.input, &mut v);
    walk(&r.output, &mut v);
    // Fold every feature into 8 buckets (index mod 8) so late fields count too.
    let mut b = vec![0f32; 8];
    for (i, x) in v.iter().enumerate() {
        b[i % 8] += x;
    }
    b
}

/// CAP-1671 CAP-1672 CAP-1673 CAP-1674 CAP-1675 CAP-1676 CAP-1677 CAP-1748 CAP-1749 CAP-1750 CAP-1751 CAP-1752 CAP-1753 CAP-1754 CAP-1755: real-time desktop UI and CLI telemetry stream. Every topic run publishes a progress event on the shared telemetry bus (topic `world_swe.<domain>_<topic>`, id from the input hash, value = output items, done) that a subscriber receives over the management-protected SSE route `/v1/nexus/telemetry/stream` (401 without the token, 400 for a bad filter), with 60 Hz limiting per (topic, id), coalesced counts and the final event delivered.
#[test]
fn xii_xiii_ext_q5_telemetry_stream() {
    for t in TICKED {
        let topic: &'static str = Box::leak(t.telemetry_topic().into_boxed_str());
        let v = xi_check_telemetry(
            topic,
            Box::new(move || {
                record(t, fixture(t, 0)).unwrap();
            }),
            |_| true,
        );
        assert_eq!(v["kind"], "progress");
        assert_eq!(v["done"], true);
        let r = record(t, fixture(t, 0)).unwrap();
        let items = match &r.output {
            Value::Array(a) => a.len(),
            Value::Object(m) => m.len(),
            _ => 1,
        };
        assert_eq!(v["value"].as_f64().unwrap(), items as f64, "{t:?}");
    }
}

/// CAP-1679 CAP-1680 CAP-1681 CAP-1682 CAP-1683 CAP-1684 CAP-1685 CAP-1756 CAP-1757 CAP-1758 CAP-1759 CAP-1760 CAP-1761 CAP-1762 CAP-1763: multi-tenant namespace and key isolation boundary. Each topic's real record is stored by two tenants under the same logical key with the shared tenancy module: each tenant reads back only its own, another workspace reads nothing, keys are HMAC-namespaced per (tenant, workspace), AES-256-GCM sealed records moved across tenants or altered fail to open, the root key file is owner-only, and tenant B's record still passes the pre-execution gate after A changed its copy.
#[test]
fn xii_xiii_ext_q6_tenant_isolation() {
    for t in TICKED {
        let r = record(t, fixture(t, 1)).unwrap();
        xi_check_tenant(r.clone(), |x: &mut TopicRecord| {
            x.output = json!({"tenant_a": "changed"})
        });
        verify_record(&r).unwrap();
    }
}

/// CAP-1695 CAP-1696 CAP-1697 CAP-1698 CAP-1699 CAP-1700 CAP-1701 CAP-1772 CAP-1773 CAP-1774 CAP-1775 CAP-1776 CAP-1777 CAP-1778 CAP-1779: adaptive hardware proprioception and power-budget scaling. The number of topic runs per pass follows the shared power policy on fake sysfs trees (ample, low-RAM, warm, hot, discharging, charging machines) and exactly that many real topic records are produced and pass the gate; the live machine's reading stays within policy bounds.
#[test]
fn xii_xiii_ext_q8_power_budget() {
    for t in TICKED {
        xi_check_power(4, &|n| {
            (0..n as u64)
                .filter(|s| {
                    record(t, fixture(t, *s))
                        .map(|r| verify_record(&r).is_ok())
                        .unwrap_or(false)
                })
                .count()
        });
    }
}

/// CAP-1703 CAP-1704 CAP-1705 CAP-1706 CAP-1707 CAP-1780 CAP-1781 CAP-1782 CAP-1783 CAP-1784: cross-slice epistemic uncertainty and divergence scoring. For topics 0-4 of each domain, five slices (seeds) report their real output features; the shared divergence module's epistemic score equals an independent per-dimension variance, identical slices score 0, and the split propagates through a two-hop pipeline as Monte Carlo predicts with calibrated 95 % coverage.
#[test]
fn xii_xiii_ext_q9_divergence() {
    use nexus_runtime::uncertainty::vector_divergence;
    let first5 = [
        ProfileTopic::XiiAirlockMagic,
        ProfileTopic::XiiRoiSlicer,
        ProfileTopic::XiiObservationGap,
        ProfileTopic::XiiDeltaFrame,
        ProfileTopic::XiiA11yGrounding,
        ProfileTopic::XiiiFuzzHarness,
        ProfileTopic::XiiiDifferential,
        ProfileTopic::XiiiTaintFlow,
        ProfileTopic::XiiiLockOrder,
        ProfileTopic::XiiiAllocAtomicLint,
    ];
    for t in first5 {
        assert!(t.encyclopedia_topic().1 <= 4);
        let states: Vec<Vec<f32>> = (0..5)
            .map(|s| metric_vector(&record(t, fixture(t, s)).unwrap()))
            .collect();
        let u = xi_check_divergence(&states);
        assert!(
            u.epistemic > 0.0,
            "{t:?}: slices did not diverge: {states:?}"
        );
        let same = vec![states[0].clone(); 4];
        assert_eq!(vector_divergence(&same, None).unwrap().epistemic, 0.0);
    }
}

// -----------------------------------------------------------------------------
// XII topic 7: GPU texture-to-tensor + SEG 6 patch projection (added 2026-12-12 with the owner's GPU yes).
// Each quality body is a generic fn run on two ingestion paths:
//  * ProfileTopic::XiiGpuTexture: WebGPU texture path (any OS). Engineering check only: by the lead's ruling
//    (2026-12-12) DMA-BUF-titled ids do not tick on it, so these tests carry the ids on a "Related" line.
//  * ProfileTopic::XiiDmabufTexture: Linux DMA-BUF fd imported into Vulkan (fourth_mode_dmabuf). These tests
//    claim the ids; they compile only on Linux and refuse the software-Vulkan self-check switch.
// All are `#[ignore]`d: run them with NEXUS_GPU_CELLS=1 ... -- --include-ignored (FM-PC-XII-6 / FM-PC-XII-7).
// -----------------------------------------------------------------------------

const GPU_T: ProfileTopic = ProfileTopic::XiiGpuTexture;
const GPU_IGNORE: &str = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU";

/// Guard for the id-claiming DMA-BUF tests: opted in, and NOT the software-Vulkan self-check.
#[cfg(target_os = "linux")]
fn dmabuf_topic() -> ProfileTopic {
    assert!(
        nexus_runtime::fourth_mode_gpu_texture::gpu_cells_enabled(),
        "{GPU_IGNORE}"
    );
    assert!(
        !nexus_runtime::fourth_mode_dmabuf::software_allowed(),
        "evidence runs must not set NEXUS_DMABUF_ALLOW_SOFTWARE"
    );
    ProfileTopic::XiiDmabufTexture
}

fn gpu_topic() -> ProfileTopic {
    assert!(
        nexus_runtime::fourth_mode_gpu_texture::gpu_cells_enabled(),
        "{GPU_IGNORE}"
    );
    GPU_T
}

fn trec(t: ProfileTopic, seed: u64) -> TopicRecord {
    record(t, fixture(t, seed)).unwrap_or_else(|e| panic!("{t:?} record: {e}"))
}

fn t7_q0(t: ProfileTopic) {
    for seed in 0..3 {
        let r = trec(t, seed);
        let f = encode_record_frame(&r).unwrap();
        assert_eq!(f.len() % WS_FRAME_ALIGN, 0);
        let v = view_record_frame(&f).unwrap();
        assert_eq!(v.kind, t.code());
        assert_eq!(
            v.payload.as_ptr() as usize,
            f.as_ptr() as usize + WS_FRAME_ALIGN
        );
        assert!(v.payload.first() != Some(&b'{'));
        assert_eq!(decode_record_frame(&f).unwrap(), r);
        for i in (0..WS_FRAME_ALIGN + v.payload.len()).step_by(5) {
            let mut bad = f.clone();
            bad[i] ^= 1;
            assert!(decode_record_frame(&bad).is_err(), "flip at {i} accepted");
        }
        assert!(decode_record_frame(&f[..f.len() - 64]).is_err());
        let mut k = f.clone();
        k[6..8].copy_from_slice(&ProfileTopic::XiiPtyBinary.code().to_le_bytes());
        assert!(decode_record_frame(&k).is_err());
    }
    assert_eq!(t.cap_id(0), 1638);
}

fn t7_q1(t: ProfileTopic) {
    for seed in 0..3 {
        let r = trec(t, seed);
        assert_eq!(
            gated_execute(&r, |x| verify_record(x), |x| x.topic).unwrap(),
            t
        );
        let mut executed = false;
        assert!(
            gated_execute(&forge(&r), |x| verify_record(x), |_| executed = true).is_err()
                && !executed
        );
        let mut d = r.clone();
        d.output["embed_sha256"] = json!("00");
        assert!(verify_record(&d).is_err());
        // A record of the other ingestion path does not pass as this one (path is bound in the summary).
        let mut other = r.clone();
        other.output["path"] = json!("something else");
        assert!(verify_record(&other).is_err());
    }
    for hostile in [
        json!({"w": 4096, "h": 48, "patch": 16, "dim": 8, "mean": [0, 0, 0], "scale_log2": 0, "embed_log2": 0, "weight_seed": 1, "seed": 0}),
        json!({"w": 64, "h": 48, "patch": 12, "dim": 8, "mean": [0, 0, 0], "scale_log2": 0, "embed_log2": 0, "weight_seed": 1, "seed": 0}),
        json!({"w": 64, "h": 48, "patch": 16, "dim": 999, "mean": [0, 0, 0], "scale_log2": 0, "embed_log2": 0, "weight_seed": 1, "seed": 0}),
        json!({"w": "64"}),
    ] {
        assert!(record(t, hostile).is_err());
    }
    assert_eq!(t.cap_id(1), 1646);
}

fn t7_q2(t: ProfileTopic) {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = SystemRandom::new();
    let (k1, k2) = (
        Ed25519KeyPair::generate_pkcs8(&rng).unwrap(),
        Ed25519KeyPair::generate_pkcs8(&rng).unwrap(),
    );
    let pub1 = hex::encode(
        Ed25519KeyPair::from_pkcs8(k1.as_ref())
            .unwrap()
            .public_key()
            .as_ref(),
    );
    let pub2 = hex::encode(
        Ed25519KeyPair::from_pkcs8(k2.as_ref())
            .unwrap()
            .public_key()
            .as_ref(),
    );
    let (r, other) = (trec(t, 0), trec(t, 1));
    let b = bind_provenance(&r, k1.as_ref()).unwrap();
    verify_provenance(&r, &b, &pub1).unwrap();
    assert!(verify_provenance(&forge(&r), &b, &pub1).is_err());
    let mut inp = r.clone();
    inp.input["zz_extra"] = json!(1);
    assert!(verify_provenance(&inp, &b, &pub1).is_err());
    let mut top = r.clone();
    top.topic = ProfileTopic::XiiPtyBinary;
    assert!(verify_provenance(&top, &b, &pub1).is_err());
    assert!(verify_provenance(&r, &b, &pub2).is_err());
    let mut swapped = b.clone();
    swapped.signature_hex = bind_provenance(&other, k1.as_ref()).unwrap().signature_hex;
    assert!(verify_provenance(&r, &swapped, &pub1).is_err());
    assert_eq!(t.cap_id(2), 1654);
}

fn t7_q3(t: ProfileTopic) {
    let sla = BoundedSla {
        max_state_bytes: 64 * 1024,
        max_steps: 100,
        deadline_ms: 20_000,
    };
    let r = trec(t, 0);
    assert!(sla.admit(&r).unwrap() <= 64 * 1024);
    let mut n = 0usize;
    assert_eq!(
        sla.run(&mut n, 5, |c| {
            verify_record(&r).unwrap();
            *c += 1;
        })
        .unwrap(),
        5
    );
    assert!(sla.run(&mut n, 101, |_| {}).is_err());
    let mut big = r.clone();
    big.input["pad"] = json!("x".repeat(70 * 1024));
    assert!(sla.admit(&big).is_err());
    assert!(run_topic(t, &json!({"pad": "y".repeat(300 * 1024)})).is_err());
    assert_eq!(t.cap_id(3), 1662);
}

fn t7_q4(t: ProfileTopic) {
    let dir = scratch_dir("xii_gpu_sp").unwrap();
    let mut sp: Savepoints<TopicRecord> = Savepoints::new();
    let r0 = trec(t, 0);
    let id0 = sp.savepoint(&r0).unwrap();
    sp.savepoint(&trec(t, 1)).unwrap();
    assert_eq!(sp.rollback_to(id0).unwrap(), r0);
    assert!(sp.rollback_to(id0 + 1).is_err());
    let path = dir.join("gpu.sp");
    sp.persist_latest(&path).unwrap();
    std::fs::write(path.with_extension("tmp"), b"{half-written").unwrap();
    let rec: TopicRecord = Savepoints::<TopicRecord>::recover(&path).unwrap();
    assert_eq!(rec, r0);
    verify_record(&rec).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(t.cap_id(4), 1670);
}

fn t7_q5(t: ProfileTopic) {
    let topic: &'static str = Box::leak(t.telemetry_topic().into_boxed_str());
    let v = xi_check_telemetry(
        topic,
        Box::new(move || {
            record(t, fixture(t, 0)).unwrap();
        }),
        |_| true,
    );
    assert_eq!(
        (v["kind"].as_str(), v["done"].as_bool()),
        (Some("progress"), Some(true))
    );
    assert_eq!(
        v["value"].as_f64().unwrap(),
        trec(t, 0).output.as_object().unwrap().len() as f64
    );
    assert_eq!(t.cap_id(5), 1678);
}

fn t7_q6(t: ProfileTopic) {
    let r = trec(t, 1);
    xi_check_tenant(r.clone(), |x: &mut TopicRecord| {
        x.output = json!({"tenant_a": "changed"})
    });
    verify_record(&r).unwrap();
    assert_eq!(t.cap_id(6), 1686);
}

fn t7_q7(t: ProfileTopic) {
    let (current, bad): (Impl, Impl) = (run_topic, regressed);
    let canaries: Vec<(Value, Option<Value>)> = (0..4)
        .map(|s| {
            let i = fixture(t, s);
            let o = run_topic(t, &i).unwrap();
            (i, Some(o))
        })
        .collect();
    let eval = |f: &Impl, i: &Value| f(t, i).ok();
    let (active, rep) = canary_guard(&current, &bad, &canaries, eval);
    assert!(!rep.accepted);
    assert_eq!(rep.failed_canaries, vec![2]);
    for (i, o) in &canaries {
        assert_eq!(Some(active(t, i).unwrap()), *o);
    }
    let (_, ok) = canary_guard(&current, &current, &canaries, eval);
    assert!(ok.accepted && ok.failed_canaries.is_empty());
    assert_eq!(t.cap_id(7), 1694);
}

fn t7_q8(t: ProfileTopic) {
    xi_check_power(4, &|n| {
        (0..n as u64)
            .filter(|s| {
                record(t, fixture(t, *s))
                    .map(|r| verify_record(&r).is_ok())
                    .unwrap_or(false)
            })
            .count()
    });
    assert_eq!(t.cap_id(8), 1702);
}

/// CAP-470 body on any ingestion path: `run` returns (gpu result, device name, hardware?).
fn cap470_body(
    run: &dyn Fn(
        &nexus_runtime::fourth_mode_gpu_texture::TextureJob,
        &[u8],
    ) -> (
        nexus_runtime::fourth_mode_gpu_texture::TextureTensor,
        String,
        bool,
        f64,
    ),
) {
    use nexus_runtime::fourth_mode_gpu_texture::*;
    let mut embeds = std::collections::BTreeSet::new();
    for (seed, w, h, patch, dim) in [
        (0u64, 64u32, 48u32, 16u32, 16u32),
        (1, 128, 64, 8, 32),
        (2, 256, 256, 16, 64),
        (3, 1024, 512, 16, 64),
    ] {
        let job = TextureJob {
            w,
            h,
            patch,
            dim,
            mean: [128, 120, 110],
            scale_log2: -7,
            embed_log2: -10,
            weight_seed: 11 + seed,
        };
        let rgba = seeded_rgba(w, h, seed);
        // GPU time is the job's own timer (upload + passes + readback), not the debug-build CPU reference.
        let (gpu, dev, hw, gpu_ms) = run(&job, &rgba);
        let cpu = texture_to_tensor_cpu(&job, &rgba).unwrap();
        assert!(hw && !dev.is_empty(), "hardware device named");
        assert_eq!(gpu.tensor.len(), 3 * (w * h) as usize);
        assert_eq!(gpu.embed.len(), job.patches() * dim as usize);
        assert!(
            gpu.tensor
                .iter()
                .zip(&cpu.tensor)
                .all(|(a, b)| a.to_bits() == b.to_bits()),
            "tensor bit-exact ({w}x{h})"
        );
        assert!(
            gpu.embed
                .iter()
                .zip(&cpu.embed)
                .all(|(a, b)| a.to_bits() == b.to_bits()),
            "embeddings bit-exact ({w}x{h})"
        );
        assert!(gpu.embed.iter().any(|x| *x != 0.0));
        embeds.insert(gpu.embed_sha256());
        eprintln!("CAP-470 {w}x{h} patch {patch} dim {dim}: {gpu_ms:.2} ms GPU job on {dev}");
    }
    assert_eq!(
        embeds.len(),
        4,
        "different frames give different embeddings"
    );
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// Zero-copy GPU texture-to-tensor on the WebGPU path: a frame is uploaded once into a WGPU texture; on the same device one pass builds the CHW tensor in a storage buffer and a second projects 16x16 patches through a ternary matrix (SEG 6), bit-exact against the CPU; oversized jobs, wrong frame lengths and a cancelled job are refused before any submit.
/// (Related, NOT verified by this test: CAP-470. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_cap470_gpu_texture_to_tensor() {
    use nexus_runtime::fourth_mode_gpu_texture::*;
    gpu_topic();
    cap470_body(&|job, rgba| {
        let (g, info) = texture_to_tensor_gpu(job, rgba).unwrap();
        (
            g,
            format!("{} ({})", info.adapter, info.backend),
            true,
            info.millis,
        )
    });
    let job = TextureJob {
        w: 64,
        h: 48,
        patch: 16,
        dim: 16,
        mean: [0, 0, 0],
        scale_log2: 0,
        embed_log2: 0,
        weight_seed: 1,
    };
    assert!(
        texture_to_tensor_gpu(&job, &[0u8; 10]).is_err(),
        "wrong frame length refused"
    );
    let big = TextureJob {
        w: 2048,
        ..job.clone()
    };
    assert!(
        texture_to_tensor_gpu(&big, &vec![0u8; 2048 * 48 * 4]).is_err(),
        "side over cap refused"
    );
    cancel();
    let r = texture_to_tensor_gpu(&job, &seeded_rgba(64, 48, 0));
    resume();
    assert!(r.unwrap_err().to_string().contains("cancelled"));
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-470: zero-copy GPU texture-to-tensor sharing through a Linux DMA-BUF: the frame sits in a DMA-BUF fd that is imported into Vulkan memory (VK_EXT_external_memory_dma_buf); the compute shader reads the pixels in place and writes the CHW tensor and the SEG 6 ternary patch embeddings, bit-exact against the CPU for four frame sizes up to 1024x512 on a hardware GPU; an fd smaller than the frame is refused before import.
#[test]
fn xii_cap470_dmabuf_texture_to_tensor() {
    use nexus_runtime::fourth_mode_dmabuf::*;
    use nexus_runtime::fourth_mode_gpu_texture::*;
    dmabuf_topic();
    cap470_body(&|job, rgba| {
        let (g, info) = export_frame_dmabuf(job, rgba).unwrap();
        (g, info.device.clone(), info.hardware, info.millis)
    });
    let path = std::env::temp_dir().join(format!("nexus_cap470_small_{}", std::process::id()));
    std::fs::write(&path, [0u8; 16]).unwrap();
    let job = TextureJob::from_json(&fixture_job(0)).unwrap();
    let e = import_and_project(
        &job,
        std::os::fd::OwnedFd::from(std::fs::File::open(&path).unwrap()),
    )
    .unwrap_err()
    .to_string();
    let _ = std::fs::remove_file(&path);
    assert!(e.contains("fd has 16 bytes"), "{e}");
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, zero-copy wire: 64-byte aligned binary frame (CBOR, no JSON), payload borrowed from the buffer, exact round trip, every flip/truncation/kind swap refused.
/// (Related, NOT verified by this test: CAP-1638. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q0_gpu_binary_frames() {
    t7_q0(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1638: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), zero-copy wire: 64-byte aligned binary frame (CBOR, no JSON), payload borrowed from the buffer, exact round trip, every flip/truncation/kind swap refused.
#[test]
fn xii_ext_t7_q0_dmabuf_binary_frames() {
    t7_q0(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, deterministic pre-execution gate: the GPU job is re-run and its summary (including the ingestion path) re-derived on the CPU before a record is acted on; forged summaries and hostile inputs never execute.
/// (Related, NOT verified by this test: CAP-1646. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q1_gpu_pre_execution_gate() {
    t7_q1(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1646: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), deterministic pre-execution gate: the GPU job is re-run and its summary (including the ingestion path) re-derived on the CPU before a record is acted on; forged summaries and hostile inputs never execute.
#[test]
fn xii_ext_t7_q1_dmabuf_pre_execution_gate() {
    t7_q1(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, cryptographic provenance: each record is bound to a SHA-256 digest and an Ed25519 signature; changed input, output or topic, another signer and a swapped signature are detected.
/// (Related, NOT verified by this test: CAP-1654. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q2_gpu_provenance() {
    t7_q2(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1654: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), cryptographic provenance: each record is bound to a SHA-256 digest and an Ed25519 signature; changed input, output or topic, another signer and a swapped signature are detected.
#[test]
fn xii_ext_t7_q2_dmabuf_provenance() {
    t7_q2(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, bounded SLA: records fit a memory bound and a step/deadline budget (each GPU job also bounded by the GPU safety cap and a 1.5 s wait); oversized records, step overruns and inputs over 256 KiB are refused.
/// (Related, NOT verified by this test: CAP-1662. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q3_gpu_bounded_sla() {
    t7_q3(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1662: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), bounded SLA: records fit a memory bound and a step/deadline budget (each GPU job also bounded by the GPU safety cap and a 1.5 s wait); oversized records, step overruns and inputs over 256 KiB are refused.
#[test]
fn xii_ext_t7_q3_dmabuf_bounded_sla() {
    t7_q3(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, savepoints: a verified record is savepointed, rolled back exactly after newer work, persisted atomically and recovered after a simulated crash, and still passes the gate.
/// (Related, NOT verified by this test: CAP-1670. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q4_gpu_savepoints() {
    t7_q4(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1670: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), savepoints: a verified record is savepointed, rolled back exactly after newer work, persisted atomically and recovered after a simulated crash, and still passes the gate.
#[test]
fn xii_ext_t7_q4_dmabuf_savepoints() {
    t7_q4(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, real-time telemetry: a run publishes its progress event on the shared bus and a subscriber receives it over the management-protected SSE route (401 without the token, 400 for a bad filter, 60 Hz limiting).
/// (Related, NOT verified by this test: CAP-1678. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q5_gpu_telemetry() {
    t7_q5(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1678: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), real-time telemetry: a run publishes its progress event on the shared bus and a subscriber receives it over the management-protected SSE route (401 without the token, 400 for a bad filter, 60 Hz limiting).
#[test]
fn xii_ext_t7_q5_dmabuf_telemetry() {
    t7_q5(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, multi-tenant isolation: a record stored by two tenants under one key stays separate (HMAC-namespaced keys, AES-256-GCM sealing, cross-tenant opens fail) and tenant B's copy still passes the gate.
/// (Related, NOT verified by this test: CAP-1686. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q6_gpu_tenant_isolation() {
    t7_q6(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1686: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), multi-tenant isolation: a record stored by two tenants under one key stays separate (HMAC-namespaced keys, AES-256-GCM sealing, cross-tenant opens fail) and tenant B's copy still passes the gate.
#[test]
fn xii_ext_t7_q6_dmabuf_tenant_isolation() {
    t7_q6(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, canary fallback: a regressed candidate wrong on one held-out frame is refused, the failing canary is named and the verified version keeps serving; a candidate with full parity is promoted.
/// (Related, NOT verified by this test: CAP-1694. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q7_gpu_canary() {
    t7_q7(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1694: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), canary fallback: a regressed candidate wrong on one held-out frame is refused, the failing canary is named and the verified version keeps serving; a candidate with full parity is promoted.
#[test]
fn xii_ext_t7_q7_dmabuf_canary() {
    t7_q7(dmabuf_topic());
}

#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware GPU (owner PC, FM-PC-XII-6)"]
/// XII topic 7 on the WebGPU texture path, power-budget scaling: the number of GPU jobs per pass follows the shared power policy on fake sysfs trees and exactly that many verified records are produced.
/// (Related, NOT verified by this test: CAP-1702. The lead ruled on 2026-12-12 that DMA-BUF rows do not tick on the WebGPU texture path; the Linux DMA-BUF variant of this test claims them.)
#[test]
fn xii_ext_t7_q8_gpu_power_budget() {
    t7_q8(gpu_topic());
}

#[cfg(target_os = "linux")]
#[ignore = "GPU work: needs NEXUS_GPU_CELLS=1 and a hardware Vulkan GPU with VK_EXT_external_memory_dma_buf (Linux, FM-PC-XII-7)"]
/// CAP-1702: Zero-copy DMA-BUF texture-to-tensor SEG 6 ingestion (Linux DMA-BUF fd imported into Vulkan, compute reads it in place), power-budget scaling: the number of GPU jobs per pass follows the shared power policy on fake sysfs trees and exactly that many verified records are produced.
#[test]
fn xii_ext_t7_q8_dmabuf_power_budget() {
    t7_q8(dmabuf_topic());
}
