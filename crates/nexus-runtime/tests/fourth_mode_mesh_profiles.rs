// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_mesh_profiles.rs
// @security NIST SP 800-53 SI-7 / SI-10 / AU-10 / CP-10 / AC-4 / SC-12 / SC-28, NIST SSDF PW.8,
//           CWE-20 / CWE-345 / CWE-400 / CWE-639
// Purpose: FM-V contract tests for the Domain VI profile rows (encyclopedia CAP-1169..1245,
//          row = 1169 + 8*q + t). Each test applies one quality to the REAL output of the eight
//          private knowledge mesh topics (nexus_mesh::profile: Noise_IK config, namespace ACL,
//          Merkle-CRDT bundle sync, .nxskill capsule, scrubber, quarantine gate, ternary
//          DiLoCo, tombstone + bundle), using the shared quality modules in nexus-runtime
//          (fourth_mode_grid, tenancy, power_budget, uncertainty) and nexus-mesh's NXMF frame
//          and hwkey sealer. The first `///` line of each test lists the ids it proves; the
//          evidence script (scripts/fourth_mode_cap_evidence.py) reads it.
// Inputs:  deterministic fixtures from nexus_mesh::profile::fixture (fixture keys only).
// Security: forged outputs, tampered frames, regressed versions, malformed inputs, foreign
//           tenants and foreign devices must be refused.
// Dependencies: nexus-mesh, nexus-runtime, ring (already dependencies).
// =============================================================================

use nexus_mesh::frame;
use nexus_mesh::profile::{self, Record, Topic, ALL};
use nexus_runtime::fourth_mode_grid::{
    bind_provenance, canary_guard, gated_execute, scratch_dir, verify_provenance, BoundedSla,
    Savepoints,
};
use serde_json::{json, Value};

fn rec(t: Topic, seed: u64) -> Record {
    profile::record(t, profile::fixture(t, seed)).unwrap_or_else(|e| panic!("{t:?}: {e:?}"))
}

fn topics(idx: &[u32]) -> Vec<Topic> {
    idx.iter().map(|i| ALL[*i as usize]).collect()
}

/// Forges a record output in a way the topic cannot produce.
fn forge(r: &Record) -> Record {
    let mut f = r.clone();
    if let Value::Object(m) = &mut f.output {
        let k = m.keys().next().cloned().unwrap_or_default();
        m.insert(k, json!("forged"));
    }
    f
}

/// Sanity for every test: outputs are deterministic and not error results for the fixtures.
#[test]
fn profile_records_are_real_and_deterministic() {
    for t in ALL {
        let a = rec(t, 7);
        assert!(a.output.get("error").is_none(), "{t:?}: {}", a.output);
        assert_eq!(a, rec(t, 7), "{t:?} not deterministic");
        profile::verify(&a).unwrap();
        assert!(profile::verify(&forge(&a)).is_err());
    }
    // Spot checks that the outputs carry the real primitive's semantics.
    let m = rec(Topic::MerkleSync, 3).output;
    assert_eq!(m["root_a"], m["root_b"], "two-way sync converges");
    assert_eq!(m["items_a"].as_array().unwrap().len(), 11);
    let s = rec(Topic::Scrubber, 3).output;
    assert!(
        s["removed"].as_u64().unwrap() >= 2
            && !s["clean"].as_str().unwrap().contains("example.com")
    );
    let q = rec(Topic::QuarantineGate, 3).output;
    let mounted: Vec<bool> = q["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v[0].as_bool().unwrap())
        .collect();
    assert_eq!(mounted, vec![true, false, false, true]);
    let tb = rec(Topic::TombstoneBundle, 3).output;
    assert_eq!(
        (tb["revoked"].as_bool(), tb["remaining"].as_u64()),
        (Some(true), Some(0))
    );
    let acl = rec(Topic::NamespaceAcl, 3).output;
    let allowed: Vec<bool> = acl["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d[2].as_bool().unwrap())
        .collect();
    assert_eq!(allowed, vec![true, true, false, false, true, false]);
}

// ----------------------------------------------------------------------------- q0 frames

/// CAP-1170 CAP-1171 CAP-1173 CAP-1174 CAP-1175: zero-copy wire protocol and binary frame encoding.
/// Each topic's native binary artefact (sealed namespace item, 256 x 32-byte bucket table,
/// scrubbed bytes + count, verdict bytes, packed ternary outer delta) travels in an `NXMF`
/// frame of its kind with no JSON on the wire; decode returns a slice borrowed from the caller's
/// buffer (zero copy) equal to the artefact, which the topic's own reader accepts; flipped,
/// truncated, padded or wrong-kind frames are refused.
#[test]
fn profile_q0_binary_frames() {
    for t in topics(&[1, 2, 4, 5, 6]) {
        let input = profile::fixture(t, 11);
        let art = profile::artifact(t, &input).unwrap();
        assert!(
            serde_json::from_slice::<Value>(&art).is_err() || t == Topic::Scrubber,
            "{t:?}: artefact must be binary, not JSON"
        );
        let kind = profile::frame_kind(t);
        let buf = frame::encode(kind, &art).unwrap();
        let view = frame::decode(&buf, kind, 1 << 20).unwrap();
        assert_eq!(view, &art[..]);
        let (b0, b1) = (buf.as_ptr() as usize, buf.as_ptr() as usize + buf.len());
        assert!(
            (view.as_ptr() as usize) >= b0 && (view.as_ptr() as usize) + view.len() <= b1,
            "{t:?}: decode copied"
        );
        // The topic's reader accepts the decoded payload.
        match t {
            Topic::NamespaceAcl => {
                let keys = nexus_mesh::namespace::Keyring::new(nexus_mesh::sha256(&[
                    b"nexus-mesh-profile-fixture".as_slice(),
                    11u64.to_le_bytes().as_slice(),
                    b"master".as_slice(),
                ]));
                let ns = input["params"]["namespaces"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .next()
                    .unwrap()
                    .clone();
                assert_eq!(
                    keys.open(&ns, "profile-item", view).unwrap(),
                    b"namespace-sealed fixture item"
                );
            }
            Topic::MerkleSync => assert_eq!(view.len(), 256 * 32),
            Topic::Diloco => {
                let d = nexus_mesh::diloco::open(view, 3, &|_| true).unwrap();
                assert_eq!(d.delta.n as u64, input["n"].as_u64().unwrap());
            }
            _ => {}
        }
        let mut flipped = buf.clone();
        flipped[frame::HEADER_LEN] ^= 1;
        assert!(frame::decode(&flipped, kind, 1 << 20).is_err(), "{t:?}");
        assert!(frame::decode(&buf[..buf.len() - 1], kind, 1 << 20).is_err());
        let mut padded = buf.clone();
        padded.push(0);
        assert!(frame::decode(&padded, kind, 1 << 20).is_err());
        let other = if kind == frame::FrameKind::Rpc {
            frame::FrameKind::Skill
        } else {
            frame::FrameKind::Rpc
        };
        assert!(frame::decode(&buf, other, 1 << 20).is_err());
    }
}

// ----------------------------------------------------------------------------- q1 gate

/// CAP-1177 CAP-1178 CAP-1179 CAP-1180 CAP-1181 CAP-1182 CAP-1183 CAP-1184: deterministic pre-execution verifier invariant gate.
/// For all eight topics the invariant runs before the real mesh operation: well-formed fixtures
/// run and give the topic's real output; inputs with missing params, out-of-range sizes, unknown
/// peer indices, bad namespace names or oversize payloads are refused and the operation is
/// never executed (counter stays 0), deterministically for the same input.
#[test]
fn profile_q1_pre_execution_gate() {
    use std::cell::Cell;
    for t in ALL {
        let input = profile::fixture(t, 5);
        let ran = Cell::new(0);
        let out = gated_execute(
            &input,
            |i| {
                profile::invariant(t, i)
                    .map_err(|e| nexus_runtime::RuntimeError::Security(e.0.into()))
            },
            |i| {
                ran.set(ran.get() + 1);
                profile::run(t, i).unwrap()
            },
        )
        .unwrap();
        assert_eq!(out, rec(t, 5).output);
        assert_eq!(ran.get(), 1);
        let mut bad: Vec<Value> = Vec::new();
        let mut no_params = input.clone();
        no_params.as_object_mut().unwrap().remove("params");
        bad.push(no_params);
        let mut huge = input.clone();
        huge["pad"] = json!("x".repeat(70 * 1024));
        bad.push(huge);
        bad.push(json!([1, 2, 3]));
        let mut specific = input.clone();
        match t {
            Topic::NoiseMesh => specific["peers"] = json!(99),
            Topic::NamespaceAcl => specific["params"]["namespaces"]["team"] = json!([0, 7]),
            Topic::MerkleSync => specific["params"]["namespace"] = json!("../etc"),
            Topic::SkillCapsule => specific["claims"] = json!([]),
            Topic::Scrubber => specific["params"]["entropy_threshold_bits"] = json!(0.0),
            Topic::QuarantineGate => specific["benches"] = json!([[1.0]]),
            Topic::Diloco => specific["n"] = json!(1u64 << 30),
            Topic::TombstoneBundle => specific["params"]["issuer"] = json!("root"),
        }
        bad.push(specific);
        for b in &bad {
            let ran = Cell::new(0);
            let r = gated_execute(
                b,
                |i| {
                    profile::invariant(t, i)
                        .map_err(|e| nexus_runtime::RuntimeError::Security(e.0.into()))
                },
                |_| ran.set(1),
            );
            assert!(r.is_err(), "{t:?}: {b}");
            assert_eq!(ran.get(), 0, "{t:?}: operation ran on a refused input");
            assert_eq!(
                profile::invariant(t, b).unwrap_err(),
                profile::invariant(t, b).unwrap_err()
            );
        }
    }
}

// ----------------------------------------------------------------------------- q2 provenance

fn test_key() -> (Vec<u8>, String) {
    use ring::signature::KeyPair;
    let doc =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    (doc.as_ref().to_vec(), hex::encode(kp.public_key().as_ref()))
}

/// CAP-1186 CAP-1189 CAP-1190 CAP-1191: cryptographic SHA-256 / Ed25519 provenance binding.
/// Namespace-ACL decisions, scrubber results, quarantine verdicts and DiLoCo outer-delta
/// records are bound by an Ed25519 signature over the SHA-256 of their canonical JSON; the
/// binding verifies for the trusted signer, and fails for another signer, for a forged output
/// (which the topic's own re-run also rejects) and for an edited input.
#[test]
fn profile_q2_provenance() {
    let (pk8, pub_hex) = test_key();
    let (_, other_hex) = test_key();
    for t in topics(&[1, 4, 5, 6]) {
        let r = rec(t, 9);
        let b = bind_provenance(&r, &pk8).unwrap();
        verify_provenance(&r, &b, &pub_hex).unwrap();
        assert!(verify_provenance(&r, &b, &other_hex).is_err());
        let f = forge(&r);
        assert!(verify_provenance(&f, &b, &pub_hex).is_err(), "{t:?}");
        assert!(profile::verify(&f).is_err());
        let mut edited = r.clone();
        edited.input["seed"] = json!(10);
        assert!(verify_provenance(&edited, &b, &pub_hex).is_err());
    }
}

// ----------------------------------------------------------------------------- q3 SLA

/// CAP-1193 CAP-1194 CAP-1195 CAP-1196 CAP-1198 CAP-1199 CAP-1200: bounded memory and worst-case latency SLA enforcement.
/// For the config, ACL, sync, capsule, quarantine, DiLoCo and tombstone topics: the record is
/// admitted under a state-size bound and refused under a smaller one; N real re-runs finish
/// inside the deadline with identical outputs; a run longer than the step budget is refused
/// before it starts; and a deadline that passes stops the loop after at most one more step.
#[test]
fn profile_q3_bounded_sla() {
    for t in topics(&[0, 1, 2, 3, 5, 6, 7]) {
        let mut r = rec(t, 4);
        let size = serde_json::to_vec(&r).unwrap().len();
        let sla = BoundedSla {
            max_state_bytes: size + 64,
            max_steps: 4,
            deadline_ms: 30_000,
        };
        assert_eq!(sla.admit(&r).unwrap(), size);
        assert!(BoundedSla {
            max_state_bytes: size / 2,
            ..sla
        }
        .admit(&r)
        .is_err());
        let want = r.output.clone();
        let mut outs = Vec::new();
        assert_eq!(
            sla.run(&mut r, 3, |s| outs
                .push(profile::run(s.topic, &s.input).unwrap()))
                .unwrap(),
            3
        );
        assert!(outs.iter().all(|o| *o == want), "{t:?}");
        let mut count = 0;
        assert!(sla.run(&mut r, 5, |_| count += 1).is_err());
        assert_eq!(count, 0, "step budget is checked before running");
        let tight = BoundedSla {
            deadline_ms: 0,
            ..sla
        };
        let mut steps = 0;
        let e = tight.run(&mut r, 4, |s| {
            steps += 1;
            let _ = profile::run(s.topic, &s.input);
            std::thread::sleep(std::time::Duration::from_millis(2));
        });
        assert!(e.is_err());
        assert_eq!(steps, 1);
    }
}

// ----------------------------------------------------------------------------- q4 savepoints

/// CAP-1201 CAP-1202 CAP-1204 CAP-1205 CAP-1206 CAP-1207: transactional rollback and crash-recovery savepoint hook.
/// Config, ACL, capsule, scrubber, quarantine and DiLoCo records are savepointed; a bad change
/// (regressed params, re-run) is rolled back to the exact saved record; the latest savepoint
/// is persisted atomically, a half-written temp file from a "crash" is ignored, and the
/// recovered record still re-runs to the same output.
#[test]
fn profile_q4_savepoints() {
    let dir = scratch_dir("mesh_profile_savepoints").unwrap();
    for t in topics(&[0, 1, 3, 4, 5, 6]) {
        let good = rec(t, 21);
        let mut sp: Savepoints<Record> = Savepoints::new();
        let id = sp.savepoint(&good).unwrap();
        let mut bad = good.clone();
        bad.input["params"] = profile::regressed_params(t);
        bad.output = profile::run(t, &bad.input).unwrap();
        assert_ne!(
            bad.output, good.output,
            "{t:?}: regression must change the output"
        );
        sp.savepoint(&bad).unwrap();
        let back = sp.rollback_to(id).unwrap();
        assert_eq!(back, good);
        let path = dir.join(format!("{t:?}.sp"));
        sp.persist_latest(&path).unwrap();
        std::fs::write(path.with_extension("tmp"), b"half-written").unwrap();
        let rec2 = Savepoints::<Record>::recover(&path).unwrap();
        assert_eq!(rec2, good);
        profile::verify(&rec2).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ----------------------------------------------------------------------------- q6 tenant + hardware key

/// Test-only device sealer standing in for the TPM: AES-256-GCM under a per-"device" secret.
/// On the owner's PC the same trait is implemented by the TPM 2.0 (nexus_mesh::hwkey, FM-PC-13).
struct DeviceSealer([u8; 32]);

impl nexus_mesh::hwkey::Sealer for DeviceSealer {
    fn kind(&self) -> &'static str {
        "device-test"
    }
    fn seal(&self, key: &[u8; 32]) -> nexus_mesh::Result<Vec<u8>> {
        use ring::aead::*;
        let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.0).unwrap());
        let mut n = [0u8; 12];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut n).unwrap();
        let mut buf = key.to_vec();
        k.seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::empty(), &mut buf)
            .unwrap();
        let mut out = n.to_vec();
        out.extend_from_slice(&buf);
        Ok(out)
    }
    fn unseal(&self, blob: &[u8]) -> nexus_mesh::Result<[u8; 32]> {
        use ring::aead::*;
        if blob.len() != 12 + 32 + 16 {
            return Err(nexus_mesh::MeshError("tpm_unseal"));
        }
        let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.0).unwrap());
        let mut buf = blob[12..].to_vec();
        let n = Nonce::try_assume_unique_for_key(&blob[..12]).unwrap();
        let p = k
            .open_in_place(n, Aad::empty(), &mut buf)
            .map_err(|_| nexus_mesh::MeshError("tpm_unseal"))?;
        let mut o = [0u8; 32];
        o.copy_from_slice(&p[..32]);
        Ok(o)
    }
}

/// CAP-1217 CAP-1218 CAP-1219 CAP-1220 CAP-1221 CAP-1222 CAP-1223 CAP-1224: multi-tenant namespace and hardware key isolation boundary.
/// For all eight topics: the tenancy root key is the mesh master key sealed by the device sealer
/// (the hwkey path a TPM serves on Windows): on disk only the sealed blob exists, another device
/// cannot unseal it, and reloading gives the same keys. Two tenants store their own topic
/// record under the same logical key; each reads only its own, another workspace reads
/// nothing, keys are HMAC-namespaced, and a sealed record moved across tenants or altered
/// fails to open; tenant A's regressed change leaves tenant B's record untouched.
#[test]
fn profile_q6_tenant_and_hardware_key() {
    use nexus_runtime::tenancy::*;
    let dir = scratch_dir("mesh_profile_tenant").unwrap();
    let blob = dir.join("master.key.sealed");
    let device = DeviceSealer([0x42; 32]);
    let master = nexus_mesh::hwkey::load_master(&blob, &device).unwrap();
    assert_ne!(
        std::fs::read(&blob).unwrap(),
        master.to_vec(),
        "raw key never on disk"
    );
    assert_eq!(
        nexus_mesh::hwkey::load_master(&blob, &device).unwrap(),
        master
    );
    assert!(
        nexus_mesh::hwkey::load_master(&blob, &DeviceSealer([0x43; 32])).is_err(),
        "another device cannot unseal"
    );
    let root = RootKey::from_bytes(master);
    for t in ALL {
        let state = rec(t, 13);
        let a = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1").unwrap());
        let b = ScopeKeys::derive(&root, &TenantScope::new("globex", "ws-1").unwrap());
        let c = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-2").unwrap());
        let mut sa = state.clone();
        sa.input["params"] = profile::regressed_params(t);
        sa.output = profile::run(t, &sa.input).unwrap();
        let enc = |r: &Record| serde_json::to_vec(r).unwrap();
        let mut v = TenantVault::new();
        v.put(&a, "mesh/topic", &enc(&sa)).unwrap();
        v.put(&b, "mesh/topic", &enc(&state)).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v.get(&a, "mesh/topic").unwrap().unwrap(), enc(&sa));
        assert_eq!(
            v.get(&b, "mesh/topic").unwrap().unwrap(),
            enc(&state),
            "{t:?}: tenant B changed"
        );
        assert!(v.get(&c, "mesh/topic").unwrap().is_none());
        let (na, nb) = (
            a.namespaced("mesh/topic").unwrap(),
            b.namespaced("mesh/topic").unwrap(),
        );
        assert_ne!(na, nb);
        assert!(!na.contains("mesh"));
        let moved = v.raw(&na).unwrap().to_vec();
        assert!(b.open(&moved).is_err());
        let mut flipped = moved.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(a.open(&flipped).is_err());
        let back: Record = serde_json::from_slice(&a.open(&moved).unwrap()).unwrap();
        profile::verify(&back).unwrap();
        // Same derivation after the sealed key is reloaded from disk.
        let again = ScopeKeys::derive(
            &RootKey::from_bytes(nexus_mesh::hwkey::load_master(&blob, &device).unwrap()),
            a.scope(),
        );
        assert_eq!(again.namespaced("mesh/topic").unwrap(), na);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ----------------------------------------------------------------------------- q7 canary

/// CAP-1225 CAP-1226 CAP-1227 CAP-1228 CAP-1229 CAP-1230 CAP-1231 CAP-1232: automated canary regression and self-healing fallback loop.
/// For all eight topics a new params version (config, ACL, sync namespace, build stamp,
/// scrubber policy, quarantine thresholds, DiLoCo error feedback, tombstone issuer) is rolled
/// out only if it reproduces every canary (fixture input, expected real output): an equivalent
/// version is accepted, the regressed version fails the canaries and the current version stays
/// in service, which then still answers the canaries correctly.
#[test]
fn profile_q7_canary_fallback() {
    for t in ALL {
        let canaries: Vec<(Value, Value)> = [31u64, 32, 33]
            .iter()
            .map(|s| {
                let r = rec(t, *s);
                (r.input, r.output)
            })
            .collect();
        let current = canaries[0].0["params"].clone();
        let eval = |params: &Value, input: &Value| {
            let mut i = input.clone();
            i["params"] = params.clone();
            profile::run(t, &i).unwrap()
        };
        let (kept, rep) = canary_guard(&current, &current.clone(), &canaries, eval);
        assert!(rep.accepted, "{t:?}");
        assert_eq!(kept, current);
        let bad = profile::regressed_params(t);
        let (kept, rep) = canary_guard(&current, &bad, &canaries, eval);
        assert!(!rep.accepted, "{t:?}: regression slipped through");
        assert!(!rep.failed_canaries.is_empty());
        assert_eq!(kept, current, "{t:?}: fallback keeps the current version");
        assert!(canaries.iter().all(|(i, o)| eval(&kept, i) == *o));
    }
}

// ----------------------------------------------------------------------------- q8 power

fn fake_root(
    tag: &str,
    avail_kb: u64,
    total_kb: u64,
    temp_mc: i64,
    passive_mc: i64,
    battery: Option<(&str, u8)>,
) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "nexus_fmv_meshpower_{tag}_{}_{n}",
        std::process::id()
    ));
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

/// Runs `n` real topic operations on `n` worker threads at once and returns how many records
/// came back verified, plus the largest number of workers that were active together.
fn run_parallel(t: Topic, n: usize) -> (usize, usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (active, peak, ok) = (
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    );
    std::thread::scope(|s| {
        for i in 0..n {
            let (active, peak, ok) = (&active, &peak, &ok);
            s.spawn(move || {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                let r = rec(t, 100 + i as u64);
                if profile::verify(&r).is_ok() {
                    ok.fetch_add(1, Ordering::SeqCst);
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (ok.into_inner(), peak.into_inner())
}

/// CAP-1233 CAP-1234 CAP-1235 CAP-1236 CAP-1237 CAP-1238 CAP-1239 CAP-1240: adaptive hardware proprioception and power-budget scaling.
/// For all eight topics, the number of mesh operations run in parallel (config parses, ACL
/// evaluations, bundle syncs, capsule builds, scrub passes, quarantine imports, DiLoCo rounds,
/// tombstone applications) follows the shared power policy on fake sysfs trees for ample,
/// low-RAM, warm, hot, discharging and charging machines; exactly the allowed number of real
/// operations run, never more workers at once than allowed, and every result verifies.
#[test]
fn profile_q8_power_budget() {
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
    let requested = 8;
    for t in ALL {
        for (tag, a, tot, temp, pass, bat, want) in cases {
            let root = fake_root(tag, a, tot, temp, pass, bat);
            let h = read_headroom_from(&root);
            assert!(h.measured);
            let s = scale(&h, 8);
            assert_eq!(s.width_factor, want, "{tag}: {:?}", s.reasons);
            let allowed = s.allowed(requested);
            assert_eq!(
                allowed,
                ((requested as f32 * want) as usize).clamp(1, requested)
            );
            let (ok, peak) = run_parallel(t, allowed);
            assert_eq!(ok, allowed, "{t:?} {tag}");
            assert!(peak <= allowed, "{t:?} {tag}: {peak} workers > {allowed}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }
    assert!((0.25..=1.0).contains(&current_scale().width_factor));
}

// ----------------------------------------------------------------------------- q9 divergence

/// CAP-1241 CAP-1242 CAP-1243 CAP-1244 CAP-1245: cross-slice epistemic uncertainty and divergence scoring.
/// Replicas of the config, ACL, Merkle sync, capsule and scrubber topics that saw the same
/// input give identical outputs and score zero epistemic divergence; lagging replicas (fewer
/// peers / claims / tokens) diverge, and their epistemic score equals an independent
/// per-dimension variance of their real outputs' feature vectors and grows with the lag.
#[test]
fn profile_q9_divergence() {
    use nexus_runtime::uncertainty::vector_divergence;
    for t in topics(&[0, 1, 2, 3, 4]) {
        let input = profile::fixture(t, 17);
        let same = profile::node_views(t, &input, &[0, 0, 0]).unwrap();
        assert_eq!(
            vector_divergence(&same, None).unwrap().epistemic,
            0.0,
            "{t:?}"
        );
        let lag1 = profile::node_views(t, &input, &[0, 0, 1]).unwrap();
        let lag2 = profile::node_views(t, &input, &[0, 1, 2]).unwrap();
        let (u1, u2) = (
            vector_divergence(&lag1, None).unwrap(),
            vector_divergence(&lag2, None).unwrap(),
        );
        // Independent reference: plain loops in f64.
        let reference = |states: &[Vec<f32>]| {
            let (k, d) = (states.len() as f64, states[0].len());
            let mut e = 0f64;
            for j in 0..d {
                let m: f64 = states.iter().map(|s| s[j] as f64).sum::<f64>() / k;
                e += states
                    .iter()
                    .map(|s| (s[j] as f64 - m).powi(2))
                    .sum::<f64>()
                    / k;
            }
            e / d as f64
        };
        assert!((u2.epistemic - reference(&lag2)).abs() < 1e-9, "{t:?}");
        assert!(
            u1.epistemic > 0.0 && u2.epistemic > 0.0,
            "{t:?}: lagging replicas must diverge"
        );
        assert!(
            u2.epistemic >= u1.epistemic * 0.999,
            "{t:?}: {} < {}",
            u2.epistemic,
            u1.epistemic
        );
    }
}

// ----------------------------------------------------------------------------- q5 telemetry

/// Shared telemetry check (same contract as the Domain XI helper): serves the runtime router with
/// a management token, opens `GET /v1/nexus/telemetry/stream?topics=<topic>` (401 without the
/// token, 400 for a bad filter), runs `op` (a real mesh operation that publishes through the
/// nexus-mesh sink the router installs), and returns the first event of that topic whose id
/// passes `want_id`. Also checks the 60 Hz limit per (topic, id) on a burst.
fn mesh_check_telemetry(
    topic: &'static str,
    op: Box<dyn FnOnce() + Send>,
    want_id: fn(&str) -> bool,
) -> Value {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use nexus_runtime::telemetry_bus::*;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let dir = std::env::temp_dir().join(format!(
            "nexus_fmv_meshtel_{}_{}",
            std::process::id(),
            topic
        ));
        let _ = std::fs::create_dir_all(&dir);
        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some("fmv-mesh-tel".into());
        let app = build_router(std::sync::Arc::new(st));
        assert!(
            nexus_mesh::telemetry::enabled(),
            "router installs the mesh sink"
        );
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
            .bearer_auth("fmv-mesh-tel")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status().as_u16(), 400);
        let mut resp = client
            .get(&url)
            .query(&[("topics", topic)])
            .bearer_auth("fmv-mesh-tel")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        // Bus position before the operation: the desktop / CLI polling page must show the event after it.
        let before = since(0, &[], 0).1;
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
                    let v: Value = serde_json::from_str(data).unwrap();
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
        // Desktop Live telemetry tab + CLI tail read GET /v1/nexus/telemetry/recent (bridge action telemetryRecent):
        // token required, the filtered page holds this operation's event after the cursor.
        let recent_url = format!("{base}/v1/nexus/telemetry/recent");
        assert_eq!(
            client
                .get(&recent_url)
                .query(&[("topics", topic)])
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        let page: Value = client
            .get(&recent_url)
            .query(&[("topics", topic), ("after", &before.to_string())])
            .bearer_auth("fmv-mesh-tel")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let evs = page["events"].as_array().unwrap();
        assert!(evs
            .iter()
            .all(|e| e["topic"] == topic && e["seq"].as_u64().unwrap() > before));
        // The page is capped and newest-first, and one operation can publish several events of the topic (the ACL
        // probe emits team/ops/personal): the page must hold the streamed event OR a later one this check accepts
        // (Windows PC pass 2026-12-08: only later acl events were on the page).
        assert!(
            evs.iter()
                .any(|e| e["seq"] == found["seq"] || e["id"].as_str().is_some_and(want_id)),
            "desktop page misses the streamed event: {page}"
        );
        let opts = nexus_runtime::telemetry_tail::TailOptions {
            url: base.clone(),
            topics: topic.to_string(),
            interval_ms: 100,
            polls: Some(1),
            stats: false,
        };
        let mut out = Vec::new();
        assert!(
            nexus_runtime::telemetry_tail::tail(&opts, Some("fmv-mesh-tel"), &mut out)
                .await
                .unwrap()
                >= 1
        );
        let line = format!(" {topic} {} ", found["id"].as_str().unwrap());
        assert!(
            String::from_utf8(out).unwrap().contains(&line),
            "CLI tail misses {line}"
        );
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

/// A real Noise_IK handshake between two CA-certified nodes over loopback TCP.
fn noise_handshake() -> [u8; 32] {
    use nexus_mesh::identity::{MeshIdentity, NodeCert, Role};
    use nexus_mesh::transport::{self, Local, NoiseKey};
    let ca = MeshIdentity::generate().unwrap();
    let now = nexus_mesh::now_ms();
    let mk = || {
        let id = MeshIdentity::generate().unwrap();
        let cert = NodeCert::issue(
            &ca,
            &id.public_key(),
            "n",
            vec!["team".into()],
            true,
            Role::Member,
            now - 1000,
            now + 3_600_000,
        )
        .unwrap();
        (id, cert, NoiseKey::generate().unwrap())
    };
    let ((ia, ca_cert_a, na), (ib, cb, nb)) = (mk(), mk());
    let (apk, bpk, ca_pk) = (ia.public_key(), ib.public_key(), ca.public_key());
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let bnoise_pub = nb.public();
    let server = std::thread::spawn(move || {
        let allowed = |pk: &[u8; 32]| *pk == apk;
        let local = Local {
            id: &ib,
            cert: &cb,
            noise: &nb,
            ca: ca_pk,
            allowed: &allowed,
            now_ms: nexus_mesh::now_ms(),
        };
        let (s, _) = l.accept().unwrap();
        transport::accept(s, &local).unwrap().peer.pubkey
    });
    let allowed = |pk: &[u8; 32]| *pk == bpk;
    let local = Local {
        id: &ia,
        cert: &ca_cert_a,
        noise: &na,
        ca: ca_pk,
        allowed: &allowed,
        now_ms: nexus_mesh::now_ms(),
    };
    let ch = transport::connect(
        std::net::TcpStream::connect(addr).unwrap(),
        &local,
        &bnoise_pub,
        &bpk,
    )
    .unwrap();
    assert_eq!(server.join().unwrap(), apk);
    ch.peer.pubkey
}

/// CAP-1209 CAP-1210 CAP-1211 CAP-1212 CAP-1213 CAP-1214 CAP-1215 CAP-1216: real-time desktop UI and CLI telemetry for the eight mesh topics.
/// (Related, NOT verified by this test: CAP-215 - its title is the publish-preview panel, not telemetry. The desktop
/// window itself is PC check FM-PC-XI-12; the panel's parse/merge logic is claude-ui/tests/telemetry.test.ts.)
/// Each of the eight mesh topics publishes live from its real operation through the nexus-mesh
/// telemetry sink the runtime installs: an authenticated Noise_IK handshake (mesh.noise),
/// namespace ACL decisions (mesh.acl), bundle sync item counts (mesh.sync), capsule builds
/// (mesh.skill), scrub redaction counts (mesh.scrub), quarantine verdicts (mesh.quarantine),
/// sealed DiLoCo outer deltas (mesh.diloco) and tombstone removals (mesh.tombstone); a client
/// receives each event over the management-protected SSE route `/v1/nexus/telemetry/stream`
/// with the topic filter, 60 Hz limiting per (topic, id), coalesced counts and the final event; the same
/// event is on the token-protected polling page `/v1/nexus/telemetry/recent` that the desktop Runtime > Live
/// telemetry tab reads (bridge action telemetryRecent), and `nexus-runtime telemetry tail` prints it.
#[test]
fn profile_q5_telemetry_stream() {
    let v = mesh_check_telemetry(
        "mesh.noise",
        Box::new(|| {
            noise_handshake();
        }),
        |_| true,
    );
    assert!(v["value"].as_f64().unwrap() > 0.0 && v["done"] == json!(true));
    let v = mesh_check_telemetry(
        "mesh.acl",
        Box::new(|| {
            rec(Topic::NamespaceAcl, 41);
        }),
        |id| ["team", "ops", "personal"].contains(&id),
    );
    assert!(matches!(v["value"].as_f64(), Some(x) if x == 0.0 || x == 1.0));
    let v = mesh_check_telemetry(
        "mesh.sync",
        Box::new(|| {
            rec(Topic::MerkleSync, 42);
        }),
        |id| id == "team",
    );
    assert!(
        v["value"].as_f64().unwrap() >= 1.0
            && v["total"].as_f64().unwrap() >= v["value"].as_f64().unwrap()
    );
    let v = mesh_check_telemetry(
        "mesh.skill",
        Box::new(|| {
            rec(Topic::SkillCapsule, 43);
        }),
        |id| id == "rust-safety",
    );
    assert!(v["value"].as_f64().unwrap() > 100.0);
    let v = mesh_check_telemetry(
        "mesh.scrub",
        Box::new(|| {
            rec(Topic::Scrubber, 44);
        }),
        |id| id == "text",
    );
    assert!(v["value"].as_f64().unwrap() >= 0.0);
    let v = mesh_check_telemetry(
        "mesh.quarantine",
        Box::new(|| {
            rec(Topic::QuarantineGate, 45);
        }),
        |_| true,
    );
    assert!(matches!(v["value"].as_f64(), Some(x) if x == 0.0 || x == 1.0));
    let v = mesh_check_telemetry(
        "mesh.diloco",
        Box::new(|| {
            profile::artifact(Topic::Diloco, &profile::fixture(Topic::Diloco, 46)).unwrap();
        }),
        |id| id == "cell-0",
    );
    assert!(v["value"].as_f64().unwrap() > 0.0 && v["total"].as_f64().unwrap() >= 2048.0);
    let v = mesh_check_telemetry(
        "mesh.tombstone",
        Box::new(|| {
            rec(Topic::TombstoneBundle, 47);
        }),
        |_| true,
    );
    assert!(v["value"].as_f64().unwrap() >= 1.0, "{v}");
}

/// CAP-215: publish-preview diff inspector, desktop side: the routes the desktop Runtime > Publish preview tab calls
/// (bridge actions meshSkillPreview / meshSkillApprove) return every exported line with the digest, need the
/// management token, refuse an approval that is not confirmed or names another digest, and sign with the node's
/// mesh key only for the exact preview; the publish gate then accepts that approval and refuses it for another capsule.
/// (The CLI side is cap215_publish_preview_requires_signed_approval in nexus-mesh fourth_mode_mesh_more_caps.rs.)
#[test]
fn cap215_publish_preview_over_http_and_desktop() {
    use base64::Engine as _;
    use nexus_mesh::config::MeshConfig;
    use nexus_mesh::identity::MeshIdentity;
    use nexus_mesh::store::Claim;
    use nexus_mesh::{cas::Registry, memaudit, preview, skill::Builder};
    use nexus_runtime::server::{build_router, RuntimeAppState};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!("nexus_fmv_cap215_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".nexus-mesh")).unwrap();
        let me = MeshIdentity::generate().unwrap();
        std::fs::write(dir.join(".nexus-mesh/identity.pk8"), me.pkcs8()).unwrap();
        std::fs::write(dir.join(".nexus-mesh/master.key"), [7u8; 32]).unwrap();
        let (ca, peer) = (MeshIdentity::generate().unwrap(), MeshIdentity::generate().unwrap());
        let toml = format!(
            "enabled = true\n[node]\ntrusted_cluster_ca_pubkey = \"{}\"\n[[peers]]\nnode_pubkey = \"{}\"\n[namespaces.team]\npeers = [\"{}\"]\nallow_export = true\n",
            ca.public_hex(),
            peer.public_hex(),
            peer.public_hex()
        );
        std::fs::write(dir.join(".nexus-mesh/nexus-mesh.toml"), &toml).unwrap();
        let cfg = MeshConfig::parse(&toml).unwrap();
        let build = |obj: &str| {
            Builder::new("tls-tips", "1.0", "team", &["security"])
                .claim(Claim { subject: "tls".into(), predicate: "min_version".into(), object: obj.into(), valid_from_ms: 0, tags: vec![] })
                .build(&me, &cfg, 1_765_000_000_000)
                .unwrap()
                .0
        };
        let (cap, cap2) = (build("1.3"), build("1.2"));
        let b64 = base64::engine::general_purpose::STANDARD.encode(&cap);

        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some("cap215".into());
        let app = build_router(std::sync::Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: Value, auth: bool| {
            let mut r = client.post(format!("{base}{path}")).json(&body);
            if auth {
                r = r.bearer_auth("cap215");
            }
            async move {
                let r = r.send().await.unwrap();
                let s = r.status().as_u16();
                (s, r.json::<Value>().await.unwrap_or(Value::Null))
            }
        };
        assert_eq!(post("/v1/nexus/skills/preview", json!({"capsule_b64": b64}), false).await.0, 401);
        let (s, pv) = post("/v1/nexus/skills/preview", json!({"capsule_b64": b64}), true).await;
        assert_eq!(s, 200, "{pv}");
        let local = preview::build(&cap).unwrap();
        assert_eq!(pv["digest"], local.digest.as_str());
        assert_eq!(pv["capsule_id"], local.capsule_id.as_str());
        let lines = pv["lines"].as_array().unwrap();
        assert!(lines.iter().any(|l| l["kind"] == "claim" && l["text"] == "tls | min_version | 1.3"));
        assert!(lines.iter().any(|l| l["kind"] == "tag" && l["text"] == "security"));
        // Default deny: not confirmed, or a digest the runtime did not build, is refused; nothing is signed.
        let (s, e) = post("/v1/nexus/skills/approve", json!({"capsule_b64": b64, "digest": local.digest}), true).await;
        assert_eq!((s, e["error"].as_str()), (400, Some("approval_not_confirmed")));
        let other = preview::build(&cap2).unwrap().digest;
        let (s, e) = post("/v1/nexus/skills/approve", json!({"capsule_b64": b64, "digest": other, "confirmed": true}), true).await;
        assert_eq!((s, e["error"].as_str()), (400, Some("preview_digest_mismatch")));
        assert_eq!(post("/v1/nexus/skills/approve", json!({"capsule_b64": b64, "digest": local.digest, "confirmed": true}), false).await.0, 401);
        let (s, a) = post("/v1/nexus/skills/approve", json!({"capsule_b64": b64, "digest": local.digest, "confirmed": true}), true).await;
        assert_eq!(s, 200, "{a}");
        let approval: preview::Approval = serde_json::from_value(a["approval"].clone()).unwrap();
        assert_eq!(approval.approver, me.public_hex());
        let reg = Registry::open(&dir.join("registry")).unwrap();
        let approvers = [me.public_key()];
        let clean = memaudit::AuditReport::default();
        assert_eq!(preview::publish(&reg, &cap2, Some(&approval), &approvers, &clean).unwrap_err().0, "approval_mismatch");
        assert_eq!(preview::publish(&reg, &cap, Some(&approval), &approvers, &clean).unwrap().capsule_id, local.capsule_id);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    });
}
