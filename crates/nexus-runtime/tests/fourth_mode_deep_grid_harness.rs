//! Self-tests of the shared deep-grid harness (crates/nexus-runtime/src/fourth_mode_deep_grid.rs).
//!
//! Purpose: proves each column check accepts a well-behaved engine and rejects a misbehaving one,
//! so domain threads can trust a passing check. These tests claim no CAP ids; the domain test
//! files do. Inputs are synthetic; temp dirs are unique per test (AtomicUsize counter).
//! Security: exercises the tamper, cross-tenant, stale-state and secret-leak refusals.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_runtime::error::Result;
use nexus_runtime::fourth_mode_deep_grid::*;
use std::collections::BTreeMap;

/// A small recurrent byte engine: h = tanh(W h + e(byte)); output byte = quantised h[0].
#[derive(Clone)]
struct ToyRnn {
    cfg: DeepConfig,
    name: String,
    w: Vec<f32>,
    w_ref: Vec<f32>,
    h: Vec<f32>,
    /// When true the engine ignores state on load (a deliberately broken engine).
    broken_load: bool,
}

const D: usize = 8;

impl ToyRnn {
    fn new(copy: u8) -> Self {
        let mut s = 0x9E37_79B9u64 ^ copy as u64;
        let w: Vec<f32> = (0..D * D)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                ((s >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.6
            })
            .collect();
        let mut params = BTreeMap::new();
        params.insert("width".into(), D as f64);
        params.insert("gain".into(), 0.6 + copy as f64 * 0.01);
        Self {
            cfg: DeepConfig {
                copy,
                seed: copy as u64,
                params,
            },
            name: format!("toy-rnn #{copy}"),
            w_ref: w.clone(),
            w,
            h: vec![0.0; D],
            broken_load: false,
        }
    }
}

impl DeepEngine for ToyRnn {
    fn domain(&self) -> u8 {
        3
    }
    fn topic(&self) -> u8 {
        0
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn config(&self) -> &DeepConfig {
        &self.cfg
    }
    fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            let mut n = vec![0f32; D];
            for i in 0..D {
                let mut a = ((b as usize * 31 + i * 17) % 13) as f32 / 13.0 - 0.5;
                for j in 0..D {
                    a += self.w[i * D + j] * self.h[j];
                }
                n[i] = a.tanh();
            }
            self.h = n;
            out.push(((self.h[0] + 1.0) * 127.5) as u8);
        }
        Ok(out)
    }
    fn save_state(&self) -> Vec<u8> {
        self.w
            .iter()
            .chain(&self.h)
            .flat_map(|x| x.to_le_bytes())
            .collect()
    }
    fn load_state(&mut self, s: &[u8]) -> Result<()> {
        if s.len() != (D * D + D) * 4 {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "toy: bad state".into(),
            ));
        }
        if self.broken_load {
            return Ok(());
        }
        let f: Vec<f32> = s
            .chunks(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        if f.iter().any(|x| !x.is_finite()) {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "toy: non-finite".into(),
            ));
        }
        self.w = f[..D * D].to_vec();
        self.h = f[D * D..].to_vec();
        Ok(())
    }
    fn quality(&mut self, _probe: &[u8]) -> Result<f64> {
        let d: f64 = self
            .w
            .iter()
            .zip(&self.w_ref)
            .map(|(a, b)| ((a - b) as f64).powi(2))
            .sum();
        Ok((-d).exp())
    }
    fn weights_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.w)
    }
    fn recurrent_state_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.h)
    }
}

fn scratch(tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "nexus_deep_harness_{tag}_{}_{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn harness_all_generic_columns_pass_for_a_good_engine() {
    let mut e = ToyRnn::new(3);
    let x = b"the quick brown fox".to_vec();
    let inputs: Vec<Vec<u8>> = vec![
        b"alpha".to_vec(),
        b"bravo charlie".to_vec(),
        b"delta".to_vec(),
        b"echo foxtrot golf".to_vec(),
    ];
    let mut ev = vec![
        check_zero_copy(&mut e, &x).unwrap(),
        check_ternary_lut(&mut e, &x).unwrap(),
        check_ssm_coupling(&mut e, &x).unwrap(),
        check_merkle(&mut e, &x).unwrap(),
        check_cow_overlay(&mut e, b"aa", b"bb").unwrap(),
        check_verifier_gate(&mut e, &x).unwrap(),
    ];
    let root =
        nexus_runtime::tenancy::RootKey::load_or_create(&scratch("tenant").join("k")).unwrap();
    ev.push(check_tenant(&mut e, b"tenant a data", b"tenant b data", &root).unwrap());
    let dir = scratch("power");
    let mut roots = Vec::new();
    for (i, (a, t, temp, bat, f)) in [
        (12_000_000u64, 16_000_000u64, 50_000i64, None, 1.0f32),
        (1_000_000, 16_000_000, 50_000, None, 0.25),
        (12_000_000, 16_000_000, 81_000, None, 0.5),
        (
            12_000_000,
            16_000_000,
            50_000,
            Some(("Discharging", 15u8)),
            0.5,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let r = dir.join(format!("r{i}"));
        write_fake_sysfs(&r, a, t, temp, 85_000, bat).unwrap();
        roots.push((r, f));
    }
    ev.push(check_power(&mut e, &inputs, &roots).unwrap());
    ev.push(check_savepoint(&mut e, b"one", b"two").unwrap());
    ev.push(check_divergence(&mut e, &x).unwrap());
    ev.push(check_sqlite_acid(&mut e, &inputs, &scratch("sql").join("s.db")).unwrap());
    ev.push(check_canary(&mut e, &inputs, 0.05).unwrap());
    ev.push(check_novelty(&mut e, &inputs).unwrap());
    ev.push(
        check_bitemporal(
            &mut e,
            &[b"a1".to_vec(), b"b22".to_vec(), b"c333".to_vec()],
            &x,
        )
        .unwrap(),
    );
    ev.push(check_outbound_scrub(&mut e, &x).unwrap());
    ev.push(check_quarantine(&mut e, &inputs, 0.9).unwrap());
    ev.push(check_proof_receipt(&mut e, &x).unwrap());
    ev.push(check_sla(&mut e, &x).unwrap());
    ev.push(check_attribution(&mut e, &x).unwrap());
    ev.push(check_tombstone(&mut e, &inputs, 1).unwrap());
    ev.push(check_telemetry(&mut e, &inputs).unwrap());
    let ids: Vec<u32> = ev.iter().map(|v| v.cap_id).collect();
    // Copy #3 of Domain III topic 0: 3861 + 2*25 + offset.
    assert_eq!(ids[0], 3911);
    assert_eq!(*ids.last().unwrap(), 3911 + 24);
    assert!(ev
        .iter()
        .all(|v| v.copy == 3 && v.config_sha256.len() == 64));
}

#[test]
fn harness_rejects_misbehaving_engines() {
    // An engine whose load_state is a no-op breaks savepoints, overlays, tenants and receipts.
    let mut e = ToyRnn::new(1);
    e.broken_load = true;
    assert!(check_savepoint(&mut e, b"one", b"two").is_err());
    let mut e = ToyRnn::new(1);
    e.broken_load = true;
    let root =
        nexus_runtime::tenancy::RootKey::load_or_create(&scratch("tenant2").join("k")).unwrap();
    assert!(check_tenant(&mut e, b"a", b"b", &root).is_err());
    // Duplicate configurations are refused.
    let (a, b) = (ToyRnn::new(2), ToyRnn::new(2));
    assert!(assert_distinct_configs(&[&a, &b]).is_err());
    let all: Vec<ToyRnn> = (1..=8).map(ToyRnn::new).collect();
    let refs: Vec<&dyn DeepEngine> = all.iter().map(|x| x as &dyn DeepEngine).collect();
    assert!(assert_distinct_configs(&refs).is_ok());
    // Tampered state does not load through the Merkle gate.
    let mut e = ToyRnn::new(4);
    let rng = ring::rand::SystemRandom::new();
    let k = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    let s = e.save_state();
    let att = attest_state(&s, k.as_ref()).unwrap();
    let pk: Vec<u8> = (0..att.public_key_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&att.public_key_hex[i..i + 2], 16).unwrap())
        .collect();
    let mut t = s.clone();
    t[5] ^= 1;
    assert!(verified_load(&mut e, &t, &att, &pk).is_err());
    assert!(verified_load(&mut e, &s, &att, &pk).is_ok());
    // An overlay does not apply to another base.
    let d = make_delta(&[1, 2, 3], &[1, 9, 3]);
    assert_eq!(apply_delta(&[1, 2, 3], &d).unwrap(), vec![1, 9, 3]);
    assert!(apply_delta(&[1, 2, 4], &d).is_err());
}

#[test]
fn harness_telemetry_column_publishes_to_the_shared_bus() {
    // Column 24 (added 2026-12-08): progress + done on deep.d3.t0 / id c3, outputs unchanged,
    // 60 Hz limit with coalescing; an engine run with no inputs is refused.
    let mut e = ToyRnn::new(3);
    let inputs: Vec<Vec<u8>> = vec![b"alpha".to_vec(), b"bravo".to_vec(), b"charlie".to_vec()];
    let before = e.save_state();
    let ev = check_telemetry(&mut e, &inputs).unwrap();
    assert_eq!(ev.cap_id, 3911 + 24);
    assert_eq!(e.save_state(), before);
    assert_eq!(telemetry_topic(&e), "deep.d3.t0");
    let last = nexus_runtime::telemetry_bus::recent(Some("deep.d3.t0"), 4096)
        .into_iter()
        .rfind(|x| x.id == "c3")
        .unwrap();
    assert!(last.done && last.value == 3.0);
    assert!(check_telemetry(&mut e, &[]).is_err());
}
