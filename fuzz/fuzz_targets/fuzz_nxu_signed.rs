//! Fuzz target: signed `.nxu` updates built from fuzzer-chosen shapes and
//! values (roadmap NT-02). Random bytes almost never carry a valid Ed25519
//! signature, so this target signs what the fuzzer chooses with a throwaway
//! key and drives the checks AFTER the signature: base match, tensor set,
//! shapes, finite / bounded values, the norm cap, the dense expansion and the
//! robust aggregator (all three methods, with and without a reference, on the
//! dense and the factored path).
//! Every step must return `Ok` or an error, never panic (CWE-20, CWE-400).

#![no_main]

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nexus_runtime::aggregate::{aggregate, Candidate, Method, Params, TargetDelta};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::native_io::{encode, Dt};
use nexus_runtime::nxu::{self, BaseView, VerifyPolicy};

const NOW: i64 = 1_800_000_000;
const T: &str = "model.layers.0.self_attn.q_proj";
const SHA: &str = "abababababababababababababababababababababababababababababababab";

/// One throwaway key per fuzz process, in the temp folder (never a user key).
fn key() -> &'static SigningKey {
    static K: OnceLock<SigningKey> = OnceLock::new();
    K.get_or_init(|| {
        let p = std::env::temp_dir()
            .join(format!("nexus_fuzz_nxu_{}", std::process::id()))
            .join("ed25519.pk8");
        SigningKey::load_or_create_at(&p).expect("throwaway key")
    })
}

struct Base {
    shapes: HashMap<String, Vec<usize>>,
    norm: f64,
}

impl BaseView for Base {
    fn sha256(&self) -> &str {
        SHA
    }
    fn arch(&self) -> Option<&str> {
        Some("llama")
    }
    fn params(&self) -> Option<u64> {
        Some(1000)
    }
    fn shape(&self, name: &str) -> Option<Vec<usize>> {
        self.shapes.get(name).cloned()
    }
    fn frobenius(&self, name: &str) -> Option<f64> {
        self.shapes.get(name).map(|_| self.norm)
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let r = (data[0] % 8) as usize + 1;
    let out = (data[1] % 16) as usize + 1;
    let inp = (data[2] % 16) as usize + 1;
    let flags = data[3];
    let alpha_milli = 1 + (data[4] as u64) * 997;
    let mut vals = data[5..]
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]));
    let mut take = |n: usize| -> Vec<f32> { (0..n).map(|_| vals.next().unwrap_or(0.0)).collect() };
    let a = take(r * inp);
    let b = take(out * r);
    let b_dt = if flags & 1 != 0 { Dt::F16 } else { Dt::F32 };
    let tensors = vec![
        nxu::AdapterTensor {
            name: format!("{T}.lora_A.weight"),
            dtype: Dt::F32,
            shape: vec![r, inp],
            data: encode(Dt::F32, &a),
        },
        nxu::AdapterTensor {
            name: format!("{T}.lora_B.weight"),
            dtype: b_dt,
            shape: vec![out, r],
            data: encode(b_dt, &b),
        },
    ];
    let req = nxu::SignRequest {
        base: nxu::BaseRef {
            sha256: SHA.into(),
            arch: "llama".into(),
            params: 1000,
        },
        alpha_milli,
        parent: None,
        stats: nxu::Stats {
            rows: 1,
            steps: 1,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: NOW,
        lifetime_s: 86_400,
    };
    let Ok(bytes) = nxu::build_update(key(), &tensors, &req) else {
        return;
    };
    // Base shape may disagree with the update (flag bit 1).
    let mut shapes = HashMap::new();
    let bo = if flags & 2 != 0 { out + 1 } else { out };
    shapes.insert(format!("{T}.weight"), vec![bo, inp]);
    let base = Base {
        shapes,
        norm: if flags & 4 != 0 { 1.0e9 } else { 1.0 },
    };
    let mut policy = VerifyPolicy::at(NOW);
    policy.max_rel_norm = 1.0;
    let _ = nxu::verify(&bytes, &base, &policy);
    let _ = nxu::verified_deltas(&bytes, &base, &policy, 1 << 16);
    let Ok((_, d)) = nxu::verified_factors(&bytes, &base, &policy) else {
        return;
    };
    // Flag bit 7: dense path (expanded) or factored path (never expanded).
    let dense = flags & 0x80 != 0;
    // Three peers: the update, a scaled copy and its negation.
    let scaled = |s: f32| -> BTreeMap<String, TargetDelta> {
        d.iter()
            .map(|(k, v)| {
                let mut v = v.clone();
                v.scale *= s;
                let t = if dense {
                    TargetDelta::Dense(v.to_dense())
                } else {
                    TargetDelta::Factored(v)
                };
                (k.clone(), t)
            })
            .collect()
    };
    let cands: Vec<Candidate> = [1.0f32, 3.0, -1.0]
        .iter()
        .enumerate()
        .map(|(i, s)| Candidate {
            update_id: format!("{i:064x}"),
            peer: format!("{:064x}", i + 10),
            issued_at: NOW,
            deltas: scaled(*s),
        })
        .collect();
    let method = match (flags >> 3) % 3 {
        0 => Method::TrimmedMean {
            trim_milli: (flags as u32 * 4) % 500,
        },
        1 => Method::Median,
        _ => Method::MultiKrum { f: 0 },
    };
    let reference = (flags & 0x40 != 0).then(|| scaled(0.5));
    let p = Params {
        method,
        out_rank: r,
        reference,
        max_dense_per_target: if dense { u64::MAX } else { 0 },
        ..Params::default()
    };
    let _ = aggregate(cands, &p);
});
