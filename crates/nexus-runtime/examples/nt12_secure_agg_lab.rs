//! examples/nt12_secure_agg_lab.rs -- NT-12 research lab: what would secure aggregation (Bonawitz et al. 2017,
//! pairwise masking) cost and what would it break in NEXUS network training?
//! RESEARCH TOOLING ONLY: nothing in the runtime, server or desktop calls it, and deleting this one file removes it
//! (owner rule 2026-12-05: experimental code one file from removal). Roadmap NT-12; notes in
//! `docs/research/nt12-secure-aggregation.md`.
//!
//! Security references in this file: NIST SC-13, CWE-323, CWE-400, CWE-190 (cited in the comments below).
//!
//! What it measures:
//! * Part A, exactness and cost of pairwise masking. Each pair of clients agrees a fresh X25519 secret, derives a
//!   one-round ChaCha20 key with HKDF-SHA256, and expands it into a mask. Client `i` adds the masks it shares with
//!   higher-numbered clients and subtracts those it shares with lower-numbered ones, in wrapping `u32` fixed point.
//!   The server sums the masked vectors; the masks cancel and the exact fixed-point sum remains. Reported: whether the
//!   unmasked sum equals the plain fixed-point sum bit for bit, the error against the `f64` sum, time per client to
//!   build its masks, server time to sum, and bytes per client on the wire.
//! * Part B, robustness cost. Secure aggregation only reveals the sum, so the server can no longer clip each update to
//!   the median norm, score it with Multi-Krum or trim it per coordinate (design section 7.2). The lab feeds the same
//!   honest and poisoned updates to the shipped `aggregate::aggregate` (trimmed mean, Multi-Krum) and to a plain mean
//!   (all a secure-aggregation server can compute) and reports the error against the honest-only mean.
//!
//! Not built here (out of scope for a cost study): dropout recovery (Shamir shares of the pair seeds, a second round),
//! authenticated key adverts, and per-client range proofs. The lab says so in its output.
//!
//! Inputs / trust boundary: none from outside; every number is generated in-process. Output: one JSON object on stdout.
//! No network, no files written.
//!
//! Security: keys come from `ring::rand::SystemRandom` (CSPRNG, NIST SC-13); ring 0.17.14 is the crate the runtime
//! already uses for Ed25519 (no new dependency, CISA Secure by Design). Each ChaCha20 key is used for exactly one mask,
//! so the fixed nonce is never reused under one key (CWE-323). Sizes and client counts are clamped (CWE-400).
//! Fixed-point values are clipped before scaling so the `u32` sum cannot wrap past the signed range (CWE-190).
//!
//! Usage: cargo run --release -p nexus-runtime --example nt12_secure_agg_lab -- [CLIENTS] [BIG_PARAMS]

use nexus_runtime::aggregate::{aggregate, Candidate, Method, Params, TargetDelta};
use nexus_runtime::nxu::DenseDelta;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::SystemRandom;
use std::collections::BTreeMap;
use std::time::Instant;

/// Values are clipped to `[-CLIP, CLIP]` before fixed-point scaling.
const CLIP: f64 = 1.0;
/// Most clients the lab accepts (keeps the `u32` sum inside the signed range and the run short).
const MAX_CLIENTS: usize = 64;
/// Most parameters per update the lab allocates (about 256 MiB per vector).
const MAX_PARAMS: usize = 64 * 1024 * 1024;

/// Fixed-point scale for `n` clients: the largest power of two with `n * CLIP * scale < 2^31`.
///
/// Security: guarantees the true sum fits a signed 32-bit value, so wrapping arithmetic recovers it exactly (CWE-190).
fn scale_for(n: usize) -> f64 {
    let mut s = 1u64 << 30;
    while (n as f64) * CLIP * (s as f64) >= (1u64 << 31) as f64 {
        s >>= 1;
    }
    s as f64
}

/// Encodes clipped values as wrapping `u32` fixed point.
fn encode(x: &[f32], scale: f64) -> Vec<u32> {
    x.iter()
        .map(|v| ((*v as f64).clamp(-CLIP, CLIP) * scale).round() as i32 as u32)
        .collect()
}

/// Expands a 32-byte key into `len` mask words with the ChaCha20 keystream (AEAD over zeros, tag dropped).
///
/// Security: the caller derives a fresh key per pair per round, so the fixed nonce is used once per key (CWE-323).
fn mask_words(key: &[u8; 32], len: usize) -> Vec<u32> {
    let k = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32-byte key"));
    let mut buf = vec![0u8; len * 4];
    // The tag is not needed: only the keystream (ciphertext of zeros) is used as the mask.
    let _tag = k
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut buf,
        )
        .expect("chacha20 keystream");
    buf.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// HKDF-SHA256 of an X25519 shared secret into one round's 32-byte mask key, bound to the round and the pair.
fn derive_key(secret: &[u8], round: u64, i: usize, j: usize) -> [u8; 32] {
    struct Len32;
    impl ring::hkdf::KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }
    let info = format!("nexus-nt12-secagg-v0|{round}|{i}|{j}");
    let prk = Salt::new(HKDF_SHA256, b"nexus-nt12-lab").extract(secret);
    let infos = [info.as_bytes()];
    let okm = prk.expand(&infos, Len32).expect("hkdf expand");
    let mut out = [0u8; 32];
    okm.fill(&mut out).expect("hkdf fill");
    out
}

/// Pairwise mask keys for `n` clients: `keys[i][j]` for `i < j`. One fresh X25519 key pair per side per pair
/// (ring's ephemeral keys are single-use; a real protocol would advertise one signed key per client per round).
fn pair_keys(n: usize, round: u64) -> Vec<Vec<[u8; 32]>> {
    let rng = SystemRandom::new();
    let mut keys = vec![vec![[0u8; 32]; n]; n];
    for i in 0..n {
        for j in (i + 1)..n {
            let a = EphemeralPrivateKey::generate(&X25519, &rng).expect("x25519 key");
            let b = EphemeralPrivateKey::generate(&X25519, &rng).expect("x25519 key");
            let a_pub = a.compute_public_key().expect("pub");
            let b_pub = b.compute_public_key().expect("pub");
            let ka = agree_ephemeral(a, &UnparsedPublicKey::new(&X25519, b_pub.as_ref()), |s| {
                derive_key(s, round, i, j)
            })
            .expect("agree");
            let kb = agree_ephemeral(b, &UnparsedPublicKey::new(&X25519, a_pub.as_ref()), |s| {
                derive_key(s, round, i, j)
            })
            .expect("agree");
            assert_eq!(ka, kb, "both sides must derive the same key");
            keys[i][j] = ka;
            keys[j][i] = ka;
        }
    }
    keys
}

/// Client `i`'s masked vector: its fixed-point values plus masks shared with higher ids, minus those with lower ids.
fn mask_client(i: usize, values: &[u32], keys: &[Vec<[u8; 32]>]) -> Vec<u32> {
    let mut out = values.to_vec();
    for (j, key) in keys[i].iter().enumerate() {
        if j == i {
            continue;
        }
        let m = mask_words(key, out.len());
        if i < j {
            out.iter_mut()
                .zip(&m)
                .for_each(|(o, w)| *o = o.wrapping_add(*w));
        } else {
            out.iter_mut()
                .zip(&m)
                .for_each(|(o, w)| *o = o.wrapping_sub(*w));
        }
    }
    out
}

/// Small deterministic generator (splitmix64) for test data only; never used for keys.
struct Data(u64);
impl Data {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Approximately normal (sum of 12 uniforms).
    fn normal(&mut self) -> f64 {
        (0..12).map(|_| self.next()).sum::<f64>() - 6.0
    }
}

/// Part A on `n` clients with `len` parameters each, end to end (all clients held in memory).
fn exactness(n: usize, len: usize) -> serde_json::Value {
    let mut d = Data(7);
    let scale = scale_for(n);
    let updates: Vec<Vec<f32>> = (0..n)
        .map(|_| (0..len).map(|_| (d.normal() * 0.01) as f32).collect())
        .collect();
    let keys = pair_keys(n, 1);
    let t = Instant::now();
    let masked: Vec<Vec<u32>> = (0..n)
        .map(|i| mask_client(i, &encode(&updates[i], scale), &keys))
        .collect();
    let mask_ms_per_client = t.elapsed().as_secs_f64() * 1000.0 / n as f64;
    let t = Instant::now();
    let mut sum = vec![0u32; len];
    for m in &masked {
        sum.iter_mut()
            .zip(m)
            .for_each(|(s, v)| *s = s.wrapping_add(*v));
    }
    let server_ms = t.elapsed().as_secs_f64() * 1000.0;
    // Plain fixed-point sum without masks, and the f64 truth.
    let mut plain = vec![0u32; len];
    for u in &updates {
        plain
            .iter_mut()
            .zip(encode(u, scale))
            .for_each(|(s, v)| *s = s.wrapping_add(v));
    }
    let bit_exact = sum == plain;
    let mut max_err = 0f64;
    for k in 0..len {
        let truth: f64 = updates.iter().map(|u| u[k] as f64).sum();
        let got = sum[k] as i32 as f64 / scale;
        max_err = max_err.max((got - truth).abs());
    }
    // A single masked vector should look uniform: its mean word should sit near 2^31.
    let mean_word =
        masked[0].iter().map(|w| *w as f64).sum::<f64>() / len as f64 / (1u64 << 31) as f64;
    serde_json::json!({
        "clients": n, "params": len, "scale_log2": scale.log2(),
        "unmasked_sum_bit_exact": bit_exact, "max_abs_error_vs_f64_sum": max_err,
        "client_mask_ms": mask_ms_per_client, "server_sum_ms": server_ms,
        "masked_word_mean_over_2^31": mean_word,
    })
}

/// Part A cost at adapter size: one client's masking time and the server's per-client sum time (not all in memory).
fn cost_at(n: usize, len: usize) -> serde_json::Value {
    let mut d = Data(11);
    let scale = scale_for(n);
    let x: Vec<f32> = (0..len).map(|_| (d.normal() * 0.01) as f32).collect();
    let keys = pair_keys(n, 2);
    let t = Instant::now();
    let enc = encode(&x, scale);
    let encode_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let masked = mask_client(0, &enc, &keys);
    let mask_ms = t.elapsed().as_secs_f64() * 1000.0;
    let mut acc = vec![0u32; len];
    let t = Instant::now();
    acc.iter_mut()
        .zip(&masked)
        .for_each(|(s, v)| *s = s.wrapping_add(*v));
    let add_ms = t.elapsed().as_secs_f64() * 1000.0;
    serde_json::json!({
        "clients": n, "params": len, "encode_ms": encode_ms, "client_mask_ms": mask_ms,
        "keystream_bytes_per_client": (n - 1) * len * 4,
        "server_add_ms_per_client": add_ms,
        "wire_bytes_masked_u32": len * 4, "wire_bytes_bf16_nxu_payload": len * 2,
        "x25519_agreements_per_client": n - 1,
    })
}

/// Builds one dense candidate.
fn candidate(i: usize, out: usize, inp: usize, data: Vec<f32>) -> Candidate {
    let mut deltas = BTreeMap::new();
    deltas.insert(
        "model.layers.0.mlp.down_proj.weight".to_string(),
        TargetDelta::Dense(DenseDelta { out, inp, data }),
    );
    Candidate {
        update_id: format!("u{i}"),
        peer: format!("{:064x}", i + 1),
        issued_at: 1_800_000_000,
        deltas,
    }
}

fn rel_err(a: &[f32], b: &[f64]) -> f64 {
    let num: f64 = a
        .iter()
        .zip(b)
        .map(|(x, y)| (*x as f64 - y).powi(2))
        .sum::<f64>()
        .sqrt();
    let den: f64 = b.iter().map(|y| y * y).sum::<f64>().sqrt();
    num / den
}

/// Part B: one attack, n clients of which `bad` are poisoned; error of each combiner against the honest-only mean.
fn robustness(n: usize, bad: usize, attack: &str) -> serde_json::Value {
    let (out, inp) = (32, 32);
    let len = out * inp;
    let mut d = Data(23);
    let dir: Vec<f64> = (0..len).map(|_| d.normal() * 0.01).collect();
    let mut ups: Vec<Vec<f32>> = Vec::new();
    for _ in 0..(n - bad) {
        ups.push(
            dir.iter()
                .map(|v| (v + d.normal() * 0.005) as f32)
                .collect(),
        );
    }
    for _ in 0..bad {
        ups.push(match attack {
            // Large scaled sign flip: the classic model-replacement push.
            "scaled_flip" => dir.iter().map(|v| (-20.0 * v) as f32).collect(),
            // Same-norm sign flip: survives median-norm clipping.
            _ => dir
                .iter()
                .map(|v| (-v + d.normal() * 0.005) as f32)
                .collect(),
        });
    }
    let honest: Vec<f64> = (0..len)
        .map(|k| ups[..n - bad].iter().map(|u| u[k] as f64).sum::<f64>() / (n - bad) as f64)
        .collect();
    let plain: Vec<f32> = (0..len)
        .map(|k| (ups.iter().map(|u| u[k] as f64).sum::<f64>() / n as f64) as f32)
        .collect();
    let mut rows = serde_json::Map::new();
    rows.insert(
        "plain_mean_secure_agg_view".into(),
        rel_err(&plain, &honest).into(),
    );
    for (name, method) in [
        (
            "trimmed_mean_20pct",
            Method::TrimmedMean { trim_milli: 200 },
        ),
        ("multi_krum", Method::MultiKrum { f: bad }),
        ("median", Method::Median),
    ] {
        let cands: Vec<Candidate> = ups
            .iter()
            .enumerate()
            .map(|(i, u)| candidate(i, out, inp, u.clone()))
            .collect();
        let p = Params {
            method,
            out_rank: 8,
            ..Params::default()
        };
        let r = aggregate(cands, &p).expect("aggregate");
        let comb = r.combined.values().next().expect("one target").to_dense();
        rows.insert(name.into(), rel_err(&comb.data, &honest).into());
    }
    serde_json::json!({ "clients": n, "poisoned": bad, "attack": attack, "rel_error_vs_honest_mean": rows })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // SECURITY: clamp operator-supplied sizes (CWE-400).
    let n: usize = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10)
        .clamp(3, MAX_CLIENTS);
    let big: usize = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(63_175_168)
        .clamp(1, MAX_PARAMS);
    let report = serde_json::json!({
        "lab": "nt12_secure_agg_lab",
        "not_built": ["dropout recovery (Shamir shares, second round)", "authenticated key adverts", "per-client range proofs"],
        "exactness": exactness(n, 1 << 20),
        "cost_deepseek_lite_adapter": cost_at(n, 6_900_000),
        "cost_671b_full_roles_adapter": cost_at(n, big),
        "robustness": [
            robustness(10, 2, "scaled_flip"),
            robustness(10, 2, "same_norm_flip"),
            robustness(10, 3, "same_norm_flip"),
        ],
    });
    println!("{}", serde_json::to_string_pretty(&report).expect("json"));
}
