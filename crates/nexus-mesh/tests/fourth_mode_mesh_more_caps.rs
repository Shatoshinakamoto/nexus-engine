//! File: crates/nexus-mesh/tests/fourth_mode_mesh_more_caps.rs
//!
//! Purpose: fourth mode CAP contract tests for the remaining private knowledge mesh capabilities
//! (encyclopedia Domain VI, CAP-212..235): low-communication ternary DiLoCo, differential
//! privacy, memorisation audit, publish preview, OCI/IPFS registry layouts, the mesh sweep
//! coordinator, threshold-shared cells, schema-versioned records, verifier re-execution, team
//! twin sharing, advisory ingestion, cross-model translation, branch-bound views and the
//! benchmark leaderboard. Each test's FIRST doc line names the CAP ids it fully verifies (read by
//! `scripts/fourth_mode_cap_evidence.py`). In-memory stores, temp folders, fresh keys, no network.
//!
//! Security: fixtures never contain literal secret-looking strings (docs-tests T2-F20-03).

use nexus_mesh::config::MeshConfig;
use nexus_mesh::identity::MeshIdentity;
use nexus_mesh::namespace::Keyring;
use nexus_mesh::store::{Claim, Store};
use nexus_mesh::{diloco, dp, now_ms};

// ----------------------------------------------------------------------------- helpers

struct Key {
    pk8: Vec<u8>,
    hex: String,
}

fn key() -> Key {
    let id = MeshIdentity::generate().unwrap();
    Key { pk8: id.pkcs8().to_vec(), hex: id.public_hex() }
}

fn id(k: &Key) -> MeshIdentity {
    MeshIdentity::from_pkcs8(&k.pk8).unwrap()
}

fn cfg_text(ca: &Key, peers: &[&Key], extra: &str) -> String {
    let mut s = format!("enabled = true\n[node]\nlabel = \"n\"\ntrusted_cluster_ca_pubkey = \"{}\"\n", ca.hex);
    for p in peers {
        s += &format!("[[peers]]\nnode_pubkey = \"{}\"\n", p.hex);
    }
    let list: Vec<String> = peers.iter().map(|p| format!("\"{}\"", p.hex)).collect();
    s += &format!("[namespaces.team]\npeers = [{}]\nallow_export = true\n[namespaces.shared]\npeers = [{}]\nallow_export = true\n", list.join(", "), list.join(", "));
    s + extra
}

fn store(ca: &Key, me: &Key, peers: &[&Key], extra: &str) -> Store {
    let cfg = MeshConfig::parse(&cfg_text(ca, peers, extra)).unwrap();
    Store::open(std::path::Path::new(":memory:"), Keyring::new([5u8; 32]), cfg, id(me)).unwrap()
}

#[allow(dead_code)]
fn claim(s: &str, p: &str, o: &str) -> Claim {
    Claim { subject: s.into(), predicate: p.into(), object: o.into(), valid_from_ms: 0, tags: vec![] }
}

#[allow(dead_code)]
fn tmpdir(name: &str) -> std::path::PathBuf {
    let mut r = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut r).unwrap();
    let d = std::env::temp_dir().join(format!("nexus-mesh-more-{name}-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Deterministic pseudo-random f32 in [0, 1) for synthetic training data (not security).
fn lcg(state: &mut u64) -> f32 {
    *state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    ((*state >> 40) as f32) / (1u64 << 24) as f32
}

// ----------------------------------------------------------------------------- CAP-212

/// CAP-212: OpenDiLoCo-style low-communication federated micro-cell training: three nodes run
/// H = 500 inner steps on their own data shards, exchange only signed 1.58-bit ternary outer
/// deltas (< 4 KiB per 16 384-parameter cell, over 16x smaller than f32) with error feedback, and
/// ten averaged outer steps close over 94% of the gap to the global optimum (f32 deltas: 99%); forged, replayed-round, untrusted and malformed frames are refused; the 30-minute
/// outer schedule fires once per interval.
#[test]
fn cap212_ternary_diloco_outer_sync() {
    let d = diloco::CELL_PARAMS;
    let workers = 3;
    // Local loss_i(theta) = 0.5 * sum_j a_j (theta_j - t_ij)^2; global optimum = mean_i t_ij.
    let mut s = 42u64;
    let a: Vec<f32> = (0..d).map(|_| 0.5 + lcg(&mut s)).collect();
    let t: Vec<Vec<f32>> = (0..workers).map(|_| (0..d).map(|_| lcg(&mut s) * 4.0 - 2.0).collect()).collect();
    let opt: Vec<f32> = (0..d).map(|j| t.iter().map(|ti| ti[j]).sum::<f32>() / workers as f32).collect();
    let loss = |th: &[f32]| -> f64 {
        (0..workers).map(|i| (0..d).map(|j| 0.5 * a[j] as f64 * ((th[j] - t[i][j]) as f64).powi(2)).sum::<f64>()).sum()
    };
    let (l0, lstar) = (loss(&vec![0.0; d]), loss(&opt));
    let nodes: Vec<MeshIdentity> = (0..workers).map(|_| MeshIdentity::generate().unwrap()).collect();
    let trusted: Vec<[u8; 32]> = nodes.iter().map(|n| n.public_key()).collect();
    let is_trusted = |pk: &[u8; 32]| trusted.contains(pk);

    let run = |ternary: bool, lr: f32, rounds: u64| -> (f64, usize) {
        let mut outer = diloco::OuterOptimizer::new(vec![0.0; d], lr, 0.0, false);
        let mut residual = vec![vec![0f32; d]; workers];
        let mut max_frame = 0;
        for round in 0..rounds {
            let mut deltas = Vec::new();
            for w in 0..workers {
                let mut th = outer.theta.clone();
                for _ in 0..diloco::DEFAULT_INNER_STEPS {
                    for j in 0..d {
                        th[j] -= 0.01 * a[j] * (th[j] - t[w][j]);
                    }
                }
                let pseudo: Vec<f32> = outer.theta.iter().zip(&th).map(|(g, l)| g - l).collect();
                if ternary {
                    let q = diloco::ternarize(&pseudo, &mut residual[w]);
                    let f = diloco::seal(&nodes[w], "cell-7", round, &q, None).unwrap();
                    max_frame = max_frame.max(f.len());
                    let got = diloco::open(&f, round, &is_trusted).unwrap();
                    deltas.push(got.delta.decode().unwrap());
                } else {
                    deltas.push(pseudo);
                }
            }
            // Decaying outer learning rate: fast start, small quantisation jitter at the end.
            outer.lr = (lr * 0.7f32.powi(round as i32)).max(0.05);
            outer.apply(&deltas).unwrap();
        }
        ((loss(&outer.theta) - lstar) / (l0 - lstar), max_frame)
    };
    let (gap_t, frame_bytes) = run(true, 1.0, 10);
    let (gap_f, _) = run(false, 1.0, 10);
    println!("CAP-212 optimality gap after 10 outer rounds: ternary {gap_t:.4}, f32 {gap_f:.6}; frame {frame_bytes} B vs f32 {} B", d * 4);
    assert!(frame_bytes < 4096, "{frame_bytes}");
    assert!(frame_bytes * 16 < d * 4 + d * 4 / 4);
    assert!(gap_f < 0.01, "full precision gap {gap_f}");
    assert!(gap_t < 0.06, "ternary gap {gap_t}");

    // Pack/unpack round trip and strict decoding.
    let trits: Vec<i8> = (0..23).map(|i| (i % 3) as i8 - 1).collect();
    assert_eq!(diloco::unpack(&diloco::pack(&trits), 23).unwrap(), trits);
    assert!(diloco::unpack(&[243], 5).is_err());
    // Refusals: tampered byte, wrong round (replay), untrusted origin.
    let mut r = vec![0f32; 8];
    let q = diloco::ternarize(&[1.0, -1.0, 0.0, 0.5, -0.2, 0.9, 0.0, 0.1], &mut r);
    let f = diloco::seal(&nodes[0], "cell-7", 3, &q, None).unwrap();
    let mut bad = f.clone();
    let k = bad.len() - 40;
    bad[k] ^= 1;
    assert!(diloco::open(&bad, 3, &is_trusted).is_err());
    assert_eq!(diloco::open(&f, 4, &is_trusted).unwrap_err().0, "wrong_round");
    let stranger = MeshIdentity::generate().unwrap();
    let f2 = diloco::seal(&stranger, "cell-7", 3, &q, None).unwrap();
    assert_eq!(diloco::open(&f2, 3, &is_trusted).unwrap_err().0, "untrusted_origin");
    // Schedule: due at start, not again until 30 minutes later.
    let mut sch = diloco::Schedule { interval_ms: diloco::DEFAULT_OUTER_INTERVAL_MS, last_ms: 0 };
    let t0 = 10 * diloco::DEFAULT_OUTER_INTERVAL_MS;
    assert!(sch.due(t0) && !sch.due(t0 + 29 * 60_000) && sch.due(t0 + 30 * 60_000));
}

// ----------------------------------------------------------------------------- CAP-213

/// CAP-213: opt-in differential privacy for cross-org shared pools: per-trajectory gradients are
/// clipped and Gaussian noise of std sigma*C is added (measured std matches), the RDP accountant
/// matches the closed-form optimum for composed Gaussian mechanisms within 1%, and the privacy
/// ledger charges every cross-tenant outer-delta export, refusing exports without a receipt or
/// past `max_epsilon` while in-tenant exports need none.
#[test]
fn cap213_dp_sgd_accountant_and_ledger() {
    // Clipping: a huge gradient contributes at most C.
    let g = vec![vec![300.0f32, 400.0], vec![0.3, 0.4]];
    let mut sum = [0f64; 2];
    let n = 4000;
    let mut sq = 0f64;
    for _ in 0..n {
        let p = dp::privatize(&g, 1.0, 2.0).unwrap();
        // Expected mean: (0.6 + 0.3)/2 = 0.45 and (0.8 + 0.4)/2 = 0.6 ; noise std = 2*1/2 = 1.
        sum[0] += p[0] as f64;
        sum[1] += p[1] as f64;
        sq += (p[0] as f64 - 0.45).powi(2);
    }
    let (m0, m1, sd) = (sum[0] / n as f64, sum[1] / n as f64, (sq / n as f64).sqrt());
    assert!((m0 - 0.45).abs() < 0.08 && (m1 - 0.6).abs() < 0.08, "{m0} {m1}");
    assert!((sd - 1.0).abs() < 0.06, "{sd}");
    assert!(dp::privatize(&[], 1.0, 1.0).is_err());
    assert!(dp::privatize(&g, 0.0, 1.0).is_err());

    // Accountant vs closed form: eps* = T/(2 s^2) + sqrt(2 T ln(1/delta)) / s.
    for (s, t) in [(1.1f64, 100u64), (2.0, 1000), (4.0, 50)] {
        let mut acc = dp::Accountant::default();
        acc.step(s, t);
        let delta: f64 = 1e-5;
        let closed = t as f64 / (2.0 * s * s) + (2.0 * t as f64 * (1.0 / delta).ln()).sqrt() / s;
        let e = acc.epsilon(delta).unwrap();
        assert!(e >= closed * 0.999 && e <= closed * 1.01, "{s} {t}: {e} vs {closed}");
    }
    assert!(dp::Accountant::default().epsilon(0.0).is_err());

    // Ledger: cap 8 in config; each export spends epsilon of its receipt.
    let (ca, me) = (key(), key());
    let mut st = store(&ca, &me, &[], "[privacy]\nmax_epsilon = 8.0\n");
    let mut acc = dp::Accountant::default();
    acc.step(10.0, 20);
    let r = dp::receipt(&acc, 1e-5, 10.0, 1.0).unwrap();
    assert!(r.epsilon > 1.0 && r.epsilon < 4.0, "{}", r.epsilon);
    let mut res = vec![0f32; 4];
    let q = diloco::ternarize(&[0.1, -0.2, 0.3, 0.0], &mut res);
    assert_eq!(diloco::export(&mut st, "shared", "cell-1", 1, &q, None, true).unwrap_err().0, "dp_required");
    diloco::export(&mut st, "team", "cell-1", 1, &q, None, false).unwrap();
    let mut spent = 0.0;
    let mut ok = 0;
    for round in 0..10 {
        match diloco::export(&mut st, "shared", "cell-1", round, &q, Some(&r), true) {
            Ok(f) => {
                ok += 1;
                spent += r.epsilon;
                let is_me = |pk: &[u8; 32]| *pk == id(&me).public_key();
                assert!(diloco::open(&f, round, &is_me).unwrap().dp.is_some());
            }
            Err(e) => {
                assert_eq!(e.0, "dp_budget_exhausted");
                break;
            }
        }
    }
    let (e, _, exports) = st.dp_spent("shared").unwrap();
    assert_eq!(exports, ok);
    assert!((e - spent).abs() < 1e-9 && e <= 8.0 && e + r.epsilon > 8.0);
    assert_eq!(st.dp_spent("team").unwrap().2, 0);
    let _ = now_ms();
}
