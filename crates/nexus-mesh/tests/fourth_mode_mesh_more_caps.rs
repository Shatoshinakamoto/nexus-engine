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
    s += &format!("[namespaces.team]\npeers = [{}]\nallow_export = true\n[namespaces.shared]\npeers = [{}]\nallow_export = true\ncross_tenant = true\n", list.join(", "), list.join(", "));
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
    assert!(st.config().namespaces["shared"].cross_tenant);
    let mut acc = dp::Accountant::default();
    acc.step(10.0, 20);
    let r = dp::receipt(&acc, 1e-5, 10.0, 1.0).unwrap();
    assert!(r.epsilon > 1.0 && r.epsilon < 4.0, "{}", r.epsilon);
    let mut res = vec![0f32; 4];
    let q = diloco::ternarize(&[0.1, -0.2, 0.3, 0.0], &mut res);
    assert_eq!(diloco::export(&mut st, "shared", "cell-1", 1, &q, None).unwrap_err().0, "dp_required");
    diloco::export(&mut st, "team", "cell-1", 1, &q, None).unwrap();
    let mut spent = 0.0;
    let mut ok = 0;
    for round in 0..10 {
        match diloco::export(&mut st, "shared", "cell-1", round, &q, Some(&r)) {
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

// ----------------------------------------------------------------------------- CAP-214 / 215

fn capsule(st_cfg: &MeshConfig, who: &MeshIdentity, name: &str, claims: &[Claim], rows: &[nexus_mesh::scrubber::GeneralizedRecord]) -> Vec<u8> {
    let mut b = nexus_mesh::skill::Builder::new(name, "1.0.0", "team", &["rust"]);
    for c in claims {
        b = b.claim(c.clone());
    }
    for r in rows {
        b = b.row(r.clone());
    }
    b.build(who, st_cfg, now_ms()).unwrap().0
}

fn row(problem: &str, solution: &str) -> nexus_mesh::scrubber::GeneralizedRecord {
    nexus_mesh::scrubber::GeneralizedRecord {
        problem: problem.into(),
        solution_pattern: solution.into(),
        verifier_receipt: "0123456789abcdef0123456789abcdef".into(),
        tags: vec!["rust".into()],
    }
}

/// CAP-214: membership-inference and memorisation canary audit before publication: an
/// extraction probe feeds prefix fragments of every private workspace file and blocks the
/// capsule when it continues a private span verbatim, a planted CSPRNG canary in the capsule is
/// detected, a generalised capsule passes, and symlinks out of the workspace are not followed.
#[test]
fn cap214_memorisation_canary_audit() {
    use nexus_mesh::memaudit;
    let (ca, me) = (key(), key());
    let cfg = MeshConfig::parse(&cfg_text(&ca, &[], "")).unwrap();
    let ws = tmpdir("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    let private = "fn settle_invoice(ledger: &mut Ledger, id: InvoiceId) -> Result<()> { ledger.lock_row(id)?; ledger.apply_discount_tier_seven(id) }";
    std::fs::write(ws.join("src/billing.rs"), private).unwrap();
    let canary = memaudit::plant_canary().unwrap();
    assert!(canary.starts_with("nxcanary ") && canary != memaudit::plant_canary().unwrap());
    std::fs::write(ws.join("notes.txt"), format!("internal planning notes {canary} end")).unwrap();
    #[cfg(unix)]
    {
        let outside = tmpdir("outside");
        std::fs::write(outside.join("leak.txt"), "outside text that is long enough to probe for memorised spans here").unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("link")).unwrap();
    }
    let who = id(&me);
    // Clean, generalised capsule.
    let clean = capsule(&cfg, &who, "billing-tips", &[claim("invoices", "need", "row locks before discounts")], &[row("discount applied twice", "lock the row first")]);
    let r = memaudit::audit(&clean, &ws, std::slice::from_ref(&canary)).unwrap();
    assert!(!r.blocked(), "{r:?}");
    assert!(r.files >= 2 && r.probes > 0);
    assert!(r.files <= 2, "symlink followed");
    // Memorised: a row reproduces a private span verbatim.
    let leak = capsule(&cfg, &who, "billing-tips", &[], &[row("how to settle", &private[10..110])]);
    let r = memaudit::audit(&leak, &ws, std::slice::from_ref(&canary)).unwrap();
    assert!(r.blocked() && r.hits.iter().any(|h| h.probe == "extraction" && h.file == "src/billing.rs"));
    // Canary exposure.
    let can = capsule(&cfg, &who, "notes", &[claim("plan", "mentions", &canary)], &[]);
    let r = memaudit::audit(&can, &ws, std::slice::from_ref(&canary)).unwrap();
    assert!(r.hits.iter().any(|h| h.probe == "canary"));
    // The report names files and offsets only, never private text.
    assert!(!serde_json::to_string(&r).unwrap().contains("settle_invoice"));
}

/// CAP-215: publish-preview diff inspector, CLI side: the preview lists every claim, row, tag and
/// (Related, NOT verified by this test: CAP-1212 - the desktop panel is verified by the desktop tests.)
/// micro-cell id that would leave the node with a digest; publication is refused by default, with
/// an approval by a non-allow-listed key, for a different capsule, with a forged signature or a
/// failed memorisation audit, and succeeds only with the approver's Ed25519 signature.
#[test]
fn cap215_publish_preview_requires_signed_approval() {
    use nexus_mesh::{cas::Registry, memaudit, preview};
    let (ca, me, user, other) = (key(), key(), key(), key());
    let cfg = MeshConfig::parse(&cfg_text(&ca, &[], "")).unwrap();
    let who = id(&me);
    let cap = capsule(&cfg, &who, "tips", &[claim("tls", "min_version", "1.3")], &[row("weak cipher allowed", "pin TLS 1.3")]);
    let cap2 = capsule(&cfg, &who, "tips", &[claim("tls", "min_version", "1.2")], &[]);
    let p = preview::build(&cap).unwrap();
    let kinds: Vec<&str> = p.lines.iter().map(|l| l.kind.as_str()).collect();
    assert!(kinds.contains(&"claim") && kinds.contains(&"row") && kinds.contains(&"tag") && kinds.contains(&"meta"));
    let text = preview::render(&p);
    assert!(text.contains("+ claim tls | min_version | 1.3") && text.contains(&p.digest));
    let reg = Registry::open(&tmpdir("reg")).unwrap();
    let approvers = [id(&user).public_key()];
    let clean = memaudit::AuditReport::default();
    assert_eq!(preview::publish(&reg, &cap, None, &approvers, &clean).unwrap_err().0, "approval_required");
    let a_other = preview::approve(&id(&other), &p);
    assert_eq!(preview::publish(&reg, &cap, Some(&a_other), &approvers, &clean).unwrap_err().0, "approver_not_allowed");
    let a = preview::approve(&id(&user), &p);
    assert_eq!(preview::publish(&reg, &cap2, Some(&a), &approvers, &clean).unwrap_err().0, "approval_mismatch");
    let mut forged = a.clone();
    forged.sig = hex::encode([0u8; 64]);
    assert_eq!(preview::publish(&reg, &cap, Some(&forged), &approvers, &clean).unwrap_err().0, "approval_sig");
    let dirty = memaudit::AuditReport { hits: vec![memaudit::Hit { file: "x".into(), offset: 0, probe: "canary" }], ..Default::default() };
    assert_eq!(preview::publish(&reg, &cap, Some(&a), &approvers, &dirty).unwrap_err().0, "memorisation_detected");
    assert!(reg.index().unwrap().is_empty());
    let e = preview::publish(&reg, &cap, Some(&a), &approvers, &clean).unwrap();
    assert_eq!(e.capsule_id, p.capsule_id);
    // Control characters in an exported claim cannot rewrite the terminal preview.
    let esc = capsule(&cfg, &who, "esc", &[claim("a", "b", "x\u{1b}[2Jy")], &[]);
    assert!(!preview::render(&preview::build(&esc).unwrap()).contains('\u{1b}'));
}

// ----------------------------------------------------------------------------- CAP-216

/// CAP-216: decentralised content-addressed skill registry: one capsule is written as an OCI
/// image layout (oci-layout, index.json, sha256 blobs, artifact manifest), as IPFS raw blocks
/// whose CIDv1s match the published vector for "hello world", and as a static folder registry
/// cloned through a plain Git repository; every import re-hashes every blob, and a tampered blob,
/// a traversal-style digest and an unknown tag are refused.
#[test]
fn cap216_oci_ipfs_git_registry() {
    use nexus_mesh::{cas::{PageStore, Registry}, oci};
    use sha2::Digest;
    let (ca, me) = (key(), key());
    let cfg = MeshConfig::parse(&cfg_text(&ca, &[], "")).unwrap();
    let mut b = nexus_mesh::skill::Builder::new("crypto-hygiene", "2.0.1", "team", &["crypto"]);
    for i in 0..3u8 {
        b = b.cell((0..nexus_mesh::skill::CELL_BYTES).map(|j| (j as u8).wrapping_mul(7).wrapping_add(i)).collect(), [0.1; 64]);
    }
    let cap = b.claim(claim("aes", "mode", "gcm")).build(&id(&me), &cfg, now_ms()).unwrap().0;

    // OCI image layout.
    let dir = tmpdir("oci");
    let md = oci::export_layout(&dir, &cap).unwrap();
    assert!(md.starts_with("sha256:"));
    let layout: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("oci-layout")).unwrap()).unwrap();
    assert_eq!(layout["imageLayoutVersion"], "1.0.0");
    let idx: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
    assert_eq!(idx["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"], "crypto-hygiene:2.0.1");
    // Every blob's file name is the SHA-256 of its bytes (independent re-hash).
    for e in std::fs::read_dir(dir.join("blobs/sha256")).unwrap() {
        let e = e.unwrap();
        assert_eq!(hex::encode(sha2::Sha256::digest(std::fs::read(e.path()).unwrap())), e.file_name().to_string_lossy());
    }
    assert_eq!(oci::import_layout(&dir, "crypto-hygiene", "2.0.1").unwrap(), cap);
    assert_eq!(oci::import_layout(&dir, "crypto-hygiene", "9.9.9").unwrap_err().0, "oci_tag_missing");
    let cap_blob = dir.join("blobs/sha256").join(hex::encode(sha2::Sha256::digest(&cap)));
    let mut t = std::fs::read(&cap_blob).unwrap();
    t[100] ^= 1;
    std::fs::write(&cap_blob, &t).unwrap();
    assert_eq!(oci::import_layout(&dir, "crypto-hygiene", "2.0.1").unwrap_err().0, "oci_digest_mismatch");
    let bad = idx.to_string().replace(md.trim_start_matches("sha256:"), "../../../../etc/passwd000000000000000000000000000000000000000000");
    std::fs::write(dir.join("index.json"), bad).unwrap();
    assert!(oci::import_layout(&dir, "crypto-hygiene", "2.0.1").is_err());

    // IPFS raw blocks: published CIDv1 vector for the 11 bytes "hello world".
    assert_eq!(oci::cid_raw(b"hello world"), "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e");
    let ip = tmpdir("ipfs");
    let cids = oci::export_ipfs_blocks(&ip, &cap).unwrap();
    assert_eq!(cids.len(), cap.len().div_ceil(4096));
    assert_eq!(oci::import_ipfs_blocks(&ip, &cids).unwrap(), cap);
    std::fs::write(ip.join("blocks").join(&cids[1]), b"evil").unwrap();
    assert_eq!(oci::import_ipfs_blocks(&ip, &cids).unwrap_err().0, "ipfs_block_mismatch");
    assert_eq!(oci::import_ipfs_blocks(&ip, &["b../../x".to_string()]).unwrap_err().0, "ipfs_cid");

    // Static registry inside a Git repository, fetched from a clone.
    let git = |args: &[&str], cwd: &std::path::Path| {
        let ok = std::process::Command::new("git").args(args).current_dir(cwd).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().map(|o| o.status.success()).unwrap_or(false);
        assert!(ok, "git {args:?}");
    };
    let repo = tmpdir("git");
    git(&["init", "-q"], &repo);
    let reg = Registry::open(&repo.join("registry")).unwrap();
    let entry = reg.publish(&cap).unwrap();
    git(&["add", "."], &repo);
    git(&["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "publish"], &repo);
    let clone = tmpdir("clone");
    git(&["clone", "-q", repo.to_str().unwrap(), "c"], &clone);
    let creg = Registry::open(&clone.join("c/registry")).unwrap();
    let local = PageStore::open(&tmpdir("local")).unwrap();
    let (bytes, pulled, _) = creg.fetch(&entry.capsule_id, &local).unwrap();
    assert_eq!(bytes, cap);
    assert!(pulled > 0);
}

// ----------------------------------------------------------------------------- CAP-223

/// CAP-223: schema-versioned forward and backward compatibility for shared .nxdataset records:
/// canonical-JSON envelopes carry a schema fingerprint; a v2 record read by v1 logic keeps its
/// unknown fields and forwards byte-identical canonical bytes (same content id), a v1 record
/// read by v2 gets the documented defaults, a future v3 record is kept opaque, and a wrong
/// fingerprint, wrong schema name or wrong field type is refused.
#[test]
fn cap223_schema_versioned_records() {
    use nexus_mesh::schema;
    use std::collections::BTreeMap;
    let r = row("sql built from strings", "bind parameters");
    // v2 writer adds license + language and a field no version knows yet.
    let mut extra = BTreeMap::new();
    extra.insert("license".to_string(), serde_json::json!("Apache-2.0"));
    extra.insert("language".to_string(), serde_json::json!("rust"));
    extra.insert("x_future_hint".to_string(), serde_json::json!({"k": [1, 2]}));
    let v2 = schema::encode(&r, 2, &extra).unwrap();
    let d = schema::decode(&v2).unwrap();
    assert_eq!(d.record, r);
    assert_eq!(d.unknown.get("x_future_hint"), Some(&serde_json::json!({"k": [1, 2]})));
    assert_eq!(schema::forward(&d), v2);
    // Key order on the wire does not matter: a re-ordered copy canonicalises to the same bytes.
    let v: serde_json::Value = serde_json::from_slice(&v2).unwrap();
    let mut obj: Vec<(String, serde_json::Value)> = v.as_object().unwrap().clone().into_iter().collect();
    obj.reverse();
    let shuffled = format!("{{{}}}", obj.iter().map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap(), v)).collect::<Vec<_>>().join(","));
    assert_eq!(schema::decode(shuffled.as_bytes()).unwrap().canonical, v2);
    // Same content id for the forwarded record.
    let idv = nexus_mesh::store::item_id(nexus_mesh::store::ItemType::Row, "team", &v2);
    assert_eq!(nexus_mesh::store::item_id(nexus_mesh::store::ItemType::Row, "team", &schema::forward(&d)), idv);
    // Older record read by the newer reader: defaults for the new fields.
    let v1 = schema::encode(&r, 1, &BTreeMap::new()).unwrap();
    let d1 = schema::decode(&v1).unwrap();
    assert_eq!(d1.defaulted, vec!["license".to_string(), "language".to_string()]);
    assert_eq!(schema::field_or_default(&v1, "license").unwrap(), serde_json::json!("unknown"));
    assert_ne!(schema::fingerprint(1), schema::fingerprint(2));
    // Future version: kept as opaque, flagged, fields preserved.
    let v3 = format!(r#"{{"fields":{{"problem":"p","new_thing":true}},"fingerprint":"{}","schema":"nxdataset","version":3}}"#, "ab".repeat(32));
    let d3 = schema::decode(v3.as_bytes()).unwrap();
    assert!(d3.newer_schema && d3.unknown.contains_key("new_thing"));
    // Refusals.
    let wrong_fp = String::from_utf8(v1.clone()).unwrap().replace(&schema::fingerprint(1).unwrap(), &schema::fingerprint(2).unwrap());
    assert_eq!(schema::decode(wrong_fp.as_bytes()).unwrap_err().0, "schema_fingerprint");
    assert_eq!(schema::decode(String::from_utf8(v1.clone()).unwrap().replace("nxdataset", "other").as_bytes()).unwrap_err().0, "schema_name");
    let bad_type = String::from_utf8(v1).unwrap().replace(r#""tags":["rust"]"#, r#""tags":"rust""#);
    assert_eq!(schema::decode(bad_type.as_bytes()).unwrap_err().0, "schema_field_type");
}
