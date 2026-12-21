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
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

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
    Key {
        pk8: id.pkcs8().to_vec(),
        hex: id.public_hex(),
    }
}

fn id(k: &Key) -> MeshIdentity {
    MeshIdentity::from_pkcs8(&k.pk8).unwrap()
}

fn cfg_text(ca: &Key, peers: &[&Key], extra: &str) -> String {
    let mut s = format!(
        "enabled = true\n[node]\nlabel = \"n\"\ntrusted_cluster_ca_pubkey = \"{}\"\n",
        ca.hex
    );
    for p in peers {
        s += &format!("[[peers]]\nnode_pubkey = \"{}\"\n", p.hex);
    }
    let list: Vec<String> = peers.iter().map(|p| format!("\"{}\"", p.hex)).collect();
    s += &format!("[namespaces.team]\npeers = [{}]\nallow_export = true\n[namespaces.shared]\npeers = [{}]\nallow_export = true\ncross_tenant = true\n", list.join(", "), list.join(", "));
    s + extra
}

fn store(ca: &Key, me: &Key, peers: &[&Key], extra: &str) -> Store {
    let cfg = MeshConfig::parse(&cfg_text(ca, peers, extra)).unwrap();
    Store::open(
        std::path::Path::new(":memory:"),
        Keyring::new([5u8; 32]),
        cfg,
        id(me),
    )
    .unwrap()
}

#[allow(dead_code)]
fn claim(s: &str, p: &str, o: &str) -> Claim {
    Claim {
        subject: s.into(),
        predicate: p.into(),
        object: o.into(),
        valid_from_ms: 0,
        tags: vec![],
    }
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
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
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
    let t: Vec<Vec<f32>> = (0..workers)
        .map(|_| (0..d).map(|_| lcg(&mut s) * 4.0 - 2.0).collect())
        .collect();
    let opt: Vec<f32> = (0..d)
        .map(|j| t.iter().map(|ti| ti[j]).sum::<f32>() / workers as f32)
        .collect();
    let loss = |th: &[f32]| -> f64 {
        (0..workers)
            .map(|i| {
                (0..d)
                    .map(|j| 0.5 * a[j] as f64 * ((th[j] - t[i][j]) as f64).powi(2))
                    .sum::<f64>()
            })
            .sum()
    };
    let (l0, lstar) = (loss(&vec![0.0; d]), loss(&opt));
    let nodes: Vec<MeshIdentity> = (0..workers)
        .map(|_| MeshIdentity::generate().unwrap())
        .collect();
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
    assert_eq!(
        diloco::open(&f, 4, &is_trusted).unwrap_err().0,
        "wrong_round"
    );
    let stranger = MeshIdentity::generate().unwrap();
    let f2 = diloco::seal(&stranger, "cell-7", 3, &q, None).unwrap();
    assert_eq!(
        diloco::open(&f2, 3, &is_trusted).unwrap_err().0,
        "untrusted_origin"
    );
    // Schedule: due at start, not again until 30 minutes later.
    let mut sch = diloco::Schedule {
        interval_ms: diloco::DEFAULT_OUTER_INTERVAL_MS,
        last_ms: 0,
    };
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
    assert!(
        (m0 - 0.45).abs() < 0.08 && (m1 - 0.6).abs() < 0.08,
        "{m0} {m1}"
    );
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
        assert!(
            e >= closed * 0.999 && e <= closed * 1.01,
            "{s} {t}: {e} vs {closed}"
        );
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
    assert_eq!(
        diloco::export(&mut st, "shared", "cell-1", 1, &q, None)
            .unwrap_err()
            .0,
        "dp_required"
    );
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

fn capsule(
    st_cfg: &MeshConfig,
    who: &MeshIdentity,
    name: &str,
    claims: &[Claim],
    rows: &[nexus_mesh::scrubber::GeneralizedRecord],
) -> Vec<u8> {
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
    std::fs::write(
        ws.join("notes.txt"),
        format!("internal planning notes {canary} end"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        let outside = tmpdir("outside");
        std::fs::write(
            outside.join("leak.txt"),
            "outside text that is long enough to probe for memorised spans here",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("link")).unwrap();
    }
    let who = id(&me);
    // Clean, generalised capsule.
    let clean = capsule(
        &cfg,
        &who,
        "billing-tips",
        &[claim("invoices", "need", "row locks before discounts")],
        &[row("discount applied twice", "lock the row first")],
    );
    let r = memaudit::audit(&clean, &ws, std::slice::from_ref(&canary)).unwrap();
    assert!(!r.blocked(), "{r:?}");
    assert!(r.files >= 2 && r.probes > 0);
    assert!(r.files <= 2, "symlink followed");
    // Memorised: a row reproduces a private span verbatim.
    let leak = capsule(
        &cfg,
        &who,
        "billing-tips",
        &[],
        &[row("how to settle", &private[10..110])],
    );
    let r = memaudit::audit(&leak, &ws, std::slice::from_ref(&canary)).unwrap();
    assert!(
        r.blocked()
            && r.hits
                .iter()
                .any(|h| h.probe == "extraction" && h.file == "src/billing.rs")
    );
    // Canary exposure.
    let can = capsule(
        &cfg,
        &who,
        "notes",
        &[claim("plan", "mentions", &canary)],
        &[],
    );
    let r = memaudit::audit(&can, &ws, std::slice::from_ref(&canary)).unwrap();
    assert!(r.hits.iter().any(|h| h.probe == "canary"));
    // The report names files and offsets only, never private text.
    assert!(!serde_json::to_string(&r)
        .unwrap()
        .contains("settle_invoice"));
}

/// CAP-215: publish-preview diff inspector, library + CLI side (the desktop side is
/// cap215_publish_preview_over_http_and_desktop in nexus-runtime fourth_mode_mesh_profiles.rs): the preview lists every claim, row, tag and
/// micro-cell id that would leave the node with a digest; publication is refused by default, with
/// an approval by a non-allow-listed key, for a different capsule, with a forged signature or a
/// failed memorisation audit, and succeeds only with the approver's Ed25519 signature.
#[test]
fn cap215_publish_preview_requires_signed_approval() {
    use nexus_mesh::{cas::Registry, memaudit, preview};
    let (ca, me, user, other) = (key(), key(), key(), key());
    let cfg = MeshConfig::parse(&cfg_text(&ca, &[], "")).unwrap();
    let who = id(&me);
    let cap = capsule(
        &cfg,
        &who,
        "tips",
        &[claim("tls", "min_version", "1.3")],
        &[row("weak cipher allowed", "pin TLS 1.3")],
    );
    let cap2 = capsule(
        &cfg,
        &who,
        "tips",
        &[claim("tls", "min_version", "1.2")],
        &[],
    );
    let p = preview::build(&cap).unwrap();
    let kinds: Vec<&str> = p.lines.iter().map(|l| l.kind.as_str()).collect();
    assert!(
        kinds.contains(&"claim")
            && kinds.contains(&"row")
            && kinds.contains(&"tag")
            && kinds.contains(&"meta")
    );
    let text = preview::render(&p);
    assert!(text.contains("+ claim tls | min_version | 1.3") && text.contains(&p.digest));
    let reg = Registry::open(&tmpdir("reg")).unwrap();
    let approvers = [id(&user).public_key()];
    let clean = memaudit::AuditReport::default();
    assert_eq!(
        preview::publish(&reg, &cap, None, &approvers, &clean)
            .unwrap_err()
            .0,
        "approval_required"
    );
    let a_other = preview::approve(&id(&other), &p);
    assert_eq!(
        preview::publish(&reg, &cap, Some(&a_other), &approvers, &clean)
            .unwrap_err()
            .0,
        "approver_not_allowed"
    );
    let a = preview::approve(&id(&user), &p);
    assert_eq!(
        preview::publish(&reg, &cap2, Some(&a), &approvers, &clean)
            .unwrap_err()
            .0,
        "approval_mismatch"
    );
    let mut forged = a.clone();
    forged.sig = hex::encode([0u8; 64]);
    assert_eq!(
        preview::publish(&reg, &cap, Some(&forged), &approvers, &clean)
            .unwrap_err()
            .0,
        "approval_sig"
    );
    let dirty = memaudit::AuditReport {
        hits: vec![memaudit::Hit {
            file: "x".into(),
            offset: 0,
            probe: "canary",
        }],
        ..Default::default()
    };
    assert_eq!(
        preview::publish(&reg, &cap, Some(&a), &approvers, &dirty)
            .unwrap_err()
            .0,
        "memorisation_detected"
    );
    assert!(reg.index().unwrap().is_empty());
    let e = preview::publish(&reg, &cap, Some(&a), &approvers, &clean).unwrap();
    assert_eq!(e.capsule_id, p.capsule_id);
    // Control characters in an exported claim cannot rewrite the terminal preview.
    let esc = capsule(&cfg, &who, "esc", &[claim("a", "b", "x\u{1b}[2Jy")], &[]);
    assert!(!preview::render(&preview::build(&esc).unwrap()).contains('\u{1b}'));
    // CLI: `preview-skill` prints the diff and the digest; `approve-skill` refuses without the typed digest prefix
    // and writes an approval the publish gate accepts with it.
    let d = tmpdir("cli215");
    let (cap_f, key_f, out_f) = (
        d.join("tips.nxskill"),
        d.join("user.pk8"),
        d.join("approval.json"),
    );
    std::fs::write(&cap_f, &cap).unwrap();
    std::fs::write(&key_f, &user.pk8).unwrap();
    let bin = env!("CARGO_BIN_EXE_nexus-mesh");
    let o = std::process::Command::new(bin)
        .args(["preview-skill", "--in"])
        .arg(&cap_f)
        .output()
        .unwrap();
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["digest"], p.digest.as_str());
    assert!(String::from_utf8_lossy(&o.stderr).contains("+ claim tls | min_version | 1.3"));
    let approve = |confirm: &str| {
        std::process::Command::new(bin)
            .args(["approve-skill", "--in"])
            .arg(&cap_f)
            .arg("--key")
            .arg(&key_f)
            .args(["--confirm", confirm, "--out"])
            .arg(&out_f)
            .output()
            .unwrap()
    };
    assert!(!approve("000000000000").status.success());
    assert!(
        !out_f.exists(),
        "nothing is signed without the typed digest prefix"
    );
    assert!(approve(&p.digest[..12]).status.success());
    let a_cli: preview::Approval = serde_json::from_slice(&std::fs::read(&out_f).unwrap()).unwrap();
    assert_eq!(a_cli.approver, user.hex);
    let reg2 = Registry::open(&tmpdir("reg215")).unwrap();
    assert_eq!(
        preview::publish(&reg2, &cap, Some(&a_cli), &approvers, &clean)
            .unwrap()
            .capsule_id,
        p.capsule_id
    );
}

// ----------------------------------------------------------------------------- CAP-216

/// CAP-216: decentralised content-addressed skill registry: one capsule is written as an OCI
/// image layout (oci-layout, index.json, sha256 blobs, artifact manifest), as IPFS raw blocks
/// whose CIDv1s match the published vector for "hello world", and as a static folder registry
/// cloned through a plain Git repository; every import re-hashes every blob, and a tampered blob,
/// a traversal-style digest and an unknown tag are refused.
#[test]
fn cap216_oci_ipfs_git_registry() {
    use nexus_mesh::{
        cas::{PageStore, Registry},
        oci,
    };
    use sha2::Digest;
    let (ca, me) = (key(), key());
    let cfg = MeshConfig::parse(&cfg_text(&ca, &[], "")).unwrap();
    let mut b = nexus_mesh::skill::Builder::new("crypto-hygiene", "2.0.1", "team", &["crypto"]);
    for i in 0..3u8 {
        b = b.cell(
            (0..nexus_mesh::skill::CELL_BYTES)
                .map(|j| (j as u8).wrapping_mul(7).wrapping_add(i))
                .collect(),
            [0.1; 64],
        );
    }
    let cap = b
        .claim(claim("aes", "mode", "gcm"))
        .build(&id(&me), &cfg, now_ms())
        .unwrap()
        .0;

    // OCI image layout.
    let dir = tmpdir("oci");
    let md = oci::export_layout(&dir, &cap).unwrap();
    assert!(md.starts_with("sha256:"));
    let layout: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("oci-layout")).unwrap()).unwrap();
    assert_eq!(layout["imageLayoutVersion"], "1.0.0");
    let idx: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
    assert_eq!(
        idx["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"],
        "crypto-hygiene:2.0.1"
    );
    // Every blob's file name is the SHA-256 of its bytes (independent re-hash).
    for e in std::fs::read_dir(dir.join("blobs/sha256")).unwrap() {
        let e = e.unwrap();
        assert_eq!(
            hex::encode(sha2::Sha256::digest(std::fs::read(e.path()).unwrap())),
            e.file_name().to_string_lossy()
        );
    }
    assert_eq!(
        oci::import_layout(&dir, "crypto-hygiene", "2.0.1").unwrap(),
        cap
    );
    assert_eq!(
        oci::import_layout(&dir, "crypto-hygiene", "9.9.9")
            .unwrap_err()
            .0,
        "oci_tag_missing"
    );
    let cap_blob = dir
        .join("blobs/sha256")
        .join(hex::encode(sha2::Sha256::digest(&cap)));
    let mut t = std::fs::read(&cap_blob).unwrap();
    t[100] ^= 1;
    std::fs::write(&cap_blob, &t).unwrap();
    assert_eq!(
        oci::import_layout(&dir, "crypto-hygiene", "2.0.1")
            .unwrap_err()
            .0,
        "oci_digest_mismatch"
    );
    let bad = idx.to_string().replace(
        md.trim_start_matches("sha256:"),
        "../../../../etc/passwd000000000000000000000000000000000000000000",
    );
    std::fs::write(dir.join("index.json"), bad).unwrap();
    assert!(oci::import_layout(&dir, "crypto-hygiene", "2.0.1").is_err());

    // IPFS raw blocks: published CIDv1 vector for the 11 bytes "hello world".
    assert_eq!(
        oci::cid_raw(b"hello world"),
        "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"
    );
    let ip = tmpdir("ipfs");
    let cids = oci::export_ipfs_blocks(&ip, &cap).unwrap();
    assert_eq!(cids.len(), cap.len().div_ceil(4096));
    assert_eq!(oci::import_ipfs_blocks(&ip, &cids).unwrap(), cap);
    std::fs::write(ip.join("blocks").join(&cids[1]), b"evil").unwrap();
    assert_eq!(
        oci::import_ipfs_blocks(&ip, &cids).unwrap_err().0,
        "ipfs_block_mismatch"
    );
    assert_eq!(
        oci::import_ipfs_blocks(&ip, &["b../../x".to_string()])
            .unwrap_err()
            .0,
        "ipfs_cid"
    );

    // Static registry inside a Git repository, fetched from a clone.
    let git = |args: &[&str], cwd: &std::path::Path| {
        let ok = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?}");
    };
    let repo = tmpdir("git");
    git(&["init", "-q"], &repo);
    let reg = Registry::open(&repo.join("registry")).unwrap();
    let entry = reg.publish(&cap).unwrap();
    git(&["add", "."], &repo);
    git(
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "-m",
            "publish",
        ],
        &repo,
    );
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
    extra.insert(
        "x_future_hint".to_string(),
        serde_json::json!({"k": [1, 2]}),
    );
    let v2 = schema::encode(&r, 2, &extra).unwrap();
    let d = schema::decode(&v2).unwrap();
    assert_eq!(d.record, r);
    assert_eq!(
        d.unknown.get("x_future_hint"),
        Some(&serde_json::json!({"k": [1, 2]}))
    );
    assert_eq!(schema::forward(&d), v2);
    // Key order on the wire does not matter: a re-ordered copy canonicalises to the same bytes.
    let v: serde_json::Value = serde_json::from_slice(&v2).unwrap();
    let mut obj: Vec<(String, serde_json::Value)> =
        v.as_object().unwrap().clone().into_iter().collect();
    obj.reverse();
    let shuffled = format!(
        "{{{}}}",
        obj.iter()
            .map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap(), v))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(schema::decode(shuffled.as_bytes()).unwrap().canonical, v2);
    // Same content id for the forwarded record.
    let idv = nexus_mesh::store::item_id(nexus_mesh::store::ItemType::Row, "team", &v2);
    assert_eq!(
        nexus_mesh::store::item_id(
            nexus_mesh::store::ItemType::Row,
            "team",
            &schema::forward(&d)
        ),
        idv
    );
    // Older record read by the newer reader: defaults for the new fields.
    let v1 = schema::encode(&r, 1, &BTreeMap::new()).unwrap();
    let d1 = schema::decode(&v1).unwrap();
    assert_eq!(
        d1.defaulted,
        vec!["license".to_string(), "language".to_string()]
    );
    assert_eq!(
        schema::field_or_default(&v1, "license").unwrap(),
        serde_json::json!("unknown")
    );
    assert_ne!(schema::fingerprint(1), schema::fingerprint(2));
    // Future version: kept as opaque, flagged, fields preserved.
    let v3 = format!(
        r#"{{"fields":{{"problem":"p","new_thing":true}},"fingerprint":"{}","schema":"nxdataset","version":3}}"#,
        "ab".repeat(32)
    );
    let d3 = schema::decode(v3.as_bytes()).unwrap();
    assert!(d3.newer_schema && d3.unknown.contains_key("new_thing"));
    // Refusals.
    let wrong_fp = String::from_utf8(v1.clone()).unwrap().replace(
        &schema::fingerprint(1).unwrap(),
        &schema::fingerprint(2).unwrap(),
    );
    assert_eq!(
        schema::decode(wrong_fp.as_bytes()).unwrap_err().0,
        "schema_fingerprint"
    );
    assert_eq!(
        schema::decode(
            String::from_utf8(v1.clone())
                .unwrap()
                .replace("nxdataset", "other")
                .as_bytes()
        )
        .unwrap_err()
        .0,
        "schema_name"
    );
    let bad_type = String::from_utf8(v1)
        .unwrap()
        .replace(r#""tags":["rust"]"#, r#""tags":"rust""#);
    assert_eq!(
        schema::decode(bad_type.as_bytes()).unwrap_err().0,
        "schema_field_type"
    );
}

// ----------------------------------------------------------------------------- CAP-226

/// CAP-226: private team prompt-cache and project-twin sharing: the CI node indexes the repo at
/// commit HEAD (file hashes + symbol table) and the prefill anchor for one model into signed,
/// content-addressed pages; a teammate pulls everything once, then for the next commit pulls
/// only the changed file's pages; the anchor is used only with the same model, the twin only for
/// the checked-out commit, and an untrusted builder or a tampered manifest is refused.
#[test]
fn cap226_team_twin_and_prefill_sharing() {
    use nexus_mesh::cas::PageStore;
    use nexus_mesh::twin;
    let repo = tmpdir("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    for i in 0..40 {
        std::fs::write(
            repo.join(format!("src/mod{i:02}.rs")),
            format!("pub fn handler_{i}() {{}}\nstruct State{i};\n"),
        )
        .unwrap();
    }
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let (ci, other) = (
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
    );
    let ci_pages = PageStore::open(&tmpdir("ci-pages")).unwrap();
    let model = "aa".repeat(32);
    let anchor: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
    let c1 = "1".repeat(40);
    let m1 = twin::publish(&ci, &ci_pages, "nexus", &repo, &c1, &model, &anchor).unwrap();
    let dev = PageStore::open(&tmpdir("dev-pages")).unwrap();
    let trusted = [ci.public_key()];
    let t1 = twin::receive(&m1, &trusted, &c1, &model, &dev, &ci_pages).unwrap();
    assert_eq!(t1.files.len(), 40);
    assert!(
        t1.files[3].symbols.contains(&"handler_3".to_string())
            && t1.files[3].symbols.contains(&"State3".to_string())
    );
    assert_eq!(t1.anchor.as_deref(), Some(&anchor[..]));
    let first = t1.pages_pulled;
    // Next commit changes one file: only its page comes over.
    std::fs::write(repo.join("src/mod07.rs"), "pub fn handler_7_v2() {}\n").unwrap();
    let c2 = "2".repeat(40);
    let m2 = twin::publish(&ci, &ci_pages, "nexus", &repo, &c2, &model, &anchor).unwrap();
    let t2 = twin::receive(&m2, &trusted, &c2, &model, &dev, &ci_pages).unwrap();
    println!(
        "CAP-226 pages pulled: first commit {first}, next commit {}",
        t2.pages_pulled
    );
    assert_eq!(t2.pages_pulled, 1);
    assert!(first > 40);
    // Different local model: twin yes, anchor no.
    let t3 = twin::receive(&m2, &trusted, &c2, &"bb".repeat(32), &dev, &ci_pages).unwrap();
    assert!(t3.anchor.is_none() && t3.files.len() == 40);
    assert_eq!(
        twin::receive(&m2, &trusted, &c1, &model, &dev, &ci_pages)
            .unwrap_err()
            .0,
        "commit_mismatch"
    );
    let m_other = twin::publish(&other, &ci_pages, "nexus", &repo, &c2, &model, &anchor).unwrap();
    assert_eq!(
        twin::receive(&m_other, &trusted, &c2, &model, &dev, &ci_pages)
            .unwrap_err()
            .0,
        "builder_not_trusted"
    );
    let mut bad = m2.clone();
    bad.commit = c1.clone();
    assert_eq!(
        twin::receive(&bad, &trusted, &c1, &model, &dev, &ci_pages)
            .unwrap_err()
            .0,
        "twin_sig"
    );
}

// ----------------------------------------------------------------------------- CAP-227

/// CAP-227: automated security-advisory feed ingestion: a sentinel node signs a batch of
/// OSV-format advisories, every raw document passes the Data Airlock (archived byte-exact under a
/// SHA-256 artifact id, invisible controls stripped), quarantine refuses malformed ids, unknown ecosystems and future-dated
/// entries and strips markup from summaries, the rest compile into engram claims in the
/// `advisories` namespace, replicate to an offline workstation by `.nxbundle`, and the
/// workstation answers "is this version affected?" offline; unsigned or foreign batches are refused.
#[test]
fn cap227_advisory_feed_into_mesh() {
    use nexus_mesh::{advisory, bundle};
    let (ca, sentinel, ws) = (key(), key(), key());
    let extra = "[namespaces.advisories]\npeers = [{P}]\nallow_export = true\n";
    let mk = |me: &Key, peer: &Key| {
        let cfg = MeshConfig::parse(&cfg_text(
            &ca,
            &[peer],
            &extra.replace("{P}", &format!("\"{}\"", peer.hex)),
        ))
        .unwrap();
        Store::open(
            std::path::Path::new(":memory:"),
            Keyring::new([5u8; 32]),
            cfg,
            id(me),
        )
        .unwrap()
    };
    let mut sst = mk(&sentinel, &ws);
    let mut wst = mk(&ws, &sentinel);
    let adv = |id: &str,
               eco: &str,
               name: &str,
               intro: &str,
               fixed: &str,
               modified: &str,
               summary: &str| {
        serde_json::json!({
            "id": id, "modified": modified, "summary": summary, "aliases": [],
            "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "SEMVER", "events": [{"introduced": intro}, {"fixed": fixed}]}]}]
        }).to_string()
    };
    let docs = vec![
        adv(
            "DEMO-2026-0001",
            "crates.io",
            "libparse",
            "1.2.0",
            "1.4.3",
            "2026-11-30T00:00:00Z",
            "Heap overflow in <b>parser</b>\u{E0041}\u{202E}",
        ),
        adv(
            "DEMO-2026-0002",
            "PyPI",
            "fastyaml",
            "0",
            "6.0.1",
            "2026-12-01T00:00:00Z",
            "Unsafe load",
        ),
        adv(
            "not an id",
            "npm",
            "x",
            "0",
            "1.0.0",
            "2026-12-01T00:00:00Z",
            "bad id",
        ),
        adv(
            "DEMO-2026-0003",
            "MadeUpEco",
            "y",
            "0",
            "1.0.0",
            "2026-12-01T00:00:00Z",
            "bad ecosystem",
        ),
        adv(
            "DEMO-2026-0004",
            "npm",
            "z",
            "0",
            "1.0.0",
            "2999-01-01T00:00:00Z",
            "future",
        ),
    ];
    let sid = id(&sentinel);
    let b = advisory::Batch::sign(&sid, "osv:demo", docs);
    let sentinels = [sid.public_key()];
    let archive = nexus_store::NexusStore::open_in_memory().unwrap();
    let rep = advisory::ingest_via_airlock(&mut sst, &archive, &b, &sentinels, now_ms()).unwrap();
    assert_eq!(rep.ingested, 2);
    // Every raw document went through the Airlock and is archived under a 64-hex artifact id.
    assert_eq!(rep.airlock_artifacts.len(), 5);
    assert!(rep
        .airlock_artifacts
        .iter()
        .all(|(_, a)| a.len() == 64 && a.chars().all(|c| c.is_ascii_hexdigit())));
    let prov = sst
        .claims("advisories")
        .unwrap()
        .into_iter()
        .find(|(_, c)| c.predicate == "airlock_artifact" && c.subject == "DEMO-2026-0001")
        .unwrap()
        .1;
    assert_eq!(prov.object, rep.airlock_artifacts[0].1);
    let reasons: Vec<&str> = rep.quarantined.iter().map(|q| q.1.as_str()).collect();
    assert_eq!(reasons, vec!["bad_id", "ecosystem", "bad_modified"]);
    let summary = sst
        .claims("advisories")
        .unwrap()
        .into_iter()
        .find(|(_, c)| c.predicate == "summary" && c.subject == "DEMO-2026-0001")
        .unwrap()
        .1;
    assert!(!summary.object.contains('<'));
    assert!(!summary.object.contains('\u{E0041}') && !summary.object.contains('\u{202E}'));
    // Replicate to the offline workstation by bundle.
    let bytes = bundle::export(&mut sst, "advisories", None, None).unwrap();
    bundle::import(&mut wst, &bytes, &|_| true).unwrap();
    assert_eq!(
        advisory::affected(&wst, "crates.io", "libparse", "1.3.9").unwrap(),
        vec!["DEMO-2026-0001".to_string()]
    );
    assert!(advisory::affected(&wst, "crates.io", "libparse", "1.4.3")
        .unwrap()
        .is_empty());
    assert!(advisory::affected(&wst, "crates.io", "libparse", "1.10.0")
        .unwrap()
        .is_empty());
    assert!(advisory::affected(&wst, "crates.io", "libparse", "1.1.9")
        .unwrap()
        .is_empty());
    assert_eq!(
        advisory::affected(&wst, "PyPI", "fastyaml", "5.4").unwrap(),
        vec!["DEMO-2026-0002".to_string()]
    );
    // Signature and sentinel checks.
    let mut forged = b.clone();
    forged.advisories[0] = forged.advisories[0].replace("1.4.3", "9.9.9");
    assert_eq!(
        advisory::ingest(&mut sst, &forged, &sentinels, now_ms())
            .unwrap_err()
            .0,
        "batch_sig"
    );
    let rogue = advisory::Batch::sign(&id(&ws), "osv:demo", vec![]);
    assert_eq!(
        advisory::ingest(&mut sst, &rogue, &sentinels, now_ms())
            .unwrap_err()
            .0,
        "sentinel_not_trusted"
    );
}

// ----------------------------------------------------------------------------- CAP-229

/// CAP-229: cross-model skill translation over the mesh: a 256-wide "server" model and a 96-wide
/// "laptop" model each fit ridge maps to the shared 512-dimensional Universal Anchor Subspace from
/// the same anchor prompts; a skill direction learned on the server is exported as a 4 KiB anchor
/// cell, imported by the laptop, and matches the laptop's own ground-truth direction (cosine >
/// 0.95), while a non-finite or padded-garbage anchor cell is refused.
#[test]
fn cap229_cross_model_anchor_translation() {
    use nexus_mesh::anchor::{self, Mat, D_ANCHOR};
    let mut s = 7u64;
    let mut rnd = |r: usize, c: usize| Mat {
        r,
        c,
        d: (0..r * c)
            .map(|_| (lcg(&mut s) as f64 - 0.5) * 2.0)
            .collect(),
    };
    let latent = 32;
    let n = 600;
    // Shared latent concepts z; each model sees them through its own linear embedding.
    let z = rnd(n, latent);
    let a_big = rnd(latent, 256);
    let a_small = rnd(latent, 96);
    let r_anchor = rnd(latent, D_ANCHOR);
    let mul = |x: &Mat, y: &Mat| {
        let mut m = Mat::zeros(x.r, y.c);
        for i in 0..x.r {
            for k in 0..x.c {
                let v = x.d[i * x.c + k];
                for j in 0..y.c {
                    m.d[i * y.c + j] += v * y.d[k * y.c + j];
                }
            }
        }
        m
    };
    let (h_big, h_small, e) = (mul(&z, &a_big), mul(&z, &a_small), mul(&z, &r_anchor));
    let big = anchor::AnchorMap::fit(&h_big, &e, 1e-3).unwrap();
    let small = anchor::AnchorMap::fit(&h_small, &e, 1e-3).unwrap();
    // A skill = a latent direction v; on each model it appears as v * A.
    let v = rnd(1, latent);
    let skill_big = mul(&v, &a_big).d;
    let truth_small = mul(&v, &a_small).d;
    let cell = anchor::to_cell(&big.export(&skill_big).unwrap()).unwrap();
    assert_eq!(cell.len(), nexus_mesh::skill::CELL_BYTES);
    let got = small.import(&anchor::from_cell(&cell).unwrap()).unwrap();
    let cos = anchor::cosine(&got, &truth_small);
    println!("CAP-229 server->laptop translated skill cosine {cos:.4}");
    assert!(cos > 0.95, "{cos}");
    // An unrelated direction does not match (the check is meaningful).
    let w = rnd(1, latent);
    assert!(anchor::cosine(&got, &mul(&w, &a_small).d).abs() < 0.8);
    let mut bad = cell.clone();
    bad[4000] = 1;
    assert_eq!(anchor::from_cell(&bad).unwrap_err().0, "anchor_cell");
    let mut nan = cell.clone();
    nan[0..4].copy_from_slice(&f32::NAN.to_le_bytes());
    assert_eq!(anchor::from_cell(&nan).unwrap_err().0, "anchor_cell");
    assert!(anchor::to_cell(&[0.0; 3]).is_err());
}

// ----------------------------------------------------------------------------- CAP-234

/// CAP-234: git-branch-bound knowledge namespaces: claims made on a branch live in that branch's
/// overlay, the view switches automatically when `git checkout` changes HEAD (read from
/// .git/HEAD, no git process), a detached HEAD sees only the base, and after recording a merge
/// the target branch's view includes the merged branch's assumptions.
#[test]
fn cap234_branch_bound_views() {
    let (ca, me) = (key(), key());
    let mut st = store(&ca, &me, &[], "");
    let repo = tmpdir("branches");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    let checkout =
        |b: &str| std::fs::write(repo.join(".git/HEAD"), format!("ref: refs/heads/{b}\n")).unwrap();
    let view = |st: &Store| {
        let mut v: Vec<String> = st
            .branch_view("team", &repo)
            .unwrap()
            .into_iter()
            .map(|(_, c)| c.object)
            .collect();
        v.sort();
        v
    };
    st.add_claim("team", &claim("api", "style", "rest"), None)
        .unwrap(); // base
    checkout("legacy-v1");
    st.add_branch_claim("team", &repo, &claim("storage", "engine", "mysql"))
        .unwrap();
    checkout("v2-rewrite");
    st.add_branch_claim("team", &repo, &claim("storage", "engine", "sqlite-nx"))
        .unwrap();
    assert_eq!(view(&st), vec!["rest", "sqlite-nx"]);
    checkout("legacy-v1");
    assert_eq!(view(&st), vec!["mysql", "rest"]);
    checkout("main");
    assert_eq!(view(&st), vec!["rest"]);
    std::fs::write(repo.join(".git/HEAD"), format!("{}\n", "c".repeat(40))).unwrap();
    assert_eq!(view(&st), vec!["rest"]);
    checkout("main");
    st.record_branch_merge("team", "v2-rewrite", "main")
        .unwrap();
    assert_eq!(view(&st), vec!["rest", "sqlite-nx"]);
    // Bad branch names and HEAD contents are refused.
    assert_eq!(
        st.record_branch_merge("team", "../x", "main")
            .unwrap_err()
            .0,
        "bad_branch"
    );
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/a..b\n").unwrap();
    assert_eq!(st.branch_view("team", &repo).unwrap_err().0, "bad_head");
    // Worktree style `.git` file.
    let wt = tmpdir("worktree");
    std::fs::write(
        wt.join(".git"),
        format!("gitdir: {}\n", repo.join(".git").display()),
    )
    .unwrap();
    checkout("legacy-v1");
    assert_eq!(
        nexus_mesh::branch::head(&wt).unwrap(),
        nexus_mesh::branch::Head::Branch("legacy-v1".into())
    );
}

// ----------------------------------------------------------------------------- CAP-235

/// CAP-235: automated benchmark leaderboard across private mesh nodes: each node runs the pinned
/// held-out suite after every shared dataset generation, signs its score, entries replicate to
/// the other node, both show the same per-node score trajectories and that the team is
/// improving; forged scores, an unpinned suite and non-members are refused.
#[test]
fn cap235_mesh_benchmark_leaderboard() {
    use nexus_mesh::leaderboard::{self, Suite};
    let (ca, a, b, outsider) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], "");
    let mut sb = store(&ca, &b, &[&a], "");
    let suite = Suite {
        name: "repo-heldout".into(),
        cases: (0..20)
            .map(|i| (format!("q{i}"), format!("a{i}")))
            .collect(),
    };
    let pin = suite.hash();
    // Stand-in models: generation g answers the first k(g) questions right.
    let model = |k: usize| {
        move |p: &str| -> String {
            let i: usize = p[1..].parse().unwrap();
            if i < k {
                format!("a{i}")
            } else {
                "?".into()
            }
        }
    };
    for g in 0..4u32 {
        let ea = leaderboard::measure(
            &id(&a),
            &suite,
            &"11".repeat(32),
            g,
            &model(5 + 4 * g as usize),
            now_ms(),
        );
        let eb = leaderboard::measure(
            &id(&b),
            &suite,
            &"22".repeat(32),
            g,
            &model(3 + 3 * g as usize),
            now_ms(),
        );
        assert!(sa.leaderboard_add("team", &pin, &ea).unwrap());
        assert!(sb.leaderboard_add("team", &pin, &eb).unwrap());
    }
    // Replicate both ways.
    for e in sa.leaderboard_entries().unwrap() {
        sb.leaderboard_add("team", &pin, &e).unwrap();
    }
    for e in sb.leaderboard_entries().unwrap() {
        sa.leaderboard_add("team", &pin, &e).unwrap();
    }
    assert_eq!(
        sa.leaderboard_entries().unwrap(),
        sb.leaderboard_entries().unwrap()
    );
    let ta = sb.leaderboard_trajectory(&a.hex, &"11".repeat(32)).unwrap();
    assert_eq!(ta, vec![(0, 0.25), (1, 0.45), (2, 0.65), (3, 0.85)]);
    assert!(leaderboard::team_improving(
        &sa.leaderboard_entries().unwrap()
    ));
    // Refusals.
    let mut forged =
        leaderboard::measure(&id(&a), &suite, &"11".repeat(32), 9, &model(1), now_ms());
    forged.score = 1.0;
    assert_eq!(
        sb.leaderboard_add("team", &pin, &forged).unwrap_err().0,
        "entry_sig"
    );
    let easy = Suite {
        name: "easy".into(),
        cases: vec![("q0".into(), "a0".into())],
    };
    let e = leaderboard::measure(&id(&a), &easy, &"11".repeat(32), 9, &model(1), now_ms());
    assert_eq!(
        sb.leaderboard_add("team", &pin, &e).unwrap_err().0,
        "suite_not_pinned"
    );
    let e = leaderboard::measure(
        &id(&outsider),
        &suite,
        &"33".repeat(32),
        0,
        &model(20),
        now_ms(),
    );
    assert_eq!(
        sb.leaderboard_add("team", &pin, &e).unwrap_err().0,
        "peer_not_allowed"
    );
}

// ----------------------------------------------------------------------------- CAP-225 (partial)

/// Verifier re-execution receipts for public-mesh rows (re-execution branch of CAP-225).
/// (Related, NOT verified by this test: CAP-225 - the title's zero-knowledge proof and enclave attestation are not built.)
/// A submitter signs the outcome of a content-addressed deterministic artifact; a receiving peer
/// re-runs it within 100 ms and accepts only a matching outcome; a lying receipt, a swapped
/// artifact, a failing row and an attestation-only receipt are refused.
#[test]
fn reexec_receipts_for_public_rows() {
    use nexus_mesh::reexec;
    let me = MeshIdentity::generate().unwrap();
    let mut r = row(
        "validate a hostname",
        r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$",
    );
    let art = serde_json::to_vec(&reexec::Artifact::RegexCases {
        cases: vec![
            ("example".into(), true),
            ("-bad".into(), false),
            ("a b".into(), false),
        ],
    })
    .unwrap();
    let rc = reexec::attest(&me, &art, &r).unwrap();
    assert!(rc.passed && rc.artifact.starts_with("artifact://"));
    reexec::check(&rc, &art, &r).unwrap();
    let mut lie = rc.clone();
    lie.outcome = "00".repeat(32);
    assert_eq!(reexec::check(&lie, &art, &r).unwrap_err().0, "receipt_sig");
    let art2 = serde_json::to_vec(&reexec::Artifact::TextChecks {
        must_contain: vec!["a-z".into()],
        must_not_contain: vec![],
    })
    .unwrap();
    assert_eq!(
        reexec::check(&rc, &art2, &r).unwrap_err().0,
        "artifact_mismatch"
    );
    // The row is changed after signing: re-execution disagrees.
    r.solution_pattern = ".*".into();
    assert_eq!(
        reexec::check(&rc, &art, &r).unwrap_err().0,
        "outcome_mismatch"
    );
    let failing = reexec::attest(&me, &art, &r).unwrap();
    assert!(!failing.passed);
    assert_eq!(
        reexec::check(&failing, &art, &r).unwrap_err().0,
        "row_failed"
    );
    let mut att = rc.clone();
    att.attestation = "quote".into();
    assert_eq!(
        reexec::check(&att, &art, &r).unwrap_err().0,
        "attestation_not_supported"
    );
}
