// =============================================================================
// File: crates/nexus-runtime/tests/aggregate_cli.rs
// Purpose: End-to-end test of `nexus-runtime update aggregate` (roadmap NT-04):
//          five honest updates and one crafted update (each signed by its own
//          throwaway key) plus junk, a symlink and a non-.nxu file sit in an
//          inbox; the command must refuse the junk and the link, leave the
//          crafted update out under Multi-Krum, and write a new signed `.nxu`
//          that passes `update verify`.
// Inputs:  The built binary and files it writes in a fresh temporary folder.
//          Keys are throwaway files in that folder (never the user's key).
// Security controls exercised: CWE-345 (only verified files are used),
//          CWE-59 (links refused), poisoning bound (crafted update dropped),
//          CWE-20 (bad method name refused), NIST SI-7 (output re-verified).
// Dependencies: std only, plus the crate's own `nxu`, `media_signing` and
//          `native_io` for building inputs.
// =============================================================================
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::native_io::{encode, write_streaming, Dt, PlannedTensor};
use nexus_runtime::nxu::{self, BaseView};

const Q: &str = "model.layers.0.self_attn.q_proj";
const O: usize = 16;
const I: usize = 12;
const R: usize = 2;

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_aggregate_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("inbox")).unwrap();
    d
}

fn lcg(seed: u64) -> impl FnMut() -> f32 {
    let mut x = seed;
    move || {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((x >> 33) as f32 / (1u64 << 31) as f32) * 2.0 - 1.0
    }
}

fn run(args: &[&str], key: &Path) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(args)
        .env("NEXUS_UPDATE_KEY", key)
        .env("NEXUS_GROWTH_MIN_FREE_GIB", "0")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

/// Signs one update: shared direction (A0, B0) + small per-peer noise, with
/// `sign` = -1 for the crafted one (same size, opposite direction).
fn update(d: &Path, base: &Path, peer: u64, sign: f32) -> Vec<u8> {
    let mut g = lcg(42);
    let a0: Vec<f32> = (0..R * I).map(|_| g() * 0.08).collect();
    let b0: Vec<f32> = (0..O * R).map(|_| g() * 0.08).collect();
    let mut n = lcg(1000 + peer);
    let a: Vec<f32> = a0.iter().map(|x| x + 0.004 * n()).collect();
    let b: Vec<f32> = b0.iter().map(|x| sign * (x + 0.004 * n())).collect();
    let st = nxu::SafetensorsBase::open(base, None, Some("llama".into())).unwrap();
    let key = SigningKey::load_or_create_at(&d.join(format!("peer{peer}.pk8"))).unwrap();
    let req = nxu::SignRequest {
        base: nxu::BaseRef {
            sha256: st.sha256().to_string(),
            arch: "llama".into(),
            params: st.params().unwrap_or(0),
        },
        alpha_milli: (R as u64) * 1000,
        parent: None,
        stats: nxu::Stats {
            rows: 100,
            steps: 10,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: nxu::unix_now(),
        lifetime_s: 86_400,
    };
    let t = vec![
        nxu::AdapterTensor {
            name: format!("{Q}.lora_A.weight"),
            dtype: Dt::F32,
            shape: vec![R, I],
            data: encode(Dt::F32, &a),
        },
        nxu::AdapterTensor {
            name: format!("{Q}.lora_B.weight"),
            dtype: Dt::F32,
            shape: vec![O, R],
            data: encode(Dt::F32, &b),
        },
    ];
    let bytes = nxu::build_update(&key, &t, &req).unwrap();
    // Every input is a valid update: the attack is in the direction only.
    nxu::verify(&bytes, &st, &nxu::VerifyPolicy::at(nxu::unix_now())).unwrap();
    bytes
}

#[test]
fn aggregate_refuses_junk_drops_the_crafted_update_and_writes_a_verified_nxu() {
    let d = dir();
    let base = d.join("base.safetensors");
    let w: Vec<f32> = (0..O * I).map(|k| ((k % 7) as f32 - 3.0) * 0.1).collect();
    let plan = vec![PlannedTensor {
        name: format!("{Q}.weight"),
        dtype: Dt::F32,
        shape: vec![O, I],
    }];
    write_streaming(&base, &[], &plan, 1 << 20, |_, _| Ok(encode(Dt::F32, &w))).unwrap();
    let inbox = d.join("inbox");
    for p in 0..5u64 {
        std::fs::write(
            inbox.join(format!("honest{p}.nxu")),
            update(&d, &base, p, 1.0),
        )
        .unwrap();
    }
    let bad = update(&d, &base, 9, -1.0);
    std::fs::write(inbox.join("crafted.nxu"), &bad).unwrap();
    // Junk, a tampered copy, a link and a non-.nxu file.
    std::fs::write(inbox.join("junk.nxu"), b"not an update").unwrap();
    let mut t = bad.clone();
    let last = t.len() - 1;
    t[last] ^= 1;
    std::fs::write(inbox.join("tampered.nxu"), &t).unwrap();
    std::os::unix::fs::symlink(inbox.join("honest0.nxu"), inbox.join("link.nxu")).unwrap();
    std::fs::write(inbox.join("notes.txt"), b"ignored").unwrap();

    let key = d.join("me.pk8");
    let out = d.join("round.nxu");
    let (ok, js) = run(
        &[
            "update",
            "aggregate",
            "--inbox",
            inbox.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--arch",
            "llama",
            "--method",
            "multi-krum",
            "--krum-f",
            "1",
            "--rank",
            "2",
        ],
        &key,
    );
    assert!(ok, "{js}");
    let v: serde_json::Value = serde_json::from_str(&js).unwrap();
    let refused: Vec<(String, String)> = v["refused_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["file"].as_str().unwrap().to_string(),
                r["refusal"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let names: Vec<&str> = refused.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(
        names,
        ["junk.nxu", "link.nxu", "tampered.nxu"],
        "{refused:?}"
    );
    assert!(!names.contains(&"notes.txt"));
    let bad_id = nxu::sha256_hex(&bad);
    let c = v["contributions"].as_array().unwrap();
    assert_eq!(c.len(), 6);
    let crafted = c
        .iter()
        .find(|x| x["update_id"] == bad_id.as_str())
        .unwrap();
    assert_eq!(crafted["counted"], false, "{crafted}");
    assert_eq!(crafted["reason"], "krum_outlier");
    assert_eq!(c.iter().filter(|x| x["counted"] == true).count(), 5);

    // The output passes the full verifier through the CLI.
    let (ok, js) = run(
        &[
            "update",
            "verify",
            out.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--arch",
            "llama",
        ],
        &key,
    );
    assert!(ok, "{js}");
    // Never overwrites.
    let (ok, _) = run(
        &[
            "update",
            "aggregate",
            "--inbox",
            inbox.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--arch",
            "llama",
        ],
        &key,
    );
    assert!(!ok);
    // Trimmed mean (default) also works on the same inbox.
    let out2 = d.join("round2.nxu");
    let (ok, js) = run(
        &[
            "update",
            "aggregate",
            "--inbox",
            inbox.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--out",
            out2.to_str().unwrap(),
            "--arch",
            "llama",
            "--rank",
            "2",
        ],
        &key,
    );
    assert!(ok, "{js}");
    // Bad method name and too few updates are refused.
    let (ok, _) = run(
        &[
            "update",
            "aggregate",
            "--inbox",
            inbox.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--out",
            d.join("x.nxu").to_str().unwrap(),
            "--arch",
            "llama",
            "--method",
            "mean",
        ],
        &key,
    );
    assert!(!ok);
    let (ok, _) = run(
        &[
            "update",
            "aggregate",
            "--inbox",
            inbox.to_str().unwrap(),
            "--base",
            base.to_str().unwrap(),
            "--out",
            d.join("y.nxu").to_str().unwrap(),
            "--arch",
            "llama",
            "--min-updates",
            "7",
        ],
        &key,
    );
    assert!(!ok);
    assert!(!d.join("x.nxu").exists() && !d.join("y.nxu").exists());
    // SECURITY: the free-space floor of the growth limits holds for the combined update too (CWE-400, SC-5).
    let full = d.join("full.nxu");
    let limits = d.join("growth-limits.json");
    let set = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(["growth-limits", "--set-min-free-gib", "1000000", "--file"])
        .arg(&limits)
        .output()
        .unwrap();
    assert!(set.status.success());
    let refused = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(["update", "aggregate", "--rank", "2", "--arch", "llama"])
        .arg("--inbox")
        .arg(&inbox)
        .arg("--base")
        .arg(&base)
        .arg("--out")
        .arg(&full)
        .env("NEXUS_UPDATE_KEY", &key)
        .env("NEXUS_GROWTH_LIMITS", &limits)
        .env_remove("NEXUS_GROWTH_MIN_FREE_GIB")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("disk-floor:"));
    assert!(!full.exists());
    let _ = std::fs::remove_dir_all(&d);
}
