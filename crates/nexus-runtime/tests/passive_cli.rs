// =============================================================================
// File: crates/nexus-runtime/tests/passive_cli.rs
// Purpose: End-to-end test of `nexus-runtime passive enable / status /
//          run-once / disable` (roadmap NT-03a): a real native MLP base and
//          dataset on disk, a temporary policy, growth limits and key (never
//          the user's own files). Checks that a kept generation is a signed
//          `.nxu` that `update verify` accepts against the base, that the base
//          is unchanged, and that disabled models do not train.
// Security controls exercised: deny by default, growth caps resolved first,
//          signed and verified outputs, no writes to the base (NIST AC-3, SI-7).
// Dependencies: std, the crate's `native_io` writer for inputs.
// =============================================================================

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use nexus_runtime::native_io::{encode, sha256_file, write_streaming, Dt, PlannedTensor};

fn fixture(d: &Path) -> (PathBuf, PathBuf) {
    let (h, dim, c) = (8usize, 4usize, 2usize);
    let base = d.join("base.safetensors");
    let t = [
        (
            "fc1.weight",
            vec![h, dim],
            (0..h * dim)
                .map(|i| ((i * 7 % 11) as f32 - 5.0) * 0.4)
                .collect::<Vec<f32>>(),
        ),
        ("fc1.bias", vec![h], vec![0.0; h]),
        (
            "fc2.weight",
            vec![c, h],
            (0..c * h)
                .map(|i| ((i * 3 % 5) as f32 - 2.0) * 0.6)
                .collect(),
        ),
        ("fc2.bias", vec![c], vec![0.0; c]),
    ];
    let plan: Vec<PlannedTensor> = t
        .iter()
        .map(|(n, s, _)| PlannedTensor {
            name: n.to_string(),
            dtype: Dt::F32,
            shape: s.clone(),
        })
        .collect();
    write_streaming(&base, &[], &plan, 1 << 20, |i, _| {
        Ok(encode(Dt::F32, &t[i].2))
    })
    .unwrap();
    let ds = d.join("data.jsonl");
    let mut f = std::fs::File::create(&ds).unwrap();
    let mut x: u64 = 12345;
    for _ in 0..400 {
        let mut row = [0f32; 4];
        for v in row.iter_mut() {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *v = ((x >> 33) as f32 / (1u64 << 31) as f32) * 2.0 - 1.0;
        }
        writeln!(
            f,
            "{{\"x\":[{},{},{},{}],\"y\":{}}}",
            row[0],
            row[1],
            row[2],
            row[3],
            u8::from(row[0] > row[1])
        )
        .unwrap();
    }
    (base, ds)
}

fn run(d: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(args)
        .env("NEXUS_PASSIVE_TRAINING", d.join("passive-training.json"))
        .env("NEXUS_GROWTH_LIMITS", d.join("growth-limits.json"))
        .env("NEXUS_UPDATE_KEY", d.join("keys").join("ed25519.pk8"))
        .output()
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn passive_enable_run_once_verify_and_disable() {
    let d = std::env::temp_dir().join(format!("nexus_passive_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let (base, ds) = fixture(&d);
    // Floor off for the test machine; caps none.
    std::fs::write(d.join("growth-limits.json"), "{\"min_free_disk_bytes\": 0}").unwrap();
    let before = sha256_file(&base).unwrap();
    let (b, s) = (base.to_str().unwrap(), ds.to_str().unwrap());

    // Nothing is enabled by default.
    let (ok, out) = run(&d, &["passive", "status"]);
    assert!(ok && out.contains("\"models\": []"), "{out}");
    let (ok, _) = run(&d, &["passive", "run-once", "toy"]);
    assert!(!ok, "an unlisted model never trains");

    let (ok, out) = run(
        &d,
        &[
            "passive",
            "enable",
            "toy",
            "--base",
            b,
            "--dataset",
            s,
            "--alpha",
            "4",
            "--epochs",
            "2",
            "--lr",
            "0.001",
            "--batch",
            "16",
        ],
    );
    assert!(ok, "{out}");
    let (ok, out) = run(&d, &["passive", "run-once", "toy"]);
    assert!(ok, "{out}");
    assert!(out.contains("\"kept\": true"), "{out}");
    let gen = d.join("passive-training").join("toy").join("gen-0001.nxu");
    assert!(gen.exists());
    // The generation passes the full verifier at the local cap...
    let (ok, out) = run(
        &d,
        &[
            "update",
            "verify",
            gen.to_str().unwrap(),
            "--base",
            b,
            "--max-rel-norm",
            "0.25",
        ],
    );
    assert!(ok, "{out}");
    // ...and the stricter network default reports it as too large to share.
    let (ok, out) = run(
        &d,
        &["update", "verify", gen.to_str().unwrap(), "--base", b],
    );
    assert!(!ok && out.contains("norm_too_large"), "{out}");
    assert_eq!(sha256_file(&base).unwrap(), before, "base untouched");

    // A broken growth limits file stops the run (fail closed).
    std::fs::write(d.join("growth-limits.json"), "{broken").unwrap();
    let (ok, _) = run(&d, &["passive", "run-once", "toy"]);
    assert!(!ok);
    std::fs::write(d.join("growth-limits.json"), "{\"min_free_disk_bytes\": 0}").unwrap();

    let (ok, _) = run(&d, &["passive", "disable", "toy"]);
    assert!(ok);
    let (ok, out) = run(&d, &["passive", "run-once", "toy"]);
    assert!(!ok && out.contains("turned off"), "{out}");
    let (ok, out) = run(&d, &["passive", "status"]);
    assert!(
        ok && out.contains("gen-0001.nxu") && out.contains("\"enabled\": false"),
        "{out}"
    );
    // The status says why the model does not train.
    assert!(out.contains("\"waiting_for\": \"model_disabled\""), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
