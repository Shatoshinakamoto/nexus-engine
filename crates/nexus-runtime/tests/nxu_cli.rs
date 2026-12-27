// =============================================================================
// File: crates/nexus-runtime/tests/nxu_cli.rs
// Purpose: End-to-end test of `nexus-runtime update sign / verify / inspect`
//          (roadmap NT-01): a real base and adapter on disk are signed into a
//          `.nxu`, verified, and tampered copies are refused with the right
//          reason code and exit code 1. `NEXUS_REQUIRE_PQ` counts for every
//          command that reads such a file, with or without `--require-pq`.
// Inputs:  The built binary (CARGO_BIN_EXE_nexus-runtime) and files it writes
//          in a fresh temporary folder. A throwaway key in that folder (never
//          the user's key).
// Security controls exercised: CWE-345 (signature, body hash), CWE-20 (wrong
//          base, structure), CWE-59 (no overwrite of an existing output),
//          CWE-757 (a file with one signature where two are asked for).
// Dependencies: std only, plus the crate's own `native_io` writer for inputs.
// =============================================================================

use std::path::{Path, PathBuf};
use std::process::Command;

use nexus_runtime::native_io::{encode, write_streaming, Dt, PlannedTensor};

/// An empty folder of its own for one test (the tests of this file run side by side).
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_nxu_cli_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn st(path: &Path, tensors: &[(&str, Vec<usize>, Vec<f32>)]) {
    let plan: Vec<PlannedTensor> = tensors
        .iter()
        .map(|(n, s, _)| PlannedTensor {
            name: n.to_string(),
            dtype: Dt::F32,
            shape: s.clone(),
        })
        .collect();
    write_streaming(path, &[], &plan, 1 << 24, |i, _| {
        Ok(encode(Dt::F32, &tensors[i].2))
    })
    .unwrap();
}

fn run(args: &[&str], key: &Path) -> (bool, String) {
    run_with(args, key, None)
}

/// Like [`run`], with `NEXUS_REQUIRE_PQ` set to `require_pq` (or not set, whatever the test's own environment has).
fn run_with(args: &[&str], key: &Path, require_pq: Option<&str>) -> (bool, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"));
    c.args(args)
        .env("NEXUS_UPDATE_KEY", key)
        .env_remove("NEXUS_REQUIRE_PQ")
        // The default floor of 10 GiB free must not decide what these tests show; the floor has its own test below.
        .env("NEXUS_GROWTH_MIN_FREE_GIB", "0");
    if let Some(v) = require_pq {
        c.env("NEXUS_REQUIRE_PQ", v);
    }
    let out = c.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

#[test]
fn update_sign_verify_inspect_and_refusals() {
    let d = dir("sign");
    let (o, i, r) = (16usize, 12usize, 4usize);
    let q = "model.layers.0.self_attn.q_proj";
    let base = d.join("base.safetensors");
    st(
        &base,
        &[
            (
                &format!("{q}.weight"),
                vec![o, i],
                (0..o * i).map(|k| ((k % 7) as f32 - 3.0) * 0.1).collect(),
            ),
            ("model.embed_tokens.weight", vec![32, i], vec![0.01; 32 * i]),
        ],
    );
    let adapter = d.join("adapter.safetensors");
    st(
        &adapter,
        &[
            (
                &format!("base_model.model.{q}.lora_A.weight"),
                vec![r, i],
                (0..r * i).map(|k| ((k % 5) as f32 - 2.0) * 0.01).collect(),
            ),
            (
                &format!("base_model.model.{q}.lora_B.weight"),
                vec![o, r],
                (0..o * r).map(|k| ((k % 3) as f32 - 1.0) * 0.01).collect(),
            ),
        ],
    );
    let key = d.join("keys").join("ed25519.pk8");
    let nxu = d.join("u.nxu");
    let (b, n, x) = (
        base.to_str().unwrap(),
        nxu.to_str().unwrap(),
        adapter.to_str().unwrap(),
    );

    let (ok, out) = run(
        &[
            "update",
            "sign",
            "--adapter",
            x,
            "--base",
            b,
            "--out",
            n,
            "--arch",
            "llama",
            "--alpha",
            "8",
            "--rows",
            "100",
            "--steps",
            "10",
            "--dp-epsilon",
            "8",
        ],
        &key,
    );
    assert!(ok, "sign failed: {out}");
    assert!(out.contains("\"ok\": true"));
    // Never overwrites.
    let (ok, _) = run(
        &[
            "update",
            "sign",
            "--adapter",
            x,
            "--base",
            b,
            "--out",
            n,
            "--arch",
            "llama",
            "--alpha",
            "8",
        ],
        &key,
    );
    assert!(!ok, "second sign to the same path must fail");

    let (ok, out) = run(
        &["update", "verify", n, "--base", b, "--arch", "llama"],
        &key,
    );
    assert!(ok, "verify failed: {out}");
    let (ok, out) = run(&["update", "inspect", n], &key);
    assert!(
        ok && out.contains("lora_delta") && out.contains("dp_epsilon_milli"),
        "{out}"
    );

    // Wrong family.
    let (ok, out) = run(
        &["update", "verify", n, "--base", b, "--arch", "qwen2"],
        &key,
    );
    assert!(!ok && out.contains("wrong_base"), "{out}");
    // A different base file.
    let other = d.join("other.safetensors");
    st(
        &other,
        &[(&format!("{q}.weight"), vec![o, i], vec![0.5; o * i])],
    );
    let (ok, out) = run(
        &["update", "verify", n, "--base", other.to_str().unwrap()],
        &key,
    );
    assert!(!ok && out.contains("wrong_base"), "{out}");
    // A flipped data byte.
    let mut bytes = std::fs::read(&nxu).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x40;
    let bad = d.join("bad.nxu");
    std::fs::write(&bad, &bytes).unwrap();
    let (ok, out) = run(&["update", "inspect", bad.to_str().unwrap()], &key);
    assert!(!ok && out.contains("body_hash_mismatch"), "{out}");
    // Stricter norm cap.
    let (ok, out) = run(
        &[
            "update",
            "verify",
            n,
            "--base",
            b,
            "--max-rel-norm",
            "0.000001",
        ],
        &key,
    );
    assert!(!ok && out.contains("norm_too_large"), "{out}");
    // A pickle-style file renamed to .nxu is not parsed as anything.
    let pk = d.join("evil.nxu");
    std::fs::write(&pk, b"\x80\x04\x95cos\nsystem\n(S'echo hi'\ntR.").unwrap();
    let (ok, out) = run(&["update", "inspect", pk.to_str().unwrap()], &key);
    assert!(
        !ok && (out.contains("malformed") || out.contains("header_too_large")),
        "{out}"
    );
    // NTI-91: the default signature is hybrid (format v2, Ed25519 + ML-DSA-65) and passes `--require-pq`.
    let (ok, out) = run(&["update", "inspect", n], &key);
    assert!(
        ok && out.contains("\"v\": 2") && out.contains("ml-dsa-65"),
        "{out}"
    );
    let (ok, out) = run(&["update", "verify", n, "--base", b, "--require-pq"], &key);
    assert!(ok && out.contains("pq_key_id"), "{out}");
    // A pinned ML-DSA-65 key: the printed digest is the one to pin, another key is refused, a typing error is named.
    let v: serde_json::Value = serde_json::from_str(&out[out.find('{').unwrap()..]).unwrap();
    let pin = v["update"]["pq_key_sha256"].as_str().unwrap().to_string();
    let pinned = |k: &str| {
        run(
            &["update", "verify", n, "--base", b, "--trusted-pq-key", k],
            &key,
        )
    };
    let (ok, out) = pinned(&pin);
    assert!(ok, "{out}");
    let (ok, out) = pinned(&"ab".repeat(32));
    assert!(!ok && out.contains("peer_not_trusted"), "{out}");
    // The short key id is not the pin: refused before the file is read, so nothing is printed about the file.
    let (ok, out) = pinned(&pin[..16]);
    assert!(!ok && !out.contains("refusal"), "{out}");
    // `--classical` writes an old-style v1 file: it still verifies, and `--require-pq` refuses it.
    let v1 = d.join("v1.nxu");
    let (ok, out) = run(
        &[
            "update",
            "sign",
            "--adapter",
            x,
            "--base",
            b,
            "--out",
            v1.to_str().unwrap(),
            "--arch",
            "llama",
            "--alpha",
            "8",
            "--classical",
        ],
        &key,
    );
    assert!(ok, "classical sign failed: {out}");
    let (ok, out) = run(
        &["update", "verify", v1.to_str().unwrap(), "--base", b],
        &key,
    );
    assert!(
        ok && out.contains("\"v\": 1") && !out.contains("pq_key_id"),
        "{out}"
    );
    let (ok, out) = run(
        &[
            "update",
            "verify",
            v1.to_str().unwrap(),
            "--base",
            b,
            "--require-pq",
        ],
        &key,
    );
    assert!(!ok && out.contains("pq_required"), "{out}");
    // `NEXUS_REQUIRE_PQ` asks for the same without the option, in every command that reads such a file; a value nobody
    // knows counts as on, and "off" leaves the file as good as before.
    let old = v1.to_str().unwrap();
    for args in [
        &["update", "verify", old, "--base", b][..],
        &["update", "inspect", old][..],
    ] {
        for on in ["1", "maybe"] {
            let (ok, out) = run_with(args, &key, Some(on));
            assert!(!ok && out.contains("pq_required"), "{args:?} {on}: {out}");
        }
    }
    let (ok, out) = run_with(&["update", "verify", old, "--base", b], &key, Some("0"));
    assert!(ok, "{out}");
    let (ok, out) = run_with(&["update", "verify", n, "--base", b], &key, Some("1"));
    assert!(ok, "a file with both signatures passes: {out}");
    // Key files are owner-only: the Ed25519 key and its ML-DSA-65 companion.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for k in [key.clone(), key.with_file_name("mldsa65.pk8")] {
            assert_eq!(
                std::fs::metadata(&k).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                k.display()
            );
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// The free-space floor of `growth-limits` holds for every command that writes an update (CWE-400, SC-5), set the way a
/// person sets it, also when the output is named without a folder. A refusal leaves no file behind.
#[test]
fn update_writes_keep_the_free_space_floor_of_growth_limits() {
    let d = dir("floor");
    let (o, i, r) = (16usize, 12usize, 4usize);
    let q = "model.layers.0.self_attn.q_proj";
    let base = d.join("base.safetensors");
    st(
        &base,
        &[(&format!("{q}.weight"), vec![o, i], vec![0.1; o * i])],
    );
    let adapter = d.join("adapter.safetensors");
    st(
        &adapter,
        &[
            (
                &format!("{q}.lora_A.weight"),
                vec![r, i],
                vec![0.001; r * i],
            ),
            (
                &format!("{q}.lora_B.weight"),
                vec![o, r],
                vec![0.001; o * r],
            ),
        ],
    );
    let limits = d.join("growth-limits.json");
    let key = d.join("keys").join("ed25519.pk8");
    // Runs the program inside `d` with the policy file, and without the test override of the floor.
    let nexus = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
            .args(args)
            .current_dir(&d)
            .env("NEXUS_UPDATE_KEY", &key)
            .env("NEXUS_GROWTH_LIMITS", &limits)
            .env_remove("NEXUS_GROWTH_MIN_FREE_GIB")
            .env_remove("NEXUS_REQUIRE_PQ")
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
    };
    let floor = |gib: &str| {
        let (ok, out) = nexus(&["growth-limits", "--set-min-free-gib", gib]);
        assert!(ok, "{out}");
    };
    let sign = |out: &str| {
        nexus(&[
            "update",
            "sign",
            "--adapter",
            "adapter.safetensors",
            "--base",
            "base.safetensors",
            "--out",
            out,
            "--arch",
            "llama",
            "--alpha",
            "8",
        ])
    };
    let refused = |(ok, out): (bool, String), file: &str| {
        assert!(!ok && out.contains("disk-floor:"), "{file}: {out}");
        assert!(!d.join(file).exists(), "{file} was written");
        assert!(!d.join(format!("{file}.part")).exists(), "{file}.part");
    };

    floor("0");
    let (ok, out) = sign("u.nxu");
    assert!(ok, "{out}");
    let (ok, out) = nexus(&["update", "pack", "u.nxu", "--out", "u.nxz"]);
    assert!(ok, "{out}");

    // About 1 PB: more than any test machine has free.
    floor("1000000");
    refused(sign("a.nxu"), "a.nxu");
    let relative = format!(".{}b.nxu", std::path::MAIN_SEPARATOR);
    refused(sign(&relative), "b.nxu");
    refused(
        nexus(&["update", "pack", "u.nxu", "--out", "p.nxz"]),
        "p.nxz",
    );
    refused(
        nexus(&["update", "unpack", "u.nxz", "--out", "back.nxu"]),
        "back.nxu",
    );
    // Training is refused before the model is read, so no hours of work are lost.
    refused(
        nexus(&[
            "train-lora",
            "none.gguf",
            "--data",
            "none.jsonl",
            "--out",
            "t.nxu",
        ]),
        "t.nxu",
    );
    // A limits file that cannot be read refuses the write (fail closed).
    std::fs::write(&limits, b"{ not json").unwrap();
    let (ok, out) = sign("c.nxu");
    assert!(!ok && !d.join("c.nxu").exists(), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
