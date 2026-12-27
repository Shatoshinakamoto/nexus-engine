// =============================================================================
// File: crates/nexus-runtime/tests/nxz_cli.rs
// Purpose: End-to-end test of `nexus-runtime update pack` / `update unpack`
//          (roadmap NT-13, compressed `.nxu` transport): a signed update is
//          packed and unpacked back to the identical bytes, which still pass
//          `update verify`; a round delta against the previous round's update
//          is far smaller and needs that exact previous file; a corrupted,
//          size-lying or unsigned payload is refused and nothing is written.
// Inputs:  The built binary and files it writes in a fresh temporary folder.
//          Keys are throwaway files in that folder (never the user's key).
// Security controls exercised: CWE-409 (declared size capped, exact-size
//          output buffer), CWE-345 (SHA-256 of the result must match),
//          NIST SI-7 (signature checked after decoding, before writing),
//          CWE-59 / no overwrite (outputs are created new).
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
const O: usize = 64;
const I: usize = 48;
const R: usize = 4;

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_nxz_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(args)
        .env("NEXUS_GROWTH_MIN_FREE_GIB", "0")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

/// Signs one BF16 update whose A factor is `a` (B fixed): two rounds differ
/// only in a few values, as consecutive rounds of one peer do.
fn update(d: &Path, base: &Path, a: &[f32], issued_at: i64) -> Vec<u8> {
    let st = nxu::SafetensorsBase::open(base, None, Some("llama".into())).unwrap();
    let key = SigningKey::load_or_create_at(&d.join("peer.pk8")).unwrap();
    let b: Vec<f32> = (0..O * R)
        .map(|k| ((k % 11) as f32 - 5.0) * 0.002)
        .collect();
    let req = nxu::SignRequest {
        base: nxu::BaseRef {
            sha256: st.sha256().to_string(),
            arch: "llama".into(),
            params: st.params().unwrap_or(0),
        },
        alpha_milli: (R as u64) * 1000,
        parent: None,
        stats: nxu::Stats {
            rows: 10,
            steps: 5,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at,
        lifetime_s: 86_400,
    };
    let t = vec![
        nxu::AdapterTensor {
            name: format!("{Q}.lora_A.weight"),
            dtype: Dt::Bf16,
            shape: vec![R, I],
            data: encode(Dt::Bf16, a),
        },
        nxu::AdapterTensor {
            name: format!("{Q}.lora_B.weight"),
            dtype: Dt::Bf16,
            shape: vec![O, R],
            data: encode(Dt::Bf16, &b),
        },
    ];
    nxu::build_update(&key, &t, &req).unwrap()
}

#[test]
fn pack_unpack_round_trips_round_deltas_shrink_and_tampering_is_refused() {
    let d = dir();
    let base = d.join("base.safetensors");
    let w: Vec<f32> = (0..O * I).map(|k| ((k % 7) as f32 - 3.0) * 0.1).collect();
    let plan = vec![PlannedTensor {
        name: format!("{Q}.weight"),
        dtype: Dt::F32,
        shape: vec![O, I],
    }];
    write_streaming(&base, &[], &plan, 1 << 20, |_, _| Ok(encode(Dt::F32, &w))).unwrap();
    let now = nxu::unix_now();
    let a1: Vec<f32> = (0..R * I)
        .map(|k| ((k * 37 % 101) as f32 - 50.0) * 0.0004)
        .collect();
    let mut a2 = a1.clone();
    for v in a2.iter_mut().step_by(29) {
        *v += 0.001;
    }
    let u1 = d.join("round1.nxu");
    let u2 = d.join("round2.nxu");
    std::fs::write(&u1, update(&d, &base, &a1, now - 60)).unwrap();
    std::fs::write(&u2, update(&d, &base, &a2, now)).unwrap();
    let s = |p: &Path| p.to_str().unwrap().to_string();

    // 1. Full pack and unpack: identical bytes, still verifies.
    let z1 = d.join("round1.nxz");
    let (ok, out) = run(&["update", "pack", &s(&u1), "--out", &s(&z1)]);
    assert!(ok, "{out}");
    assert!(out.contains("\"shuffle_deflate\""), "{out}");
    let back = d.join("back1.nxu");
    let (ok, out) = run(&["update", "unpack", &s(&z1), "--out", &s(&back)]);
    assert!(ok, "{out}");
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&u1).unwrap());
    let (ok, out) = run(&[
        "update",
        "verify",
        &s(&back),
        "--base",
        &s(&base),
        "--arch",
        "llama",
    ]);
    assert!(ok, "{out}");
    // No overwrite of an existing output.
    let (ok, _) = run(&["update", "unpack", &s(&z1), "--out", &s(&back)]);
    assert!(!ok);

    // 2. Round delta: smaller than the full pack, and exact with the right previous file.
    let z2 = d.join("round2.nxz");
    let z2full = d.join("round2-full.nxz");
    let (ok, out) = run(&[
        "update",
        "pack",
        &s(&u2),
        "--out",
        &s(&z2),
        "--against",
        &s(&u1),
    ]);
    assert!(ok, "{out}");
    assert!(out.contains("delta_shuffle_deflate"), "{out}");
    assert!(run(&["update", "pack", &s(&u2), "--out", &s(&z2full)]).0);
    let (delta, full) = (
        std::fs::metadata(&z2).unwrap().len(),
        std::fs::metadata(&z2full).unwrap().len(),
    );
    eprintln!(
        "round delta {delta} bytes vs full {full} bytes vs nxu {}",
        std::fs::metadata(&u2).unwrap().len()
    );
    assert!(delta < full, "delta {delta} full {full}");
    let back2 = d.join("back2.nxu");
    let (ok, out) = run(&["update", "unpack", &s(&z2), "--out", &s(&back2)]);
    assert!(!ok && out.contains("wire_missing_previous"), "{out}");
    let (ok, out) = run(&[
        "update",
        "unpack",
        &s(&z2),
        "--out",
        &s(&back2),
        "--against",
        &s(&u2),
    ]);
    assert!(!ok && out.contains("wire_missing_previous"), "{out}");
    assert!(!back2.exists());
    let (ok, out) = run(&[
        "update",
        "unpack",
        &s(&z2),
        "--out",
        &s(&back2),
        "--against",
        &s(&u1),
    ]);
    assert!(ok, "{out}");
    assert_eq!(std::fs::read(&back2).unwrap(), std::fs::read(&u2).unwrap());

    // 3. Tampering: a flipped byte in the stream, a size lie, and an unsigned payload.
    let mut bad = std::fs::read(&z1).unwrap();
    let n = bad.len();
    bad[n - 10] ^= 0x40;
    let badp = d.join("flip.nxz");
    std::fs::write(&badp, &bad).unwrap();
    let o = d.join("never1.nxu");
    let (ok, out) = run(&["update", "unpack", &s(&badp), "--out", &s(&o)]);
    assert!(!ok && out.contains("wire_"), "{out}");
    let mut lie = std::fs::read(&z1).unwrap();
    lie[8..16].copy_from_slice(&(1u64 << 40).to_le_bytes());
    let liep = d.join("lie.nxz");
    std::fs::write(&liep, &lie).unwrap();
    let (ok, out) = run(&["update", "unpack", &s(&liep), "--out", &s(&o)]);
    assert!(!ok && out.contains("wire_too_large"), "{out}");
    // Junk that is not a signed update cannot even be packed.
    let junk = d.join("junk.nxu");
    std::fs::write(&junk, vec![7u8; 4096]).unwrap();
    let (ok, _) = run(&[
        "update",
        "pack",
        &s(&junk),
        "--out",
        &s(&d.join("junk.nxz")),
    ]);
    assert!(!ok);
    // A well-formed .nxz around unsigned bytes is refused after decoding.
    let wrapped = nexus_runtime::nxu_wire::pack(
        &vec![7u8; 4096],
        nexus_runtime::nxu_wire::Codec::Shuffle { stride: 2 },
        None,
    )
    .unwrap();
    let wp = d.join("wrapped.nxz");
    std::fs::write(&wp, wrapped).unwrap();
    let (ok, out) = run(&["update", "unpack", &s(&wp), "--out", &s(&o)]);
    assert!(!ok && out.contains("\"ok\":false"), "{out}");
    assert!(!o.exists());
    let _ = std::fs::remove_dir_all(&d);
}
