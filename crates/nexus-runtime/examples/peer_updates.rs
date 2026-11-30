// =============================================================================
// File: crates/nexus-runtime/examples/peer_updates.rs
// Purpose: TEST FIXTURE GENERATOR, not part of the product. The desktop click-through
//          (claude-rust/tests/e2e/tauri-native-clickthrough.mjs, check "Updates") needs several `.nxu`
//          updates for one real `.nexus` model, signed by DIFFERENT keys, so the aggregator's one-update-per-key
//          rule lets them all count. This takes one real update (from a LoRA training job), verifies it against
//          the model, and writes N copies with a tiny per-peer change, each signed by its own fresh throwaway key.
// Usage:   cargo run -p nexus-runtime --example peer_updates -- MODEL.nexus SOURCE.nxu OUT_DIR N
// Inputs:  a `.nexus` model and a `.nxu` the caller trusts (its own test output). Outputs: OUT_DIR/peerK.nxu and
//          OUT_DIR/keys/peerK.pk8 (throwaway keys; never the person's signing key).
// Security: the source is fully verified against the model before use (CWE-345); outputs are re-verified and
//          never overwrite (CWE-59, via `nxu::write_update_file`); N is capped at 16 (CWE-400).
// Dependencies: the nexus-runtime library only.
// =============================================================================
use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
use nexus_runtime::native_io::{encode, Dt};
use nexus_runtime::nxu::{self, BaseView};
use std::path::PathBuf;

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [model, source, out, n] = a.as_slice() else {
        return Err("usage: peer_updates MODEL.nexus SOURCE.nxu OUT_DIR N".into());
    };
    let n: u64 = n.parse().map_err(|_| "N must be a whole number")?;
    if !(1..=16).contains(&n) {
        return Err("N must be 1 to 16".into());
    }
    let model = PathBuf::from(model);
    let out = PathBuf::from(out);
    std::fs::create_dir_all(out.join("keys")).map_err(|e| e.to_string())?;
    let file = nexus_ollama::NexusFile::open(&model).map_err(|e| e.to_string())?;
    let base = NexusBase::new(&file, file_sha256(&model).map_err(|e| e.to_string())?);
    let policy = nxu::VerifyPolicy::at(nxu::unix_now());
    let bytes = nxu::read_update_file(&PathBuf::from(source), policy.max_update_bytes)
        .map_err(|e| e.to_string())?;
    // SECURITY: the source must pass the full verifier against this model (CWE-345).
    let (_, factors) = nxu::verified_factors(&bytes, &base, &policy).map_err(|e| e.to_string())?;
    for k in 1..=n {
        // A deterministic, tiny per-peer change (0.5 %) so every update differs but points the same way.
        let mut g = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(k);
        let mut noise = || {
            g ^= g << 13;
            g ^= g >> 7;
            g ^= g << 17;
            1.0 + ((g % 1000) as f32 / 1000.0 - 0.5) * 0.01
        };
        let mut tensors = Vec::new();
        let mut rank = 0usize;
        for (t, f) in &factors {
            rank = f.rank;
            let stem = t.strip_suffix(".weight").unwrap_or(t);
            let av: Vec<f32> = f.a.iter().map(|x| x * noise()).collect();
            // The scale goes into B so the signed alpha can be rank (scale 1).
            let bv: Vec<f32> = f.b.iter().map(|x| x * f.scale * noise()).collect();
            tensors.push(nxu::AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![f.rank, f.inp],
                data: encode(Dt::F32, &av),
            });
            tensors.push(nxu::AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![f.out, f.rank],
                data: encode(Dt::F32, &bv),
            });
        }
        let key = nexus_runtime::media_signing::SigningKey::load_or_create_at(
            &out.join("keys").join(format!("peer{k}.pk8")),
        )?;
        let req = nxu::SignRequest {
            base: nxu::BaseRef {
                sha256: base.sha256().to_string(),
                arch: base.arch_id().to_string(),
                params: base.param_count(),
            },
            alpha_milli: rank as u64 * 1000,
            parent: None,
            stats: nxu::Stats {
                rows: 0,
                steps: 0,
                dp_epsilon_milli: None,
                clip_norm_milli: 0,
            },
            issued_at: nxu::unix_now(),
            lifetime_s: 86_400,
        };
        let signed = nxu::build_update(&key, &tensors, &req)?;
        nxu::verify(&signed, &base, &policy).map_err(|e| e.to_string())?;
        nxu::write_update_file(&out.join(format!("peer{k}.nxu")), &signed)?;
    }
    println!("{{\"ok\":true,\"written\":{n}}}");
    Ok(())
}
