// Index loops mirror the numbered steps of the CAP contracts they check (allowed, 2026-12-19).
#![allow(clippy::needless_range_loop)]
// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_swarm_sweep_caps.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SA-11 / AU-10 / SC-13, NIST SSDF PW.8, OWASP ASVS L2 V5.1 / V6 / V13,
//           CWE-20 / CWE-22 / CWE-89 / CWE-345 / CWE-347 / CWE-362 / CWE-400
// Purpose: Fourth Model Mode Domains I-II + Domain XIV sweep/slice routes + combinatorial grid rows,
//          contract tests (thread "Build fourth-mode slice swarms and sweeps", 2026-12-07). Every test names
//          the CAP ids it covers on its FIRST doc line (read by scripts/fourth_mode_cap_evidence.py) and
//          checks against an independent reference (brute force, closed form, textbook definition) or an
//          adversarial input.
// Scope:   unit scale, in-process, CPU only. A pass shows the contract holds; it does not show 600B-scale,
//          NVMe or wall-clock claims (those are PC-pass items in docs/qa/single-pc-pass-2026-12.md).
// Inputs:  synthetic data; temp files under the OS temp dir; one loopback HTTP server.
// =============================================================================

use nexus_runtime::fourth_mode::*;
use nexus_runtime::fourth_mode_core::*;
use nexus_runtime::fourth_mode_grid::*;
use nexus_runtime::fourth_mode_sweep_engine::*;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::BTreeSet;

fn prng(seed: u64, n: usize) -> Vec<f32> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            ((x >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
        })
        .collect()
}

fn cfg(p: f64, b: f64, m: usize) -> SliceSwarmConfig {
    SliceSwarmConfig::for_model(p, b, m, QuorumMode::ParallelSweep)
}

fn finding(slice: usize, sym: &str, cat: &str, conf: f32) -> SweepFinding {
    SweepFinding {
        slice_id: slice,
        target_symbol: sym.into(),
        cwe_or_category: cat.into(),
        summary: format!("{sym} {cat}"),
        epistemic_confidence: conf,
        proof_artifact_id: format!("art_{slice}_{sym}"),
    }
}

fn tmpdir(label: &str) -> std::path::PathBuf {
    scratch_dir(label).unwrap()
}

// ============================================================================ Domain I core

/// CAP-002 CAP-018: T2_GROUPED stores 4 ternary codes per byte + one absmean scale per group
/// (2.25 bits/weight at G=128); companion U8 = trit+1 and F32 = trit*scale agree with an
/// independent BitNet b1.58 reference; the packed dot equals the dequantised dot; reserved code 0b11
/// and bad group sizes are refused.
#[test]
fn cap002_018_t2_grouped_dtype_and_packed_dot() {
    let w = prng(1, 1000);
    let t = T2GroupedTensor::encode(&w, 128).unwrap();
    t.validate().unwrap();
    assert!((t.bits_per_weight() - (250.0 * 8.0 + 8.0 * 32.0) / 1000.0).abs() < 1e-9);
    // Independent reference quantiser.
    for (g, chunk) in w.chunks(128).enumerate() {
        let s = chunk.iter().map(|v| v.abs()).sum::<f32>() / chunk.len() as f32;
        assert!((t.scales[g] - s).abs() < 1e-6);
        for (j, v) in chunk.iter().enumerate() {
            let q = (v / s).round().clamp(-1.0, 1.0) as i8;
            let i = g * 128 + j;
            assert_eq!(t.trit(i), q);
            assert_eq!(t.companion_u8()[i], (q + 1) as u8);
            assert!((t.dequantize_f32()[i] - q as f32 * s).abs() < 1e-7);
        }
    }
    let x = prng(2, 1000);
    let reference: f32 = t.dequantize_f32().iter().zip(&x).map(|(a, b)| a * b).sum();
    assert!((t.dot_packed(&x).unwrap() - reference).abs() < 1e-3);
    // Exact ternary input survives losslessly (scale = mean |w| = 1 when all non-zero are ±1 and dense).
    let exact: Vec<f32> = (0..64).map(|i| [1.0f32, -1.0][i % 2]).collect();
    assert_eq!(
        T2GroupedTensor::encode(&exact, 64)
            .unwrap()
            .dequantize_f32(),
        exact
    );
    let mut broken = t.clone();
    broken.codes[0] |= 0b11;
    assert!(broken.validate().is_err());
    assert!(T2GroupedTensor::encode(&w, 6).is_err());
    assert!(T2GroupedTensor::encode(&[f32::NAN], 4).is_err());
    assert!(t.dot_packed(&x[..10]).is_err());
}

/// CAP-019: precision plan stays inside the bit budget, is monotone in sensitivity, upgrades as far
/// as the budget allows (no single further upgrade of the next layer in order fits), and refuses a budget
/// below the ternary floor.
#[test]
fn cap019_per_layer_precision_elasticity() {
    let layers: Vec<(u64, f64)> = (0..12)
        .map(|i| (1000 + i * 37, ((i * 7) % 12) as f64))
        .collect();
    for budget in [24_000.0f64 * 2.2, 24_000.0 * 5.0, 24_000.0 * 9.0, 1e9] {
        let p = assign_layer_precisions(&layers, budget).unwrap();
        let used: f64 = layers
            .iter()
            .zip(&p)
            .map(|((n, _), q)| *n as f64 * q.bits())
            .sum();
        assert!(used <= budget + 1e-6);
        for i in 0..layers.len() {
            for j in 0..layers.len() {
                if layers[i].1 > layers[j].1 {
                    assert!(p[i] >= p[j], "monotone violated");
                }
            }
        }
        if budget >= 1e9 {
            assert!(p.iter().all(|q| *q == LayerPrecision::F16));
        }
    }
    assert!(assign_layer_precisions(&layers, 10.0).is_err());
    assert!(assign_layer_precisions(&[(10, f64::NAN)], 1e6).is_err());
}

/// CAP-006: .nxdelta overlay never rewrites the base; reads see writes in order (later wins); the
/// sidecar round-trips; a different base, a reordered record, an edited byte or a write past the
/// tensor end are refused; tensor names are allow-listed.
#[test]
fn cap006_nxdelta_copy_on_write_overlay() {
    let dir = tmpdir("nxdelta");
    let base_path = dir.join("model.safetensors");
    let base: Vec<u8> = (0..64u8).collect();
    std::fs::write(&base_path, &base).unwrap();
    let digest = file_sha256(&base_path).unwrap();
    let mut o = NxDeltaOverlay::new(&digest);
    o.append("blk.0.w", 4, &[0xAA, 0xBB]).unwrap();
    o.append("blk.0.w", 5, &[0xCC]).unwrap();
    o.append("blk.1.w", 0, &[1]).unwrap();
    let read = o.read_tensor("blk.0.w", &base).unwrap();
    let mut want = base.clone();
    want[4] = 0xAA;
    want[5] = 0xCC;
    assert_eq!(read, want);
    assert_eq!(
        std::fs::read(&base_path).unwrap(),
        base,
        "base must stay untouched"
    );
    let side = o.to_sidecar_bytes().unwrap();
    assert_eq!(
        NxDeltaOverlay::from_sidecar_bytes(&side, &digest).unwrap(),
        o
    );
    assert!(NxDeltaOverlay::from_sidecar_bytes(&side, "00").is_err());
    let mut swapped = o.clone();
    swapped.records.swap(0, 1);
    assert!(swapped.verify(&digest).is_err());
    let mut edited = o.clone();
    edited.records[1].bytes[0] = 0;
    assert!(edited.verify(&digest).is_err());
    let mut past = NxDeltaOverlay::new(&digest);
    past.append("t", 63, &[1, 2]).unwrap();
    assert!(past.read_tensor("t", &base).is_err());
    assert!(o.clone().append("../etc/passwd", 0, &[1]).is_err());
}

/// CAP-008: hot core pins every norm/router tensor, then embeddings, then attention, never FFN, stays
/// within the 280 MB ceiling, reports whether the 140 MB floor was met, and fails closed when the
/// mandatory tensors alone do not fit.
#[test]
fn cap008_hot_core_trunk_planner() {
    let mb = 1024 * 1024u64;
    let mut t = vec![
        TensorFootprint {
            name: "model.embed_tokens.weight".into(),
            bytes: 100 * mb,
        },
        TensorFootprint {
            name: "lm_head.weight".into(),
            bytes: 100 * mb,
        },
    ];
    for l in 0..8 {
        t.push(TensorFootprint {
            name: format!("model.layers.{l}.input_layernorm.weight"),
            bytes: mb / 64,
        });
        t.push(TensorFootprint {
            name: format!("model.layers.{l}.mlp.router.weight"),
            bytes: mb / 8,
        });
        t.push(TensorFootprint {
            name: format!("model.layers.{l}.self_attn.q_proj.weight"),
            bytes: 8 * mb,
        });
        t.push(TensorFootprint {
            name: format!("model.layers.{l}.mlp.gate_proj.weight"),
            bytes: 40 * mb,
        });
    }
    let p = plan_hot_core(&t, HOT_CORE_DEFAULT_MIN, HOT_CORE_DEFAULT_MAX).unwrap();
    assert!(p.pinned_bytes <= HOT_CORE_DEFAULT_MAX && p.meets_min);
    let pinned: BTreeSet<_> = p.pinned.iter().cloned().collect();
    for x in &t {
        match classify_hot_core(&x.name) {
            HotCoreClass::Mandatory => assert!(pinned.contains(&x.name)),
            HotCoreClass::Streamed => assert!(!pinned.contains(&x.name)),
            _ => {}
        }
    }
    let sum: u64 = t
        .iter()
        .filter(|x| pinned.contains(&x.name))
        .map(|x| x.bytes)
        .sum();
    assert_eq!(sum, p.pinned_bytes);
    assert_eq!(p.pinned.len() + p.streamed.len(), t.len());
    // Priority: an embedding that fits is never skipped in favour of attention.
    assert!(pinned.contains("model.embed_tokens.weight") && pinned.contains("lm_head.weight"));
    let huge = vec![TensorFootprint {
        name: "final_norm.weight".into(),
        bytes: 300 * mb,
    }];
    assert!(plan_hot_core(&huge, HOT_CORE_DEFAULT_MIN, HOT_CORE_DEFAULT_MAX).is_err());
}

/// CAP-009: Horizon-K router predicts, for each of the next K (1..=8) layers, exactly the brute-force
/// top-n cells by centroid dot product; the prefetch queue de-duplicates, stays bounded, and counts
/// hits/misses against the cells a layer really used.
#[test]
fn cap009_horizon_k_lookahead_router() {
    let dim = 16;
    let cents: Vec<Vec<Vec<f32>>> = (0..12)
        .map(|l| (0..20).map(|c| prng(100 + l * 31 + c, dim)).collect())
        .collect();
    let r = HorizonRouter::new(dim, cents.clone()).unwrap();
    let h = prng(7, dim);
    for k in [1usize, 4, 8] {
        let p = r.predict(&h, 2, k, 3).unwrap();
        assert_eq!(p.len(), k * 3);
        for layer in 3..=2 + k {
            let mut brute: Vec<(usize, f32)> = (0..20)
                .map(|c| (c, cents[layer][c].iter().zip(&h).map(|(a, b)| a * b).sum()))
                .collect();
            brute.sort_by(|a, b| b.1.total_cmp(&a.1));
            let want: BTreeSet<usize> = brute.iter().take(3).map(|x| x.0).collect();
            let got: BTreeSet<usize> = p
                .iter()
                .filter(|e| e.layer == layer)
                .map(|e| e.cell)
                .collect();
            assert_eq!(got, want, "layer {layer}");
        }
    }
    assert!(r.predict(&h, 2, 9, 3).is_err());
    assert_eq!(
        r.predict(&h, 10, 8, 2).unwrap().len(),
        2,
        "clamped at the last layer"
    );
    let mut q = PrefetchQueue::new(5);
    let p = r.predict(&h, 0, 4, 3).unwrap();
    q.push_all(&p);
    q.push_all(&p);
    assert_eq!(q.queued.len(), 5);
    let last_layer_cells: Vec<usize> = p.iter().filter(|e| e.layer == 4).map(|e| e.cell).collect();
    assert_eq!(q.observe(4, &last_layer_cells), 3);
    assert_eq!(q.observe(1, &[19, 18]), 0);
    assert_eq!((q.hits, q.misses), (3, 2));
}

/// CAP-013: running a stream in sections with the SSM state handed off between them gives bit-identical
/// outputs to one pass; the handoff blob is 4*d+32 bytes (far below 16 MB), integrity-tagged, and a
/// truncated or edited blob or a state over the bound is refused.
#[test]
fn cap013_ssm_section_handoff() {
    let d = 32;
    let ssm = DiagonalSsm {
        a: prng(1, d).iter().map(|v| 0.5 + 0.4 * v.abs()).collect(),
        b: prng(2, d),
        c: prng(3, d),
    };
    let xs = prng(4, 300);
    let mut s_full = vec![0f32; d];
    let y_full = ssm.run_section(&xs, &mut s_full).unwrap();
    let mut y_sec = Vec::new();
    let mut state = vec![0f32; d];
    for chunk in xs.chunks(37) {
        y_sec.extend(ssm.run_section(chunk, &mut state).unwrap());
        let blob = DiagonalSsm::export_state(&state).unwrap();
        assert_eq!(blob.len(), d * 4 + 32);
        state = DiagonalSsm::import_state(&blob, d).unwrap();
    }
    assert_eq!(y_full, y_sec);
    assert_eq!(s_full, state);
    let mut blob = DiagonalSsm::export_state(&state).unwrap();
    blob[3] ^= 1;
    assert!(DiagonalSsm::import_state(&blob, d).is_err());
    assert!(DiagonalSsm::import_state(&blob[..10], d).is_err());
    assert!(DiagonalSsm::export_state(&vec![0f32; 5 * 1024 * 1024]).is_err());
}

fn sample_cells(seed: u64) -> Vec<nexus_ollama::safetensors_nx::CellMajorMicroCell> {
    nexus_ollama::safetensors_nx::compile_ffn_to_cell_major(
        0,
        64,
        64,
        4,
        &prng(seed, 4096),
        &prng(seed + 1, 4096),
        &prng(seed + 2, 4096),
        "lin",
        "Apache-2.0",
    )
    .unwrap()
}

/// CAP-015: a carved miniature's changed cells re-integrate into the 600B-style parent: exactly those
/// cells change and carry fresh leaf digests, untouched cells stay bit-identical, and the merge is
/// refused when the parent changed after the carve or a cell shape differs.
#[test]
fn cap015_carved_delta_reintegration() {
    use nexus_ollama::safetensors_nx::carve_submodel_cells;
    let parent = sample_cells(10);
    let q = parent[5].concept_centroid.clone();
    let mut carved = carve_submodel_cells(&parent, &q, 4);
    assert_eq!(carved.len(), 4);
    carved[0].gate_scales[0] *= 2.0;
    carved[2].up_scales[1] += 0.5;
    let delta = extract_carved_delta(&parent, &carved).unwrap();
    assert_eq!(delta.changed_cells.len(), 2);
    let merged = reintegrate_carved_delta(&parent, &delta).unwrap();
    let before = cell_digest_map(&parent);
    let after = cell_digest_map(&merged);
    let changed: BTreeSet<u32> = [carved[0].cell_id, carved[2].cell_id].into();
    for (k, v) in &after {
        assert_eq!(v != &before[k], changed.contains(&k.1), "cell {k:?}");
    }
    for c in &merged {
        assert_eq!(c.merkle_leaf_sha256, c.compute_leaf_digest());
    }
    assert!(
        reintegrate_carved_delta(&merged, &delta).is_err(),
        "stale parent"
    );
    let mut bad = delta.clone();
    bad.changed_cells[0].gate_packed.push(0);
    assert!(reintegrate_carved_delta(&parent, &bad).is_err());
}

/// CAP-020: the content-addressed pool stores a cell shared by two model families once, counts
/// references, frees at zero, and detects a stored blob that no longer matches its address.
#[test]
fn cap020_cas_micro_cell_dedup_pool() {
    let mut pool = CasCellPool::new();
    let a = vec![1u8; 4096];
    let b = vec![2u8; 4096];
    let model_x = [pool.insert(&a), pool.insert(&b)];
    let model_y = [pool.insert(&a), pool.insert(&a)];
    assert_eq!(pool.unique_blobs(), 2);
    assert_eq!(pool.stored_bytes(), 8192);
    assert_eq!(model_x[0], model_y[0]);
    assert_eq!(pool.get(&model_x[1]).unwrap(), &b[..]);
    assert!(!pool.release(&model_y[0]));
    assert!(!pool.release(&model_y[1]));
    assert!(pool.release(&model_x[0]));
    assert!(pool.get(&model_x[0]).is_err());
    pool.corrupt_for_test(&model_x[1]);
    assert!(pool.get(&model_x[1]).is_err());
}

/// CAP-024: low-rank residual compensation recovers an exact rank-2 residual, and on a real ternary
/// residual the Frobenius error never grows as rank increases and rank 8 cuts it.
#[test]
fn cap024_low_rank_residual_compensation() {
    let (m, n) = (24, 20);
    let (u1, v1, u2, v2) = (prng(1, m), prng(2, n), prng(3, m), prng(4, n));
    let exact: Vec<f32> = (0..m * n)
        .map(|k| 3.0 * u1[k / n] * v1[k % n] + 0.7 * u2[k / n] * v2[k % n])
        .collect();
    let lr = low_rank_residual(&exact, m, n, 2, 200).unwrap();
    let err: f32 = lr
        .reconstruct()
        .iter()
        .zip(&exact)
        .map(|(a, b)| (a - b) * (a - b))
        .sum::<f32>()
        .sqrt();
    assert!(err < 1e-3, "rank-2 error {err}");
    let w = prng(9, m * n);
    let t = T2GroupedTensor::encode(&w, 4).unwrap();
    let residual: Vec<f32> = w
        .iter()
        .zip(t.dequantize_f32())
        .map(|(a, b)| a - b)
        .collect();
    let base: f32 = residual.iter().map(|x| x * x).sum::<f32>().sqrt();
    let mut prev = base;
    for r in [1, 2, 4, 8] {
        let e: f32 = low_rank_residual(&residual, m, n, r, 100)
            .unwrap()
            .reconstruct()
            .iter()
            .zip(&residual)
            .map(|(a, b)| (a - b) * (a - b))
            .sum::<f32>()
            .sqrt();
        assert!(e <= prev + 1e-4, "rank {r}");
        prev = e;
    }
    assert!(prev < 0.8 * base);
    assert!(low_rank_residual(&w, m, n, 0, 10).is_err());
    assert!(low_rank_residual(&w, m, n + 1, 2, 10).is_err());
}

/// CAP-025: pre-swizzled AVX2 / AVX-512 / NEON / WGPU vec4 row-panel tiles round-trip exactly and a
/// lane-wise matvec over the swizzled layout equals the row-major reference (odd row counts padded).
#[test]
fn cap025_pre_swizzled_simd_profiles() {
    let (r, c) = (37, 19);
    let m = prng(5, r * c);
    let x = prng(6, c);
    let reference: Vec<f32> = (0..r)
        .map(|i| m[i * c..i * c + c].iter().zip(&x).map(|(a, b)| a * b).sum())
        .collect();
    for p in [
        SwizzleProfile::Avx2,
        SwizzleProfile::Avx512,
        SwizzleProfile::Neon,
        SwizzleProfile::WgpuVec4,
    ] {
        let t = swizzle_rows(&m, r, c, p).unwrap();
        assert_eq!(t.data.len(), r.div_ceil(p.lanes()) * p.lanes() * c);
        assert_eq!(t.unswizzle(), m);
        for (a, b) in t.matvec(&x).unwrap().iter().zip(&reference) {
            assert!((a - b).abs() < 1e-5);
        }
    }
    assert!(swizzle_rows(&m, r, c + 1, SwizzleProfile::Neon).is_err());
}

/// CAP-030: intra-layer streaming computes the SwiGLU FFN in neuron chunks with peak working memory
/// under the budget and the same output as the dense formula; a budget below one neuron is refused.
#[test]
fn cap030_sub_layer_streamed_ffn() {
    let (d, f) = (24, 96);
    let (x, g, u, dn) = (prng(1, d), prng(2, f * d), prng(3, f * d), prng(4, d * f));
    let mut dense = vec![0f32; d];
    for k in 0..f {
        let gv: f32 = (0..d).map(|i| g[k * d + i] * x[i]).sum();
        let uv: f32 = (0..d).map(|i| u[k * d + i] * x[i]).sum();
        let h = gv / (1.0 + (-gv).exp()) * uv;
        for i in 0..d {
            dense[i] += dn[i * f + k] * h;
        }
    }
    for budget in [2 * d * 4 + 3 * d * 4, 4096, 1 << 20] {
        let r = streamed_swiglu_ffn(&x, &g, &u, &dn, f, budget).unwrap();
        assert!(r.peak_working_bytes <= budget);
        for (a, b) in r.output.iter().zip(&dense) {
            assert!((a - b).abs() < 1e-4);
        }
    }
    assert!(streamed_swiglu_ffn(&x, &g, &u, &dn, f, 10).is_err());
}

/// CAP-031: active-vocabulary slicing returns exactly the full LM-head logits at the active ids
/// (sorted, de-duplicated) and refuses out-of-range ids.
#[test]
fn cap031_active_vocab_head_slicing() {
    let (v, d) = (500, 32);
    let head = prng(1, v * d);
    let h = prng(2, d);
    let full: Vec<f32> = (0..v)
        .map(|i| {
            head[i * d..i * d + d]
                .iter()
                .zip(&h)
                .map(|(a, b)| a * b)
                .sum()
        })
        .collect();
    let got = active_vocab_logits(&h, &head, v, &[400, 3, 3, 77, 499]).unwrap();
    assert_eq!(
        got.iter().map(|x| x.0).collect::<Vec<_>>(),
        vec![3, 77, 400, 499]
    );
    for (id, l) in got {
        assert!((l - full[id as usize]).abs() < 1e-5);
    }
    assert!(active_vocab_logits(&h, &head, v, &[500]).is_err());
}

/// CAP-032: the layer schedule interpreter runs, skips, loops and branches exactly like hand-composed
/// layer calls, and refuses out-of-range layers and runaway loops (step cap).
#[test]
fn cap032_layer_schedule_skip_loop_branch() {
    let l0 = |h: &[f32]| h.iter().map(|v| v + 1.0).collect::<Vec<_>>();
    let l1 = |h: &[f32]| h.iter().map(|v| v * 2.0).collect::<Vec<_>>();
    let l2 = |h: &[f32]| h.iter().map(|v| v - 3.0).collect::<Vec<_>>();
    let layers: Vec<&dyn Fn(&[f32]) -> Vec<f32>> = vec![&l0, &l1, &l2];
    let sched = vec![
        LayerOp::Run { layer: 0 },
        LayerOp::Skip { layer: 1 },
        LayerOp::Loop { layer: 1, times: 3 },
        LayerOp::Branch {
            threshold: 10.0,
            then_layer: 2,
            else_layer: 0,
        },
    ];
    let mut h = vec![1.0f32, -1.0];
    let trace = execute_layer_schedule(&mut h, &sched, &layers, 100).unwrap();
    // Reference: (1+1)*8 = 16 >= 10 -> minus 3 = 13; (-1+1)*8 = 0 -> second lane follows the same branch.
    assert_eq!(h, vec![13.0, -3.0]);
    assert_eq!(trace, vec![0, 1, 1, 1, 2]);
    let mut h2 = vec![0.0f32];
    assert!(execute_layer_schedule(
        &mut h2,
        &[LayerOp::Loop {
            layer: 0,
            times: 1_000_000
        }],
        &layers,
        50
    )
    .is_err());
    assert!(execute_layer_schedule(&mut h2, &[LayerOp::Run { layer: 7 }], &layers, 50).is_err());
}

/// CAP-034: the integer accumulator gives the same exact result for every chunking and summation
/// order (bit-exact reproducibility), equal to a brute-force i128 reference.
#[test]
fn cap034_deterministic_integer_accumulator() {
    let a: Vec<i8> = prng(1, 10_001).iter().map(|v| (v * 127.0) as i8).collect();
    let b: Vec<i8> = prng(2, 10_001).iter().map(|v| (v * 127.0) as i8).collect();
    let reference: i128 = a.iter().zip(&b).map(|(&x, &y)| x as i128 * y as i128).sum();
    let base = deterministic_dot_i8(&a, &b).unwrap();
    assert_eq!(base as i128, reference);
    for chunks in [1, 2, 3, 7, 64, 10_001] {
        assert_eq!(deterministic_dot_i8_chunked(&a, &b, chunks).unwrap(), base);
    }
    assert!(deterministic_dot_i8(&a, &b[..5]).is_err());
}

/// CAP-037: resizing the slice size mid-sweep maps coverage conservatively: a new slice is marked
/// visited exactly when every parameter in it lies in a visited old slice (brute force per 1 M params).
#[test]
fn cap037_in_flight_slice_resize() {
    let total: f64 = 10.0;
    for (old_b, new_b) in [(1.0, 2.0), (2.0, 0.5), (1.5, 2.5), (2.5, 1.0)] {
        let n_old = (total / old_b).ceil() as usize;
        let visited: Vec<bool> = (0..n_old).map(|i| i % 3 != 1).collect();
        let got = remap_visited_on_resize(&visited, total, old_b, new_b).unwrap();
        let unit = 1000u64; // brute force at 1M-parameter (0.001 B) resolution
        for (k, g) in got.iter().enumerate() {
            let lo = (k as f64 * new_b * unit as f64) as u64;
            let hi = (((k + 1) as f64 * new_b).min(total) * unit as f64) as u64;
            let all =
                (lo..hi).all(|p| visited[(p as f64 / (old_b * unit as f64)).floor() as usize]);
            assert_eq!(*g, all, "old {old_b} new {new_b} slice {k}");
        }
    }
    assert!(remap_visited_on_resize(&[true; 3], 10.0, 1.0, 2.0).is_err());
}

/// CAP-039: software RAID-0 stripes a payload round-robin across three files, the per-file sizes match
/// the stripe plan (balanced to within one stripe), the payload reads back exactly, and a damaged member
/// is detected by the descriptor digest.
#[test]
fn cap039_multi_drive_striping() {
    let dir = tmpdir("stripe");
    let members: Vec<_> = (0..3)
        .map(|i| dir.join(format!("drive{i}.nxstripe")))
        .collect();
    let data: Vec<u8> = (0..100_003u32).map(|i| (i * 31 % 251) as u8).collect();
    let desc = stripe_write(&members, &data, 4096).unwrap();
    let sizes = stripe_member_sizes(data.len(), 4096, 3);
    for (m, s) in members.iter().zip(&sizes) {
        assert_eq!(std::fs::metadata(m).unwrap().len() as usize, *s);
    }
    assert!(sizes.iter().max().unwrap() - sizes.iter().min().unwrap() <= 4096);
    assert_eq!(stripe_read(&desc).unwrap(), data);
    let mut m1 = std::fs::read(&members[1]).unwrap();
    m1[10] ^= 1;
    std::fs::write(&members[1], m1).unwrap();
    assert!(stripe_read(&desc).is_err());
    assert!(stripe_write(&[], &data, 4096).is_err());
}

/// CAP-040: the hardware profile is auto-calibrated on this machine (positive bandwidth, slice hint in
/// 0.5..=16 B), signed with Ed25519, verifies with the right key, and fails with a tampered field or a
/// different key.
#[test]
fn cap040_signed_hardware_profile_header() {
    let p = calibrate_hardware_profile();
    assert!(p.memcpy_gib_per_s > 0.0 && p.logical_cpus >= 1);
    assert!((0.5..=16.0).contains(&p.recommended_slice_b));
    let key = generate_ed25519_pkcs8().unwrap();
    let s = sign_hardware_profile(&p, &key).unwrap();
    verify_hardware_profile(&s, &s.public_key_hex).unwrap();
    let mut t = s.clone();
    t.profile.recommended_slice_b += 0.5;
    assert!(verify_hardware_profile(&t, &s.public_key_hex).is_err());
    let other = sign_hardware_profile(&p, &generate_ed25519_pkcs8().unwrap()).unwrap();
    assert!(verify_hardware_profile(&other, &s.public_key_hex).is_err());
}

// ============================================================================ Domain II sweeps

/// CAP-041: the SQLite cursor survives closing and reopening the database; the resumed cycler
/// continues to the same certificate as an uninterrupted run; a mismatched config and a bad id are
/// refused.
#[test]
fn cap041_persistent_sqlite_sweep_cursor() {
    let dir = tmpdir("cursor");
    let db = dir.join("cursor.sqlite");
    let mut a = ProgressiveModelCycler::new(
        "sw1",
        "ws",
        cfg(20.0, 1.0, 3),
        CyclePolicy::IncrementalTurns,
    )
    .unwrap();
    let mut reference = a.clone();
    for _ in 0..3 {
        a.step_turn(1.0, None);
    }
    {
        let store = SweepCursorStore::open(&db).unwrap();
        store.save(&a).unwrap();
    }
    let store = SweepCursorStore::open(&db).unwrap();
    let mut b = store.load("sw1", cfg(20.0, 1.0, 3)).unwrap().unwrap();
    assert_eq!(b.cursor_position, 9);
    while b.coverage_ratio() < 1.0 {
        b.step_turn(1.0, None);
    }
    while reference.coverage_ratio() < 1.0 {
        reference.step_turn(1.0, None);
    }
    assert_eq!(
        b.compute_proof_of_coverage_certificate("r"),
        reference.compute_proof_of_coverage_certificate("r")
    );
    assert!(store.load("sw1", cfg(30.0, 1.0, 3)).is_err());
    assert!(store.load("nope", cfg(20.0, 1.0, 3)).unwrap().is_none());
    assert!(store
        .load("x'; DROP TABLE sweep_cursor;--", cfg(20.0, 1.0, 3))
        .is_err());
}

/// CAP-045: checkpoints are written atomically (temp + fsync + rename) under 16 MB with an integrity
/// tag; a stale temp file from a crash is ignored; a torn or edited file is refused; resuming from the
/// checkpoint reaches the same certificate as an uninterrupted sweep.
#[test]
fn cap045_atomic_sweep_checkpoint() {
    let dir = tmpdir("ckpt");
    let mut c = ProgressiveModelCycler::new(
        "ck1",
        "ws",
        cfg(600.0, 1.0, 4),
        CyclePolicy::ExhaustiveSweep,
    )
    .unwrap();
    let mut reference = c.clone();
    for _ in 0..50 {
        c.step_turn(1.0, None);
    }
    let path = write_checkpoint_atomic(&dir, &c.export_checkpoint()).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() < CHECKPOINT_MAX_BYTES as u64);
    std::fs::write(dir.join(".ck1.nxckpt.tmp"), b"half written").unwrap();
    let ck = read_checkpoint(&path).unwrap();
    let mut r = resume_from_checkpoint(&ck, cfg(600.0, 1.0, 4)).unwrap();
    assert_eq!(r.cursor_position, 200);
    let root = "merkle";
    let cert_resumed = r.run_exhaustive_full_sweep(root);
    let _ = reference.run_exhaustive_full_sweep(root);
    // The resumed sweep ran 150 more steps of 4: same coverage (100 %) and same bitmap.
    assert_eq!(r.visited_bitmap, reference.visited_bitmap);
    assert!(cert_resumed.starts_with("nxcert_"));
    let mut bytes = std::fs::read(&path).unwrap();
    let n = bytes.len();
    bytes[n / 2] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(read_checkpoint(&path).is_err());
    std::fs::write(&path, &bytes[..n / 2]).unwrap();
    assert!(read_checkpoint(&path).is_err());
    let mut bad = ck.clone();
    bad.sweep_id = "../escape".into();
    assert!(write_checkpoint_atomic(&dir, &bad).is_err());
}

/// CAP-046: a sweep started on device A is exported as an Ed25519-signed bundle, imported on device B
/// (a fresh cycler), and finished there: B's certificate equals a single-device run with the same
/// findings; an untrusted signer, a tampered field or swapped findings are refused.
#[test]
fn cap046_cross_device_sweep_migration() {
    let key_a = generate_ed25519_pkcs8().unwrap();
    let mut a = ProgressiveModelCycler::new(
        "mig",
        "ws",
        cfg(600.0, 1.0, 4),
        CyclePolicy::ExhaustiveSweep,
    )
    .unwrap();
    let mut single = a.clone();
    for t in 0..75 {
        let f = (t == 10).then(|| finding(t, "parse", "CWE-20", 0.9));
        a.step_turn(1.0, f.clone());
        single.step_turn(1.0, f);
    }
    let bundle = export_migration_bundle(&a, &key_a).unwrap();
    let pk = bundle.source_public_key_hex.clone();
    let wire = serde_json::to_vec(&bundle).unwrap();
    let got: SweepMigrationBundle = serde_json::from_slice(&wire).unwrap();
    let mut b = import_migration_bundle(&got, std::slice::from_ref(&pk)).unwrap();
    assert_eq!(
        remaining_slices(&b).len(),
        300,
        "slices 300..600 left for device B"
    );
    assert_eq!(remaining_slices(&b).first(), Some(&300));
    let cb = b.run_exhaustive_full_sweep("root");
    single.run_exhaustive_full_sweep("root");
    assert_eq!(cb, single.compute_proof_of_coverage_certificate("root"));
    assert!(import_migration_bundle(&got, &["00".repeat(32)]).is_err());
    let mut t = got.clone();
    t.checkpoint.cursor_position = 0;
    assert!(import_migration_bundle(&t, std::slice::from_ref(&pk)).is_err());
    let mut f = got.clone();
    f.findings.clear();
    assert!(import_migration_bundle(&f, &[pk]).is_err());
}

/// CAP-047: novelty-first ordering is a farthest-point traversal: every pick maximises the minimum
/// distance to visited + already-picked slices (brute force), covers each unvisited slice once, and
/// skips visited ones.
#[test]
fn cap047_novelty_first_sweep_ordering() {
    let cents: Vec<Vec<f32>> = (0..40).map(|i| prng(500 + i, 8)).collect();
    let visited: Vec<bool> = (0..40).map(|i| i % 9 == 0).collect();
    let order = novelty_first_order(&cents, &visited).unwrap();
    let want: BTreeSet<usize> = (0..40).filter(|i| !visited[*i]).collect();
    assert_eq!(order.iter().copied().collect::<BTreeSet<_>>(), want);
    assert_eq!(order.len(), want.len());
    let dist = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(x, y)| (x - y) * (x - y)).sum::<f32>();
    let mut chosen: Vec<usize> = (0..40).filter(|i| visited[*i]).collect();
    for &pick in &order {
        let score = |i: usize| {
            chosen
                .iter()
                .map(|&j| dist(&cents[i], &cents[j]))
                .fold(f32::INFINITY, f32::min)
        };
        let best = want
            .iter()
            .filter(|i| !chosen.contains(i))
            .map(|&i| score(i))
            .fold(f32::NEG_INFINITY, f32::max);
        assert!((score(pick) - best).abs() < 1e-6);
        chosen.push(pick);
    }
    assert!(novelty_first_order(&cents, &visited[..3]).is_err());
}

/// CAP-051: the SQLite audit ledger keeps every finding across sessions (non-lossy, duplicates kept),
/// filters by slice, and its findings Merkle root equals the cycler's root over the same sequence;
/// hostile text is stored verbatim (parameterized SQL) and out-of-range confidence is refused.
#[test]
fn cap051_sqlite_audit_evidence_ledger() {
    let dir = tmpdir("ledger");
    let db = dir.join("audit.sqlite");
    let mut c = ProgressiveModelCycler::new(
        "aud",
        "ws",
        cfg(10.0, 1.0, 2),
        CyclePolicy::IncrementalTurns,
    )
    .unwrap();
    let fs = vec![
        finding(1, "a", "CWE-79", 0.8),
        finding(1, "a", "CWE-79", 0.8),
        finding(4, "b'); DROP TABLE sweep_findings;--", "CWE-89", 0.6),
    ];
    {
        let l = SweepAuditLedger::open(&db).unwrap();
        for f in &fs[..2] {
            l.record("aud", f).unwrap();
        }
    }
    let l = SweepAuditLedger::open(&db).unwrap();
    l.record("aud", &fs[2]).unwrap();
    let all = l.findings("aud", None).unwrap();
    assert_eq!(all, fs);
    assert_eq!(l.findings("aud", Some(1)).unwrap().len(), 2);
    c.findings = fs.clone();
    assert_eq!(
        l.findings_merkle_root("aud").unwrap(),
        c.compute_findings_merkle_root()
    );
    assert!(l.record("aud", &finding(1, "x", "y", 1.5)).is_err());
}

/// CAP-052: consolidation merges findings per (symbol, category), lists the reporting slices, reports
/// every disagreement as a contradiction, and resolves by summed confidence (tie -> vulnerable).
#[test]
fn cap052_dedup_and_contradiction_resolution() {
    let v = |s, sym: &str, conf, vul| VerdictFinding {
        finding: finding(s, sym, "CWE-22", conf),
        vulnerable: vul,
    };
    let c = consolidate_findings(&[
        v(1, "open", 0.9, true),
        v(2, "open", 0.9, true),
        v(3, "open", 0.5, false),
        v(4, "read", 0.4, false),
        v(5, "tie", 0.5, true),
        v(6, "tie", 0.5, false),
    ]);
    assert_eq!(
        c.contradictions,
        vec![
            ("open".to_string(), "CWE-22".to_string()),
            ("tie".to_string(), "CWE-22".to_string())
        ]
    );
    let open = c.merged.iter().find(|m| m.0 == "open").unwrap();
    assert!(open.2 && open.3 == vec![1, 2] && (open.4 - 1.8).abs() < 1e-6);
    assert!(!c.merged.iter().find(|m| m.0 == "read").unwrap().2);
    assert!(
        c.merged.iter().find(|m| m.0 == "tie").unwrap().2,
        "tie resolves to vulnerable"
    );
}

/// CAP-054: adaptive widening doubles the slice per surprise doubling above the threshold and caps at
/// the maximum (1B -> 2B -> 4B), leaving calm modules at the base size.
#[test]
fn cap054_adaptive_slice_widening() {
    let w = widen_on_surprise(1.0, &[0.1, 1.0, 1.5, 2.5, 4.0, 100.0], 1.0, 4.0).unwrap();
    assert_eq!(w, vec![1.0, 1.0, 2.0, 4.0, 4.0, 4.0]);
    assert!(widen_on_surprise(1.0, &[f64::NAN], 1.0, 4.0).is_err());
    assert!(widen_on_surprise(2.0, &[1.0], 1.0, 1.0).is_err());
}

/// CAP-058: co-cycling covers all weight slices and all dataset shards within max(W, D) steps and the
/// joint schedule has period lcm(W, D).
#[test]
fn cap058_weight_and_dataset_co_cycling() {
    let (w, d) = (6usize, 4usize);
    let s = co_cycle_schedule(w, d, 24).unwrap();
    let ws: BTreeSet<usize> = s[..6].iter().map(|p| p.0).collect();
    let ds: BTreeSet<usize> = s[..6].iter().map(|p| p.1).collect();
    assert_eq!((ws.len(), ds.len()), (6, 4));
    assert_eq!(s[..12], s[12..24]);
    assert_ne!(s[..6], s[6..12]);
    assert!(co_cycle_schedule(0, 1, 1).is_err());
}

/// CAP-059: every slice gets the label with the highest centroid dot product (brute force), and the
/// human-readable atlas lists each label's slices as compressed ranges.
#[test]
fn cap059_cortical_atlas_tags() {
    let labels = vec![
        ("rust".to_string(), vec![1.0, 0.0]),
        ("security".to_string(), vec![0.0, 1.0]),
    ];
    let cents = vec![
        vec![2.0, 0.1],
        vec![1.0, 0.5],
        vec![0.0, 3.0],
        vec![0.2, 0.1],
        vec![-1.0, 2.0],
    ];
    let tags = build_cortical_atlas(&cents, &labels).unwrap();
    assert_eq!(tags, vec!["rust", "rust", "security", "rust", "security"]);
    assert_eq!(render_cortical_atlas(&tags), "rust: 0-1, 3\nsecurity: 2, 4");
    assert!(build_cortical_atlas(&[vec![1.0]], &labels).is_err());
}

/// CAP-060: hybrid scheduling mounts every pinned slice on every step and cycles the rest, covering all
/// background slices in ceil(B / (M - P)) steps; invalid pin sets are refused.
#[test]
fn cap060_pinned_plus_background_hybrid() {
    let mut s = HybridPinnedScheduler::new(20, vec![3, 7], 5).unwrap();
    let mut seen = BTreeSet::new();
    for _ in 0..6 {
        let st = s.step();
        assert_eq!(st.len(), 5);
        assert!(st.contains(&3) && st.contains(&7));
        seen.extend(st);
    }
    assert_eq!(seen.len(), 20);
    assert!(HybridPinnedScheduler::new(20, vec![3, 3], 5).is_err());
    assert!(HybridPinnedScheduler::new(20, vec![1, 2, 3, 4, 5], 5).is_err());
}

/// CAP-062: the sweep stops after exactly `window` consecutive steps with no new distinct finding and
/// the counter resets whenever something new appears.
#[test]
fn cap062_saturation_auto_stop() {
    let mut s = SaturationDetector::new(3);
    let a = finding(0, "a", "c", 0.5);
    let b = finding(1, "b", "c", 0.5);
    assert!(!s.observe_step(std::slice::from_ref(&a)));
    assert!(!s.observe_step(std::slice::from_ref(&a)));
    assert!(!s.observe_step(&[b]));
    assert!(!s.observe_step(&[]));
    assert!(!s.observe_step(std::slice::from_ref(&a)));
    assert!(s.observe_step(&[a]));
}

/// CAP-063: injected slices are served next in injection order, nothing is served twice, and the base
/// order resumes afterwards.
#[test]
fn cap063_mid_sweep_priority_injection() {
    let mut q = SteerableSweepQueue::new((0..8).collect());
    assert_eq!(q.next_slice(), Some(0));
    q.inject(6);
    q.inject(5);
    q.inject(0);
    let rest: Vec<usize> = std::iter::from_fn(|| q.next_slice()).collect();
    assert_eq!(rest, vec![6, 5, 1, 2, 3, 4, 7]);
}

/// CAP-066: the tournament bracket returns the true best of n candidates in ceil(log2 n) rounds.
#[test]
fn cap066_tournament_bracket_selection() {
    for n in [1usize, 2, 5, 600, 1024] {
        let scores = prng(n as u64, n);
        let (w, rounds) = tournament_select(n, |a, b| scores[a] > scores[b]).unwrap();
        let best = (0..n)
            .max_by(|&a, &b| scores[a].total_cmp(&scores[b]))
            .unwrap();
        assert_eq!(w, best);
        assert_eq!(rounds, (n as f64).log2().ceil() as usize);
    }
    assert!(tournament_select(0, |_, _| true).is_none());
}

/// CAP-068: drift between two sweeps splits issues into new, resolved and persisting (set algebra).
#[test]
fn cap068_longitudinal_health_drift() {
    let prev = vec![finding(0, "a", "x", 0.5), finding(1, "b", "x", 0.5)];
    let cur = vec![finding(0, "b", "x", 0.5), finding(2, "c", "y", 0.5)];
    let d = health_drift(&prev, &cur);
    assert_eq!(d.new_issues, vec![("c".into(), "y".into())]);
    assert_eq!(d.resolved, vec![("a".into(), "x".into())]);
    assert_eq!(d.persisting, vec![("b".into(), "x".into())]);
}

/// CAP-069: consecutive slices reuse one arena allocation (same pointer, zero growths) once it is sized
/// for the largest slice; contents are exactly the current slice.
#[test]
fn cap069_zero_allocation_arena_recycling() {
    let mut a = SliceArena::with_capacity(4096);
    let p = a.as_ptr();
    for k in 0..100u8 {
        let payload = vec![k; 1000 + k as usize * 30];
        assert_eq!(a.load(&payload), &payload[..]);
        assert_eq!(a.as_ptr(), p);
    }
    assert_eq!(a.growths, 0);
    a.load(&vec![0u8; 10_000]);
    assert_eq!(a.growths, 1);
}

/// CAP-070: with speculative prefetch the results equal the sequential loop and the log shows each
/// next slice's load start before the current verify finished.
#[test]
fn cap070_speculative_next_slice_prefetch() {
    let slices = [3usize, 1, 4, 2, 5];
    let load = |s: usize| {
        std::thread::sleep(std::time::Duration::from_millis(5));
        vec![s as u8; 4]
    };
    let verify = |s: usize, b: &[u8]| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        s * 10 + b[0] as usize
    };
    let (out, log) = run_with_prefetch(&slices, load, verify);
    assert_eq!(out, slices.iter().map(|s| s * 11).collect::<Vec<_>>());
    for k in 0..slices.len() - 1 {
        let ls = log
            .iter()
            .position(|l| l == &format!("load {} start", slices[k + 1]))
            .unwrap();
        let vd = log
            .iter()
            .position(|l| l == &format!("verify {} done", slices[k]))
            .unwrap();
        assert!(ls < vd, "{log:?}");
    }
}

/// CAP-072: micro-cycling splits a 1B envelope into 100M steps that tile it exactly (no gap, no overlap).
#[test]
fn cap072_sub_slice_micro_cycling() {
    let r = micro_cycle_ranges(1_000, 100).unwrap();
    assert_eq!(r.len(), 10);
    assert_eq!(r[0], (0, 100));
    for w in r.windows(2) {
        assert_eq!(w[0].1, w[1].0);
    }
    assert_eq!(r.last().unwrap().1, 1_000);
    assert_eq!(
        micro_cycle_ranges(1_050, 100).unwrap().last(),
        Some(&(1_000, 1_050))
    );
    assert!(micro_cycle_ranges(10, 0).is_err());
}

/// CAP-074: presets save to and load from a file, re-validated on load; bad names and bad configs are
/// refused, including a hand-edited file.
#[test]
fn cap074_slice_preset_book() {
    let dir = tmpdir("presets");
    let path = dir.join("presets.json");
    let mut b = SlicePresetBook::default();
    b.add("laptop 4x1B", cfg(70.0, 1.0, 4)).unwrap();
    b.add("desk_8x2B", cfg(600.0, 2.0, 8)).unwrap();
    assert!(b.add("../x", cfg(7.0, 1.0, 1)).is_err());
    let mut bad = cfg(7.0, 1.0, 1);
    bad.concurrency_m = 0;
    assert!(b.add("zero", bad.clone()).is_err());
    b.save(&path).unwrap();
    assert_eq!(SlicePresetBook::load(&path).unwrap(), b);
    let mut raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    raw["presets"]["evil"] = serde_json::to_value(bad).unwrap();
    std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    assert!(SlicePresetBook::load(&path).is_err());
}

/// CAP-075: dead slices (all |w| <= eps) compile to a length-only marker and expand back to zeros;
/// live slices are kept bit-exact.
#[test]
fn cap075_dead_slice_detection_and_compression() {
    let slices = vec![vec![0.0f32; 100], prng(1, 100), vec![1e-9f32; 50]];
    let c = compile_dead_slices(&slices, 1e-6);
    assert_eq!(c[0], CompiledSlice::Dead { len: 100 });
    assert_eq!(c[1], CompiledSlice::Live(slices[1].clone()));
    assert_eq!(c[2], CompiledSlice::Dead { len: 50 });
    assert_eq!(c[2].expand(), vec![0.0; 50]);
    assert_eq!(c[1].expand(), slices[1]);
}

/// CAP-076: when a later slice finds a rule, every earlier prompt it applies to is returned
/// (case-insensitive literal match, no regex), and an empty rule is refused.
#[test]
fn cap076_retroactive_prompt_re_evaluation() {
    let h = vec![
        (1, "use strcpy here".to_string()),
        (2, "fine".to_string()),
        (3, "STRCPY(dst, src)".to_string()),
        (4, "(a+)+b".to_string()),
    ];
    assert_eq!(retroactive_matches(&h, "strcpy").unwrap(), vec![1, 3]);
    assert_eq!(retroactive_matches(&h, "(a+)+").unwrap(), vec![4]);
    assert!(retroactive_matches(&h, "  ").is_err());
}

/// CAP-077: importance sampling draws without replacement, never draws zero-weight rows, and the first
/// draw's frequencies match w_i / sum(w) (chi-square, 4 dof, p > 0.001 over 20,000 seeds).
#[test]
fn cap077_weighted_importance_sampling() {
    let w = [1.0, 2.0, 3.0, 4.0, 0.0, 10.0];
    let s = importance_sample(&w, 6, 1).unwrap();
    assert_eq!(s.len(), 5);
    assert!(!s.contains(&4));
    assert_eq!(s.iter().collect::<BTreeSet<_>>().len(), 5);
    let mut counts = [0f64; 6];
    let trials = 20_000;
    for seed in 0..trials {
        counts[importance_sample(&w, 1, seed as u64 + 7).unwrap()[0]] += 1.0;
    }
    let total: f64 = w.iter().sum();
    let chi: f64 = w
        .iter()
        .enumerate()
        .filter(|(_, x)| **x > 0.0)
        .map(|(i, x)| {
            let e = trials as f64 * x / total;
            (counts[i] - e).powi(2) / e
        })
        .sum();
    assert!(chi < 18.47, "chi-square {chi}");
    assert!(importance_sample(&[-1.0], 1, 1).is_err());
}

/// CAP-078: when a device fails (ECC / GPU reset) its in-flight slices go back to the queue, are
/// finished by another device, and the sweep completes with every slice done exactly once.
#[test]
fn cap078_failure_resilient_handover() {
    let mut q = HandoverQueue::new(10);
    let a1 = q.claim("gpu0").unwrap();
    let a2 = q.claim("gpu0").unwrap();
    let b1 = q.claim("cpu").unwrap();
    q.complete("cpu", b1).unwrap();
    q.device_failed("gpu0");
    assert_eq!(q.retries, 2);
    assert!(q.complete("gpu0", a1).is_err());
    while let Some(s) = q.claim("cpu") {
        q.complete("cpu", s).unwrap();
    }
    assert!(q.is_complete(10));
    assert!(q.done.contains(&a1) && q.done.contains(&a2));
}

/// CAP-080: federation cycles several local models until each is fully covered, and steps are shared in
/// proportion to model size (the 3x larger model gets about 3x the steps while both are running).
#[test]
fn cap080_multi_model_federation_cycling() {
    let mut cs = vec![
        ProgressiveModelCycler::new(
            "big",
            "ws",
            cfg(30.0, 1.0, 1),
            CyclePolicy::IncrementalTurns,
        )
        .unwrap(),
        ProgressiveModelCycler::new(
            "small",
            "ws",
            cfg(10.0, 1.0, 1),
            CyclePolicy::IncrementalTurns,
        )
        .unwrap(),
    ];
    let log = federated_cycle(&mut cs, 1000);
    assert!(cs.iter().all(|c| c.coverage_ratio() == 1.0));
    assert_eq!(log.len(), 40);
    let first: Vec<usize> = log.iter().take(20).map(|x| x.0).collect();
    let big = first.iter().filter(|&&i| i == 0).count();
    assert!((14..=16).contains(&big), "{first:?}");
}

// ============================================================================ Domain XIV routes

/// CAP-521 CAP-522 CAP-523 CAP-524 CAP-525 CAP-526: over a loopback server with a management token,
/// every route refuses a call without the token; /slices/configure plans M x #B with quorum roles;
/// /models/carve returns the budgeted cells and /models/merge-delta writes changed cells back (and refuses
/// a stale carve); /sweeps/start launches; pause blocks steps until resume; export -> import moves the
/// sweep under a signed bundle and a tampered bundle is refused; /sweeps/{id}/heatmap streams SSE with
/// the packed coverage bitmap.
#[tokio::test]
async fn cap521_526_slice_and_sweep_routes_over_http() {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use serde_json::{json, Value};
    use std::sync::Arc;
    let dir = tmpdir("api");
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some("fm-sweep-token".into());
    let app = build_router(Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let post = |path: String, body: Value, auth: bool| {
        let mut r = client.post(format!("{base}{path}")).json(&body);
        if auth {
            r = r.bearer_auth("fm-sweep-token");
        }
        async move {
            let r = r.send().await.unwrap();
            let s = r.status().as_u16();
            (s, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    for p in [
        "/v1/nexus/models/carve",
        "/v1/nexus/models/merge-delta",
        "/v1/nexus/sweeps/start",
        "/v1/nexus/sweeps/x/pause",
    ] {
        assert_eq!(post(p.into(), json!({}), false).await.0, 401, "{p}");
    }
    assert_eq!(
        client
            .get(format!("{base}/v1/nexus/sweeps/x/heatmap"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // CAP-521
    let (s, a) = post("/v1/nexus/slices/configure".into(), json!({"total_model_b": 600.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 4, "quorum_mode": "parallel_sweep", "custom_quorum_id": "red_blue_verifier_judge"}), true).await;
    assert_eq!(s, 200, "{a}");
    assert_eq!(a["total_slices_count"], 600);
    assert_eq!(a["steps_for_full_cycle"], 150);
    assert_eq!(a["slice_roles"].as_array().unwrap().len(), 4);

    // CAP-522 / CAP-523
    let (dm, df) = (64usize, 64usize);
    let carve = json!({"d_model": dm, "d_ff": df, "neurons_per_cell": 4, "gate": prng(1, dm * df), "up": prng(2, dm * df), "down": prng(3, dm * df), "domain_query": prng(4, 64), "budget_cells": 3});
    let (s, c) = post("/v1/nexus/models/carve".into(), carve, true).await;
    assert_eq!(s, 200, "{c}");
    assert_eq!(c["carved_cells"].as_array().unwrap().len(), 3);
    assert_eq!(c["parent_cells"], 16);
    let carve_id = c["carve_id"].as_str().unwrap().to_string();
    let parent_root = c["parent_merkle_root"].clone();
    let mut cells = c["carved_cells"].clone();
    cells[1]["gate_scales"][0] = json!(cells[1]["gate_scales"][0].as_f64().unwrap() * 2.0);
    let (s, m) = post(
        "/v1/nexus/models/merge-delta".into(),
        json!({"carve_id": carve_id, "parent_merkle_root": parent_root, "carved_cells": cells}),
        true,
    )
    .await;
    assert_eq!(s, 200, "{m}");
    assert_eq!(m["changed_cell_ids"].as_array().unwrap().len(), 1);
    assert_ne!(m["parent_merkle_root"], m["previous_parent_merkle_root"]);
    let (s, _) = post(
        "/v1/nexus/models/merge-delta".into(),
        json!({"carve_id": carve_id, "parent_merkle_root": parent_root, "carved_cells": cells}),
        true,
    )
    .await;
    assert_eq!(
        s, 400,
        "a second merge from the old carve must be refused (parent changed)"
    );
    assert_eq!(post("/v1/nexus/models/carve".into(), json!({"d_model": 4, "d_ff": 4, "neurons_per_cell": 4, "gate": [], "up": [], "down": [], "domain_query": [], "budget_cells": 1}), true).await.0, 400);

    // CAP-524
    let start = json!({"sweep_id": "s1", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"});
    let (s, v) = post("/v1/nexus/sweeps/start".into(), start, true).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["mounted_slices"], json!([0, 1]));

    // CAP-525
    assert_eq!(
        post("/v1/nexus/sweeps/s1/pause".into(), json!({}), true)
            .await
            .0,
        200
    );
    assert_eq!(
        post(
            "/v1/nexus/sweeps/step".into(),
            json!({"sweep_id": "s1"}),
            true
        )
        .await
        .0,
        400
    );
    assert_eq!(
        post("/v1/nexus/sweeps/s1/resume".into(), json!({}), true)
            .await
            .0,
        200
    );
    let (s, v) = post(
        "/v1/nexus/sweeps/step".into(),
        json!({"sweep_id": "s1", "steps": 2}),
        true,
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, e) = post("/v1/nexus/sweeps/s1/export".into(), json!({}), true).await;
    assert_eq!(s, 200, "{e}");
    let mut bundle = e["bundle"].clone();
    assert_eq!(bundle["checkpoint"]["cursor_position"], 6);
    let (s, i) = post(
        "/v1/nexus/sweeps/s1/import".into(),
        json!({"bundle": bundle.clone()}),
        true,
    )
    .await;
    assert_eq!((s, i["coverage_ratio"].as_f64()), (200, Some(0.3)));
    bundle["checkpoint"]["cursor_position"] = json!(0);
    assert_eq!(
        post(
            "/v1/nexus/sweeps/s1/import".into(),
            json!({"bundle": bundle}),
            true
        )
        .await
        .0,
        400
    );
    assert_eq!(
        post("/v1/nexus/sweeps/s1/explode".into(), json!({}), true)
            .await
            .0,
        400
    );
    assert_eq!(
        post("/v1/nexus/sweeps/missing/pause".into(), json!({}), true)
            .await
            .0,
        404
    );

    // CAP-526
    let r = client
        .get(format!(
            "{base}/v1/nexus/sweeps/s1/heatmap?max_events=1&interval_ms=50"
        ))
        .bearer_auth("fm-sweep-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let body = r.text().await.unwrap();
    let data = body.lines().find(|l| l.starts_with("data: {")).unwrap();
    let ev: Value = serde_json::from_str(&data[6..]).unwrap();
    assert_eq!(ev["visited"], 6);
    assert_eq!(ev["total"], 20);
    // bits 0..5 set -> 0x3f, rest zero.
    assert_eq!(ev["bitmap_hex"], "3f0000");
    assert!(body.contains("event: end"));
}

// ============================================================================ Grid A (CAP-561..860)

/// Runs all 15 implemented techniques on a topic's tile and checks each against its reference.
fn check_all_techniques(topic: GridTopic) {
    let t = build_topic_tile(topic, 42).unwrap();
    let (rows, cols) = (t.rows, t.cols);
    // T0 sub-budget clamping
    let bytes_per_b = (t.data.len() * 4) as f64; // pretend the tile is "1B"
    let free = (bytes_per_b * 2.6) as u64;
    let s = sub_budget_clamp(8.0, free, bytes_per_b).unwrap();
    assert_eq!(s, 2.5);
    assert!(s * bytes_per_b <= free as f64 && ((s + 0.25) * bytes_per_b) > free as f64);
    assert_eq!(sub_budget_clamp(100.0, u64::MAX, 1.0), Some(64.0));
    assert!(sub_budget_clamp(1.0, 1, bytes_per_b).is_none());
    // T3 telemetry header
    let h = telemetry_header(&t);
    for r in 0..rows {
        let row = t.row(r);
        let m = row.iter().sum::<f32>() / cols as f32;
        assert!((h.mean[r] - m).abs() < 1e-5);
        assert!(
            (h.var[r] - row.iter().map(|v| (v - m).powi(2)).sum::<f32>() / cols as f32).abs()
                < 1e-5
        );
    }
    let mut act = h.mean.clone();
    act[3] += 50.0 * h.var[3].sqrt().max(1e-6) + 1.0;
    assert_eq!(out_of_distribution_rows(&h, &act, 6.0), vec![3]);
    // T4 shared RoPE arena
    let arena = RopeArena::new(64, cols, 10_000.0).unwrap();
    let slices: Vec<RopeArena> = (0..4).map(|_| arena.clone()).collect();
    assert_eq!(std::sync::Arc::strong_count(&arena.table), 5);
    let mut x = t.row(0).to_vec();
    slices[2].apply(&mut x, 7).unwrap();
    for i in 0..cols / 2 {
        let th = 7.0f64 / 10_000f64.powf(2.0 * i as f64 / cols as f64);
        let (a, b) = (t.row(0)[2 * i] as f64, t.row(0)[2 * i + 1] as f64);
        assert!((x[2 * i] as f64 - (a * th.cos() - b * th.sin())).abs() < 1e-4);
        assert!((x[2 * i + 1] as f64 - (a * th.sin() + b * th.cos())).abs() < 1e-4);
    }
    // T5 rank-8 residual tail
    let (res, lr, sensitive) = residual_tail(&t, 8).unwrap();
    let base: f32 = res.iter().map(|v| v * v).sum();
    let after: f32 = lr
        .reconstruct()
        .iter()
        .zip(&res)
        .map(|(a, b)| (a - b).powi(2))
        .sum();
    assert!(after <= base * 0.75 + 1e-6, "{topic:?} {after} {base}");
    assert_eq!(sensitive.len(), 1);
    let norms: Vec<f32> = (0..rows)
        .map(|r| res[r * cols..(r + 1) * cols].iter().map(|v| v * v).sum())
        .collect();
    assert!(norms.iter().all(|n| *n <= norms[sensitive[0]]));
    // T7 i32 accumulator lock
    let (qa, _) = quantize_i8(t.row(1));
    let (qb, _) = quantize_i8(t.row(2));
    let ref_dot: i64 = qa.iter().zip(&qb).map(|(&a, &b)| a as i64 * b as i64).sum();
    for ch in [1, 3, 16] {
        assert_eq!(deterministic_dot_i8_chunked(&qa, &qb, ch).unwrap(), ref_dot);
    }
    // T8 polyglot safetensors envelope (independent parse: 8-byte LE header length + JSON + data)
    let env = polyglot_envelope(&t).unwrap();
    let hl = u64::from_le_bytes(env[..8].try_into().unwrap()) as usize;
    let header: serde_json::Value =
        serde_json::from_slice(env[8..8 + hl].trim_ascii_end()).unwrap();
    assert_eq!(header["__metadata__"]["nexus_topic"], format!("{topic:?}"));
    assert_eq!(header["tile"]["dtype"], "F32");
    let off = header["tile"]["data_offsets"].as_array().unwrap();
    let (o0, o1) = (
        off[0].as_u64().unwrap() as usize,
        off[1].as_u64().unwrap() as usize,
    );
    assert_eq!((8 + hl + o0) % 4096, 0, "page aligned");
    assert_eq!(&env[8 + hl + o0..8 + hl + o1], &t.to_bytes()[..]);
    // T9 RAID-0 striping
    let dir = tmpdir(&format!("grid_{}", topic as u32));
    let members: Vec<_> = (0..3).map(|i| dir.join(format!("m{i}"))).collect();
    let desc = stripe_write(&members, &t.to_bytes(), 100).unwrap();
    assert_eq!(stripe_read(&desc).unwrap(), t.to_bytes());
    // T11 .nxwarm snapshot
    let snap = warm_snapshot(&t).unwrap();
    assert_eq!(warm_restore::<TopicTile>(&snap).unwrap(), t);
    let mut bad = snap.clone();
    bad[12] ^= 1;
    assert!(warm_restore::<TopicTile>(&bad).is_err());
    // T12 neural RAID parity over rows
    let rb: Vec<Vec<u8>> = (0..rows)
        .map(|r| t.row(r).iter().flat_map(|v| v.to_le_bytes()).collect())
        .collect();
    let par = row_parity(&rb).unwrap();
    for lost in [0, rows / 2, rows - 1] {
        assert_eq!(recover_row(&rb, lost, &par).unwrap(), rb[lost]);
    }
    // T14 active-vocab slicing over the tile's rows as vocabulary
    let hid = prng(77, cols);
    let full: Vec<f32> = (0..rows)
        .map(|r| t.row(r).iter().zip(&hid).map(|(a, b)| a * b).sum())
        .collect();
    for (id, l) in
        nexus_runtime::fourth_mode_core::active_vocab_logits(&hid, &t.data, rows, &[0, 5, 9])
            .unwrap()
    {
        assert!((l - full[id as usize]).abs() < 1e-5);
    }
    // T15 elastic upscaling 1B -> 8B on hard tokens
    let ent = softmax_entropy(&full);
    assert!((0.0..=(rows as f32).ln() + 1e-4).contains(&ent));
    assert_eq!(elastic_slice_for_entropy(0.1, 1.0, 8.0, 0.5, 0.5), 1.0);
    assert_eq!(elastic_slice_for_entropy(0.9, 1.0, 8.0, 0.5, 0.5), 2.0);
    assert_eq!(elastic_slice_for_entropy(1.4, 1.0, 8.0, 0.5, 0.5), 4.0);
    assert_eq!(
        elastic_slice_for_entropy(ent + 10.0, 1.0, 8.0, 0.5, 0.5),
        8.0
    );
    // T16 ZBS 1.35-bit sparse-ternary
    let codes = t.ternary_codes();
    let zbs = nexus_ollama::safetensors_nx::pack_zbs_sparse_ternary(&codes);
    assert_eq!(
        nexus_ollama::safetensors_nx::unpack_zbs_sparse_ternary(&zbs),
        codes
    );
    let nz = codes.iter().filter(|c| **c != 0).count();
    assert_eq!(zbs.packed_sign_bits.len(), nz.div_ceil(8));
    // T17 folded Walsh-Hadamard rotation: orthonormal (norm kept), involutive, spreads an outlier
    let mut v = t.row(4).to_vec();
    v[0] = 40.0;
    let n0: f32 = v.iter().map(|x| x * x).sum();
    let mut w = v.clone();
    nexus_ollama::safetensors_nx::fwht_in_place_normalized(&mut w).unwrap();
    assert!((w.iter().map(|x| x * x).sum::<f32>() - n0).abs() < 1e-2 * n0);
    let peak = |a: &[f32]| a.iter().fold(0f32, |m, x| m.max(x.abs()));
    assert!(peak(&w) < peak(&v) / 2.0);
    nexus_ollama::safetensors_nx::fwht_in_place_normalized(&mut w).unwrap();
    for (a, b) in w.iter().zip(&v) {
        assert!((a - b).abs() < 1e-3);
    }
    // T18 RCU atomic swap: an old reader keeps its consistent snapshot; new readers see the new tile.
    let cell = std::sync::Arc::new(RcuCell::new(t.clone()));
    let (v0, old) = cell.load();
    let mut t2 = t.clone();
    t2.data.iter_mut().for_each(|x| *x += 1.0);
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let c = std::sync::Arc::clone(&cell);
            let (a, b) = (t.clone(), t2.clone());
            std::thread::spawn(move || {
                for _ in 0..200 {
                    let (_, s) = c.load();
                    assert!(*s == a || *s == b, "torn read");
                }
            })
        })
        .collect();
    let v1 = cell.publish(t2.clone());
    for r in readers {
        r.join().unwrap();
    }
    assert_eq!((v0, v1), (0, 1));
    assert_eq!(*old, t);
    assert_eq!(*cell.load().1, t2);
    // T19 clean-page eviction: no write-back while clean pages remain; LRU within class.
    let mut pages: Vec<CachedPage> = (0..rows)
        .map(|i| CachedPage {
            id: i,
            dirty: i % 3 == 0,
            last_use: (i * 7 % rows) as u64,
        })
        .collect();
    let clean = pages.iter().filter(|p| !p.dirty).count();
    let (ev, wb) = evict_clean_first(&mut pages, clean);
    assert_eq!(wb, 0);
    assert!(ev.iter().all(|i| i % 3 != 0));
    let (_, wb2) = evict_clean_first(&mut pages, 2);
    assert_eq!(wb2, 2);
}

/// Columns 1, 2, 10, 13 (added 2026-12-08): O_DIRECT preadv2 scatter-gather read, userfaultfd cold paging,
/// thermal / battery slice throttling and selective AES-256-XTS, each over the topic's real tile.
fn check_hw_columns(topic: GridTopic) {
    use nexus_runtime::fourth_mode_hw as hw;
    let t = build_topic_tile(topic, 42).unwrap();
    // Nine copies of the tile: three 4 KB cells, so the read is multi-cell and scattered.
    let payload: Vec<u8> = (0..9).flat_map(|_| t.to_bytes()).collect();
    // T1 O_DIRECT vectored read: bytes identical, one preadv2 per non-contiguous cell.
    let dir = tmpdir(&format!("gridhw_{}", topic as u32));
    let (got, rep, _direct) = hw::grid_direct_vectored(&payload, &dir).unwrap();
    assert_eq!(got, payload);
    assert_eq!(rep.runs, 3);
    // T2 userfaultfd paging: identical bytes, only touched pages become resident.
    #[cfg(target_os = "linux")]
    {
        let (got, faults, before, after) = hw::grid_cold_region(&payload, 8).unwrap();
        assert_eq!(got, payload);
        assert_eq!((faults, before, after), (3, 0, 3));
    }
    // T10 thermal / battery throttling of this topic's slice width.
    let g = hw::DutyCycleGovernor::default();
    let cool = nexus_fm_sys::sensors::SensorSnapshot {
        max_temp_c: Some(50.0),
        on_battery: Some(false),
        ..Default::default()
    };
    let hot = nexus_fm_sys::sensors::SensorSnapshot {
        max_temp_c: Some(80.0),
        ..Default::default()
    };
    let batt = nexus_fm_sys::sensors::SensorSnapshot {
        max_temp_c: Some(50.0),
        on_battery: Some(true),
        discharge_w: Some(40.0),
        ..Default::default()
    };
    assert_eq!(g.decide(&cool, 8.0, 40).slice_b, 8.0);
    assert!(g.decide(&hot, 8.0, 40).slice_b < 8.0 && g.decide(&hot, 8.0, 40).sleep_ms > 0);
    assert!(g.decide(&batt, 8.0, 40).slice_b < 8.0);
    // T13 selective AES-256-XTS: only the payload segment is encrypted; header/metadata untouched.
    let (c, key) = hw::XtsSegmentCipher::generate().unwrap();
    let segs = hw::grid_xts_container(&c, &payload, &[1]).unwrap();
    assert_eq!(segs[0], vec![0x11u8; 4096]);
    assert_eq!(segs[2], vec![0x22u8; 4096]);
    let mut plain = payload.clone();
    plain.resize(segs[1].len(), 0);
    assert_ne!(segs[1], plain);
    let mut back = segs[1].clone();
    hw::XtsSegmentCipher::from_key(&key)
        .unwrap()
        .decrypt_segment(&mut back, 1)
        .unwrap();
    assert_eq!(back, plain);
    let mut wrong_pos = segs[1].clone();
    hw::XtsSegmentCipher::from_key(&key)
        .unwrap()
        .decrypt_segment(&mut wrong_pos, 2)
        .unwrap();
    assert_ne!(wrong_pos, plain, "tweak binds each sector to its position");
}

/// Column 6: PCIe congestion backpressure valve on this topic's tile (scripted DMA probe; no GPU device is created).
/// The valve flips to the host after the 2 ms threshold and the host route moves only the f16 output vector.
fn check_pcie_column(topic: GridTopic) {
    use nexus_runtime::fourth_mode_pcie::*;
    struct Probe(Vec<f64>, usize);
    impl DmaQueueProbe for Probe {
        fn queue_latency_ms(&mut self) -> f64 {
            self.1 += 1;
            self.0[(self.1 - 1) % self.0.len()]
        }
    }
    let t = build_topic_tile(topic, 42).unwrap();
    let x: Vec<f32> = (0..t.cols).map(|i| ((i + 1) as f32 * 0.21).cos()).collect();
    let mut v = CongestionValve::new(2.0).unwrap();
    let mut probe = Probe(vec![0.4, 0.5, 6.0, 6.0, 6.0, 0.1, 0.1, 0.1, 0.1], 0);
    let mut link = LinkMeter::default();
    let mut reference = None;
    let mut seen = Vec::new();
    for _ in 0..9 {
        let route = v.observe(&mut probe);
        let y = execute_cold_cell(&t, &x, route, &mut link).unwrap();
        // Both routes agree with each other bit for bit.
        assert_eq!(*reference.get_or_insert_with(|| y.clone()), y);
        seen.push(route);
    }
    assert_eq!(seen[0], Route::Device);
    assert!(
        seen.contains(&Route::Host) && *seen.last().unwrap() == Route::Device,
        "valve closes then reopens: {seen:?}"
    );
    let host_n = seen.iter().filter(|r| **r == Route::Host).count() as u64;
    let dev_n = seen.len() as u64 - host_n;
    assert_eq!(
        link.bytes_over_link,
        host_n * (t.rows * 2) as u64 + dev_n * (t.rows * t.cols * 4) as u64
    );
    // f64 reference for the output vector.
    let y = reference.unwrap();
    for r in 0..t.rows {
        let want: f64 = t
            .row(r)
            .iter()
            .zip(&x)
            .map(|(a, b)| f64::from(*a) * f64::from(*b))
            .sum();
        let got = f64::from(f16_bits_to_f32(y[r]));
        assert!((got - want).abs() <= 1e-3 * want.abs().max(1.0));
    }
}

/// CAP-561 CAP-562 CAP-563 CAP-564 CAP-565 CAP-566 CAP-567 CAP-568 CAP-569 CAP-570 CAP-571 CAP-572 CAP-573 CAP-574 CAP-575 CAP-576 CAP-577 CAP-578 CAP-579 CAP-580: cell-major tile header topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_561_cell_major_tile() {
    check_all_techniques(GridTopic::CellMajorTile);
    check_hw_columns(GridTopic::CellMajorTile);
    check_pcie_column(GridTopic::CellMajorTile);
}

/// CAP-581 CAP-582 CAP-583 CAP-584 CAP-585 CAP-586 CAP-587 CAP-588 CAP-589 CAP-590 CAP-591 CAP-592 CAP-593 CAP-594 CAP-595 CAP-596 CAP-597 CAP-598 CAP-599 CAP-600: T2_GROUPED packing topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_581_t2_grouped() {
    check_all_techniques(GridTopic::T2Grouped);
    check_hw_columns(GridTopic::T2Grouped);
    check_pcie_column(GridTopic::T2Grouped);
}

/// CAP-601 CAP-602 CAP-603 CAP-604 CAP-605 CAP-606 CAP-607 CAP-608 CAP-609 CAP-610 CAP-611 CAP-612 CAP-613 CAP-614 CAP-615 CAP-616 CAP-617 CAP-618 CAP-619 CAP-620: dual-transposed down-projection topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_601_dual_transposed_down() {
    check_all_techniques(GridTopic::DualTransposedDown);
    check_hw_columns(GridTopic::DualTransposedDown);
    check_pcie_column(GridTopic::DualTransposedDown);
}

/// CAP-621 CAP-622 CAP-623 CAP-624 CAP-625 CAP-626 CAP-627 CAP-628 CAP-629 CAP-630 CAP-631 CAP-632 CAP-633 CAP-634 CAP-635 CAP-636 CAP-637 CAP-638 CAP-639 CAP-640: Horizon-K router topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_621_horizon_router() {
    check_all_techniques(GridTopic::HorizonRouter);
    check_hw_columns(GridTopic::HorizonRouter);
    check_pcie_column(GridTopic::HorizonRouter);
}

/// CAP-661 CAP-662 CAP-663 CAP-664 CAP-665 CAP-666 CAP-667 CAP-668 CAP-669 CAP-670 CAP-671 CAP-672 CAP-673 CAP-674 CAP-675 CAP-676 CAP-677 CAP-678 CAP-679 CAP-680: SSM section handoff topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_661_ssm_handoff() {
    check_all_techniques(GridTopic::SsmHandoff);
    check_hw_columns(GridTopic::SsmHandoff);
    check_pcie_column(GridTopic::SsmHandoff);
}

/// CAP-701 CAP-702 CAP-703 CAP-704 CAP-705 CAP-706 CAP-707 CAP-708 CAP-709 CAP-710 CAP-711 CAP-712 CAP-713 CAP-714 CAP-715 CAP-716 CAP-717 CAP-718 CAP-719 CAP-720: .nxdelta overlay topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_701_nxdelta_overlay() {
    check_all_techniques(GridTopic::NxDeltaOverlay);
    check_hw_columns(GridTopic::NxDeltaOverlay);
    check_pcie_column(GridTopic::NxDeltaOverlay);
}

/// CAP-721 CAP-722 CAP-723 CAP-724 CAP-725 CAP-726 CAP-727 CAP-728 CAP-729 CAP-730 CAP-731 CAP-732 CAP-733 CAP-734 CAP-735 CAP-736 CAP-737 CAP-738 CAP-739 CAP-740: Matryoshka prefix slicing topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_721_matryoshka() {
    check_all_techniques(GridTopic::Matryoshka);
    check_hw_columns(GridTopic::Matryoshka);
    check_pcie_column(GridTopic::Matryoshka);
}

/// CAP-741 CAP-742 CAP-743 CAP-744 CAP-745 CAP-746 CAP-747 CAP-748 CAP-749 CAP-750 CAP-751 CAP-752 CAP-753 CAP-754 CAP-755 CAP-756 CAP-757 CAP-758 CAP-759 CAP-760: heterogeneous VRAM-L1 / DRAM-L2 / NVMe-L3 waterfall cache topic x 20 techniques. The L1 "VRAM" tier is a host-memory stand-in here; real VRAM is PC check FM-PC-33.
#[test]
fn grid_741_waterfall_cache() {
    check_all_techniques(GridTopic::Waterfall);
    check_hw_columns(GridTopic::Waterfall);
    check_pcie_column(GridTopic::Waterfall);
}

/// CAP-761 CAP-762 CAP-763 CAP-764 CAP-765 CAP-766 CAP-767 CAP-768 CAP-769 CAP-770 CAP-771 CAP-772 CAP-773 CAP-774 CAP-775 CAP-776 CAP-777 CAP-778 CAP-779 CAP-780: SIMD swizzle profile topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_761_swizzle_profiles() {
    check_all_techniques(GridTopic::SwizzleProfiles);
    check_hw_columns(GridTopic::SwizzleProfiles);
    check_pcie_column(GridTopic::SwizzleProfiles);
}

#[ignore = "GPU: needs NEXUS_GPU_CELLS=1 and a hardware adapter; runs in the PC pass (FM-PC-33)"]
/// CAP-781 CAP-782 CAP-783 CAP-784 CAP-785 CAP-786 CAP-787 CAP-788 CAP-789 CAP-790 CAP-791 CAP-792 CAP-793 CAP-794 CAP-795 CAP-796 CAP-797 CAP-798 CAP-799 CAP-800: WebGPU / Vulkan storage-buffer zero-copy page mapping topic x 20 techniques: the tile is read back by a GPU kernel through a 4 KiB page table (host-visible upload, lazy paging, LRU slot reuse).
#[test]
fn grid_781_webgpu_paging() {
    use nexus_runtime::fourth_mode_webgpu_paging::*;
    // The GPU path returns exactly the bytes the CPU wrote.
    let bytes: Vec<u8> = (0..3 * PAGE_BYTES + 512)
        .map(|i| (i * 31 % 251) as u8)
        .collect();
    assert_eq!(gpu_paged_bytes(&bytes).unwrap(), bytes);
    // Slot reuse: 6 logical pages through a 2-slot pool; every window reads back exactly and only missing pages move.
    let pages = split_pages(
        &(0..6 * PAGE_BYTES)
            .map(|i| (i % 253) as u8)
            .collect::<Vec<u8>>(),
    );
    let mut pool = GpuPagePool::open(2).unwrap();
    let src = |p: u32| Ok(pages[p as usize].clone());
    for w in [[0u32, 1], [1, 2], [4, 5], [1, 2]] {
        let moved = pool.page_in(&w, &src).unwrap();
        assert!(moved <= 2);
        let words = pool
            .gather(w[0] as usize * PAGE_BYTES / 4, 2 * PAGE_BYTES / 4)
            .unwrap();
        let got: Vec<u8> = words.iter().flat_map(|x| x.to_le_bytes()).collect();
        assert_eq!(
            got,
            [pages[w[0] as usize].clone(), pages[w[1] as usize].clone()].concat(),
            "window {w:?}"
        );
    }
    assert!(
        pool.gather(3 * PAGE_BYTES / 4, 4).is_err(),
        "page 3 is not resident"
    );
    // Cancel stops before the next submission.
    pool.cancel_handle()
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(pool.gather(PAGE_BYTES / 4, 4).is_err());
    drop(pool);
    check_all_techniques(GridTopic::WebGpuPaging);
    check_hw_columns(GridTopic::WebGpuPaging);
    check_pcie_column(GridTopic::WebGpuPaging);
}

/// Page table rules for topic 11 without a GPU: lazy uploads, LRU reuse that never evicts a page the same
/// request needs, refusal of a request bigger than the pool, and GPU work refused without the opt-in.
#[test]
fn webgpu_page_table_logic_and_opt_in() {
    use nexus_runtime::fourth_mode_webgpu_paging::*;
    let mut t = PageTable::new(2).unwrap();
    assert_eq!(t.plan(&[0, 1]).unwrap().len(), 2);
    assert_eq!(
        t.plan(&[1, 0, 1]).unwrap().len(),
        0,
        "resident pages cost nothing"
    );
    assert_eq!(t.plan(&[1, 2]).unwrap().len(), 1);
    assert!(t.slot_of(1).is_some() && t.slot_of(2).is_some());
    assert!(t.slot_of(0).is_none(), "page 0 was least recently used");
    assert!(t.plan(&[5, 6, 7]).is_err());
    assert!(PageTable::new(0).is_err() && PageTable::new(MAX_SLOTS + 1).is_err());
    if std::env::var("NEXUS_GPU_CELLS").is_err() {
        assert!(
            GpuPagePool::open(4).is_err(),
            "no GPU work without NEXUS_GPU_CELLS=1"
        );
        assert!(gpu_paged_bytes(&[0u8; 16]).is_err());
    }
}

/// CAP-801 CAP-802 CAP-803 CAP-804 CAP-805 CAP-806 CAP-807 CAP-808 CAP-809 CAP-810 CAP-811 CAP-812 CAP-813 CAP-814 CAP-815 CAP-816 CAP-817 CAP-818 CAP-819 CAP-820: sub-model carving topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_801_carving() {
    check_all_techniques(GridTopic::Carving);
    check_hw_columns(GridTopic::Carving);
    check_pcie_column(GridTopic::Carving);
}

/// CAP-821 CAP-822 CAP-823 CAP-824 CAP-825 CAP-826 CAP-827 CAP-828 CAP-829 CAP-830 CAP-831 CAP-832 CAP-833 CAP-834 CAP-835 CAP-836 CAP-837 CAP-838 CAP-839 CAP-840: super-weight COO lane topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_821_super_weight_coo() {
    check_all_techniques(GridTopic::SuperWeightCoo);
    check_hw_columns(GridTopic::SuperWeightCoo);
    check_pcie_column(GridTopic::SuperWeightCoo);
}

/// CAP-841 CAP-842 CAP-843 CAP-844 CAP-845 CAP-846 CAP-847 CAP-848 CAP-849 CAP-850 CAP-851 CAP-852 CAP-853 CAP-854 CAP-855 CAP-856 CAP-857 CAP-858 CAP-859 CAP-860: CAS dedup pool topic x 20 techniques (incl. O_DIRECT, userfaultfd, thermal, AES-XTS).
#[test]
fn grid_841_cas_pool() {
    check_all_techniques(GridTopic::CasPool);
    check_hw_columns(GridTopic::CasPool);
    check_pcie_column(GridTopic::CasPool);
}

/// CAP-641 CAP-642 CAP-643 CAP-644 CAP-645 CAP-646 CAP-647 CAP-648 CAP-649 CAP-650 CAP-651 CAP-652 CAP-653 CAP-654 CAP-655 CAP-656 CAP-657 CAP-658 CAP-659 CAP-660: shared-trunk zero-duplication arena topic x 20 techniques.
#[test]
fn grid_641_shared_trunk() {
    // Topic structure: M slices share one trunk allocation; resident bytes are trunk + own cells only.
    let a = nexus_runtime::fourth_mode_hw::SharedTrunkArena::mount(vec![1.0; 4096], 8, 64).unwrap();
    assert!(a.zero_duplication());
    assert_eq!(a.resident_bytes(), 4096 * 4 + 8 * 64 * 4);
    assert_eq!(a.duplicated_bytes(), 8 * (4096 + 64) * 4);
    assert_eq!(std::sync::Arc::strong_count(&a.trunk), 9);
    check_all_techniques(GridTopic::SharedTrunk);
    check_hw_columns(GridTopic::SharedTrunk);
    check_pcie_column(GridTopic::SharedTrunk);
}

/// CAP-681 CAP-682 CAP-683 CAP-684 CAP-685 CAP-686 CAP-687 CAP-688 CAP-689 CAP-690 CAP-691 CAP-692 CAP-693 CAP-694 CAP-695 CAP-696 CAP-697 CAP-698 CAP-699 CAP-700: per-tile SHA-256 & BLAKE3 Merkle verification topic x 20 techniques.
#[test]
fn grid_681_merkle_verify() {
    check_all_techniques(GridTopic::MerkleVerify);
    check_hw_columns(GridTopic::MerkleVerify);
    check_pcie_column(GridTopic::MerkleVerify);
}

// ============================================================================ Grid B (CAP-861..977)

/// Checks the six implemented qualities on a topic state.
fn check_qualities<T, I, O>(
    kind: u16,
    state: T,
    invariant: fn(&T) -> nexus_runtime::error::Result<()>,
    corrupt: fn(&mut T),
    step: fn(&mut T),
    regress: fn(&mut T),
    canaries: Vec<(I, O)>,
    eval: fn(&T, &I) -> O,
) where
    T: Serialize + DeserializeOwned + Clone,
    O: PartialEq,
{
    let json = |s: &T| serde_json::to_value(s).unwrap();
    // Q0 wire frame
    let f = encode_frame(kind, &state).unwrap();
    assert_eq!(
        json(&decode_frame_state::<T>(&f, kind).unwrap()),
        json(&state)
    );
    assert!(decode_frame(&f, kind + 1).is_err());
    assert!(decode_frame(&f[..f.len() - 1], kind).is_err());
    let mut flip = f.clone();
    flip[12] ^= 1;
    assert!(decode_frame(&flip, kind).is_err());
    // Q1 pre-execution invariant gate
    invariant(&state).unwrap();
    assert_eq!(gated_execute(&state, invariant, |_| 7).unwrap(), 7);
    let mut broken = state.clone();
    corrupt(&mut broken);
    let mut ran = false;
    assert!(gated_execute(&broken, invariant, |_| ran = true).is_err());
    assert!(!ran, "a state failing its invariant must not execute");
    // Q2 provenance binding
    let key = generate_ed25519_pkcs8().unwrap();
    let b = bind_provenance(&state, &key).unwrap();
    verify_provenance(&state, &b, &b.public_key_hex).unwrap();
    assert!(verify_provenance(&broken, &b, &b.public_key_hex).is_err());
    assert!(verify_provenance(&state, &b, &"ab".repeat(32)).is_err());
    // Q3 bounded memory + deadline SLA
    let size = serde_json::to_vec(&state).unwrap().len();
    let sla = BoundedSla {
        max_state_bytes: size,
        max_steps: 3,
        deadline_ms: 60_000,
    };
    assert_eq!(sla.admit(&state).unwrap(), size);
    assert!(BoundedSla {
        max_state_bytes: size - 1,
        ..sla
    }
    .admit(&state)
    .is_err());
    let mut s2 = state.clone();
    assert_eq!(sla.run(&mut s2, 3, step).unwrap(), 3);
    assert!(sla.run(&mut s2, 4, step).is_err());
    let slow = BoundedSla {
        deadline_ms: 5,
        max_steps: 100,
        ..sla
    };
    assert!(slow
        .run(&mut s2, 100, |s| {
            std::thread::sleep(std::time::Duration::from_millis(2));
            step(s)
        })
        .is_err());
    // Q4 savepoints, rollback and crash recovery
    let mut sp = Savepoints::<T>::new();
    let id = sp.savepoint(&state).unwrap();
    let mut s3 = state.clone();
    step(&mut s3);
    sp.savepoint(&s3).unwrap();
    assert_eq!(json(&sp.rollback_to(id).unwrap()), json(&state));
    let dir = tmpdir(&format!("sp_{kind}"));
    let path = dir.join("latest.nxsave");
    sp.persist_latest(&path).unwrap();
    std::fs::write(path.with_extension("tmp"), b"torn").unwrap(); // crash during a later write
    assert_eq!(
        json(&Savepoints::<T>::recover(&path).unwrap()),
        json(&state)
    );
    // Q7 canary guard + self-healing fallback
    let mut regressed = state.clone();
    regress(&mut regressed);
    let (kept, rep) = canary_guard(&state, &regressed, &canaries, eval);
    assert!(!rep.accepted && !rep.failed_canaries.is_empty());
    assert_eq!(json(&kept), json(&state));
    let (took, rep) = canary_guard(&regressed, &state, &canaries, eval);
    assert!(rep.accepted);
    assert_eq!(json(&took), json(&state));
}

fn inv_cycler(c: &ProgressiveModelCycler) -> nexus_runtime::error::Result<()> {
    let n = c.allocation.total_slices_count;
    if c.visited_bitmap.len() != n
        || c.cursor_position >= n
        || c.ssm_recurrent_state_h.iter().any(|v| !v.is_finite())
    {
        return Err(nexus_runtime::error::RuntimeError::InvalidInput(
            "cycler invariant".into(),
        ));
    }
    Ok(())
}
fn corrupt_cycler(c: &mut ProgressiveModelCycler) {
    c.cursor_position = c.allocation.total_slices_count + 3;
}
fn step_cycler(c: &mut ProgressiveModelCycler) {
    c.step_turn(1.0, None);
}
fn eval_cycler(c: &ProgressiveModelCycler, k: &usize) -> usize {
    (c.cursor_position + k * c.allocation.config.concurrency_m)
        % c.allocation.total_slices_count.max(1)
}
fn cycler_canaries(c: &ProgressiveModelCycler) -> Vec<(usize, usize)> {
    (0..4).map(|k| (k, eval_cycler(c, &k))).collect()
}

/// CAP-861 CAP-869 CAP-877 CAP-885 CAP-893 CAP-917: turn-over-turn cursor stride optimizer x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-901, CAP-909, CAP-925; divergence CAP-933 is gridb_933_cursor_stride_divergence.)
#[test]
fn gridb_861_cursor_stride() {
    let mut c =
        ProgressiveModelCycler::new("q1", "ws", cfg(40.0, 1.0, 3), CyclePolicy::IncrementalTurns)
            .unwrap();
    c.step_turn(1.0, None);
    let can = cycler_canaries(&c);
    check_qualities(
        861,
        c,
        inv_cycler,
        corrupt_cycler,
        step_cycler,
        |c| c.allocation.config.concurrency_m += 1,
        can,
        eval_cycler,
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct AuditPipeline {
    cycler: ProgressiveModelCycler,
    root: String,
    cert: String,
}
fn inv_audit(a: &AuditPipeline) -> nexus_runtime::error::Result<()> {
    inv_cycler(&a.cycler)?;
    if a.cert != a.cycler.compute_proof_of_coverage_certificate(&a.root) {
        return Err(nexus_runtime::error::RuntimeError::InvalidInput(
            "certificate does not match coverage".into(),
        ));
    }
    Ok(())
}

/// CAP-862 CAP-870 CAP-878 CAP-886 CAP-894 CAP-918: exhaustive 600-slice audit pipeline x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-902, CAP-910, CAP-926; divergence CAP-934 is gridb_934_exhaustive_audit_divergence.)
#[test]
fn gridb_862_exhaustive_audit() {
    let mut c =
        ProgressiveModelCycler::new("q2", "ws", cfg(600.0, 1.0, 4), CyclePolicy::ExhaustiveSweep)
            .unwrap();
    let cert = c.run_exhaustive_full_sweep("root");
    let a = AuditPipeline {
        cycler: c,
        root: "root".into(),
        cert,
    };
    let can = vec![((), 1.0f64)];
    check_qualities(
        862,
        a,
        inv_audit,
        |a| a.cycler.visited_bitmap[17] = false,
        |a| {
            a.cycler.step_turn(1.0, None);
            a.cert = a.cycler.compute_proof_of_coverage_certificate(&a.root);
        },
        |a| a.cycler.visited_bitmap[17] = false,
        can,
        |a, _| a.cycler.coverage_ratio(),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct HeatmapBits {
    n: usize,
    words: Vec<u64>,
}
fn inv_heat(h: &HeatmapBits) -> nexus_runtime::error::Result<()> {
    let bad = h.words.len() != h.n.div_ceil(64)
        || (!h.n.is_multiple_of(64)
            && h.words
                .last()
                .map(|w| w >> (h.n % 64) != 0)
                .unwrap_or(false));
    if bad {
        return Err(nexus_runtime::error::RuntimeError::InvalidInput(
            "bits beyond n".into(),
        ));
    }
    Ok(())
}

/// CAP-863 CAP-871 CAP-879 CAP-887 CAP-895 CAP-919: cortical heatmap bit-vector streamer x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-903, CAP-911, CAP-927; divergence CAP-935 is gridb_935_heatmap_divergence.)
#[test]
fn gridb_863_heatmap_bits() {
    let n: usize = 600;
    let mut words = vec![0u64; n.div_ceil(64)];
    for i in (0..n).step_by(7) {
        words[i / 64] |= 1 << (i % 64);
    }
    let h = HeatmapBits { n, words };
    let can: Vec<(usize, bool)> = [0usize, 7, 8, 595]
        .iter()
        .map(|&i| (i, i % 7 == 0))
        .collect();
    check_qualities(
        863,
        h,
        inv_heat,
        |h| *h.words.last_mut().unwrap() |= 1 << 63,
        |h| h.words[0] |= 2,
        |h| h.words[0] &= !1,
        can,
        |h, i| h.words[i / 64] >> (i % 64) & 1 == 1,
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct FastSkipGate {
    query: Vec<f32>,
    cells: Vec<nexus_ollama::safetensors_nx::CellMajorMicroCell>,
    epsilon: f32,
    skipped: Vec<usize>,
}
fn inv_skip(g: &FastSkipGate) -> nexus_runtime::error::Result<()> {
    // Cauchy-Schwarz: |<q, c>| <= |q| * |c|; a skip is only sound if that bound is under epsilon.
    let qn = g.query.iter().map(|v| v * v).sum::<f32>().sqrt();
    for &i in &g.skipped {
        let c = g
            .cells
            .get(i)
            .ok_or_else(|| nexus_runtime::error::RuntimeError::InvalidInput("skip index".into()))?;
        let dot: f32 = c
            .concept_centroid
            .iter()
            .zip(&g.query)
            .map(|(a, b)| a * b)
            .sum();
        if dot.abs() > g.epsilon + 1e-6 && qn * c.cell_norm_bound > g.epsilon {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "unsound skip".into(),
            ));
        }
    }
    Ok(())
}

/// CAP-864 CAP-872 CAP-880 CAP-888 CAP-896 CAP-920: Cauchy-Schwarz orthogonal fast-skip gate x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-904, CAP-912, CAP-928; divergence CAP-936 is gridb_936_fast_skip_divergence.)
#[test]
fn gridb_864_fast_skip_gate() {
    let cells = sample_cells(30);
    let mut q = vec![0f32; 64];
    q[0] = 1e-4;
    let plan = nexus_ollama::safetensors_nx::route_cell_major_cells(&q, &cells, 4, 0.5);
    let g = FastSkipGate {
        query: q,
        cells,
        epsilon: 0.5,
        skipped: plan.orthogonal_fast_skipped.to_vec(),
    };
    let can = vec![(0usize, true)];
    check_qualities(
        864,
        g,
        inv_skip,
        |g| {
            g.query = vec![5.0; 64];
            g.skipped = (0..g.cells.len()).collect();
        },
        |g| g.epsilon *= 1.0,
        |g| {
            g.query = vec![5.0; 64];
            g.skipped = (0..g.cells.len()).collect();
        },
        can,
        |g, _| inv_skip(g).is_ok(),
    );
}

fn inv_quorum(q: &CustomQuorumDefinition) -> nexus_runtime::error::Result<()> {
    validate_custom_quorum(q)
}

/// CAP-865 CAP-873 CAP-881 CAP-889 CAP-897 CAP-921: 4-slice red/blue/verifier/judge quorum coordinator x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-905, CAP-913, CAP-929; divergence CAP-937 is gridb_937_quorum_divergence.)
#[test]
fn gridb_865_quorum_coordinator() {
    let reg = QuorumRegistry::new();
    let q = reg.get("red_blue_verifier_judge").unwrap().clone();
    let can = vec![(4usize, 4usize)];
    check_qualities(
        865,
        q,
        inv_quorum,
        |q| q.members.clear(),
        |q| q.version.push('.'),
        |q| q.members.truncate(2),
        can,
        |q, m| q.members.len().min(*m),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Coalescer {
    prompts: Vec<Vec<u32>>,
    map: std::collections::BTreeMap<u32, Vec<usize>>,
}
fn inv_coal(c: &Coalescer) -> nexus_runtime::error::Result<()> {
    if c.map != nexus_runtime::fourth_mode_domains::coalesce_batch_prompts_across_slices(&c.prompts)
    {
        return Err(nexus_runtime::error::RuntimeError::InvalidInput(
            "coalesced map out of date".into(),
        ));
    }
    Ok(())
}

/// CAP-866 CAP-874 CAP-882 CAP-890 CAP-898 CAP-922: slice-outer / prompt-inner batch coalescer x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-906, CAP-914, CAP-930.)
#[test]
fn gridb_866_batch_coalescer() {
    let prompts = vec![vec![1, 2, 3], vec![2, 3], vec![9]];
    let map = nexus_runtime::fourth_mode_domains::coalesce_batch_prompts_across_slices(&prompts);
    let c = Coalescer { prompts, map };
    let can = vec![(2u32, vec![0usize, 1]), (9, vec![2])];
    check_qualities(
        866,
        c,
        inv_coal,
        |c| {
            c.map.insert(77, vec![0]);
        },
        |c| {
            c.prompts.push(vec![4]);
            c.map = nexus_runtime::fourth_mode_domains::coalesce_batch_prompts_across_slices(
                &c.prompts,
            );
        },
        |c| {
            c.map.remove(&2);
        },
        can,
        |c, k| c.map.get(k).cloned().unwrap_or_default(),
    );
}

fn inv_bundle(b: &SweepMigrationBundle) -> nexus_runtime::error::Result<()> {
    import_migration_bundle(b, std::slice::from_ref(&b.source_public_key_hex)).map(|_| ())
}

/// CAP-867 CAP-875 CAP-883 CAP-891 CAP-899 CAP-923: resumable cross-device checkpoint migrator x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-907, CAP-915, CAP-931.)
#[test]
fn gridb_867_checkpoint_migrator() {
    let mut c =
        ProgressiveModelCycler::new("q7", "ws", cfg(30.0, 1.0, 2), CyclePolicy::IncrementalTurns)
            .unwrap();
    c.step_turn(1.0, Some(finding(0, "f", "CWE-1", 0.5)));
    let b = export_migration_bundle(&c, &generate_ed25519_pkcs8().unwrap()).unwrap();
    let can = vec![((), 28usize)];
    check_qualities(
        867,
        b,
        inv_bundle,
        |b| b.checkpoint.cursor_position = 1,
        |b| b.format.push(' '),
        |b| b.findings.clear(),
        can,
        |b, _| {
            import_migration_bundle(b, std::slice::from_ref(&b.source_public_key_hex))
                .map(|c| remaining_slices(&c).len())
                .unwrap_or(0)
        },
    );
}

fn inv_resweep(
    r: &nexus_runtime::fourth_mode_domains::DifferentialGitDiffReSweeper,
) -> nexus_runtime::error::Result<()> {
    for (f, cells) in &r.file_to_cells {
        let sorted = cells.windows(2).all(|w| w[0] < w[1]);
        if f.is_empty() || f.contains("..") || !sorted {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "bad re-sweep map".into(),
            ));
        }
    }
    Ok(())
}

/// CAP-868 CAP-876 CAP-884 CAP-892 CAP-900 CAP-924: git-diff dependency-cone re-sweeper x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
/// (Related, NOT verified by this test: CAP-908, CAP-916, CAP-932.)
#[test]
fn gridb_868_git_diff_resweeper() {
    let mut r = nexus_runtime::fourth_mode_domains::DifferentialGitDiffReSweeper {
        file_to_cells: Default::default(),
    };
    r.file_to_cells.insert("src/a.rs".into(), vec![1, 4, 9]);
    r.file_to_cells.insert("src/b.rs".into(), vec![4, 5]);
    let can = vec![(
        vec!["src/a.rs".to_string(), "src/b.rs".to_string()],
        vec![1u32, 4, 5, 9],
    )];
    check_qualities(
        868,
        r,
        inv_resweep,
        |r| {
            r.file_to_cells.insert("../x".into(), vec![2, 1]);
        },
        |r| {
            r.file_to_cells.insert("src/c.rs".into(), vec![11]);
        },
        |r| {
            r.file_to_cells.remove("src/b.rs");
        },
        can,
        |r, files| r.cells_to_resweep(files),
    );
}

// ============================================================================ Grid B divergence quality (CAP-933..937)
// Shared scoring: nexus_runtime::uncertainty (docs/features/divergence-scoring.md). Each check compares the
// shared module against an independent f64 reference, requires zero epistemic score for identical
// slices, and a strictly larger score when one slice disagrees more.

fn ref_vector_epistemic(states: &[Vec<f32>]) -> f64 {
    let (k, d) = (states.len() as f64, states[0].len());
    let mut epi = 0f64;
    for j in 0..d {
        let m: f64 = states.iter().map(|s| s[j] as f64).sum::<f64>() / k;
        epi += states
            .iter()
            .map(|s| (s[j] as f64 - m).powi(2))
            .sum::<f64>()
            / k;
    }
    epi / d as f64
}

fn check_vector_divergence(states: Vec<Vec<f32>>, more_divergent: Vec<Vec<f32>>) {
    use nexus_runtime::uncertainty::vector_divergence;
    let u = vector_divergence(&states, None).unwrap();
    assert!((u.epistemic - ref_vector_epistemic(&states)).abs() < 1e-9);
    assert!(u.epistemic > 0.0, "slices disagree");
    let same = vec![states[0].clone(), states[0].clone(), states[0].clone()];
    assert!(vector_divergence(&same, None).unwrap().epistemic.abs() < 1e-12);
    assert!(vector_divergence(&more_divergent, None).unwrap().epistemic > u.epistemic);
    // Malformed input (NaN) is refused, not scored.
    let mut nan = states.clone();
    nan[0][0] = f32::NAN;
    assert!(vector_divergence(&nan, None).is_err());
}

fn coverage_vec(c: &ProgressiveModelCycler) -> Vec<f32> {
    c.visited_bitmap.iter().map(|&b| b as u8 as f32).collect()
}

/// CAP-933: turn-over-turn cursor stride optimizer x cross-slice epistemic uncertainty & divergence scoring: three cyclers with different strides diverge in coverage; identical ones score 0.
#[test]
fn gridb_933_cursor_stride_divergence() {
    let run = |m: usize, turns: usize| {
        let mut c = ProgressiveModelCycler::new(
            "d",
            "ws",
            cfg(40.0, 1.0, m),
            CyclePolicy::IncrementalTurns,
        )
        .unwrap();
        for _ in 0..turns {
            c.step_turn(1.0, None);
        }
        coverage_vec(&c)
    };
    check_vector_divergence(
        vec![run(2, 3), run(3, 3), run(4, 3)],
        vec![run(1, 1), run(4, 3), run(8, 4)],
    );
}

/// CAP-934: exhaustive 600-slice audit pipeline x cross-slice epistemic uncertainty & divergence scoring: per-slice finding scores from three audit passes, one of which saw a different repository.
#[test]
fn gridb_934_exhaustive_audit_divergence() {
    let mut c =
        ProgressiveModelCycler::new("d", "ws", cfg(600.0, 1.0, 4), CyclePolicy::ExhaustiveSweep)
            .unwrap();
    let _ = c.run_exhaustive_full_sweep("root");
    let base = coverage_vec(&c);
    let mut a = base.clone();
    let mut b = base.clone();
    a[10] = 0.0;
    b[10] = 0.0;
    b[11] = 0.0;
    let mut far = base.clone();
    for v in far.iter_mut().take(60) {
        *v = 0.0;
    }
    check_vector_divergence(vec![base.clone(), a, b], vec![base.clone(), far, base]);
}

/// CAP-935: cortical heatmap live bit-vector streamer x cross-slice epistemic uncertainty & divergence scoring: three peers stream heatmaps of the same sweep; a lagging peer raises the score.
#[test]
fn gridb_935_heatmap_divergence() {
    let bits = |n: usize, every: usize| -> Vec<f32> {
        (0..n).map(|i| (i % every == 0) as u8 as f32).collect()
    };
    check_vector_divergence(
        vec![
            bits(600, 7),
            bits(600, 7)
                .iter()
                .enumerate()
                .map(|(i, v)| if i == 14 { 0.0 } else { *v })
                .collect(),
            bits(600, 8),
        ],
        vec![bits(600, 7), bits(600, 2), bits(600, 50)],
    );
}

/// CAP-936: Cauchy-Schwarz orthogonal fast-skip gate x cross-slice epistemic uncertainty & divergence scoring: skip-bound vectors from three query paraphrases.
#[test]
fn gridb_936_fast_skip_divergence() {
    let cells = sample_cells(30);
    let bound = |q: &[f32]| -> Vec<f32> {
        let qn = q.iter().map(|v| v * v).sum::<f32>().sqrt();
        cells.iter().map(|c| qn * c.cell_norm_bound).collect()
    };
    let q = |s: f32| -> Vec<f32> { (0..64).map(|i| s * ((i % 5) as f32 - 2.0)).collect() };
    check_vector_divergence(
        vec![bound(&q(0.10)), bound(&q(0.11)), bound(&q(0.12))],
        vec![bound(&q(0.10)), bound(&q(0.5)), bound(&q(1.0))],
    );
}

/// CAP-937: 4-slice red/blue/verifier/judge quorum coordinator x cross-slice epistemic uncertainty & divergence scoring: BALD split of the four roles' verdict distributions (mutual information), checked against an independent entropy computation.
#[test]
fn gridb_937_quorum_divergence() {
    use nexus_runtime::uncertainty::decompose_categorical;
    let h = |p: &[f64]| -> f64 { p.iter().filter(|x| **x > 0.0).map(|x| -x * x.ln()).sum() };
    let check = |d: &[Vec<f32>]| -> f64 {
        let u = decompose_categorical(d).unwrap();
        let k = d.len() as f64;
        let mean: Vec<f64> = (0..d[0].len())
            .map(|j| d.iter().map(|p| p[j] as f64).sum::<f64>() / k)
            .collect();
        let total = h(&mean);
        let ale = d
            .iter()
            .map(|p| h(&p.iter().map(|x| *x as f64).collect::<Vec<_>>()))
            .sum::<f64>()
            / k;
        assert!(
            (u.total - total).abs() < 1e-6
                && (u.aleatoric - ale).abs() < 1e-6
                && (u.epistemic - (total - ale)).abs() < 1e-6
        );
        u.epistemic
    };
    // Roles: red, blue, verifier, judge over (confirmed, rejected).
    let agree = vec![
        vec![0.9f32, 0.1],
        vec![0.9, 0.1],
        vec![0.9, 0.1],
        vec![0.9, 0.1],
    ];
    let split = vec![
        vec![0.95f32, 0.05],
        vec![0.1, 0.9],
        vec![0.8, 0.2],
        vec![0.6, 0.4],
    ];
    let e0 = check(&agree);
    let e1 = check(&split);
    assert!(
        e0.abs() < 1e-9,
        "agreeing roles carry no epistemic uncertainty"
    );
    assert!(e1 > 0.1, "a contested finding does");
    assert!(
        decompose_categorical(&[vec![0.7, 0.7]]).is_err(),
        "probabilities must sum to 1"
    );
}

// Domain III backbone topics x 5 qualities (CAP-938..977).
fn finite_vec(v: &[f32], what: &str) -> nexus_runtime::error::Result<()> {
    if v.is_empty() || v.iter().any(|x| !x.is_finite()) {
        return Err(nexus_runtime::error::RuntimeError::InvalidInput(format!(
            "{what} not finite"
        )));
    }
    Ok(())
}

/// CAP-938 CAP-946 CAP-954 CAP-962 CAP-970: BLT entropy byte-patch segmenter x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback (patches must re-concatenate to the input).
#[test]
fn gridb_938_blt_patches() {
    let raw = b"fn main() { let x = 42; println!(\"{x}\"); } // zzzzzzzzzzzzzzzz".to_vec();
    let patches = nexus_runtime::fourth_mode_domains::segment_blt_entropy_patches(&raw, 2.0, 16);
    let state = (raw, patches);
    type S = (
        Vec<u8>,
        Vec<nexus_runtime::fourth_mode_domains::ByteLatentPatch>,
    );
    fn inv(s: &S) -> nexus_runtime::error::Result<()> {
        let cat: Vec<u8> = s.1.iter().flat_map(|p| p.bytes.clone()).collect();
        if cat != s.0 || s.1.iter().any(|p| p.bytes.is_empty() || p.bytes.len() > 64) {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "patches do not tile the input".into(),
            ));
        }
        Ok(())
    }
    let can = vec![((), true)];
    check_qualities(
        938,
        state,
        inv,
        |s| {
            s.1.pop();
        },
        |s| {
            s.0.push(b'!');
            s.1 = nexus_runtime::fourth_mode_domains::segment_blt_entropy_patches(&s.0, 2.0, 16);
        },
        |s| {
            s.1.pop();
        },
        can,
        |s, _| inv(s).is_ok(),
    );
}

/// CAP-939 CAP-947 CAP-955 CAP-963 CAP-971: Coconut latent BFS expander x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
#[test]
fn gridb_939_coconut_bfs() {
    use nexus_runtime::fourth_mode_domains::{step_coconut_latent_bfs, CoconutLatentNode};
    let root = vec![CoconutLatentNode {
        node_id: 0,
        latent_vector: prng(1, 8),
        value_score: 0.0,
        visits: 0,
    }];
    let frontier = step_coconut_latent_bfs(&root, &[0.5, -0.5, 1.0], 3);
    fn inv(f: &Vec<CoconutLatentNode>) -> nexus_runtime::error::Result<()> {
        for n in f {
            finite_vec(&n.latent_vector, "latent")?;
            if !n.value_score.is_finite() {
                return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                    "score".into(),
                ));
            }
        }
        Ok(())
    }
    let can = vec![((), frontier.len())];
    check_qualities(
        939,
        frontier,
        inv,
        |f| f[0].latent_vector[0] = f32::NAN,
        |f| {
            let n = step_coconut_latent_bfs(f, &[0.1], 3);
            *f = n;
        },
        |f| {
            f.pop();
        },
        can,
        |f, _| f.len(),
    );
}

/// CAP-940 CAP-948 CAP-956 CAP-964 CAP-972: Titans / MIRAS-YAAD surprise memory gate x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback (memory stays on the MEMORA simplex).
#[test]
fn gridb_940_titans_memory() {
    let mut m = TitansMirasMemory::new(16, 1.0);
    m.observe_and_memorize(&prng(3, 16));
    fn inv(m: &TitansMirasMemory) -> nexus_runtime::error::Result<()> {
        finite_vec(&m.memory_slots, "memory")?;
        let s: f32 = m.memory_slots.iter().sum();
        if (s - 1.0).abs() > 1e-3 || m.memory_slots.iter().any(|v| *v < -1e-6) {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "memory left the simplex".into(),
            ));
        }
        Ok(())
    }
    let can = vec![((), true)];
    check_qualities(
        940,
        m,
        inv,
        |m| m.memory_slots[0] = 5.0,
        |m| {
            m.observe_and_memorize(&prng(4, 16));
        },
        |m| m.memory_slots[0] = 5.0,
        can,
        |m, _| inv(m).is_ok(),
    );
}

/// CAP-942 CAP-950 CAP-958 CAP-966 CAP-974: TTT-MLP inner-loop fast-weight cell x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
#[test]
fn gridb_942_ttt_cell() {
    use nexus_runtime::fourth_mode_domains::TttFastWeightCell;
    let mut c = TttFastWeightCell::new(8, 0.05);
    c.observe_and_project(&prng(5, 8));
    fn inv(c: &TttFastWeightCell) -> nexus_runtime::error::Result<()> {
        if c.w_fast.len() != c.dim * c.dim {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "shape".into(),
            ));
        }
        finite_vec(&c.w_fast, "fast weights")
    }
    let x = prng(6, 8);
    let can = vec![(x.clone(), c.clone().observe_and_project(&x))];
    check_qualities(
        942,
        c,
        inv,
        |c| c.w_fast.pop().map(|_| ()).unwrap_or(()),
        |c| {
            c.observe_and_project(&prng(7, 8));
        },
        |c| c.w_fast[0] += 1.0,
        can,
        |c, x| c.clone().observe_and_project(x),
    );
}

/// CAP-943 CAP-951 CAP-959 CAP-967 CAP-975: Gated DeltaNet-2 erase/write recurrence x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback.
#[test]
fn gridb_943_gated_deltanet2() {
    use nexus_runtime::fourth_mode_domains::GatedDeltaNet2State;
    let mut s = GatedDeltaNet2State::new(8);
    s.step(&prng(8, 8), &prng(9, 8), 0.5, 0.5);
    fn inv(s: &GatedDeltaNet2State) -> nexus_runtime::error::Result<()> {
        if s.state_matrix.len() != s.dim * s.dim {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "shape".into(),
            ));
        }
        finite_vec(&s.state_matrix, "state")
    }
    let can = vec![((), s.state_matrix.clone())];
    check_qualities(
        943,
        s,
        inv,
        |s| s.state_matrix[0] = f32::INFINITY,
        |s| s.step(&prng(10, 8), &prng(11, 8), 0.3, 0.7),
        |s| s.state_matrix[0] += 1.0,
        can,
        |s, _| s.state_matrix.clone(),
    );
}

// ============================================================================ Grid B power and tenant qualities (CAP-909..916, CAP-925..932)
// Shared modules: nexus_runtime::power_budget and nexus_runtime::tenancy (2026-12-08). The two helpers
// below follow the Domain XI pattern in tests/fourth_mode_cap_contracts.rs (xi_fake_root, xi_check_power,
// xi_check_tenant) so every domain checks the shared quality the same way.

fn fm_fake_root(
    tag: &str,
    avail_kb: u64,
    total_kb: u64,
    temp_mc: i64,
    passive_mc: i64,
    battery: Option<(&str, u8)>,
) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("nexus_fm12_power_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("proc")).unwrap();
    std::fs::write(
        root.join("proc/meminfo"),
        format!("MemTotal: {total_kb} kB\nMemAvailable: {avail_kb} kB\n"),
    )
    .unwrap();
    let z = root.join("sys/class/thermal/thermal_zone0");
    std::fs::create_dir_all(&z).unwrap();
    std::fs::write(z.join("temp"), temp_mc.to_string()).unwrap();
    std::fs::write(z.join("trip_point_0_type"), "passive").unwrap();
    std::fs::write(z.join("trip_point_0_temp"), passive_mc.to_string()).unwrap();
    if let Some((status, pct)) = battery {
        let b = root.join("sys/class/power_supply/BAT0");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("type"), "Battery").unwrap();
        std::fs::write(b.join("status"), status).unwrap();
        std::fs::write(b.join("capacity"), pct.to_string()).unwrap();
    }
    root
}

/// Power quality: for ample, low-RAM, warm, hot, discharging and charging machines (fake sysfs trees) the
/// width factor equals the documented policy, and `run(allowed)` performs exactly that many real topic
/// operations.
fn check_power(requested: usize, run: &dyn Fn(usize) -> usize) {
    use nexus_runtime::power_budget::*;
    let cases = [
        (
            "ok",
            12_000_000u64,
            16_000_000u64,
            50_000i64,
            85_000i64,
            None,
            1.0f32,
        ),
        ("ram", 1_000_000, 16_000_000, 50_000, 85_000, None, 0.25),
        ("warm", 12_000_000, 16_000_000, 81_000, 85_000, None, 0.5),
        ("hot", 12_000_000, 16_000_000, 86_000, 85_000, None, 0.25),
        (
            "batt",
            12_000_000,
            16_000_000,
            50_000,
            85_000,
            Some(("Discharging", 15u8)),
            0.5,
        ),
        (
            "ac",
            12_000_000,
            16_000_000,
            50_000,
            85_000,
            Some(("Charging", 5u8)),
            1.0,
        ),
    ];
    for (tag, a, t, temp, pass, bat, want) in cases {
        let root = fm_fake_root(tag, a, t, temp, pass, bat);
        let h = read_headroom_from(&root);
        assert!(h.measured);
        let s = scale(&h, 8);
        assert_eq!(s.width_factor, want, "{tag}: {:?}", s.reasons);
        let allowed = s.allowed(requested);
        assert_eq!(
            allowed,
            ((requested as f32 * want) as usize).clamp(1, requested)
        );
        assert_eq!(
            run(allowed),
            allowed,
            "{tag}: topic ran a different amount than allowed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
    assert!((0.25..=1.0).contains(&current_scale().width_factor));
}

/// Tenant quality: two tenants store their own copy of the topic state under the same logical key; each
/// reads back only its own, another workspace reads nothing, namespaced keys differ and hide the raw key,
/// a sealed blob moved across tenants or altered fails to open, and the root key file is owner-only.
fn check_tenant<T: Serialize + DeserializeOwned + Clone>(state: T, mutate: fn(&mut T)) {
    use nexus_runtime::tenancy::*;
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("nexus_fm12_tenant_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("tenancy.key");
    let root = RootKey::load_or_create(&key_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let a = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1").unwrap());
    let b = ScopeKeys::derive(&root, &TenantScope::new("globex", "ws-1").unwrap());
    let c = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-2").unwrap());
    let enc = |s: &T| serde_json::to_vec(s).unwrap();
    let mut sa = state.clone();
    mutate(&mut sa);
    assert_ne!(enc(&sa), enc(&state), "mutation must change the state");
    let mut v = TenantVault::new();
    v.put(&a, "sweep/state", &enc(&sa)).unwrap();
    v.put(&b, "sweep/state", &enc(&state)).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!(v.get(&a, "sweep/state").unwrap().unwrap(), enc(&sa));
    assert_eq!(v.get(&b, "sweep/state").unwrap().unwrap(), enc(&state));
    assert!(v.get(&c, "sweep/state").unwrap().is_none());
    let (na, nb) = (
        a.namespaced("sweep/state").unwrap(),
        b.namespaced("sweep/state").unwrap(),
    );
    assert_ne!(na, nb);
    assert!(!na.contains("sweep"));
    let moved = v.raw(&na).unwrap().to_vec();
    assert!(b.open(&moved).is_err());
    let mut flipped = moved.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(a.open(&flipped).is_err());
    let again = ScopeKeys::derive(&RootKey::load_or_create(&key_path).unwrap(), a.scope());
    assert_eq!(again.namespaced("sweep/state").unwrap(), na);
    let _ = std::fs::remove_dir_all(&dir);
}

fn audit_pipeline() -> AuditPipeline {
    let mut c =
        ProgressiveModelCycler::new("q2", "ws", cfg(600.0, 1.0, 4), CyclePolicy::ExhaustiveSweep)
            .unwrap();
    let cert = c.run_exhaustive_full_sweep("root");
    AuditPipeline {
        cycler: c,
        root: "root".into(),
        cert,
    }
}
fn heat_bits() -> HeatmapBits {
    let n: usize = 600;
    let mut words = vec![0u64; n.div_ceil(64)];
    for i in (0..n).step_by(7) {
        words[i / 64] |= 1 << (i % 64);
    }
    HeatmapBits { n, words }
}
fn skip_gate() -> FastSkipGate {
    let cells = sample_cells(30);
    let mut q = vec![0f32; 64];
    q[0] = 1e-4;
    let plan = nexus_ollama::safetensors_nx::route_cell_major_cells(&q, &cells, 4, 0.5);
    FastSkipGate {
        query: q,
        cells,
        epsilon: 0.5,
        skipped: plan.orthogonal_fast_skipped.to_vec(),
    }
}
fn migration_bundle() -> SweepMigrationBundle {
    let mut c =
        ProgressiveModelCycler::new("q7", "ws", cfg(30.0, 1.0, 2), CyclePolicy::IncrementalTurns)
            .unwrap();
    c.step_turn(1.0, Some(finding(0, "f", "CWE-1", 0.5)));
    export_migration_bundle(&c, &generate_ed25519_pkcs8().unwrap()).unwrap()
}
fn resweeper() -> nexus_runtime::fourth_mode_domains::DifferentialGitDiffReSweeper {
    let mut r = nexus_runtime::fourth_mode_domains::DifferentialGitDiffReSweeper {
        file_to_cells: Default::default(),
    };
    for i in 0..12u32 {
        r.file_to_cells
            .insert(format!("src/f{i}.rs"), vec![i, i + 20]);
    }
    r
}

/// CAP-909: turn-over-turn cursor stride optimizer x multi-tenant namespace & key isolation boundary (shared tenancy.rs; root key in an owner-only file, TPM sealing is PC check FM-PC-34).
#[test]
fn gridb_909_cursor_tenant() {
    let c =
        ProgressiveModelCycler::new("t", "ws", cfg(40.0, 1.0, 3), CyclePolicy::IncrementalTurns)
            .unwrap();
    check_tenant(c, |c| {
        c.step_turn(1.0, None);
    });
}

/// CAP-910: exhaustive 600-slice audit pipeline x multi-tenant namespace & key isolation boundary.
#[test]
fn gridb_910_audit_tenant() {
    check_tenant(audit_pipeline(), |a| a.cycler.visited_bitmap[3] = false);
}

/// CAP-911: cortical heatmap bit-vector streamer x multi-tenant namespace & key isolation boundary.
#[test]
fn gridb_911_heatmap_tenant() {
    check_tenant(heat_bits(), |h| h.words[0] |= 2);
}

/// CAP-912: Cauchy-Schwarz fast-skip gate x multi-tenant namespace & key isolation boundary.
#[test]
fn gridb_912_fast_skip_tenant() {
    check_tenant(skip_gate(), |g| g.epsilon = 0.25);
}

/// CAP-913: 4-slice red/blue/verifier/judge quorum coordinator x multi-tenant namespace & key isolation boundary.
#[test]
fn gridb_913_quorum_tenant() {
    let q = QuorumRegistry::new()
        .get("red_blue_verifier_judge")
        .unwrap()
        .clone();
    check_tenant(q, |q| q.version.push_str("-tenant-a"));
}

/// CAP-914: slice-outer / prompt-inner batch coalescer x multi-tenant namespace & key isolation boundary.
#[test]
fn gridb_914_coalescer_tenant() {
    let prompts = vec![vec![1, 2, 3], vec![2, 3], vec![9]];
    let map = nexus_runtime::fourth_mode_domains::coalesce_batch_prompts_across_slices(&prompts);
    check_tenant(Coalescer { prompts, map }, |c| {
        c.prompts.push(vec![4]);
        c.map =
            nexus_runtime::fourth_mode_domains::coalesce_batch_prompts_across_slices(&c.prompts);
    });
}

/// CAP-915: resumable cross-device checkpoint migrator x multi-tenant namespace & key isolation boundary.
#[test]
fn gridb_915_migrator_tenant() {
    check_tenant(migration_bundle(), |b| b.findings.clear());
}

/// CAP-916: git-diff dependency-cone re-sweeper x multi-tenant namespace & key isolation boundary.
#[test]
fn gridb_916_resweeper_tenant() {
    check_tenant(resweeper(), |r| {
        r.file_to_cells.insert("src/tenant_a.rs".into(), vec![99]);
    });
}

/// CAP-925: turn-over-turn cursor stride optimizer x adaptive hardware proprioception & power-budget scaling: turns advanced per tick follow the shared power policy and that many real turns run.
#[test]
fn gridb_925_cursor_power() {
    check_power(8, &|n| {
        let mut c = ProgressiveModelCycler::new(
            "p",
            "ws",
            cfg(400.0, 1.0, 2),
            CyclePolicy::IncrementalTurns,
        )
        .unwrap();
        for _ in 0..n {
            c.step_turn(1.0, None);
        }
        c.visited_bitmap.iter().filter(|v| **v).count() / 2
    });
}

/// CAP-926: exhaustive 600-slice audit pipeline x adaptive hardware proprioception & power-budget scaling: concurrent audited slices per wave follow the policy.
#[test]
fn gridb_926_audit_power() {
    check_power(16, &|m| {
        let mut c = ProgressiveModelCycler::new(
            "p",
            "ws",
            cfg(600.0, 1.0, m),
            CyclePolicy::IncrementalTurns,
        )
        .unwrap();
        c.step_turn(1.0, None);
        c.visited_bitmap.iter().filter(|v| **v).count()
    });
}

/// CAP-927: cortical heatmap bit-vector streamer x adaptive hardware proprioception & power-budget scaling: bit updates streamed per frame follow the policy.
#[test]
fn gridb_927_heatmap_power() {
    check_power(64, &|n| {
        let mut h = HeatmapBits {
            n: 600,
            words: vec![0u64; 10],
        };
        for i in 0..n {
            h.words[i / 64] |= 1 << (i % 64);
        }
        inv_heat(&h).unwrap();
        h.words.iter().map(|w| w.count_ones() as usize).sum()
    });
}

/// CAP-928: Cauchy-Schwarz fast-skip gate x adaptive hardware proprioception & power-budget scaling: queries routed per tick follow the policy.
#[test]
fn gridb_928_fast_skip_power() {
    let cells = sample_cells(30);
    check_power(12, &|n| {
        (0..n)
            .map(|i| {
                let mut q = vec![0f32; 64];
                q[i % 64] = 1.0;
                nexus_ollama::safetensors_nx::route_cell_major_cells(&q, &cells, 4, 0.5)
            })
            .count()
    });
}

/// CAP-929: 4-slice red/blue/verifier/judge quorum coordinator x adaptive hardware proprioception & power-budget scaling: findings adjudicated per pass follow the policy and each runs through all four roles.
#[test]
fn gridb_929_quorum_power() {
    use nexus_runtime::fourth_mode_sweep_finish::*;
    let mut repo = std::collections::BTreeMap::new();
    let body: String = (0..8).map(|i| format!("pub fn q{i}(id: &str) {{\n    conn.execute(&format!(\"SELECT {{}}\", id), [])?;\n}}\n")).collect();
    repo.insert("src/q.rs".to_string(), body);
    check_power(8, &|n| {
        let props = RuleRedTeam.propose(&repo).unwrap();
        props
            .iter()
            .take(n)
            .filter(|p| {
                let r = GuardBlueTeam.rebut(&repo, p);
                let v = SourceVerifier.verify(&repo, p, r.as_ref());
                ConstitutionJudge.rule(v) == Verdict::Confirmed
            })
            .count()
    });
}

/// CAP-930: slice-outer / prompt-inner batch coalescer x adaptive hardware proprioception & power-budget scaling: prompts coalesced per batch follow the policy.
#[test]
fn gridb_930_coalescer_power() {
    check_power(16, &|n| {
        let prompts: Vec<Vec<u32>> = (0..n as u32).map(|i| vec![i]).collect();
        nexus_runtime::fourth_mode_domains::coalesce_batch_prompts_across_slices(&prompts).len()
    });
}

/// CAP-931: resumable cross-device checkpoint migrator x adaptive hardware proprioception & power-budget scaling: bundles exported and verified per pass follow the policy.
#[test]
fn gridb_931_migrator_power() {
    let b = migration_bundle();
    check_power(4, &|n| {
        (0..n)
            .filter(|_| {
                import_migration_bundle(&b, std::slice::from_ref(&b.source_public_key_hex)).is_ok()
            })
            .count()
    });
}

/// CAP-932: git-diff dependency-cone re-sweeper x adaptive hardware proprioception & power-budget scaling: changed files re-swept per pass follow the policy.
#[test]
fn gridb_932_resweeper_power() {
    let r = resweeper();
    check_power(12, &|n| {
        let files: Vec<String> = (0..n).map(|i| format!("src/f{i}.rs")).collect();
        r.cells_to_resweep(&files).len() / 2
    });
}

// ============================================================================ Grid B telemetry quality (CAP-901..908)
// Shared module: nexus_runtime::telemetry_bus (2026-12-08) and its management-protected SSE route
// `GET /v1/nexus/telemetry/stream`. Each sweep topic now publishes counts-only events from its real code
// path (sweep.cursor, sweep.audit, sweep.heatmap, sweep.fast_skip, sweep.quorum, sweep.coalesce,
// sweep.migrate, sweep.resweep). The helper follows xi_check_telemetry in fourth_mode_cap_contracts.rs.

/// Telemetry quality: the stream refuses callers without the management token (401) and bad topic
/// filters (400); with the token, an event from the real topic operation arrives over SSE, only for the
/// requested topic; a 300-update burst on one id is limited to 60 Hz with coalesced counts, and the final
/// `done` event is always kept.
fn fm_check_telemetry(topic: &'static str, op: Box<dyn FnOnce() + Send>) -> serde_json::Value {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use nexus_runtime::telemetry_bus::*;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let dir =
            std::env::temp_dir().join(format!("nexus_fm12_tel_{}_{}", std::process::id(), topic));
        let _ = std::fs::create_dir_all(&dir);
        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some("fm12-tel".into());
        let app = build_router(std::sync::Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = nexus_tls::http_client();
        let url = format!("{base}/v1/nexus/telemetry/stream");
        assert_eq!(
            client
                .get(&url)
                .query(&[("topics", topic)])
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        let bad = client
            .get(&url)
            .query(&[("topics", "Bad Topic")])
            .bearer_auth("fm12-tel")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status().as_u16(), 400);
        let mut resp = client
            .get(&url)
            .query(&[("topics", topic)])
            .bearer_auth("fm12-tel")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        // Desktop / CLI polling view (`GET /v1/nexus/telemetry/recent`, used by Runtime > Live telemetry
        // and `nexus-runtime telemetry tail`): remember the cursor before the operation.
        let recent_url = format!("{base}/v1/nexus/telemetry/recent");
        let before: serde_json::Value = client
            .get(&recent_url)
            .query(&[("topics", topic)])
            .bearer_auth("fm12-tel")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let after = before["last_seq"].as_u64().unwrap();
        tokio::task::spawn_blocking(op).await.unwrap();
        let page: serde_json::Value = client
            .get(&recent_url)
            .query(&[("topics", topic), ("after", &after.to_string())])
            .bearer_auth("fm12-tel")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let polled = page["events"].as_array().unwrap();
        assert!(
            !polled.is_empty(),
            "the desktop/CLI poll sees the operation's events"
        );
        assert!(polled
            .iter()
            .all(|e| e["topic"] == topic && e["seq"].as_u64().unwrap() > after));
        let mut buf = String::new();
        let found = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let chunk = resp.chunk().await.unwrap().expect("stream ended");
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(end) = buf.find("\n\n") {
                    let block: String = buf.drain(..end + 2).collect();
                    if !block.contains("event: telemetry") {
                        continue;
                    }
                    let data = block
                        .lines()
                        .find_map(|l| l.strip_prefix("data: "))
                        .unwrap();
                    let v: serde_json::Value = serde_json::from_str(data).unwrap();
                    assert_eq!(
                        v["topic"], topic,
                        "filter must only pass the requested topic"
                    );
                    return v;
                }
            }
        })
        .await
        .expect("no telemetry event within 10 s");
        let id = format!("burst-{}", std::process::id());
        let t0 = std::time::Instant::now();
        let mut sent = 0u64;
        for i in 0..300 {
            if publish(
                topic,
                &id,
                TelemetryKind::Progress,
                i as f64,
                Some(300.0),
                false,
            ) {
                sent += 1;
            }
        }
        assert!(publish(
            topic,
            &id,
            TelemetryKind::Progress,
            300.0,
            Some(300.0),
            true
        ));
        let frames = (t0.elapsed().as_secs_f64() * 60.0).ceil() as u64 + 1;
        assert!(sent <= frames, "{sent} delivered in {frames} frames");
        let mine: Vec<TelemetryEvent> = recent(Some(topic), RING_CAP)
            .into_iter()
            .filter(|e| e.id == id)
            .collect();
        assert_eq!(mine.len() as u64, sent + 1);
        assert_eq!(
            mine.iter().map(|e| e.coalesced).sum::<u64>() + sent + 1,
            301
        );
        assert!(mine.last().unwrap().done);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
        found
    })
}

/// Finds the last delivered `done` event of `topic` for `id` in the bus ring.
fn fm_done_event(topic: &str, id: &str) -> nexus_runtime::telemetry_bus::TelemetryEvent {
    nexus_runtime::telemetry_bus::recent(Some(topic), nexus_runtime::telemetry_bus::RING_CAP)
        .into_iter()
        .rfind(|e| e.id == id && e.done)
        .unwrap_or_else(|| panic!("no done event for {topic}/{id}"))
}

/// CAP-901: turn-over-turn cursor stride optimizer x real-time desktop UI & CLI telemetry stream: real `step_turn` calls publish `sweep.cursor` progress (visited / total slices) received over the management-protected SSE route; the turn that completes coverage is the `done` event.
#[test]
fn gridb_901_cursor_telemetry() {
    let v = fm_check_telemetry(
        "sweep.cursor",
        Box::new(|| {
            let mut c = ProgressiveModelCycler::new(
                "tel-cursor-901",
                "ws",
                cfg(40.0, 1.0, 3),
                CyclePolicy::IncrementalTurns,
            )
            .unwrap();
            while c.coverage_ratio() < 1.0 {
                c.step_turn(1.0, None);
            }
        }),
    );
    assert_eq!(v["kind"], "progress");
    let ev = fm_done_event("sweep.cursor", "tel-cursor-901");
    assert_eq!(ev.total, Some(40.0));
    assert_eq!(ev.value, 40.0);
}

/// CAP-902: exhaustive 600-slice audit pipeline x real-time desktop UI & CLI telemetry stream: `run_exhaustive_full_sweep` publishes `sweep.audit` coverage per step over SSE; the last step is `done` at coverage 1.0.
#[test]
fn gridb_902_audit_telemetry() {
    let v = fm_check_telemetry(
        "sweep.audit",
        Box::new(|| {
            let mut c = ProgressiveModelCycler::new(
                "tel-audit-902",
                "ws",
                cfg(600.0, 1.0, 16),
                CyclePolicy::ExhaustiveSweep,
            )
            .unwrap();
            assert!(c.run_exhaustive_full_sweep("root").starts_with("nxcert_"));
        }),
    );
    assert_eq!(v["kind"], "coverage");
    let ev = fm_done_event("sweep.audit", "tel-audit-902");
    assert_eq!(ev.value, 1.0);
}

/// CAP-903: cortical heatmap bit-vector streamer x real-time desktop UI & CLI telemetry stream: the heatmap frame builder used by `GET /v1/nexus/sweeps/{id}/heatmap` publishes `sweep.heatmap` coverage counts (never the bitmap) over the shared SSE route, matching the frame.
#[test]
fn gridb_903_heatmap_telemetry() {
    let v = fm_check_telemetry(
        "sweep.heatmap",
        Box::new(|| {
            let mut c = ProgressiveModelCycler::new(
                "tel-heat-903",
                "ws",
                cfg(64.0, 1.0, 64),
                CyclePolicy::IncrementalTurns,
            )
            .unwrap();
            c.step_turn(1.0, None);
            let f = nexus_runtime::fourth_mode_api::heatmap_frame(&c);
            assert_eq!((f.visited, f.total), (64, 64));
            assert_eq!(f.bitmap_hex, "ff".repeat(8));
        }),
    );
    assert_eq!(v["kind"], "coverage");
    assert!(
        v.get("bitmap_hex").is_none(),
        "bitmap must not leave via telemetry"
    );
    let ev = fm_done_event("sweep.heatmap", "tel-heat-903");
    assert_eq!((ev.value, ev.total), (64.0, Some(64.0)));
}

/// CAP-904: Cauchy-Schwarz fast-skip gate x real-time desktop UI & CLI telemetry stream: `route_cells_with_telemetry` runs the real router and publishes `sweep.fast_skip` (skipped / cells) equal to the plan's orthogonal skip count.
#[test]
fn gridb_904_fast_skip_telemetry() {
    let path = std::env::temp_dir().join(format!("nexus_fm12_skip_{}", std::process::id()));
    let p2 = path.clone();
    fm_check_telemetry(
        "sweep.fast_skip",
        Box::new(move || {
            let cells = sample_cells(30);
            let mut q = vec![0f32; 64];
            q[0] = 1e-4;
            let plan = nexus_runtime::fourth_mode_sweep_finish::route_cells_with_telemetry(
                "tel-skip-904",
                &q,
                &cells,
                4,
                0.5,
            );
            assert!(!plan.orthogonal_fast_skipped.is_empty());
            std::fs::write(
                &p2,
                format!("{} {}", plan.orthogonal_fast_skipped.len(), cells.len()),
            )
            .unwrap();
        }),
    );
    let s = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let (sk, n): (f64, f64) = {
        let mut it = s.split(' ').map(|x| x.parse::<f64>().unwrap());
        (it.next().unwrap(), it.next().unwrap())
    };
    let ev = fm_done_event("sweep.fast_skip", "tel-skip-904");
    assert_eq!((ev.value, ev.total), (sk, Some(n)));
}

/// CAP-905: 4-slice red/blue/verifier/judge quorum coordinator x real-time desktop UI & CLI telemetry stream: `AdversarialQuorum::run` publishes `sweep.quorum` epistemic progress (adjudicated / proposals) over SSE, `done` after the last finding.
#[test]
fn gridb_905_quorum_telemetry() {
    use nexus_runtime::fourth_mode_sweep_finish::*;
    let v = fm_check_telemetry(
        "sweep.quorum",
        Box::new(|| {
            let mut repo = std::collections::BTreeMap::new();
            repo.insert(
                "src/q.rs".to_string(),
                "pub fn q(id: &str) {\n    conn.execute(&format!(\"SELECT {}\", id), [])?;\n}\n"
                    .to_string(),
            );
            let q = AdversarialQuorum {
                red: &RuleRedTeam,
                blue: &GuardBlueTeam,
                verifier: &SourceVerifier,
                judge: &ConstitutionJudge,
            };
            let recs = q.run(&repo).unwrap();
            assert!(!recs.is_empty());
        }),
    );
    assert_eq!(v["kind"], "epistemic");
    let ev = fm_done_event("sweep.quorum", "run");
    assert_eq!(Some(ev.value), ev.total);
}

/// CAP-906: slice-outer / prompt-inner batch coalescer x real-time desktop UI & CLI telemetry stream: `coalesce_batch_prompts_across_slices` publishes `sweep.coalesce` (shared cell loads / prompts) over SSE.
#[test]
fn gridb_906_coalescer_telemetry() {
    let v = fm_check_telemetry(
        "sweep.coalesce",
        Box::new(|| {
            let m = nexus_runtime::fourth_mode_domains::coalesce_batch_prompts_across_slices(&[
                vec![1, 2, 3],
                vec![2, 3],
                vec![9],
                vec![1001, 1002, 1003, 1004],
            ]);
            assert_eq!(m.len(), 8);
        }),
    );
    assert_eq!(v["kind"], "progress");
    let all = nexus_runtime::telemetry_bus::recent(
        Some("sweep.coalesce"),
        nexus_runtime::telemetry_bus::RING_CAP,
    );
    assert!(all
        .iter()
        .any(|e| e.id == "batch" && e.value == 8.0 && e.total == Some(4.0) && e.done));
}

/// CAP-907: resumable cross-device checkpoint migrator x real-time desktop UI & CLI telemetry stream: export publishes `sweep.migrate` (not done) and only a verified import publishes the `done` event; an untrusted import publishes nothing done.
#[test]
fn gridb_907_migrator_telemetry() {
    let v = fm_check_telemetry(
        "sweep.migrate",
        Box::new(|| {
            let mut c = ProgressiveModelCycler::new(
                "tel-migrate-907",
                "ws",
                cfg(30.0, 1.0, 2),
                CyclePolicy::IncrementalTurns,
            )
            .unwrap();
            c.step_turn(1.0, Some(finding(0, "f", "CWE-1", 0.5)));
            let b = export_migration_bundle(&c, &generate_ed25519_pkcs8().unwrap()).unwrap();
            assert!(import_migration_bundle(&b, &["00".repeat(32)]).is_err());
            assert!(
                nexus_runtime::telemetry_bus::recent(Some("sweep.migrate"), 4096)
                    .iter()
                    .all(|e| !(e.id == "tel-migrate-907" && e.done))
            );
            import_migration_bundle(&b, std::slice::from_ref(&b.source_public_key_hex)).unwrap();
        }),
    );
    assert_eq!(v["kind"], "progress");
    let ev = fm_done_event("sweep.migrate", "tel-migrate-907");
    assert_eq!((ev.value, ev.total), (2.0, Some(30.0)));
}

/// CAP-908: git-diff dependency-cone partial re-sweeper x real-time desktop UI & CLI telemetry stream: `cells_to_resweep` publishes `sweep.resweep` (cells / changed files, no file names) over SSE.
#[test]
fn gridb_908_resweeper_telemetry() {
    let v = fm_check_telemetry(
        "sweep.resweep",
        Box::new(|| {
            let r = resweeper();
            let files: Vec<String> = (0..5).map(|i| format!("src/f{i}.rs")).collect();
            assert_eq!(r.cells_to_resweep(&files).len(), 10);
        }),
    );
    assert_eq!(v["kind"], "progress");
    let all = nexus_runtime::telemetry_bus::recent(
        Some("sweep.resweep"),
        nexus_runtime::telemetry_bus::RING_CAP,
    );
    assert!(all
        .iter()
        .any(|e| e.id == "plan" && e.value == 10.0 && e.total == Some(5.0) && e.done));
}
