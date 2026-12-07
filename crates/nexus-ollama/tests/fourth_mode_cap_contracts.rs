// =============================================================================
// File: crates/nexus-ollama/tests/fourth_mode_cap_contracts.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SA-11, NIST SSDF PW.8, OWASP ASVS L2 V5.1, CWE-20 / CWE-345
// Purpose: Fourth Model Mode verification pass FM-V (2026-12-07), part 1 of 2: contract
//          tests for the SafeTensors-NX / Cell-Major / .nxm v2 primitives in
//          `nexus_ollama::safetensors_nx`. Each test checks a property against an
//          INDEPENDENT reference (a dense f32 computation, a plain safetensors parse, a
//          hand-built tree), not against the code's own output, and names the CAP ids it
//          covers in its doc comment. `scripts/fourth_mode_cap_evidence.py` reads those
//          names to build docs/track2/fourth-mode-cap-evidence.json after an archived run.
// Scope:   unit scale (tiny models, kilobytes). A pass shows the primitive does what
//          its contract says; it does NOT show the encyclopedia's scale claims
//          (600B models, page-fault counts, timings). See docs/features/fourth-mode-verification.md.
// Inputs:  synthetic in-memory tensors only; no files, no network.
// Dependencies: the crate under test, nexus-ternary-kernels (reference dequantizer),
//               serde_json (independent header parse). No new crates.
// =============================================================================

use nexus_ollama::safetensors_nx::*;
use nexus_ternary_kernels::grouped::GroupedTernaryMatrix;
use std::collections::BTreeMap;

/// Deterministic pseudo-random values in [-1, 1) (xorshift; test data only, not crypto).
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

fn silu(x: f32) -> f32 {
    x / (1.0 + (-x).exp())
}

/// Parses a safetensors buffer the way the reference format describes it, independently of
/// the writer: 8-byte LE header length, JSON header, contiguous data section.
fn parse_safetensors(bytes: &[u8]) -> (usize, serde_json::Map<String, serde_json::Value>) {
    let n = u64::from_le_bytes(bytes[0..8].try_into().unwrap()) as usize;
    let header: serde_json::Value = serde_json::from_slice(&bytes[8..8 + n]).unwrap();
    (8 + n, header.as_object().unwrap().clone())
}

/// CAP-001 CAP-029: header padded to a 4096-byte page; EVERY real tensor's data starts on a
/// page; offsets are contiguous and cover the whole data section (no holes), so a standard
/// safetensors reader accepts the file; tensor bytes round-trip exactly.
#[test]
fn cap001_029_every_tensor_page_aligned_and_polyglot() {
    let entries: Vec<SafetensorsNxEntry> = [(3usize, "a"), (1000, "b"), (4096, "c"), (17, "d")]
        .iter()
        .enumerate()
        .map(|(i, (n, name))| SafetensorsNxEntry {
            name: format!("layers.{i}.{name}.weight"),
            dtype: "U8".into(),
            shape: vec![*n],
            data: (0..*n).map(|k| (k * 7 + i) as u8).collect(),
        })
        .collect();
    let bytes = write_safetensors_nx_page_aligned(&entries, &BTreeMap::new()).unwrap();
    assert!(is_safetensors_nx_page_aligned(&bytes).unwrap());
    let (data_start, header) = parse_safetensors(&bytes);
    assert_eq!(data_start % 4096, 0);
    let mut spans: Vec<(usize, usize, String)> = header
        .iter()
        .filter(|(k, _)| *k != "__metadata__")
        .map(|(k, v)| {
            let o = v["data_offsets"].as_array().unwrap();
            (
                o[0].as_u64().unwrap() as usize,
                o[1].as_u64().unwrap() as usize,
                k.clone(),
            )
        })
        .collect();
    spans.sort();
    // Contiguous, starts at 0, ends at the end of the file: what safetensors readers require.
    assert_eq!(spans[0].0, 0);
    for w in spans.windows(2) {
        assert_eq!(
            w[0].1, w[1].0,
            "hole or overlap between {} and {}",
            w[0].2, w[1].2
        );
    }
    assert_eq!(data_start + spans.last().unwrap().1, bytes.len());
    for e in &entries {
        let v = &header[&e.name];
        let o = v["data_offsets"].as_array().unwrap();
        let (s, t) = (
            o[0].as_u64().unwrap() as usize,
            o[1].as_u64().unwrap() as usize,
        );
        assert_eq!((data_start + s) % 4096, 0, "{} not page aligned", e.name);
        assert_eq!(&bytes[data_start + s..data_start + t], &e.data[..]);
    }
    // Padding tensors are U8 zeros under the reserved prefix.
    for (s, t, name) in &spans {
        if name.starts_with(SAFETENSORS_NX_PAD_PREFIX) {
            assert!(bytes[data_start + s..data_start + t]
                .iter()
                .all(|&b| b == 0));
            assert_eq!(header[name]["dtype"], "U8");
        }
    }
}

/// CAP-001: a user tensor may not pose as padding (reserved-name refusal).
#[test]
fn cap001_reserved_padding_prefix_refused() {
    let e = SafetensorsNxEntry {
        name: format!("{SAFETENSORS_NX_PAD_PREFIX}0__"),
        dtype: "U8".into(),
        shape: vec![1],
        data: vec![1],
    };
    assert!(write_safetensors_nx_page_aligned(&[e], &BTreeMap::new()).is_err());
}

/// Builds a small FFN whose weights are exactly representable in grouped ternary (every
/// group is `±a`, so Absmean scale = a and the ternary codes are exact). The compiled
/// Cell-Major output must then equal the dense f32 SwiGLU FFN.
fn exact_ternary_ffn(d_model: usize, d_ff: usize, seed: u64) -> (Vec<f32>, Vec<f32>, Vec<f32>) {
    let mk = |rows: usize, cols: usize, s: u64| -> Vec<f32> {
        let r = prng(s, rows * cols);
        let mut out = vec![0.0; rows * cols];
        for row in 0..rows {
            for g in 0..cols.div_ceil(64) {
                let a = 0.05 + 0.01 * ((row + g) % 5) as f32;
                for c in g * 64..((g + 1) * 64).min(cols) {
                    out[row * cols + c] = if r[row * cols + c] >= 0.0 { a } else { -a };
                }
            }
        }
        out
    };
    let gate = mk(d_ff, d_model, seed);
    let up = mk(d_ff, d_model, seed + 1);
    // down is [d_model, d_ff]; the compiler transposes it per neuron. Make each neuron's
    // column (a row of the transpose) exact per 64-group too.
    let down_t = mk(d_ff, d_model, seed + 2); // [d_ff, d_model]
    let mut down = vec![0.0; d_model * d_ff];
    for n in 0..d_ff {
        for m in 0..d_model {
            down[m * d_ff + n] = down_t[n * d_model + m];
        }
    }
    (gate, up, down)
}

fn dense_swiglu(
    x: &[f32],
    gate: &[f32],
    up: &[f32],
    down: &[f32],
    d_model: usize,
    d_ff: usize,
    neurons: &[usize],
) -> Vec<f32> {
    let mut out = vec![0.0f32; d_model];
    for &n in neurons {
        let g: f32 = (0..d_model).map(|c| gate[n * d_model + c] * x[c]).sum();
        let u: f32 = (0..d_model).map(|c| up[n * d_model + c] * x[c]).sum();
        let h = silu(g) * u;
        for (m, o) in out.iter_mut().enumerate() {
            *o += down[m * d_ff + n] * h;
        }
    }
    out
}

/// CAP-003: Dual-transposed Cell-Major SwiGLU equals the dense FFN over the
/// (Related, NOT verified by this test: CAP-002, CAP-009.)
/// active cells (exactly representable weights), and the active set selects neurons.
#[test]
fn cap002_003_009_cell_major_equals_dense_ffn() {
    let (d_model, d_ff, per_cell) = (128usize, 32usize, 8usize);
    let (gate, up, down) = exact_ternary_ffn(d_model, d_ff, 11);
    let cells =
        compile_ffn_to_cell_major(0, d_model, d_ff, per_cell, &gate, &up, &down, "lin", "MIT")
            .unwrap();
    assert_eq!(cells.len(), d_ff / per_cell);
    assert!(cells.iter().all(|c| c.super_weights.is_empty()));
    let x = prng(5, d_model);
    let all: Vec<usize> = (0..cells.len()).collect();
    let got = execute_cell_major_swiglu(&x, &cells, &all).unwrap();
    let want = dense_swiglu(
        &x,
        &gate,
        &up,
        &down,
        d_model,
        d_ff,
        &(0..d_ff).collect::<Vec<_>>(),
    );
    for (g, w) in got.iter().zip(&want) {
        assert!((g - w).abs() < 1e-4, "{g} vs {w}");
    }
    // Only cells 1 and 3 active: equals the dense FFN over their neurons only.
    let got13 = execute_cell_major_swiglu(&x, &cells, &[1, 3]).unwrap();
    let neurons: Vec<usize> = (per_cell..2 * per_cell)
        .chain(3 * per_cell..4 * per_cell)
        .collect();
    let want13 = dense_swiglu(&x, &gate, &up, &down, d_model, d_ff, &neurons);
    for (g, w) in got13.iter().zip(&want13) {
        assert!((g - w).abs() < 1e-4);
    }
}

/// CAP-181 CAP-164: Super-Weight COO lanes. With one large outlier in each projection the
/// executor must match the reference built from the cell's own stored representation
/// (dequantized ternary + residuals at the stored COO positions), and the outlier must be
/// preserved: the error against the dense f32 FFN is smaller than without the residuals.
#[test]
fn cap164_181_super_weight_outliers_preserved() {
    let (d_model, d_ff, per_cell) = (64usize, 8usize, 8usize);
    let mut gate = prng(1, d_ff * d_model)
        .iter()
        .map(|v| v * 0.05)
        .collect::<Vec<_>>();
    let mut up = prng(2, d_ff * d_model)
        .iter()
        .map(|v| v * 0.05)
        .collect::<Vec<_>>();
    let mut down = prng(3, d_model * d_ff)
        .iter()
        .map(|v| v * 0.05)
        .collect::<Vec<_>>();
    gate[5] = 4.0;
    up[70] = -3.0;
    down[9] = 5.0;
    let cells =
        compile_ffn_to_cell_major(0, d_model, d_ff, per_cell, &gate, &up, &down, "lin", "MIT")
            .unwrap();
    let cell = &cells[0];
    assert!(cell.super_weights.len() >= 3);
    for id in 0u8..3 {
        assert!(
            cell.super_weights.iter().any(|s| s.matrix_id == id),
            "matrix {id} outlier missing"
        );
    }
    // Reference from the stored representation.
    let deq = |packed: &[u8], scales: &[f32]| {
        GroupedTernaryMatrix {
            rows: per_cell,
            cols: d_model,
            group_size: 64,
            scales: scales.to_vec(),
            packed_bytes: packed.to_vec(),
        }
        .dequantize()
    };
    let mut g = deq(&cell.gate_packed, &cell.gate_scales);
    let mut u = deq(&cell.up_packed, &cell.up_scales);
    let mut dt = deq(&cell.down_transposed_packed, &cell.down_scales);
    let mut stripped = cell.clone();
    stripped.super_weights.clear();
    stripped.merkle_leaf_sha256 = stripped.compute_leaf_digest(); // digest does not cover COO
    for s in &cell.super_weights {
        let i = s.local_row as usize * d_model + s.col as usize;
        match s.matrix_id {
            0 => g[i] += s.residual_fp32,
            1 => u[i] += s.residual_fp32,
            _ => dt[i] += s.residual_fp32,
        }
    }
    let mut down_ref = vec![0.0; d_model * per_cell];
    for n in 0..per_cell {
        for m in 0..d_model {
            down_ref[m * per_cell + n] = dt[n * d_model + m];
        }
    }
    let x = prng(9, d_model);
    let all: Vec<usize> = (0..per_cell).collect();
    let want = dense_swiglu(&x, &g, &u, &down_ref, d_model, per_cell, &all);
    let got = execute_cell_major_swiglu(&x, &cells, &[0]).unwrap();
    for (a, b) in got.iter().zip(&want) {
        assert!((a - b).abs() < 1e-3, "{a} vs {b}");
    }
    // Outliers help: closer to the true dense FFN than the same cell without COO lanes.
    let truth = dense_swiglu(&x, &gate, &up, &down, d_model, d_ff, &all);
    let without = execute_cell_major_swiglu(&x, &[stripped], &[0]).unwrap();
    let err = |o: &[f32]| {
        o.iter()
            .zip(&truth)
            .map(|(a, b)| (a - b) * (a - b))
            .sum::<f32>()
    };
    assert!(err(&got) < err(&without), "COO lanes did not reduce error");
    // CAP-016 consistency: the fractional path at 1.0 now applies the same COO lanes.
    let frac = execute_matryoshka_fractional_cell(&x, cell, 1.0).unwrap();
    for (a, b) in frac.iter().zip(&got) {
        assert!((a - b).abs() < 1e-4, "matryoshka(1.0) {a} vs full {b}");
    }
}

/// CAP-016: Matryoshka prefix execution at fraction f equals the full cell restricted to the
/// first ceil(f * n) neurons (checked against the dense reference on exact weights).
#[test]
fn cap016_matryoshka_prefix_equals_dense_prefix() {
    let (d_model, d_ff) = (64usize, 8usize);
    let (gate, up, down) = exact_ternary_ffn(d_model, d_ff, 21);
    let cells =
        compile_ffn_to_cell_major(0, d_model, d_ff, d_ff, &gate, &up, &down, "lin", "MIT").unwrap();
    let x = prng(4, d_model);
    for (f, k) in [(0.25f32, 2usize), (0.5, 4), (0.75, 6), (1.0, 8)] {
        let got = execute_matryoshka_fractional_cell(&x, &cells[0], f).unwrap();
        let want = dense_swiglu(
            &x,
            &gate,
            &up,
            &down,
            d_model,
            d_ff,
            &(0..k).collect::<Vec<_>>(),
        );
        for (a, b) in got.iter().zip(&want) {
            assert!((a - b).abs() < 1e-4, "f={f}: {a} vs {b}");
        }
    }
}

/// No CAP id is fully verified here (see the related line): per-cell SHA-256 leaf digests detect a single flipped bit in any weight buffer,
/// (Related, NOT verified by this test: CAP-005.)
/// the executor refuses a tampered cell, and the Merkle root matches an independently built
/// binary tree (odd node duplicated, domain-separated node hash).
#[test]
fn cap005_cell_merkle_leaves_and_root() {
    use sha2::{Digest, Sha256};
    let (gate, up, down) = exact_ternary_ffn(64, 24, 31);
    let cells = compile_ffn_to_cell_major(2, 64, 24, 8, &gate, &up, &down, "lin", "MIT").unwrap();
    assert_eq!(cells.len(), 3);
    for field in 0..3 {
        let mut c = cells[1].clone();
        match field {
            0 => c.gate_packed[0] ^= 1,
            1 => c.up_scales[0] = f32::from_bits(c.up_scales[0].to_bits() ^ 1),
            _ => c.down_transposed_packed[3] ^= 0x10,
        }
        assert!(!c.verify_integrity());
        let mut bad = cells.clone();
        bad[1] = c;
        assert!(execute_cell_major_swiglu(&prng(1, 64), &bad, &[1]).is_err());
    }
    let node = |a: &[u8; 32], b: &[u8; 32]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"NEXUS_MERKLE_NODE_V2:");
        h.update(a);
        h.update(b);
        h.finalize().into()
    };
    let l: Vec<[u8; 32]> = cells.iter().map(|c| c.compute_leaf_digest()).collect();
    let want = node(&node(&l[0], &l[1]), &node(&l[2], &l[2]));
    assert_eq!(compute_cells_merkle_root(&cells), want);
}

/// CAP-027: full-cell Neural RAID rebuilds a cell whose gate, up, down AND scale buffers are
/// all destroyed, proves it against the leaf digest, and refuses when two cells are damaged.
#[test]
fn cap027_full_cell_neural_raid_recovery() {
    let (gate, up, down) = exact_ternary_ffn(64, 32, 41);
    let cells = compile_ffn_to_cell_major(0, 64, 32, 8, &gate, &up, &down, "lin", "MIT").unwrap();
    let parity = compute_full_neural_raid_parity(&cells);
    let mut damaged = cells.clone();
    let d = &mut damaged[2];
    d.gate_packed.iter_mut().for_each(|b| *b = 0xAA);
    d.up_packed.iter_mut().for_each(|b| *b = 0);
    d.down_transposed_packed.iter_mut().for_each(|b| *b = 0xFF);
    d.gate_scales.iter_mut().for_each(|s| *s = 9.0);
    d.down_scales.iter_mut().for_each(|s| *s = -1.0);
    assert!(!damaged[2].verify_integrity());
    let rebuilt = recover_cell_from_full_raid_parity(&damaged, 2, &parity).unwrap();
    assert_eq!(rebuilt, cells[2]);
    // Two damaged members: the rebuild cannot prove out and is refused.
    damaged[1].up_packed[0] ^= 0x5;
    assert!(recover_cell_from_full_raid_parity(&damaged, 2, &parity).is_err());
}

/// CAP-007: .nxm v2 eight-segment container: every segment starts on a 4096-byte
/// (Related, NOT verified by this test: CAP-028.)
/// page, round-trips byte-exact, the sealed global Merkle root verifies, and any changed
/// segment byte or encryption-mask bit is refused by the verified reader.
#[test]
fn cap007_028_nxm_v2_container_roundtrip_and_root() {
    let c = NxmV2Container {
        seg0_superblock_json: "{\"arch\":\"t\"}".into(),
        seg1_execution_dag_json: "[]".into(),
        seg2_tiled_weights: (0..10_000u32).map(|i| (i % 251) as u8).collect(),
        seg3_ssm_state_templates: vec![],
        seg4_spatial_engram_index: vec![7; 4096],
        seg5_verifier_grammar_contracts: b"root ::= x".to_vec(),
        seg6_multimodal_codecs: vec![1, 2, 3],
        seg7_cow_episodic_adapter_ring: vec![9; 5000],
        encrypted_segments_mask: 0,
        global_merkle_root: [0; 32],
    }
    .seal();
    assert!(c.verify_global_merkle_root());
    let bytes = c.to_page_aligned_bytes().unwrap();
    assert_eq!(&bytes[0..8], &NXM_V2_MAGIC);
    for i in 0..8 {
        let off = u64::from_le_bytes(bytes[48 + i * 16..56 + i * 16].try_into().unwrap());
        assert_eq!(off % 4096, 0, "segment {i}");
    }
    assert_eq!(
        NxmV2Container::from_page_aligned_bytes_verified(&bytes).unwrap(),
        c
    );
    // Flip one weight byte inside segment 2.
    let off2 = u64::from_le_bytes(bytes[48 + 32..56 + 32].try_into().unwrap()) as usize;
    let mut bad = bytes.clone();
    bad[off2 + 100] ^= 1;
    assert!(NxmV2Container::from_page_aligned_bytes(&bad).is_ok());
    assert!(NxmV2Container::from_page_aligned_bytes_verified(&bad).is_err());
    let mut bad_mask = bytes.clone();
    bad_mask[8] ^= 0b100;
    assert!(NxmV2Container::from_page_aligned_bytes_verified(&bad_mask).is_err());
    // Truncation and bad magic are refused.
    // (Cutting only the zero padding after the last segment is harmless; cut into its data.)
    let off7 = u64::from_le_bytes(bytes[48 + 7 * 16..56 + 7 * 16].try_into().unwrap()) as usize;
    assert!(NxmV2Container::from_page_aligned_bytes(&bytes[..off7 + 10]).is_err());
    let mut bad_magic = bytes;
    bad_magic[0] = b'X';
    assert!(NxmV2Container::from_page_aligned_bytes(&bad_magic).is_err());
}

/// CAP-102: ZBS sparse ternary codec round-trips every {-1,0,+1} vector exactly and uses
/// one occupancy bit per weight plus one sign bit per non-zero.
#[test]
fn cap102_zbs_sparse_ternary_roundtrip_and_size() {
    for (seed, n) in [(1u64, 1usize), (2, 63), (3, 64), (4, 65), (5, 1000)] {
        let w: Vec<i8> = prng(seed, n)
            .iter()
            .map(|v| {
                if *v > 0.33 {
                    1
                } else if *v < -0.33 {
                    -1
                } else {
                    0
                }
            })
            .collect();
        let b = pack_zbs_sparse_ternary(&w);
        assert_eq!(unpack_zbs_sparse_ternary(&b), w);
        let nnz = w.iter().filter(|&&x| x != 0).count();
        assert_eq!(b.occupancy_bitmasks.len(), n.div_ceil(64));
        assert_eq!(b.packed_sign_bits.len(), nnz.div_ceil(8));
    }
}

/// CAP-100: normalized FWHT equals the explicit Sylvester-Hadamard matrix product
/// (Related, NOT verified by this test: CAP-101.)
/// H x / sqrt(n), preserves the L2 norm, is its own inverse, and refuses non-powers of two.
#[test]
fn cap100_101_fwht_matches_hadamard_matrix() {
    for n in [1usize, 2, 8, 64] {
        let x = prng(n as u64, n);
        let mut y = x.clone();
        fwht_in_place_normalized(&mut y).unwrap();
        let h = |i: usize, j: usize| {
            if (i & j).count_ones().is_multiple_of(2) {
                1.0f32
            } else {
                -1.0
            }
        };
        for (i, yi) in y.iter().enumerate() {
            let want: f32 = (0..n).map(|j| h(i, j) * x[j]).sum::<f32>() / (n as f32).sqrt();
            assert!((yi - want).abs() < 1e-4);
        }
        let nx: f32 = x.iter().map(|v| v * v).sum();
        let ny: f32 = y.iter().map(|v| v * v).sum();
        assert!((nx - ny).abs() < 1e-3);
        fwht_in_place_normalized(&mut y).unwrap();
        for (a, b) in y.iter().zip(&x) {
            assert!((a - b).abs() < 1e-4);
        }
    }
    assert!(fwht_in_place_normalized(&mut [0.0; 6]).is_err());
    assert!(fwht_in_place_normalized(&mut []).is_err());
}

/// CAP-004 CAP-014 CAP-048: concept-centroid routing picks the cells whose centroid points
/// the same way as the query, ranks by dot product, and carving returns exactly those cells.
#[test]
fn cap004_014_048_routing_and_carving() {
    let d_model = 64usize;
    // Cell k has positive weights only in column k (so its centroid is basis vector e_k).
    let d_ff = 4 * 8;
    let mut gate = vec![0.0f32; d_ff * d_model];
    for n in 0..d_ff {
        gate[n * d_model + n / 8] = 1.0;
    }
    let up = gate.clone();
    let down = vec![0.01f32; d_model * d_ff];
    let cells =
        compile_ffn_to_cell_major(0, d_model, d_ff, 8, &gate, &up, &down, "lin", "MIT").unwrap();
    let mut q = vec![0.0f32; d_model];
    q[2] = 1.0;
    q[0] = 0.5;
    let plan = route_cell_major_cells(&q, &cells, 2, 0.01);
    assert_eq!(plan.active_cell_indices, vec![2, 0]);
    // Cells 1 and 3 are orthogonal to the query and are flagged for fast skip.
    assert_eq!(plan.orthogonal_fast_skipped, vec![1, 3]);
    assert!((plan.active_ratio - 0.5).abs() < 1e-6);
    let carved = carve_submodel_cells(&cells, &q, 1);
    assert_eq!(carved.len(), 1);
    assert_eq!(carved[0].cell_id, 2);
}

/// CAP-121 CAP-122 CAP-123 CAP-134 CAP-368: self-growing Cell Allocation Table. Mitosis adds
/// a child whose down projection is zero (output unchanged on day 0), size accounting grows,
/// rollback to generation 0 removes it, and unlearning by lineage removes exactly the cells
/// of that lineage.
#[test]
fn cap121_122_123_134_368_cat_growth_rollback_unlearn() {
    let (gate, up, down) = exact_ternary_ffn(64, 16, 51);
    let cells = compile_ffn_to_cell_major(0, 64, 16, 8, &gate, &up, &down, "base", "MIT").unwrap();
    let x = prng(6, 64);
    let mut cat = CellAllocationTable::new(cells.clone());
    let before = execute_cell_major_swiglu(&x, &cat.cells, &[0, 1]).unwrap();
    let s0 = cat.calculate_determined_model_size(1_000_000, 0, 64);
    let child = cat.trigger_expert_mitosis(0, 5.0, "session-7").unwrap() as usize;
    assert_eq!(cat.cells.len(), 3);
    let after = execute_cell_major_swiglu(&x, &cat.cells, &[0, 1, child]).unwrap();
    for (a, b) in before.iter().zip(&after) {
        assert!((a - b).abs() < 1e-6, "child changed output on day 0");
    }
    let s1 = cat.calculate_determined_model_size(1_000_000, 0, 64);
    assert!(s1.total_determined_parameters > s0.total_determined_parameters);
    assert_eq!(cat.surgical_unlearn_by_lineage("session-7"), 1);
    assert_eq!(cat.cells.len(), 2);
    cat.trigger_expert_mitosis(1, 5.0, "session-8").unwrap();
    assert_eq!(cat.rollback_to_generation(0), 1);
    assert_eq!(cat.cells, cells);
}

/// CAP-017 CAP-038: the three-tier waterfall keeps the most-activated cells in L1, the next
/// in L2 and the rest in L3, re-ranking as activation counts change.
#[test]
fn cap017_038_waterfall_tiers_follow_activation_rank() {
    let mut w = ThreeTierWaterfallCache::new(1, 2);
    for (cell, times) in [(10u32, 5), (11, 4), (12, 3), (13, 1)] {
        for _ in 0..times {
            w.record_activation_and_rebalance(cell);
        }
    }
    assert_eq!(w.cell_tiers[&10], WaterfallTier::VramL1PinnedPowerLaw);
    assert_eq!(w.cell_tiers[&11], WaterfallTier::DramL2WarmRing);
    assert_eq!(w.cell_tiers[&12], WaterfallTier::DramL2WarmRing);
    assert_eq!(w.cell_tiers[&13], WaterfallTier::NvmeL3ColdStream);
    for _ in 0..10 {
        w.record_activation_and_rebalance(13);
    }
    assert_eq!(w.cell_tiers[&13], WaterfallTier::VramL1PinnedPowerLaw);
    assert_eq!(w.cell_tiers[&10], WaterfallTier::DramL2WarmRing);
}

/// CAP-028: selective per-segment encryption at rest: only the chosen segments (SEG 4
/// engrams, SEG 7 adapters) are encrypted while SEG 0/1/2 stay byte-identical and readable;
/// any single 4096-byte page decrypts on its own to exactly that slice of the original
/// segment; the sealed root verifies over ciphertext through a disk round trip; a wrong key,
/// one flipped ciphertext bit, a swapped page, an edited header or a truncated envelope are
/// all refused; SEG 0/1 and double encryption are refused; two encryptions of the same data
/// differ (fresh salt, so the page-index nonce is never reused under one key).
#[test]
fn cap028_selective_segment_encryption_page_random_access() {
    use nexus_ollama::nxm_segment_crypto::*;
    let seg4: Vec<u8> = (0..3 * 4096 + 123u32)
        .map(|i| (i * 7 % 256) as u8)
        .collect();
    let seg7: Vec<u8> = (0..5000u32).map(|i| (i % 13) as u8).collect();
    let seg2: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let mut c = NxmV2Container {
        seg0_superblock_json: "{\"arch\":\"t\"}".into(),
        seg1_execution_dag_json: "[]".into(),
        seg2_tiled_weights: seg2.clone(),
        seg3_ssm_state_templates: vec![],
        seg4_spatial_engram_index: seg4.clone(),
        seg5_verifier_grammar_contracts: b"root ::= x".to_vec(),
        seg6_multimodal_codecs: vec![1, 2, 3],
        seg7_cow_episodic_adapter_ring: seg7.clone(),
        encrypted_segments_mask: 0,
        global_merkle_root: [0; 32],
    };
    let key = SegmentMasterKey::generate().unwrap();
    assert_eq!(format!("{key:?}"), "SegmentMasterKey(<redacted>)");
    assert!(
        c.encrypt_segments(&key, 0b0000_0001).is_err(),
        "SEG 0 must stay readable"
    );
    assert!(
        c.encrypt_segments(&key, 0b0000_0010).is_err(),
        "SEG 1 must stay readable"
    );
    c.encrypt_segments(&key, 0b1001_0000).unwrap();
    assert_eq!(c.encrypted_segments_mask, 0b1001_0000);
    assert!(
        c.encrypt_segments(&key, 0b0001_0000).is_err(),
        "double encryption"
    );
    // Base weights and readable segments untouched; encrypted segments hide the plaintext.
    assert_eq!(c.seg2_tiled_weights, seg2);
    assert_eq!(c.seg0_superblock_json, "{\"arch\":\"t\"}");
    for w in seg4.windows(64).step_by(509) {
        assert!(!c.seg4_spatial_engram_index.windows(64).any(|x| x == w));
    }
    assert_eq!(
        envelope_page_count(&c.seg4_spatial_engram_index).unwrap(),
        4
    );
    // Disk round trip with verified root (computed over ciphertext: no key needed).
    let bytes = c.to_page_aligned_bytes().unwrap();
    let back = NxmV2Container::from_page_aligned_bytes_verified(&bytes).unwrap();
    // Random access: each page alone equals that slice of the original.
    for p in [3u64, 0, 2, 1] {
        let s = p as usize * 4096;
        let e = (s + 4096).min(seg4.len());
        assert_eq!(back.decrypt_segment_page(&key, 4, p).unwrap(), &seg4[s..e]);
    }
    assert!(
        back.decrypt_segment_page(&key, 4, 4).is_err(),
        "page out of range"
    );
    assert_eq!(back.decrypt_segment(&key, 7).unwrap(), seg7);
    assert!(
        back.decrypt_segment(&key, 2).is_err(),
        "SEG 2 is not encrypted"
    );
    // Wrong key.
    let other = SegmentMasterKey::from_bytes(&[42u8; 32]).unwrap();
    assert!(back.decrypt_segment_page(&other, 4, 0).is_err());
    assert!(SegmentMasterKey::from_bytes(&[1u8; 31]).is_err());
    // Envelope bound to its segment index.
    assert!(decrypt_segment_page(&key, 5, &back.seg4_spatial_engram_index, 0).is_err());
    let env = back.seg4_spatial_engram_index.clone();
    let hdr = 8 + 32 + 16;
    // One flipped ciphertext bit in page 1 breaks only page 1.
    let mut t = env.clone();
    t[hdr + 4096 + 16 + 10] ^= 1;
    assert!(decrypt_segment_page(&key, 4, &t, 1).is_err());
    assert_eq!(decrypt_segment_page(&key, 4, &t, 0).unwrap(), &seg4[..4096]);
    // Swapping pages 0 and 1 is detected (AAD binds the page index).
    let mut sw = env.clone();
    let rec = 4096 + 16;
    let (p0, p1) = (
        env[hdr..hdr + rec].to_vec(),
        env[hdr + rec..hdr + 2 * rec].to_vec(),
    );
    sw[hdr..hdr + rec].copy_from_slice(&p1);
    sw[hdr + rec..hdr + 2 * rec].copy_from_slice(&p0);
    assert!(decrypt_segment_page(&key, 4, &sw, 0).is_err());
    assert!(decrypt_segment_page(&key, 4, &sw, 1).is_err());
    // Header edits and truncation are refused.
    let mut h = env.clone();
    h[8] ^= 1; // salt
    assert!(decrypt_segment_page(&key, 4, &h, 0).is_err());
    let mut l = env.clone();
    l[40] ^= 1; // plaintext length
    assert!(decrypt_segment_page(&key, 4, &l, 0).is_err());
    assert!(decrypt_segment_page(&key, 4, &env[..env.len() - 1], 0).is_err());
    // Fresh salt: the same plaintext never encrypts to the same envelope.
    let a = encrypt_segment(&key, 4, &seg4).unwrap();
    let b = encrypt_segment(&key, 4, &seg4).unwrap();
    assert_ne!(a, b);
    assert_eq!(decrypt_segment(&key, 4, &a).unwrap(), seg4);
    // Empty segment encrypts to a header-only envelope and decrypts back to empty.
    let z = encrypt_segment(&key, 3, &[]).unwrap();
    assert_eq!(z.len(), hdr);
    assert!(decrypt_segment(&key, 3, &z).unwrap().is_empty());
}
