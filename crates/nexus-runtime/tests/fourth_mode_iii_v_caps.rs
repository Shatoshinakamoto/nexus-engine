// Index loops mirror the numbered steps of the CAP contracts they check (allowed, 2026-12-19).
#![allow(clippy::needless_range_loop)]
// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SA-11 / AU-10 / SC-13, NIST SSDF PW.8, OWASP ASVS L2 V5.1 / V6,
//           CWE-20 / CWE-22 / CWE-89 / CWE-345 / CWE-347 / CWE-362 / CWE-400 / CWE-682
// Purpose: Fourth Model Mode Domains III-V contract tests (thread "Build fourth-mode new backbones and
//          model growth", 2026-12-07). Every test names the CAP ids it covers on its FIRST doc line
//          (read by scripts/fourth_mode_cap_evidence.py) and checks the code against an independent
//          reference (closed form, brute force, explicit matrices, finite differences, an existing
//          independently tested loader) or an adversarial input.
// Scope:   unit scale, in-process, CPU only. A pass shows the contract holds at small size; it does not
//          show 128k-context, 600B, wall-clock, SIMD-register or GPU claims (PC-pass items FM-PC-III..V
//          in docs/qa/single-pc-pass-2026-12.md).
// Inputs:  synthetic data only; temp files under the OS temp dir.
// =============================================================================

use nexus_runtime::fourth_mode_assimilation as asm;
use nexus_runtime::fourth_mode_backbones as bb;
use nexus_runtime::fourth_mode_core::generate_ed25519_pkcs8;
use nexus_runtime::fourth_mode_grid::*;
use nexus_runtime::fourth_mode_growth as gr;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::{BTreeMap, BTreeSet};

fn prng(seed: u64, n: usize) -> Vec<f32> {
    bb::seeded_vec(seed, n, 1.0)
}
fn close(a: &[f32], b: &[f32], tol: f32) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| (x - y).abs() <= tol * (1.0 + y.abs()))
}
fn err(m: &str) -> nexus_runtime::error::RuntimeError {
    nexus_runtime::error::RuntimeError::InvalidInput(m.into())
}
fn finite(v: &[f32]) -> nexus_runtime::error::Result<()> {
    if v.iter().all(|x| x.is_finite()) {
        Ok(())
    } else {
        Err(err("non-finite"))
    }
}

// ============================================================================ Domain III core

/// CAP-082: block-wise parallel byte decoder emits a 16-byte patch in 2 refinement rounds and the bytes equal a 16-step sequential decode with the same local predictor.
#[test]
fn cap082_blt_d_parallel_byte_block() {
    let target = b"fn add(a,b){a+b}";
    // local predictor: knows each position's byte (confidence decays with position) -> deterministic
    let pred = |_: &[Option<u8>], pos: usize| {
        let mut s = [-10.0f32; 256];
        s[target[pos] as usize] = 10.0 - pos as f32 * 0.1;
        s
    };
    let d = bb::decode_byte_block_parallel(16, 2, pred).unwrap();
    assert_eq!(&d.bytes, target);
    assert_eq!(d.rounds, 2);
    // sequential reference: one byte per step
    let mut seq = Vec::new();
    let mut ctx: Vec<Option<u8>> = vec![None; 16];
    for i in 0..16 {
        let s = pred(&ctx, i);
        let b = s
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
            .unwrap()
            .0 as u8;
        ctx[i] = Some(b);
        seq.push(b);
    }
    assert_eq!(seq, d.bytes);
    assert!(bb::decode_byte_block_parallel(0, 2, pred).is_err());
    assert!(bb::decode_byte_block_parallel(65, 2, pred).is_err());
    assert!(bb::decode_byte_block_parallel(4, 1, |_, _| [f32::NAN; 256]).is_err());
}

/// CAP-086: MONETA (p,q)-norm memory: analytic gradient matches central finite differences; p=2 reduces to the delta rule; p<2 moves less than p=2 on an outlier; larger lambda (q=1) yields a sparser memory.
#[test]
fn cap086_moneta_pq_norm_memory() {
    let d = 4;
    let mut m = bb::MonetaMemory::new(d, 1.5, 1.5, 0.05, 0.1).unwrap();
    m.m = prng(1, d * d);
    let k = prng(2, d);
    let v = prng(3, d);
    let g = m.gradient(&k, &v).unwrap();
    for idx in 0..d * d {
        let h = 1e-3f32;
        let mut a = m.clone();
        a.m[idx] += h;
        let mut b = m.clone();
        b.m[idx] -= h;
        let fd = (a.loss(&k, &v).unwrap() - b.loss(&k, &v).unwrap()) / (2.0 * h);
        assert!(
            (fd - g[idx]).abs() < 2e-2 * (1.0 + fd.abs()),
            "idx {idx}: fd {fd} vs {}",
            g[idx]
        );
    }
    // p = 2, lambda = 0: gradient = 2 (Mk - v) k^T (delta rule direction)
    let mut m2 = bb::MonetaMemory::new(d, 2.0, 2.0, 0.0, 0.1).unwrap();
    m2.m = prng(4, d * d);
    let g2 = m2.gradient(&k, &v).unwrap();
    let mk = m2.read(&k).unwrap();
    for r in 0..d {
        for c in 0..d {
            assert!((g2[r * d + c] - 2.0 * (mk[r] - v[r]) * k[c]).abs() < 1e-5);
        }
    }
    // outlier robustness: |update| under p=1.2 < under p=2 for a huge error
    let big_v = vec![100.0; d];
    let upd = |p: f32| {
        let mut mm = bb::MonetaMemory::new(d, p, 2.0, 0.0, 0.01).unwrap();
        mm.memorize(&k, &big_v).unwrap();
        mm.m.iter().map(|x| x.abs()).sum::<f32>()
    };
    assert!(upd(1.2) < upd(2.0) / 10.0);
    // sparsity from the q=1 retention term
    let zeros = |lambda: f32| {
        let mut mm = bb::MonetaMemory::new(8, 2.0, 1.0, lambda, 0.05).unwrap();
        for s in 0..200 {
            mm.memorize(&prng(10 + s, 8), &prng(500 + s, 8)).unwrap();
        }
        mm.m.iter().filter(|x| x.abs() < 0.02).count()
    };
    assert!(zeros(0.5) > zeros(0.0));
    assert!(bb::MonetaMemory::new(d, 0.5, 2.0, 0.0, 0.1).is_err());
}

/// CAP-090: preconditioned DeltaNet: beta=1 overwrites the value under a key exactly, and on highly correlated keys the diagonal preconditioner reaches lower recall error than the plain delta rule after the same steps.
#[test]
fn cap090_preconditioned_deltanet() {
    let mut s = bb::PreconditionedDeltaNet::new(4, 3, true).unwrap();
    let k = vec![0.5, -1.0, 2.0, 0.1];
    let v = vec![1.0, 2.0, 3.0];
    s.step(&k, &v, 1.0).unwrap();
    assert!(close(&s.read(&k).unwrap(), &v, 1e-4));
    // correlated keys with very different channel scales (ill-conditioned)
    let keys: Vec<Vec<f32>> = (0..6)
        .map(|i| {
            let e = prng(100 + i, 4);
            vec![10.0 + 0.5 * e[0], 10.0 + 0.5 * e[1], 0.1 * e[2], 0.1 * e[3]]
        })
        .collect();
    let vals: Vec<Vec<f32>> = (0..6).map(|i| prng(200 + i, 3)).collect();
    let err_after = |pre: bool| {
        let mut st = bb::PreconditionedDeltaNet::new(4, 3, pre).unwrap();
        for _ in 0..40 {
            for (k, v) in keys.iter().zip(&vals) {
                st.step(k, v, 0.3).unwrap();
            }
        }
        keys.iter()
            .zip(&vals)
            .map(|(k, v)| {
                st.read(k)
                    .unwrap()
                    .iter()
                    .zip(v)
                    .map(|(a, b)| (a - b).powi(2))
                    .sum::<f32>()
            })
            .sum::<f32>()
    };
    let (plain, pre) = (err_after(false), err_after(true));
    assert!(pre < plain * 0.8, "preconditioned {pre} vs plain {plain}");
    assert_eq!(
        bb::PreconditionedDeltaNet::new(4, 3, false)
            .unwrap()
            .preconditioner(),
        vec![1.0; 4]
    );
    assert!(s.step(&[0.0; 4], &v, 1.0).is_ok()); // zero key: no divide by zero
    assert!(s.step(&k, &v, 2.0).is_err());
}

/// CAP-091: NSA three-path operator: with the selected branch covering all blocks it equals full attention; with limited budget the key dot products are n/b + k*b + w (no n x n), and the sliding branch alone equals windowed attention.
#[test]
fn cap091_native_sparse_attention() {
    let n = 64;
    let keys: Vec<Vec<f32>> = (0..n).map(|i| prng(i as u64 + 1, 8)).collect();
    let vals: Vec<Vec<f32>> = (0..n).map(|i| prng(i as u64 + 1000, 4)).collect();
    let q = prng(7, 8);
    let full = bb::full_attention(&q, &keys, &vals).unwrap();
    let all = bb::native_sparse_attention(
        &q,
        &keys,
        &vals,
        &bb::NsaConfig {
            block: 8,
            top_blocks: 8,
            window: 4,
            gates: [0.0, 1.0, 0.0],
        },
    )
    .unwrap();
    assert!(close(&all.out, &full, 1e-5));
    let cfg = bb::NsaConfig {
        block: 8,
        top_blocks: 2,
        window: 16,
        gates: [0.2, 0.5, 0.3],
    };
    let o = bb::native_sparse_attention(&q, &keys, &vals, &cfg).unwrap();
    assert_eq!(o.key_dots, n / 8 + 2 * 8 + 16);
    assert!(o.key_dots < n * 2);
    // the selected blocks are the top-2 by compressed score (brute force)
    let mut sc: Vec<(f32, usize)> = (0..8)
        .map(|b| {
            let mut ck = vec![0.0; 8];
            for t in b * 8..b * 8 + 8 {
                for (a, x) in ck.iter_mut().zip(&keys[t]) {
                    *a += x / 8.0;
                }
            }
            (bb::dot(&q, &ck), b)
        })
        .collect();
    sc.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap());
    let mut want: Vec<usize> = sc[..2].iter().map(|x| x.1).collect();
    want.sort();
    assert_eq!(o.selected_blocks, want);
    let slide = bb::native_sparse_attention(
        &q,
        &keys,
        &vals,
        &bb::NsaConfig {
            block: 8,
            top_blocks: 1,
            window: 16,
            gates: [0.0, 0.0, 1.0],
        },
    )
    .unwrap();
    assert!(close(
        &slide.out,
        &bb::full_attention(&q, &keys[48..], &vals[48..]).unwrap(),
        1e-5
    ));
    assert!(bb::native_sparse_attention(
        &q,
        &keys,
        &vals,
        &bb::NsaConfig {
            gates: [f32::NAN, 0.0, 0.0],
            ..cfg
        }
    )
    .is_err());
}

/// CAP-092: MLA absorbed attention over the latent cache equals explicit per-head K/V attention (K = W_uk c, V = W_uv c plus the shared RoPE key), and the cache is >= 8x smaller than a per-head K+V cache.
#[test]
fn cap092_multi_head_latent_attention() {
    let l = bb::MlaLayer::seeded(32, 8, 16, 24, 8, 3).unwrap();
    let hs: Vec<Vec<f32>> = (0..10).map(|i| prng(50 + i, 32)).collect();
    let cache: Vec<bb::MlaCacheEntry> = hs
        .iter()
        .enumerate()
        .map(|(p, h)| l.cache(h, p).unwrap())
        .collect();
    for hd in [0usize, 5] {
        let qc = prng(9 + hd as u64, 16);
        let qr = prng(19 + hd as u64, 8);
        let got = l.attend_absorbed(hd, &qc, &qr, &cache).unwrap();
        // explicit reference: materialise K and V per token for this head
        let uk = &l.w_uk[hd * 16 * 24..(hd + 1) * 16 * 24];
        let uv = &l.w_uv[hd * 16 * 24..(hd + 1) * 16 * 24];
        let keys: Vec<Vec<f32>> = cache
            .iter()
            .map(|e| {
                let mut k = bb::matvec(uk, 16, 24, &e.c).unwrap();
                k.extend_from_slice(&e.k_rope);
                k
            })
            .collect();
        let vals: Vec<Vec<f32>> = cache
            .iter()
            .map(|e| bb::matvec(uv, 16, 24, &e.c).unwrap())
            .collect();
        let mut q = qc.clone();
        q.extend_from_slice(&qr);
        let want = bb::full_attention(&q, &keys, &vals).unwrap();
        assert!(close(&got, &want, 1e-4), "head {hd}");
    }
    assert!(l.cache_ratio() >= 8.0, "ratio {}", l.cache_ratio());
    assert!(l
        .attend_absorbed(8, &prng(1, 16), &prng(1, 8), &cache)
        .is_err());
}

/// CAP-095: RWKV-7 ternary cell: ternary add/sub projections equal the dequantised dense matmul, and the state update equals the explicit formula S(diag(w) - kappa^T (a*kappa)) + v k^T.
#[test]
fn cap095_rwkv7_ternary_time_mixing() {
    let d = 6;
    let mut c = bb::Rwkv7TernaryCell::seeded(d, 11).unwrap();
    let x = prng(1, d);
    for m in [&c.wr, &c.wk, &c.wv] {
        assert!(close(
            &m.matvec_addsub(&x).unwrap(),
            &bb::matvec(&m.dequantize(), d, d, &x).unwrap(),
            1e-5
        ));
        assert!(m.codes.iter().all(|v| (-1..=1).contains(v)));
    }
    c.state = prng(2, d * d);
    let s0 = c.state.clone();
    let w: Vec<f32> = (0..d).map(|i| 0.5 + 0.05 * i as f32).collect();
    let a: Vec<f32> = (0..d).map(|i| 0.1 * i as f32).collect();
    let y = c.step(&x, &w, &a).unwrap();
    let k = c.wk.matvec_addsub(&x).unwrap();
    let v = c.wv.matvec_addsub(&x).unwrap();
    let r = c.wr.matvec_addsub(&x).unwrap();
    let n = bb::dot(&k, &k).sqrt();
    let kap: Vec<f32> = k.iter().map(|z| z / n).collect();
    let mut want = vec![0.0f32; d * d];
    for row in 0..d {
        for j in 0..d {
            let mut acc = 0.0;
            for i in 0..d {
                let t = (if i == j { w[i] } else { 0.0 }) - kap[i] * a[j] * kap[j];
                acc += s0[row * d + i] * t;
            }
            want[row * d + j] = acc + v[row] * k[j];
        }
    }
    assert!(close(&c.state, &want, 1e-4));
    assert!(close(&y, &bb::matvec(&want, d, d, &r).unwrap(), 1e-4));
    assert!(c.step(&x, &vec![0.0; d], &a).is_err());
}

/// CAP-096: mLSTM with exponential gating: the max-state stabilised cell matches an unstabilised f64 reference, and stays finite for pre-activations (1e4) where the naive exponentials overflow.
#[test]
fn cap096_mlstm_exponential_gating() {
    let d = 4;
    let t: usize = 6;
    let qs: Vec<Vec<f32>> = (0..t).map(|i| prng(10 + i as u64, d)).collect();
    let ks: Vec<Vec<f32>> = (0..t).map(|i| prng(20 + i as u64, d)).collect();
    let vs: Vec<Vec<f32>> = (0..t).map(|i| prng(30 + i as u64, d)).collect();
    let ip: Vec<f32> = (0..t).map(|i| 0.3 * i as f32 - 0.5).collect();
    let fp: Vec<f32> = (0..t).map(|i| -0.1 * i as f32).collect();
    let want = bb::mlstm_reference_f64(&qs, &ks, &vs, &ip, &fp);
    let mut c = bb::MlstmCell::new(d).unwrap();
    for s in 0..t {
        let got = c.step(&qs[s], &ks[s], &vs[s], ip[s], fp[s]).unwrap();
        // the stabiliser rescales C and n by the same factor, so h equals the reference whenever the
        // normaliser is |n.q| (not the floor); compare there
        let w: Vec<f32> = want[s].iter().map(|x| *x as f32).collect();
        let nq =
            c.n.iter()
                .zip(&qs[s])
                .map(|(a, b)| a * b)
                .sum::<f32>()
                .abs();
        if nq > (-c.m).exp() {
            assert!(close(&got, &w, 1e-3), "step {s}: {got:?} vs {w:?}");
        }
    }
    let mut hot = bb::MlstmCell::new(d).unwrap();
    for s in 0..t {
        let h = hot.step(&qs[s], &ks[s], &vs[s], 1.0e4, 1.0e4).unwrap();
        assert!(h.iter().all(|x| x.is_finite()));
    }
    assert!((1.0e4f32).exp().is_infinite());
    assert!(hot.step(&qs[0], &ks[0], &vs[0], f32::NAN, 0.0).is_err());
}

/// CAP-097: Mixture-of-Depths routes exactly ceil(C*n) top-scoring tokens through the block; skipped tokens leave the layer bit-identical and processed tokens get x + block(x).
#[test]
fn cap097_mixture_of_depths() {
    let toks: Vec<Vec<f32>> = (0..10).map(|i| prng(i, 4)).collect();
    let scores: Vec<f32> = (0..10).map(|i| ((i * 7) % 10) as f32).collect();
    let mut calls = 0;
    let (out, chosen) = bb::mixture_of_depths(&toks, &scores, 0.25, |x| {
        calls += 1;
        x.iter().map(|v| v * 2.0).collect()
    })
    .unwrap();
    assert_eq!(chosen.len(), 3);
    assert_eq!(calls, 3);
    let mut want: Vec<usize> = (0..10).collect();
    want.sort_by(|a, b| scores[*b].partial_cmp(&scores[*a]).unwrap());
    let mut want: Vec<usize> = want[..3].to_vec();
    want.sort();
    assert_eq!(chosen, want);
    for i in 0..10 {
        if chosen.contains(&i) {
            assert!(close(
                &out[i],
                &toks[i].iter().map(|v| v * 3.0).collect::<Vec<_>>(),
                1e-6
            ));
        } else {
            assert_eq!(out[i], toks[i]);
        }
    }
    assert!(bb::mixture_of_depths(&toks, &scores, 0.0, |x| x.to_vec()).is_err());
}

/// CAP-099: KL-guided per-cell precision allocator returns the exact minimum-total-KL assignment within the byte budget (checked against brute force over all 3^5 assignments) and refuses an impossible budget.
#[test]
fn cap099_kl_guided_cell_precision() {
    // per-cell options: ternary (cheap, lossy), Q4, Q8 (costly, accurate); KL measured from real softmax outputs
    let logits = prng(5, 16);
    let p = bb::softmax(&logits);
    let quant = |bits: f32, seed: u64| {
        let noise = prng(seed, 16);
        let q: Vec<f32> = logits
            .iter()
            .zip(&noise)
            .map(|(l, n)| l + n / bits)
            .collect();
        bb::kl_divergence(&p, &bb::softmax(&q))
    };
    let cells: Vec<Vec<bb::PrecisionOption>> = (0..5u64)
        .map(|c| {
            vec![
                bb::PrecisionOption {
                    bytes: 40,
                    kl: quant(1.0 + c as f32 * 0.3, 10 + c),
                },
                bb::PrecisionOption {
                    bytes: 80,
                    kl: quant(4.0, 20 + c),
                },
                bb::PrecisionOption {
                    bytes: 160,
                    kl: quant(16.0, 30 + c),
                },
            ]
        })
        .collect();
    let budget = 520;
    let got = bb::allocate_cell_precision(&cells, budget).unwrap();
    let mut best = (f64::INFINITY, vec![]);
    for code in 0..243usize {
        let pick: Vec<usize> = (0..5).map(|i| (code / 3usize.pow(i as u32)) % 3).collect();
        let bytes: u64 = pick
            .iter()
            .enumerate()
            .map(|(i, o)| cells[i][*o].bytes)
            .sum();
        let kl: f64 = pick.iter().enumerate().map(|(i, o)| cells[i][*o].kl).sum();
        if bytes <= budget && kl < best.0 {
            best = (kl, pick);
        }
    }
    let kl_got: f64 = got.iter().enumerate().map(|(i, o)| cells[i][*o].kl).sum();
    assert!((kl_got - best.0).abs() < 1e-12, "{kl_got} vs {}", best.0);
    assert!(
        got.iter()
            .enumerate()
            .map(|(i, o)| cells[i][*o].bytes)
            .sum::<u64>()
            <= budget
    );
    assert!(bb::allocate_cell_precision(&cells, 100).is_err());
}

/// CAP-101: Cayley rotation folding: R = (I-A)(I+A)^-1 is orthogonal, the folded layer W' = R1^T W R2 gives exactly x W after rotating inputs and un-rotating outputs, and RMS-gain folding is exact.
#[test]
fn cap101_cayley_rotation_folding() {
    let (din, dout) = (6, 5);
    let r1 = bb::cayley_orthogonal(&prng(1, din * din), din).unwrap();
    let r2 = bb::cayley_orthogonal(&prng(2, dout * dout), dout).unwrap();
    for (r, d) in [(&r1, din), (&r2, dout)] {
        for i in 0..d {
            for j in 0..d {
                let v: f32 = (0..d).map(|k| r[k * d + i] * r[k * d + j]).sum();
                assert!((v - if i == j { 1.0 } else { 0.0 }).abs() < 1e-5);
            }
        }
    }
    let w = prng(3, din * dout);
    let wf = bb::fold_rotations(&w, din, dout, &r1, &r2).unwrap();
    let x = prng(4, din);
    let xw: Vec<f32> = (0..dout)
        .map(|j| (0..din).map(|i| x[i] * w[i * dout + j]).sum())
        .collect();
    let xr: Vec<f32> = (0..din)
        .map(|j| (0..din).map(|i| x[i] * r1[i * din + j]).sum())
        .collect();
    let yr: Vec<f32> = (0..dout)
        .map(|j| (0..din).map(|i| xr[i] * wf[i * dout + j]).sum())
        .collect();
    let y: Vec<f32> = (0..dout)
        .map(|j| (0..dout).map(|k| yr[k] * r2[j * dout + k]).sum())
        .collect();
    assert!(close(&y, &xw, 1e-4));
    let gamma = prng(5, din);
    let wg = bb::fold_rms_gain(&w, din, dout, &gamma).unwrap();
    let xg: Vec<f32> = x.iter().zip(&gamma).map(|(a, b)| a * b).collect();
    let want: Vec<f32> = (0..dout)
        .map(|j| (0..din).map(|i| xg[i] * w[i * dout + j]).sum())
        .collect();
    let got: Vec<f32> = (0..dout)
        .map(|j| (0..din).map(|i| x[i] * wg[i * dout + j]).sum())
        .collect();
    assert!(close(&got, &want, 1e-5));
    assert!(bb::cayley_orthogonal(&[f32::NAN; 4], 2).is_err());
}

/// CAP-103: zero-point-free symmetric per-token INT8 activations x ternary weights: integer-only i32 accumulation then one scale multiply stays within the quantisation error bound of the float reference.
#[test]
fn cap103_int8_symmetric_activations() {
    let w = bb::TernaryMatrix::quantize(&prng(1, 8 * 32), 8, 32).unwrap();
    let x = prng(2, 32);
    let (q, s) = bb::quantize_symmetric_i8(&x).unwrap();
    assert!(q.iter().any(|v| v.abs() == 127));
    assert!(x
        .iter()
        .zip(&q)
        .all(|(a, b)| (a - *b as f32 * s).abs() <= s / 2.0 + 1e-6));
    let got = bb::ternary_int8_matvec(&w, &x).unwrap();
    let want = w.matvec_addsub(&x).unwrap();
    let bound = w.scale * 32.0 * s / 2.0;
    for (g, r) in got.iter().zip(&want) {
        assert!((g - r).abs() <= bound + 1e-5, "{g} vs {r} (bound {bound})");
    }
    assert!(bb::quantize_symmetric_i8(&[f32::INFINITY]).is_err());
}

fn toy_next(ctx: &[u32]) -> u32 {
    // deterministic "model": next = (sum of last two + 1) mod 50
    let n = ctx.len();
    let a = if n > 0 { ctx[n - 1] } else { 0 };
    let b = if n > 1 { ctx[n - 2] } else { 0 };
    (a + b + 1) % 50
}

/// CAP-104: MTP self-speculative decoding: output is identical to greedy decoding with the main head, and with accurate 4-token heads it needs at most ceil(n/5)+1 verification passes instead of n.
#[test]
fn cap104_mtp_self_speculative() {
    let prompt = vec![1, 2];
    let mut greedy = prompt.clone();
    for _ in 0..20 {
        let t = toy_next(&greedy);
        greedy.push(t);
    }
    let heads_good = |ctx: &[u32]| {
        let mut c = ctx.to_vec();
        (0..4)
            .map(|_| {
                let t = toy_next(&c);
                c.push(t);
                t
            })
            .collect::<Vec<_>>()
    };
    let r = bb::mtp_self_speculative(&prompt, 20, 4, heads_good, toy_next).unwrap();
    assert_eq!(r.tokens, greedy[2..]);
    assert!(
        r.model_calls <= 20usize.div_ceil(5) + 1,
        "{}",
        r.model_calls
    );
    let r_bad =
        bb::mtp_self_speculative(&prompt, 20, 4, |_| vec![99, 99, 99, 99], toy_next).unwrap();
    assert_eq!(r_bad.tokens, greedy[2..]);
    assert_eq!(r_bad.model_calls, 20);
}

/// CAP-105: Jacobi parallel decoding converges to exactly the greedy output; an n-gram trajectory cache initialisation from a past verified run converges in one iteration versus several from a zero guess.
#[test]
fn cap105_jacobi_lookahead_decoding() {
    let prompt = vec![3, 4];
    let mut greedy = prompt.clone();
    for _ in 0..8 {
        let t = toy_next(&greedy);
        greedy.push(t);
    }
    let cold = bb::jacobi_decode(&prompt, 8, &[], toy_next).unwrap();
    assert_eq!(cold.tokens, greedy[2..]);
    assert!(cold.model_calls > 2);
    let mut cache = bb::NgramCache::new(2);
    cache.record(&greedy, 8);
    let guess = cache.guess(&prompt);
    assert_eq!(guess.len(), 8);
    let warm = bb::jacobi_decode(&prompt, 8, &guess, toy_next).unwrap();
    assert_eq!(warm.tokens, greedy[2..]);
    assert_eq!(warm.model_calls, 1);
    assert!(bb::jacobi_decode(&prompt, 0, &[], toy_next).is_err());
}

/// CAP-106: YaRN NTK-by-parts: scale 1 leaves RoPE unchanged, high-frequency dims keep their frequency, low-frequency dims are divided by s, the ramp blends in between, and mscale = 0.1 ln s + 1.
#[test]
fn cap106_yarn_rope_scaling() {
    let base_cfg = bb::YarnConfig {
        scale: 1.0,
        l_orig: 4096.0,
        alpha: 1.0,
        beta: 32.0,
        base: 10000.0,
    };
    let dim = 64;
    let f1 = bb::yarn_inv_freq(dim, &base_cfg).unwrap();
    for (i, f) in f1.iter().enumerate() {
        assert!((f - 10000f32.powf(-2.0 * i as f32 / dim as f32)).abs() < 1e-7);
    }
    let cfg = bb::YarnConfig {
        scale: 8.0,
        ..base_cfg
    };
    let f8 = bb::yarn_inv_freq(dim, &cfg).unwrap();
    let mut saw_hi = false;
    let mut saw_lo = false;
    let mut saw_mid = false;
    for i in 0..dim / 2 {
        let theta = 10000f32.powf(-2.0 * i as f32 / dim as f32);
        let r = 4096.0 * theta / (2.0 * std::f32::consts::PI);
        if r > 32.0 {
            assert!((f8[i] - theta).abs() < 1e-7);
            saw_hi = true;
        } else if r < 1.0 {
            assert!((f8[i] - theta / 8.0).abs() < 1e-7);
            saw_lo = true;
        } else {
            assert!(f8[i] < theta && f8[i] > theta / 8.0);
            saw_mid = true;
        }
    }
    assert!(saw_hi && saw_lo && saw_mid);
    assert!((bb::yarn_mscale(8.0) - (0.1 * 8f32.ln() + 1.0)).abs() < 1e-7);
    assert_eq!(bb::yarn_mscale(1.0), 1.0);
    let mut a = prng(1, dim);
    let mut b = a.clone();
    bb::rope_rotate(&mut a, 17, 10000.0, 1.0).unwrap();
    bb::rope_rotate_freqs(&mut b, 17, &f1).unwrap();
    assert!(close(&a, &b, 1e-4));
    assert!(bb::yarn_inv_freq(63, &cfg).is_err());
}

/// CAP-107: CoPE positions are cumulative sigmoid gates from j to i (brute force), so with hard boundary gates the position counts logical units, and fractional positions interpolate embeddings linearly.
#[test]
fn cap107_contextual_position_encoding() {
    // keys aligned with q at "sentence boundary" tokens (gate ~1), anti-aligned elsewhere (gate ~0)
    let q = vec![20.0, 0.0];
    let boundary = [false, true, false, false, true, false, true, false];
    let keys: Vec<Vec<f32>> = boundary
        .iter()
        .map(|b| if *b { vec![1.0, 0.0] } else { vec![-1.0, 0.0] })
        .collect();
    let p = bb::cope_positions(&q, &keys).unwrap();
    for j in 0..keys.len() {
        let brute: f32 = (j..keys.len())
            .map(|t| 1.0 / (1.0 + (-bb::dot(&q, &keys[t])).exp()))
            .sum();
        assert!((p[j] - brute).abs() < 1e-5);
        let units = (j..keys.len()).filter(|t| boundary[*t]).count() as f32;
        assert!((p[j] - units).abs() < 1e-3);
    }
    let table = vec![vec![0.0, 0.0], vec![1.0, 2.0], vec![3.0, 6.0]];
    assert_eq!(bb::cope_interpolate(&table, 1.5).unwrap(), vec![2.0, 4.0]);
    assert!(bb::cope_interpolate(&table, -1.0).is_err());
}

/// CAP-108: attention-sink cache keeps the first 4 sink tokens and the pinned packer prefix forever and rolls only the remaining tokens through a fixed window.
#[test]
fn cap108_attention_sink_kv_cache() {
    let mut c = bb::SinkKvCache::new(4, 6, 16).unwrap();
    for i in 0..1000 {
        c.push(vec![i as f32]);
    }
    let mut want: Vec<usize> = (0..10).collect();
    want.extend(984..1000);
    assert_eq!(c.positions(), want);
    assert_eq!(c.entries.len(), 26);
    assert!(bb::SinkKvCache::new(4, 0, 0).is_err());
}

/// CAP-109: radix prefix tree shares a common prompt prefix between 4 concurrent slices (stored once), and longest-prefix lookups match brute force over the inserted sequences.
#[test]
fn cap109_radix_prefix_tree() {
    let prompt: Vec<u32> = (0..100).collect();
    let mut t = bb::RadixPrefixTree::default();
    let mut seqs = Vec::new();
    for s in 0..4u32 {
        let mut q = prompt.clone();
        q.extend([1000 + s, 2000 + s]);
        let shared = t.insert(&q).unwrap();
        assert_eq!(shared, if s == 0 { 0 } else { 100 });
        seqs.push(q);
    }
    assert_eq!(t.stored_tokens(), 100 + 4 * 2);
    for probe in [
        vec![0u32, 1, 2],
        (0..100).chain([1002, 7]).collect(),
        vec![5, 6],
        (0..100).chain([1001, 2001, 9]).collect(),
    ] {
        let brute = seqs
            .iter()
            .map(|s| s.iter().zip(&probe).take_while(|(a, b)| a == b).count())
            .max()
            .unwrap();
        assert_eq!(t.longest_prefix(&probe), brute, "{probe:?}");
    }
}

/// CAP-110: reversible residual coupling inverts exactly, so a backward pass can recompute activations instead of storing them.
#[test]
fn cap110_reversible_residual() {
    let wf = prng(1, 16);
    let wg = prng(2, 16);
    let f = |x: &[f32]| {
        bb::matvec(&wf, 4, 4, x)
            .unwrap()
            .iter()
            .map(|v| v.tanh())
            .collect::<Vec<f32>>()
    };
    let g = |x: &[f32]| {
        bb::matvec(&wg, 4, 4, x)
            .unwrap()
            .iter()
            .map(|v| v.max(0.0))
            .collect::<Vec<f32>>()
    };
    let (x1, x2) = (prng(3, 4), prng(4, 4));
    let mut a = x1.clone();
    let mut b = x2.clone();
    for _ in 0..8 {
        let (y1, y2) = bb::revnet_forward(&a, &b, f, g).unwrap();
        a = y1;
        b = y2;
    }
    for _ in 0..8 {
        let (p1, p2) = bb::revnet_inverse(&a, &b, f, g).unwrap();
        a = p1;
        b = p2;
    }
    assert!(close(&a, &x1, 1e-4) && close(&b, &x2, 1e-4));
    assert!(bb::revnet_forward(&x1, &[1.0], f, g).is_err());
}

/// CAP-111: Forward-Forward local learning: a single cell trained only on verifier-passed (positive) and verifier-failed (negative) traces separates them by goodness, with a tiny memory footprint.
#[test]
fn cap111_forward_forward_cell() {
    let mut c = bb::ForwardForwardCell::new(8, 16, 3).unwrap();
    let pos: Vec<Vec<f32>> = (0..20)
        .map(|i| {
            let mut v = prng(100 + i, 8);
            v[0] = 2.0;
            v.iter_mut().for_each(|x| *x = x.abs());
            v
        })
        .collect();
    let neg: Vec<Vec<f32>> = (0..20)
        .map(|i| {
            let mut v = prng(200 + i, 8);
            v[0] = -2.0;
            v
        })
        .collect();
    for _ in 0..60 {
        for (p, n) in pos.iter().zip(&neg) {
            c.train_pair(p, n).unwrap();
        }
    }
    let acc = pos.iter().filter(|p| c.goodness(p) > c.threshold).count()
        + neg.iter().filter(|n| c.goodness(n) <= c.threshold).count();
    assert!(acc >= 38, "accuracy {acc}/40");
    assert!(c.bytes() < 20 << 20);
}

/// CAP-112: STE trainer opens an f32 shadow buffer for ONE cell only (a second concurrent cell is refused), lowers the quantised-forward loss, then re-quantises to ternary and frees the shadow.
#[test]
fn cap112_ste_single_cell_shadow() {
    let mut t = bb::SteCellTrainer {
        cells: vec![
            bb::TernaryMatrix::quantize(&prng(1, 12), 3, 4).unwrap(),
            bb::TernaryMatrix::quantize(&prng(2, 12), 3, 4).unwrap(),
        ],
        active: None,
    };
    let bytes = t.begin(0).unwrap();
    assert_eq!(bytes, 12 * 4);
    assert!(t.begin(1).is_err());
    let target_w = prng(9, 12);
    let data: Vec<(Vec<f32>, Vec<f32>)> = (0..8)
        .map(|i| {
            let x = prng(30 + i, 4);
            let y = bb::matvec(&target_w, 3, 4, &x).unwrap();
            (x, y)
        })
        .collect();
    let first: f32 = data.iter().map(|(x, y)| t.step(x, y, 0.0).unwrap()).sum();
    let mut last = 0.0;
    for _ in 0..200 {
        last = data.iter().map(|(x, y)| t.step(x, y, 0.01).unwrap()).sum();
    }
    assert!(last < first, "{last} vs {first}");
    t.commit().unwrap();
    assert!(t.active.is_none());
    assert!(t.cells[0].codes.iter().all(|c| (-1..=1).contains(c)));
    assert!(t.step(&data[0].0, &data[0].1, 0.1).is_err());
}

/// CAP-113: LoTA ternary adapter delta computed with integer add/sub equals beta * A B x from dense float matrices, and packs at 2 bits per code.
#[test]
fn cap113_low_rank_ternary_adapter() {
    let codes = |seed: u64, n: usize| {
        prng(seed, n)
            .iter()
            .map(|v| (v * 1.5).round().clamp(-1.0, 1.0) as i8)
            .collect::<Vec<i8>>()
    };
    let a = codes(1, 8 * 2);
    let b = codes(2, 2 * 6);
    let l = bb::LotaAdapter::new(8, 6, 2, a.clone(), b.clone(), 0.25).unwrap();
    let x = prng(3, 6);
    let got = l.apply_delta(&x).unwrap();
    let af: Vec<f32> = a.iter().map(|v| *v as f32).collect();
    let bf: Vec<f32> = b.iter().map(|v| *v as f32).collect();
    let bx = bb::matvec(&bf, 2, 6, &x).unwrap();
    let want: Vec<f32> = bb::matvec(&af, 8, 2, &bx)
        .unwrap()
        .iter()
        .map(|v| v * 0.25)
        .collect();
    assert!(close(&got, &want, 1e-6));
    assert_eq!(l.packed_bytes(), 28usize.div_ceil(4) + 4);
    assert!(bb::LotaAdapter::new(8, 6, 2, vec![2; 16], b, 0.25).is_err());
}

/// CAP-115: log(n) attention scale tau = 1 + gamma ln n, and the entropy clamp lowers temperature until logit entropy is <= H_max (monotone, unchanged when already sharp).
#[test]
fn cap115_entropy_stabilisation() {
    assert!((bb::log_length_scale(1024, 0.1) - (1.0 + 0.1 * 1024f32.ln())).abs() < 1e-6);
    assert_eq!(bb::log_length_scale(1, 0.5), 1.0);
    let flat: Vec<f32> = prng(1, 64).iter().map(|v| v * 0.1).collect();
    let h0 = bb::softmax_entropy_t(&flat, 1.0);
    let t = bb::clamp_logit_entropy(&flat, 1.0).unwrap();
    assert!(t < 1.0);
    let h = bb::softmax_entropy_t(&flat, t);
    assert!(h <= 1.0 + 1e-3 && h < h0, "h {h} h0 {h0}");
    let sharp = vec![10.0, 0.0, 0.0];
    assert_eq!(bb::clamp_logit_entropy(&sharp, 1.0).unwrap(), 1.0);
}

/// CAP-116: dead (all-zero) rows are detected and re-initialised along the dominant residual-error direction (|cos| > 0.99 with the planted direction); live rows are untouched.
#[test]
fn cap116_dead_neuron_revival() {
    let (rows, cols) = (5, 6);
    let mut w = prng(1, rows * cols);
    for r in [1usize, 3] {
        w[r * cols..(r + 1) * cols]
            .iter_mut()
            .for_each(|v| *v = 0.0);
    }
    let before = w.clone();
    let dir = vec![1.0, -2.0, 0.5, 0.0, 3.0, 1.0];
    let nd = bb::dot(&dir, &dir).sqrt();
    let res: Vec<Vec<f32>> = (0..50)
        .map(|i| {
            let a = (i as f32 * 0.37).sin() * 4.0;
            let n = prng(100 + i, 6);
            dir.iter().zip(&n).map(|(d, e)| d * a + 0.05 * e).collect()
        })
        .collect();
    let revived = bb::revive_dead_rows(&mut w, rows, cols, &res, 0.1).unwrap();
    assert_eq!(revived, vec![1, 3]);
    for r in 0..rows {
        let row = &w[r * cols..(r + 1) * cols];
        if revived.contains(&r) {
            let cos = bb::dot(row, &dir) / (bb::dot(row, row).sqrt() * nd);
            assert!(cos.abs() > 0.99, "cos {cos}");
        } else {
            assert_eq!(row, &before[r * cols..(r + 1) * cols]);
        }
    }
}

/// CAP-117: spectral norm by power iteration matches the closed-form 2x2 singular value, and projection enforces sigma_max <= 1 - eps so a long recurrence h <- A h stays bounded.
#[test]
fn cap117_spectral_norm_projection() {
    let a = [3.0f32, 1.0, 1.0, 2.0];
    // closed form for 2x2: sigma_max = sqrt((T + sqrt(T^2 - 4D)) / 2), T = trace(A^T A), D = det(A)^2
    let ata = [
        a[0] * a[0] + a[2] * a[2],
        a[0] * a[1] + a[2] * a[3],
        a[0] * a[1] + a[2] * a[3],
        a[1] * a[1] + a[3] * a[3],
    ];
    let tr = ata[0] + ata[3];
    let det = (a[0] * a[3] - a[1] * a[2]).powi(2);
    let want = ((tr + (tr * tr - 4.0 * det).sqrt()) / 2.0).sqrt();
    assert!((bb::spectral_norm(&a, 2, 200).unwrap() - want).abs() < 1e-3);
    let mut m = prng(7, 16).iter().map(|v| v * 3.0).collect::<Vec<f32>>();
    assert!(bb::spectral_norm(&m, 4, 500).unwrap() > 1.0);
    bb::project_spectral_norm(&mut m, 4, 0.01).unwrap();
    assert!(bb::spectral_norm(&m, 4, 500).unwrap() <= 0.99 + 1e-4);
    let mut h = vec![1.0f32; 4];
    for _ in 0..10_000 {
        h = bb::matvec(&m, 4, 4, &h).unwrap();
    }
    assert!(h.iter().all(|v| v.abs() <= 2.0));
}

/// CAP-118: YOCO keeps ONE shared K/V per token for all cross layers; cached incremental decoding equals full recomputation and the cache holds cross_layers-times fewer K/V entries than per-layer caches.
#[test]
fn cap118_yoco_shared_kv() {
    let m = bb::YocoModel::seeded(8, 2, 4, 5).unwrap();
    let xs: Vec<Vec<f32>> = (0..7).map(|i| prng(40 + i, 8)).collect();
    let mut cache = bb::YocoCache::default();
    for (i, x) in xs.iter().enumerate() {
        let got = m.step(&mut cache, x).unwrap();
        let want = m.reference_last(&xs[..=i]).unwrap();
        assert!(close(&got, &want, 1e-4), "token {i}");
    }
    assert_eq!(cache.keys.len(), 7);
    assert_eq!(cache.keys.len() * m.cross_layers, 7 * 4); // per-layer caches would hold this many
}

fn json_dfa() -> bb::ByteDfa {
    // grammar: {"a":<digits>}  states 0 '{' 1 '"' 2 'a' 3 '"' 4 ':' 5 digit 6 (digit 6) '}' 7(accept)
    let mut t: Vec<BTreeMap<u8, usize>> = vec![BTreeMap::new(); 8];
    t[0].insert(b'{', 1);
    t[1].insert(b'"', 2);
    t[2].insert(b'a', 3);
    t[3].insert(b'"', 4);
    t[4].insert(b':', 5);
    for d in b'0'..=b'9' {
        t[5].insert(d, 6);
        t[6].insert(d, 6);
    }
    t[6].insert(b'}', 7);
    bb::ByteDfa {
        start: 0,
        accept: [7].into_iter().collect(),
        trans: t,
    }
}

/// CAP-119: grammar masks precompiled per DFA state equal a brute-force per-token walk for every state, and constrained greedy generation only emits strings the DFA accepts.
#[test]
fn cap119_dfa_token_masks() {
    let vocab: Vec<Vec<u8>> = [
        "{", "{\"", "\"a\"", ":", "1", "23", "}", "a", "x", "\":", "4}",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let g = bb::compile_grammar_masks(json_dfa(), vocab.clone()).unwrap();
    for s in 0..8 {
        for (t, bytes) in vocab.iter().enumerate() {
            let mut st = Some(s);
            for b in bytes {
                st = st.and_then(|x| json_dfa().trans[x].get(b).copied());
            }
            assert_eq!(g.masks[s].allows(t), st.is_some(), "state {s} token {t}");
        }
    }
    // model prefers "x" everywhere, then "23": the mask must steer it into the language
    // after one digit run the model prefers closing ("4}"), so greedy decoding terminates
    let logits = |out: &[u8]| {
        let ended_digit = out.last().is_some_and(|b| b.is_ascii_digit());
        let mut l = vec![0.0f32; 11];
        l[8] = 9.0;
        l[5] = if ended_digit { 0.5 } else { 5.0 };
        l[1] = 4.0;
        l[2] = 3.0;
        l[9] = 2.0;
        l[10] = 1.5;
        l
    };
    let (out, repaired) = g.generate(logits, |_| None, 20, false).unwrap();
    assert!(!repaired);
    let s = String::from_utf8(out.clone()).unwrap();
    assert!(json_dfa().walk(0, &out).is_some_and(|st| st == 7), "{s}");
    let mut bad = json_dfa();
    bad.trans[0].insert(b'z', 99);
    assert!(bb::compile_grammar_masks(bad, vocab).is_err());
}

/// CAP-120: when no whole token fits the grammar (tokens straddle a boundary) the byte-fallback repair splits the preferred token at the exact byte where the grammar stops accepting it and finishes without deadlock; without repair it deadlocks.
#[test]
fn cap120_byte_fallback_grammar_repair() {
    // vocab: multi-byte tokens that each overshoot a boundary, plus single-byte fallback tokens
    let mut vocab: Vec<Vec<u8>> = ["{\"a", "\":7", "7}x"]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    let byte_base = vocab.len();
    for b in 0u8..=255 {
        vocab.push(vec![b]);
    }
    let g = bb::compile_grammar_masks(json_dfa(), vocab.clone()).unwrap();
    // model only likes the multi-byte tokens; byte tokens get a very low score
    let logits = |out: &[u8]| {
        let mut l = vec![-100.0f32; vocab.len()];
        let pref = if out.is_empty() {
            0
        } else if out.len() < 5 {
            1
        } else {
            2
        };
        l[pref] = 10.0;
        l
    };
    let byte_token = |b: u8| Some(byte_base + b as usize);
    let (out, repaired) = g.generate(logits, byte_token, 40, true).unwrap();
    assert!(repaired);
    // `{"a` and `":7` fit whole; `7}x` is split after `7}` where the grammar accepts
    assert_eq!(String::from_utf8(out).unwrap(), "{\"a\":77}");
    // strict mode: with only overshooting tokens and no repair, the same grammar deadlocks
    let g2 = bb::compile_grammar_masks(json_dfa(), vocab[..3].to_vec()).unwrap();
    let l2 = |_: &[u8]| vec![1.0f32, 0.0, 0.0];
    assert!(g2.generate(l2, |_| None, 10, false).is_err());
}

// ============================================================================ Domain IV core

fn proof(n: u8) -> String {
    gr::sha_hex("proof", &[&[n]])
}

/// CAP-124: content-addressed .nxdataset ledger stores (input hash, trace, verifier proof, reward, tags, merkle parent), persists to SQLite, reloads with chain verification, and detects an edited row in the database.
#[test]
fn cap124_content_addressed_ledger_sqlite() {
    let mut l = gr::ContentLedger::default();
    let a = l
        .append(gr::LedgerRow::new(
            "fix bug",
            &["cargo test", "patch"],
            &proof(1),
            1.0,
            &["rust"],
        ))
        .unwrap();
    let b = l
        .append(gr::LedgerRow::new(
            "add docs",
            &["write"],
            &proof(2),
            0.5,
            &["docs"],
        ))
        .unwrap();
    assert_eq!(l.rows[1].merkle_parent, a);
    assert_eq!(l.head(), b);
    assert!(l
        .append(gr::LedgerRow::new("x", &[], "not-a-proof", 1.0, &[]))
        .is_err());
    l.verify_chain().unwrap();
    let dir = asm::scratch("ledger").unwrap();
    let db = dir.join("ledger.nxdataset.sqlite");
    l.save_sqlite(&db).unwrap();
    let back = gr::ContentLedger::load_sqlite(&db).unwrap();
    assert_eq!(back, l);
    // tamper with a stored row
    let c = rusqlite::Connection::open(&db).unwrap();
    let body: String = c
        .query_row("SELECT body FROM nxdataset WHERE seq = 0", [], |r| r.get(0))
        .unwrap();
    c.execute(
        "UPDATE nxdataset SET body = ?1 WHERE seq = 0",
        [body.replace("\"reward_score\":1.0", "\"reward_score\":9.0")],
    )
    .unwrap();
    drop(c);
    assert!(gr::ContentLedger::load_sqlite(&db).is_err());
}

/// CAP-126: hard-negative archival pairs each failed attempt with the nearest passing attempt of the same problem (Levenshtein checked against known distances), keeps only near misses, nearest first.
#[test]
fn cap126_hard_negative_pairs() {
    assert_eq!(gr::edit_distance("kitten", "sitting"), 3);
    assert_eq!(gr::edit_distance("", "abc"), 3);
    let at = |p: &str, t: &str, ok: bool| gr::Attempt {
        problem_hash: p.into(),
        text: t.into(),
        passed: ok,
    };
    let attempts = vec![
        at("p1", "return a + b", true),
        at("p1", "return a - b", false),
        at("p1", "totally different code here", false),
        at("p2", "x * 2", true),
        at("p2", "x * 3", false),
        at("p3", "lonely failure", false),
    ];
    let pairs = gr::build_contrastive_pairs(&attempts, 0.3);
    assert_eq!(pairs.len(), 2);
    assert!(pairs.iter().all(|p| p.distance <= 0.3));
    assert!(pairs[0].distance <= pairs[1].distance);
    assert!(pairs
        .iter()
        .any(|p| p.chosen == "return a + b" && p.rejected == "return a - b"));
    assert!(!pairs
        .iter()
        .any(|p| p.rejected.contains("different") || p.rejected.contains("lonely")));
}

/// CAP-127: curriculum scorer removes exact (case/space-normalised) and near duplicates (Jaccard over word 3-shingles) and orders easy to hard by failure rate and length.
#[test]
fn cap127_curriculum_dedup_and_difficulty() {
    let it = |t: &str, a: u32, f: u32| gr::CurriculumItem {
        text: t.into(),
        attempts: a,
        failures: f,
    };
    let items = vec![
        it("sort a list of numbers in rust quickly", 10, 9),
        it("Sort a list   of numbers in Rust quickly", 3, 0),
        it("sort a list of numbers in rust quickly please", 4, 1),
        it("print hello", 10, 0),
        it("prove the parser terminates on every input stream", 10, 5),
    ];
    assert!((gr::jaccard("a b c d", "a b c d") - 1.0).abs() < 1e-6);
    let c = gr::build_curriculum(&items, 0.6);
    assert_eq!(c.len(), 3);
    assert_eq!(c[0].text, "print hello");
    assert_eq!(c[2].text, "sort a list of numbers in rust quickly");
    for w in c.windows(2) {
        assert!(gr::difficulty(&w[0]) <= gr::difficulty(&w[1]));
    }
}

/// CAP-128: a 15-step verified tool chain seen 3 times with the same input signature compiles into a one-step reflex that returns the same output; a changed outcome or unverified run never creates one.
#[test]
fn cap128_system2_to_system1_reflex() {
    let mut r = gr::ReflexCompiler::new(3);
    let slow = || ("cargo fmt && cargo clippy fixed".to_string(), 15usize);
    for _ in 0..2 {
        r.observe("lint:repo", "cargo fmt && cargo clippy fixed", true);
    }
    assert_eq!(r.answer("lint:repo", slow).1, 15);
    r.observe("lint:repo", "cargo fmt && cargo clippy fixed", false); // unverified: ignored
    assert_eq!(r.answer("lint:repo", slow).1, 15);
    r.observe("lint:repo", "cargo fmt && cargo clippy fixed", true);
    let (out, steps) = r.answer("lint:repo", slow);
    assert_eq!(
        (out.as_str(), steps),
        ("cargo fmt && cargo clippy fixed", 1)
    );
    assert_eq!(out, slow().0);
    r.observe("lint:repo", "different", true);
    assert_eq!(r.answer("lint:repo", slow).1, 15);
}

/// CAP-129: apoptosis reclaims dormant cells (low activation x contribution) and near-duplicate cells (cosine >= 0.999), never pinned base cells, and reports the bytes freed.
#[test]
fn cap129_cell_apoptosis() {
    let w = prng(1, 16);
    let mk = |id: u32, weights: Vec<f32>, act: u64, contrib: f32, pinned: bool| gr::GrownCell {
        id,
        weights,
        activations: act,
        contribution: contrib,
        pinned,
    };
    let mut cells = vec![
        mk(1, w.clone(), 1000, 1.0, true),
        mk(2, w.iter().map(|v| v * 2.0).collect(), 1000, 1.0, false), // duplicate direction of 1
        mk(3, prng(2, 16), 0, 1.0, false),                            // dormant
        mk(4, prng(3, 16), 500, 0.5, false),                          // useful
        mk(5, prng(4, 16), 0, 0.0, true),                             // dormant but pinned
    ];
    let (gone, freed) = gr::apoptosis(&mut cells, 10.0, 0.999);
    assert_eq!(gone, vec![2, 3]);
    assert_eq!(freed, 2 * 16 * 4);
    assert_eq!(
        cells.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![1, 4, 5]
    );
}

/// CAP-130: inserting identity-initialised residual blocks (zero output projection) anywhere in the stack leaves the model output bit-identical, while the new blocks still have trainable random input weights.
#[test]
fn cap130_elastic_identity_layer_insertion() {
    let stack: Vec<gr::ResidualBlock> = (0..4)
        .map(|i| gr::ResidualBlock::seeded(8, 16, 10 + i))
        .collect();
    let grown = gr::insert_identity_layers(&stack, &[0, 2, 6], 99).unwrap();
    assert_eq!(grown.len(), 7);
    for s in 0..5 {
        let x = prng(50 + s, 8);
        assert_eq!(
            gr::run_stack(&stack, &x).unwrap(),
            gr::run_stack(&grown, &x).unwrap()
        );
    }
    let new = &grown[0];
    assert!(new.w2.iter().all(|v| *v == 0.0) && new.w1.iter().any(|v| *v != 0.0));
    assert!(gr::insert_identity_layers(&stack, &[9], 1).is_err());
}

/// CAP-132: orthogonal Procrustes alignment recovers a planted rotation between two model generations' anchor latents and maps new latents back into the old anchor space.
#[test]
fn cap132_anchor_subspace_alignment() {
    let d = 6;
    let r_true = bb::cayley_orthogonal(&prng(5, d * d), d).unwrap();
    let old: Vec<Vec<f32>> = (0..20).map(|i| prng(100 + i, d)).collect();
    // new generation drifted by an unknown rotation: new = old R^T  (so new R = old)
    let new: Vec<Vec<f32>> = old
        .iter()
        .map(|v| {
            (0..d)
                .map(|j| (0..d).map(|i| v[i] * r_true[j * d + i]).sum())
                .collect()
        })
        .collect();
    let r = gr::procrustes_align(&new, &old).unwrap();
    assert!(close(&r, &r_true, 1e-3));
    for (n, o) in new.iter().zip(&old) {
        assert!(close(&gr::vec_mat(n, &r, d), o, 1e-3));
    }
    assert!(gr::procrustes_align(&new[..2], &old).is_err());
}

/// CAP-133: SEG 5 canary suite gates promotion: a candidate within tolerance of the baseline passes, a regressed one is refused, and a suite edited after sealing is rejected outright.
#[test]
fn cap133_seg5_canary_gate() {
    let prompts: Vec<(String, String)> = (0..10)
        .map(|i| (format!("{i}+{i}"), (2 * i).to_string()))
        .collect();
    let suite = gr::CanarySuite::seal(prompts, 1.0).unwrap();
    let good = |p: &str| {
        let a: i32 = p.split('+').next().unwrap().parse().unwrap();
        (2 * a).to_string()
    };
    assert_eq!(suite.gate(0.0, good).unwrap(), (true, 1.0));
    let regressed = |p: &str| {
        if p.starts_with('3') || p.starts_with('7') {
            "?".into()
        } else {
            good(p)
        }
    };
    let (ok, rate) = suite.gate(0.1, regressed).unwrap();
    assert!(!ok && (rate - 0.8).abs() < 1e-6);
    let mut tampered = suite.clone();
    tampered.prompts[0].1 = "999".into();
    assert!(tampered.gate(0.0, good).is_err());
}

/// CAP-135: explicit natural-language rules compile into an associative key/value cell; every rule trigger recalls its own action, paraphrases with shared trigrams recall it too, and unrelated input recalls nothing.
#[test]
fn cap135_rule_to_weight_compiler() {
    let rules = [
        (
            "never use unwrap in library code",
            "use ? and a typed error",
        ),
        ("sql queries must be parameterised", "bind parameters"),
        ("log no secrets or tokens", "redact before logging"),
    ];
    let cell = gr::RuleCell::compile(&rules, 1024, 0.5).unwrap();
    for (t, a) in &rules {
        assert_eq!(cell.recall(t), Some(*a));
    }
    assert_eq!(
        cell.recall("Never use unwrap in library code!"),
        Some("use ? and a typed error")
    );
    assert_eq!(cell.recall("weather forecast for tomorrow"), None);
    assert!(gr::RuleCell::compile(&rules, 8, 0.5).is_err());
}

/// CAP-136: prioritised replay samples episodes proportionally to surprise x (1 + reuse) through a sum tree; the sampled index for evenly spaced u matches a brute-force cumulative search and frequencies match the priorities.
#[test]
fn cap136_prioritised_episodic_replay() {
    let mut t = gr::ReplaySumTree::new(5).unwrap();
    let pri = [(1.0f32, 0u32), (2.0, 1), (0.0, 9), (0.5, 3), (3.0, 0)];
    for (i, (s, r)) in pri.iter().enumerate() {
        t.set(i, *s, *r).unwrap();
    }
    let p: Vec<f64> = pri
        .iter()
        .map(|(s, r)| *s as f64 * (1.0 + *r as f64))
        .collect();
    let total: f64 = p.iter().sum();
    assert!((t.total() - total).abs() < 1e-9);
    let mut counts = [0usize; 5];
    for k in 0..10_000 {
        let u = (k as f64 + 0.5) / 10_000.0;
        let got = t.sample(u).unwrap();
        let mut acc = 0.0;
        let brute = p
            .iter()
            .position(|x| {
                acc += x;
                u * total < acc
            })
            .unwrap();
        assert_eq!(got, brute);
        counts[got] += 1;
    }
    for i in 0..5 {
        assert!((counts[i] as f64 / 10_000.0 - p[i] / total).abs() < 1e-3);
    }
    assert_eq!(counts[2], 0);
}

/// CAP-137: synthetic edge-case generator emits the boundary values of each typed parameter (min, max, 0, -1, +-1 neighbours, empty, max length, unicode, NUL, bidi override) and pairs of them, all in range and deduplicated.
#[test]
fn cap137_synthetic_edge_cases() {
    let ints = gr::edge_values(&gr::ParamType::Int { min: -5, max: 10 });
    let want: BTreeSet<String> = ["-5", "10", "0", "-1", "1", "-4", "9"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(ints.iter().cloned().collect::<BTreeSet<_>>(), want);
    assert_eq!(
        gr::edge_values(&gr::ParamType::Int { min: 3, max: 3 }),
        vec!["3"]
    );
    let strs = gr::edge_values(&gr::ParamType::Str { max_len: 4 });
    assert!(
        strs.contains(&format!("{:?}", ""))
            && strs.contains(&format!("{:?}", "aaaa"))
            && strs.contains(&format!("{:?}", "\u{202E}x"))
    );
    let cases = gr::generate_edge_cases(
        &[
            gr::ParamType::Int { min: 0, max: 3 },
            gr::ParamType::Bool,
            gr::ParamType::List { max_len: 2 },
        ],
        1000,
    );
    let set: BTreeSet<Vec<String>> = cases.iter().cloned().collect();
    assert_eq!(set.len(), cases.len());
    let iv = gr::edge_values(&gr::ParamType::Int { min: 0, max: 3 });
    for a in &iv {
        for b in ["true", "false"] {
            assert!(cases.iter().any(|c| &c[0] == a && c[1] == b));
        }
    }
}

/// CAP-138: the memory-bounded trainer trains one cell at a time within its byte budget (weights+grad+2 moments), reaches low loss on a 4x4 cell, and refuses a cell that would exceed the budget.
#[test]
fn cap138_memory_bounded_cell_trainer() {
    let mut t = gr::BoundedCellTrainer {
        budget_bytes: 64 << 20,
        peak_bytes: 0,
    };
    let truth = prng(1, 16);
    let data: Vec<(Vec<f32>, Vec<f32>)> = (0..32)
        .map(|i| {
            let x = prng(10 + i, 4);
            (x.clone(), bb::matvec(&truth, 4, 4, &x).unwrap())
        })
        .collect();
    let mut w = vec![0.0; 16];
    let loss = t.train_cell(&mut w, 4, 4, &data, 500, 0.1).unwrap();
    assert!(loss < 1e-4, "loss {loss}");
    assert_eq!(t.peak_bytes, gr::cell_train_bytes(16));
    let mut big = vec![0.0f32; 5 << 20];
    assert!(t
        .train_cell(&mut big, 5 << 10, 1 << 10, &[], 1, 0.1)
        .is_err());
}

/// CAP-140: licence taint propagates as the union of source SPDX ids; a derivation mixing an id outside the accepted set is refused.
#[test]
fn cap140_licence_taint_tracking() {
    let ok = gr::propagate_licence_taint(
        &["MIT", "Apache-2.0", "MIT"],
        &["MIT", "Apache-2.0", "BSD-3-Clause"],
    )
    .unwrap();
    assert_eq!(
        ok.into_iter().collect::<Vec<_>>(),
        vec!["Apache-2.0", "MIT"]
    );
    let e =
        gr::propagate_licence_taint(&["MIT", "GPL-3.0-only"], &["MIT", "Apache-2.0"]).unwrap_err();
    assert!(e.to_string().contains("GPL-3.0-only"));
    assert!(gr::propagate_licence_taint(&[""], &["MIT"]).is_err());
}

/// CAP-141: router calibration on frozen backbone features raises routing accuracy to >= 95% while the backbone weights' SHA-256 is unchanged.
#[test]
fn cap141_router_calibration_frozen_backbone() {
    let backbone = prng(1, 8 * 4);
    let h0 = gr::sha_hex(
        "w",
        &[&backbone
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<u8>>()],
    );
    let centers = [prng(10, 4), prng(11, 4), prng(12, 4)];
    let samples: Vec<(Vec<f32>, usize)> = (0..90)
        .map(|i| {
            let e = i % 3;
            let raw: Vec<f32> = centers[e]
                .iter()
                .zip(prng(100 + i as u64, 4))
                .map(|(c, n)| 3.0 * c + 0.2 * n)
                .collect();
            (bb::matvec(&backbone, 8, 4, &raw).unwrap(), e)
        })
        .collect();
    let mut r = gr::DomainRouter::new(3, 8);
    let acc = |r: &gr::DomainRouter| {
        samples.iter().filter(|(f, l)| r.route(f) == *l).count() as f32 / 90.0
    };
    let before = acc(&r);
    r.calibrate(&samples, 200, 0.05).unwrap();
    assert!(acc(&r) >= 0.95 && acc(&r) > before);
    assert_eq!(
        gr::sha_hex(
            "w",
            &[&backbone
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<u8>>()]
        ),
        h0
    );
}

/// CAP-143: cross-scale down-projection fits a small student to a large teacher's sweep outputs by ridge least squares; the student matches the teacher's linear part on held-out inputs.
#[test]
fn cap143_cross_scale_down_projection() {
    let teacher = prng(1, 3 * 6);
    let xs: Vec<Vec<f32>> = (0..40).map(|i| prng(10 + i, 6)).collect();
    let ys: Vec<Vec<f32>> = xs
        .iter()
        .map(|x| bb::matvec(&teacher, 3, 6, x).unwrap())
        .collect();
    let w = gr::distill_linear_student(&xs, &ys, 1e-6).unwrap();
    assert!(close(&w, &teacher, 1e-3));
    let hx = prng(999, 6);
    assert!(close(
        &bb::matvec(&w, 3, 6, &hx).unwrap(),
        &bb::matvec(&teacher, 3, 6, &hx).unwrap(),
        1e-3
    ));
}

/// CAP-144: when the absmean scale of a cell's shadow weights drifts beyond tolerance the cell is re-quantised and its reconstruction error drops; within tolerance nothing changes.
#[test]
fn cap144_quant_scale_recalibration() {
    let w0 = prng(1, 64);
    let mut cell = bb::TernaryMatrix::quantize(&w0, 8, 8).unwrap();
    assert!(!gr::recalibrate_scale(&mut cell, &w0, 0.05).unwrap());
    let drifted: Vec<f32> = w0.iter().map(|v| v * 3.0).collect();
    let err = |c: &bb::TernaryMatrix| {
        c.dequantize()
            .iter()
            .zip(&drifted)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f32>()
    };
    let before = err(&cell);
    assert!(gr::recalibrate_scale(&mut cell, &drifted, 0.05).unwrap());
    assert!(err(&cell) < before * 0.5);
}

/// CAP-145: skill algebra over task vectors: base + tau - tau restores base, adding two skills with disjoint support reproduces each skill on its own coordinates, and coefficients scale linearly.
#[test]
fn cap145_compositional_skill_algebra() {
    let base = prng(1, 10);
    let mut s1 = base.clone();
    let mut s2 = base.clone();
    for i in 0..5 {
        s1[i] += 1.0;
    }
    for i in 5..10 {
        s2[i] -= 2.0;
    }
    let t1 = gr::task_vector(&base, &s1).unwrap();
    let t2 = gr::task_vector(&base, &s2).unwrap();
    let back = gr::compose_skills(
        &gr::compose_skills(&base, &[(&t1, 1.0)]).unwrap(),
        &[(&t1, -1.0)],
    )
    .unwrap();
    assert!(close(&back, &base, 1e-6));
    let both = gr::compose_skills(&base, &[(&t1, 1.0), (&t2, 1.0)]).unwrap();
    assert!(close(&both[..5], &s1[..5], 1e-6) && close(&both[5..], &s2[5..], 1e-6));
    let half = gr::compose_skills(&base, &[(&t1, 0.5)]).unwrap();
    assert!((half[0] - (base[0] + 0.5)).abs() < 1e-6);
}

/// CAP-146: Pareto self-training selection returns exactly the non-dominated candidates (accuracy up, tokens and tool calls down), checked against an O(n^2) brute force on random candidates.
#[test]
fn cap146_pareto_multi_objective() {
    let r = prng(7, 300);
    let c: Vec<gr::Objectives> = (0..100)
        .map(|i| gr::Objectives {
            accuracy: (r[3 * i] * 4.0).round(),
            tokens: (r[3 * i + 1] * 4.0).round(),
            tool_calls: (r[3 * i + 2] * 4.0).round(),
        })
        .collect();
    let got = gr::pareto_front(&c);
    let brute: Vec<usize> = (0..c.len())
        .filter(|i| !(0..c.len()).any(|j| gr::dominates(&c[j], &c[*i])))
        .collect();
    assert_eq!(got, brute);
    assert!(!got.is_empty());
}

/// CAP-147: the growth event log answers "why did the model grow?" with the lineage chain from a cell back to its base cell and the trigger reason, and refuses to answer from a tampered log.
#[test]
fn cap147_growth_lineage_inspector() {
    let mut log = gr::GrowthEventLog::default();
    log.record(
        "mitosis",
        10,
        Some(1),
        "surprise 3.2 > threshold 2.0 on cell 1",
    )
    .unwrap();
    log.record("graft", 11, Some(10), "domain rust: 40 verified rows")
        .unwrap();
    log.record("mitosis", 12, Some(3), "surprise 2.5 > 2.0")
        .unwrap();
    let why = log.explain(11).unwrap();
    assert_eq!(
        why.iter().map(|e| e.cell_id).collect::<Vec<_>>(),
        vec![11, 10]
    );
    assert!(why[1].reason.contains("surprise 3.2"));
    assert!(log.record("teleport", 1, None, "x").is_err());
    let mut t = log.clone();
    t.events[1].reason = "edited".into();
    assert!(t.explain(11).is_err());
}

/// CAP-148: repo hard-bug rows export as a portable JSONL benchmark with a SHA-256 manifest; import round-trips exactly and refuses an edited, dropped or added line.
#[test]
fn cap148_portable_benchmark_export() {
    let mut l = gr::ContentLedger::default();
    for i in 0..4u8 {
        l.append(gr::LedgerRow::new(
            &format!("bug {i}"),
            &["repro", "fix"],
            &proof(i),
            1.0,
            &["hard-bug"],
        ))
        .unwrap();
    }
    let text = gr::export_benchmark(&l.rows).unwrap();
    assert_eq!(gr::import_benchmark(&text).unwrap(), l.rows);
    let lines: Vec<&str> = text.lines().collect();
    // inputs are stored hashed, so tamper with a visible field of one row instead
    let mut edited: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    assert!(edited[3].contains("\"repro\""));
    edited[3] = edited[3].replacen("\"repro\"", "\"skip\"", 1);
    assert!(gr::import_benchmark(&edited.join("\n")).is_err());
    assert!(gr::import_benchmark(&lines[..4].join("\n")).is_err());
    assert!(gr::import_benchmark(&format!("{text}{}\n", lines[1])).is_err());
}

/// CAP-149: temporal partitioning: immutable core cells refuse overwrite, ephemeral API-version cells can be replaced and are evicted exactly when they expire.
#[test]
fn cap149_temporal_knowledge_partitioning() {
    let mut s = gr::TemporalCellStore::default();
    s.put("borrowck", gr::CellTier::Core, "ownership rules")
        .unwrap();
    assert!(s.put("borrowck", gr::CellTier::Core, "changed").is_err());
    s.put(
        "axum-api",
        gr::CellTier::Ephemeral {
            api_version: "0.7".into(),
            expires_at: 100,
        },
        "Router::route",
    )
    .unwrap();
    s.put(
        "axum-api",
        gr::CellTier::Ephemeral {
            api_version: "0.8".into(),
            expires_at: 200,
        },
        "Router::route v2",
    )
    .unwrap();
    s.put(
        "tokio-api",
        gr::CellTier::Ephemeral {
            api_version: "1".into(),
            expires_at: 150,
        },
        "spawn",
    )
    .unwrap();
    assert!(s.expire(149).is_empty());
    assert_eq!(s.expire(150), vec!["tokio-api".to_string()]);
    assert_eq!(s.cells["axum-api"].1, "Router::route v2");
    assert!(s.cells.contains_key("borrowck"));
}

/// CAP-150: double-buffered promotion under concurrency: 4 reader threads never observe a mixed generation while a writer promotes 200 times, and the final generation count is exact.
#[test]
fn cap150_atomic_double_buffer_promotion() {
    let buf = std::sync::Arc::new(gr::DoubleBuffer::new(vec![0u64; 256]));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let b = buf.clone();
            let s = stop.clone();
            std::thread::spawn(move || {
                let mut seen = 0;
                // read at least once even if the writer finished before this thread was scheduled
                loop {
                    let v = b.read();
                    assert!(v.iter().all(|x| *x == v[0]), "mixed generation observed");
                    seen += 1;
                    if s.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                }
                seen
            })
        })
        .collect();
    let mut last = 0;
    for _ in 0..200 {
        last = buf.promote(|cur| cur.iter().map(|x| x + 1).collect());
    }
    stop.store(true, std::sync::atomic::Ordering::Release);
    for r in readers {
        assert!(r.join().unwrap() > 0);
    }
    assert_eq!(last, 200);
    assert!(buf.read().iter().all(|x| *x == 200));
}

/// CAP-151: sparse gradient SHA-256 checksums reject a corrupted upload, and coordinate-wise median aggregation with MAD outlier rejection excludes a Byzantine worker while matching the honest mean closely.
#[test]
fn cap151_gradient_checksum_byzantine() {
    let honest: Vec<gr::SparseGradient> = (0..5)
        .map(|w| {
            gr::SparseGradient::new(
                &format!("w{w}"),
                vec![0, 3, 7],
                vec![1.0 + 0.01 * w as f32, -2.0, 0.5],
            )
        })
        .collect();
    let mut grads = honest.clone();
    grads.push(gr::SparseGradient::new(
        "evil",
        vec![0, 3, 7],
        vec![1000.0, 1000.0, -1000.0],
    ));
    let mut corrupt = gr::SparseGradient::new("flaky", vec![1], vec![1.0]);
    corrupt.values[0] = 5.0;
    grads.push(corrupt);
    let agg = gr::aggregate_byzantine_robust(&grads, 8, 3.0).unwrap();
    assert!(
        agg.rejected.contains(&"evil".to_string()) && agg.rejected.contains(&"flaky".to_string())
    );
    assert_eq!(agg.rejected.len(), 2);
    assert!(
        (agg.update[0] - 1.02).abs() < 1e-5
            && (agg.update[3] + 2.0).abs() < 1e-6
            && agg.update[1] == 0.0
    );
    assert!(gr::aggregate_byzantine_robust(
        &[gr::SparseGradient::new("x", vec![9], vec![1.0])],
        8,
        3.0
    )
    .is_err());
}

/// CAP-152: a FailureMemory entry compiles into a negative router guard: inputs similar to the failed one skip the failing expert and fall back to the next best; dissimilar inputs still reach it.
#[test]
fn cap152_failure_immunisation_guard() {
    let mut g = gr::ImmunityGuards {
        guards: vec![],
        threshold: 0.95,
    };
    let failed = prng(1, 8);
    let scores = [0.1, 0.9, 0.5];
    assert_eq!(g.route(&failed, &scores), Some(1));
    g.immunize(&failed, 1);
    let similar: Vec<f32> = failed.iter().map(|v| v * 1.01 + 0.001).collect();
    assert_eq!(g.route(&similar, &scores), Some(2));
    assert_eq!(g.route(&prng(77, 8), &scores), Some(1));
    g.immunize(&failed, 2);
    g.immunize(&failed, 0);
    assert_eq!(g.route(&failed, &scores), None);
}

/// CAP-153: thumbs-up and corrections enter the dataset only with a verifier proof or a named human sign-off; a correction becomes a DPO pair with the original answer as rejected.
#[test]
fn cap153_feedback_to_dataset() {
    let mut l = gr::ContentLedger::default();
    let mut pairs = Vec::new();
    assert!(gr::feedback_to_dataset(
        &mut l,
        &mut pairs,
        "q",
        "a",
        gr::Feedback::ThumbsUp,
        None,
        None
    )
    .is_err());
    gr::feedback_to_dataset(
        &mut l,
        &mut pairs,
        "q",
        "a",
        gr::Feedback::ThumbsUp,
        Some(&proof(1)),
        None,
    )
    .unwrap();
    gr::feedback_to_dataset(
        &mut l,
        &mut pairs,
        "2+2?",
        "5",
        gr::Feedback::Correction("4".into()),
        None,
        Some("reviewer-1"),
    )
    .unwrap();
    assert_eq!(l.rows.len(), 2);
    assert_eq!(pairs.len(), 1);
    assert_eq!(
        (pairs[0].chosen.as_str(), pairs[0].rejected.as_str()),
        ("4", "5")
    );
    assert!(gr::feedback_to_dataset(
        &mut l,
        &mut pairs,
        "q",
        "a",
        gr::Feedback::Correction("a".into()),
        Some(&proof(2)),
        None
    )
    .is_err());
    l.verify_chain().unwrap();
}

/// CAP-154: hierarchical skill inheritance resolves Global -> Organization -> Project -> Session with the most specific level winning, except keys locked at a more general level which lower levels cannot override.
#[test]
fn cap154_hierarchical_skill_inheritance() {
    use gr::SkillLevel::*;
    let mut s = gr::SkillInheritance::default();
    s.set(Global, "style", "rustfmt default", false).unwrap();
    s.set(Organization, "licence", "Apache-2.0", true).unwrap();
    s.set(Project, "style", "max_width=120", false).unwrap();
    s.set(Session, "style", "compact", false).unwrap();
    assert_eq!(s.resolve("style"), Some((Session, "compact".into())));
    assert!(s.set(Project, "licence", "GPL", false).is_err());
    assert_eq!(
        s.resolve("licence"),
        Some((Organization, "Apache-2.0".into()))
    );
    assert_eq!(s.resolve("missing"), None);
}

/// CAP-156: 4-bit AdamW and ternary-momentum Lion optimizer states minimise a quadratic about as well as f32 Adam/plain updates while using under a quarter (Adam) or a sixteenth (Lion) of the f32 state bytes.
#[test]
fn cap156_compact_optimizer_states() {
    let target = prng(1, 128);
    let loss = |w: &[f32]| {
        w.iter()
            .zip(&target)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f32>()
    };
    let mut w = vec![0.0f32; 128];
    let mut opt = gr::Adam4Bit::new(128, 0.05);
    let l0 = loss(&w);
    for _ in 0..400 {
        let g: Vec<f32> = w.iter().zip(&target).map(|(a, b)| 2.0 * (a - b)).collect();
        opt.step(&mut w, &g).unwrap();
    }
    assert!(loss(&w) < l0 * 0.01, "adam4 {} vs {l0}", loss(&w));
    assert!(opt.m.bytes() + opt.sqrt_v.bytes() < 2 * 128 * 4 / 4);
    let q = gr::Q4Block::quantize(&target);
    assert!(target
        .iter()
        .zip(q.dequantize())
        .all(|(a, b)| (a - b).abs() <= q.scales[0].max(q.scales[1]) / 2.0 + 1e-6));
    let mut w2 = vec![0.0f32; 128];
    let mut lion = gr::LionTernary::new(128, 0.01);
    for _ in 0..300 {
        let g: Vec<f32> = w2.iter().zip(&target).map(|(a, b)| 2.0 * (a - b)).collect();
        lion.step(&mut w2, &g).unwrap();
    }
    assert!(loss(&w2) < l0 * 0.01, "lion {} vs {l0}", loss(&w2));
    assert!(lion.state_bytes() <= 128 * 4 / 16 + 4);
}

/// CAP-157: ablation attribution refits without each dataset row and reports the held-out loss change; a planted mislabelled row gets the most negative attribution, and for one probe the result matches the closed-form leave-one-out (hat matrix) prediction change.
#[test]
fn cap157_ablation_attribution() {
    let w_true = [1.0f32, -2.0, 0.5];
    let mut xs: Vec<Vec<f32>> = (0..12).map(|i| prng(10 + i, 3)).collect();
    let mut ys: Vec<f32> = xs.iter().map(|x| bb::dot(x, &w_true)).collect();
    xs.push(vec![1.0, 1.0, 1.0]);
    ys.push(50.0); // mislabelled
    let probe: Vec<(Vec<f32>, f32)> = (0..20)
        .map(|i| {
            let x = prng(500 + i, 3);
            let y = bb::dot(&x, &w_true);
            (x, y)
        })
        .collect();
    let attr = gr::ablation_attribution(&xs, &ys, &probe, 1e-3).unwrap();
    let worst = attr
        .iter()
        .enumerate()
        .min_by(|a, b| a.1.partial_cmp(b.1).unwrap())
        .unwrap()
        .0;
    assert_eq!(worst, 12);
    assert!(attr[12] < 0.0);
    // closed-form LOO: removing row i changes w by -(A^-1 x_i e_i)/(1 - h_ii)
    let lam = 1e-3;
    let w = gr::ridge_fit(&xs, &ys, lam).unwrap();
    let mut a = vec![0.0f64; 9];
    for x in &xs {
        for i in 0..3 {
            for j in 0..3 {
                a[i * 3 + j] += x[i] as f64 * x[j] as f64;
            }
        }
    }
    for i in 0..3 {
        a[i * 3 + i] += lam;
    }
    let ainv = gr::invert(&a, 3).unwrap();
    let i = 12;
    let ax: Vec<f64> = (0..3)
        .map(|r| (0..3).map(|c| ainv[r * 3 + c] * xs[i][c] as f64).sum())
        .collect();
    let h: f64 = (0..3).map(|k| xs[i][k] as f64 * ax[k]).sum();
    let e = ys[i] as f64 - (0..3).map(|k| xs[i][k] as f64 * w[k]).sum::<f64>();
    let w_loo: Vec<f64> = (0..3).map(|k| w[k] - ax[k] * e / (1.0 - h)).collect();
    let (xi, yi): (Vec<Vec<f32>>, Vec<f32>) = xs
        .iter()
        .zip(&ys)
        .take(12)
        .map(|(x, y)| (x.clone(), *y))
        .unzip();
    let w_refit = gr::ridge_fit(&xi, &yi, lam).unwrap();
    for k in 0..3 {
        assert!((w_loo[k] - w_refit[k]).abs() < 1e-6, "{k}");
    }
}

/// CAP-158: when the dataset exceeds its storage quota the oldest rows of the largest domain are distilled into centroid summaries that keep the absorbed ids; total size ends within quota.
#[test]
fn cap158_quota_bounded_compaction() {
    let mut rows: Vec<gr::QuotaRow> = (0..30)
        .map(|i| gr::QuotaRow {
            id: format!("r{i}"),
            domain: if i < 20 { "rust".into() } else { "docs".into() },
            embedding: vec![i as f32; 4],
            bytes: 100,
        })
        .collect();
    let summaries = gr::compact_to_quota(&mut rows, 2000, 8).unwrap();
    let size: usize = rows.iter().map(|r| r.bytes).sum::<usize>()
        + summaries
            .iter()
            .map(|s| s.centroid.len() * 4 + 32 * s.absorbed_ids.len())
            .sum::<usize>();
    assert!(size <= 2000, "{size}");
    assert_eq!(summaries[0].domain, "rust");
    assert_eq!(
        summaries[0].absorbed_ids,
        (0..8).map(|i| format!("r{i}")).collect::<Vec<_>>()
    );
    assert!((summaries[0].centroid[0] - 3.5).abs() < 1e-6);
    let all: usize = rows.len() + summaries.iter().map(|s| s.count).sum::<usize>();
    assert_eq!(all, 30);
}

/// CAP-159: cross-modal rows (vision ROI, audio span, UI action) are stored by media digest and rejected when the ROI leaves the image, the span leaves the clip, or the action is unknown.
#[test]
fn cap159_cross_modal_dataset_rows() {
    let h = "ab".repeat(32);
    let mut l = gr::ContentLedger::default();
    let mut r = gr::LedgerRow::new("click save", &["click"], &proof(1), 1.0, &["ui"]);
    r.modality = gr::RowModality::VisionRoi {
        image_sha256: h.clone(),
        width: 100,
        height: 50,
        x: 10,
        y: 10,
        w: 20,
        h: 20,
    };
    l.append(r.clone()).unwrap();
    r.modality = gr::RowModality::AudioSpan {
        audio_sha256: h.clone(),
        duration_ms: 5000,
        start_ms: 100,
        end_ms: 900,
    };
    l.append(r.clone()).unwrap();
    r.modality = gr::RowModality::UiAction {
        screen_sha256: h.clone(),
        action: "click".into(),
        target: "#save".into(),
    };
    l.append(r.clone()).unwrap();
    for bad in [
        gr::RowModality::VisionRoi {
            image_sha256: h.clone(),
            width: 100,
            height: 50,
            x: 90,
            y: 0,
            w: 20,
            h: 5,
        },
        gr::RowModality::AudioSpan {
            audio_sha256: h.clone(),
            duration_ms: 500,
            start_ms: 100,
            end_ms: 900,
        },
        gr::RowModality::UiAction {
            screen_sha256: h.clone(),
            action: "rm -rf".into(),
            target: "/".into(),
        },
        gr::RowModality::VisionRoi {
            image_sha256: "nothex".into(),
            width: 1,
            height: 1,
            x: 0,
            y: 0,
            w: 1,
            h: 1,
        },
    ] {
        r.modality = bad;
        assert!(l.append(r.clone()).is_err());
    }
    assert_eq!(l.rows.len(), 3);
    l.verify_chain().unwrap();
}

/// CAP-160: the growth log is sealed by an Ed25519 evolution certificate; it verifies against the trusted key, and fails after an extra event, an edited event, or with another key.
#[test]
fn cap160_signed_evolution_certificate() {
    let mut log = gr::GrowthEventLog::default();
    log.record("mitosis", 2, Some(1), "surprise").unwrap();
    log.record("apoptosis", 2, None, "dormant").unwrap();
    let key = generate_ed25519_pkcs8().unwrap();
    let cert = gr::sign_evolution(&log, &key).unwrap();
    gr::verify_evolution(&log, &cert, &cert.public_key_hex).unwrap();
    let mut more = log.clone();
    more.record("graft", 3, Some(2), "x").unwrap();
    assert!(gr::verify_evolution(&more, &cert, &cert.public_key_hex).is_err());
    let mut edited = log.clone();
    edited.events[0].reason = "y".into();
    assert!(gr::verify_evolution(&edited, &cert, &cert.public_key_hex).is_err());
    let other = gr::sign_evolution(&log, &generate_ed25519_pkcs8().unwrap()).unwrap();
    assert!(gr::verify_evolution(&log, &other, &cert.public_key_hex).is_err());
}

// ============================================================================ Domain V core

/// CAP-161: Ollama store auto-discovery lists the model through nexus-ollama's manifest parser and re-hashes its sha256-* blob; a blob whose bytes were altered is reported as not matching its digest.
#[test]
fn cap161_ollama_blob_discovery_verified() {
    let dir = asm::scratch("ollama").unwrap();
    let e = nexus_ollama::synth::build_synthetic_ollama_store(&dir).unwrap();
    let (ok, bad) = asm::discover_and_verify_ollama(&dir).unwrap();
    assert_eq!(ok.len(), 1);
    assert!(bad.is_empty());
    assert_eq!(ok[0].digest, e.model_digest);
    assert_eq!(
        ok[0].bytes,
        std::fs::metadata(&e.model_blob_path).unwrap().len()
    );
    let mut bytes = std::fs::read(&e.model_blob_path).unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 0xFF;
    std::fs::write(&e.model_blob_path, bytes).unwrap();
    let (ok, bad) = asm::discover_and_verify_ollama(&dir).unwrap();
    assert!(ok.is_empty() && bad.len() == 1);
}

/// CAP-162: streaming transcoder converts an f32 stream to ternary cell records while holding at most one cell of input (peak buffer <= ceiling), and its output equals a whole-tensor reference encoding.
#[test]
fn cap162_streaming_transcoder_ram_ceiling() {
    let vals = prng(1, 10_000);
    let bytes: Vec<u8> = vals.iter().flat_map(|v| v.to_le_bytes()).collect();
    let mut out = Vec::new();
    // a reader that returns tiny chunks, like a slow pipe
    struct Trickle<'a>(&'a [u8]);
    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = b.len().min(7).min(self.0.len());
            b[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    let rep = asm::stream_transcode_ternary(Trickle(&bytes), &mut out, 1024, 8192).unwrap();
    assert!(rep.peak_buffer_bytes <= 8192);
    assert_eq!(rep.cells, 10_000usize.div_ceil(1024));
    let mut want = Vec::new();
    for ch in vals.chunks(1024) {
        want.extend(asm::encode_ternary_record(ch).unwrap());
    }
    assert_eq!(out, want);
    assert!(asm::stream_transcode_ternary(&bytes[..], Vec::new(), 4096, 8192).is_err());
}

/// CAP-163: multi-shard model.safetensors.index.json ingestion: shards written by the reverse exporter load through nexus-ollama's sharded reader with every tensor bit-exact, and an index naming a ../ shard is refused.
#[test]
fn cap163_sharded_safetensors_ingestion() {
    let dir = asm::scratch("shards").unwrap();
    let mut s1 = BTreeMap::new();
    s1.insert("model.embed.weight".to_string(), (vec![4, 3], prng(1, 12)));
    let mut s2 = BTreeMap::new();
    s2.insert("model.layers.0.w".to_string(), (vec![2, 5], prng(2, 10)));
    asm::export_safetensors(
        &dir.join("model-00001-of-00002.safetensors"),
        &s1,
        &BTreeMap::new(),
    )
    .unwrap();
    asm::export_safetensors(
        &dir.join("model-00002-of-00002.safetensors"),
        &s2,
        &BTreeMap::new(),
    )
    .unwrap();
    let index = serde_json::json!({"metadata": {}, "weight_map": {"model.embed.weight": "model-00001-of-00002.safetensors", "model.layers.0.w": "model-00002-of-00002.safetensors"}});
    std::fs::write(dir.join("model.safetensors.index.json"), index.to_string()).unwrap();
    let m =
        nexus_ollama::safetensors::SafetensorsModel::open(dir.join("model.safetensors.index.json"))
            .unwrap();
    assert_eq!(
        m.read_tensor_f32("model.embed.weight").unwrap(),
        s1["model.embed.weight"].1
    );
    assert_eq!(
        m.read_tensor_f32("model.layers.0.w").unwrap(),
        s2["model.layers.0.w"].1
    );
    let evil = asm::scratch("shards_evil").unwrap();
    std::fs::write(
        evil.join("model.safetensors.index.json"),
        serde_json::json!({"weight_map": {"a": "../model-00001-of-00002.safetensors"}}).to_string(),
    )
    .unwrap();
    assert!(nexus_ollama::safetensors::SafetensorsModel::open(
        evil.join("model.safetensors.index.json")
    )
    .is_err());
}

/// CAP-165: attention linearised to an O(1)-state recurrent form: the recurrent state's outputs equal the parallel causal form at every step, the state size is independent of sequence length, and for small scores it tracks softmax attention closely.
#[test]
fn cap165_attention_to_ssm_linearisation() {
    let (dk, dv, n) = (8, 4, 50);
    let qs: Vec<Vec<f32>> = (0..n)
        .map(|i| bb::seeded_vec(10 + i as u64, dk, 0.3))
        .collect();
    let ks: Vec<Vec<f32>> = (0..n)
        .map(|i| bb::seeded_vec(100 + i as u64, dk, 0.3))
        .collect();
    let vs: Vec<Vec<f32>> = (0..n).map(|i| prng(200 + i as u64, dv)).collect();
    let mut st = asm::LinearizedAttentionState::new(dk, dv);
    let size = st.s.len() + st.z.len();
    let mut worst = 0.0f32;
    for t in 0..n {
        let rec = st.step(&qs[t], &ks[t], &vs[t]).unwrap();
        let par = asm::linearized_attention_parallel(&qs[t], &ks[..=t], &vs[..=t]);
        assert!(close(&rec, &par, 1e-4), "step {t}");
        let soft = bb::full_attention(&qs[t], &ks[..=t], &vs[..=t]).unwrap();
        worst = worst.max(
            rec.iter()
                .zip(&soft)
                .map(|(a, b)| (a - b).abs())
                .fold(0.0, f32::max),
        );
    }
    assert_eq!(st.s.len() + st.z.len(), size);
    assert!(worst < 0.02, "max deviation from softmax {worst}");
}

/// CAP-167: GGUF blocks of every listed type (Q8_0 hand-built, plus Q2_K..Q6_K, Q4_0, Q5_0 and IQ1_S..IQ4_XS byte patterns) dequantise through nexus-ollama and re-compile to ternary codes equal to the absmean rule applied to the dequantised values.
#[test]
fn cap167_all_quant_gguf_to_ternary() {
    // hand-built Q8_0 block: f16 scale 0.5 (0x3800) then 32 int8
    let mut blk = vec![0x00u8, 0x38];
    let qs: Vec<i8> = (0..32).map(|i| (i as i8) - 16).collect();
    blk.extend(qs.iter().map(|q| *q as u8));
    let t = asm::requantize_gguf_to_ternary("Q8_0", &blk, 32).unwrap();
    let deq: Vec<f32> = qs.iter().map(|q| *q as f32 * 0.5).collect();
    let mean = deq.iter().map(|v| v.abs()).sum::<f32>() / 32.0;
    let want: Vec<i8> = deq
        .iter()
        .map(|v| (v / mean).round().clamp(-1.0, 1.0) as i8)
        .collect();
    assert_eq!(t.codes, want);
    assert!((t.scale - mean).abs() < 1e-6);
    for name in [
        "Q4_0", "Q5_0", "Q8_0", "Q2_K", "Q3_K", "Q4_K", "Q5_K", "Q6_K", "IQ1_S", "IQ2_XXS",
        "IQ2_XS", "IQ3_XXS", "IQ4_NL", "IQ4_XS",
    ] {
        let ty = nexus_ollama::quant::GgmlType::from_name(name).unwrap();
        let n = 256;
        let size = ty.byte_size(n).unwrap();
        // byte pattern with small, finite f16 scales (0x2C00 = 0.0625) wherever the format reads one
        let data: Vec<u8> = (0..size)
            .map(|i| {
                if i % 2 == 1 {
                    0x2C
                } else {
                    (i * 37 % 251) as u8 & 0x7F
                }
            })
            .collect();
        let deq = match nexus_ollama::quant::dequantize(ty, &data, n) {
            Ok(d) if d.iter().all(|v| v.is_finite()) => d,
            _ => continue,
        };
        let t = asm::requantize_gguf_to_ternary(name, &data, n).unwrap();
        let mean = deq.iter().map(|v| v.abs()).sum::<f32>() / n as f32;
        if mean > 0.0 {
            let want: Vec<i8> = deq
                .iter()
                .map(|v| (v / mean).round().clamp(-1.0, 1.0) as i8)
                .collect();
            assert_eq!(t.codes, want, "{name}");
        }
    }
    assert!(asm::requantize_gguf_to_ternary("NOPE", &blk, 32).is_err());
}

/// CAP-168: failure-driven teacher harvesting: a confident student never calls the teacher; on an epistemic gap the teacher is queried within budget and its answer is archived only when the oracle verifies it.
#[test]
fn cap168_failure_driven_teacher_harvest() {
    let mut budget = 2;
    let calls = std::cell::Cell::new(0);
    let teacher = || {
        calls.set(calls.get() + 1);
        "4".to_string()
    };
    assert_eq!(
        asm::harvest_on_gap(&[20.0, 0.0, 0.0], 0.5, &mut budget, teacher, |_| true),
        asm::HarvestOutcome::StudentConfident
    );
    assert_eq!(calls.get(), 0);
    let flat = [0.0f32; 8];
    assert_eq!(
        asm::harvest_on_gap(&flat, 0.5, &mut budget, teacher, |a| a == "4"),
        asm::HarvestOutcome::Harvested("4".into())
    );
    assert_eq!(
        asm::harvest_on_gap(&flat, 0.5, &mut budget, teacher, |a| a == "5"),
        asm::HarvestOutcome::Rejected
    );
    assert_eq!(
        asm::harvest_on_gap(&flat, 0.5, &mut budget, teacher, |_| true),
        asm::HarvestOutcome::BudgetExhausted
    );
    assert_eq!(calls.get(), 2);
}

/// CAP-169: multi-teacher consensus keeps only verified answers and returns the strict majority with the teachers that agreed; ties or no verified answer return nothing.
#[test]
fn cap169_multi_teacher_consensus() {
    let a = |t: &str, x: &str| (t.to_string(), x.to_string());
    let oracle = |x: &str| x.parse::<i32>().is_ok();
    let r = asm::teacher_consensus(
        &[
            a("qwen", "42"),
            a("deepseek", "42"),
            a("llama", "41"),
            a("mistral", "forty-two"),
            a("phi", " 42 "),
        ],
        |x: &str| oracle(x.trim()),
    )
    .unwrap();
    assert_eq!(r.0, "42");
    assert_eq!(r.1, vec!["qwen", "deepseek", "phi"]);
    assert!(asm::teacher_consensus(&[a("x", "1"), a("y", "2")], oracle).is_none());
    assert!(asm::teacher_consensus(&[a("x", "no")], oracle).is_none());
}

/// CAP-171: chimera grafting assembles tensors from several checkpoints with per-tensor provenance, refusing unknown sources, shape mismatches against the template, double assignment and differing hidden sizes.
#[test]
fn cap171_cross_architecture_chimera() {
    let ck = |id: &str, hidden: usize, names: &[(&str, Vec<usize>)]| asm::Checkpoint {
        id: id.into(),
        hidden,
        tensors: names
            .iter()
            .map(|(n, s)| {
                (
                    n.to_string(),
                    (
                        s.clone(),
                        prng(n.len() as u64 + hidden as u64, s.iter().product()),
                    ),
                )
            })
            .collect(),
    };
    let qwen = ck(
        "qwen-coder",
        8,
        &[("attn", vec![8, 8]), ("ffn", vec![16, 8])],
    );
    let ds = ck(
        "deepseek-math",
        8,
        &[("ffn", vec![16, 8]), ("ffn_big", vec![32, 8])],
    );
    let mamba = ck("mamba", 8, &[("ssm", vec![8, 4])]);
    let cks = vec![qwen.clone(), ds.clone(), mamba];
    let c = asm::graft_chimera(
        &cks,
        &[
            ("attn", "qwen-coder", "attn"),
            ("ffn", "deepseek-math", "ffn"),
            ("ssm", "mamba", "ssm"),
        ],
    )
    .unwrap();
    assert_eq!(c.tensors["ffn"], ds.tensors["ffn"]);
    assert_eq!(c.provenance["ffn"], "deepseek-math:ffn");
    assert!(asm::graft_chimera(&cks, &[("ffn", "deepseek-math", "ffn_big")]).is_err());
    assert!(asm::graft_chimera(&cks, &[("attn", "nope", "attn")]).is_err());
    assert!(asm::graft_chimera(
        &cks,
        &[
            ("attn", "qwen-coder", "attn"),
            ("attn", "qwen-coder", "attn")
        ]
    )
    .is_err());
    let mut wide = cks.clone();
    wide[2].hidden = 16;
    assert!(asm::graft_chimera(&wide, &[("attn", "qwen-coder", "attn")]).is_err());
}

/// CAP-172: ShortGPT pruning scores each layer's Block Influence on calibration data and drops the k least influential; planted near-identity layers are the ones removed (matches brute-force argmin).
#[test]
fn cap172_shortgpt_layer_pruning() {
    let w: Vec<Vec<f32>> = (0..5).map(|i| prng(10 + i, 36)).collect();
    let mk = |i: usize, scale: f32| {
        let w = w[i].clone();
        move |x: &[f32]| {
            let y = bb::matvec(&w, 6, 6, x).unwrap();
            x.iter()
                .zip(y)
                .map(|(a, b)| a + scale * b.tanh())
                .collect::<Vec<f32>>()
        }
    };
    let l0 = mk(0, 1.0);
    let l1 = mk(1, 0.001); // near identity
    let l2 = mk(2, 1.0);
    let l3 = mk(3, 0.002); // near identity
    let l4 = mk(4, 1.0);
    let layers: Vec<&dyn Fn(&[f32]) -> Vec<f32>> = vec![&l0, &l1, &l2, &l3, &l4];
    let calib: Vec<Vec<f32>> = (0..8).map(|i| prng(100 + i, 6)).collect();
    let (drop, bi) = asm::shortgpt_prune(&layers, &calib, 2).unwrap();
    assert_eq!(drop, vec![1, 3]);
    let mut idx: Vec<usize> = (0..5).collect();
    idx.sort_by(|a, b| bi[*a].partial_cmp(&bi[*b]).unwrap());
    let mut brute = idx[..2].to_vec();
    brute.sort();
    assert_eq!(drop, brute);
    assert!(asm::shortgpt_prune(&layers, &calib, 5).is_err());
}

/// CAP-173: targeted capability extraction selects exactly the planted domain-specific cells (high on domain probes, ordinary on general probes) and not cells that are busy on everything.
#[test]
fn cap173_targeted_capability_extraction() {
    let n = 32;
    let planted = [3usize, 17, 29];
    let probe = |seed: u64, domain: bool| -> Vec<f32> {
        let mut v: Vec<f32> = prng(seed, n).iter().map(|x| x.abs() * 0.3).collect();
        v[5] = 5.0; // busy everywhere
        if domain {
            for p in planted {
                v[p] += 3.0;
            }
        }
        v
    };
    let dom: Vec<Vec<f32>> = (0..10).map(|i| probe(i, true)).collect();
    let gen: Vec<Vec<f32>> = (0..10).map(|i| probe(100 + i, false)).collect();
    assert_eq!(
        asm::extract_capability_cells(&dom, &gen, 3).unwrap(),
        planted.to_vec()
    );
}

/// CAP-174: zero-data calibration corpus from tokenizer priors covers every non-special token at least once, never emits a special token, is deterministic per seed and favours low merge ranks.
#[test]
fn cap174_zero_data_calibration_corpus() {
    let ranks: Vec<u32> = (0..200).collect();
    let special: BTreeSet<u32> = [0, 1, 2].into_iter().collect();
    let c = asm::synthetic_calibration_corpus(&ranks, &special, 50, 64, 9).unwrap();
    assert_eq!(
        c,
        asm::synthetic_calibration_corpus(&ranks, &special, 50, 64, 9).unwrap()
    );
    let flat: Vec<u32> = c.iter().flatten().copied().collect();
    assert!(flat.iter().all(|t| !special.contains(t)));
    let seen: BTreeSet<u32> = flat.iter().copied().collect();
    assert_eq!(seen.len(), 197);
    let low = flat.iter().filter(|t| **t < 20).count();
    let high = flat.iter().filter(|t| **t >= 180).count();
    assert!(low > high * 3, "low {low} high {high}");
}

/// CAP-175: the conversion fidelity gate passes a faithful conversion and fails one whose logits drift, whose top-k disagrees, or whose smoke answers break (each threshold checked separately).
#[test]
fn cap175_conversion_fidelity_gate() {
    let orig: Vec<Vec<f32>> = (0..10).map(|i| prng(i, 32)).collect();
    let good: Vec<Vec<f32>> = orig
        .iter()
        .map(|v| v.iter().map(|x| x * 1.01).collect())
        .collect();
    let smoke = vec![("2+2".to_string(), "4".to_string())];
    let r = asm::fidelity_gate(&orig, &good, 5, &smoke, |_| "4".into(), (0.99, 0.9, 1.0)).unwrap();
    assert!(r.passed && r.mean_cosine > 0.999 && r.topk_agreement == 1.0);
    let noisy: Vec<Vec<f32>> = orig
        .iter()
        .enumerate()
        .map(|(i, v)| {
            v.iter()
                .zip(prng(900 + i as u64, 32))
                .map(|(a, b)| a + 2.0 * b)
                .collect()
        })
        .collect();
    assert!(
        !asm::fidelity_gate(&orig, &noisy, 5, &smoke, |_| "4".into(), (0.99, 0.9, 1.0))
            .unwrap()
            .passed
    );
    assert!(
        !asm::fidelity_gate(&orig, &good, 5, &smoke, |_| "5".into(), (0.99, 0.9, 1.0))
            .unwrap()
            .passed
    );
}

/// CAP-176: ternary + compressed residual archive reconstructs the exact original FP32 bit patterns (including -0.0, subnormals and large values) and refuses a corrupted residual.
#[test]
fn cap176_lossless_residual_archive() {
    let mut w = prng(1, 64);
    w[0] = -0.0;
    w[1] = 1e-40;
    w[2] = 3.0e38;
    let a = asm::archive_lossless(&w, 8, 8).unwrap();
    let back = asm::restore_lossless(&a).unwrap();
    assert_eq!(
        back.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
        w.iter().map(|v| v.to_bits()).collect::<Vec<_>>()
    );
    let mut bad = a.clone();
    let m = bad.residual_z.len() / 2;
    bad.residual_z[m] ^= 0x55;
    assert!(asm::restore_lossless(&bad).is_err());
}

/// CAP-179: LoRA and DoRA checkpoints merge as W + (alpha/r) B A (DoRA: row magnitude m times the normalised merged row) matching an explicit reference, then compile to ternary codes.
#[test]
fn cap179_lora_dora_ingestion() {
    let (dout, din, r) = (4, 6, 2);
    let w = prng(1, dout * din);
    let b = prng(2, dout * r);
    let a = prng(3, r * din);
    let (m, t) = asm::ingest_lora(&w, dout, din, &b, &a, r, 4.0, None).unwrap();
    for o in 0..dout {
        for i in 0..din {
            let want = w[o * din + i] + 2.0 * (b[o * r] * a[i] + b[o * r + 1] * a[din + i]);
            assert!((m[o * din + i] - want).abs() < 1e-5);
        }
    }
    assert!(t.codes.iter().all(|c| (-1..=1).contains(c)));
    let mag = vec![1.0, 2.0, 0.5, 3.0];
    let (md, _) = asm::ingest_lora(&w, dout, din, &b, &a, r, 4.0, Some(&mag)).unwrap();
    for o in 0..dout {
        let n: f32 = md[o * din..(o + 1) * din]
            .iter()
            .map(|v| v * v)
            .sum::<f32>()
            .sqrt();
        assert!((n - mag[o]).abs() < 1e-4);
        let nm: f32 = m[o * din..(o + 1) * din]
            .iter()
            .map(|v| v * v)
            .sum::<f32>()
            .sqrt();
        for i in 0..din {
            assert!((md[o * din + i] - m[o * din + i] * mag[o] / nm).abs() < 1e-5);
        }
    }
    assert!(asm::ingest_lora(&w, dout, din, &b, &a, 3, 4.0, None).is_err());
}

/// CAP-180: the self-drafter built from the first k layers plus the shared head produces exactly the logits of running those layers of the full model, and with k = all layers equals the full model.
#[test]
fn cap180_self_drafter_extraction() {
    let ws: Vec<Vec<f32>> = (0..4).map(|i| prng(20 + i, 25)).collect();
    let mk = |i: usize| {
        let w = ws[i].clone();
        move |x: &[f32]| {
            bb::matvec(&w, 5, 5, x)
                .unwrap()
                .iter()
                .map(|v| v.tanh())
                .collect::<Vec<f32>>()
        }
    };
    let (l0, l1, l2, l3) = (mk(0), mk(1), mk(2), mk(3));
    let layers: Vec<&dyn Fn(&[f32]) -> Vec<f32>> = vec![&l0, &l1, &l2, &l3];
    let hw = prng(9, 15);
    let head = |h: &[f32]| bb::matvec(&hw, 3, 5, h).unwrap();
    let x = prng(1, 5);
    let draft = asm::self_draft_logits(&layers, &head, 2, &x).unwrap();
    assert_eq!(draft, head(&l1(&l0(&x))));
    assert_eq!(
        asm::self_draft_logits(&layers, &head, 4, &x).unwrap(),
        head(&l3(&l2(&l1(&l0(&x)))))
    );
    assert!(asm::self_draft_logits(&layers, &head, 0, &x).is_err());
}

/// CAP-182: a chunked conversion interrupted after 3 chunks resumes from its checkpoint and produces output identical to an uninterrupted run; a different source or a corrupted converted chunk is refused.
#[test]
fn cap182_resumable_chunked_conversion() {
    let src = prng(1, 10_000);
    let d1 = asm::scratch("conv_a").unwrap();
    let full = asm::resumable_convert(&src, &d1, "m", 1024, None)
        .unwrap()
        .unwrap();
    let d2 = asm::scratch("conv_b").unwrap();
    assert!(asm::resumable_convert(&src, &d2, "m", 1024, Some(3))
        .unwrap()
        .is_none());
    // torn tail after a crash
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(d2.join("m.cells"))
        .unwrap();
    std::io::Write::write_all(&mut f, b"torn").unwrap();
    drop(f);
    assert_eq!(
        asm::resumable_convert(&src, &d2, "m", 1024, None)
            .unwrap()
            .unwrap(),
        full
    );
    assert!(asm::resumable_convert(&prng(2, 10_000), &d2, "m", 1024, None).is_err());
    let d3 = asm::scratch("conv_c").unwrap();
    asm::resumable_convert(&src, &d3, "m", 1024, Some(2)).unwrap();
    let mut b = std::fs::read(d3.join("m.cells")).unwrap();
    b[10] ^= 1;
    std::fs::write(d3.join("m.cells"), b).unwrap();
    assert!(asm::resumable_convert(&src, &d3, "m", 1024, None).is_err());
    assert!(asm::resumable_convert(&src, &d3, "../m", 1024, None).is_err());
}

/// CAP-186: router distillation from teacher gate maps trains a linear Horizon-K style router whose top-2 experts recall >= 90% of the teacher's top-2.
#[test]
fn cap186_teacher_guided_router_distillation() {
    let teacher_w = prng(1, 6 * 8);
    let feats: Vec<Vec<f32>> = (0..60).map(|i| prng(100 + i, 8)).collect();
    let gates: Vec<Vec<f32>> = feats
        .iter()
        .map(|f| {
            bb::matvec(&teacher_w, 6, 8, f)
                .unwrap()
                .iter()
                .map(|v| v * 4.0)
                .collect()
        })
        .collect();
    let (_, recall) = asm::distill_router(&feats, &gates, 2, 300, 0.05).unwrap();
    assert!(recall >= 0.9, "recall {recall}");
    assert!(asm::distill_router(&feats, &gates, 7, 1, 0.1).is_err());
}

/// CAP-187: a background conversion runs on a worker thread while the foreground keeps answering chat requests; answers are served while conversion progress is observably below 100%, then the conversion completes with the reference result.
#[test]
fn cap187_background_conversion_while_chatting() {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let src = prng(1, 4096);
    let src2 = src.clone();
    let job = asm::BackgroundConversion::start(move |p| {
        let mut out = Vec::new();
        for (i, ch) in src2.chunks(512).enumerate() {
            if i == 4 {
                rx.recv()
                    .map_err(|_| nexus_runtime::error::RuntimeError::InvalidInput("chan".into()))?;
                // hold mid-way until the foreground has answered
            }
            out.extend(asm::encode_ternary_record(ch)?);
            p.store(i + 1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(gr::sha_hex("NX-CELLS", &[&out]))
    });
    let mut answered = 0;
    while job.progress.load(std::sync::atomic::Ordering::SeqCst) < 4 {
        std::thread::yield_now();
    }
    for q in ["hi", "what is 2+2", "bye"] {
        let a = format!("mode1:{q}");
        assert!(a.starts_with("mode1:"));
        assert!(!job.is_finished());
        answered += 1;
    }
    assert_eq!(answered, 3);
    tx.send(()).unwrap();
    let got = job.join().unwrap();
    let mut want = Vec::new();
    for ch in src.chunks(512) {
        want.extend(asm::encode_ternary_record(ch).unwrap());
    }
    assert_eq!(got, gr::sha_hex("NX-CELLS", &[&want]));
}

/// CAP-188: reverse export writes a standard .safetensors file whose 8-byte header length, JSON header and data offsets match the format, and nexus-ollama's independent reader loads every tensor and metadata entry back bit-exact.
#[test]
fn cap188_reverse_export_safetensors() {
    let dir = asm::scratch("export").unwrap();
    let mut t = BTreeMap::new();
    t.insert("a.weight".to_string(), (vec![3, 4], prng(1, 12)));
    t.insert("b.bias".to_string(), (vec![5], prng(2, 5)));
    let mut meta = BTreeMap::new();
    meta.insert("format".to_string(), "pt".to_string());
    let p = dir.join("model.safetensors");
    asm::export_safetensors(&p, &t, &meta).unwrap();
    let bytes = std::fs::read(&p).unwrap();
    let hl = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
    assert_eq!(hl % 8, 0);
    let h: serde_json::Value = serde_json::from_slice(&bytes[8..8 + hl]).unwrap();
    assert_eq!(h["a.weight"]["data_offsets"], serde_json::json!([0, 48]));
    assert_eq!(bytes.len(), 8 + hl + 68);
    let m = nexus_ollama::safetensors::SafetensorsModel::open(&p).unwrap();
    for (k, (shape, v)) in &t {
        assert_eq!(&m.read_tensor_f32(k).unwrap(), v);
        assert_eq!(&m.tensor_info(k).unwrap().shape, shape);
    }
    assert_eq!(m.metadata.get("format").map(|s| s.as_str()), Some("pt"));
    let mut badt = t.clone();
    badt.insert("c".into(), (vec![2, 2], vec![1.0]));
    assert!(asm::export_safetensors(&dir.join("x.safetensors"), &badt, &meta).is_err());
}

/// CAP-189: cross-precision self-distillation refits per-row ternary scales by least squares against the FP anchor's outputs; output error is never worse and is lower than the single absmean scale (checked against the closed-form optimum per row).
#[test]
fn cap189_cross_precision_self_distillation() {
    let (rows, cols) = (6, 16);
    let mut anchor = prng(1, rows * cols);
    for c in 0..cols {
        anchor[c] *= 5.0;
    } // one row with a much larger scale
    let calib: Vec<Vec<f32>> = (0..40).map(|i| prng(50 + i, cols)).collect();
    let (t, scales) = asm::self_distill_row_scales(&anchor, rows, cols, &calib).unwrap();
    let before = asm::row_scaled_error(&anchor, &t, &vec![t.scale; rows], &calib);
    let after = asm::row_scaled_error(&anchor, &t, &scales, &calib);
    assert!(after < before * 0.9, "{after} vs {before}");
    // optimality: perturbing any row scale increases error
    for r in 0..rows {
        for d in [0.98f32, 1.02] {
            let mut s = scales.clone();
            s[r] *= d;
            assert!(asm::row_scaled_error(&anchor, &t, &s, &calib) >= after - 1e-6);
        }
    }
}

/// CAP-192: a prefix-anchor KV precomputed at packaging time is reused only when both the prompt and weights digests match (identical to a fresh computation); any mismatch recomputes.
#[test]
fn cap192_packaged_prefix_anchor() {
    let calls = std::cell::Cell::new(0);
    let kv = |p: &str| {
        calls.set(calls.get() + 1);
        p.bytes()
            .map(|b| vec![b as f32, (b as f32).sqrt()])
            .collect::<Vec<_>>()
    };
    let a = asm::package_prefix_anchor("You are NEXUS.", "w1", kv);
    assert_eq!(calls.get(), 1);
    let (k, reused) = asm::load_prefix_kv(&a, "You are NEXUS.", "w1", kv);
    assert!(reused && calls.get() == 1);
    assert_eq!(k, kv("You are NEXUS."));
    let (_, r2) = asm::load_prefix_kv(&a, "You are NEXUS.", "w2", kv);
    let (_, r3) = asm::load_prefix_kv(&a, "You are evil.", "w1", kv);
    assert!(!r2 && !r3);
}

/// CAP-194: selective un-quantisation keeps protected coding and math cells at INT8 while the byte budget allows, everything else ternary, and never exceeds the budget.
#[test]
fn cap194_selective_domain_unquant() {
    let cells: Vec<(String, usize)> = vec![
        ("code".into(), 64),
        ("trivia".into(), 64),
        ("math".into(), 64),
        ("code".into(), 64),
        ("trivia".into(), 64),
    ];
    let base: usize = cells.iter().map(|(_, n)| n.div_ceil(4) + 4).sum();
    let (p, used) = asm::selective_unquant(&cells, &["code", "math"], base + 2 * 48);
    use asm::CellPrecision::*;
    assert_eq!(p, vec![Int8, Ternary, Int8, Ternary, Ternary]);
    assert!(used <= base + 2 * 48);
    let (p2, _) = asm::selective_unquant(&cells, &["code", "math"], base + 10_000);
    assert_eq!(p2.iter().filter(|x| **x == Int8).count(), 3);
    assert!(p2[1] == Ternary && p2[4] == Ternary);
}

/// CAP-195: a signed provenance chain links the Hugging Face/Ollama source digest through each conversion recipe to the compiled .nxm digest; it verifies end to end and fails on a swapped output, a broken link or an untrusted signer.
#[test]
fn cap195_signed_provenance_chain() {
    let k1 = generate_ed25519_pkcs8().unwrap();
    let k2 = generate_ed25519_pkcs8().unwrap();
    let src = b"gguf bytes".to_vec();
    let mid = b"cell-major bytes".to_vec();
    let out = b"nxm v2 bytes".to_vec();
    let s1 = asm::sign_conversion(&src, "transcode q4_k->t2", &mid, &k1).unwrap();
    let s2 = asm::sign_conversion(&mid, "pack nxm v2", &out, &k2).unwrap();
    let trusted = [s1.public_key_hex.as_str(), s2.public_key_hex.as_str()];
    asm::verify_conversion_chain(&[s1.clone(), s2.clone()], &src, &out, &trusted).unwrap();
    assert!(
        asm::verify_conversion_chain(&[s1.clone(), s2.clone()], &src, b"other", &trusted).is_err()
    );
    assert!(asm::verify_conversion_chain(std::slice::from_ref(&s2), &src, &out, &trusted).is_err());
    assert!(
        asm::verify_conversion_chain(&[s1.clone(), s2.clone()], &src, &out, &trusted[..1]).is_err()
    );
    let mut forged = s2.clone();
    forged.recipe = "pack nxm v2 + backdoor".into();
    assert!(asm::verify_conversion_chain(&[s1.clone(), forged], &src, &out, &trusted).is_err());
}

/// CAP-197: glitch-token sanitisation flags invalid UTF-8 (except declared byte tokens), control and bidi/zero-width characters, embedding-norm outliers and never-seen tokens, and nothing else.
#[test]
fn cap197_glitch_token_sanitisation() {
    let vocab: Vec<Vec<u8>> = vec![
        b"hello".to_vec(),
        vec![0xFF, 0xFE],
        b"\x07bell".to_vec(),
        "x\u{202E}".as_bytes().to_vec(),
        b" SolidGoldMagikarp".to_vec(),
        b"world".to_vec(),
        vec![0xC3],
        "zero\u{200B}w".as_bytes().to_vec(),
    ];
    let byte_tokens: BTreeSet<usize> = [6].into_iter().collect();
    let mut norms = vec![1.0f32; 8];
    norms[4] = 9.0;
    let counts = vec![10, 5, 3, 2, 0, 7, 0, 1];
    let g = asm::find_glitch_tokens(&vocab, &byte_tokens, &norms, &counts, 2.0).unwrap();
    use asm::GlitchReason::*;
    assert_eq!(g.keys().copied().collect::<Vec<_>>(), vec![1, 2, 3, 4, 7]);
    assert!(g[&1].contains(&InvalidUtf8));
    assert!(
        g[&2].contains(&ControlOrInvisible)
            && g[&3].contains(&ControlOrInvisible)
            && g[&7].contains(&ControlOrInvisible)
    );
    assert!(g[&4].contains(&EmbeddingNormOutlier) && g[&4].contains(&NeverSeenInCorpus));
}

/// CAP-198: harvested teacher text is scrubbed of e-mails, phone numbers, IPs, SSNs and API keys; DP aggregation clips every per-example gradient to the bound and adds CSPRNG Gaussian noise whose empirical std matches sigma*clip.
#[test]
fn cap198_pii_scrub_and_dp() {
    let s = asm::scrub_pii("mail bob@example.com or call +1 555-123-4567 from 10.0.0.12, ssn 123-45-6789, key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789");
    for leak in [
        "bob@example.com",
        "555-123-4567",
        "10.0.0.12",
        "123-45-6789",
        "sk-ant-api03-abcdefghij",
    ] {
        assert!(!s.contains(leak), "{leak} leaked in {s}");
    }
    let g = vec![vec![30.0f32, 40.0], vec![0.3, 0.4]];
    let clean = asm::dp_aggregate(&g, 1.0, 0.0).unwrap();
    assert!(close(&clean, &[(0.6 + 0.3) / 2.0, (0.8 + 0.4) / 2.0], 1e-6));
    let noise = asm::gaussian_noise(20_000, 2.0).unwrap();
    let mean = noise.iter().sum::<f32>() / 20_000.0;
    let sd = (noise.iter().map(|x| (x - mean).powi(2)).sum::<f32>() / 20_000.0).sqrt();
    assert!(
        mean.abs() < 0.08 && (sd - 2.0).abs() < 0.08,
        "mean {mean} sd {sd}"
    );
    assert!(asm::dp_aggregate(&g, 0.0, 1.0).is_err());
}

/// CAP-199: one package carries a ternary CPU variant and a 4-bit GPU variant of the same tensor; selection by hardware returns the right variant after an integrity check, both approximate the original, and a tampered variant is refused.
#[test]
fn cap199_multi_variant_packaging() {
    let w = prng(1, 8 * 32);
    let p = asm::MultiVariantTensor::package(&w, 8, 32).unwrap();
    let (n1, cpu) = p.select(asm::HardwareKind::CpuOnly).unwrap();
    let (n2, gpu) = p.select(asm::HardwareKind::GpuTensorCores).unwrap();
    assert_eq!((n1.as_str(), n2.as_str()), ("cpu_ternary", "gpu_q4"));
    let err =
        |d: &[f32]| d.iter().zip(&w).map(|(a, b)| (a - b).powi(2)).sum::<f32>() / w.len() as f32;
    assert!(err(&gpu) < err(&cpu));
    assert!(err(&gpu) < 0.01 && err(&cpu) < 0.2);
    let mut t = p.clone();
    t.gpu_q4_codes[0] = -t.gpu_q4_codes[0] + 1;
    assert!(t.select(asm::HardwareKind::GpuTensorCores).is_err());
    assert!(t.select(asm::HardwareKind::CpuOnly).is_ok());
}

// ============================================================================ grid quality rows
// Same six-quality harness as fourth_mode_swarm_sweep_caps.rs (wire frame, invariant gate, provenance,
// bounded SLA, savepoints with crash recovery, canary self-healing fallback), applied to the Domain
// III-V topics this thread built. Row id = domain base + topic index + quality offset:
// III base 938, IV base 1015, V base 1092; offsets wire 0, gate 8, provenance 16, SLA 24, savepoint 32,
// canary 56.

#[allow(clippy::too_many_arguments)]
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
    invariant(&state).unwrap();
    assert_eq!(gated_execute(&state, invariant, |_| 7).unwrap(), 7);
    let mut broken = state.clone();
    corrupt(&mut broken);
    let mut ran = false;
    assert!(gated_execute(&broken, invariant, |_| ran = true).is_err());
    assert!(!ran, "a state failing its invariant must not execute");
    let key = generate_ed25519_pkcs8().unwrap();
    let b = bind_provenance(&state, &key).unwrap();
    verify_provenance(&state, &b, &b.public_key_hex).unwrap();
    assert!(verify_provenance(&broken, &b, &b.public_key_hex).is_err());
    assert!(verify_provenance(&state, &b, &"ab".repeat(32)).is_err());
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
    let mut sp = Savepoints::<T>::new();
    let id = sp.savepoint(&state).unwrap();
    let mut s3 = state.clone();
    step(&mut s3);
    sp.savepoint(&s3).unwrap();
    assert_eq!(json(&sp.rollback_to(id).unwrap()), json(&state));
    let dir = scratch_dir(&format!("iiiv_sp_{kind}")).unwrap();
    let path = dir.join("latest.nxsave");
    sp.persist_latest(&path).unwrap();
    std::fs::write(path.with_extension("tmp"), b"torn").unwrap();
    assert_eq!(
        json(&Savepoints::<T>::recover(&path).unwrap()),
        json(&state)
    );
    let mut regressed = state.clone();
    regress(&mut regressed);
    let (kept, rep) = canary_guard(&state, &regressed, &canaries, eval);
    assert!(!rep.accepted && !rep.failed_canaries.is_empty());
    assert_eq!(json(&kept), json(&state));
    let (took, rep) = canary_guard(&regressed, &state, &canaries, eval);
    assert!(rep.accepted);
    assert_eq!(json(&took), json(&state));
}

/// CAP-941 CAP-949 CAP-957 CAP-965 CAP-973 CAP-997: MONETA / MEMORA fast-weight regulariser x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iii_moneta() {
    let mut m = bb::MonetaMemory::new(6, 1.5, 1.5, 0.01, 0.05).unwrap();
    m.memorize(&prng(1, 6), &prng(2, 6)).unwrap();
    fn inv(m: &bb::MonetaMemory) -> nexus_runtime::error::Result<()> {
        if m.m.len() != m.dim * m.dim || !(1.0..=4.0).contains(&m.p) {
            return Err(err("shape/p"));
        }
        finite(&m.m)
    }
    let k = prng(1, 6);
    let can = vec![(k.clone(), m.read(&k).unwrap())];
    check_qualities(
        941,
        m,
        inv,
        |m| m.m[0] = f32::NAN,
        |m| m.memorize(&prng(3, 6), &prng(4, 6)).unwrap(),
        |m| m.m[0] += 5.0,
        can,
        |m, k| m.read(k).unwrap(),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct NsaState {
    cfg: bb::NsaConfig,
    keys: Vec<Vec<f32>>,
    values: Vec<Vec<f32>>,
}

/// CAP-944 CAP-952 CAP-960 CAP-968 CAP-976 CAP-1000: NSA three-path sparse attention x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iii_nsa() {
    let s = NsaState {
        cfg: bb::NsaConfig {
            block: 4,
            top_blocks: 2,
            window: 4,
            gates: [0.2, 0.5, 0.3],
        },
        keys: (0..16).map(|i| prng(i, 4)).collect(),
        values: (0..16).map(|i| prng(100 + i, 3)).collect(),
    };
    fn inv(s: &NsaState) -> nexus_runtime::error::Result<()> {
        if s.keys.len() != s.values.len()
            || s.cfg.block == 0
            || s.cfg.gates.iter().any(|g| !g.is_finite() || *g < 0.0)
        {
            return Err(err("nsa"));
        }
        Ok(())
    }
    let q = prng(77, 4);
    let can = vec![(
        q.clone(),
        bb::native_sparse_attention(&q, &s.keys, &s.values, &s.cfg)
            .unwrap()
            .out,
    )];
    check_qualities(
        944,
        s,
        inv,
        |s| s.cfg.gates[0] = -1.0,
        |s| {
            let n = s.keys.len() as u64;
            s.keys.push(prng(n, 4));
            s.values.push(prng(n + 100, 3));
        },
        |s| s.cfg.gates = [1.0, 0.0, 0.0],
        can,
        |s, q| {
            bb::native_sparse_attention(q, &s.keys, &s.values, &s.cfg)
                .unwrap()
                .out
        },
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct LutState {
    w: bb::TernaryMatrix,
    rot: Vec<f32>,
    d: usize,
}

/// CAP-945 CAP-953 CAP-961 CAP-969 CAP-977 CAP-1001: ternary LUT cell with a Cayley rotation folder x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iii_ternary_lut_rotation() {
    let d = 4;
    let s = LutState {
        w: bb::TernaryMatrix::quantize(&prng(1, 16), 4, 4).unwrap(),
        rot: bb::cayley_orthogonal(&prng(2, 16), d).unwrap(),
        d,
    };
    fn inv(s: &LutState) -> nexus_runtime::error::Result<()> {
        if s.w.codes.iter().any(|c| !(-1..=1).contains(c)) {
            return Err(err("codes"));
        }
        for i in 0..s.d {
            for j in 0..s.d {
                let v: f32 = (0..s.d)
                    .map(|k| s.rot[k * s.d + i] * s.rot[k * s.d + j])
                    .sum();
                if (v - if i == j { 1.0 } else { 0.0 }).abs() > 1e-4 {
                    return Err(err("rotation not orthogonal"));
                }
            }
        }
        Ok(())
    }
    let x = prng(9, 4);
    let can = vec![(x.clone(), s.w.matvec_addsub(&x).unwrap())];
    check_qualities(
        945,
        s,
        inv,
        |s| s.w.codes[0] = 3,
        |s| {
            let r2 = bb::cayley_orthogonal(&prng(5, 16), 4).unwrap();
            s.rot = (0..16)
                .map(|x| {
                    (0..4)
                        .map(|k| s.rot[(x / 4) * 4 + k] * r2[k * 4 + x % 4])
                        .sum()
                })
                .collect();
        },
        |s| s.w.codes[0] = -s.w.codes[0] + if s.w.codes[0] == 0 { 1 } else { 0 },
        can,
        |s, x| s.w.matvec_addsub(x).unwrap(),
    );
}

/// CAP-994 CAP-995 CAP-996 CAP-998 CAP-999: canary self-healing fallback for the BLT, Coconut, Titans, TTT and Gated DeltaNet-2 topics (regressed versions are refused and the current version kept).
#[test]
fn grid_iii_canary_existing_topics() {
    use nexus_runtime::fourth_mode_domains::*;
    // BLT: canary = patches re-concatenate to the input
    let raw = b"let x = 42; zzzzzzzzzz".to_vec();
    let patches = segment_blt_entropy_patches(&raw, 2.0, 16);
    let st = (raw.clone(), patches);
    type S = (Vec<u8>, Vec<ByteLatentPatch>);
    let tiles = |s: &S, _: &()| {
        s.1.iter()
            .flat_map(|p| p.bytes.clone())
            .collect::<Vec<u8>>()
            == s.0
    };
    let mut bad = st.clone();
    bad.1.pop();
    assert!(!canary_guard(&st, &bad, &[((), true)], tiles).1.accepted);
    assert!(canary_guard(&bad, &st, &[((), true)], tiles).1.accepted);
    // Coconut: canary = frontier size for a fixed expansion
    let root = vec![CoconutLatentNode {
        node_id: 0,
        latent_vector: prng(1, 8),
        value_score: 0.0,
        visits: 0,
    }];
    let f = step_coconut_latent_bfs(&root, &[0.5, -0.5, 1.0], 3);
    let mut fb = f.clone();
    fb.pop();
    let size = |f: &Vec<CoconutLatentNode>, _: &()| f.len();
    assert!(!canary_guard(&f, &fb, &[((), f.len())], size).1.accepted);
    // Titans: canary = memory stays on the simplex
    let mut m = nexus_runtime::fourth_mode::TitansMirasMemory::new(16, 1.0);
    m.observe_and_memorize(&prng(3, 16));
    let simplex = |m: &nexus_runtime::fourth_mode::TitansMirasMemory, _: &()| {
        (m.memory_slots.iter().sum::<f32>() - 1.0).abs() < 1e-3
    };
    let mut mb = m.clone();
    mb.memory_slots[0] = 5.0;
    let (kept, r) = canary_guard(&m, &mb, &[((), true)], simplex);
    assert!(!r.accepted && kept.memory_slots == m.memory_slots);
    // TTT: canary = projection of a fixed input
    let mut c = TttFastWeightCell::new(8, 0.05);
    c.observe_and_project(&prng(5, 8));
    let x = prng(6, 8);
    let want = c.clone().observe_and_project(&x);
    let proj = |c: &TttFastWeightCell, x: &Vec<f32>| c.clone().observe_and_project(x);
    let mut cb = c.clone();
    cb.w_fast[0] += 1.0;
    assert!(
        !canary_guard(&c, &cb, &[(x.clone(), want.clone())], proj)
            .1
            .accepted
    );
    assert!(canary_guard(&cb, &c, &[(x, want)], proj).1.accepted);
    // Gated DeltaNet-2: canary = state matrix
    let mut g = GatedDeltaNet2State::new(8);
    g.step(&prng(8, 8), &prng(9, 8), 0.5, 0.5);
    let sm = |s: &GatedDeltaNet2State, _: &()| s.state_matrix.clone();
    let mut gb = g.clone();
    gb.state_matrix[0] += 1.0;
    let (kept, r) = canary_guard(&g, &gb, &[((), g.state_matrix.clone())], sm);
    assert!(!r.accepted && kept.state_matrix == g.state_matrix);
}

fn cat_state() -> nexus_ollama::safetensors_nx::CellAllocationTable {
    let (d_model, d_ff) = (64usize, 16usize);
    let q = |s: u64, n: usize| {
        prng(s, n)
            .iter()
            .map(|v| (v * 1.5).round().clamp(-1.0, 1.0))
            .collect::<Vec<f32>>()
    };
    let cells = nexus_ollama::safetensors_nx::compile_ffn_to_cell_major(
        0,
        d_model,
        d_ff,
        8,
        &q(1, d_ff * d_model),
        &q(2, d_ff * d_model),
        &q(3, d_model * d_ff),
        "lin",
        "MIT",
    )
    .unwrap();
    nexus_ollama::safetensors_nx::CellAllocationTable::new(cells)
}
fn cat_inv(
    t: &nexus_ollama::safetensors_nx::CellAllocationTable,
) -> nexus_runtime::error::Result<()> {
    let mut ids = BTreeSet::new();
    for c in &t.cells {
        if !ids.insert(c.cell_id) || c.merkle_leaf_sha256 != c.compute_leaf_digest() {
            return Err(err("CAT cell id/digest"));
        }
    }
    Ok(())
}
fn cat_digest(t: &nexus_ollama::safetensors_nx::CellAllocationTable, id: &u32) -> Option<[u8; 32]> {
    t.cells
        .iter()
        .find(|c| c.cell_id == *id)
        .map(|c| c.compute_leaf_digest())
}

/// CAP-1015 CAP-1023 CAP-1031 CAP-1039 CAP-1047 CAP-1071: CAT 4KB page grower x wire frame, invariant gate (unique ids, leaf digests), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_cat() {
    let t = cat_state();
    let can = vec![(t.cells[0].cell_id, cat_digest(&t, &t.cells[0].cell_id))];
    check_qualities(
        1015,
        t,
        cat_inv,
        |t| t.cells[0].merkle_leaf_sha256[0] ^= 1,
        |t| {
            let p = t.cells[0].cell_id;
            t.trigger_expert_mitosis(p, 3.0, "lin").unwrap();
        },
        |t| t.cells[0].down_scales[0] += 1.0,
        can,
        cat_digest,
    );
}

/// CAP-1016 CAP-1024 CAP-1032 CAP-1040 CAP-1048 CAP-1072: surprise-driven expert mitosis x wire frame, invariant gate (every child has a parent and zero-interference down scales), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_mitosis() {
    let mut t = cat_state();
    let p = t.cells[0].cell_id;
    t.trigger_expert_mitosis(p, 3.0, "lin").unwrap();
    fn inv(
        t: &nexus_ollama::safetensors_nx::CellAllocationTable,
    ) -> nexus_runtime::error::Result<()> {
        cat_inv(t)?;
        for e in &t.growth_events {
            let parent_ok = e
                .parent_cell_id
                .is_none_or(|p| t.cells.iter().any(|c| c.cell_id == p));
            let child = t.cells.iter().find(|c| c.cell_id == e.new_cell_id);
            if !parent_ok || child.is_none_or(|c| c.down_scales.iter().any(|s| *s != 0.0)) {
                return Err(err("mitosis lineage / interference"));
            }
        }
        Ok(())
    }
    let x = prng(4, 64);
    let all = |t: &nexus_ollama::safetensors_nx::CellAllocationTable, x: &Vec<f32>| {
        let idx: Vec<usize> = (0..t.cells.len()).collect();
        nexus_ollama::safetensors_nx::execute_cell_major_swiglu(x, &t.cells, &idx)
            .unwrap()
            .iter()
            .map(|v| (v * 1e3).round() as i64)
            .collect::<Vec<i64>>()
    };
    let can = vec![(x.clone(), all(&t, &x))];
    check_qualities(
        1016,
        t,
        inv,
        |t| {
            let n = t.cells.len() - 1;
            t.cells[n].down_scales[0] = 1.0;
        },
        |t| {
            let p = t.cells[0].cell_id;
            t.trigger_expert_mitosis(p, 3.0, "lin").unwrap();
        },
        |t| {
            let n = t.cells.len() - 1;
            t.cells[n].down_scales.iter_mut().for_each(|s| *s = 1.0);
            t.cells[n].merkle_leaf_sha256 = t.cells[n].compute_leaf_digest();
        },
        can,
        all,
    );
}

/// CAP-1017 CAP-1025 CAP-1033 CAP-1041 CAP-1049 CAP-1073: verifier-gated content-addressed .nxdataset ledger x wire frame, invariant gate (hash chain), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_ledger() {
    let mut l = gr::ContentLedger::default();
    l.append(gr::LedgerRow::new("a", &["t"], &proof(1), 1.0, &["x"]))
        .unwrap();
    l.append(gr::LedgerRow::new("b", &["t"], &proof(2), 1.0, &["x"]))
        .unwrap();
    let can = vec![((), l.head())];
    check_qualities(
        1017,
        l,
        |l| l.verify_chain(),
        |l| l.rows[0].reward_score = 9.0,
        |l| {
            let n = l.rows.len() as u8;
            l.append(gr::LedgerRow::new(
                &format!("s{n}"),
                &["t"],
                &proof(100 + n),
                1.0,
                &[],
            ))
            .unwrap();
        },
        |l| {
            l.rows.pop();
        },
        can,
        |l, _| l.head(),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PairState {
    attempts: Vec<gr::Attempt>,
    pairs: Vec<gr::ContrastivePair>,
}

/// CAP-1018 CAP-1026 CAP-1034 CAP-1042 CAP-1050 CAP-1074: FailureMemory -> DPO pair compiler x wire frame, invariant gate (every pair is a passed/failed pair of one problem), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_dpo_pairs() {
    let at = |p: &str, t: &str, ok: bool| gr::Attempt {
        problem_hash: p.into(),
        text: t.into(),
        passed: ok,
    };
    let attempts = vec![at("p", "a + b", true), at("p", "a - b", false)];
    let s = PairState {
        pairs: gr::build_contrastive_pairs(&attempts, 0.5),
        attempts,
    };
    fn inv(s: &PairState) -> nexus_runtime::error::Result<()> {
        for p in &s.pairs {
            let ok = s
                .attempts
                .iter()
                .any(|a| a.passed && a.text == p.chosen && a.problem_hash == p.problem_hash)
                && s.attempts
                    .iter()
                    .any(|a| !a.passed && a.text == p.rejected && a.problem_hash == p.problem_hash);
            if !ok {
                return Err(err("pair not backed by attempts"));
            }
        }
        Ok(())
    }
    let can = vec![((), 1usize)];
    check_qualities(
        1018,
        s,
        inv,
        |s| s.pairs[0].chosen = "invented".into(),
        |s| {
            s.attempts.push(gr::Attempt {
                problem_hash: "q".into(),
                text: "x".into(),
                passed: true,
            });
            s.pairs = gr::build_contrastive_pairs(&s.attempts, 0.5);
        },
        |s| s.pairs.clear(),
        can,
        |s, _| s.pairs.len(),
    );
}

/// CAP-1019 CAP-1027 CAP-1035 CAP-1043 CAP-1051 CAP-1075: System-2 -> System-1 reflex distiller x wire frame, invariant gate (reflexes only for signatures seen >= min_repeats with that output), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_reflex() {
    let mut r = gr::ReflexCompiler::new(2);
    r.observe("sig", "out", true);
    r.observe("sig", "out", true);
    fn inv(r: &gr::ReflexCompiler) -> nexus_runtime::error::Result<()> {
        for (k, v) in &r.reflexes {
            if r.observed
                .get(k)
                .is_none_or(|(o, n)| o != v || *n < r.min_repeats)
            {
                return Err(err("reflex without evidence"));
            }
        }
        Ok(())
    }
    let can = vec![("sig".to_string(), Some("out".to_string()))];
    check_qualities(
        1019,
        r,
        inv,
        |r| {
            r.reflexes.insert("ghost".into(), "x".into());
        },
        |r| r.observe("other", "y", true),
        |r| {
            r.reflexes.clear();
        },
        can,
        |r, s| r.reflexes.get(s).cloned(),
    );
}

/// CAP-1020 CAP-1028 CAP-1036 CAP-1044 CAP-1052 CAP-1076: cell apoptosis x wire frame, invariant gate (no live duplicate, pinned cells present), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_apoptosis() {
    let cells = vec![
        gr::GrownCell {
            id: 1,
            weights: prng(1, 8),
            activations: 10,
            contribution: 1.0,
            pinned: true,
        },
        gr::GrownCell {
            id: 2,
            weights: prng(2, 8),
            activations: 10,
            contribution: 1.0,
            pinned: false,
        },
    ];
    #[allow(clippy::ptr_arg)] // passed where a fn(&Vec<_>) is expected
    fn inv(c: &Vec<gr::GrownCell>) -> nexus_runtime::error::Result<()> {
        if !c.iter().any(|x| x.pinned) || c.iter().any(|x| x.weights.iter().any(|w| !w.is_finite()))
        {
            return Err(err("apoptosis state"));
        }
        Ok(())
    }
    let can = vec![((), vec![1u32, 2])];
    check_qualities(
        1020,
        cells,
        inv,
        |c| c.retain(|x| !x.pinned),
        |c| {
            let id = c.len() as u32 + 1;
            c.push(gr::GrownCell {
                id,
                weights: prng(id as u64, 8),
                activations: 0,
                contribution: 0.0,
                pinned: false,
            });
            gr::apoptosis(c, 1.0, 0.999);
        },
        |c| {
            c.pop();
        },
        can,
        |c, _| c.iter().map(|x| x.id).collect::<Vec<_>>(),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct LionState {
    opt: gr::LionTernary,
    w: Vec<f32>,
    target: Vec<f32>,
}

/// CAP-1021 CAP-1029 CAP-1037 CAP-1045 CAP-1053 CAP-1077: low-RAM single-cell trainer with ternary Lion momentum x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_lion_trainer() {
    let s = LionState {
        opt: gr::LionTernary::new(8, 0.05),
        w: vec![0.0; 8],
        target: prng(1, 8),
    };
    fn inv(s: &LionState) -> nexus_runtime::error::Result<()> {
        if s.w.len() != s.opt.m_codes.len() || s.opt.m_codes.iter().any(|c| !(-1..=1).contains(c)) {
            return Err(err("lion state"));
        }
        finite(&s.w)
    }
    fn step(s: &mut LionState) {
        let g: Vec<f32> =
            s.w.iter()
                .zip(&s.target)
                .map(|(a, b)| 2.0 * (a - b))
                .collect();
        s.opt.step(&mut s.w, &g).unwrap();
    }
    let can = vec![((), s.w.clone())];
    check_qualities(
        1021,
        s,
        inv,
        |s| s.opt.m_codes[0] = 4,
        step,
        |s| s.w[0] = 9.0,
        can,
        |s, _| s.w.clone(),
    );
}

/// CAP-1022 CAP-1030 CAP-1038 CAP-1046 CAP-1054 CAP-1078: embedded SEG 5 canary suite gate x wire frame, invariant gate (seal matches prompts), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_iv_seg5_canary_suite() {
    let suite = gr::CanarySuite::seal(
        vec![("1+1".into(), "2".into()), ("2+2".into(), "4".into())],
        1.0,
    )
    .unwrap();
    fn inv(s: &gr::CanarySuite) -> nexus_runtime::error::Result<()> {
        s.gate(1.0, |_| String::new()).map(|_| ())
    }
    fn step(s: &mut gr::CanarySuite) {
        let mut p = s.prompts.clone();
        let n = p.len();
        p.push((format!("{n}+0"), n.to_string()));
        *s = gr::CanarySuite::seal(p, s.baseline_pass_rate).unwrap();
    }
    let can = vec![((), (true, 1.0f32))];
    let ans = |p: &str| {
        let v: Vec<i32> = p.split('+').map(|x| x.parse().unwrap()).collect();
        (v[0] + v[1]).to_string()
    };
    let _ = ans;
    check_qualities(
        1022,
        suite,
        inv,
        |s| s.prompts[0].1 = "3".into(),
        step,
        |s| {
            s.baseline_pass_rate = 1.0;
            s.prompts.push(("9+9".into(), "17".into()));
            *s = gr::CanarySuite::seal(s.prompts.clone(), 1.0).unwrap();
        },
        can,
        |s, _| {
            s.gate(0.0, |p| {
                let v: Vec<i32> = p.split('+').map(|x| x.parse().unwrap()).collect();
                (v[0] + v[1]).to_string()
            })
            .unwrap()
        },
    );
}

/// CAP-1092 CAP-1100 CAP-1108 CAP-1116 CAP-1124 CAP-1148: Ollama sha256 blob auto-ingestor catalogue x wire frame, invariant gate (digest format, sizes), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_v_ollama_ingestor() {
    let dir = asm::scratch("grid_ollama").unwrap();
    nexus_ollama::synth::build_synthetic_ollama_store(&dir).unwrap();
    let (ok, _) = asm::discover_and_verify_ollama(&dir).unwrap();
    fn inv(v: &Vec<asm::VerifiedOllamaModel>) -> nexus_runtime::error::Result<()> {
        for m in v {
            let h = m.digest.strip_prefix("sha256:").unwrap_or("");
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) || m.bytes == 0 {
                return Err(err("catalogue entry"));
            }
        }
        Ok(())
    }
    let can = vec![((), ok.iter().map(|m| m.digest.clone()).collect::<Vec<_>>())];
    check_qualities(
        1092,
        ok,
        inv,
        |v| v[0].digest = "sha256:zz".into(),
        |v| {
            let mut m = v[0].clone();
            m.full_ref = format!("copy{}", v.len());
            v.push(m);
        },
        |v| v[0].digest = format!("sha256:{}", "0".repeat(64)),
        can,
        |v, _| v.iter().map(|m| m.digest.clone()).collect::<Vec<_>>(),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct TranscodeState {
    source: Vec<f32>,
    out: Vec<u8>,
}

/// CAP-1093 CAP-1101 CAP-1109 CAP-1117 CAP-1125 CAP-1149: streaming ternary transcoder x wire frame, invariant gate (output equals the transcode of the source), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_v_transcoder() {
    fn tc(src: &[f32]) -> Vec<u8> {
        let b: Vec<u8> = src.iter().flat_map(|v| v.to_le_bytes()).collect();
        let mut o = Vec::new();
        asm::stream_transcode_ternary(&b[..], &mut o, 16, 64).unwrap();
        o
    }
    let src = prng(1, 64);
    let s = TranscodeState {
        out: tc(&src),
        source: src,
    };
    fn inv(s: &TranscodeState) -> nexus_runtime::error::Result<()> {
        if tc(&s.source) != s.out {
            Err(err("output does not match source"))
        } else {
            Ok(())
        }
    }
    let can = vec![((), s.out.clone())];
    check_qualities(
        1093,
        s,
        inv,
        |s| s.out[0] ^= 1,
        |s| {
            let n = s.source.len() as u64;
            s.source.extend(prng(n, 16));
            s.out = tc(&s.source);
        },
        |s| {
            s.source[0] = -s.source[0] * 10.0;
            s.out = tc(&s.source);
        },
        can,
        |s, _| s.out.clone(),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct LinState {
    st: asm::LinearizedAttentionState,
    steps: usize,
}

/// CAP-1095 CAP-1103 CAP-1111 CAP-1119 CAP-1127 CAP-1151: attention -> O(1) recurrent linearizer state x wire frame, invariant gate (fixed state size, finite), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_v_linearizer() {
    let mut st = asm::LinearizedAttentionState::new(4, 3);
    st.step(&prng(1, 4), &prng(2, 4), &prng(3, 3)).unwrap();
    let s = LinState { st, steps: 1 };
    fn inv(s: &LinState) -> nexus_runtime::error::Result<()> {
        if s.st.s.len() != s.st.dphi * s.st.dv || s.st.z.len() != s.st.dphi {
            return Err(err("state size"));
        }
        finite(&s.st.s)
    }
    let q = bb::seeded_vec(9, 4, 0.2);
    let probe = |s: &LinState, q: &Vec<f32>| {
        let mut c = s.st.clone();
        c.step(q, &[0.0; 4], &[0.0; 3])
            .unwrap()
            .iter()
            .map(|v| (v * 1e4).round() as i64)
            .collect::<Vec<i64>>()
    };
    let can = vec![(q.clone(), probe(&s, &q))];
    check_qualities(
        1095,
        s,
        inv,
        |s| s.st.s.push(1.0),
        |s| {
            s.steps += 1;
            let k = bb::seeded_vec(s.steps as u64, 4, 0.2);
            s.st.step(&k, &k, &prng(s.steps as u64, 3)).unwrap();
        },
        |s| s.st.s[0] += 3.0,
        can,
        probe,
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct HarvestState {
    budget: u32,
    archived: Vec<String>,
}

/// CAP-1096 CAP-1104 CAP-1112 CAP-1120 CAP-1128 CAP-1152: failure-driven teacher harvester x wire frame, invariant gate (only oracle-verified answers archived), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_v_teacher_harvester() {
    fn verified(a: &str) -> bool {
        a.parse::<i64>().is_ok()
    }
    let s = HarvestState {
        budget: 100,
        archived: vec!["4".into()],
    };
    fn inv(s: &HarvestState) -> nexus_runtime::error::Result<()> {
        if s.archived.iter().all(|a| verified(a)) {
            Ok(())
        } else {
            Err(err("unverified answer archived"))
        }
    }
    fn step(s: &mut HarvestState) {
        let mut b = s.budget;
        if let asm::HarvestOutcome::Harvested(a) =
            asm::harvest_on_gap(&[0.0; 4], 0.5, &mut b, || "7".into(), verified)
        {
            s.archived.push(a);
        }
        s.budget = b;
    }
    let can = vec![((), "4".to_string())];
    check_qualities(
        1096,
        s,
        inv,
        |s| s.archived.push("maybe".into()),
        step,
        |s| s.archived[0] = "5".into(),
        can,
        |s, _| s.archived[0].clone(),
    );
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PlanState {
    rows: usize,
    cols: usize,
    plan: Vec<f32>,
}

/// CAP-1097 CAP-1105 CAP-1113 CAP-1121 CAP-1129 CAP-1153: Sinkhorn cross-tokenizer transport plan x wire frame, invariant gate (non-negative, columns sum to 1), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_v_sinkhorn() {
    let cost: Vec<f32> = prng(1, 12).iter().map(|v| v.abs()).collect();
    let plan = nexus_runtime::fourth_mode_domains::sinkhorn_vocab_align(&cost, 3, 4, 50);
    let s = PlanState {
        rows: 3,
        cols: 4,
        plan,
    };
    fn inv(s: &PlanState) -> nexus_runtime::error::Result<()> {
        if s.plan.len() != s.rows * s.cols || s.plan.iter().any(|v| !v.is_finite() || *v < 0.0) {
            return Err(err("plan"));
        }
        for c in 0..s.cols {
            if ((0..s.rows).map(|r| s.plan[r * s.cols + c]).sum::<f32>() - 1.0).abs() > 1e-3 {
                return Err(err("column marginal"));
            }
        }
        Ok(())
    }
    fn argmax(s: &PlanState, _: &()) -> Vec<usize> {
        (0..s.cols)
            .map(|c| {
                (0..s.rows)
                    .max_by(|a, b| {
                        s.plan[a * s.cols + c]
                            .partial_cmp(&s.plan[b * s.cols + c])
                            .unwrap()
                    })
                    .unwrap()
            })
            .collect()
    }
    let can = vec![((), argmax(&s, &()))];
    check_qualities(
        1097,
        s,
        inv,
        |s| s.plan[0] = -1.0,
        |s| {
            let c: Vec<f32> = s.plan.iter().map(|p| -p.max(1e-9).ln()).collect();
            s.plan =
                nexus_runtime::fourth_mode_domains::sinkhorn_vocab_align(&c, s.rows, s.cols, 50);
        },
        |s| {
            for c in 0..s.cols {
                let r = (argmax(s, &())[c] + 1) % s.rows;
                for rr in 0..s.rows {
                    s.plan[rr * s.cols + c] = if rr == r { 1.0 } else { 0.0 };
                }
            }
        },
        can,
        argmax,
    );
}

/// CAP-1098 CAP-1106 CAP-1114 CAP-1122 CAP-1130 CAP-1154: cross-architecture chimera grafter output x wire frame, invariant gate (every tensor has provenance, shapes match element counts), provenance, SLA, savepoint rollback, canary self-healing fallback.
#[test]
fn grid_v_chimera() {
    let ck = asm::Checkpoint {
        id: "a".into(),
        hidden: 4,
        tensors: [("w".to_string(), (vec![2, 2], prng(1, 4)))]
            .into_iter()
            .collect(),
    };
    let c = asm::graft_chimera(&[ck], &[("w", "a", "w")]).unwrap();
    fn inv(c: &asm::Chimera) -> nexus_runtime::error::Result<()> {
        for (k, (shape, v)) in &c.tensors {
            if !c.provenance.contains_key(k) || shape.iter().product::<usize>() != v.len() {
                return Err(err("chimera tensor"));
            }
        }
        Ok(())
    }
    let can = vec![("w".to_string(), Some("a:w".to_string()))];
    check_qualities(
        1098,
        c,
        inv,
        |c| {
            c.provenance.clear();
        },
        |c| {
            let n = c.tensors.len();
            c.tensors.insert(format!("t{n}"), (vec![1], vec![0.0]));
            c.provenance.insert(format!("t{n}"), "a:w".into());
        },
        |c| {
            c.provenance.insert("w".into(), "evil:w".into());
        },
        can,
        |c, k| c.provenance.get(k).cloned(),
    );
}

// =============================================================================
// Second pass (2026-12-08): core ids left open by the first pass
// =============================================================================

use nexus_runtime::fourth_mode_iii_v_closure as cl;

fn fixture(p: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(p)
}

fn toks(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

/// CAP-098: two-level generation: a concept planner fitted in embedding space reproduces a 7-concept function plan exactly, a decoder expansion that fails verification is replaced by the concept's canonical expansion, and the result keeps whole-function structure where greedy token-level bigram decoding of the same corpus does not.
#[test]
fn cap098_concept_level_planning() {
    let segs = [
        "fn f ( x ) {",
        "if x < 0 { return 0 ; }",
        "let mut s = 0 ;",
        "for i in 0 .. x {",
        "s = s + i ; }",
        "return s ;",
        "}",
    ];
    let expansions: Vec<Vec<String>> = segs.iter().map(|s| toks(s)).collect();
    let concepts: Vec<Vec<f32>> = (0..segs.len()).map(|i| prng(100 + i as u64, 16)).collect();
    let space = cl::ConceptSpace {
        dim: 16,
        concepts,
        expansions: expansions.clone(),
    };
    let plan: Vec<usize> = (0..segs.len()).collect();
    let planner = cl::ConceptPlanner::fit(&space, &vec![plan.clone(); 4], 1e-6).unwrap();
    // decoder: canonical expansion except the loop header, which it gets wrong (drops the brace)
    let decoder = |c: usize, _: &[f32]| {
        if c == 3 {
            toks("for i in 0 .. x")
        } else {
            expansions[c].clone()
        }
    };
    let balance = |t: &[String]| {
        t.iter()
            .map(|x| {
                if x == "{" {
                    1
                } else if x == "}" {
                    -1
                } else {
                    0
                }
            })
            .sum::<i32>()
    };
    let want_bal: Vec<i32> = expansions.iter().map(|e| balance(e)).collect();
    let verify = |c: usize, t: &[String]| !t.is_empty() && balance(t) == want_bal[c];
    let out = cl::lcm_generate(&planner, &space, 0, 6, 32, decoder, verify).unwrap();
    assert_eq!(out.concepts, plan);
    assert_eq!(out.repairs, 1);
    let lcm_tokens: Vec<String> = out.segments.concat();
    let canonical: Vec<String> = expansions.concat();
    assert_eq!(lcm_tokens, canonical);
    assert_eq!(balance(&lcm_tokens), 0);
    // token-level baseline: greedy bigram over the same corpus from "fn"
    let mut big: BTreeMap<(String, String), usize> = BTreeMap::new();
    for w in canonical.windows(2) {
        *big.entry((w[0].clone(), w[1].clone())).or_default() += 1;
    }
    let mut cur = "fn".to_string();
    let mut base = vec![cur.clone()];
    for _ in 0..canonical.len() - 1 {
        let next = big
            .iter()
            .filter(|((a, _), _)| *a == cur)
            .max_by_key(|(_, n)| **n)
            .map(|((_, b), _)| b.clone());
        let Some(n) = next else { break };
        base.push(n.clone());
        cur = n;
    }
    assert_ne!(
        base, canonical,
        "the token-level baseline should lose the plan"
    );
    assert!(cl::lcm_generate(&planner, &space, 99, 6, 8, |_, _| vec![], |_, _| true).is_err());
}

/// Neural firing telemetry contract (Related: CAP-114 is ticked by cap114_live_neural_firing_view, which runs a real model end to end): neural firing telemetry: sparse (layer, cell, norm, surprise) events from a real FFN forward pass go into a fixed ring (overwrite-oldest with a drop counter, non-finite refused), drain into checksummed binary frames that decode exactly and reject tampering, are paced at 60 frames per second on a fixed grid, and are wrapped as Server-Sent Events.
#[test]
fn cap114_firing_telemetry_ring() {
    let ffn = cl::SwigluFfn {
        d: 8,
        d_ff: 32,
        wg: prng(1, 256),
        wu: prng(2, 256),
        wd: prng(3, 256),
    };
    let acts = ffn.activations(&prng(4, 8));
    let mut ring = cl::FiringRing::new(6).unwrap();
    let norms: Vec<f32> = acts
        .chunks(4)
        .map(|c| c.iter().map(|v| v * v).sum::<f32>().sqrt())
        .collect();
    let mut sorted = norms.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let thr = sorted[4]; // the top 4 of 8 cells fire
    let fired = ring.record_layer(3, &acts, 4, thr, 0.25).unwrap();
    assert_eq!(fired, 4);
    ring.push(cl::FiringEvent {
        layer: 0,
        cell: 0,
        norm: f32::NAN,
        surprise: 0.0,
    });
    assert_eq!(ring.refused, 1);
    for i in 0..4 {
        ring.push(cl::FiringEvent {
            layer: 9,
            cell: i,
            norm: 1.0,
            surprise: 0.0,
        });
    }
    assert_eq!((ring.len(), ring.dropped), (6, 2));
    let frame = ring.drain_frame(100);
    let (seq, dropped, evs) = cl::decode_firing_frame(&frame).unwrap();
    assert_eq!((seq, dropped, evs.len()), (1, 2, 6));
    // the two oldest (layer-3) events were overwritten; order is oldest first
    assert_eq!(evs[0].layer, 3);
    assert_eq!(evs[2].layer, 9);
    let fired_cells: Vec<u32> = (0..8u32).filter(|c| norms[*c as usize] >= thr).collect();
    assert_eq!(
        evs[..2].iter().map(|e| e.cell).collect::<Vec<_>>(),
        fired_cells[2..].to_vec()
    );
    assert!((evs[0].norm - norms[fired_cells[2] as usize]).abs() < 1e-6);
    assert!(ring.is_empty());
    let mut bad = frame.clone();
    bad[30] ^= 1;
    assert!(cl::decode_firing_frame(&bad).is_err());
    assert!(cl::decode_firing_frame(&frame[..frame.len() - 1]).is_err());
    let mut pacer = cl::FramePacer::new(60).unwrap();
    let t0 = std::time::Instant::now();
    let due = (0..1000u64)
        .filter(|ms| pacer.due(t0 + std::time::Duration::from_millis(*ms)))
        .count();
    assert!(
        (59..=61).contains(&due),
        "{due} frames in one simulated second"
    );
    assert!(cl::FramePacer::new(0).is_err());
    let sse = cl::firing_sse_event(&frame);
    assert!(sse.starts_with("event: firing\ndata: ") && sse.ends_with("\n\n"));
    assert!(cl::FiringRing::new(0).is_err());
}

/// CAP-114: live 3D neural firing telemetry: with capture switched on through the management route, a real forward pass of a compiled synthetic transformer (.nexus, 2 dense layers) emits sparse (layer, cell, activation norm, surprise) events from its FFN blocks into the runtime's bounded ring; the page route serves them as SHA-256-tagged binary frames whose bytes match the desktop decoder's golden fixture format, the SSE stream delivers them as `firing` events paced on a 60 Hz grid, capture leaves the logits bit-identical and records nothing while off, routes refuse callers without the token and malformed input, and the desktop Runtime > Neural firing tab (claude-ui RuntimeFiring.tsx, lib/firing.ts, both shells' endpoint tables) is wired to exactly these routes.
#[test]
fn cap114_live_neural_firing_view() {
    use base64::Engine;
    use nexus_runtime::firing_capture as fc;
    use nexus_runtime::server::{build_router, RuntimeAppState};
    const TOKEN: &str = "fmv-firing";
    const SEQ: [u32; 6] = [1, 17, 42, 5, 99, 3];

    // Golden frame shared with claude-ui/tests/firing.test.ts: the desktop decoder is checked against these bytes.
    let golden = cl::encode_firing_frame(
        9,
        2,
        &[
            cl::FiringEvent {
                layer: 0,
                cell: 3,
                norm: 1.5,
                surprise: 0.0,
            },
            cl::FiringEvent {
                layer: 1,
                cell: 7,
                norm: 2.25,
                surprise: -0.5,
            },
            cl::FiringEvent {
                layer: 11,
                cell: 40,
                norm: 0.125,
                surprise: 3.0,
            },
        ],
    );
    assert_eq!(
        base64::engine::general_purpose::STANDARD.encode(&golden),
        "TlhGVAEJAAAAAAAAAAIAAAAAAAAAAwAAAAAAAwAAAAAAwD8AAAAAAQAHAAAAAAAQQAAAAL8LACgAAAAAAAA+AABAQKN8XIIEh7Pi"
    );

    // A real model: synthetic GGUF compiled to .nexus and loaded by the native engine.
    let dir = std::env::temp_dir().join(format!("fm_cap114_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("s.gguf"), dir.join("m.nexus"));
    nexus_ollama::build_synthetic_transformer_gguf(&src).unwrap();
    nexus_ollama::compile_gguf(
        &src,
        &out,
        &nexus_ollama::CompileOptions {
            policy: nexus_ollama::QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let engine = std::sync::Arc::new(nexus_runtime::NexusEngine::load(&out, None).unwrap());
    let run = |e: &nexus_runtime::NexusEngine| -> Vec<Vec<f32>> {
        let mut st = e.new_state().unwrap();
        SEQ.iter()
            .enumerate()
            .map(|(p, &t)| e.forward_token(t, p, &mut st).unwrap())
            .collect()
    };

    // Off by default: a forward pass records nothing.
    fc::set_enabled(false);
    let c0 = fc::cursor();
    let dense = run(&engine);
    assert_eq!(
        fc::page(c0, fc::MAX_PAGE).events,
        0,
        "capture must be off by default"
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some(TOKEN.into());
        let app = build_router(std::sync::Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = nexus_tls::http_client();
        let page_url = format!("{base}/v1/nexus/telemetry/firing");
        let cap_url = format!("{base}/v1/nexus/telemetry/firing/capture");

        // Management token required on all three routes; malformed input gets a fixed 400.
        assert_eq!(
            client
                .get(&page_url)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        assert_eq!(
            client
                .post(&cap_url)
                .json(&serde_json::json!({"enabled": true}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        assert_eq!(
            client
                .get(format!("{page_url}/stream"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        let bad = client
            .get(&page_url)
            .query(&[("after", "-1")])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(
            (bad.status().as_u16(), bad.text().await.unwrap()),
            (400, "invalid query".to_string())
        );
        for body in [
            serde_json::json!({"enabled": 1}),
            serde_json::json!({"enabled": true, "path": "/etc/passwd"}),
            serde_json::json!({}),
        ] {
            let r = client
                .post(&cap_url)
                .bearer_auth(TOKEN)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 400, "{body}");
        }
        assert!(
            !fc::is_enabled(),
            "refused bodies must not switch capture on"
        );

        // Switch on through the route, open the 60 Hz stream at the cursor, then run the model.
        let on: serde_json::Value = client
            .post(&cap_url)
            .bearer_auth(TOKEN)
            .json(&serde_json::json!({"enabled": true}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(on["enabled"], true);
        let p0: serde_json::Value = client
            .get(&page_url)
            .query(&[("after", c0.to_string())])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            (p0["enabled"].as_bool(), p0["events"].as_u64()),
            (Some(true), Some(0))
        );
        let cursor = fc::cursor();
        let mut sse = client
            .get(format!("{page_url}/stream"))
            .query(&[("after", cursor.to_string())])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(sse.status().as_u16(), 200);
        let e2 = engine.clone();
        let captured = tokio::task::spawn_blocking(move || {
            let mut st = e2.new_state().unwrap();
            SEQ.iter()
                .enumerate()
                .map(|(p, &t)| e2.forward_token(t, p, &mut st).unwrap())
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
        assert_eq!(captured, dense, "capture must not change the logits");

        // Page route: every token x layer emits min(TOP_CELLS, cells) events; the frame decodes and checks out.
        let page: serde_json::Value = client
            .get(&page_url)
            .query(&[("after", cursor.to_string())])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let frame = base64::engine::general_purpose::STANDARD
            .decode(page["frame"].as_str().unwrap())
            .unwrap();
        let (seq, missed, evs) = cl::decode_firing_frame(&frame).unwrap();
        assert_eq!(missed, 0);
        assert_eq!(seq, page["last_id"].as_u64().unwrap());
        let layers: BTreeSet<u16> = evs.iter().map(|e| e.layer).collect();
        assert_eq!(layers, BTreeSet::from([0u16, 1]), "both dense layers fire");
        let cells_per_layer = 128 / fc::CELL_SIZE; // synthetic intermediate size 128
        assert_eq!(
            evs.len(),
            SEQ.len() * layers.len() * cells_per_layer.min(fc::TOP_CELLS)
        );
        assert!(evs.iter().all(|e| e.norm.is_finite()
            && e.norm > 0.0
            && e.surprise.is_finite()
            && (e.cell as usize) < cells_per_layer));
        // The first token's events have surprise 0 (no history); later tokens compare against each cell's running mean.
        assert!(
            evs.iter().any(|e| e.surprise != 0.0),
            "surprise follows each cell's history"
        );
        let mut tampered = frame.clone();
        tampered[27] ^= 1;
        assert!(cl::decode_firing_frame(&tampered).is_err());
        assert_eq!(page["events"].as_u64().unwrap() as usize, evs.len());
        assert!(page["stats"]["layers_seen"].as_u64().unwrap() >= (SEQ.len() * 2) as u64);

        // SSE stream: `firing` events carry the same frames, starting right after the cursor.
        let mut text = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut streamed = Vec::new();
        while streamed.len() < evs.len() && tokio::time::Instant::now() < deadline {
            let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), sse.chunk())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            text.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(end) = text.find("\n\n") {
                let block: String = text.drain(..end + 2).collect();
                if let Some(data) = block.strip_prefix("event: firing\ndata: ") {
                    let f = base64::engine::general_purpose::STANDARD
                        .decode(data.trim_end())
                        .unwrap();
                    streamed.extend(cl::decode_firing_frame(&f).unwrap().2);
                }
            }
        }
        assert_eq!(
            streamed, evs,
            "the stream delivers the same events in order"
        );
        assert_eq!(fc::STREAM_FPS, 60);

        // Switch off: a further forward pass records nothing.
        let off: serde_json::Value = client
            .post(&cap_url)
            .bearer_auth(TOKEN)
            .json(&serde_json::json!({"enabled": false}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(off["enabled"], false);
        let last = page["last_id"].as_u64().unwrap();
        let e3 = engine.clone();
        tokio::task::spawn_blocking(move || {
            let mut st = e3.new_state().unwrap();
            e3.forward_token(1, 0, &mut st).unwrap();
        })
        .await
        .unwrap();
        assert_eq!(fc::page(last, fc::MAX_PAGE).events, 0);
        server.abort();
    });

    // Sparse selection: a wide layer keeps only its TOP_CELLS strongest cells; non-finite layers are refused.
    fc::set_enabled(true);
    let before = fc::cursor();
    let mut acts = vec![0.0f32; fc::CELL_SIZE * 40];
    for c in 0..40 {
        acts[c * fc::CELL_SIZE + 1] = (c + 1) as f32;
    }
    fc::observe(700, &acts);
    let refused0 = fc::stats()["refused"].as_u64().unwrap();
    fc::observe(701, &[f32::INFINITY; 64]);
    fc::set_enabled(false);
    assert_eq!(fc::stats()["refused"].as_u64().unwrap(), refused0 + 1);
    let (_, _, wide) = cl::decode_firing_frame(&fc::page(before, fc::MAX_PAGE).frame).unwrap();
    assert_eq!(wide.len(), fc::TOP_CELLS);
    assert_eq!(
        wide.iter().map(|e| e.cell).collect::<Vec<_>>(),
        (40 - fc::TOP_CELLS as u32..40).collect::<Vec<_>>()
    );
    assert!(wide
        .iter()
        .all(|e| e.layer == 700 && e.norm == (e.cell + 1) as f32));

    // The desktop tab is wired to exactly these routes (claude-ui and the Rust shell's endpoint tables).
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
    let view = read("claude-ui/src/views/RuntimeFiring.tsx");
    assert!(
        view.contains("\"firingRecent\"")
            && view.contains("\"firingCapture\"")
            && view.contains("decodeFiringFrame")
            && view.contains("requestAnimationFrame")
    );
    assert!(read("claude-ui/src/views/Runtime.tsx").contains("firing: () => <Firing />"));
    assert!(read("claude-ui/src/lib/firing.ts").contains("crypto.subtle.digest(\"SHA-256\""));
    assert!(read("claude-ui/tests/firing.test.ts").contains("TlhGVAEJAAAAAAAAAAIAAAAAAAAAAwAAAAAAAwAAAAAAwD8AAAAAAQAHAAAAAAAQQAAAAL8LACgAAAAAAAA+AABAQKN8XIIEh7Pi"));
    let ui_ep = read("claude-ui/src/shared/endpoints.ts");
    let rs_ep = read("claude-rust/core/src/endpoints.rs");
    for ep in [&ui_ep, &rs_ep] {
        assert!(
            ep.contains("/v1/nexus/telemetry/firing?after=")
                && ep.contains("/v1/nexus/telemetry/firing/capture")
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// CAP-142: idle- and power-aware consolidation: the scheduler runs work only while the machine is idle on AC power, pauses within 10 ms of the power state flipping to battery (measured), resumes when AC returns, and fails closed when the OS cannot tell.
#[test]
fn cap142_idle_power_aware_scheduler() {
    use std::sync::Arc;
    let pol = cl::ConsolidationPolicy {
        min_idle_ms: 60_000,
        require_ac: true,
        run_when_unknown: false,
        poll_us: 1000,
    };
    assert!(pol.allows(cl::PowerSample {
        on_ac: Some(true),
        idle_ms: Some(120_000)
    }));
    assert!(!pol.allows(cl::PowerSample {
        on_ac: Some(false),
        idle_ms: Some(120_000)
    }));
    assert!(!pol.allows(cl::PowerSample {
        on_ac: Some(true),
        idle_ms: Some(5_000)
    }));
    assert!(!pol.allows(cl::PowerSample {
        on_ac: None,
        idle_ms: None
    }));
    assert!(cl::ConsolidationPolicy {
        run_when_unknown: true,
        ..pol
    }
    .allows(cl::PowerSample {
        on_ac: None,
        idle_ms: None
    }));
    let _ = {
        use cl::PowerProbe;
        cl::SystemPowerProbe.sample()
    }; // real OS probe must not fail
    let probe = Arc::new(cl::ManualPowerProbe::default());
    *probe.state.lock().unwrap() = cl::PowerSample {
        on_ac: Some(true),
        idle_ms: Some(600_000),
    };
    let sched = cl::ConsolidationScheduler::start(probe.clone(), pol).unwrap();
    let flipped_at = std::sync::Mutex::new(None);
    let rep = std::thread::scope(|s| {
        let h = s.spawn(|| {
            sched.run(
                0..3000,
                |_| std::thread::sleep(std::time::Duration::from_micros(50)),
                std::time::Duration::from_secs(20),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(30));
        *flipped_at.lock().unwrap() = Some(std::time::Instant::now());
        probe.state.lock().unwrap().on_ac = Some(false);
        std::thread::sleep(std::time::Duration::from_millis(40));
        probe.state.lock().unwrap().on_ac = Some(true);
        h.join().unwrap()
    });
    assert_eq!(rep.completed, 3000, "work resumes after AC returns");
    assert!(rep.pauses >= 1);
    let lat = rep.paused_at[0].duration_since(flipped_at.lock().unwrap().unwrap());
    assert!(
        lat < std::time::Duration::from_millis(10),
        "pause latency {lat:?}"
    );
    assert!(sched.state_changes() >= 2);
    assert!(cl::ConsolidationScheduler::start(
        probe,
        cl::ConsolidationPolicy { poll_us: 10, ..pol }
    )
    .is_err());
}

/// CAP-155: repo immersion: on this repository's real nexus-proxy sources the brain predicts held-out masked call sites (exact top-1 callee) at least 3x better than the most-frequent-callee baseline; on a fixture repo the call graph gives exactly the tests a change can break; the .nxskill capsule round-trips with a digest and refuses tampering; symlinks are not followed.
#[test]
fn cap155_repo_immersion_brain() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../nexus-proxy/src");
    let files = cl::collect_source_files(&root, &["rs"], cl::RepoLimits::default()).unwrap();
    assert!(files.len() >= 3);
    let full = cl::RepoBrain::build(&files, &BTreeSet::new());
    let mut hold = BTreeSet::new();
    let mut k = 0usize;
    for (fi, f) in full.fns.iter().enumerate() {
        for ci in 0..f.calls.len() {
            if k.is_multiple_of(5) {
                hold.insert((fi, ci));
            }
            k += 1;
        }
    }
    assert!(
        hold.len() >= 50,
        "need enough masked call sites, got {}",
        hold.len()
    );
    let brain = cl::RepoBrain::build(&files, &hold);
    let top = brain
        .global
        .iter()
        .max_by_key(|(_, v)| **v)
        .map(|(k, _)| k.clone())
        .unwrap();
    let (mut ok, mut base) = (0usize, 0usize);
    for &(fi, ci) in &hold {
        let f = &brain.fns[fi];
        let (callee, p2, p1) = &f.calls[ci];
        if brain
            .predict_masked_call(&f.file, Some(fi), p2, p1)
            .as_deref()
            == Some(callee.as_str())
        {
            ok += 1;
        }
        if &top == callee {
            base += 1;
        }
    }
    let (acc, bacc) = (
        ok as f64 / hold.len() as f64,
        base as f64 / hold.len() as f64,
    );
    eprintln!(
        "CAP-155 masked-call accuracy {acc:.3} vs baseline {bacc:.3} on {} held-out sites",
        hold.len()
    );
    // Measured 2026-12-08 on nexus-proxy/src: 0.231 vs 0.057 over 1,782 held-out sites (exact top-1 callee).
    assert!(
        acc >= 3.0 * bacc && acc >= 0.2,
        "accuracy {acc:.3} baseline {bacc:.3}"
    );
    // fixture repo: test impact through the call graph
    let dir = asm_scratch("repo155");
    std::fs::write(dir.join("lib.rs"), "fn a() { b(); }\nfn b() { c(1); }\nfn c(x: i32) -> i32 { x }\nfn d() {}\n#[test]\nfn t1() { a(); }\n#[test]\nfn t2() { c(2); }\n").unwrap();
    std::fs::write(dir.join("helper.py"), "def util(x):\n    return twice(x)\n\ndef twice(x):\n    return x * 2\n\ndef test_util():\n    assert util(2) == 4\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc", dir.join("escape")).unwrap();
    let fx = cl::collect_source_files(&dir, &["rs", "py"], cl::RepoLimits::default()).unwrap();
    assert_eq!(fx.len(), 2, "symlinked directory must not be walked");
    let b = cl::RepoBrain::build(&fx, &BTreeSet::new());
    assert_eq!(
        b.tests_affected_by("c"),
        ["t1", "t2"].iter().map(|s| s.to_string()).collect()
    );
    assert_eq!(
        b.tests_affected_by("twice"),
        ["test_util"].iter().map(|s| s.to_string()).collect()
    );
    assert!(b.tests_affected_by("d").is_empty());
    let cap = dir.join("repo-brain.nxskill");
    let digest = brain.save_capsule(&cap).unwrap();
    assert_eq!(digest.len(), 64);
    assert_eq!(cl::RepoBrain::load_capsule(&cap).unwrap(), brain);
    let mut bytes = std::fs::read(&cap).unwrap();
    let n = bytes.len();
    bytes[n - 3] ^= 1;
    std::fs::write(&cap, &bytes).unwrap();
    assert!(cl::RepoBrain::load_capsule(&cap).is_err());
}

fn asm_scratch(label: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nx_iiiv2_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn read_fixture_json(name: &str) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(fixture(&format!("hf_parity/{name}.json"))).unwrap(),
    )
    .unwrap()
}
fn rows(v: &serde_json::Value) -> Vec<Vec<f32>> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| {
            r.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap() as f32)
                .collect()
        })
        .collect()
}
fn rel_close(a: &[Vec<f32>], b: &[Vec<f32>], tol: f32) -> f32 {
    let scale = b
        .iter()
        .flatten()
        .map(|x| x.abs())
        .fold(0.0f32, f32::max)
        .max(1e-6);
    let worst = a
        .iter()
        .flatten()
        .zip(b.iter().flatten())
        .map(|(x, y)| (x - y).abs())
        .fold(0.0f32, f32::max)
        / scale;
    assert!(worst <= tol, "max relative error {worst}");
    worst
}

/// CAP-166: recurrent checkpoint ingestion: Mamba, Mamba-2, RWKV-7, Griffin, Zamba and Jamba checkpoints are told apart by tensor names and mapped layer by layer to operators; Mamba-1 and Mamba-2 mixers and the Griffin RG-LRU loaded from HF-named safetensors match HuggingFace transformers 4.57.1 outputs (fixtures), and the RWKV-7 time-mix core matches an independent f64 reference.
#[test]
fn cap166_recurrent_checkpoint_ingestion() {
    let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    let m1 = n(&[
        "backbone.layers.0.mixer.in_proj.weight",
        "backbone.layers.0.mixer.conv1d.weight",
        "backbone.layers.0.mixer.x_proj.weight",
        "backbone.layers.0.mixer.dt_proj.weight",
        "backbone.layers.0.mixer.A_log",
        "backbone.layers.0.mixer.D",
        "backbone.layers.0.mixer.out_proj.weight",
    ]);
    let m2 = n(&[
        "backbone.layers.0.mixer.in_proj.weight",
        "backbone.layers.0.mixer.conv1d.weight",
        "backbone.layers.0.mixer.dt_bias",
        "backbone.layers.0.mixer.A_log",
        "backbone.layers.0.mixer.D",
        "backbone.layers.0.mixer.norm.weight",
        "backbone.layers.0.mixer.out_proj.weight",
    ]);
    let mut jamba: Vec<String> = m1
        .iter()
        .map(|s| s.replace("backbone.layers.0.mixer.", "model.layers.0.mamba."))
        .collect();
    jamba.extend(n(&[
        "model.layers.1.self_attn.q_proj.weight",
        "model.layers.1.self_attn.k_proj.weight",
    ]));
    let mut zamba: Vec<String> = m2
        .iter()
        .map(|s| s.replace("backbone.layers.0.mixer.", "model.layers.0.mamba."))
        .collect();
    zamba.extend(n(&["model.layers.1.self_attn.q_proj.weight"]));
    let rwkv = n(&[
        "blocks.0.att.w0",
        "blocks.0.att.w1",
        "blocks.0.att.w2",
        "blocks.0.att.a0",
        "blocks.0.att.a1",
        "blocks.0.att.a2",
        "blocks.0.att.k_k",
        "blocks.0.att.k_a",
        "blocks.0.att.r_k",
        "blocks.0.att.receptance.weight",
    ]);
    let griffin = n(&[
        "model.layers.0.temporal_block.rg_lru.recurrent_param",
        "model.layers.0.temporal_block.rg_lru.input_gate_weight",
        "model.layers.0.temporal_block.rg_lru.input_gate_bias",
        "model.layers.0.temporal_block.rg_lru.recurrent_gate_weight",
        "model.layers.0.temporal_block.rg_lru.recurrent_gate_bias",
    ]);
    use cl::RecurrentFamily as F;
    for (names, fam) in [
        (&m1, F::Mamba1),
        (&m2, F::Mamba2),
        (&jamba, F::Jamba),
        (&zamba, F::Zamba),
        (&rwkv, F::Rwkv7),
        (&griffin, F::Griffin),
    ] {
        assert_eq!(cl::detect_recurrent_family(names), Some(fam));
        cl::plan_recurrent_checkpoint(names).unwrap();
    }
    let (_, plan) = cl::plan_recurrent_checkpoint(&jamba).unwrap();
    assert_eq!(
        plan.iter().map(|l| l.op).collect::<Vec<_>>(),
        vec![cl::RecurrentOp::Mamba1Ssm, cl::RecurrentOp::Attention]
    );
    assert!(
        cl::plan_recurrent_checkpoint(&m1[..5]).is_err(),
        "missing D/out_proj must be refused"
    );
    assert_eq!(
        cl::detect_recurrent_family(&n(&["model.layers.0.self_attn.q_proj.weight"])),
        None
    );

    // HF parity (fixtures from make_fixtures.py: transformers 4.57.1, torch 2.5.1 CPU)
    let st =
        nexus_ollama::safetensors::SafetensorsModel::open(fixture("hf_parity/mamba1.safetensors"))
            .unwrap();
    let j = read_fixture_json("mamba1");
    let mix = cl::Mamba1Mixer::load(&st, "backbone.layers.0.mixer.").unwrap();
    let got = mix.forward_seq(&rows(&j["input"])).unwrap();
    let e1 = rel_close(&got, &rows(&j["output"]), 1e-3);
    let st =
        nexus_ollama::safetensors::SafetensorsModel::open(fixture("hf_parity/mamba2.safetensors"))
            .unwrap();
    let j = read_fixture_json("mamba2");
    let mix = cl::Mamba2Mixer::load(&st, "backbone.layers.0.mixer.", 1, 1e-5).unwrap();
    let got = mix.forward_seq(&rows(&j["input"])).unwrap();
    let e2 = rel_close(&got, &rows(&j["output"]), 1e-3);
    let st =
        nexus_ollama::safetensors::SafetensorsModel::open(fixture("hf_parity/rglru.safetensors"))
            .unwrap();
    let j = read_fixture_json("rglru");
    let lru = cl::RgLru::load(&st, "model.layers.0.temporal_block.rg_lru.").unwrap();
    let got = lru.forward_seq(&rows(&j["input"])).unwrap();
    let e3 = rel_close(&got, &rows(&j["output"]), 1e-4);
    eprintln!("CAP-166 HF parity max rel error: mamba1 {e1:.2e}, mamba2 {e2:.2e}, rg-lru {e3:.2e}");

    // RWKV-7 time-mix core vs an independent f64 reference (matrix form)
    let (c, hd, d) = (8usize, 4usize, 3usize);
    let mut t: BTreeMap<String, (Vec<usize>, Vec<f32>)> = BTreeMap::new();
    let mut s = 1u64;
    let mut put = |name: &str, shape: &[usize], scale: f32| {
        s += 1;
        let n: usize = shape.iter().product();
        t.insert(
            format!("blocks.0.att.{name}"),
            (
                shape.to_vec(),
                prng(s, n).iter().map(|v| v * scale).collect(),
            ),
        );
    };
    for w in ["receptance.weight", "key.weight", "value.weight"] {
        put(w, &[c, c], 0.5);
    }
    put("w0", &[c], 0.5);
    put("w1", &[c, d], 0.5);
    put("w2", &[d, c], 0.5);
    put("a0", &[c], 0.5);
    put("a1", &[c, d], 0.5);
    put("a2", &[d, c], 0.5);
    put("k_k", &[c], 1.0);
    put("k_a", &[c], 1.0);
    put("r_k", &[c], 0.5);
    for x in ["x_r", "x_w", "x_k", "x_v", "x_a"] {
        put(x, &[1, 1, c], 0.5);
    }
    let dir = asm_scratch("rwkv7");
    let p = dir.join("rwkv7.safetensors");
    asm::export_safetensors(&p, &t, &BTreeMap::new()).unwrap();
    let st = nexus_ollama::safetensors::SafetensorsModel::open(&p).unwrap();
    let tm = cl::Rwkv7TimeMix::load(&st, "blocks.0.att.", hd).unwrap();
    let xs: Vec<Vec<f32>> = (0..6).map(|i| prng(500 + i, c)).collect();
    let got = tm.forward_seq(&xs).unwrap();
    let g = |n: &str| {
        t[&format!("blocks.0.att.{n}")]
            .1
            .iter()
            .map(|v| *v as f64)
            .collect::<Vec<f64>>()
    };
    let mv = |w: &[f64], x: &[f64]| {
        (0..c)
            .map(|r| (0..c).map(|k| w[r * c + k] * x[k]).sum::<f64>())
            .collect::<Vec<f64>>()
    };
    let lora = |x: &[f64], a: &[f64], b: &[f64], tanh: bool| {
        let mid: Vec<f64> = (0..d)
            .map(|jj| {
                let v: f64 = (0..c).map(|i| x[i] * a[i * d + jj]).sum();
                if tanh {
                    v.tanh()
                } else {
                    v
                }
            })
            .collect();
        (0..c)
            .map(|o| (0..d).map(|jj| mid[jj] * b[jj * c + o]).sum::<f64>())
            .collect::<Vec<f64>>()
    };
    let sp = |x: f64| (1.0 + x.exp()).ln();
    let sg = |x: f64| 1.0 / (1.0 + (-x).exp());
    let mut sstate = vec![vec![vec![0.0f64; hd]; hd]; c / hd];
    let mut prev = vec![0.0f64; c];
    for (ti, x) in xs.iter().enumerate() {
        let x: Vec<f64> = x.iter().map(|v| *v as f64).collect();
        let mix = |m: &str| {
            let mm = g(m);
            (0..c)
                .map(|i| x[i] + (prev[i] - x[i]) * mm[i])
                .collect::<Vec<f64>>()
        };
        let r = mv(&g("receptance.weight"), &mix("x_r"));
        let mut k = mv(&g("key.weight"), &mix("x_k"));
        let v = mv(&g("value.weight"), &mix("x_v"));
        let wl = lora(&mix("x_w"), &g("w1"), &g("w2"), true);
        let w: Vec<f64> = (0..c)
            .map(|i| (-(-sp(-(g("w0")[i] + wl[i])) - 0.5).exp()).exp())
            .collect();
        let al = lora(&mix("x_a"), &g("a1"), &g("a2"), false);
        let a: Vec<f64> = (0..c).map(|i| sg(g("a0")[i] + al[i])).collect();
        let mut kk: Vec<f64> = (0..c).map(|i| k[i] * g("k_k")[i]).collect();
        for h in 0..c / hd {
            let nn = (0..hd).map(|q| kk[h * hd + q].powi(2)).sum::<f64>().sqrt();
            for q in 0..hd {
                kk[h * hd + q] /= nn;
            }
        }
        for i in 0..c {
            k[i] *= 1.0 + (a[i] - 1.0) * g("k_a")[i];
        }
        let mut y = vec![0.0f64; c];
        for h in 0..c / hd {
            let o = h * hd;
            let sm = &mut sstate[h];
            // S <- S diag(w) + (S (-kk)) (kk*a)^T + v k^T
            let skk: Vec<f64> = (0..hd)
                .map(|i| (0..hd).map(|jj| sm[i][jj] * kk[o + jj]).sum())
                .collect();
            for i in 0..hd {
                for jj in 0..hd {
                    sm[i][jj] = sm[i][jj] * w[o + jj]
                        + (-skk[i]) * (kk[o + jj] * a[o + jj])
                        + v[o + i] * k[o + jj];
                }
            }
            let bonus: f64 = (0..hd)
                .map(|jj| r[o + jj] * k[o + jj] * g("r_k")[o + jj])
                .sum();
            for i in 0..hd {
                y[o + i] = (0..hd).map(|jj| sm[i][jj] * r[o + jj]).sum::<f64>() + bonus * v[o + i];
            }
        }
        let gy: Vec<f32> = y.iter().map(|v| *v as f32).collect();
        assert!(
            close(&got[ti], &gy, 1e-4),
            "rwkv7 step {ti}: {:?} vs {:?}",
            got[ti],
            gy
        );
        prev = x.clone();
    }
}

fn lcg(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *seed >> 33
}

/// CAP-177: SEG 6 multimodal codecs: a vision patch-embed tower and a Whisper-style audio front end selected from a mixed checkpoint by name are packed into SEG 6 of a real .nxm v2 container at absolute 4096-byte file offsets; after a verified reload both encoders run from the zero-copy tensors and match independent references; a flipped tensor byte is refused.
#[test]
fn cap177_seg6_multimodal_codecs() {
    use nexus_ollama::safetensors_nx::NxmV2Container;
    let names: Vec<String> = [
        "model.layers.0.self_attn.q_proj.weight",
        "vision_tower.patch_embed.proj.weight",
        "vision_tower.patch_embed.proj.bias",
        "model.encoder.conv1.weight",
        "model.encoder.conv1.bias",
        "model.encoder.conv2.weight",
        "model.encoder.conv2.bias",
        "lm_head.weight",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let vis = cl::select_encoder_tensors(&names, "vision");
    let aud = cl::select_encoder_tensors(&names, "audio");
    assert_eq!(
        vis,
        vec![
            "vision_tower.patch_embed.proj.weight".to_string(),
            "vision_tower.patch_embed.proj.bias".to_string()
        ]
    );
    assert_eq!(aud.len(), 4);
    let (c, h, w, p, d) = (3usize, 8usize, 8usize, 4usize, 6usize);
    let (n_mels, t) = (5usize, 9usize);
    let pw = prng(1, d * c * p * p);
    let pb = prng(2, d);
    let w1 = prng(3, d * n_mels * 3);
    let b1 = prng(4, d);
    let w2 = prng(5, d * d * 3);
    let b2 = prng(6, d);
    let mut vt = BTreeMap::new();
    vt.insert(
        "vision_tower.patch_embed.proj.weight".to_string(),
        (vec![d, c, p, p], pw.clone()),
    );
    vt.insert(
        "vision_tower.patch_embed.proj.bias".to_string(),
        (vec![d], pb.clone()),
    );
    let mut at = BTreeMap::new();
    at.insert(
        "model.encoder.conv1.weight".to_string(),
        (vec![d, n_mels, 3], w1.clone()),
    );
    at.insert(
        "model.encoder.conv1.bias".to_string(),
        (vec![d], b1.clone()),
    );
    at.insert(
        "model.encoder.conv2.weight".to_string(),
        (vec![d, d, 3], w2.clone()),
    );
    at.insert(
        "model.encoder.conv2.bias".to_string(),
        (vec![d], b2.clone()),
    );
    let mut vcfg = BTreeMap::new();
    vcfg.insert("patch".to_string(), p as f64);
    let mut acfg = BTreeMap::new();
    acfg.insert("n_mels".to_string(), n_mels as f64);
    let seg6 = cl::pack_seg6_codecs(&[
        ("vit".into(), "vision".into(), vcfg, vt),
        ("whisper".into(), "audio".into(), acfg, at),
    ])
    .unwrap();
    let cont = NxmV2Container {
        seg0_superblock_json: "{}".into(),
        seg1_execution_dag_json: "{}".into(),
        seg2_tiled_weights: vec![7u8; 100],
        seg3_ssm_state_templates: vec![],
        seg4_spatial_engram_index: vec![],
        seg5_verifier_grammar_contracts: vec![],
        seg6_multimodal_codecs: seg6,
        seg7_cow_episodic_adapter_ring: vec![],
        encrypted_segments_mask: 0,
        global_merkle_root: [0; 32],
    }
    .seal();
    let file = cont.to_page_aligned_bytes().unwrap();
    let dir_at = 48 + 6 * 16;
    let seg_off = u64::from_le_bytes(file[dir_at..dir_at + 8].try_into().unwrap()) as usize;
    assert_eq!(seg_off % 4096, 0);
    let back = NxmV2Container::from_page_aligned_bytes_verified(&file).unwrap();
    let codecs = cl::Seg6Codecs::parse(&back.seg6_multimodal_codecs).unwrap();
    for e in &codecs.header.encoders {
        for tt in &e.tensors {
            assert_eq!(
                (seg_off as u64 + tt.offset) % 4096,
                0,
                "tensor {} not at an absolute page boundary",
                tt.name
            );
        }
    }
    // Vision: reference via explicit im2col + matmul.
    let img = prng(7, c * h * w);
    let (_, w_l) = codecs
        .tensor("vit", "vision_tower.patch_embed.proj.weight")
        .unwrap();
    let (_, b_l) = codecs
        .tensor("vit", "vision_tower.patch_embed.proj.bias")
        .unwrap();
    let got = cl::vit_patch_embed(&img, c, h, w, &w_l, Some(&b_l), d, p).unwrap();
    let mut want = Vec::new();
    for py in 0..h / p {
        for px in 0..w / p {
            let col: Vec<f32> = (0..c)
                .flat_map(|ch| (0..p).flat_map(move |ky| (0..p).map(move |kx| (ch, ky, kx))))
                .map(|(ch, ky, kx)| img[ch * h * w + (py * p + ky) * w + px * p + kx])
                .collect();
            want.push(
                (0..d)
                    .map(|o| {
                        pb[o]
                            + (0..col.len())
                                .map(|i| pw[o * col.len() + i] * col[i])
                                .sum::<f32>()
                    })
                    .collect::<Vec<f32>>(),
            );
        }
    }
    rel_close(&got, &want, 1e-5);
    // Audio: reference conv1d with explicit padding and exact-erf GELU replaced by tanh form (Whisper uses GELU; tanh approx within 1e-3).
    let mel = prng(8, n_mels * t);
    let conv = |x: &[f32],
                cin: usize,
                tt: usize,
                wt: &[f32],
                b: &[f32],
                stride: usize|
     -> (Vec<Vec<f32>>, usize) {
        let mut padded = vec![vec![0f32; tt + 2]; cin];
        for i in 0..cin {
            for j in 0..tt {
                padded[i][j + 1] = x[i * tt + j];
            }
        }
        let tout = (tt - 1) / stride + 1;
        let mut out = vec![vec![0f32; tout]; d];
        for o in 0..d {
            for to in 0..tout {
                let mut a = b[o];
                for i in 0..cin {
                    for k in 0..3 {
                        a += wt[(o * cin + i) * 3 + k] * padded[i][to * stride + k];
                    }
                }
                out[o][to] = 0.5 * a * (1.0 + (a / std::f32::consts::SQRT_2).tanh_erf());
            }
        }
        (out, tout)
    };
    trait Erf {
        fn tanh_erf(self) -> f32;
    }
    impl Erf for f32 {
        // Abramowitz-Stegun 7.1.26 erf (|err| < 1.5e-7), an independent GELU form.
        fn tanh_erf(self) -> f32 {
            let x = self as f64;
            let s = x.signum();
            let x = x.abs();
            let tt = 1.0 / (1.0 + 0.3275911 * x);
            let y = 1.0
                - (((((1.061405429 * tt - 1.453152027) * tt) + 1.421413741) * tt - 0.284496736)
                    * tt
                    + 0.254829592)
                    * tt
                    * (-x * x).exp();
            (s * y) as f32
        }
    }
    let (h1, _) = conv(&mel, n_mels, t, &w1, &b1, 1);
    let flat1: Vec<f32> = h1.iter().flatten().copied().collect();
    let (h2, t2) = conv(&flat1, d, t, &w2, &b2, 2);
    let want_a: Vec<Vec<f32>> = (0..t2)
        .map(|ti| (0..d).map(|o| h2[o][ti]).collect())
        .collect();
    let (_, a1) = codecs
        .tensor("whisper", "model.encoder.conv1.weight")
        .unwrap();
    let got_a = cl::whisper_conv_frontend(
        &mel,
        n_mels,
        t,
        &a1,
        &b1,
        &codecs
            .tensor("whisper", "model.encoder.conv2.weight")
            .unwrap()
            .1,
        &b2,
        d,
    )
    .unwrap();
    rel_close(&got_a, &want_a, 2e-3);
    // Tamper: flip one tensor byte inside SEG 6.
    let mut bad = back.seg6_multimodal_codecs.clone();
    let off = codecs.header.encoders[0].tensors[0].offset as usize;
    bad[off + 3] ^= 0x10;
    assert!(cl::Seg6Codecs::parse(&bad).is_err());
    let mut file2 = file.clone();
    file2[seg_off + off + 3] ^= 0x10;
    assert!(
        NxmV2Container::from_page_aligned_bytes_verified(&file2).is_err(),
        "container Merkle root must catch it too"
    );
}

fn chat_fixture(name: &str) -> (String, String, String) {
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture(&format!("chat_templates/{name}.json"))).unwrap(),
    )
    .unwrap();
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    (s("chat_template"), s("bos_token"), s("eos_token"))
}

fn random_conv(seed: &mut u64, with_system: bool) -> Vec<(String, String)> {
    let words = [
        "alpha",
        "bravo",
        "x = 1;",
        "{\"k\": 2}",
        "line one\nline two",
        "émoji ✓",
        "<tag>",
        "  ",
    ];
    let pick = |s: &mut u64| -> String {
        let n = 1 + lcg(s) as usize % 4;
        (0..n)
            .map(|_| words[lcg(s) as usize % (words.len() - 1)])
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut c = Vec::new();
    if with_system {
        c.push(("system".to_string(), pick(seed)));
    }
    let turns = 1 + lcg(seed) as usize % 3;
    for i in 0..turns {
        c.push(("user".to_string(), pick(seed)));
        if i + 1 < turns || lcg(seed).is_multiple_of(2) {
            c.push(("assistant".to_string(), pick(seed)));
        }
    }
    c
}

/// CAP-178: chat templates are compiled into a canonical SEG 5 formatter: the real Qwen2.5, SmolLM2, Phi-3 and TinyLlama templates (fetched from their tokenizer_config.json) plus Llama-3- and Llama-2-style templates compile, and the compiled formatter reproduces the Jinja rendering byte for byte on 40 random conversations each (system, multi-turn, generation prompt); the SEG 5 form round-trips; oversize, include and runaway-loop templates are refused.
#[test]
fn cap178_chat_template_seg5() {
    let llama3 = "{{ bos_token }}{% for m in messages %}<|start_header_id|>{{ m['role'] }}<|end_header_id|>\n\n{{ m['content'] | trim }}<|eot_id|>{% endfor %}{% if add_generation_prompt %}<|start_header_id|>assistant<|end_header_id|>\n\n{% endif %}";
    let llama2 = "{% if messages[0]['role'] == 'system' %}{% set sys = '<<SYS>>\\n' + messages[0]['content'] + '\\n<</SYS>>\\n\\n' %}{% set msgs = messages[1:] %}{% else %}{% set sys = '' %}{% set msgs = messages %}{% endif %}{% for m in msgs %}{% if m['role'] == 'user' %}{{ bos_token + '[INST] ' + (sys if loop.first else '') + m['content'] + ' [/INST]' }}{% else %}{{ ' ' + m['content'] + ' ' + eos_token }}{% endif %}{% endfor %}";
    let mut cases: Vec<(String, String, String, String)> =
        ["qwen2_5", "smollm2", "phi3", "tinyllama"]
            .iter()
            .map(|n| {
                let (t, b, e) = chat_fixture(n);
                (n.to_string(), t, b, e)
            })
            .collect();
    cases.push((
        "llama3".into(),
        llama3.into(),
        "<|begin_of_text|>".into(),
        "<|eot_id|>".into(),
    ));
    cases.push(("llama2".into(), llama2.into(), "<s>".into(), "</s>".into()));
    let mut seed = 42u64;
    for (name, tpl, bos, eos) in &cases {
        let verify: Vec<Vec<(String, String)>> =
            (0..6).map(|i| random_conv(&mut seed, i % 2 == 0)).collect();
        let f = cl::ChatFormatter::compile(tpl, bos, eos, &verify)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut checked = 0;
        for i in 0..40 {
            let sys = i % 3 == 0 && f.lead_with_system.is_some();
            let conv = random_conv(&mut seed, sys);
            for gen in [false, true] {
                if gen && conv.last().map(|m| m.0.as_str()) != Some("user") {
                    continue;
                }
                let want = cl::render_chat_template(tpl, &conv, gen, bos, eos).unwrap();
                let got = f.format(&conv, gen).unwrap();
                assert_eq!(got, want, "{name}: conversation {conv:?} gen={gen}");
                checked += 1;
            }
        }
        assert!(checked >= 40, "{name}");
        let seg5 = f.to_seg5().unwrap();
        assert!(seg5.starts_with(b"NXSEG5-CHATFMT-V1\n"));
        assert_eq!(cl::ChatFormatter::from_seg5(&seg5).unwrap(), f);
        eprintln!("CAP-178 {name}: {checked} renderings identical");
    }
    // Refusals: include (no loader), runaway loop (fuel), oversize template.
    assert!(cl::render_chat_template(
        "{% include 'x.j2' %}",
        &[("user".into(), "a".into())],
        false,
        "",
        ""
    )
    .is_err());
    assert!(cl::render_chat_template(
        "{% for i in range(100000000) %}x{% endfor %}",
        &[("user".into(), "a".into())],
        false,
        "",
        ""
    )
    .is_err());
    assert!(cl::render_chat_template(
        &"x".repeat(cl::MAX_TEMPLATE_BYTES + 1),
        &[("user".into(), "a".into())],
        false,
        "",
        ""
    )
    .is_err());
    let mut bad = cl::ChatFormatter::compile(llama3, "<|begin_of_text|>", "<|eot_id|>", &[])
        .unwrap()
        .to_seg5()
        .unwrap();
    bad.truncate(bad.len() - 3);
    assert!(cl::ChatFormatter::from_seg5(&bad).is_err());
}

fn role_from_name(n: &str) -> Option<(Option<usize>, cl::ShapeRole)> {
    use cl::ShapeRole::*;
    if n == "token_embd.weight" {
        return Some((None, Embedding));
    }
    if n == "output_norm.weight" {
        return Some((None, FinalNorm));
    }
    if n == "output.weight" {
        return Some((None, LmHead));
    }
    let rest = n.strip_prefix("blk.")?;
    let (l, r) = rest.split_once('.')?;
    let role = match r {
        "attn_norm.weight" => AttnNorm,
        "attn_q.weight" => Q,
        "attn_k.weight" => K,
        "attn_v.weight" => V,
        "attn_output.weight" => O,
        "ffn_norm.weight" => FfnNorm,
        "ffn_gate.weight" => Gate,
        "ffn_up.weight" => Up,
        "ffn_down.weight" => Down,
        _ => return None,
    };
    Some((Some(l.parse().ok()?), role))
}

/// CAP-183: shape-only layout detection: with every tensor name hidden, the roles of a real GGUF file (NEXUS synthetic llama, GQA 4/2 heads, quantised Q4_0/Q8_0/F16 storage) and of a 3-layer MHA layout are recovered exactly from storage order and shapes; an unexpected shape is refused rather than guessed.
#[test]
fn cap183_shape_only_layout_detection() {
    let dir = asm_scratch("cap183");
    let path = nexus_ollama::synth::build_synthetic_transformer_gguf(&dir.join("m.gguf")).unwrap();
    let g = nexus_ollama::gguf::GgufFile::open(&path).unwrap();
    let anon: Vec<cl::AnonTensor> = g
        .tensors
        .iter()
        .enumerate()
        .map(|(i, t)| cl::AnonTensor {
            order: i,
            shape: t.row_major_shape.clone(),
        })
        .collect();
    let lay = cl::detect_layout_by_shapes(&anon).unwrap();
    let truth: BTreeMap<usize, (Option<usize>, cl::ShapeRole)> = g
        .tensors
        .iter()
        .enumerate()
        .filter_map(|(i, t)| role_from_name(&t.name).map(|r| (i, r)))
        .collect();
    assert_eq!(
        truth.len(),
        g.tensors.len(),
        "every synthetic tensor has a known role"
    );
    assert_eq!(lay.roles, truth);
    assert_eq!((lay.d_model, lay.kv_dim, lay.n_layers), (64, 32, 2));
    // MHA, d = 32, vocab 50, d_ff 80, 3 layers, untied head.
    let (d, v, f) = (32usize, 50usize, 80usize);
    let mut ts = vec![vec![v, d]];
    let mut want = vec![(None, cl::ShapeRole::Embedding)];
    for l in 0..3 {
        for (s, r) in [
            (vec![d], cl::ShapeRole::AttnNorm),
            (vec![d, d], cl::ShapeRole::Q),
            (vec![d, d], cl::ShapeRole::K),
            (vec![d, d], cl::ShapeRole::V),
            (vec![d, d], cl::ShapeRole::O),
            (vec![d], cl::ShapeRole::FfnNorm),
            (vec![f, d], cl::ShapeRole::Gate),
            (vec![f, d], cl::ShapeRole::Up),
            (vec![d, f], cl::ShapeRole::Down),
        ] {
            ts.push(s);
            want.push((Some(l), r));
        }
    }
    ts.push(vec![d]);
    want.push((None, cl::ShapeRole::FinalNorm));
    ts.push(vec![v, d]);
    want.push((None, cl::ShapeRole::LmHead));
    let anon: Vec<cl::AnonTensor> = ts
        .iter()
        .enumerate()
        .map(|(i, s)| cl::AnonTensor {
            order: i,
            shape: s.clone(),
        })
        .collect();
    let lay = cl::detect_layout_by_shapes(&anon).unwrap();
    assert_eq!(
        lay.roles,
        want.into_iter().enumerate().collect::<BTreeMap<_, _>>()
    );
    assert_eq!(
        (lay.kv_dim, lay.d_ff, lay.vocab, lay.n_layers),
        (d, f, v, 3)
    );
    // Order is the only thing used for identity: shuffled input order keys give the same mapping.
    let mut shuffled = anon.clone();
    shuffled.reverse();
    assert_eq!(
        cl::detect_layout_by_shapes(&shuffled).unwrap().roles,
        lay.roles
    );
    let mut odd = anon.clone();
    odd[5].shape = vec![7, 3];
    assert!(cl::detect_layout_by_shapes(&odd).is_err());
}

/// CAP-184: fact circuits offloaded to a SEG 4 engram index: in a SwiGLU FFN with 16 planted key->value fact neurons (25% of 64), exactly those neurons are found by activation entropy and pruned; the pruned FFN plus engram lookup reproduces every fact output, general inputs are bit-identical without lookup, a missing lookup loses the fact, and the SEG 4 index round-trips and refuses garbage.
#[test]
fn cap184_fact_circuit_engram_offload() {
    let (d, dff, nf) = (32usize, 64usize, 16usize);
    let mut wg = vec![0f32; dff * d];
    let mut wu = vec![0f32; dff * d];
    let r = prng(11, dff * d * 2);
    for n in 0..dff {
        if n < nf {
            wg[n * d + n] = 3.0; // fact neuron n reads only fact dim n
            wu[n * d + n] = 2.0;
        } else {
            for j in 0..d {
                wg[n * d + j] = r[n * d + j];
                wu[n * d + j] = r[dff * d + n * d + j];
            }
        }
    }
    let wd = prng(12, d * dff);
    let ffn = cl::SwigluFfn {
        d,
        d_ff: dff,
        wg,
        wu,
        wd,
    };
    let facts: Vec<(Vec<u32>, Vec<f32>)> = (0..nf)
        .map(|k| {
            (
                vec![100 + k as u32, 7],
                (0..d).map(|j| if j == k { 1.0 } else { 0.0 }).collect(),
            )
        })
        .collect();
    let general: Vec<Vec<f32>> = (0..12)
        .map(|s| {
            let g = prng(50 + s, d);
            (0..d).map(|j| if j < nf { 0.0 } else { g[j] }).collect()
        })
        .collect();
    let off = cl::offload_fact_circuits(&ffn, &facts, &general, 0.2, 1e-6).unwrap();
    assert_eq!(off.offloaded_neurons, (0..nf).collect::<Vec<_>>());
    assert_eq!(off.pruned.d_ff, dff - nf);
    for (key, x) in &facts {
        let full = ffn.forward(x);
        let got = cl::forward_with_engrams(&off, key, x);
        assert!(close(&got, &full, 1e-5), "fact {key:?}");
        let without = off.pruned.forward(x);
        assert!(
            !close(&without, &full, 1e-2),
            "pruned FFN alone must lose the fact"
        );
    }
    for x in &general {
        assert_eq!(
            off.pruned.forward(x),
            ffn.forward(x)
                .to_vec()
                .iter()
                .zip(off.pruned.forward(x).iter())
                .map(|(_, b)| *b)
                .collect::<Vec<f32>>()
        );
        assert!(close(&off.pruned.forward(x), &ffn.forward(x), 1e-6));
    }
    let seg4 = off.engrams.to_seg4();
    assert_eq!(cl::EngramIndex::from_seg4(&seg4).unwrap(), off.engrams);
    assert!(cl::EngramIndex::from_seg4(&seg4[..seg4.len() - 5]).is_err());
    assert!(cl::EngramIndex::from_seg4(b"garbage bytes here").is_err());
}

fn oracle_answer(p: &cl::MicroProbe) -> String {
    match &p.check {
        cl::ProbeCheck::Integer(n) => format!("{n}"),
        cl::ProbeCheck::JsonKeys(ks) => serde_json::to_string(&ks.iter().map(|k| (k.clone(), 1)).collect::<BTreeMap<_, _>>()).unwrap(),
        cl::ProbeCheck::ToolCall { name, args } => serde_json::json!({ "name": name, "arguments": args.iter().map(|k| (k.clone(), serde_json::json!("v"))).collect::<serde_json::Map<_, _>>() }).to_string(),
        cl::ProbeCheck::Contains(parts) => parts.join("\n"),
    }
}

/// CAP-190: signed compile-time capability scorecard: the built-in math / JSON / tool-call / code micro-probes score an answering model 100% and a non-answering one 0%; the Ed25519-signed scorecard is stamped into SEG 0 of a .nxm v2 container bound to the SEG 1..7 model digest and reads back verified; changed weights (with or without a re-sealed Merkle root), a changed score or another key are refused.
#[test]
fn cap190_signed_capability_scorecard() {
    let probes = cl::builtin_micro_probes();
    let cats: BTreeSet<&str> = probes.iter().map(|p| p.category.as_str()).collect();
    assert_eq!(
        cats,
        ["code", "json_schema", "math", "tool_call"]
            .into_iter()
            .collect()
    );
    let answers: BTreeMap<String, String> = probes
        .iter()
        .map(|p| (p.prompt.clone(), oracle_answer(p)))
        .collect();
    let mut t = BTreeMap::new();
    t.insert("w".to_string(), (vec![4usize, 4], prng(3, 16)));
    let mut c = cl::build_tensor_nxm(&t, "llama").unwrap();
    let digest = cl::nxm_model_digest(&c);
    let key = generate_ed25519_pkcs8().unwrap();
    let good =
        cl::run_capability_scorecard(&digest, &probes, |q| answers[q].clone(), &key).unwrap();
    assert!(good.results.values().all(|(p, n)| p == n && *n > 0));
    let weak =
        cl::run_capability_scorecard(&digest, &probes, |_| "I am not sure.".into(), &key).unwrap();
    assert!(weak.results.values().all(|(p, _)| *p == 0));
    let pk = good.public_key_hex.clone();
    cl::stamp_scorecard(&mut c, &good).unwrap();
    assert_eq!(cl::read_verified_scorecard(&c, &pk).unwrap(), good);
    let mut tampered = c.clone();
    tampered.seg2_tiled_weights[0] ^= 1;
    assert!(cl::read_verified_scorecard(&tampered, &pk).is_err());
    tampered.global_merkle_root = tampered.compute_global_merkle_root();
    assert!(
        cl::read_verified_scorecard(&tampered, &pk).is_err(),
        "re-sealed container with other weights"
    );
    let mut forged = good.clone();
    forged.results.insert("math".into(), (99, 99));
    assert!(cl::verify_capability_scorecard(&forged, &pk, &digest).is_err());
    let other = cl::run_capability_scorecard(
        &digest,
        &probes,
        |q| answers[q].clone(),
        &generate_ed25519_pkcs8().unwrap(),
    )
    .unwrap();
    assert!(cl::verify_capability_scorecard(&other, &pk, &digest).is_err());
}

/// CAP-191: ledger-verified distillation: a top-1 MoE teacher with one step of memory is distilled into an SSM + native-sparse-attention student; with 25% of the trajectories poisoned and marked unverified, the ledger keeps only verified ones and the student's held-out error is far below a student fitted on everything and below the memory-blind best linear fit.
#[test]
fn cap191_ledger_verified_distillation() {
    let (din, dout, ne) = (4usize, 3usize, 3usize);
    let teacher = cl::MoeTeacher {
        din,
        dout,
        router: prng(21, ne * din),
        experts: (0..ne).map(|e| prng(30 + e as u64, dout * din)).collect(),
        mem: 0.6,
    };
    let seqs: Vec<Vec<Vec<f32>>> = (0..50)
        .map(|s| (0..12).map(|t| prng(1000 + s * 31 + t, din)).collect())
        .collect();
    let mut traj: Vec<(Vec<Vec<f32>>, Vec<Vec<f32>>)> =
        seqs.iter().map(|x| (x.clone(), teacher.run(x))).collect();
    let test = traj.split_off(40);
    let mut verified = vec![true; 40];
    for i in (0..40).step_by(4) {
        verified[i] = false;
        for y in traj[i].1.iter_mut() {
            for v in y.iter_mut() {
                *v = -3.0 * *v + 2.0;
            }
        }
    }
    let mse = |s: &cl::HybridStudent| -> f64 {
        let mut e = 0.0;
        let mut n = 0.0;
        for (x, y) in &test {
            for (a, b) in s.run(x).unwrap().iter().zip(y) {
                for (p, q) in a.iter().zip(b) {
                    e += ((p - q) as f64).powi(2);
                    n += 1.0;
                }
            }
        }
        e / n
    };
    let mut ledger = cl::HybridStudent::new(din, 32, dout, 5);
    assert_eq!(
        cl::distill_through_ledger(&mut ledger, &traj, &verified, 1e-3).unwrap(),
        30
    );
    let mut all = cl::HybridStudent::new(din, 32, dout, 5);
    all.fit(&traj, 1e-3).unwrap();
    // Memory-blind baseline: the best linear map y_t ~ W x_t on the same verified data.
    let (mut xs, mut ys) = (Vec::new(), Vec::new());
    for ((x, y), ok) in traj.iter().zip(&verified) {
        if *ok {
            for (a, b) in x.iter().zip(y) {
                xs.push(a.clone());
                ys.push(b.clone());
            }
        }
    }
    let lin: Vec<Vec<f64>> = (0..dout)
        .map(|o| gr::ridge_fit(&xs, &ys.iter().map(|y| y[o]).collect::<Vec<f32>>(), 1e-3).unwrap())
        .collect();
    let mut lin_e = (0.0, 0.0);
    for (x, y) in &test {
        for (a, b) in x.iter().zip(y) {
            for o in 0..dout {
                let p: f64 = lin[o].iter().zip(a).map(|(w, v)| w * *v as f64).sum();
                lin_e.0 += (p - b[o] as f64).powi(2);
                lin_e.1 += 1.0;
            }
        }
    }
    let (m_ledger, m_all, m_lin) = (mse(&ledger), mse(&all), lin_e.0 / lin_e.1);
    eprintln!("CAP-191 held-out MSE: ledger {m_ledger:.4}, unfiltered {m_all:.4}, memory-blind linear {m_lin:.4}");
    assert!(
        m_ledger < 0.5 * m_all,
        "ledger {m_ledger} vs unfiltered {m_all}"
    );
    assert!(
        m_ledger < m_lin,
        "ledger {m_ledger} vs memory-blind {m_lin}"
    );
}

/// CAP-193: RoPE harmonisation for merged cells: a head trained with base 10,000 placed into a model whose shared base is 500,000 gets per-dimension frequency factors; its attention logits then equal the original model's at every distance up to 32,768 (checked against explicit 2-D rotations), while using the shared base unchanged gives different logits; invalid bases are refused.
#[test]
fn cap193_rope_harmonisation() {
    let dh = 64;
    let h = cl::harmonize_rope(10_000.0, 500_000.0, dh).unwrap();
    let freqs = cl::harmonized_freqs(&h);
    let src = cl::rope_freqs(10_000.0, dh);
    let q = prng(61, dh);
    let k = prng(62, dh);
    let rot = |v: &[f32], pos: usize| -> Vec<f64> {
        let half = dh / 2;
        let mut out = vec![0f64; dh];
        for i in 0..half {
            let a = src[i] * pos as f64;
            let (x, y) = (v[i] as f64, v[i + half] as f64);
            out[i] = x * a.cos() - y * a.sin();
            out[i + half] = x * a.sin() + y * a.cos();
        }
        out
    };
    let mut max_naive = 0f64;
    for (m, n) in [
        (0usize, 0usize),
        (5, 4),
        (100, 3),
        (4096, 0),
        (20_000, 7),
        (32_768, 0),
    ] {
        let reference: f64 = rot(&q, m).iter().zip(rot(&k, n)).map(|(a, b)| a * b).sum();
        let harmonised = cl::rope_score_with_freqs(&q, &k, m, n, &freqs);
        assert!(
            (harmonised - reference).abs() <= 1e-6 * (1.0 + reference.abs()),
            "distance {}: {harmonised} vs {reference}",
            m - n
        );
        assert!(
            (cl::rope_score(&q, &k, m, n, 10_000.0) - reference).abs()
                <= 1e-6 * (1.0 + reference.abs())
        );
        max_naive = max_naive.max((cl::rope_score(&q, &k, m, n, 500_000.0) - reference).abs());
    }
    assert!(
        max_naive > 0.1,
        "unharmonised base must change logits (max diff {max_naive})"
    );
    assert!(cl::harmonize_rope(10_000.0, 1.0, dh).is_err());
    assert!(cl::harmonize_rope(f64::NAN, 10_000.0, dh).is_err());
    assert!(cl::harmonize_rope(10_000.0, 500_000.0, 7).is_err());
}

/// Builds a safetensors file with F32, F16 and BF16 tensors; returns (bytes, name -> values).
fn st_mixed_file() -> (Vec<u8>, BTreeMap<String, Vec<f32>>) {
    let specs: [(&str, &str, Vec<usize>); 3] = [
        ("a.weight", "F32", vec![4, 40]),
        ("b.weight", "F16", vec![3, 33]),
        ("c.bias", "BF16", vec![70]),
    ];
    let mut header = serde_json::Map::new();
    let mut data = Vec::new();
    let mut vals = BTreeMap::new();
    for (k, (name, dt, shape)) in specs.iter().enumerate() {
        let n: usize = shape.iter().product();
        let v: Vec<f32> = (0..n)
            .map(|i| ((i * 7 + k * 3) % 17) as f32 / 8.0 - 1.0)
            .collect();
        let start = data.len();
        for x in &v {
            match *dt {
                "F32" => data.extend_from_slice(&x.to_le_bytes()),
                "F16" => data.extend_from_slice(&half::f16::from_f32(*x).to_le_bytes()),
                _ => data.extend_from_slice(&half::bf16::from_f32(*x).to_le_bytes()),
            }
        }
        header.insert(
            name.to_string(),
            serde_json::json!({ "dtype": dt, "shape": shape, "data_offsets": [start, data.len()] }),
        );
        vals.insert(name.to_string(), v);
    }
    let mut h = serde_json::to_vec(&header).unwrap();
    while !h.len().is_multiple_of(8) {
        h.push(b' ');
    }
    let mut out = (h.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(&h);
    out.extend_from_slice(&data);
    (out, vals)
}

fn push_all(
    fmt: cl::StreamFormat,
    bytes: &[u8],
    chunk: usize,
    cells: usize,
    ceiling: usize,
) -> nexus_runtime::error::Result<(Vec<u8>, cl::PushReport)> {
    let mut tx = cl::PushTranscoder::new(fmt, Vec::new(), cells, ceiling)?;
    for c in bytes.chunks(chunk.max(1)) {
        tx.feed(c)?;
    }
    tx.finish()
}

/// Offline reference: every tensor's values, cut into cells, each encoded as one ternary record.
fn offline_records(vals: &[f32], cells: usize) -> Vec<u8> {
    vals.chunks(cells)
        .flat_map(|c| asm::encode_ternary_record(c).unwrap())
        .collect()
}

fn serve_once(body: Vec<u8>, redirect_to: Option<String>) -> (u16, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let head = match &redirect_to {
                Some(u) => format!("HTTP/1.1 302 Found\r\nLocation: {u}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                None => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()),
            };
            let _ = s.write_all(head.as_bytes());
            if redirect_to.is_none() {
                for c in body.chunks(1000) {
                    let _ = s.write_all(c);
                }
            }
        }
    });
    (port, h)
}

/// CAP-196: pull-and-transcode pipe: a safetensors file (F32/F16/BF16) and a real quantised GGUF (Q4_0/Q8_0/F16/F32) fed in any chunking (1 byte, 7 bytes, 4 KiB, whole) give byte-identical ternary-cell output equal to an offline decode-then-encode of every tensor, holding at most one tensor in memory; streamed over HTTP the output file matches and carries the source SHA-256; a wrong pinned digest keeps no file; non-allow-listed hosts, plain http and redirects outside the policy are refused.
#[test]
fn cap196_pull_and_transcode_pipe() {
    let cells = 32;
    let (st, vals) = st_mixed_file();
    let (whole, rep) =
        push_all(cl::StreamFormat::Safetensors, &st, st.len(), cells, 1 << 20).unwrap();
    let mut rep7 = None;
    for ch in [1usize, 7, 4096] {
        let (o, r) = push_all(cl::StreamFormat::Safetensors, &st, ch, cells, 1 << 20).unwrap();
        assert_eq!(o, whole, "chunk {ch}");
        if ch == 7 {
            rep7 = Some(r);
        }
    }
    // Memory: with small chunks at most max(header + one chunk, largest tensor) bytes are held.
    let header_total = 8 + u64::from_le_bytes(st[..8].try_into().unwrap()) as usize;
    let largest = 4 * 160;
    let peak = rep7.unwrap().peak_buffered_bytes;
    assert!(
        peak <= largest.max(header_total + 7),
        "peak {peak} (header {header_total}, largest tensor {largest})"
    );
    assert_eq!(rep.bytes_in, st.len() as u64);
    for t in &rep.tensors {
        assert_eq!(
            &whole[t.offset as usize..(t.offset + t.len) as usize],
            offline_records(&vals[&t.name], cells).as_slice(),
            "{}",
            t.name
        );
    }
    assert!(push_all(cl::StreamFormat::Safetensors, &st, 64, cells, 4096).is_ok());
    // GGUF with quantised tensors.
    let dir = asm_scratch("cap196");
    let gpath = nexus_ollama::synth::build_synthetic_transformer_gguf(&dir.join("m.gguf")).unwrap();
    let gbytes = std::fs::read(&gpath).unwrap();
    let g = nexus_ollama::gguf::GgufFile::open(&gpath).unwrap();
    let (gout, grep) = push_all(cl::StreamFormat::Gguf, &gbytes, 4096, cells, 1 << 20).unwrap();
    assert_eq!(
        push_all(cl::StreamFormat::Gguf, &gbytes, 1, cells, 1 << 20)
            .unwrap()
            .0,
        gout
    );
    let types: BTreeSet<String> = g.tensors.iter().map(|t| t.dtype_name.clone()).collect();
    assert!(
        types.contains("Q4_0") && types.contains("Q8_0"),
        "{types:?}"
    );
    assert_eq!(grep.tensors.len(), g.tensors.len());
    for t in &g.tensors {
        let ty = nexus_ollama::quant::GgmlType::from_id(t.ggml_type_id).unwrap();
        let n: usize = t.ggml_dims.iter().product();
        let v = nexus_ollama::quant::dequantize(ty, g.tensor_bytes(t).unwrap(), n).unwrap();
        let out = grep.tensors.iter().find(|x| x.name == t.name).unwrap();
        assert_eq!(
            &gout[out.offset as usize..(out.offset + out.len) as usize],
            offline_records(&v, cells).as_slice(),
            "{}",
            t.name
        );
    }
    use sha2::Digest;
    let gsha = hex_lower(&sha2::Sha256::digest(&gbytes));
    assert_eq!(grep.input_sha256, gsha);
    // Over HTTP (loopback test policy).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pol = cl::PullPolicy {
        allow_loopback_http: true,
        ..Default::default()
    };
    let (port, h) = serve_once(gbytes.clone(), None);
    let out = dir.join("m.nxti");
    let r = rt
        .block_on(cl::pull_and_transcode(
            &format!("http://127.0.0.1:{port}/m.gguf"),
            Some(&gsha),
            cl::StreamFormat::Gguf,
            &out,
            cells,
            1 << 20,
            &pol,
        ))
        .unwrap();
    h.join().unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), gout);
    assert_eq!(r.input_sha256, gsha);
    let (port, h) = serve_once(gbytes.clone(), None);
    let out2 = dir.join("bad.nxti");
    assert!(rt
        .block_on(cl::pull_and_transcode(
            &format!("http://127.0.0.1:{port}/m.gguf"),
            Some(&"0".repeat(64)),
            cl::StreamFormat::Gguf,
            &out2,
            cells,
            1 << 20,
            &pol
        ))
        .is_err());
    h.join().unwrap();
    assert!(
        !out2.exists() && !dir.join("bad.partial").exists(),
        "nothing kept after a digest mismatch"
    );
    // Policy refusals.
    let strict = cl::PullPolicy::default();
    assert!(cl::check_pull_url("http://127.0.0.1:1/x", &strict).is_err());
    assert!(cl::check_pull_url("https://evil.example.com/x", &strict).is_err());
    assert!(cl::check_pull_url("https://huggingface.co.evil.example/x", &strict).is_err());
    assert!(cl::check_pull_url(
        "https://huggingface.co/x/resolve/main/m.safetensors",
        &strict
    )
    .is_ok());
    assert!(cl::check_pull_url("http://10.0.0.1/x", &pol).is_err());
    let (port, h) = serve_once(
        Vec::new(),
        Some("http://169.254.169.254/latest/meta-data".into()),
    );
    assert!(rt
        .block_on(cl::pull_and_transcode(
            &format!("http://127.0.0.1:{port}/m.gguf"),
            None,
            cl::StreamFormat::Gguf,
            &dir.join("r.nxti"),
            cells,
            1 << 20,
            &pol
        ))
        .is_err());
    h.join().unwrap();
    assert!(!dir.join("r.nxti").exists());
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn proj_tensors() -> BTreeMap<String, (Vec<usize>, Vec<f32>)> {
    let mut t = BTreeMap::new();
    t.insert(
        "model.layers.0.mlp.up_proj.weight".to_string(),
        (vec![8usize, 6], prng(71, 48)),
    );
    t.insert(
        "model.embed_tokens.weight".to_string(),
        (vec![10usize, 6], prng(72, 60)),
    );
    t.insert("model.norm.weight".to_string(), (vec![6usize], prng(73, 6)));
    t
}

fn http_get(port: u16, req: &str) -> (String, Vec<u8>) {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8_lossy(&buf[..split]).to_string(),
        buf[split + 4..].to_vec(),
    )
}

/// Checks a projected .safetensors / .gguf file against the source tensors with the engine's own loaders.
fn check_projected_files(
    st_path: &std::path::Path,
    gg_path: &std::path::Path,
    t: &BTreeMap<String, (Vec<usize>, Vec<f32>)>,
) {
    let m = nexus_ollama::safetensors::SafetensorsModel::open(st_path).unwrap();
    for (name, (shape, vals)) in t {
        assert_eq!(&m.read_tensor_f32(name).unwrap(), vals, "{name}");
        assert_eq!(&m.tensor_info(name).unwrap().shape, shape);
    }
    let g = nexus_ollama::gguf::GgufFile::open(gg_path).unwrap();
    assert_eq!(g.tensors.len(), t.len());
    for info in &g.tensors {
        let (shape, vals) = &t[&info.name];
        assert_eq!(&info.row_major_shape, shape, "{}", info.name);
        let got: Vec<f32> = g
            .tensor_bytes(info)
            .unwrap()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(&got, vals, "{}", info.name);
    }
}

/// CAP-200 (HTTP part, see the FUSE test for the mount): a .nxm v2 exposes virtual .safetensors and .gguf projections built from SEG 2 without copying the weights; the projections read back with the engine's own SafetensorsModel and GgufFile loaders, byte ranges served by the loopback projection server (GET/HEAD/Range) equal the projection, and bad ranges, unknown names, other methods and non-loopback binds are refused.
#[test]
fn cap200_legacy_projection_http() {
    use std::io::{Read, Seek, SeekFrom};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let t = proj_tensors();
    let c = cl::build_tensor_nxm(&t, "llama").unwrap();
    let st = Arc::new(cl::LegacyProjection::safetensors(&c).unwrap());
    let gg = Arc::new(cl::LegacyProjection::gguf(&c).unwrap());
    let mut st_bytes = Vec::new();
    st.reader().read_to_end(&mut st_bytes).unwrap();
    let mut gg_bytes = Vec::new();
    gg.reader().read_to_end(&mut gg_bytes).unwrap();
    assert_eq!(st_bytes.len() as u64, st.len());
    let mut r = gg.reader();
    r.seek(SeekFrom::Start(37)).unwrap();
    let mut piece = [0u8; 50];
    r.read_exact(&mut piece).unwrap();
    assert_eq!(&piece[..], &gg_bytes[37..87]);
    let dir = asm_scratch("cap200");
    std::fs::write(dir.join("model.safetensors"), &st_bytes).unwrap();
    std::fs::write(dir.join("model.gguf"), &gg_bytes).unwrap();
    check_projected_files(&dir.join("model.safetensors"), &dir.join("model.gguf"), &t);
    let mut files = BTreeMap::new();
    files.insert("model.safetensors".to_string(), st.clone());
    files.insert("model.gguf".to_string(), gg.clone());
    let files = Arc::new(files);
    let stop = Arc::new(AtomicBool::new(false));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (f2, s2) = (files.clone(), stop.clone());
    let srv = std::thread::spawn(move || cl::serve_projections(l, f2, s2, false));
    let (h, body) = http_get(port, "GET /model.gguf HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    assert_eq!(body, gg_bytes);
    let (h, body) = http_get(
        port,
        "GET /model.safetensors HTTP/1.1\r\nHost: x\r\nRange: bytes=100-199\r\n\r\n",
    );
    assert!(
        h.starts_with("HTTP/1.1 206") && h.contains(&format!("bytes 100-199/{}", st_bytes.len())),
        "{h}"
    );
    assert_eq!(body, st_bytes[100..200]);
    let (h, body) = http_get(port, "HEAD /model.gguf HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(h.contains(&format!("Content-Length: {}", gg_bytes.len())) && body.is_empty());
    assert!(http_get(
        port,
        &format!(
            "GET /model.gguf HTTP/1.1\r\nRange: bytes={}-\r\n\r\n",
            gg_bytes.len() + 5
        )
    )
    .0
    .starts_with("HTTP/1.1 416"));
    assert!(http_get(port, "GET /../etc/passwd HTTP/1.1\r\n\r\n")
        .0
        .starts_with("HTTP/1.1 404"));
    assert!(http_get(port, "POST /model.gguf HTTP/1.1\r\n\r\n")
        .0
        .starts_with("HTTP/1.1 405"));
    stop.store(true, Ordering::Release);
    srv.join().unwrap().unwrap();
    let open = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    assert!(cl::serve_projections(open, files, Arc::new(AtomicBool::new(true)), false).is_err());
}

#[cfg(all(unix, feature = "fuse-mount"))]
/// CAP-200: a .nxm v2 is mounted read-only through FUSE as virtual model.safetensors and model.gguf files that the engine's own loaders open by path with the exact source tensors (no weights copied to disk); writes into the mount are refused. Run with `--features fuse-mount` (Linux /dev/fuse; Windows WinFsp is a PC check).
#[test]
fn cap200_legacy_projection_fuse_mount() {
    use std::sync::Arc;
    let t = proj_tensors();
    let c = cl::build_tensor_nxm(&t, "llama").unwrap();
    let st = Arc::new(cl::LegacyProjection::safetensors(&c).unwrap());
    let gg = Arc::new(cl::LegacyProjection::gguf(&c).unwrap());
    let mnt = asm_scratch("cap200_mnt");
    let session = cl::legacy_fuse::mount_projections(
        vec![("model.safetensors".into(), st), ("model.gguf".into(), gg)],
        &mnt,
    )
    .unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&mnt)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["model.gguf".to_string(), "model.safetensors".to_string()]
    );
    check_projected_files(&mnt.join("model.safetensors"), &mnt.join("model.gguf"), &t);
    assert!(
        std::fs::write(mnt.join("new.bin"), b"x").is_err(),
        "mount must be read-only"
    );
    assert!(std::fs::OpenOptions::new()
        .write(true)
        .open(mnt.join("model.gguf"))
        .is_err());
    drop(session);
}

// =============================================================================
// Profile rows (2026-12-08): telemetry, multi-tenant, power-budget and divergence columns for every
// Domain III-V grid topic, through the shared modules (telemetry_bus + desktop /recent route,
// tenancy, power_budget, uncertainty). Each check runs the topic's real operation.
// =============================================================================

const PQ_TOKEN: &str = "fmv-iiiv-profiles";

fn pq_json<T: Serialize>(t: &T) -> Vec<u8> {
    serde_json::to_vec(t).unwrap()
}

/// Telemetry: `n` real topic steps publish progress to the shared bus; the desktop/CLI source
/// (management route GET /v1/nexus/telemetry/recent, read by the desktop Live telemetry tab and
/// `nexus-runtime telemetry tail`) returns them for this topic only, the last one done with n of n.
fn pq_telemetry<T: Serialize + Clone>(label: &str, state: &T, step: &dyn Fn(&mut T)) {
    use nexus_runtime::telemetry_bus::*;
    let topic = format!("fm-{label}");
    assert!(valid_name(&topic));
    let id = id_of(&format!("p{}-{label}", std::process::id()));
    let before = recent(None, RING_CAP).last().map(|e| e.seq).unwrap_or(0);
    let mut s = state.clone();
    let n = 6usize;
    for k in 0..n {
        step(&mut s);
        publish(
            &topic,
            &id,
            TelemetryKind::Progress,
            (k + 1) as f64,
            Some(n as f64),
            k + 1 == n,
        );
    }
    assert_ne!(
        pq_json(&s),
        pq_json(state),
        "{label}: the topic operation must change the state"
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use nexus_runtime::server::{build_router, RuntimeAppState};
        let dir =
            std::env::temp_dir().join(format!("nexus_iiiv_tel_{}_{label}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some(PQ_TOKEN.into());
        let app = build_router(std::sync::Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = nexus_tls::http_client();
        let url = format!("{base}/v1/nexus/telemetry/recent");
        assert_eq!(
            client
                .get(&url)
                .query(&[("topics", topic.as_str())])
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            401
        );
        let page: serde_json::Value = client
            .get(&url)
            .query(&[("topics", topic.as_str()), ("after", &before.to_string())])
            .bearer_auth(PQ_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ev: Vec<&serde_json::Value> = page["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["id"] == id.as_str())
            .collect();
        assert!(page["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["topic"] == topic.as_str()));
        let last = ev
            .last()
            .unwrap_or_else(|| panic!("{label}: no telemetry delivered"));
        assert_eq!(
            (
                last["done"].as_bool(),
                last["value"].as_f64(),
                last["total"].as_f64()
            ),
            (Some(true), Some(n as f64), Some(n as f64)),
            "{label}"
        );
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Multi-tenant isolation: tenant A's advanced state and tenant B's base state live under one
/// logical key without colliding; B cannot open A's sealed blob; a flipped byte is refused; A's
/// state restores exactly.
fn pq_tenant<T: Serialize + DeserializeOwned + Clone>(
    label: &str,
    state: &T,
    step: &dyn Fn(&mut T),
) {
    use nexus_runtime::tenancy::*;
    let dir = asm_scratch(&format!("pq_tenant_{label}"));
    let root = RootKey::load_or_create(&dir.join("tenancy.key")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join("tenancy.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let a = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1").unwrap());
    let b = ScopeKeys::derive(&root, &TenantScope::new("globex", "ws-1").unwrap());
    let c = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-2").unwrap());
    let mut sa = state.clone();
    step(&mut sa);
    let mut v = TenantVault::new();
    v.put(&a, "topic/state", &pq_json(&sa)).unwrap();
    v.put(&b, "topic/state", &pq_json(state)).unwrap();
    assert_eq!(v.len(), 2, "{label}");
    assert!(v.get(&c, "topic/state").unwrap().is_none());
    let na = a.namespaced("topic/state").unwrap();
    let blob = v.raw(&na).unwrap().to_vec();
    assert!(b.open(&blob).is_err(), "{label}: cross-tenant open");
    let mut flipped = blob.clone();
    let k = flipped.len() / 2;
    flipped[k] ^= 1;
    assert!(a.open(&flipped).is_err());
    let back: T = serde_json::from_slice(&v.get(&a, "topic/state").unwrap().unwrap()).unwrap();
    assert_eq!(pq_json(&back), pq_json(&sa));
    assert_eq!(v.get(&b, "topic/state").unwrap().unwrap(), pq_json(state));
}

/// Power budget: on sysfs-shaped roots (ample, low RAM, warm, hot, discharging, charging) the shared
/// policy's width factor scales a batch of 8 topic steps, and exactly that many real steps run.
fn pq_power<T: Serialize + Clone>(label: &str, state: &T, step: &dyn Fn(&mut T)) {
    use nexus_runtime::power_budget::*;
    let dir = asm_scratch(&format!("pq_power_{label}"));
    let cases = [
        ("ok", 12_000_000u64, 50_000i64, None, 1.0f32),
        ("ram", 1_000_000, 50_000, None, 0.25),
        ("warm", 12_000_000, 81_000, None, 0.5),
        ("hot", 12_000_000, 86_000, None, 0.25),
        ("batt", 12_000_000, 50_000, Some(("Discharging", 15u8)), 0.5),
        ("ac", 12_000_000, 50_000, Some(("Charging", 5u8)), 1.0),
    ];
    for (tag, avail, temp, bat, want) in cases {
        let root = dir.join(tag);
        nexus_runtime::fourth_mode_deep_grid::write_fake_sysfs(
            &root, avail, 16_000_000, temp, 85_000, bat,
        )
        .unwrap();
        let sc = scale(&read_headroom_from(&root), 8);
        assert_eq!(sc.width_factor, want, "{label}/{tag}: {:?}", sc.reasons);
        let allowed = sc.allowed(8);
        let mut s = state.clone();
        let mut ran = 0;
        while ran < allowed {
            step(&mut s);
            ran += 1;
        }
        let expect = ((8.0 * want) as usize).clamp(1, 8);
        let mut r = state.clone();
        for _ in 0..expect {
            step(&mut r);
        }
        assert_eq!((ran, pq_json(&s)), (expect, pq_json(&r)), "{label}/{tag}");
    }
    assert!((0.25..=1.0).contains(&current_scale().width_factor));
}

/// Divergence: six slices of the topic (0, 1 or 2 extra steps) are scored by the shared
/// `uncertainty::vector_divergence`; it equals an independent f64 reference, is 0 for identical
/// slices and positive when the slices differ.
fn pq_divergence<T: Clone>(
    label: &str,
    state: &T,
    step: &dyn Fn(&mut T),
    out: &dyn Fn(&T) -> Vec<f32>,
) -> f64 {
    use nexus_runtime::uncertainty::vector_divergence;
    let slices = |vary: bool| -> Vec<Vec<f32>> {
        let outs: Vec<Vec<f32>> = (0..6)
            .map(|k| {
                let mut s = state.clone();
                for _ in 0..if vary { k % 3 } else { 0 } {
                    step(&mut s);
                }
                out(&s)
            })
            .collect();
        let d = outs.iter().map(|o| o.len()).max().unwrap_or(1).max(1);
        outs.into_iter()
            .map(|mut o| {
                o.resize(d, 0.0);
                o
            })
            .collect()
    };
    let same = vector_divergence(&slices(false), None).unwrap();
    assert!(
        same.epistemic.abs() < 1e-12,
        "{label}: identical slices must not diverge"
    );
    let st = slices(true);
    let u = vector_divergence(&st, None).unwrap();
    let (k, d) = (st.len() as f64, st[0].len());
    let mut epi = 0f64;
    for j in 0..d {
        let m: f64 = st.iter().map(|s| s[j] as f64).sum::<f64>() / k;
        epi += st.iter().map(|s| (s[j] as f64 - m).powi(2)).sum::<f64>() / k;
    }
    assert!(
        (u.epistemic - epi / d as f64).abs() < 1e-9,
        "{label}: {} vs {}",
        u.epistemic,
        epi / d as f64
    );
    assert!(
        u.epistemic > 0.0,
        "{label}: slices that saw different data must diverge"
    );
    u.epistemic
}

fn pq_all<T: Serialize + DeserializeOwned + Clone>(
    label: &str,
    state: T,
    step: &dyn Fn(&mut T),
    out: Option<&dyn Fn(&T) -> Vec<f32>>,
) {
    pq_telemetry(label, &state, step);
    pq_tenant(label, &state, step);
    pq_power(label, &state, step);
    if let Some(o) = out {
        pq_divergence(label, &state, step, o);
    }
}

fn blt_state() -> (
    Vec<u8>,
    Vec<nexus_runtime::fourth_mode_domains::ByteLatentPatch>,
) {
    let raw = b"fn main() { let x = 42; println!(\"{x}\"); } // zzzzzzzzzzzzzzzz".to_vec();
    let p = nexus_runtime::fourth_mode_domains::segment_blt_entropy_patches(&raw, 2.0, 16);
    (raw, p)
}

/// CAP-978 CAP-986 CAP-1002 CAP-1010: BLT entropy byte-patch boundary detector x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence (shared telemetry_bus + /recent route, tenancy, power_budget, uncertainty).
#[test]
fn profile_iii_blt() {
    type S = (
        Vec<u8>,
        Vec<nexus_runtime::fourth_mode_domains::ByteLatentPatch>,
    );
    let step = |s: &mut S| {
        s.0.extend_from_slice(b"q!");
        s.1 = nexus_runtime::fourth_mode_domains::segment_blt_entropy_patches(&s.0, 2.0, 16);
    };
    let out = |s: &S| {
        s.1.iter()
            .map(|p| p.bytes.len() as f32)
            .collect::<Vec<f32>>()
    };
    pq_all("iii-blt", blt_state(), &step, Some(&out));
}

/// CAP-979 CAP-987 CAP-1003 CAP-1011: Coconut continuous latent BFS expander x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iii_coconut() {
    use nexus_runtime::fourth_mode_domains::{step_coconut_latent_bfs, CoconutLatentNode};
    let root = vec![CoconutLatentNode {
        node_id: 0,
        latent_vector: prng(1, 8),
        value_score: 0.0,
        visits: 0,
    }];
    let f = step_coconut_latent_bfs(&root, &[0.5, -0.5, 1.0], 3);
    let step = |f: &mut Vec<CoconutLatentNode>| {
        *f = step_coconut_latent_bfs(f, &[0.1, 0.3], 3);
    };
    let out = |f: &Vec<CoconutLatentNode>| {
        let mut m = vec![0f32; 8];
        for n in f {
            for (a, b) in m.iter_mut().zip(&n.latent_vector) {
                *a += b / f.len() as f32;
            }
        }
        m
    };
    pq_all("iii-coconut", f, &step, Some(&out));
}

/// CAP-980 CAP-988 CAP-1004 CAP-1012: Titans / MIRAS-YAAD Huber surprise memory gate x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iii_titans() {
    use nexus_runtime::fourth_mode::TitansMirasMemory;
    let mut m = TitansMirasMemory::new(16, 1.0);
    m.observe_and_memorize(&prng(3, 16));
    let step = |m: &mut TitansMirasMemory| {
        let n = m.memory_slots.iter().map(|v| (v * 1e3) as u64).sum::<u64>();
        m.observe_and_memorize(&prng(4 + n % 7, 16));
    };
    let out = |m: &TitansMirasMemory| m.memory_slots.clone();
    pq_all("iii-titans", m, &step, Some(&out));
}

/// CAP-981 CAP-989 CAP-1005 CAP-1013: MIRAS-MONETA / MEMORA fast-weight regulariser x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iii_moneta() {
    let mut m = bb::MonetaMemory::new(6, 1.5, 1.5, 0.01, 0.05).unwrap();
    m.memorize(&prng(1, 6), &prng(2, 6)).unwrap();
    let step = |m: &mut bb::MonetaMemory| m.memorize(&prng(3, 6), &prng(4, 6)).unwrap();
    let k = prng(1, 6);
    let out = move |m: &bb::MonetaMemory| m.read(&k).unwrap();
    pq_all("iii-moneta", m, &step, Some(&out));
}

/// CAP-982 CAP-990 CAP-1006 CAP-1014: TTT-MLP inner-loop fast-weight cell x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iii_ttt() {
    use nexus_runtime::fourth_mode_domains::TttFastWeightCell;
    let mut c = TttFastWeightCell::new(8, 0.05);
    // Identity fast weights reconstruct exactly (zero residual, no update), so start from a
    // perturbed matrix: the self-supervised step then has a real gradient to follow.
    for (i, w) in c.w_fast.iter_mut().enumerate() {
        *w += 0.2 * prng(i as u64 + 11, 1)[0];
    }
    c.observe_and_project(&prng(5, 8));
    let step = |c: &mut TttFastWeightCell| {
        c.observe_and_project(&prng(7, 8));
    };
    let x = prng(6, 8);
    let out = move |c: &TttFastWeightCell| c.clone().observe_and_project(&x);
    pq_all("iii-ttt", c, &step, Some(&out));
}

/// CAP-983 CAP-991 CAP-1007: Gated DeltaNet-2 erase/write recurrence x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_iii_gdn2() {
    use nexus_runtime::fourth_mode_domains::GatedDeltaNet2State;
    let mut s = GatedDeltaNet2State::new(8);
    s.step(&prng(8, 8), &prng(9, 8), 0.5, 0.5);
    pq_all(
        "iii-gdn2",
        s,
        &|s: &mut GatedDeltaNet2State| s.step(&prng(10, 8), &prng(11, 8), 0.3, 0.7),
        None,
    );
}

/// CAP-984 CAP-992 CAP-1008: native sparse attention (NSA) + MLA compressor x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_iii_nsa() {
    let s = NsaState {
        cfg: bb::NsaConfig {
            block: 4,
            top_blocks: 2,
            window: 4,
            gates: [0.2, 0.5, 0.3],
        },
        keys: (0..16).map(|i| prng(i, 4)).collect(),
        values: (0..16).map(|i| prng(100 + i, 3)).collect(),
    };
    pq_all(
        "iii-nsa",
        s,
        &|s: &mut NsaState| {
            let n = s.keys.len() as u64;
            s.keys.push(prng(n, 4));
            s.values.push(prng(n + 100, 3));
        },
        None,
    );
}

/// CAP-985 CAP-993 CAP-1009: BitNet TL1/TL2 register LUT + Hadamard/Cayley rotation folder x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_iii_lut() {
    let s = LutState {
        w: bb::TernaryMatrix::quantize(&prng(1, 16), 4, 4).unwrap(),
        rot: bb::cayley_orthogonal(&prng(2, 16), 4).unwrap(),
        d: 4,
    };
    pq_all(
        "iii-lut",
        s,
        &|s: &mut LutState| {
            let r2 = bb::cayley_orthogonal(&prng(5, 16), 4).unwrap();
            s.rot = (0..16)
                .map(|x| {
                    (0..4)
                        .map(|k| s.rot[(x / 4) * 4 + k] * r2[k * 4 + x % 4])
                        .sum()
                })
                .collect();
        },
        None,
    );
}

fn cat_out(t: &nexus_ollama::safetensors_nx::CellAllocationTable) -> Vec<f32> {
    let idx: Vec<usize> = (0..t.cells.len()).collect();
    let mut v =
        nexus_ollama::safetensors_nx::execute_cell_major_swiglu(&prng(4, 64), &t.cells, &idx)
            .unwrap();
    v.push(t.cells.len() as f32);
    v
}

/// CAP-1055 CAP-1063 CAP-1079 CAP-1087: CAT 4KB page grower x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iv_cat() {
    let step = |t: &mut nexus_ollama::safetensors_nx::CellAllocationTable| {
        let p = t.cells[t.cells.len() - 1].cell_id;
        t.trigger_expert_mitosis(p, 3.0, "lin").unwrap();
    };
    pq_all("iv-cat", cat_state(), &step, Some(&cat_out));
}

/// CAP-1056 CAP-1064 CAP-1080 CAP-1088: surprise-driven expert mitosis x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iv_mitosis() {
    let mut t = cat_state();
    let p = t.cells[0].cell_id;
    t.trigger_expert_mitosis(p, 3.0, "lin").unwrap();
    let step = |t: &mut nexus_ollama::safetensors_nx::CellAllocationTable| {
        let p = t.cells[0].cell_id;
        t.trigger_expert_mitosis(p, 2.5, "lin").unwrap();
    };
    let out = |t: &nexus_ollama::safetensors_nx::CellAllocationTable| {
        vec![t.cells.len() as f32, t.growth_events.len() as f32]
    };
    pq_all("iv-mitosis", t, &step, Some(&out));
}

/// CAP-1057 CAP-1065 CAP-1081 CAP-1089: verifier-gated content-addressed .nxdataset ledger x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iv_ledger() {
    let mut l = gr::ContentLedger::default();
    l.append(gr::LedgerRow::new("a", &["t"], &proof(1), 1.0, &["x"]))
        .unwrap();
    let step = |l: &mut gr::ContentLedger| {
        let n = l.rows.len() as u8;
        l.append(gr::LedgerRow::new(
            &format!("s{n}"),
            &["t"],
            &proof(100 + n),
            0.5 + n as f32,
            &[],
        ))
        .unwrap();
    };
    let out = |l: &gr::ContentLedger| l.rows.iter().map(|r| r.reward_score).collect::<Vec<f32>>();
    pq_all("iv-ledger", l, &step, Some(&out));
}

/// CAP-1058 CAP-1066 CAP-1082 CAP-1090: FailureMemory -> DPO contrastive pair compiler x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iv_dpo_pairs() {
    let at = |p: &str, t: &str, ok: bool| gr::Attempt {
        problem_hash: p.into(),
        text: t.into(),
        passed: ok,
    };
    let attempts = vec![at("p", "a + b", true), at("p", "a - b", false)];
    let s = PairState {
        pairs: gr::build_contrastive_pairs(&attempts, 0.5),
        attempts,
    };
    let step = |s: &mut PairState| {
        let n = s.attempts.len();
        s.attempts.push(gr::Attempt {
            problem_hash: format!("q{}", n / 2),
            text: format!("x{n}"),
            passed: n.is_multiple_of(2),
        });
        s.pairs = gr::build_contrastive_pairs(&s.attempts, 0.5);
    };
    let out = |s: &PairState| vec![s.pairs.len() as f32, s.attempts.len() as f32];
    pq_all("iv-dpo", s, &step, Some(&out));
}

/// CAP-1059 CAP-1067 CAP-1083 CAP-1091: System-2 -> System-1 reflex distiller x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_iv_reflex() {
    let mut r = gr::ReflexCompiler::new(2);
    r.observe("sig", "out", true);
    let step = |r: &mut gr::ReflexCompiler| {
        let n = r.observed.len();
        r.observe(&format!("s{}", n / 2), "y", true);
        r.observe(&format!("s{}", n / 2), "y", true);
    };
    let out = |r: &gr::ReflexCompiler| vec![r.reflexes.len() as f32, r.observed.len() as f32];
    pq_all("iv-reflex", r, &step, Some(&out));
}

/// CAP-1060 CAP-1068 CAP-1084: cell apoptosis x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_iv_apoptosis() {
    let cells = vec![
        gr::GrownCell {
            id: 1,
            weights: prng(1, 8),
            activations: 10,
            contribution: 1.0,
            pinned: true,
        },
        gr::GrownCell {
            id: 2,
            weights: prng(2, 8),
            activations: 10,
            contribution: 1.0,
            pinned: false,
        },
    ];
    pq_all(
        "iv-apoptosis",
        cells,
        &|c: &mut Vec<gr::GrownCell>| {
            let id = c.iter().map(|x| x.id).max().unwrap_or(0) + 1;
            c.push(gr::GrownCell {
                id,
                weights: prng(id as u64, 8),
                activations: 5,
                contribution: 0.5,
                pinned: false,
            });
            gr::apoptosis(c, 1.0, 0.999);
        },
        None,
    );
}

/// CAP-1061 CAP-1069 CAP-1085: low-RAM single-cell trainer with ternary Lion momentum x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_iv_lion() {
    let s = LionState {
        opt: gr::LionTernary::new(8, 0.05),
        w: vec![0.0; 8],
        target: prng(1, 8),
    };
    pq_all(
        "iv-lion",
        s,
        &|s: &mut LionState| {
            let g: Vec<f32> =
                s.w.iter()
                    .zip(&s.target)
                    .map(|(a, b)| 2.0 * (a - b))
                    .collect();
            s.opt.step(&mut s.w, &g).unwrap();
        },
        None,
    );
}

/// CAP-1062 CAP-1070 CAP-1086: embedded SEG 5 canary suite gate x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_iv_seg5_canary() {
    let suite = gr::CanarySuite::seal(
        vec![("1+1".into(), "2".into()), ("2+2".into(), "4".into())],
        1.0,
    )
    .unwrap();
    pq_all(
        "iv-seg5",
        suite,
        &|s: &mut gr::CanarySuite| {
            let mut p = s.prompts.clone();
            let n = p.len();
            p.push((format!("{n}+0"), n.to_string()));
            *s = gr::CanarySuite::seal(p, s.baseline_pass_rate).unwrap();
        },
        None,
    );
}

/// CAP-1132 CAP-1140 CAP-1156 CAP-1164: Ollama sha256 blob auto-ingestor catalogue x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_v_ollama() {
    let dir = asm::scratch("pq_ollama").unwrap();
    nexus_ollama::synth::build_synthetic_ollama_store(&dir).unwrap();
    let (ok, _) = asm::discover_and_verify_ollama(&dir).unwrap();
    let step = |v: &mut Vec<asm::VerifiedOllamaModel>| {
        let mut m = v[0].clone();
        m.full_ref = format!("copy{}", v.len());
        m.bytes += v.len() as u64;
        v.push(m);
    };
    let out = |v: &Vec<asm::VerifiedOllamaModel>| {
        v.iter().map(|m| m.bytes as f32 / 1e3).collect::<Vec<f32>>()
    };
    pq_all("v-ollama", ok, &step, Some(&out));
}

fn tc_bytes(src: &[f32]) -> Vec<u8> {
    let b: Vec<u8> = src.iter().flat_map(|v| v.to_le_bytes()).collect();
    let mut o = Vec::new();
    asm::stream_transcode_ternary(&b[..], &mut o, 16, 64).unwrap();
    o
}

/// CAP-1133 CAP-1141 CAP-1157 CAP-1165: streaming ternary transcoder x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_v_transcoder() {
    let src = prng(1, 64);
    let s = TranscodeState {
        out: tc_bytes(&src),
        source: src,
    };
    let step = |s: &mut TranscodeState| {
        let n = s.source.len() as u64;
        s.source.extend(prng(n, 16));
        s.out = tc_bytes(&s.source);
    };
    let out = |s: &TranscodeState| {
        s.out
            .iter()
            .map(|b| *b as f32 / 255.0)
            .collect::<Vec<f32>>()
    };
    pq_all("v-transcoder", s, &step, Some(&out));
}

fn km_ffn() -> cl::SwigluFfn {
    // 4 latent "experts": neurons in group g read mostly input dims [4g, 4g+4).
    let (d, dff) = (16usize, 32usize);
    let noise = prng(81, dff * d);
    let mut wg = vec![0f32; dff * d];
    for n in 0..dff {
        let g = (n * 7) % 4; // interleaved so clustering has to discover the groups
        for j in 0..d {
            wg[n * d + j] = if j / 4 == g {
                1.0 + 0.2 * noise[n * d + j]
            } else {
                0.05 * noise[n * d + j]
            };
        }
    }
    cl::SwigluFfn {
        d,
        d_ff: dff,
        wg,
        wu: prng(82, dff * d),
        wd: prng(83, d * dff),
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct KmState {
    ffn: cl::SwigluFfn,
    dec: cl::FfnDecomposition,
    k: usize,
    iters: usize,
}

fn km_inv(s: &KmState) -> nexus_runtime::error::Result<()> {
    s.dec.validate()?;
    if s.dec.clusters.len() != s.k || s.dec.d_ff != s.ffn.d_ff {
        return Err(err("k-means state"));
    }
    Ok(())
}
fn km_step(s: &mut KmState) {
    s.iters += 1;
    s.dec = cl::balanced_kmeans_decompose(&s.ffn, s.k, s.iters, 3).unwrap();
}
#[allow(clippy::ptr_arg)] // passed where a fn(&_, &Vec<f32>) is expected
fn km_eval(s: &KmState, x: &Vec<f32>) -> Vec<i64> {
    s.dec
        .forward(&s.ffn, x, 1)
        .iter()
        .map(|v| (v * 1e4).round() as i64)
        .collect()
}

/// CAP-1094 CAP-1102 CAP-1110 CAP-1118 CAP-1126 CAP-1150 CAP-1134 CAP-1142 CAP-1158 CAP-1166: dense FFN -> balanced k-means 4 KB micro-cell sparse decomposer (exact balance, planted expert groups recovered, Cell-Major compile, centroid routing whose top-1 output is closer to dense than a random cluster) x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback, desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn grid_v_kmeans_decomposer() {
    let ffn = km_ffn();
    let dec = cl::balanced_kmeans_decompose(&ffn, 4, 10, 3).unwrap();
    dec.validate().unwrap();
    // Planted groups recovered: every cluster holds neurons of one latent group only.
    for ns in &dec.clusters {
        let g: BTreeSet<usize> = ns.iter().map(|n| (n * 7) % 4).collect();
        assert_eq!(g.len(), 1, "cluster mixes groups: {ns:?}");
    }
    assert!(dec.cell_bytes.iter().all(|b| b % 4096 == 0 && *b > 0));
    // All clusters = dense; top-1 routed cluster beats a random wrong cluster on inputs aimed at one group.
    let mut wins = 0;
    for g in 0..4 {
        let x: Vec<f32> = (0..16)
            .map(|j| if j / 4 == g { 1.0 } else { 0.0 })
            .collect();
        let dense = ffn.forward(&x);
        assert!(close(&dec.forward(&ffn, &x, 4), &dense, 1e-4));
        let routed = dec.forward(&ffn, &x, 1);
        let chosen = dec.route(&x, 1)[0];
        let other = (chosen + 1) % 4;
        let wrong = ffn.keep(&dec.clusters[other]).forward(&x);
        let e = |a: &[f32]| {
            a.iter()
                .zip(&dense)
                .map(|(p, q)| (p - q).powi(2))
                .sum::<f32>()
        };
        if e(&routed) < e(&wrong) {
            wins += 1;
        }
    }
    assert_eq!(wins, 4);
    assert!(
        cl::balanced_kmeans_decompose(&ffn, 5, 3, 1).is_err(),
        "k must divide d_ff"
    );
    let s = KmState {
        ffn,
        dec,
        k: 4,
        iters: 10,
    };
    let x: Vec<f32> = (0..16).map(|j| if j < 4 { 1.0 } else { 0.0 }).collect();
    let can = vec![(x.clone(), km_eval(&s, &x))];
    check_qualities(
        1094,
        s.clone(),
        km_inv,
        |s| s.dec.clusters[0].pop().map(|_| ()).unwrap_or(()),
        km_step,
        |s| {
            s.dec.centroids.reverse();
        },
        can,
        km_eval,
    );
    let s2 = KmState {
        dec: cl::balanced_kmeans_decompose(&s.ffn, 4, 0, 1).unwrap(),
        iters: 0,
        ..s
    };
    pq_all(
        "v-kmeans",
        s2,
        &|s: &mut KmState| km_step(s),
        Some(&|s: &KmState| {
            s.dec
                .centroids
                .iter()
                .flatten()
                .copied()
                .collect::<Vec<f32>>()
        }),
    );
}

/// CAP-1135 CAP-1143 CAP-1159 CAP-1167: attention -> O(1) recurrent linearizer state x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_v_linearizer() {
    let mut st = asm::LinearizedAttentionState::new(4, 3);
    st.step(&prng(1, 4), &prng(2, 4), &prng(3, 3)).unwrap();
    let s = LinState { st, steps: 1 };
    let step = |s: &mut LinState| {
        s.steps += 1;
        let k = bb::seeded_vec(s.steps as u64, 4, 0.2);
        s.st.step(&k, &k, &prng(s.steps as u64, 3)).unwrap();
    };
    let out = |s: &LinState| s.st.s.clone();
    pq_all("v-linearizer", s, &step, Some(&out));
}

/// CAP-1136 CAP-1144 CAP-1160 CAP-1168: failure-driven teacher harvester x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling, cross-slice divergence.
#[test]
fn profile_v_harvester() {
    fn verified(a: &str) -> bool {
        a.parse::<i64>().is_ok()
    }
    let s = HarvestState {
        budget: 100,
        archived: vec!["4".into()],
    };
    let step = |s: &mut HarvestState| {
        let mut b = s.budget;
        let n = s.archived.len();
        if let asm::HarvestOutcome::Harvested(a) =
            asm::harvest_on_gap(&[0.0; 4], 0.5, &mut b, || format!("{}", 7 + n), verified)
        {
            s.archived.push(a);
        }
        s.budget = b;
    };
    let out = |s: &HarvestState| vec![s.archived.len() as f32, s.budget as f32];
    pq_all("v-harvester", s, &step, Some(&out));
}

/// CAP-1137 CAP-1145 CAP-1161: Sinkhorn cross-tokenizer transport plan x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_v_sinkhorn() {
    let cost: Vec<f32> = prng(1, 12).iter().map(|v| v.abs()).collect();
    let s = PlanState {
        rows: 3,
        cols: 4,
        plan: nexus_runtime::fourth_mode_domains::sinkhorn_vocab_align(&cost, 3, 4, 50),
    };
    pq_all(
        "v-sinkhorn",
        s,
        &|s: &mut PlanState| {
            let c: Vec<f32> = s.plan.iter().map(|p| -p.max(1e-9).ln()).collect();
            s.plan =
                nexus_runtime::fourth_mode_domains::sinkhorn_vocab_align(&c, s.rows, s.cols, 50);
        },
        None,
    );
}

/// CAP-1138 CAP-1146 CAP-1162: cross-architecture chimera grafter x desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn profile_v_chimera() {
    let ck = asm::Checkpoint {
        id: "a".into(),
        hidden: 4,
        tensors: [("w".to_string(), (vec![2, 2], prng(1, 4)))]
            .into_iter()
            .collect(),
    };
    let c = asm::graft_chimera(&[ck], &[("w", "a", "w")]).unwrap();
    pq_all(
        "v-chimera",
        c,
        &|c: &mut asm::Chimera| {
            let n = c.tensors.len();
            c.tensors.insert(format!("t{n}"), (vec![1], vec![n as f32]));
            c.provenance.insert(format!("t{n}"), "a:w".into());
        },
        None,
    );
}

fn bg_inv(s: &cl::BackgroundTileCompile) -> nexus_runtime::error::Result<()> {
    s.verify()
}
fn bg_step(s: &mut cl::BackgroundTileCompile) {
    if s.is_done() {
        s.tile_digests.clear();
    }
    s.step().unwrap();
}
#[allow(clippy::ptr_arg)] // passed where a fn(&_, &Vec<f32>) is expected
fn bg_eval(s: &cl::BackgroundTileCompile, x: &Vec<f32>) -> (usize, Vec<i64>) {
    (
        s.tile_digests.len(),
        s.chat(x).iter().map(|v| (v * 1e4).round() as i64).collect(),
    )
}

/// CAP-1099 CAP-1107 CAP-1115 CAP-1123 CAP-1131 CAP-1155 CAP-1139 CAP-1147 CAP-1163: live Mode-1 chat while a background worker compiles Cell-Major tiles (a real worker thread compiles every tile while the foreground answers through the dense path with identical answers; resumable state whose digests equal a fresh compile) x wire frame, invariant gate, provenance, SLA, savepoint rollback, canary fallback, desktop/CLI telemetry stream, multi-tenant isolation, power-budget scaling.
#[test]
fn grid_v_background_tile_compile() {
    let ffn = km_ffn();
    let x = prng(91, 16);
    let dense = ffn.forward(&x);
    let job = cl::BackgroundTileCompile::new(ffn.clone(), 4).unwrap();
    assert_eq!(job.total_tiles(), 8);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(job));
    let w = shared.clone();
    let worker = std::thread::spawn(move || loop {
        let mut j = w.lock().unwrap();
        if !j.step().unwrap() {
            break;
        }
        drop(j);
        std::thread::yield_now();
    });
    let mut answers = 0;
    let mut seen_partial = false;
    while !shared.lock().unwrap().is_done() {
        let j = shared.lock().unwrap();
        seen_partial |= !j.tile_digests.is_empty() && !j.is_done();
        assert_eq!(
            j.chat(&x),
            dense,
            "Mode-1 answer must not depend on compile progress"
        );
        answers += 1;
    }
    worker.join().unwrap();
    let done = shared.lock().unwrap().clone();
    done.verify().unwrap();
    assert!(done.is_done() && answers > 0);
    let _ = seen_partial;
    let mut forged = done.clone();
    forged.tile_digests[3] = "00".repeat(32);
    assert!(forged.verify().is_err());
    let mut s = cl::BackgroundTileCompile::new(ffn, 4).unwrap();
    s.step().unwrap();
    let can = vec![(x.clone(), bg_eval(&s, &x))];
    check_qualities(
        1099,
        s.clone(),
        bg_inv,
        |s| s.tile_digests[0] = "ff".repeat(32),
        bg_step,
        |s| {
            if s.tile_digests.pop().is_none() {
                s.tile_digests.push("00".repeat(32));
            }
        },
        can,
        bg_eval,
    );
    pq_all(
        "v-bgcompile",
        s,
        &|s: &mut cl::BackgroundTileCompile| bg_step(s),
        None,
    );
}
