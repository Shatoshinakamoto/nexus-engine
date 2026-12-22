//! tests/mla_kv_compressed.rs -- BML-6: compressed KV pages (`f16`, `int8c`) for multi-head latent attention models.
//!
//! Purpose: prove that (1) the page-at-a-time kernel over compressed latents gives the same bits as the plain MLA
//! kernel over the same pages decoded to `f32`, and refuses mismatched shapes, (2) on synthetic DeepSeek-V2 and V3
//! models the `f16` and `int8c` caches keep the logits close to the exact `f32` cache while holding far fewer bytes,
//! (3) token-by-token, batched and multi-sequence runs agree bit for bit under every format, and so does a rollback,
//! (4) one row per token is stored (the `f32` default used to hold every latent twice), and (5) bad rows and
//! unsupported formats fail closed or fall back as documented.
//! Inputs: random tensors from fixed seeds and synthetic GGUFs written under CARGO_TARGET_TMPDIR.
//! Security: no network, no secrets. Exercises the fail-closed paths (CWE-20, CWE-125, CWE-754).

use nexus_ollama::{build_synthetic_deepseek2_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::engine::{
    mla_attend_head, mla_attend_heads_compressed, KvLayerCache, MlaHead, MlaHeadGeometry,
};
use nexus_runtime::kv_store::{mla_group, KvPageBuf, KvStore};
use nexus_runtime::{NexusEngine, KV_PAGE_TOKENS};
use std::path::PathBuf;
use std::sync::Arc;

/// Small deterministic generator (xorshift), values in [-1, 1).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
    }
    fn vec(&mut self, n: usize) -> Vec<f32> {
        (0..n).map(|_| self.next()).collect()
    }
}

/// The synthetic DeepSeek model (V2 shape, or V3 with `v3`); latent 16 + rotary key 4, two layers.
fn deepseek(label: &str, v3: bool) -> NexusEngine {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("mla_kv_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let (src, out) = (d.join("s.gguf"), d.join("m.nexus"));
    build_synthetic_deepseek2_gguf(&src, v3).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::F16,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&src, &out, &opts).unwrap();
    NexusEngine::load(&out, None).unwrap()
}

/// 70 token ids (four full pages and a part), all inside the synthetic vocabulary.
fn ids() -> Vec<u32> {
    (0..70u32).map(|i| 1 + (i * 37) % 120).collect()
}

/// Token-by-token logits for every position and the stored KV bytes at the end.
fn serial(engine: &NexusEngine, ids: &[u32]) -> (Vec<Vec<f32>>, usize) {
    let mut st = engine.new_state().unwrap();
    let out = ids
        .iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect();
    let bytes = st.kv_caches.iter().flatten().map(|c| c.stored_bytes());
    (out, bytes.sum())
}

fn argmax(l: &[f32]) -> usize {
    (0..l.len()).max_by(|&a, &b| l[a].total_cmp(&l[b])).unwrap()
}

#[test]
fn compressed_kernel_equals_plain_kernel_on_decoded_pages() {
    // The DeepSeek proportions, smaller: 64 + 32 values, scale group 32.
    let g = MlaHeadGeometry {
        dn: 12,
        dr: 32,
        dv: 10,
        r: 64,
    };
    let stride = g.r + g.dr;
    let group = mla_group(g.r, g.dr);
    assert_eq!(group, 32);
    let mut rng = Rng(0x5eed_1234_abcd_ef01);
    let centre = rng.vec(stride);
    for store in [KvStore::F16, KvStore::Int8Centered] {
        for seq in [1, KV_PAGE_TOKENS, KV_PAGE_TOKENS * 2 + 5] {
            let c = (store == KvStore::Int8Centered).then_some(centre.as_slice());
            let mut pages: Vec<KvPageBuf> = (0..seq.div_ceil(KV_PAGE_TOKENS))
                // First page exact, as the int8c cache keeps it.
                .map(|i| KvPageBuf::new(if i == 0 { KvStore::F32 } else { store }, stride, group))
                .collect();
            for t in 0..seq {
                pages[t / KV_PAGE_TOKENS].write_row(
                    t % KV_PAGE_TOKENS,
                    stride,
                    group,
                    &rng.vec(stride),
                    c,
                );
            }
            let decoded: Vec<Vec<f32>> = pages
                .iter()
                .map(|p| {
                    let mut v = Vec::new();
                    // An f32 page is stored as is; the centre belongs to int8 codes only.
                    p.dequant_into(KV_PAGE_TOKENS, stride, group, c, &mut v);
                    v
                })
                .collect();
            let refs: Vec<&[f32]> = decoded.iter().map(Vec::as_slice).collect();
            let pages: Vec<Arc<KvPageBuf>> = pages.into_iter().map(Arc::new).collect();
            let inputs: Vec<_> = (0..3)
                .map(|_| (rng.vec(g.dn), rng.vec(g.dr), rng.vec((g.dn + g.dv) * g.r)))
                .collect();
            let heads: Vec<MlaHead<'_>> = inputs
                .iter()
                .map(|(q, p, w)| MlaHead {
                    q_nope: q,
                    q_pe: p,
                    w_h: w,
                })
                .collect();
            let mut got = vec![0.0; 3 * g.dv];
            mla_attend_heads_compressed(&heads, &pages, group, c, seq, &g, 0.3, &mut got).unwrap();
            for (h, out) in heads.iter().zip(got.chunks(g.dv)) {
                let mut want = vec![0.0; g.dv];
                mla_attend_head(h.q_nope, h.q_pe, h.w_h, &refs, seq, &g, 0.3, &mut want).unwrap();
                assert_eq!(out, want, "{store:?} seq {seq}");
            }
            // SECURITY: more tokens than pages, a wrong group, centre or output length are refused (CWE-125).
            let run = |group, c, seq, out: &mut [f32]| {
                mla_attend_heads_compressed(&heads, &pages, group, c, seq, &g, 0.3, out)
            };
            assert!(run(group, c, seq + 1_000, &mut got).is_err());
            assert!(run(0, c, seq, &mut got).is_err());
            assert!(run(7, c, seq, &mut got).is_err());
            assert!(run(group, Some(&centre[1..]), seq, &mut got).is_err());
            assert!(run(group, c, seq, &mut got[1..]).is_err());
        }
    }
}

#[test]
fn compressed_latents_stay_close_and_shrink_memory() {
    let ids = ids();
    for v3 in [false, true] {
        let engine = deepseek(&format!("close{}", u8::from(v3)), v3);
        assert_eq!(engine.kv_store(), KvStore::F32, "the default stays exact");
        let (base, base_bytes) = serial(&engine, &ids);
        // One row (16 + 4 values) per token and layer, in whole pages: not a key copy and a value copy.
        assert_eq!(base_bytes, 2 * 5 * KV_PAGE_TOKENS * 20 * 4);
        for (store, max_rel, min_agree) in [
            (KvStore::F16, 2e-3, ids.len()),
            (KvStore::Int8Centered, 3e-2, ids.len() - 2),
        ] {
            engine.set_kv_store(store);
            let (got, bytes) = serial(&engine, &ids);
            let (mut rel, mut agree) = (0f32, 0usize);
            for (b, x) in base.iter().zip(&got) {
                let range = b.iter().fold(f32::MIN, |m, &v| m.max(v))
                    - b.iter().fold(f32::MAX, |m, &v| m.min(v));
                let d = b.iter().zip(x).map(|(a, c)| (a - c).abs());
                rel = rel.max(d.fold(0f32, f32::max) / range);
                agree += usize::from(argmax(b) == argmax(x));
            }
            eprintln!(
                "synthetic v3={v3} {store:?}: {bytes} of {base_bytes} bytes, worst |diff|/range {rel:.6}, \
                 argmax {agree}/{}",
                ids.len()
            );
            assert!(rel > 0.0, "{store:?} must really be in use");
            assert!(rel < max_rel && agree >= min_agree, "{store:?} v3={v3}");
            assert!(bytes * 2 <= base_bytes, "{store:?}: {bytes}");
        }
    }
}

#[test]
fn batched_serial_and_rollback_agree_under_every_format() {
    let ids = ids();
    let engine = deepseek("batch", true);
    for store in [KvStore::F32, KvStore::F16, KvStore::Int8Centered] {
        engine.set_kv_store(store);
        let (want, _) = serial(&engine, &ids);
        let mut st = engine.new_state().unwrap();
        let mut got = Vec::new();
        for (c, part) in ids.chunks(23).enumerate() {
            got.extend(engine.forward_chain(part, c * 23, &mut st, true).unwrap());
        }
        assert_eq!(got, want, "{store:?}: batched differs from token by token");
        // Speculative rollback to the middle of a page, then the same tokens again.
        for c in st.kv_caches.iter_mut().flatten() {
            c.truncate(39);
        }
        let again = engine.forward_chain(&ids[39..], 39, &mut st, true).unwrap();
        assert_eq!(again, want[39..], "{store:?}: rollback changed the result");
    }
}

#[test]
fn latent_cache_refuses_bad_rows_and_formats() {
    assert_eq!(mla_group(512, 64), 64, "DeepSeek-V2/V3 and GLM geometry");
    assert_eq!(mla_group(16, 4), 20, "tiny parts share one scale");
    let mut c = KvLayerCache::new_latent(512, 64, KvStore::Int8Centered);
    let row = vec![0.5f32; 576];
    assert!(c.append(&row, &row).is_err(), "key and value rows");
    assert!(c.append_latent(&row[1..]).is_err(), "short row");
    let mut bad = row.clone();
    bad[3] = f32::NAN;
    assert!(c.append_latent(&bad).is_err(), "NaN must not become zero");
    assert_eq!(c.seq_len, 0, "a refused row leaves no trace");
    for _ in 0..33 {
        c.append_latent(&row).unwrap();
    }
    // Page 0 exact, then 576 codes and nine scales per token.
    assert_eq!(c.stored_bytes(), 16 * 576 * 4 + 2 * 16 * (576 + 9 * 4));
    assert_eq!(c.page_count(), 3);
    // k8v5 has no layout for one shared row: f16.
    let k = KvLayerCache::new_latent(512, 64, KvStore::K8V5);
    assert_eq!(k.store(), KvStore::F16);
    // An ordinary cache does not take latent rows.
    assert!(KvLayerCache::new(576).append_latent(&row).is_err());
}

/// Speed probe (run by hand: `-- --ignored --nocapture mla_kernel_speed`): one layer's attention for 16 heads at the
/// DeepSeek-V2-Lite geometry on one thread, over f32, f16 and int8c caches. Best of several rounds, so a busy machine
/// disturbs it less than a whole-model run. Prints only; nothing is asserted about time.
#[test]
#[ignore = "speed probe"]
fn mla_kernel_speed() {
    let g = MlaHeadGeometry {
        dn: 128,
        dr: 64,
        dv: 128,
        r: 512,
    };
    let (stride, group, n_h) = (g.r + g.dr, mla_group(g.r, g.dr), 16);
    let mut rng = Rng(0x0dd5_eed1_2345_6789);
    let inputs: Vec<_> = (0..n_h)
        .map(|_| (rng.vec(g.dn), rng.vec(g.dr), rng.vec((g.dn + g.dv) * g.r)))
        .collect();
    let heads: Vec<MlaHead<'_>> = inputs
        .iter()
        .map(|(q, p, w)| MlaHead {
            q_nope: q,
            q_pe: p,
            w_h: w,
        })
        .collect();
    for seq in [256usize, 1024, 4096, 16384] {
        let rows = rng.vec(seq * stride);
        let mut line = format!("tokens {seq}:");
        for store in [KvStore::F32, KvStore::F16, KvStore::Int8Centered] {
            let pages: Vec<Arc<KvPageBuf>> = rows
                .chunks(KV_PAGE_TOKENS * stride)
                .map(|part| {
                    let mut p = KvPageBuf::new(store, stride, group);
                    for (slot, row) in part.chunks(stride).enumerate() {
                        p.write_row(slot, stride, group, row, None);
                    }
                    Arc::new(p)
                })
                .collect();
            let refs: Option<Vec<&[f32]>> = pages.iter().map(|p| p.as_f32()).collect();
            let mut out = vec![0.0; n_h * g.dv];
            let mut best = f64::MAX;
            for _ in 0..7 {
                let t0 = std::time::Instant::now();
                match &refs {
                    Some(refs) => {
                        for (h, o) in heads.iter().zip(out.chunks_mut(g.dv)) {
                            mla_attend_head(h.q_nope, h.q_pe, h.w_h, refs, seq, &g, 0.01, o)
                                .unwrap();
                        }
                    }
                    None => mla_attend_heads_compressed(
                        &heads, &pages, group, None, seq, &g, 0.01, &mut out,
                    )
                    .unwrap(),
                }
                best = best.min(t0.elapsed().as_secs_f64() * 1e3);
            }
            line += &format!("  {} {best:.2} ms", store.name());
        }
        println!("{line}");
    }
}
