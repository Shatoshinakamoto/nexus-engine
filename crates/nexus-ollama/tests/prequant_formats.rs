// =============================================================================
// File: crates/nexus-ollama/tests/prequant_formats.rs
// Purpose: NFL-4 checks for pre-quantised safetensors checkpoints (GPTQ, AWQ, MLX, FP8). Each test packs known
//          integer weights with the same bit layout as the reference packer (AutoGPTQ, AutoAWQ GEMM, MLX quantize,
//          DeepSeek-V3 FP8 blocks), writes a tiny safetensors file plus config.json, opens it with
//          `SafetensorsModel::open` and requires the logical `<prefix>.weight` to equal the expected FP32 weights
//          exactly. Refusal tests cover bitsandbytes, missing config, bad shapes and out-of-range g_idx.
// Inputs:  synthetic tensors written to a private temp directory (no network, no model files).
// Security controls: exercises the CWE-20 / CWE-129 / CWE-754 checks in `prequant.rs` with hostile layouts.
// Dependencies: serde_json (already a crate dependency).
// =============================================================================

use nexus_ollama::prequant::{f8_e4m3_to_f32, DEQUANT_DTYPE};
use nexus_ollama::safetensors::SafetensorsModel;
use std::path::{Path, PathBuf};

/// Small deterministic generator (no secret use: test data only).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }
}

/// One tensor to write: name, dtype, shape, little-endian bytes.
struct T(String, &'static str, Vec<usize>, Vec<u8>);

fn u32s(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn f32s(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// Writes `model.safetensors` and `config.json` into a fresh temp directory and returns it.
/// Per-call counter so every fixture gets its own folder. Tests run in parallel threads of one
/// process, and two tests building the same case (`gptq4false`) used to share a folder: one test's
/// `config.json` rewrite or cleanup broke the other (flaky `hostile_or_unsupported_layouts_are_refused`,
/// seen in the 2026-12-19 CI replay).
static FIXTURE_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn write_model(tag: &str, tensors: &[T], config: serde_json::Value) -> PathBuf {
    let seq = FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("nexus-prequant-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut header = serde_json::Map::new();
    let mut data = Vec::new();
    for T(name, dt, shape, bytes) in tensors {
        let start = data.len();
        data.extend_from_slice(bytes);
        header.insert(
            name.clone(),
            serde_json::json!({"dtype": dt, "shape": shape, "data_offsets": [start, data.len()]}),
        );
    }
    let mut h = serde_json::to_vec(&serde_json::Value::Object(header)).unwrap();
    while !h.len().is_multiple_of(8) {
        h.push(b' ');
    }
    let mut file = (h.len() as u64).to_le_bytes().to_vec();
    file.extend_from_slice(&h);
    file.extend_from_slice(&data);
    std::fs::write(dir.join("model.safetensors"), file).unwrap();
    std::fs::write(
        dir.join("config.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    dir
}

fn norm_tensor() -> T {
    T(
        "model.norm.weight".into(),
        "F32",
        vec![4],
        f32s(&[1.0, 2.0, 3.0, 4.0]),
    )
}

fn names(st: &SafetensorsModel) -> Vec<String> {
    st.tensors.iter().map(|t| t.name.clone()).collect()
}

fn assert_same(got: &[f32], want: &[f32]) {
    assert_eq!(got.len(), want.len());
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        assert_eq!(g.to_bits(), w.to_bits(), "element {i}: {g} vs {w}");
    }
}

/// GPTQ v1 (AutoGPTQ pack): qweight [in/per, out], qzeros [groups, out/per] storing z-1, scales [groups, out].
fn gptq_case(bits: usize, act_order: bool) -> (PathBuf, Vec<f32>) {
    let (inp, out, group) = (64usize, 16usize, 16usize);
    let per = 32 / bits;
    let mask = (1u32 << bits) - 1;
    let groups = inp / group;
    let mut r = Lcg(bits as u64 * 7 + act_order as u64);
    let q: Vec<u32> = (0..inp * out).map(|_| r.next() & mask).collect(); // [in, out]
    let z: Vec<u32> = (0..groups * out).map(|_| 1 + r.next() % mask).collect(); // 1..=mask so z-1 >= 0
    let s: Vec<f32> = (0..groups * out)
        .map(|_| (1 + r.next() % 64) as f32 / 256.0)
        .collect();
    // Act-order: input row i uses group g_idx[i] (a permutation pattern, not i / group).
    let g_idx: Vec<u32> = (0..inp)
        .map(|i| {
            if act_order {
                ((i * 5) % inp / group) as u32
            } else {
                (i / group) as u32
            }
        })
        .collect();
    let mut qweight = vec![0u32; inp / per * out];
    for i in 0..inp {
        for o in 0..out {
            qweight[(i / per) * out + o] |= q[i * out + o] << (bits * (i % per));
        }
    }
    let mut qzeros = vec![0u32; groups * out / per];
    for g in 0..groups {
        for o in 0..out {
            qzeros[g * (out / per) + o / per] |=
                ((z[g * out + o] - 1) & mask) << (bits * (o % per));
        }
    }
    let mut want = vec![0f32; out * inp];
    for o in 0..out {
        for i in 0..inp {
            let g = g_idx[i] as usize;
            want[o * inp + i] = s[g * out + o] * (q[i * out + o] as f32 - z[g * out + o] as f32);
        }
    }
    let p = "model.layers.0.mlp.up_proj";
    let mut ts = vec![
        T(
            format!("{p}.qweight"),
            "I32",
            vec![inp / per, out],
            u32s(&qweight),
        ),
        T(
            format!("{p}.qzeros"),
            "I32",
            vec![groups, out / per],
            u32s(&qzeros),
        ),
        T(format!("{p}.scales"), "F32", vec![groups, out], f32s(&s)),
        norm_tensor(),
    ];
    if act_order {
        ts.push(T(format!("{p}.g_idx"), "I32", vec![inp], u32s(&g_idx)));
    }
    let cfg = serde_json::json!({"quantization_config": {"quant_method": "gptq", "bits": bits, "group_size": group, "desc_act": act_order}});
    (
        write_model(&format!("gptq{bits}{act_order}"), &ts, cfg),
        want,
    )
}

#[test]
fn gptq_2_4_8_bit_and_act_order_decode_exactly() {
    for (bits, act) in [(4, false), (4, true), (8, false), (2, false)] {
        let (dir, want) = gptq_case(bits, act);
        let st = SafetensorsModel::open(&dir).unwrap();
        assert_eq!(st.prequant_method(), Some("gptq"));
        assert_eq!(
            names(&st),
            vec![
                "model.layers.0.mlp.up_proj.weight".to_string(),
                "model.norm.weight".to_string()
            ]
        );
        let info = st.tensor_info("model.layers.0.mlp.up_proj.weight").unwrap();
        assert_eq!(info.dtype, DEQUANT_DTYPE);
        assert_eq!(info.shape, vec![16, 64]);
        assert!(
            st.tensor_bytes(info).is_err(),
            "logical tensors have no raw bytes"
        );
        assert_same(
            &st.read_tensor_f32("model.layers.0.mlp.up_proj.weight")
                .unwrap(),
            &want,
        );
        assert_same(
            &st.read_tensor_f32("model.norm.weight").unwrap(),
            &[1.0, 2.0, 3.0, 4.0],
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn awq_gemm_decodes_exactly() {
    const ORDER: [usize; 8] = [0, 2, 4, 6, 1, 3, 5, 7]; // AutoAWQ GEMM pack order
    let (inp, out, group) = (64usize, 32usize, 32usize);
    let groups = inp / group;
    let mut r = Lcg(99);
    let q: Vec<u32> = (0..inp * out).map(|_| r.next() & 15).collect();
    let z: Vec<u32> = (0..groups * out).map(|_| r.next() & 15).collect();
    let s: Vec<f32> = (0..groups * out)
        .map(|_| (1 + r.next() % 64) as f32 / 512.0)
        .collect();
    let pack = |v: &[u32], rows: usize| -> Vec<u32> {
        let mut p = vec![0u32; rows * out / 8];
        for row in 0..rows {
            for c in 0..out / 8 {
                for (k, &j) in ORDER.iter().enumerate() {
                    p[row * (out / 8) + c] |= v[row * out + c * 8 + j] << (4 * k);
                }
            }
        }
        p
    };
    let mut want = vec![0f32; out * inp];
    for o in 0..out {
        for i in 0..inp {
            let g = i / group;
            want[o * inp + i] = (q[i * out + o] as f32 - z[g * out + o] as f32) * s[g * out + o];
        }
    }
    let p = "model.layers.0.self_attn.q_proj";
    let ts = vec![
        T(
            format!("{p}.qweight"),
            "I32",
            vec![inp, out / 8],
            u32s(&pack(&q, inp)),
        ),
        T(
            format!("{p}.qzeros"),
            "I32",
            vec![groups, out / 8],
            u32s(&pack(&z, groups)),
        ),
        T(format!("{p}.scales"), "F32", vec![groups, out], f32s(&s)),
        norm_tensor(),
    ];
    let cfg = serde_json::json!({"quantization_config": {"quant_method": "awq", "bits": 4, "group_size": group, "version": "gemm"}});
    let dir = write_model("awq", &ts, cfg);
    let st = SafetensorsModel::open(&dir).unwrap();
    assert_eq!(st.prequant_method(), Some("awq"));
    assert_same(&st.read_tensor_f32(&format!("{p}.weight")).unwrap(), &want);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn mlx_affine_2_4_8_bit_decode_exactly() {
    for bits in [4usize, 8, 2] {
        let (out, inp, group) = (8usize, 128usize, 64usize);
        let per = 32 / bits;
        let mask = (1u32 << bits) - 1;
        let mut r = Lcg(bits as u64);
        let q: Vec<u32> = (0..out * inp).map(|_| r.next() & mask).collect(); // [out, in]
        let s: Vec<f32> = (0..out * inp / group)
            .map(|_| (1 + r.next() % 64) as f32 / 128.0)
            .collect();
        let b: Vec<f32> = (0..out * inp / group)
            .map(|_| -((r.next() % 64) as f32) / 32.0)
            .collect();
        let mut w = vec![0u32; out * inp / per];
        for o in 0..out {
            for i in 0..inp {
                w[o * (inp / per) + i / per] |= q[o * inp + i] << (bits * (i % per));
            }
        }
        let want: Vec<f32> = (0..out * inp)
            .map(|k| {
                let g = (k / inp) * (inp / group) + (k % inp) / group;
                s[g] * q[k] as f32 + b[g]
            })
            .collect();
        let p = "model.embed_tokens";
        let ts = vec![
            T(format!("{p}.weight"), "U32", vec![out, inp / per], u32s(&w)),
            T(
                format!("{p}.scales"),
                "F32",
                vec![out, inp / group],
                f32s(&s),
            ),
            T(
                format!("{p}.biases"),
                "F32",
                vec![out, inp / group],
                f32s(&b),
            ),
            norm_tensor(),
        ];
        let cfg = serde_json::json!({"quantization": {"bits": bits, "group_size": group}});
        let dir = write_model(&format!("mlx{bits}"), &ts, cfg);
        let st = SafetensorsModel::open(&dir).unwrap();
        assert_eq!(st.prequant_method(), Some("mlx"));
        assert_eq!(st.tensors.len(), 2);
        assert_same(
            &st.read_tensor_f32("model.embed_tokens.weight").unwrap(),
            &want,
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn fp8_block_and_per_row_scales_decode_exactly() {
    let (out, inp) = (130usize, 200usize); // not multiples of 128: partial edge blocks
    let mut r = Lcg(5);
    // Avoid the two NaN codes (0x7F, 0xFF).
    let raw: Vec<u8> = (0..out * inp)
        .map(|_| (r.next() % 0x7F) as u8 | if r.next() & 1 == 1 { 0x80 } else { 0 })
        .collect();
    let grid = [(out.div_ceil(128)), (inp.div_ceil(128))];
    let sinv: Vec<f32> = (0..grid[0] * grid[1]).map(|k| 0.5 + k as f32).collect();
    let want: Vec<f32> = (0..out * inp)
        .map(|k| f8_e4m3_to_f32(raw[k]) * sinv[(k / inp / 128) * grid[1] + (k % inp) / 128])
        .collect();
    let ts = vec![
        T(
            "model.layers.0.mlp.down_proj.weight".into(),
            "F8_E4M3",
            vec![out, inp],
            raw.clone(),
        ),
        T(
            "model.layers.0.mlp.down_proj.weight_scale_inv".into(),
            "F32",
            grid.to_vec(),
            f32s(&sinv),
        ),
        norm_tensor(),
    ];
    let cfg = serde_json::json!({"quantization_config": {"quant_method": "fp8", "weight_block_size": [128, 128]}});
    let dir = write_model("fp8block", &ts, cfg);
    let st = SafetensorsModel::open(&dir).unwrap();
    assert_eq!(st.prequant_method(), Some("fp8"));
    assert_same(
        &st.read_tensor_f32("model.layers.0.mlp.down_proj.weight")
            .unwrap(),
        &want,
    );
    let _ = std::fs::remove_dir_all(dir);

    // Per-row weight_scale [out, 1] plus an ignored input_scale (compressed-tensors static scheme).
    let rows: Vec<f32> = (0..out).map(|o| 0.25 * (o + 1) as f32).collect();
    let want: Vec<f32> = (0..out * inp)
        .map(|k| f8_e4m3_to_f32(raw[k]) * rows[k / inp])
        .collect();
    let ts = vec![
        T("lm_head.weight".into(), "F8_E4M3", vec![out, inp], raw),
        T(
            "lm_head.weight_scale".into(),
            "F32",
            vec![out, 1],
            f32s(&rows),
        ),
        T("lm_head.input_scale".into(), "F32", vec![], f32s(&[1.0])),
    ];
    let dir = write_model("fp8row", &ts, serde_json::json!({}));
    let st = SafetensorsModel::open(&dir).unwrap();
    assert_eq!(names(&st), vec!["lm_head.weight".to_string()]);
    assert_same(&st.read_tensor_f32("lm_head.weight").unwrap(), &want);
    let _ = std::fs::remove_dir_all(dir);
}

fn open_err(dir: &Path) -> String {
    let e = SafetensorsModel::open(dir)
        .err()
        .expect("must be refused")
        .to_string();
    let _ = std::fs::remove_dir_all(dir);
    e
}

#[test]
fn hostile_or_unsupported_layouts_are_refused() {
    // bitsandbytes by config.
    let dir = write_model(
        "bnb",
        &[norm_tensor()],
        serde_json::json!({"quantization_config": {"quant_method": "bitsandbytes"}}),
    );
    assert!(open_err(&dir).contains("bitsandbytes"));

    // GPTQ group without a quant_method.
    let (dir, _) = gptq_case(4, false);
    std::fs::write(dir.join("config.json"), b"{}").unwrap();
    assert!(open_err(&dir).contains("quant_method"));

    // GPTQ 3-bit (does not tile a word in this layout).
    let (dir, _) = gptq_case(4, false);
    std::fs::write(
        dir.join("config.json"),
        br#"{"quantization_config":{"quant_method":"gptq","bits":3,"group_size":16}}"#,
    )
    .unwrap();
    assert!(open_err(&dir).contains("3-bit"));

    // GPTQ with a wrong group size (group count no longer matches).
    let (dir, _) = gptq_case(4, false);
    std::fs::write(
        dir.join("config.json"),
        br#"{"quantization_config":{"quant_method":"gptq","bits":4,"group_size":32}}"#,
    )
    .unwrap();
    assert!(open_err(&dir).contains("group"));

    // g_idx naming a group that does not exist (CWE-129): refused at decode.
    let p = "m.l";
    let ts = vec![
        T(format!("{p}.qweight"), "I32", vec![8, 8], u32s(&[0; 64])),
        T(format!("{p}.qzeros"), "I32", vec![1, 1], u32s(&[0])),
        T(format!("{p}.scales"), "F32", vec![1, 8], f32s(&[1.0; 8])),
        T(format!("{p}.g_idx"), "I32", vec![64], u32s(&[7; 64])),
    ];
    let dir = write_model(
        "gidx",
        &ts,
        serde_json::json!({"quantization_config": {"quant_method": "gptq", "bits": 4, "group_size": 64}}),
    );
    let st = SafetensorsModel::open(&dir).unwrap();
    assert!(st
        .read_tensor_f32("m.l.weight")
        .unwrap_err()
        .to_string()
        .contains("g_idx"));
    let _ = std::fs::remove_dir_all(dir);

    // MLX scales with the wrong shape.
    let ts = vec![
        T("e.weight".into(), "U32", vec![2, 8], u32s(&[0; 16])),
        T("e.scales".into(), "F32", vec![2, 3], f32s(&[1.0; 6])),
        T("e.biases".into(), "F32", vec![2, 3], f32s(&[0.0; 6])),
    ];
    let dir = write_model(
        "mlxbad",
        &ts,
        serde_json::json!({"quantization": {"bits": 4, "group_size": 64}}),
    );
    assert!(open_err(&dir).contains("MLX shapes"));

    // FP8 without any scale.
    let ts = vec![T("w.weight".into(), "F8_E4M3", vec![2, 2], vec![0x38; 4])];
    let dir = write_model("fp8noscale", &ts, serde_json::json!({}));
    assert!(open_err(&dir).contains("weight_scale"));

    // FP8 block grid that does not cover the weight.
    let ts = vec![
        T(
            "w.weight".into(),
            "F8_E4M3",
            vec![256, 256],
            vec![0x38; 65536],
        ),
        T("w.weight_scale_inv".into(), "F32", vec![1, 1], f32s(&[1.0])),
    ];
    let dir = write_model("fp8grid", &ts, serde_json::json!({}));
    assert!(open_err(&dir).contains("grid"));
}

#[test]
fn ordinary_checkpoints_are_unchanged() {
    let dir = write_model(
        "plain",
        &[norm_tensor()],
        serde_json::json!({"hidden_size": 4}),
    );
    let st = SafetensorsModel::open(&dir).unwrap();
    assert_eq!(st.prequant_method(), None);
    assert_eq!(st.tensors[0].dtype, "F32");
    let _ = std::fs::remove_dir_all(dir);
}

/// Real-file check (run by hand, see docs/features/native-prequant-safetensors.md): decodes every tensor named in a
/// reference slice file (`NEXUS_PREQUANT_REF`, BF16 originals written by tests/real/runtime/prequant_layer_ref.py)
/// from the pre-quantised checkpoint in `NEXUS_PREQUANT_REAL` and prints the relative error. A wrong bit layout gives
/// an error near or above 100 %; 4-bit / FP8 quantisation stays far below the 25 % ceiling asserted here.
#[test]
#[ignore = "needs a downloaded pre-quantised checkpoint and a reference slice file"]
fn real_prequant_matches_bf16_original() {
    let (Ok(real), Ok(reff)) = (
        std::env::var("NEXUS_PREQUANT_REAL"),
        std::env::var("NEXUS_PREQUANT_REF"),
    ) else {
        panic!("set NEXUS_PREQUANT_REAL and NEXUS_PREQUANT_REF");
    };
    let q = SafetensorsModel::open(&real).unwrap();
    let r = SafetensorsModel::open(&reff).unwrap();
    let method = q
        .prequant_method()
        .expect("checkpoint must be pre-quantised");
    let mut worst = 0f64;
    for t in &r.tensors {
        let want = r.read_tensor_f32_by_info(t).unwrap();
        let full = q.read_tensor_f32(&t.name).unwrap();
        let qshape = &q.tensor_info(&t.name).unwrap().shape;
        // A reference slice may hold only the leading rows of a large tensor (embeddings).
        assert!(
            t.shape.len() == 2 && qshape[1] == t.shape[1] && qshape[0] >= t.shape[0],
            "{} shape",
            t.name
        );
        let got = &full[..want.len()];
        let (mut num, mut den, mut max_abs) = (0f64, 0f64, 0f64);
        for (g, w) in got.iter().zip(&want) {
            let d = f64::from(*g) - f64::from(*w);
            num += d * d;
            den += f64::from(*w) * f64::from(*w);
            max_abs = max_abs.max(d.abs());
        }
        let rel = (num / den).sqrt();
        // AWQ folds a per-input-channel scale into the weight (and its inverse into the previous op), so the
        // comparable quantity is the error after the best scale per input column: a wrong bit layout still
        // scrambles values inside each column and stays near 100 %.
        let cols = t.shape[1];
        let (mut fnum, mut fden) = (0f64, 0f64);
        for c in 0..cols {
            let (mut gw, mut ww) = (0f64, 0f64);
            for r in 0..t.shape[0] {
                let (g, w) = (f64::from(got[r * cols + c]), f64::from(want[r * cols + c]));
                gw += g * w;
                ww += w * w;
            }
            let k = if ww > 0.0 { gw / ww } else { 0.0 };
            for r in 0..t.shape[0] {
                let (g, w) = (f64::from(got[r * cols + c]), f64::from(want[r * cols + c]));
                fnum += (g - k * w) * (g - k * w);
                fden += (k * w) * (k * w);
            }
        }
        let fitted = (fnum / fden).sqrt();
        let gate = if method == "awq" { fitted } else { rel };
        worst = worst.max(gate);
        println!(
            "{{\"method\":\"{method}\",\"tensor\":\"{}\",\"rel_rms\":{rel:.6},\"col_fitted_rel_rms\":{fitted:.6},\"max_abs\":{max_abs:.6}}}",
            t.name
        );
        assert!(gate < 0.25, "{} relative error {gate}", t.name);
    }
    println!(
        "{{\"method\":\"{method}\",\"tensors\":{},\"worst_gated_rel_rms\":{worst:.6}}}",
        r.tensors.len()
    );
}
