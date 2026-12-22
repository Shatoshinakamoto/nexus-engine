// =============================================================================
// File: crates/nexus-runtime/src/bin/nexus-mirage.rs
// Purpose: `nexus-mirage` - run the Mirage vision model (Cactus Compute, Apache-2.0) on an image with either
//          NEXUS's native Rust implementation (`--engine native`, default), Cactus's own engine through its Python
//          package (`--engine official`, opt-in, operator-installed), or both side by side (`--engine both`).
//          Also `verify-cact`: proves the native 2-bit CQ codec is bit-exact against the released `mirage.cact`.
//          Self-contained, auto-discovered by Cargo; deleting this file removes the command (opt-in, unstable).
// Inputs:  CLI flags; an image file (untrusted); a model folder (config.json + mirage.safetensors [+ mirage.cact])
//          or a `.nxm` v2.1 composite holding that folder.
// Outputs: JSON on stdout. Exit codes: 0 ok, 2 usage, 1 failure (fixed error code on stderr).
// Security controls: CWE-20 (flag ranges checked), CWE-22/59 (files must be regular files, symlinks refused by the
//          loaders), CWE-209 (fixed error codes), CWE-400 (caps in the loaders; official engine timeout).
// Dependencies: nexus_runtime (vision_mirage*, image_codec), nexus_ollama (composite unpack), serde_json.
// =============================================================================

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use nexus_runtime::vision_mirage::{MirageModel, MirageOptions, Precision};
use nexus_runtime::vision_mirage_cq::{cq2_kernel_in_out, Cact};
use nexus_runtime::vision_mirage_official as official;

const USAGE: &str = "usage:
  nexus-mirage describe --image FILE [--model DIR|FILE.nxm] [--engine native|official|both]
                        [--precision deploy|float] [--conf 0..1] [--text-conf 0..1] [--no-ocr] [--masks largest|polygons|bitmap] [--timeout SECS]
  nexus-mirage verify-cact --model DIR
  nexus-mirage official-status";

fn arg<'a>(a: &'a [String], k: &str) -> Option<&'a str> {
    a.iter()
        .position(|x| x == k)
        .and_then(|i| a.get(i + 1))
        .map(|s| s.as_str())
}

fn frac(a: &[String], k: &str, d: f32) -> Result<f32, String> {
    match arg(a, k) {
        None => Ok(d),
        Some(s) => s
            .parse::<f32>()
            .ok()
            .filter(|v| (0.0..=1.0).contains(v))
            .ok_or_else(|| format!("bad {k}")),
    }
}

/// A folder, or a `.nxm` v2.1 composite unpacked into a private folder next to it.
fn model_dir(spec: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(spec);
    if p.extension().is_some_and(|e| e == "nxm") {
        let base = std::env::temp_dir().join(format!("nexus-mirage-{}", std::process::id()));
        let store = nexus_ollama::composite_v21::ComponentStore::open(base.join("store"))
            .map_err(|_| "nxm-store-failed".to_string())?;
        let out = base.join("unpacked");
        let rep = nexus_ollama::composite_v21::unpack_composite(&p, &out, &store)
            .map_err(|_| "nxm-unpack-failed".to_string())?;
        // find the folder that holds mirage.safetensors among the written files
        for w in &rep.written {
            let wp = PathBuf::from(&w.path);
            if wp.file_name().is_some_and(|n| n == "mirage.safetensors") {
                return wp
                    .parent()
                    .map(Path::to_path_buf)
                    .ok_or_else(|| "nxm-layout".to_string());
            }
        }
        return Err("nxm-has-no-mirage-weights".into());
    }
    Ok(p)
}

fn run() -> Result<serde_json::Value, (u8, String)> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let usage = |m: &str| (2u8, format!("{m}\n{USAGE}"));
    match a.first().map(String::as_str) {
        Some("official-status") => Ok(serde_json::json!({
            "available": official::is_available(),
            "python": official::python_path().to_string_lossy(),
            "licence": official::UPSTREAM_LICENCE,
            "attribution": official::UPSTREAM_ATTRIBUTION,
        })),
        Some("verify-cact") => {
            let dir = model_dir(arg(&a, "--model").ok_or_else(|| usage("--model required"))?)
                .map_err(|e| (1, e))?;
            verify_cact(&dir).map_err(|e| (1, e))
        }
        Some("describe") => {
            let image = PathBuf::from(arg(&a, "--image").ok_or_else(|| usage("--image required"))?);
            let engine = arg(&a, "--engine").unwrap_or("native");
            if !["native", "official", "both"].contains(&engine) {
                return Err(usage("bad --engine"));
            }
            let opt = MirageOptions {
                conf: frac(&a, "--conf", 0.3).map_err(|e| usage(&e))?,
                text_conf: frac(&a, "--text-conf", 0.3).map_err(|e| usage(&e))?,
                read_text: !a.iter().any(|x| x == "--no-ocr"),
                masks: match arg(&a, "--masks") {
                    None => None,
                    Some(m) => Some(
                        nexus_runtime::vision_mirage_mask::MaskFormat::parse(m)
                            .ok_or_else(|| usage("bad --masks (largest|polygons|bitmap)"))?,
                    ),
                },
            };
            let mut out = serde_json::Map::new();
            if engine != "official" {
                let dir = model_dir(
                    arg(&a, "--model")
                        .ok_or_else(|| usage("--model required for the native engine"))?,
                )
                .map_err(|e| (1, e))?;
                let precision = match arg(&a, "--precision").unwrap_or("deploy") {
                    "deploy" => Precision::Deploy2Bit,
                    "float" => Precision::Float,
                    _ => return Err(usage("bad --precision")),
                };
                let t = std::time::Instant::now();
                let model = MirageModel::load(&dir, precision).map_err(|e| (1, e))?;
                let load_ms = t.elapsed().as_millis() as u64;
                let bytes =
                    std::fs::read(&image).map_err(|_| (1, "image-unreadable".to_string()))?;
                let img = nexus_runtime::image_codec::decode_image_rgb(&bytes)
                    .map_err(|e| (1, e.to_string()))?;
                let r = model.describe(&img, &opt).map_err(|e| (1, e))?;
                let mut v = serde_json::to_value(&r).map_err(|_| (1, "serialise".to_string()))?;
                v["load_ms"] = load_ms.into();
                v["precision"] = format!("{:?}", model.precision).into();
                v["weights_sha256"] = model.weights_sha256.clone().into();
                v["licence_note"] =
                    "native NEXUS code; Mirage weights (c) Cactus Compute, Apache-2.0".into();
                out.insert("native".into(), v);
            }
            if engine != "native" {
                let secs = arg(&a, "--timeout")
                    .map(|s| s.parse::<u64>().ok().filter(|v| (1..=3600).contains(v)))
                    .unwrap_or(Some(300))
                    .ok_or_else(|| usage("bad --timeout"))?;
                let mut o = serde_json::json!({ "conf": opt.conf, "text_conf": opt.text_conf });
                if let Some(m) = arg(&a, "--masks") {
                    o["fields"] = serde_json::json!(["bbox", "score", "mask"]);
                    o["mask_format"] = m.into();
                }
                match official::describe_official(&image, &o, Duration::from_secs(secs)) {
                    Ok(r) => {
                        out.insert("official".into(), r);
                    }
                    // In side-by-side mode a missing official engine must not hide the native answer: report the
                    // short error code and its fixed hint (never the engine's stderr) next to the native result.
                    Err(e) if engine == "both" => {
                        out.insert(
                            "official".into(),
                            serde_json::json!({
                                "error": e,
                                "hint": official::error_hint(&e),
                                "available": official::is_available(),
                            }),
                        );
                    }
                    Err(e) => {
                        let msg = match official::error_hint(&e) {
                            Some(h) => format!("{e} ({h})"),
                            None => e,
                        };
                        return Err((1, msg));
                    }
                }
            }
            Ok(serde_json::Value::Object(out))
        }
        _ => Err(usage("unknown command")),
    }
}

/// Re-quantises the safetensors matrices with the native CQ codec and compares them with the 2-bit records in the
/// released `mirage.cact` (the attention projections are the CQ records whose shapes match, in file order).
fn verify_cact(dir: &Path) -> Result<serde_json::Value, String> {
    let raw = std::fs::read(dir.join("mirage.cact")).map_err(|_| "cact-unreadable".to_string())?;
    let cact = Cact::parse(raw)?;
    let st = std::fs::read(dir.join("mirage.safetensors"))
        .map_err(|_| "safetensors-unreadable".to_string())?;
    // Minimal header walk for the 60 attention kernels of the encoder.
    let n = u64::from_le_bytes(st[..8].try_into().map_err(|_| "bad")?) as usize;
    let hdr: serde_json::Value =
        serde_json::from_slice(&st[8..8 + n]).map_err(|_| "bad header".to_string())?;
    let get = |name: &str| -> Option<(Vec<usize>, Vec<f32>)> {
        let v = &hdr[name];
        let shape: Vec<usize> = v["shape"]
            .as_array()?
            .iter()
            .map(|x| x.as_u64().unwrap_or(0) as usize)
            .collect();
        let o = v["data_offsets"].as_array()?;
        let (a, b) = (
            8 + n + o[0].as_u64()? as usize,
            8 + n + o[1].as_u64()? as usize,
        );
        Some((
            shape,
            st.get(a..b)?
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
        ))
    };
    // CQ records with the attention shapes appear in groups of five per block (q, k, v, gate, out).
    let cq: Vec<usize> = (0..cact.records.len())
        .filter(|&i| {
            let r = &cact.records[i];
            r.dtype == 3
                && r.bits == 2
                && matches!(
                    r.shape.as_slice(),
                    [128, 512] | [32, 512] | [64, 512] | [256, 512] | [512, 256]
                )
        })
        .collect();
    // The encoder's 12 blocks are the LAST 60 such records before the heads (decoder ones come first and differ).
    let start = cq
        .windows(5)
        .position(|w| {
            cact.records[w[0]].shape == [128, 512]
                && cact.records[w[1]].shape == [32, 512]
                && cact.records[w[4]].shape == [512, 256]
        })
        .ok_or("cact-layout-unexpected")?;
    let mut checked = 0usize;
    let mut max_err = 0f32;
    // Elements whose dequantised value differs by more than float noise mean a different 2-bit code was picked
    // (f32 rotation can flip a code that sits exactly between two levels); count them separately.
    let (mut total, mut differ) = (0usize, 0usize);
    for l in 0..12 {
        for (k, p) in ["q_proj", "k_proj", "v_proj", "gate_proj", "out_proj"]
            .iter()
            .enumerate()
        {
            let rec = cq[start + l * 5 + k];
            let (shape, w) =
                get(&format!("top_{l}/self_attn/{p}/kernel")).ok_or("safetensors-missing")?;
            let q = cq2_kernel_in_out(&w, shape[0], shape[1]); // [in, out]
            let d = cact.dequant_cq(rec)?; // [out, in]
            for i in 0..shape[0] {
                for o in 0..shape[1] {
                    let e = (q[i * shape[1] + o] - d[o * shape[0] + i]).abs();
                    max_err = max_err.max(e);
                    total += 1;
                    if e > 1e-5 {
                        differ += 1;
                    }
                }
            }
            checked += 1;
        }
    }
    Ok(serde_json::json!({
        "matrices_checked": checked,
        "weights_checked": total,
        "weights_with_other_code": differ,
        "match_fraction": 1.0 - differ as f64 / total.max(1) as f64,
        "max_abs_diff": max_err,
        "bit_exact": max_err == 0.0
    }))
}

fn main() -> ExitCode {
    match run() {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err((c, e)) => {
            eprintln!("nexus-mirage: {e}");
            ExitCode::from(c)
        }
    }
}
