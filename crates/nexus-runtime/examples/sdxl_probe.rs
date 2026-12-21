//! PRC-20 parity probe (TEST TOOLING, not shipped): runs the native SDXL pipeline on a local diffusers folder and
//! writes every stage as tensors to a safetensors file, so `tests/real/runtime/sdxl_ref.py` can compare each stage
//! with diffusers float32 started from the same noise.
//!
//! Usage: `sdxl_probe <stage> <sdxl folder> <out.safetensors> [key=value ...]`
//!   stage `text`  : text encoders only -> context, pooled (and the negative pair when guided)
//!   stage `unet1` : U-Net only, one pass on the starting noise at the first timestep, conditioning read from
//!                   `cond=<file from the text stage>` -> eps0 (the guided prediction) and the raw batch output
//!   stage `full`  : whole pipeline in low-memory mode (one component at a time) -> latents, pixels (+ out.png)
//!   stage `fullres`: whole pipeline with every component resident (PC-sized for SDXL base)
//! Keys: prompt, negative, width, height, steps, guidance, scheduler (euler|ddim|unipc), seed.
//! Local files only; no network. The prompt is test text, never logged by the library.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use std::collections::HashMap;
use std::path::Path;

use candle_core::{DType, Device, Tensor};
use nexus_runtime::image_diffusion_sdxl as x;

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 {
        return Err(
            "usage: sdxl_probe <text|unet1|full|fullres> <dir> <out.safetensors> [k=v ...]".into(),
        );
    }
    let (stage, dir, out) = (a[1].as_str(), Path::new(&a[2]), &a[3]);
    let kv: HashMap<String, String> = a[4..]
        .iter()
        .filter_map(|s| s.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let get = |k: &str, d: &str| kv.get(k).cloned().unwrap_or_else(|| d.to_string());
    let prompt = get("prompt", "a red fox in the snow, photo");
    let negative = get("negative", "");
    let num = |k: &str, d: &str| get(k, d).parse::<f64>().map_err(|_| format!("bad {k}"));
    let req = x::SdxlRequest {
        prompt: &prompt,
        negative: &negative,
        width: num("width", "512")? as u32,
        height: num("height", "512")? as u32,
        steps: num("steps", "20")? as u32,
        guidance: num("guidance", "5.0")?,
        scheduler: x::SdxlScheduler::parse(&get("scheduler", "euler"))?,
        seed: num("seed", "42")? as u64,
    };
    let e = |e: candle_core::Error| e.to_string();
    let mut dump: HashMap<String, Tensor> = HashMap::new();
    dump.insert(
        "noise".into(),
        x::initial_noise(req.seed, req.width, req.height)?,
    );
    let t0 = std::time::Instant::now();
    let folder = x::SdxlFolder::open(dir)?;
    match stage {
        "text" => {
            let text = x::SdxlText::load(dir)?;
            let c = x::conditioning(&text, &folder, &req)?;
            dump.insert("context".into(), c.context);
            dump.insert("pooled".into(), c.pooled);
            dump.insert("time_ids".into(), c.time_ids);
        }
        "unet1" => {
            let cond = candle_core::safetensors::load(get("cond", ""), &Device::Cpu).map_err(e)?;
            let (ctx, pooled, ids) = (&cond["context"], &cond["pooled"], &cond["time_ids"]);
            let unet = x::SdxlUnet::load(dir)?;
            println!("{{\"unet_load_s\":{:.1}}}", t0.elapsed().as_secs_f64());
            let ec = x::EulerDiscrete::new(&folder.sched, req.steps as usize)?;
            let t = ec.timesteps[0];
            let s0 = ec.sigmas[0];
            let lat = (&dump["noise"] * ec.init_noise_sigma).map_err(e)?;
            let inp = (&lat / (s0 * s0 + 1.0).sqrt()).map_err(e)?;
            let b = ctx.dims()[0];
            let inp = if b == 2 {
                Tensor::cat(&[&inp, &inp], 0).map_err(e)?
            } else {
                inp
            };
            let t1 = std::time::Instant::now();
            let out = unet.forward(&inp, t, ctx, pooled, ids)?;
            println!(
                "{{\"unet_pass_s\":{:.1},\"t\":{t}}}",
                t1.elapsed().as_secs_f64()
            );
            dump.insert("unet_in".into(), inp);
            dump.insert("unet_out".into(), out);
        }
        "full" => {
            // The same stages as `generate_low_memory`, run here so each stage's tensors can be dumped.
            let c = {
                let text = x::SdxlText::load(dir)?;
                x::conditioning(&text, &folder, &req)?
            };
            let mut eps0: Option<Tensor> = None;
            let lat = {
                let unet = x::SdxlUnet::load(dir)?;
                println!("{{\"model_sha256\":\"{}\"}}", unet.sha256);
                let mut hook = |i: usize,
                                _t: usize,
                                _x: &Tensor,
                                eps: &Tensor|
                 -> Result<Option<Tensor>, String> {
                    if i == 0 {
                        eps0 = Some(eps.clone());
                    }
                    Ok(None)
                };
                x::denoise(&unet, &folder, &req, &c, Some(&mut hook))?
            };
            dump.insert("context".into(), c.context);
            dump.insert("pooled".into(), c.pooled);
            dump.insert("eps0".into(), eps0.ok_or("no step")?);
            dump.insert("latents".into(), lat.clone());
            let px = x::SdxlVae::load(dir)?.decode(&lat)?;
            write_pixels(&mut dump, &px, &req, out)?;
        }
        "fullres" => {
            let o = x::SdxlPipeline::load(dir)?.generate(&req)?;
            println!("{{\"model_sha256\":\"{}\"}}", o.model_sha256);
            write_pixels(&mut dump, &o.pixels, &req, out)?;
        }
        _ => return Err("unknown stage".into()),
    }
    let dump: HashMap<String, Tensor> = dump
        .into_iter()
        .map(|(k, v)| (k, v.to_dtype(DType::F32).expect("f32")))
        .collect();
    candle_core::safetensors::save(&dump, out).map_err(e)?;
    println!(
        "{{\"stage\":\"{stage}\",\"seconds\":{:.1}}}",
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Stores the pixels as an f32 `(h, w, 3)` tensor and writes `<out>.png`.
fn write_pixels(
    dump: &mut HashMap<String, Tensor>,
    px: &[u8],
    req: &x::SdxlRequest<'_>,
    out: &str,
) -> Result<(), String> {
    let v: Vec<f32> = px.iter().map(|&p| p as f32).collect();
    let t = Tensor::from_vec(
        v,
        (req.height as usize, req.width as usize, 3),
        &Device::Cpu,
    )
    .map_err(|e| e.to_string())?;
    dump.insert("pixels".into(), t);
    let png = nexus_runtime::image_diffusion_candle::encode_png_rgb(px, req.width, req.height)?;
    std::fs::write(format!("{out}.png"), png).map_err(|e| e.to_string())
}
