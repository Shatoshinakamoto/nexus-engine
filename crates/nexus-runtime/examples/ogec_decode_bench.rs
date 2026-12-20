// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/examples/ogec_decode_bench.rs
// Purpose: OGEC-1 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md).
//          Compares three ways to turn Stable-Diffusion latents into pixels on
//          the CPU: the full KL VAE decoder, the same decoder over overlapping
//          tiles (`ogec_decode::decode_tiled`), and the TAESD tiny decoder
//          (`ogec_decode::TinyDecoder`). Each decode runs in its own process so
//          the peak-memory number belongs to that mode only.
// Synopsis:
//   ogec_decode_bench encode <vae-dir> <in.ppm> <out.lat>
//   ogec_decode_bench decode <full|tiled|tiny> <vae-dir|taesd-file> <in.lat> <out.ppm> [tile overlap]
//   ogec_decode_bench decode <native|shared> <vae-dir> <in.lat> <out.ppm> [tile overlap t<n>|d<side>|synced|oracle]
//          native = NEXUS's own VAE decoder untiled (ogec_vae.rs, OGEC-1b);
//          shared = its tiled decode with GroupNorm statistics shared by all
//          tiles and the mid block on the whole latent; the last argument
//          picks the statistics: t<n> (tiles, n refinement passes),
//          d<side> (one decode at most side cells), synced (exact, layer-synchronous
//          tiles) or oracle (statistics of a full decode).
// Inputs:  binary P6 PPM pictures (made by the test script from public photos),
//          latent files written by `encode` (or by SD-Turbo runs), MIT weights.
// Outputs: a PPM picture and one JSON line on stdout:
//          {"mode","ms_min","ms_runs","rss_after_load_mb","peak_rss_decode_mb","latent_hw"}.
//          peak_rss_decode_mb is the process peak after the weights were loaded
//          (the counter is reset via /proc/self/clear_refs); subtract
//          rss_after_load_mb for the decode's own working memory.
// Security: development tool, not shipped. Inputs are size-checked (PPM header
//          and latent header bounded, CWE-400); no shell, no network.
// Dependencies: the crate itself plus candle (already pinned).
// =============================================================================

use std::io::Write;
use std::path::Path;
use std::time::Instant;

use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::stable_diffusion::vae;
use nexus_runtime::ogec_decode::{self, TileSpec, TinyDecoder};
use nexus_runtime::ogec_vae::VaeDecoder;

const VAE_SCALE: f64 = 0.18215;
const MAX_SIDE: usize = 4096;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

/// Same layout as the SD-Turbo / sd-vae-ft-mse autoencoder.
fn load_vae(dir: &Path) -> vae::AutoEncoderKL {
    let bytes = std::fs::read(dir.join("diffusion_pytorch_model.safetensors"))
        .unwrap_or_else(|_| die("vae weights unreadable"));
    let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &Device::Cpu)
        .unwrap_or_else(|_| die("vae weights invalid"));
    let cfg = vae::AutoEncoderKLConfig {
        block_out_channels: vec![128, 256, 512, 512],
        layers_per_block: 2,
        latent_channels: 4,
        norm_num_groups: 32,
        use_quant_conv: true,
        use_post_quant_conv: true,
    };
    vae::AutoEncoderKL::new(vb, 3, 3, cfg).unwrap_or_else(|e| die(&format!("vae load: {e}")))
}

/// Minimal binary PPM (P6, maxval 255) reader. SECURITY: CWE-400 side cap.
fn read_ppm(p: &Path) -> (usize, usize, Vec<u8>) {
    let b = std::fs::read(p).unwrap_or_else(|_| die("ppm unreadable"));
    let mut fields = Vec::new();
    let mut i = 0;
    while fields.len() < 4 && i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let s = i;
        while i < b.len() && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        fields.push(String::from_utf8_lossy(&b[s..i]).to_string());
    }
    i += 1;
    if fields.len() != 4 || fields[0] != "P6" || fields[3] != "255" {
        die("not a P6 ppm");
    }
    let w: usize = fields[1].parse().unwrap_or_else(|_| die("ppm width"));
    let h: usize = fields[2].parse().unwrap_or_else(|_| die("ppm height"));
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE || b.len() < i + w * h * 3 {
        die("ppm size");
    }
    (w, h, b[i..i + w * h * 3].to_vec())
}

fn write_ppm(p: &Path, w: usize, h: usize, rgb: &[u8]) {
    let mut f = std::fs::File::create(p).unwrap_or_else(|_| die("ppm create"));
    write!(f, "P6\n{w} {h}\n255\n").unwrap();
    f.write_all(rgb).unwrap();
}

/// Latent file: u32 LE h, u32 LE w, then 4*h*w f32 LE (scaled latents).
fn write_lat(p: &Path, t: &Tensor) {
    let (_, _, h, w) = t.dims4().unwrap();
    let v = t.flatten_all().unwrap().to_vec1::<f32>().unwrap();
    let mut out = Vec::with_capacity(8 + v.len() * 4);
    out.extend((h as u32).to_le_bytes());
    out.extend((w as u32).to_le_bytes());
    for x in v {
        out.extend(x.to_le_bytes());
    }
    std::fs::write(p, out).unwrap_or_else(|_| die("lat write"));
}

fn read_lat(p: &Path) -> Tensor {
    let b = std::fs::read(p).unwrap_or_else(|_| die("lat unreadable"));
    if b.len() < 8 {
        die("lat short");
    }
    let h = u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize;
    let w = u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize;
    if h == 0 || w == 0 || h > 512 || w > 512 || b.len() != 8 + 16 * h * w {
        die("lat size");
    }
    let v: Vec<f32> = b[8..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes(*c))
        .collect();
    Tensor::from_vec(v, (1, 4, h, w), &Device::Cpu).unwrap()
}

/// Resets the kernel's peak-RSS counter (Linux >= 4.0) so the next VmHWM read
/// covers only what follows.
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn status_mb(key: &str) -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|k| k.parse::<f64>().ok())
        .map(|k| k / 1024.0)
        .unwrap_or(-1.0)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("encode") if a.len() == 5 => {
            let vae = load_vae(Path::new(&a[2]));
            let (w, h, px) = read_ppm(Path::new(&a[3]));
            if w % 8 != 0 || h % 8 != 0 {
                die("sides must be multiples of 8");
            }
            let t = Tensor::from_vec(
                px.iter().map(|&v| v as f32 / 127.5 - 1.0).collect::<Vec<f32>>(),
                (1, h, w, 3),
                &Device::Cpu,
            )
            .and_then(|t| t.permute((0, 3, 1, 2)))
            .and_then(|t| t.contiguous())
            .unwrap();
            let lat = (vae.encode(&t).and_then(|d| d.sample()).unwrap() * VAE_SCALE).unwrap();
            write_lat(Path::new(&a[4]), &lat);
            println!("{{\"encoded\":[{h},{w}]}}");
        }
        Some("decode") if a.len() >= 6 => {
            let mode = a[2].as_str();
            let lat = read_lat(Path::new(&a[4]));
            let (_, _, lh, lw) = lat.dims4().unwrap();
            let spec = TileSpec {
                tile: a.get(6).and_then(|s| s.parse().ok()).unwrap_or(32),
                overlap: a.get(7).and_then(|s| s.parse().ok()).unwrap_or(8),
            };
            let source_arg = a.get(8).cloned().unwrap_or_else(|| "t0".into());
            let source = nexus_runtime::ogec_vae::StatsSource::parse(&source_arg).unwrap_or_else(|e| die(&e));
            // Load first, then reset the peak counter: we measure the decode.
            let (full, tiny, native) = match mode {
                "full" | "tiled" => (Some(load_vae(Path::new(&a[3]))), None, None),
                "tiny" => (None, Some(TinyDecoder::load(Path::new(&a[3])).unwrap_or_else(|e| die(&e))), None),
                "native" | "shared" => (None, None, Some(VaeDecoder::load(Path::new(&a[3])).unwrap_or_else(|e| die(&e)))),
                _ => die("mode must be full, tiled, tiny, native or shared"),
            };
            reset_peak();
            let base = status_mb("VmRSS:");
            let mut times = Vec::new();
            let mut out = Vec::new();
            // OGEC_RUNS (1..=5, default 3): repeated decodes; the minimum time is reported.
            let runs: usize = std::env::var("OGEC_RUNS")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|n| (1..=5).contains(n))
                .unwrap_or(3);
            for _ in 0..runs {
                let t0 = Instant::now();
                out = match mode {
                    "full" => {
                        let v = full.as_ref().unwrap();
                        let px = v.decode(&(&lat / VAE_SCALE).unwrap()).unwrap();
                        ogec_decode::tensor_to_unit(&px, 0.5, 0.5).unwrap()
                    }
                    "tiled" => {
                        let v = full.as_ref().unwrap();
                        ogec_decode::decode_tiled(&lat, spec, |t| {
                            let px = v.decode(&(t / VAE_SCALE).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                            ((px * 0.5).and_then(|p| p + 0.5)).map_err(|e| e.to_string())
                        })
                        .unwrap_or_else(|e| die(&e))
                    }
                    "native" => native.as_ref().unwrap().decode_full(&lat).unwrap_or_else(|e| die(&e)),
                    "shared" => {
                        native
                            .as_ref()
                            .unwrap()
                            .decode_tiled_shared(&lat, spec, source)
                            .unwrap_or_else(|e| die(&e))
                            .0
                    }
                    _ => {
                        let px = tiny.as_ref().unwrap().decode(&lat).unwrap_or_else(|e| die(&e));
                        ogec_decode::tensor_to_unit(&px, 1.0, 0.0).unwrap()
                    }
                };
                times.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            let rgb = ogec_decode::to_rgb8(&out, lh * 8, lw * 8).unwrap();
            write_ppm(Path::new(&a[5]), lw * 8, lh * 8, &rgb);
            let min = times.iter().cloned().fold(f64::INFINITY, f64::min);
            println!(
                "{{\"mode\":\"{mode}\",\"stats\":\"{source_arg}\",\"tile\":{},\"overlap\":{},\"latent_hw\":[{lh},{lw}],\"ms_min\":{min:.1},\"ms_runs\":{:?},\"rss_after_load_mb\":{base:.1},\"peak_rss_decode_mb\":{:.1}}}",
                if mode == "tiled" || mode == "shared" { spec.tile } else { 0 },
                if mode == "tiled" || mode == "shared" { spec.overlap } else { 0 },
                times.iter().map(|t| (t * 10.0).round() / 10.0).collect::<Vec<_>>(),
                status_mb("VmHWM:")
            );
        }
        _ => die("usage: encode <vae-dir> <in.ppm> <out.lat> | decode <full|tiled|tiny> <weights> <in.lat> <out.ppm> [tile overlap [stats]]"),
    }
}
