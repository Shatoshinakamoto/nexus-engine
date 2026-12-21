//! UNX-RUN-09 G4 reference probe (TEST TOOLING, not shipped): renders SD 2.x text-to-image (DDIM) with LoRA adapters
//! merged natively, for comparison with diffusers + peft from the same starting noise. Usage:
//! `lora_probe <sd2 folder> <size> <steps> <seed> <prompt> <out png> [<adapter.safetensors>=<weight> ...]`.
//! Local files only; no network.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use nexus_runtime::image_diffusion_sd::{SdPipeline, SdRequest, SdScheduler};
use nexus_runtime::image_lora::Adapter;

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 7 {
        return Err(
            "usage: lora_probe <dir> <size> <steps> <seed> <prompt> <out.png> [file=weight ...]"
                .into(),
        );
    }
    let size: u32 = a[2].parse().map_err(|_| "size")?;
    let steps: u32 = a[3].parse().map_err(|_| "steps")?;
    let seed: u64 = a[4].parse().map_err(|_| "seed")?;
    let adapters: Vec<Adapter> = a[7..]
        .iter()
        .map(|s| {
            let (p, w) = s.rsplit_once('=').ok_or("adapter=weight")?;
            Ok(Adapter {
                name: "probe".into(),
                path: p.into(),
                weight: w.parse().map_err(|_| "weight")?,
            })
        })
        .collect::<Result<_, String>>()?;
    let t = std::time::Instant::now();
    let p = SdPipeline::load_with_adapters(std::path::Path::new(&a[1]), &adapters)?;
    let load = t.elapsed();
    let t = std::time::Instant::now();
    let px = p.generate(&SdRequest {
        prompt: &a[5],
        negative: "",
        width: size,
        height: size,
        steps,
        guidance: 7.5,
        scheduler: SdScheduler::Ddim,
        seed,
    })?;
    println!("load {load:?} render {:?}", t.elapsed());
    std::fs::write(
        &a[6],
        nexus_runtime::image_diffusion_candle::encode_png_rgb(&px, size, size)?,
    )
    .map_err(|e| e.to_string())
}
