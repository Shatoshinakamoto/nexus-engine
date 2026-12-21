//! UNX-RUN-10 debugging probe (TEST TOOLING, not shipped): renders a few short image-to-video / text-to-video clips
//! with `SdPipeline::generate_video` and writes each frame as PNG. Usage:
//! `video_zero_probe <sd21 folder> <init png> <out dir>`. Local files only; no network.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use nexus_runtime::image_diffusion_sd::SdPipeline;
use nexus_runtime::video_zero::VideoRequest;

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    let (dir, init, out) = (&a[1], &a[2], &a[3]);
    let p = SdPipeline::load(std::path::Path::new(dir))?;
    let png = std::fs::read(init).map_err(|e| e.to_string())?;
    let rgb = nexus_runtime::image_codec::decode_png_rgb(&png).map_err(|e| e.to_string())?;
    let rgb = nexus_runtime::image_codec::resize_rgb(&rgb, 256, 256).map_err(|e| e.to_string())?;
    for (name, strength, guidance, prompt) in [
        ("s005", 0.05, 7.5, "a lighthouse"),
        ("s05", 0.5, 7.5, "a lighthouse on a cliff by the sea, photo"),
        ("s05g1", 0.5, 1.0, ""),
    ] {
        let req = VideoRequest {
            prompt,
            negative: "",
            width: 256,
            height: 256,
            frames: 2,
            steps: 10,
            guidance,
            motion: (0.0, 0.0),
            seed: 3,
            init: Some((&rgb.pixels, strength)),
        };
        let t = std::time::Instant::now();
        let (frames, rep) = p.generate_video(&req, &mut |_, _| true)?;
        let mad: f64 = frames[0]
            .iter()
            .zip(&rgb.pixels)
            .map(|(x, y)| (*x as f64 - *y as f64).abs())
            .sum::<f64>()
            / rgb.pixels.len() as f64;
        println!(
            "{name}: {:?} first-frame MAD vs input {mad:.2} in {:?}",
            rep,
            t.elapsed()
        );
        for (i, f) in frames.iter().enumerate() {
            std::fs::write(
                format!("{out}/{name}_{i}.png"),
                nexus_runtime::image_diffusion_candle::encode_png_rgb(f, 256, 256)?,
            )
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
