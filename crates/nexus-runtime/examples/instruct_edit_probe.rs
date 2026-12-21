//! UNX-RUN-09 G3 reference probe (TEST TOOLING, not shipped): runs a native InstructPix2Pix edit and writes the
//! edited PNG plus the exact starting noise (little-endian f32, shape 1x4xH/8xW/8) so the diffusers reference can be
//! run from the identical tensor. Usage:
//! `instruct_edit_probe <pix2pix folder> <input png> <size> <steps> <seed> <instruction> <out png> <noise file>`.
//! Local files only; no network.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use nexus_runtime::image_instruct_edit::{EditRequest, Pix2Pix};

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 9 {
        return Err("usage: instruct_edit_probe <dir> <in.png> <size> <steps> <seed> <instruction> <out.png> <noise>".into());
    }
    let size: u32 = a[3].parse().map_err(|_| "size")?;
    let steps: u32 = a[4].parse().map_err(|_| "steps")?;
    let seed: u64 = a[5].parse().map_err(|_| "seed")?;
    let t = std::time::Instant::now();
    let p = Pix2Pix::load(std::path::Path::new(&a[1]))?;
    let load = t.elapsed();
    let png = std::fs::read(&a[2]).map_err(|e| e.to_string())?;
    let rgb = nexus_runtime::image_codec::decode_png_rgb(&png).map_err(|e| e.to_string())?;
    let rgb =
        nexus_runtime::image_codec::resize_rgb(&rgb, size, size).map_err(|e| e.to_string())?;
    let req = EditRequest {
        instruction: &a[6],
        picture: &rgb.pixels,
        width: size,
        height: size,
        steps,
        text_guidance: 7.5,
        image_guidance: 1.5,
        seed,
    };
    let t = std::time::Instant::now();
    let px = p.edit(&req)?;
    println!("load {:?}, edit {:?}", load, t.elapsed());
    std::fs::write(
        &a[7],
        nexus_runtime::image_diffusion_candle::encode_png_rgb(&px, size, size)?,
    )
    .map_err(|e| e.to_string())?;
    // The resized input too, so the reference starts from the same pixels.
    std::fs::write(
        format!("{}.input.png", a[7]),
        nexus_runtime::image_diffusion_candle::encode_png_rgb(&rgb.pixels, size, size)?,
    )
    .map_err(|e| e.to_string())?;
    let noise: Vec<u8> = Pix2Pix::start_noise(seed, size, size)
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();
    std::fs::write(&a[8], noise).map_err(|e| e.to_string())?;
    Ok(())
}
