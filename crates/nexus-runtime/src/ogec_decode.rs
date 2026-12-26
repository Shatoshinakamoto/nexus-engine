// =============================================================================
// File: crates/nexus-runtime/src/ogec_decode.rs
// Purpose: OGEC-1 of the Omnimodal Generative Efferent Cortex plan
//          (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md): the "tiled
//          micro-VAE decoding" of spec section 3.1, as two measurable decoders
//          for Stable-Diffusion-family latents:
//            1. `decode_tiled`: run any latent decoder (the full KL VAE) over
//               overlapping latent tiles and feather-blend the pixel tiles, so
//               peak memory follows the tile size and not the picture size;
//            2. `TinyDecoder`: the TAESD tiny decoder (about 1.2 M parameters,
//               MIT licence) written on candle, a cheap "micro decoder" for
//               previews and streaming.
//          Plus `psnr_u8` and `to_rgb8` helpers the measurements use.
// Inputs:  Latent tensors produced by our own samplers (shape (1, 4, h, w),
//          already multiplied by the VAE scaling factor), and a TAESD decoder
//          weight file installed by the person (safetensors).
// Outputs: RGB pixels in [0, 1] (f32, channel-major) or RGB8 (HWC).
// Trust boundary: the weight file is on the person's disk but is treated as
//          untrusted input to the parser; latents are produced in process.
// Security controls:
//   - CWE-502: safetensors only (no pickle, no code), loaded from an in-memory
//     buffer with `VarBuilder::from_buffered_safetensors` (no mmap of a file
//     that could change underneath us, same rule as image_diffusion_candle.rs).
//   - CWE-400: weight-file size cap (`MAX_TINY_DECODER_BYTES`), tile size and
//     overlap range checks (`TileSpec::validate`), latent size cap
//     (`MAX_LATENT_SIDE`) before any buffer is allocated.
//   - CWE-190: all index arithmetic is on usize values bounded by the caps
//     above; products are checked with `checked_mul`.
//   - No `unsafe`, no logging of prompts or pixels (CWE-532).
// Standards: NIST SP 800-53 SI-10 (input validation), SC-5 (resource
//          availability); OWASP ASVS V5.1.
// Dependencies: candle-core / candle-nn (already pinned in the workspace for the
//          SD-Turbo backend); nothing new.
// =============================================================================

use std::path::Path;

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::{Conv2dConfig, VarBuilder};

use crate::sd_blocks::fast::{conv2d, conv2d_no_bias, FastConv2d};
use crate::sd_blocks::par;

/// SECURITY: CWE-400 cap on the TAESD decoder file (the real file is 4.9 MB).
pub const MAX_TINY_DECODER_BYTES: u64 = 64 * 1024 * 1024;
/// SECURITY: CWE-400 largest latent side accepted (latent 512 = 4096 px).
pub const MAX_LATENT_SIDE: usize = 512;
/// Pixels per latent cell for SD-family autoencoders.
pub const LATENT_TO_PIXEL: usize = 8;

fn e2s(e: impl std::fmt::Display) -> String {
    e.to_string().chars().take(120).collect()
}

/// Reads a file fully after checking its size against `cap`.
///
/// Security: CWE-400 - the size is checked from metadata before reading, so an
/// oversized file is refused without being loaded.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let len = std::fs::metadata(path)
        .map_err(|_| "weights-missing".to_string())?
        .len();
    if len > cap {
        return Err("weights-too-large".into());
    }
    std::fs::read(path).map_err(|_| "weights-unreadable".into())
}

// -----------------------------------------------------------------------------
// TAESD tiny decoder
// -----------------------------------------------------------------------------

/// One TAESD residual block: `relu(conv(relu(conv(relu(conv(x))))) + x)`.
/// All TAESD decoder blocks are 64 -> 64, so the skip is the identity.
struct TinyBlock {
    c0: FastConv2d,
    c2: FastConv2d,
    c4: FastConv2d,
}

impl TinyBlock {
    fn new(vb: VarBuilder) -> candle_core::Result<Self> {
        let cfg = Conv2dConfig {
            padding: 1,
            ..Default::default()
        };
        Ok(Self {
            c0: conv2d(64, 64, 3, cfg, vb.pp("conv.0"))?,
            c2: conv2d(64, 64, 3, cfg, vb.pp("conv.2"))?,
            c4: conv2d(64, 64, 3, cfg, vb.pp("conv.4"))?,
        })
    }

    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let h = self.c0.forward(x)?.relu()?;
        let h = self.c2.forward(&h)?.relu()?;
        let h = self.c4.forward(&h)?;
        (h + x)?.relu()
    }
}

/// The TAESD decoder for SD 1.x / 2.x latents (`madebyollin/taesd`,
/// `taesd_decoder.safetensors`). The layout follows the reference
/// `nn.Sequential` indices: 1 conv, 3-5 blocks, 6 upsample, 7 conv (no bias),
/// 8-10 blocks, 11 upsample, 12 conv, 13-15 blocks, 16 upsample, 17 conv,
/// 18 block, 19 output conv.
pub struct TinyDecoder {
    conv_in: FastConv2d,
    stages: Vec<(Vec<TinyBlock>, Option<FastConv2d>)>,
    conv_out: FastConv2d,
    device: Device,
}

impl TinyDecoder {
    /// Loads `taesd_decoder.safetensors`.
    ///
    /// Errors: `weights-missing`, `weights-too-large`, `weights-invalid`,
    /// `tiny-decoder-load-failed:<reason>` (a tensor is missing or has the
    /// wrong shape).
    ///
    /// Loaded inside `sd_blocks::fast::build_fast_shared`, its convolutions
    /// run on NEXUS's kernels (LTX-E32); otherwise on candle's.
    ///
    /// Security: CWE-502 / CWE-400 - size-capped read, safetensors from a
    /// buffer, shapes checked by candle against the fixed architecture.
    pub fn load(path: &Path) -> Result<Self, String> {
        let device = Device::Cpu;
        let bytes = read_capped(path, MAX_TINY_DECODER_BYTES)?;
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &device)
            .map_err(|_| "weights-invalid".to_string())?;
        let build = || -> candle_core::Result<Self> {
            let cfg = Conv2dConfig {
                padding: 1,
                ..Default::default()
            };
            let conv_in = conv2d(4, 64, 3, cfg, vb.pp("1"))?;
            let mut stages = Vec::new();
            // (block indices, the bias-free conv after the upsample)
            for (blocks, conv) in [
                (vec![3, 4, 5], Some(7)),
                (vec![8, 9, 10], Some(12)),
                (vec![13, 14, 15], Some(17)),
                (vec![18], None),
            ] {
                let bs = blocks
                    .iter()
                    .map(|i| TinyBlock::new(vb.pp(i.to_string())))
                    .collect::<candle_core::Result<Vec<_>>>()?;
                let c = match conv {
                    Some(i) => Some(conv2d_no_bias(64, 64, 3, cfg, vb.pp(i.to_string()))?),
                    None => None,
                };
                stages.push((bs, c));
            }
            let conv_out = conv2d(64, 3, 3, cfg, vb.pp("19"))?;
            Ok(Self {
                conv_in,
                stages,
                conv_out,
                device: device.clone(),
            })
        };
        build().map_err(|e| format!("tiny-decoder-load-failed:{}", e2s(e)))
    }

    /// The device the decoder runs on (CPU).
    pub fn device(&self) -> &Device {
        &self.device
    }

    /// Decodes scaled SD latents `(1, 4, h, w)` to pixels `(1, 3, 8h, 8w)` in
    /// roughly [0, 1] (the caller clamps).
    pub fn decode(&self, latents: &Tensor) -> Result<Tensor, String> {
        check_latents(latents)?;
        let run = || -> candle_core::Result<Tensor> {
            // Reference "Clamp" layer: tanh(x / 3) * 3 bounds the input.
            let mut x = ((latents / 3.0)?.tanh()? * 3.0)?;
            x = self.conv_in.forward(&x)?.relu()?;
            for (blocks, conv) in &self.stages {
                for b in blocks {
                    x = b.forward(&x)?;
                }
                if let Some(c) = conv {
                    x = c.forward(&par::upsample_2x(&x)?)?;
                }
            }
            self.conv_out.forward(&x)
        };
        run().map_err(e2s)
    }
}

/// SECURITY: CWE-400 / CWE-20 - shape and size checks for a latent tensor.
fn check_latents(latents: &Tensor) -> Result<(usize, usize), String> {
    let (n, c, h, w) = latents.dims4().map_err(|_| "latents-shape".to_string())?;
    if n != 1 || c != 4 || h == 0 || w == 0 || h > MAX_LATENT_SIDE || w > MAX_LATENT_SIDE {
        return Err("latents-shape".into());
    }
    Ok((h, w))
}

// -----------------------------------------------------------------------------
// Tiled decoding with feathered overlap
// -----------------------------------------------------------------------------

/// Tile size and overlap, in latent cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileSpec {
    /// Side of a square latent tile (8 px per cell).
    pub tile: usize,
    /// Cells shared by neighbouring tiles; blended linearly.
    pub overlap: usize,
}

impl TileSpec {
    /// SECURITY: CWE-20 / CWE-400 - tile in 8..=256 cells, overlap below half
    /// a tile (so the stride stays positive and the tile count bounded).
    pub fn validate(&self) -> Result<(), String> {
        if !(8..=256).contains(&self.tile) || self.overlap * 2 >= self.tile {
            return Err("tile-spec-invalid".into());
        }
        Ok(())
    }
}

/// Start offsets of tiles of length `tile` with stride `tile - overlap` that
/// cover `0..len`; the last tile is moved back to end exactly at `len`.
pub fn tile_starts(len: usize, tile: usize, overlap: usize) -> Vec<usize> {
    if tile >= len {
        return vec![0];
    }
    let stride = tile - overlap;
    let mut v = Vec::new();
    let mut s = 0;
    while s + tile < len {
        v.push(s);
        s += stride;
    }
    v.push(len - tile);
    v.dedup();
    v
}

/// Blend weight of pixel `p` (0-based inside a tile of `size` px) when the
/// tile has a neighbour before (`lo`) / after (`hi`) it: a linear ramp over
/// the `ramp` px of overlap on each shared side, 1 elsewhere.
fn ramp_weight(p: usize, size: usize, ramp: usize, lo: bool, hi: bool) -> f32 {
    let mut w = 1.0f32;
    if ramp > 0 {
        if lo {
            w = w.min((p as f32 + 0.5) / ramp as f32);
        }
        if hi {
            w = w.min((size - p) as f32 / ramp as f32 - 0.5 / ramp as f32);
        }
    }
    w.clamp(1e-3, 1.0)
}

/// Decodes `latents` `(1, 4, h, w)` tile by tile with `decode`, which must
/// map a latent tile `(1, 4, th, tw)` to pixels `(1, 3, 8*th, 8*tw)` in
/// [0, 1]. Returns channel-major f32 pixels (`3 * 8h * 8w`) in [0, 1].
///
/// Only one tile's decoder activations are alive at a time, so peak memory
/// is set by `spec.tile`, not by the picture size. The result is NOT
/// bit-identical to a full decode: the SD VAE has a self-attention layer in
/// its mid block whose context becomes the tile instead of the whole picture;
/// the OGEC-1 measurement reports how much that changes the output.
///
/// Security: CWE-400 - latent size and tile spec validated first; the output
/// buffer size is computed with checked arithmetic.
pub fn decode_tiled<F>(latents: &Tensor, spec: TileSpec, decode: F) -> Result<Vec<f32>, String>
where
    F: FnMut(&Tensor) -> Result<Tensor, String>,
{
    let (h, w) = check_latents(latents)?;
    tile_and_blend(latents, h, w, spec, decode)
}

/// Like [`decode_tiled`] but over feature maps `(1, C, h, w)` with any
/// channel count 1..=1024 (OGEC-1b tiles the VAE's mid-block features, which
/// have 512 channels); `decode` still returns pixels `(1, 3, 8*th, 8*tw)`.
///
/// Security: CWE-400 - same size caps as `decode_tiled`, plus a channel cap.
pub fn decode_tiled_features<F>(
    features: &Tensor,
    spec: TileSpec,
    decode: F,
) -> Result<Vec<f32>, String>
where
    F: FnMut(&Tensor) -> Result<Tensor, String>,
{
    let (n, c, h, w) = features.dims4().map_err(|_| "latents-shape".to_string())?;
    if n != 1
        || !(1..=1024).contains(&c)
        || h == 0
        || w == 0
        || h > MAX_LATENT_SIDE
        || w > MAX_LATENT_SIDE
    {
        return Err("latents-shape".into());
    }
    tile_and_blend(features, h, w, spec, decode)
}

fn tile_and_blend<F>(
    latents: &Tensor,
    h: usize,
    w: usize,
    spec: TileSpec,
    mut decode: F,
) -> Result<Vec<f32>, String>
where
    F: FnMut(&Tensor) -> Result<Tensor, String>,
{
    spec.validate()?;
    let (ph, pw) = (h * LATENT_TO_PIXEL, w * LATENT_TO_PIXEL);
    let plane = ph.checked_mul(pw).ok_or("size-overflow")?;
    let total = plane.checked_mul(3).ok_or("size-overflow")?;
    let mut acc = vec![0f32; total];
    let mut wsum = vec![0f32; plane];
    let ys = tile_starts(h, spec.tile.min(h), spec.overlap);
    let xs = tile_starts(w, spec.tile.min(w), spec.overlap);
    let ramp = spec.overlap * LATENT_TO_PIXEL;
    for (yi, &y0) in ys.iter().enumerate() {
        let th = spec.tile.min(h);
        for (xi, &x0) in xs.iter().enumerate() {
            let tw = spec.tile.min(w);
            let tile = latents
                .narrow(2, y0, th)
                .and_then(|t| t.narrow(3, x0, tw))
                .and_then(|t| t.contiguous())
                .map_err(e2s)?;
            let px = decode(&tile)?;
            let (_, c, pth, ptw) = px.dims4().map_err(e2s)?;
            if c != 3 || pth != th * LATENT_TO_PIXEL || ptw != tw * LATENT_TO_PIXEL {
                return Err("tile-decode-shape".into());
            }
            let v = px
                .flatten_all()
                .and_then(|t| t.to_vec1::<f32>())
                .map_err(e2s)?;
            let (lo_y, hi_y) = (yi > 0, yi + 1 < ys.len());
            let (lo_x, hi_x) = (xi > 0, xi + 1 < xs.len());
            let (oy, ox) = (y0 * LATENT_TO_PIXEL, x0 * LATENT_TO_PIXEL);
            for py in 0..pth {
                let wy = ramp_weight(py, pth, ramp, lo_y, hi_y);
                for pxi in 0..ptw {
                    let wgt = wy * ramp_weight(pxi, ptw, ramp, lo_x, hi_x);
                    let dst = (oy + py) * pw + ox + pxi;
                    wsum[dst] += wgt;
                    for ch in 0..3 {
                        acc[ch * plane + dst] += wgt * v[ch * pth * ptw + py * ptw + pxi];
                    }
                }
            }
        }
    }
    for ch in 0..3 {
        for i in 0..plane {
            acc[ch * plane + i] /= wsum[i];
        }
    }
    Ok(acc)
}

// -----------------------------------------------------------------------------
// Pixel helpers
// -----------------------------------------------------------------------------

/// Channel-major [0, 1] f32 pixels (`3 * h * w`) to RGB8 HWC.
pub fn to_rgb8(chw: &[f32], h: usize, w: usize) -> Result<Vec<u8>, String> {
    let plane = h.checked_mul(w).ok_or("size-overflow")?;
    if chw.len() != plane * 3 {
        return Err("pixel-shape".into());
    }
    let mut out = vec![0u8; plane * 3];
    for i in 0..plane {
        for ch in 0..3 {
            out[i * 3 + ch] = (chw[ch * plane + i].clamp(0.0, 1.0) * 255.0).round() as u8;
        }
    }
    Ok(out)
}

/// A `(1, 3, H, W)` pixel tensor to channel-major f32, mapping it to [0, 1]
/// with `x * scale + shift` (KL VAE: scale 0.5, shift 0.5; TAESD: 1, 0).
pub fn tensor_to_unit(px: &Tensor, scale: f64, shift: f64) -> Result<Vec<f32>, String> {
    ((px * scale).and_then(|t| t + shift))
        .and_then(|t| t.clamp(0f32, 1f32))
        .and_then(|t| t.flatten_all())
        .and_then(|t| t.to_vec1::<f32>())
        .map_err(e2s)
}

/// Peak signal-to-noise ratio of two equally sized 8-bit pictures, in dB
/// (`f64::INFINITY` when identical).
pub fn psnr_u8(a: &[u8], b: &[u8]) -> Result<f64, String> {
    if a.len() != b.len() || a.is_empty() {
        return Err("psnr-shape".into());
    }
    let mse: f64 = a
        .iter()
        .zip(b)
        .map(|(&x, &y)| {
            let d = x as f64 - y as f64;
            d * d
        })
        .sum::<f64>()
        / a.len() as f64;
    if mse == 0.0 {
        return Ok(f64::INFINITY);
    }
    Ok(10.0 * (255.0f64 * 255.0 / mse).log10())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tile_starts_cover_and_end_at_len() {
        assert_eq!(tile_starts(64, 64, 8), vec![0]);
        assert_eq!(tile_starts(40, 64, 8), vec![0]);
        assert_eq!(tile_starts(64, 32, 8), vec![0, 24, 32]);
        assert_eq!(tile_starts(96, 32, 8), vec![0, 24, 48, 64]);
        for len in 9..200 {
            let s = tile_starts(len, 16, 4);
            assert_eq!(*s.last().unwrap() + 16, len.max(16));
            for p in s.windows(2) {
                assert!(p[1] > p[0] && p[1] - p[0] <= 12, "gap at len {len}");
            }
        }
    }

    #[test]
    fn tile_spec_rejects_bad_values() {
        assert!(TileSpec {
            tile: 32,
            overlap: 8
        }
        .validate()
        .is_ok());
        assert!(TileSpec {
            tile: 4,
            overlap: 0
        }
        .validate()
        .is_err());
        assert!(TileSpec {
            tile: 32,
            overlap: 16
        }
        .validate()
        .is_err());
        assert!(TileSpec {
            tile: 1024,
            overlap: 8
        }
        .validate()
        .is_err());
    }

    /// A per-cell decoder (every latent cell maps to an 8x8 pixel block of
    /// its first channel) has no spatial context, so tiling must reproduce
    /// the full decode exactly whatever the tiles and blend weights.
    #[test]
    fn tiled_equals_full_for_a_local_decoder() {
        let dev = Device::Cpu;
        let (h, w) = (40usize, 56usize);
        let vals: Vec<f32> = (0..4 * h * w)
            .map(|i| ((i * 37) % 101) as f32 / 100.0)
            .collect();
        let lat = Tensor::from_vec(vals, (1, 4, h, w), &dev).unwrap();
        let local = |t: &Tensor| -> Result<Tensor, String> {
            let (_, _, th, tw) = t.dims4().map_err(e2s)?;
            let c0 = t.narrow(1, 0, 1).map_err(e2s)?;
            let up = c0.upsample_nearest2d(th * 8, tw * 8).map_err(e2s)?;
            Tensor::cat(&[&up, &up, &up], 1).map_err(e2s)
        };
        let full = tensor_to_unit(&local(&lat).unwrap(), 1.0, 0.0).unwrap();
        let tiled = decode_tiled(
            &lat,
            TileSpec {
                tile: 16,
                overlap: 4,
            },
            local,
        )
        .unwrap();
        // Blending equal values is exact up to f32 rounding of the weights.
        assert_eq!(full.len(), tiled.len());
        let worst = full
            .iter()
            .zip(&tiled)
            .map(|(a, b)| (a - b).abs())
            .fold(0f32, f32::max);
        assert!(worst < 1e-5, "max abs diff {worst}");
    }

    #[test]
    fn decode_tiled_rejects_oversized_latents() {
        let lat = Tensor::zeros((1, 4, MAX_LATENT_SIDE + 1, 8), DType::F32, &Device::Cpu).unwrap();
        let r = decode_tiled(
            &lat,
            TileSpec {
                tile: 16,
                overlap: 4,
            },
            |t| Ok(t.clone()),
        );
        assert_eq!(r.unwrap_err(), "latents-shape");
    }

    #[test]
    fn tiny_decoder_refuses_missing_and_garbage_files() {
        let dir = std::env::temp_dir().join(format!("ogec-taesd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            TinyDecoder::load(&dir.join("absent.safetensors"))
                .err()
                .unwrap(),
            "weights-missing"
        );
        let bad = dir.join("bad.safetensors");
        std::fs::write(&bad, b"not a safetensors file").unwrap();
        assert!(TinyDecoder::load(&bad).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn psnr_basics() {
        assert_eq!(psnr_u8(&[1, 2, 3], &[1, 2, 3]).unwrap(), f64::INFINITY);
        let p = psnr_u8(&[0, 0], &[255, 255]).unwrap();
        assert!(p.abs() < 1e-9);
        assert!(psnr_u8(&[1], &[1, 2]).is_err());
    }
}
