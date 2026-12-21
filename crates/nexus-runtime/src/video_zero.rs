// =============================================================================
// Security references in this file: CWE-400, CWE-20, CWE-532 (cited in the comments below).
//
// File: crates/nexus-runtime/src/video_zero.rs
// Purpose: Native text-to-video and image-to-video on the SD 2.1 multi-step
//          pipeline (UNX-RUN-10, 2026-12-08), using the training-free
//          Text2Video-Zero method (Khachatryan et al., "Text2Video-Zero:
//          Text-to-Image Diffusion Models are Zero-Shot Video Generators",
//          ICCV 2023; the reference code is diffusers' TextToVideoZeroPipeline):
//            1. the first frame is denoised alone for the first few DDIM steps
//               (to t1, then to t0);
//            2. its latent at t0 is copied to every later frame and translated
//               by k * (dx, dy) (the "motion dynamics" field, in pixels of a
//               512 grid as diffusers defines it; nearest sampling with
//               reflection at the borders);
//            3. each copy is noised forward from t0 back to t1 (DDPM);
//            4. all frames are denoised together from t1 with cross-frame
//               attention: every U-Net self-attention reads its keys and
//               values from the first frame (`sd_blocks::attention`).
//          Image-to-video starts every frame from the client's picture
//          (translated the same way) noised to the chosen strength, then
//          denoises the frames together with cross-frame attention.
// Inputs:  validated numbers (size, frames, steps, guidance, motion, seed),
//          the prompt, and optionally RGB8 pixels of a starting picture.
// Outputs: RGB8 frames (`width * height * 3` each).
// Trust boundary: the request is client controlled; the weights come from the
//          already-loaded `SdPipeline` (size-capped, hashed safetensors).
// Security controls:
//   - CWE-400: frames 2..=16, sides 64..=512 (multiples of 64), at most
//     2^20 latent-pixels x frames per batch (attention memory grows with the
//     square of the latent size times the batch), steps <= 100; `on_step` can
//     cancel between steps.
//   - CWE-20: every number is range-checked before a tensor is built; motion
//     is finite and within +-32 (512-grid pixels per frame).
//   - Determinism: noise comes from the seeded generator; DDIM with eta 0.
//     Image-to-video takes the VAE posterior sample (as image-to-image does),
//     so it repeats to within that sample's tiny spread, not bit for bit.
//   - The prompt is never logged (CWE-532). No file, network or env access.
// Dependencies: candle 0.11.1 (already pinned); no new crate.
// =============================================================================

use candle_core::{DType, Tensor};
use candle_transformers::models::stable_diffusion::{
    ddim::DDIMSchedulerConfig, schedulers::SchedulerConfig, schedulers::TimestepSpacing,
};

use crate::image_diffusion_candle::{e2s, Rng, MIN_SIDE, VAE_SCALE};
use crate::image_diffusion_sd::{SdPipeline, MAX_GUIDANCE, MAX_SD_STEPS};

/// Most frames one request renders.
pub const MAX_FRAMES: usize = 16;
/// Largest side of a video frame.
pub const MAX_VIDEO_SIDE: u32 = 512;
/// Upper bound of latent pixels times frames in one U-Net batch (CWE-400).
pub const MAX_LATENT_BUDGET: usize = 1 << 20;
/// Largest motion per frame, in latent pixels.
pub const MAX_MOTION: f32 = 32.0; // 512-grid pixels per frame (6 % of the width)
/// Text2Video-Zero default motion (diffusers `motion_field_strength_x/y` = 12, in 512-grid pixels per frame).
pub const DEFAULT_MOTION: f32 = 12.0;

/// One video request.
#[derive(Debug, Clone)]
pub struct VideoRequest<'a> {
    pub prompt: &'a str,
    pub negative: &'a str,
    pub width: u32,
    pub height: u32,
    pub frames: usize,
    pub steps: u32,
    pub guidance: f64,
    /// Motion per frame in diffusers' units (pixels of a 512 x 512 reference grid; 12 = 2.3 % of the width per
    /// frame), scaled to the frame size.
    pub motion: (f32, f32),
    pub seed: u64,
    /// Image-to-video: RGB8 pixels of `width * height` and the strength 0.05..=1.0.
    pub init: Option<(&'a [u8], f64)>,
}

/// Range checks (CWE-20 / CWE-400); the error names the setting.
pub fn check(req: &VideoRequest<'_>) -> Result<(), String> {
    let (w, h) = (req.width, req.height);
    if !(MIN_SIDE..=MAX_VIDEO_SIDE).contains(&w)
        || !(MIN_SIDE..=MAX_VIDEO_SIDE).contains(&h)
        || w % 64 != 0
        || h % 64 != 0
    {
        return Err("size-out-of-range:sides are multiples of 64 in 64..=512".into());
    }
    if !(2..=MAX_FRAMES).contains(&req.frames) {
        return Err("frames-out-of-range:2..=16 with the native backend".into());
    }
    if (w as usize / 8) * (h as usize / 8) * req.frames > MAX_LATENT_BUDGET / 64 {
        return Err("video-too-large:frames x size is over the memory budget; use fewer frames or a smaller size".into());
    }
    if req.steps < 4 || req.steps > MAX_SD_STEPS {
        return Err("steps-out-of-range:4..=100".into());
    }
    if !req.guidance.is_finite() || !(1.0..=MAX_GUIDANCE).contains(&req.guidance) {
        return Err("guidance-out-of-range".into());
    }
    let (mx, my) = req.motion;
    if !mx.is_finite() || !my.is_finite() || mx.abs() > MAX_MOTION || my.abs() > MAX_MOTION {
        return Err("motion-out-of-range:-32..=32".into());
    }
    if let Some((px, s)) = req.init {
        if px.len() != (w as usize) * (h as usize) * 3 {
            return Err("init-image-size-mismatch".into());
        }
        if !(0.05..=1.0).contains(&s) {
            return Err("strength-out-of-range:0.05..=1.0".into());
        }
    }
    Ok(())
}

/// Index with reflection at the borders (grid_sample `padding_mode="reflection"` for whole pixels).
fn reflect(i: i64, n: i64) -> usize {
    let p = 2 * n;
    let mut m = i.rem_euclid(p);
    if m >= n {
        m = p - 1 - m;
    }
    m as usize
}

/// Translates a (1, C, H, W) latent: output(y, x) = input(y + sy, x + sx), nearest, reflected (as diffusers'
/// `warp_single_latent` samples `coords + flow`).
fn translate(lat: &Tensor, sx: f32, sy: f32) -> Result<Tensor, String> {
    let (_, c, h, w) = lat.dims4().map_err(e2s)?;
    let v = lat
        .flatten_all()
        .and_then(|t| t.to_vec1::<f32>())
        .map_err(e2s)?;
    let (dx, dy) = (sx.round() as i64, sy.round() as i64);
    let mut out = vec![0f32; v.len()];
    for ch in 0..c {
        for y in 0..h {
            let ys = reflect(y as i64 + dy, h as i64);
            for x in 0..w {
                let xs = reflect(x as i64 + dx, w as i64);
                out[(ch * h + y) * w + x] = v[(ch * h + ys) * w + xs];
            }
        }
    }
    Tensor::from_vec(out, (1, c, h, w), lat.device()).map_err(e2s)
}

fn noise(
    rng: &mut Rng,
    n: usize,
    shape: (usize, usize, usize, usize),
    dev: &candle_core::Device,
) -> Result<Tensor, String> {
    let v: Vec<f32> = (0..n).map(|_| rng.normal()).collect();
    Tensor::from_vec(v, shape, dev).map_err(e2s)
}

/// Report of one render (no pixels, no prompt).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VideoReport {
    pub frames: usize,
    pub steps: u32,
    /// Steps the first frame ran alone (Text2Video-Zero t1 / t0 split), 0 for image-to-video.
    pub first_frame_steps: usize,
    pub joint_steps: usize,
    pub motion_latent_px: (f32, f32),
    pub elapsed_ms: u64,
}

impl SdPipeline {
    /// Renders a short video (see the file header). `on_step(done, total)` is called after every U-Net step;
    /// returning `false` cancels with `Err("cancelled")`.
    ///
    /// # Errors
    /// A setting out of range (named), a tensor failure, or a cancel.
    pub fn generate_video(
        &self,
        req: &VideoRequest<'_>,
        on_step: &mut dyn FnMut(usize, usize) -> bool,
    ) -> Result<(Vec<Vec<u8>>, VideoReport), String> {
        check(req)?;
        let started = std::time::Instant::now();
        let dev = self.device().clone();
        let f = req.frames;
        let (w, h) = (req.width as usize, req.height as usize);
        let (lw, lh) = (w / 8, h / 8);
        let guided = req.guidance > 1.0;
        let cond = self.embed_text(req.prompt)?;
        let uncond = if guided {
            Some(self.embed_text(req.negative)?)
        } else {
            None
        };
        // DDIM, eta 0, the model's own offset; the same scheduler as pictures.
        let steps = req.steps as usize;
        let cfg = DDIMSchedulerConfig {
            prediction_type: self.prediction(),
            steps_offset: self.steps_offset(),
            timestep_spacing: TimestepSpacing::Leading,
            eta: 0.0,
            ..Default::default()
        };
        // Cumulative alphas exactly as candle's DDIM builds them (scaled-linear betas, the SD default).
        let n_train = cfg.train_timesteps;
        let (b0, b1) = (cfg.beta_start.sqrt(), cfg.beta_end.sqrt());
        let mut acp = Vec::with_capacity(n_train);
        for i in 0..n_train {
            let b = b0 + (b1 - b0) * i as f64 / (n_train - 1) as f64;
            let a = 1.0 - b * b;
            acp.push(a * acp.last().copied().unwrap_or(1.0));
        }
        let mut sched = cfg.build(steps).map_err(e2s)?;
        let ts = sched.timesteps().to_vec();
        // diffusers' motion field is in pixels of a 512 x 512 reference grid, normalised by 512 before sampling, so
        // one unit moves the frame by 1/512 of its width whatever the size: in latent pixels that is lw / 512.
        let scale_m = lw as f32 / 512.0;
        let (mx, my) = (req.motion.0 * scale_m, req.motion.1 * scale_m);
        let mut rng = Rng(req.seed);
        let one = (1, 4, lh, lw);
        let mut done = 0usize;
        let total;
        // One guided U-Net step over a batch of `n` latents (cross-frame attention when n > 1).
        let unet_step = |sched: &mut Box<
            dyn candle_transformers::models::stable_diffusion::schedulers::Scheduler,
        >,
                         x: &Tensor,
                         t: usize,
                         n: usize|
         -> Result<Tensor, String> {
            let text = match &uncond {
                Some(u) => Tensor::cat(
                    &[
                        &u.repeat((n, 1, 1)).map_err(e2s)?,
                        &cond.repeat((n, 1, 1)).map_err(e2s)?,
                    ],
                    0,
                )
                .map_err(e2s)?,
                None => cond.repeat((n, 1, 1)).map_err(e2s)?,
            };
            let input = if guided {
                Tensor::cat(&[x, x], 0).map_err(e2s)?
            } else {
                x.clone()
            };
            let input = sched.scale_model_input(input, t).map_err(e2s)?;
            let out = crate::sd_blocks::attention::with_cross_frame(n, || {
                self.unet_forward(&input, t as f64, &text)
            })?;
            let eps = if guided {
                let parts = out.chunk(2, 0).map_err(e2s)?;
                (&parts[0] + ((&parts[1] - &parts[0]).map_err(e2s)? * req.guidance).map_err(e2s)?)
                    .map_err(e2s)?
            } else {
                out
            };
            sched.step(&eps, t, x).map_err(e2s)
        };
        let mut report = VideoReport {
            frames: f,
            steps: req.steps,
            motion_latent_px: (mx, my),
            ..Default::default()
        };
        let (mut x, start) = match req.init {
            None => {
                // Text2Video-Zero split (diffusers defaults t0 = 44, t1 = 47 of 50 steps): the first frame alone for
                // the first 2/50 of the steps (to t1), then 3/50 more (to t0).
                let k1 = ((steps * 2 + 25) / 50).max(1);
                let k0 = ((steps * 5 + 25) / 50).max(k1 + 1).min(steps - 1);
                total = k0 + (steps - k1);
                let mut x1 = (noise(&mut rng, 4 * lw * lh, one, &dev)? * sched.init_noise_sigma())
                    .map_err(e2s)?;
                let mut x1_t1 = None;
                for (i, &t) in ts[..k0].iter().enumerate() {
                    if i == k1 {
                        x1_t1 = Some(x1.clone());
                    }
                    x1 = unet_step(&mut sched, &x1, t, 1)?;
                    done += 1;
                    if !on_step(done, total) {
                        return Err("cancelled".into());
                    }
                }
                let x1_t1 = x1_t1.unwrap_or_else(|| x1.clone());
                // Noise levels: the latent after step i sits at timestep ts[i + 1].
                let (t1, t0) = (ts[k1], ts[k0]);
                let ratio = acp[t1] / acp[t0];
                let mut frames = vec![x1_t1];
                for k in 1..f {
                    let warped = translate(&x1, mx * k as f32, my * k as f32)?;
                    let e = noise(&mut rng, 4 * lw * lh, one, &dev)?;
                    let back = ((warped * ratio.sqrt()).map_err(e2s)?
                        + (e * (1.0 - ratio).sqrt()).map_err(e2s)?)
                    .map_err(e2s)?;
                    frames.push(back);
                }
                report.first_frame_steps = k0;
                (
                    Tensor::cat(&frames.iter().collect::<Vec<_>>(), 0).map_err(e2s)?,
                    k1,
                )
            }
            Some((px, strength)) => {
                // Image-to-video: the picture is the first frame; later frames start from the translated picture,
                // all noised to the strength's step with the same (translated) noise, then denoised together.
                let t = Tensor::from_vec(
                    px.iter()
                        .map(|&v| v as f32 / 127.5 - 1.0)
                        .collect::<Vec<f32>>(),
                    (1, h, w, 3),
                    &dev,
                )
                .and_then(|t| t.permute((0, 3, 1, 2)))
                .and_then(|t| t.contiguous())
                .map_err(e2s)?;
                let z0 = (self.vae_encode_sample(&t)? * VAE_SCALE).map_err(e2s)?;
                let skip = ((steps as f64) * (1.0 - strength)).round() as usize;
                let start = skip.min(steps - 1);
                total = steps - start;
                let a = acp[ts[start].min(n_train - 1)];
                let e = noise(&mut rng, 4 * lw * lh, one, &dev)?;
                let mut frames = Vec::with_capacity(f);
                for k in 0..f {
                    let (sx, sy) = (mx * k as f32, my * k as f32);
                    let zk = translate(&z0, sx, sy)?;
                    let ek = translate(&e, sx, sy)?;
                    frames.push(
                        ((zk * a.sqrt()).map_err(e2s)? + (ek * (1.0 - a).sqrt()).map_err(e2s)?)
                            .map_err(e2s)?,
                    );
                }
                (
                    Tensor::cat(&frames.iter().collect::<Vec<_>>(), 0).map_err(e2s)?,
                    start,
                )
            }
        };
        // All frames together from `start`, cross-frame attention on.
        for &t in &ts[start..] {
            x = unet_step(&mut sched, &x, t, f)?;
            done += 1;
            if !on_step(done, total) {
                return Err("cancelled".into());
            }
        }
        report.joint_steps = steps - start;
        // Decode frame by frame (bounded memory).
        let mut out = Vec::with_capacity(f);
        for k in 0..f {
            let lat = x.narrow(0, k, 1).map_err(e2s)?;
            out.push(self.decode_latent(&lat, req.width, req.height)?);
        }
        report.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok((out, report))
    }

    /// VAE decode of one latent to RGB8.
    fn decode_latent(&self, lat: &Tensor, w: u32, h: u32) -> Result<Vec<u8>, String> {
        let img = self.vae_decode(&(lat / VAE_SCALE).map_err(e2s)?)?;
        let img = ((img / 2.0).map_err(e2s)? + 0.5)
            .and_then(|i| i.clamp(0f32, 1f32))
            .and_then(|i| i * 255.0)
            .and_then(|i| i.to_dtype(DType::U8))
            .map_err(e2s)?;
        let px = img
            .squeeze(0)
            .and_then(|i| i.permute((1, 2, 0)))
            .and_then(|i| i.flatten_all())
            .and_then(|i| i.to_vec1::<u8>())
            .map_err(e2s)?;
        if px.len() != (w * h * 3) as usize {
            return Err("unexpected-image-shape".into());
        }
        Ok(px)
    }
}

// ---------------------------------------------------------------------------
// Animated GIF writer (the clip format; the mark is added by `media_provenance` when the clip is stored)
// ---------------------------------------------------------------------------

/// Levels per channel of the fixed palette (6 x 7 x 6 = 252 colours; the eye is most sensitive to green).
const PAL_LEVELS: [usize; 3] = [6, 7, 6];
/// 4x4 Bayer matrix for ordered dithering (values 0..15).
const BAYER4: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// The fixed palette (RGB bytes, 252 entries padded to 256).
fn palette() -> Vec<u8> {
    let mut p = Vec::with_capacity(256 * 3);
    for r in 0..PAL_LEVELS[0] {
        for g in 0..PAL_LEVELS[1] {
            for b in 0..PAL_LEVELS[2] {
                for (v, n) in [(r, PAL_LEVELS[0]), (g, PAL_LEVELS[1]), (b, PAL_LEVELS[2])] {
                    p.push((v * 255 / (n - 1)) as u8);
                }
            }
        }
    }
    p.resize(256 * 3, 0);
    p
}

/// Ordered-dithered palette indices of one RGB8 frame.
fn quantize(px: &[u8], w: usize, h: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let d = (BAYER4[y & 3][x & 3] as f32 + 0.5) / 16.0 - 0.5;
            let mut idx = 0usize;
            for c in 0..3 {
                let n = PAL_LEVELS[c] - 1;
                let v = px[(y * w + x) * 3 + c] as f32 / 255.0 * n as f32 + d;
                let q = v.round().clamp(0.0, n as f32) as usize;
                idx = idx * PAL_LEVELS[c] + q;
            }
            out.push(idx as u8);
        }
    }
    out
}

/// Encodes RGB8 frames as a looping GIF89a at `fps` (1..=30; GIF delays are whole centiseconds).
///
/// # Errors
/// A frame of the wrong size, no frames, or an encoder failure (fixed strings).
pub fn encode_gif(
    frames: &[Vec<u8>],
    width: u32,
    height: u32,
    fps: f64,
) -> Result<Vec<u8>, String> {
    let (w, h) = (width as usize, height as usize);
    if frames.is_empty() || w == 0 || h == 0 || w > u16::MAX as usize || h > u16::MAX as usize {
        return Err("gif-input-invalid".into());
    }
    if !fps.is_finite() || !(1.0..=30.0).contains(&fps) {
        return Err("fps-out-of-range:1..=30".into());
    }
    let pal = palette();
    let mut buf = Vec::new();
    {
        let mut enc = gif::Encoder::new(&mut buf, w as u16, h as u16, &pal)
            .map_err(|_| "gif-encode-failed".to_string())?;
        enc.set_repeat(gif::Repeat::Infinite)
            .map_err(|_| "gif-encode-failed".to_string())?;
        let delay = (100.0 / fps).round().clamp(2.0, 100.0) as u16;
        for px in frames {
            if px.len() != w * h * 3 {
                return Err("gif-frame-size-mismatch".into());
            }
            let fr = gif::Frame {
                width: w as u16,
                height: h as u16,
                delay,
                buffer: std::borrow::Cow::Owned(quantize(px, w, h)),
                ..gif::Frame::default()
            };
            enc.write_frame(&fr)
                .map_err(|_| "gif-encode-failed".to_string())?;
        }
    }
    Ok(buf)
}

/// Mean absolute difference between consecutive frames (0..255): how much the clip changes per frame.
pub fn temporal_change(frames: &[Vec<u8>]) -> f64 {
    if frames.len() < 2 {
        return 0.0;
    }
    let mut sum = 0f64;
    for p in frames.windows(2) {
        let d: u64 = p[0]
            .iter()
            .zip(&p[1])
            .map(|(a, b)| (*a as i32 - *b as i32).unsigned_abs() as u64)
            .sum();
        sum += d as f64 / p[0].len().max(1) as f64;
    }
    sum / (frames.len() - 1) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflection_matches_grid_sample_for_whole_pixels() {
        assert_eq!(reflect(-1, 4), 0);
        assert_eq!(reflect(-2, 4), 1);
        assert_eq!(reflect(4, 4), 3);
        assert_eq!(reflect(5, 4), 2);
        assert_eq!(reflect(9, 4), 1);
        assert_eq!(reflect(2, 4), 2);
    }

    #[test]
    fn translate_moves_content_and_reflects() {
        let dev = candle_core::Device::Cpu;
        let v: Vec<f32> = (0..4).map(|i| i as f32).collect();
        let t = Tensor::from_vec(v, (1, 1, 1, 4), &dev).unwrap();
        let s = translate(&t, 1.0, 0.0)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        assert_eq!(s, vec![1.0, 2.0, 3.0, 3.0]);
    }

    #[test]
    fn gif_round_trips_through_the_video_reader() {
        let (w, h) = (64u32, 64u32);
        let frames: Vec<Vec<u8>> = (0..3u8)
            .map(|k| {
                (0..w * h)
                    .flat_map(|i| [(i % 64) as u8 * 4, k * 100, 255 - k * 80])
                    .collect()
            })
            .collect();
        let gif = encode_gif(&frames, w, h, 8.0).unwrap();
        assert_eq!(&gif[..6], b"GIF89a");
        let v = crate::video_frames::sample_video(
            &gif,
            crate::av::SamplingPolicy {
                fps: None,
                nframes: Some(4),
            },
            8,
        )
        .unwrap();
        assert_eq!(v.source_frames, 3);
        // Dithered palette: each channel within one palette step of the source.
        let pos = v
            .indices
            .iter()
            .position(|&i| i == 1)
            .expect("frame 1 sampled");
        let f1 = &v.frames[pos];
        let err: f64 = f1
            .pixels
            .iter()
            .zip(&frames[1])
            .map(|(a, b)| (*a as f64 - *b as f64).abs())
            .sum::<f64>()
            / frames[1].len() as f64;
        assert!(err < 30.0, "mean error {err}");
        assert!(encode_gif(&frames, w, h, 0.0).is_err());
        assert!(encode_gif(&[vec![0u8; 5]], w, h, 8.0).is_err());
        assert!(temporal_change(&frames) > 10.0);
        // The provenance mark rides in the GIF and reads back; the clip still decodes with all its frames.
        let m = crate::media_provenance::mark_output_signed(
            &gif,
            "video",
            "sd2-multistep",
            "ab",
            "t",
            "2026-12-08T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(m.embedded);
        let back = crate::media_provenance::read_mark(&m.bytes).unwrap();
        assert_eq!(back.generator, m.mark.generator);
        let v2 = crate::video_frames::sample_video(
            &m.bytes,
            crate::av::SamplingPolicy {
                fps: None,
                nframes: Some(4),
            },
            8,
        )
        .unwrap();
        assert_eq!(v2.source_frames, 3);
        // A truncated GIF is refused, not read past its end.
        assert!(crate::media_provenance::read_mark(&m.bytes[..20]).is_err());
    }

    #[test]
    fn limits_are_named() {
        let px = vec![0u8; 64 * 64 * 3];
        let ok = VideoRequest {
            prompt: "a",
            negative: "",
            width: 256,
            height: 256,
            frames: 8,
            steps: 20,
            guidance: 7.5,
            motion: (12.0, 12.0),
            seed: 1,
            init: None,
        };
        assert!(check(&ok).is_ok());
        assert!(check(&VideoRequest {
            frames: 17,
            ..ok.clone()
        })
        .unwrap_err()
        .starts_with("frames"));
        assert!(check(&VideoRequest {
            width: 576,
            ..ok.clone()
        })
        .unwrap_err()
        .starts_with("size"));
        assert!(check(&VideoRequest {
            width: 512,
            height: 512,
            frames: 16,
            ..ok.clone()
        })
        .unwrap_err()
        .starts_with("video-too-large"));
        assert!(check(&VideoRequest {
            motion: (f32::NAN, 0.0),
            ..ok.clone()
        })
        .unwrap_err()
        .starts_with("motion"));
        assert!(check(&VideoRequest {
            init: Some((&px, 0.5)),
            ..ok.clone()
        })
        .unwrap_err()
        .starts_with("init-image"));
        assert!(check(&VideoRequest { steps: 3, ..ok })
            .unwrap_err()
            .starts_with("steps"));
    }
}
