// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/ogec_vae.rs
// Purpose: OGEC-1b of docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md: tiled
//          Stable-Diffusion VAE decoding that is close to the full decode.
//          Plain tiling (OGEC-1, `ogec_decode::decode_tiled`) loses 3-5 dB
//          because every GroupNorm and the mid-block self-attention see only
//          one tile. This module is NEXUS's own copy of the SD KL-VAE decoder
//          (same weights and tensor names as candle's `AutoEncoderKL`) whose
//          group normalisations can use statistics shared by all tiles:
//            1. `post_quant_conv`, `conv_in` and the mid block (resnet,
//               self-attention, resnet) run on the WHOLE latent; they work at
//               latent resolution, so this is cheap, and the attention is
//               computed in query chunks so its memory stays bounded;
//            2. pass 1 runs the up blocks tile by tile and records, for every
//               GroupNorm, the sum and sum of squares of the region each tile
//               owns (every position counted once);
//            3. optional refinement passes repeat step 2 normalising with the
//               recorded statistics;
//            4. the final pass decodes every tile with the shared statistics
//               and the tiles are feather-blended (`ogec_decode`).
//          `decode_full` is the untiled path; it matches candle's decode
//          (tested), so the measurements compare like with like.
// Inputs:  latents (1, 4, h, w) from our own samplers (already multiplied by
//          `VAE_SCALE`), and the VAE folder installed by the person
//          (`diffusion_pytorch_model.safetensors`, e.g. sd-vae-ft-mse, MIT).
// Outputs: channel-major f32 pixels in [0, 1].
// Trust boundary: the weight file is on the person's disk but is parsed as
//          untrusted input; latents come from our own code.
// Security controls:
//   - CWE-502: safetensors only, read into memory through a size cap
//     (`MAX_VAE_BYTES`); no pickle, no mmap.
//   - CWE-400 / NIST SC-5: latent side capped (`ogec_decode::MAX_LATENT_SIDE`),
//     `TileSpec::validate`, refinement passes capped (`MAX_REFINE`), attention
//     computed in chunks of `ATTN_CHUNK` queries so its memory is bounded.
//   - CWE-20: tensor shapes checked at load (wrong layout is refused by name).
//   - CWE-532: nothing here logs pixels.
// Dependencies: candle-core / candle-nn 0.11.1 (already pinned); no new crate.
// =============================================================================

use std::path::Path;

use candle_core::{DType, Device, Module, Tensor, D};
use candle_nn::{conv2d, Conv2d, Conv2dConfig, Linear, VarBuilder};

use crate::ogec_decode::{decode_tiled_features, tile_starts, TileSpec, MAX_LATENT_SIDE};

/// SD 1.x / 2.x latent scaling factor.
pub const VAE_SCALE: f64 = 0.18215;
/// Largest VAE weight file read (sd-vae-ft-mse is about 335 MB with the encoder).
pub const MAX_VAE_BYTES: u64 = 1024 * 1024 * 1024;
/// Most refinement passes for `StatsSource::Tiles` (each costs one more tiled
/// run of the up blocks).
pub const MAX_REFINE: usize = 3;
/// Most tiles (threads) of a `StatsSource::Synced` decode.
pub const MAX_SYNC_TILES: usize = 256;
/// Queries per attention chunk in the mid block (bounds the score matrix).
const ATTN_CHUNK: usize = 1024;
const EPS: f64 = 1e-6;
const GROUPS: usize = 32;

fn e2s(e: candle_core::Error) -> String {
    e.to_string()
}

/// Per-group statistics of one GroupNorm across tiles, merged with the
/// parallel (Chan et al.) formula: each tile adds its count, its mean and its
/// centred sum of squares, so no large E[x^2] - mean^2 cancellation happens
/// (the VAE's activations can have a mean far larger than their spread).
#[derive(Clone, Debug, Default)]
struct GroupSums {
    mean: Vec<f64>,
    m2: Vec<f64>,
    count: f64,
}

impl GroupSums {
    /// Merges a part with `n` values per group, means `m`, variances `v`.
    fn add(&mut self, n: f64, m: &[f32], v: &[f32]) {
        if self.mean.is_empty() {
            self.mean = vec![0.0; m.len()];
            self.m2 = vec![0.0; m.len()];
        }
        let total = self.count + n;
        for g in 0..m.len() {
            let delta = m[g] as f64 - self.mean[g];
            self.mean[g] += delta * n / total;
            self.m2[g] += v[g] as f64 * n + delta * delta * self.count * n / total;
        }
        self.count = total;
    }
}

/// How the GroupNorms of one decoder run get their statistics.
enum Norms<'a> {
    /// Each call uses its input's own statistics (the normal decoder).
    Local,
    /// Normalise with `fixed` (or locally when `None`) and add the owned
    /// region `(y0, y1, x0, x1)` in latent cells of the tile to `acc`.
    Record {
        fixed: Option<&'a [GroupSums]>,
        acc: &'a mut Vec<GroupSums>,
        region: (usize, usize, usize, usize),
        tile_h: usize,
    },
    /// Normalise every call with these shared statistics.
    Fixed(&'a [GroupSums]),
    /// Layer-synchronous tiles (`StatsSource::Synced`): every tile runs in its
    /// own thread; at each GroupNorm the tile adds its owned region to the
    /// hub, gives up its turn, waits until every tile has added, takes its
    /// turn again and normalises with the merged (exact) statistics.
    Synced {
        hub: &'a SyncHub,
        guard: Option<std::sync::MutexGuard<'a, ()>>,
        region: (usize, usize, usize, usize),
        tile_h: usize,
    },
}

/// Meeting point of layer-synchronous tiles.
///
/// Security: CWE-833 / CWE-400 - a tile that fails calls `abort`, which wakes
/// every waiting tile with an error instead of leaving them blocked; only one
/// tile computes at a time (`turn`), so at most one tile's temporary buffers
/// exist at once.
pub struct SyncHub {
    turn: std::sync::Mutex<()>,
    slots: std::sync::Mutex<Vec<GroupSums>>,
    gate: std::sync::Mutex<(usize, usize, bool)>, // (arrived, generation, aborted)
    cv: std::sync::Condvar,
    parties: usize,
}

impl SyncHub {
    fn new(parties: usize) -> Self {
        Self {
            turn: std::sync::Mutex::new(()),
            slots: std::sync::Mutex::new(Vec::new()),
            gate: std::sync::Mutex::new((0, 0, false)),
            cv: std::sync::Condvar::new(),
            parties,
        }
    }

    /// Waits until every tile arrived (or one aborted: error).
    fn wait(&self) -> candle_core::Result<()> {
        let mut g = self
            .gate
            .lock()
            .map_err(|_| candle_core::Error::Msg("sync-poisoned".into()))?;
        if g.2 {
            candle_core::bail!("sync-aborted");
        }
        let gen = g.1;
        g.0 += 1;
        if g.0 == self.parties {
            g.0 = 0;
            g.1 += 1;
            self.cv.notify_all();
            return Ok(());
        }
        while g.1 == gen && !g.2 {
            g = self
                .cv
                .wait(g)
                .map_err(|_| candle_core::Error::Msg("sync-poisoned".into()))?;
        }
        if g.2 {
            candle_core::bail!("sync-aborted");
        }
        Ok(())
    }

    /// Wakes every waiting tile with an error (a tile failed).
    fn abort(&self) {
        if let Ok(mut g) = self.gate.lock() {
            g.2 = true;
        }
        self.cv.notify_all();
    }
}

/// Count, per-group means and per-group variances of the owned region
/// `(y0, y1, x0, x1)` (latent cells of the tile) of `x` at this layer.
fn region_stats(
    x: &Tensor,
    region: (usize, usize, usize, usize),
    tile_h: usize,
) -> candle_core::Result<(f64, Vec<f32>, Vec<f32>)> {
    let (_, c, h, _) = x.dims4()?;
    // The layer is `h / tile_h` times the latent resolution (1, 2, 4 or 8).
    let f = h / tile_h.max(1);
    let (y0, y1, x0, x1) = (region.0 * f, region.1 * f, region.2 * f, region.3 * f);
    let n = c / GROUPS * (y1 - y0) * (x1 - x0);
    let part = x
        .narrow(2, y0, y1 - y0)?
        .narrow(3, x0, x1 - x0)?
        .contiguous()?
        .reshape((GROUPS, n))?;
    let pm = part.mean_keepdim(1)?;
    let pv: Vec<f32> = part.broadcast_sub(&pm)?.sqr()?.mean(1)?.to_vec1()?;
    Ok((n as f64, pm.flatten_all()?.to_vec1()?, pv))
}

/// The running call index plus the mode.
struct NormCtx<'a> {
    mode: Norms<'a>,
    idx: usize,
}

struct GroupNorm {
    weight: Tensor,
    bias: Tensor,
}

impl GroupNorm {
    fn load(c: usize, vb: VarBuilder) -> candle_core::Result<Self> {
        Ok(Self {
            weight: vb.get(c, "weight")?,
            bias: vb.get(c, "bias")?,
        })
    }

    /// Group normalisation of `x` (1, C, H, W) with statistics chosen by `ctx`.
    fn forward(&self, x: &Tensor, ctx: &mut NormCtx) -> candle_core::Result<Tensor> {
        let (mean, var) = self.stats(x, ctx)?;
        self.apply(x, &mean, &var)
    }

    /// Normalises any row band of the layer (statistics per group, affine
    /// per channel, so a band of rows normalises exactly like the whole).
    fn apply(&self, x: &Tensor, mean: &Tensor, var: &Tensor) -> candle_core::Result<Tensor> {
        let (b, c, h, w) = x.dims4()?;
        let y = x
            .reshape((b, GROUPS, c / GROUPS * h * w))?
            .broadcast_sub(mean)?
            .broadcast_div(&(var + EPS)?.sqrt()?)?
            .reshape((b, c, h, w))?;
        y.broadcast_mul(&self.weight.reshape((1, c, 1, 1))?)?
            .broadcast_add(&self.bias.reshape((1, c, 1, 1))?)
    }

    /// The (mean, variance) per group, each `(1, GROUPS, 1)`, chosen by `ctx`.
    fn stats(&self, x: &Tensor, ctx: &mut NormCtx) -> candle_core::Result<(Tensor, Tensor)> {
        let (b, c, h, w) = x.dims4()?;
        let n = c / GROUPS * h * w;
        let xg = x.reshape((b, GROUPS, n))?;
        // Local statistics; the variance goes 4 groups at a time so the
        // centred temporary is an eighth of the layer, not a full copy.
        let local = |xg: &Tensor| -> candle_core::Result<(Tensor, Tensor)> {
            let mean = xg.mean_keepdim(2)?;
            let mut parts = Vec::with_capacity(GROUPS / 4);
            for g in (0..GROUPS).step_by(4) {
                parts.push(
                    xg.narrow(1, g, 4)?
                        .broadcast_sub(&mean.narrow(1, g, 4)?)?
                        .sqr()?
                        .mean_keepdim(2)?,
                );
            }
            Ok((mean, Tensor::cat(&parts, 1)?))
        };
        let shared = |s: &GroupSums| -> candle_core::Result<(Tensor, Tensor)> {
            let mean: Vec<f32> = s.mean.iter().map(|v| *v as f32).collect();
            let var: Vec<f32> = s.m2.iter().map(|q| (q / s.count).max(0.0) as f32).collect();
            Ok((
                Tensor::from_vec(mean, (1, GROUPS, 1), x.device())?,
                Tensor::from_vec(var, (1, GROUPS, 1), x.device())?,
            ))
        };
        let i = ctx.idx;
        ctx.idx += 1;
        let (mean, var) = match &mut ctx.mode {
            Norms::Local => local(&xg)?,
            Norms::Fixed(stats) => match stats.get(i) {
                Some(s) => shared(s)?,
                None => candle_core::bail!("norm-stats-missing"),
            },
            Norms::Record {
                fixed,
                acc,
                region,
                tile_h,
            } => {
                let (cnt, pm, pv) = region_stats(x, *region, *tile_h)?;
                if acc.len() <= i {
                    acc.resize(i + 1, GroupSums::default());
                }
                acc[i].add(cnt, &pm, &pv);
                match fixed.and_then(|f| f.get(i)) {
                    Some(st) => shared(st)?,
                    None => local(&xg)?,
                }
            }
            Norms::Synced {
                hub,
                guard,
                region,
                tile_h,
            } => {
                let (cnt, pm, pv) = region_stats(x, *region, *tile_h)?;
                {
                    let mut slots = hub
                        .slots
                        .lock()
                        .map_err(|_| candle_core::Error::Msg("sync-poisoned".into()))?;
                    if slots.len() <= i {
                        slots.resize(i + 1, GroupSums::default());
                    }
                    slots[i].add(cnt, &pm, &pv);
                }
                // Give the turn to the next tile, wait for all, take it back.
                *guard = None;
                hub.wait()?;
                *guard = Some(
                    hub.turn
                        .lock()
                        .map_err(|_| candle_core::Error::Msg("sync-poisoned".into()))?,
                );
                let st = hub
                    .slots
                    .lock()
                    .map_err(|_| candle_core::Error::Msg("sync-poisoned".into()))?
                    .get(i)
                    .cloned()
                    .ok_or_else(|| candle_core::Error::Msg("norm-stats-missing".into()))?;
                shared(&st)?
            }
        };
        Ok((mean, var))
    }
}

/// A 3x3 convolution (padding 1) computed in horizontal bands when its
/// unfolded input would be large. candle's CPU convolution unfolds the whole
/// input (9 x C x H x W values); at 768 px with 128 channels that is about
/// 2.7 GB and it is most of a full VAE decode's peak memory. Each band takes
/// one halo row above and below (real neighbours, or zeros at the picture
/// edge), is convolved, and loses its two halo output rows, so the result is
/// the same as the unbanded convolution (tested).
///
/// Security: CWE-400 - the unfolded buffer per band is bounded by
/// `BAND_BYTES` instead of growing with the picture.
struct Conv3(Conv2d);

impl Conv3 {
    /// `conv(pre(x))`, or `conv(upsample2x(pre(x)))` when `up`, computed in
    /// bands of `band` output rows so neither `pre(x)`, the upsampled
    /// picture nor the unfolded convolution input ever exists at full size.
    /// `pre` must work row-wise (norm + SiLU, or identity). The zero padding
    /// of the convolution is added after `pre`, as in the unbanded layer.
    fn forward_banded(
        &self,
        x: &Tensor,
        band: usize,
        up: bool,
        pre: &dyn Fn(&Tensor) -> candle_core::Result<Tensor>,
    ) -> candle_core::Result<Tensor> {
        self.forward_banded_res(x, band, up, pre, None)
    }

    /// As `forward_banded`, plus `residual(y0, y1)` (output rows y0..y1)
    /// added to each band before it is stored, so a resnet's skip branch
    /// and the sum never exist at full size.
    #[allow(clippy::type_complexity)]
    fn forward_banded_res(
        &self,
        x: &Tensor,
        band: usize,
        up: bool,
        pre: &dyn Fn(&Tensor) -> candle_core::Result<Tensor>,
        residual: Option<&dyn Fn(usize, usize) -> candle_core::Result<Tensor>>,
    ) -> candle_core::Result<Tensor> {
        let (_, _, h, w) = x.dims4()?;
        let f = if up { 2 } else { 1 };
        let ho = h * f;
        let band = band.max(1);
        let mut out = BandWriter::default();
        let mut y0 = 0;
        while y0 < ho {
            let y1 = (y0 + band).min(ho);
            // Conv input rows a..b (output coordinates), one halo row each side.
            let a = y0.saturating_sub(1);
            let b = (y1 + 1).min(ho);
            // Source rows that produce them, then the layer before the conv.
            let (sa, sb) = (a / f, (b - 1) / f + 1);
            let mut part = pre(&x.narrow(2, sa, sb - sa)?.contiguous()?)?;
            if up {
                part =
                    part.upsample_nearest2d(2 * (sb - sa), 2 * w)?
                        .narrow(2, a - 2 * sa, b - a)?;
            }
            let (top, bottom) = (usize::from(y0 == 0), usize::from(y1 == ho));
            if top + bottom > 0 {
                part = part.pad_with_zeros(2, top, bottom)?;
            }
            // Rows y0-1 .. y1+1 in, padding 1 gives y1-y0+2 rows whose first
            // and last only saw padding: drop them.
            let mut o = self.0.forward(&part.contiguous()?)?.narrow(2, 1, y1 - y0)?;
            if let Some(r) = residual {
                o = (o + r(y0, y1)?)?;
            }
            out.put(&o, y0, ho)?;
            y0 = y1;
        }
        out.finish(x.device())
    }

    /// Output rows per band for an input of `c` channels and output width `w`.
    fn band_for(c: usize, w: usize) -> usize {
        // SECURITY: CWE-400 - the per-band working set (unfolded input plus
        // the pre-processed band) stays near `BAND_BYTES`.
        (BAND_BYTES / (10 * c * w * 4).max(1)).max(8)
    }

    /// `conv(pre(x))` (or with a 2x nearest upsample first) in bands.
    fn forward_pre(
        &self,
        x: &Tensor,
        up: bool,
        pre: &dyn Fn(&Tensor) -> candle_core::Result<Tensor>,
    ) -> candle_core::Result<Tensor> {
        let (_, c, _, w) = x.dims4()?;
        let wo = if up { 2 * w } else { w };
        self.forward_banded(x, Self::band_for(c, wo), up, pre)
    }
}

impl Module for Conv3 {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        self.forward_pre(x, false, &|t| Ok(t.clone()))
    }
}

/// Collects row bands `(1, C, rows, W)` straight into one channel-major
/// buffer, so joining the bands never needs a second full-size copy (a
/// `Tensor::cat` would hold the parts and the result at once).
#[derive(Default)]
struct BandWriter {
    buf: Vec<f32>,
    dims: (usize, usize, usize),
}

impl BandWriter {
    /// Writes `band` as rows `y0..` of an output `h` rows high.
    fn put(&mut self, band: &Tensor, y0: usize, h: usize) -> candle_core::Result<()> {
        let (_, c, rows, w) = band.dims4()?;
        if self.buf.is_empty() {
            // SECURITY: CWE-190 - checked size of the output buffer.
            let n = c
                .checked_mul(h)
                .and_then(|v| v.checked_mul(w))
                .ok_or_else(|| candle_core::Error::Msg("size-overflow".into()))?;
            self.buf = vec![0f32; n];
            self.dims = (c, h, w);
        }
        if (c, w) != (self.dims.0, self.dims.2) || y0 + rows > h {
            candle_core::bail!("band-shape");
        }
        let v: Vec<f32> = band.flatten_all()?.to_vec1()?;
        for ch in 0..c {
            let src = &v[ch * rows * w..(ch + 1) * rows * w];
            let dst = ch * h * w + y0 * w;
            self.buf[dst..dst + rows * w].copy_from_slice(src);
        }
        Ok(())
    }

    fn finish(self, dev: &Device) -> candle_core::Result<Tensor> {
        let (c, h, w) = self.dims;
        Tensor::from_vec(self.buf, (1, c, h, w), dev)
    }
}

/// Bytes of unfolded input one convolution band may use.
const BAND_BYTES: usize = 64 * 1024 * 1024;

fn conv3(cin: usize, cout: usize, vb: VarBuilder) -> candle_core::Result<Conv3> {
    Ok(Conv3(conv2d(
        cin,
        cout,
        3,
        Conv2dConfig {
            padding: 1,
            ..Default::default()
        },
        vb,
    )?))
}

fn conv1(cin: usize, cout: usize, vb: VarBuilder) -> candle_core::Result<Conv2d> {
    conv2d(cin, cout, 1, Conv2dConfig::default(), vb)
}

struct Resnet {
    norm1: GroupNorm,
    conv1: Conv3,
    norm2: GroupNorm,
    conv2: Conv3,
    shortcut: Option<Conv2d>,
}

impl Resnet {
    fn load(cin: usize, cout: usize, vb: VarBuilder) -> candle_core::Result<Self> {
        Ok(Self {
            norm1: GroupNorm::load(cin, vb.pp("norm1"))?,
            conv1: conv3(cin, cout, vb.pp("conv1"))?,
            norm2: GroupNorm::load(cout, vb.pp("norm2"))?,
            conv2: conv3(cout, cout, vb.pp("conv2"))?,
            shortcut: if cin != cout {
                Some(conv1(cin, cout, vb.pp("conv_shortcut"))?)
            } else {
                None
            },
        })
    }

    fn forward(&self, x: &Tensor, ctx: &mut NormCtx) -> candle_core::Result<Tensor> {
        // Norm + SiLU are fused into each convolution band (OGEC-1b memory):
        // only the statistics are taken from the whole layer.
        let (m1, v1) = self.norm1.stats(x, ctx)?;
        let h = self.conv1.forward_pre(x, false, &|t| {
            candle_nn::ops::silu(&self.norm1.apply(t, &m1, &v1)?)
        })?;
        let (m2, v2) = self.norm2.stats(&h, ctx)?;
        // The residual (x, or its 1x1 shortcut when channels change) is added
        // band by band inside the last convolution.
        let skip = |y0: usize, y1: usize| -> candle_core::Result<Tensor> {
            let xb = x.narrow(2, y0, y1 - y0)?.contiguous()?;
            match &self.shortcut {
                Some(s) => s.forward(&xb),
                None => Ok(xb),
            }
        };
        let (_, c2, _, w2) = h.dims4()?;
        self.conv2.forward_banded_res(
            &h,
            Conv3::band_for(c2, w2),
            false,
            &|t| candle_nn::ops::silu(&self.norm2.apply(t, &m2, &v2)?),
            Some(&skip),
        )
    }
}

/// Loads a 1x1 projection stored either as (C, C) or (C, C, 1, 1).
fn proj(c: usize, vb: VarBuilder) -> candle_core::Result<Linear> {
    let w = match vb.get((c, c), "weight") {
        Ok(w) => w,
        Err(_) => vb.get((c, c, 1, 1), "weight")?.reshape((c, c))?,
    };
    Ok(Linear::new(w, Some(vb.get(c, "bias")?)))
}

/// The mid-block self-attention (one head over all positions).
struct Attention {
    norm: GroupNorm,
    q: Linear,
    k: Linear,
    v: Linear,
    out: Linear,
}

impl Attention {
    fn load(c: usize, vb: VarBuilder) -> candle_core::Result<Self> {
        let (q, k, v, o) = if vb.contains_tensor("to_q.weight") {
            ("to_q", "to_k", "to_v", "to_out.0")
        } else {
            ("query", "key", "value", "proj_attn")
        };
        Ok(Self {
            norm: GroupNorm::load(c, vb.pp("group_norm"))?,
            q: proj(c, vb.pp(q))?,
            k: proj(c, vb.pp(k))?,
            v: proj(c, vb.pp(v))?,
            out: proj(c, vb.pp(o))?,
        })
    }

    /// SECURITY: CWE-400 - the (HW x HW) score matrix is never built whole:
    /// queries go through in chunks of `ATTN_CHUNK`.
    fn forward(&self, x: &Tensor, ctx: &mut NormCtx) -> candle_core::Result<Tensor> {
        let (b, c, h, w) = x.dims4()?;
        let t = self
            .norm
            .forward(x, ctx)?
            .reshape((b, c, h * w))?
            .transpose(1, 2)?
            .contiguous()?;
        let scale = (c as f64).powf(-0.25);
        let q = (self.q.forward(&t)? * scale)?;
        let k = (self.k.forward(&t)? * scale)?.t()?.contiguous()?;
        let v = self.v.forward(&t)?;
        let n = h * w;
        let mut parts = Vec::with_capacity(n.div_ceil(ATTN_CHUNK));
        let mut s = 0;
        while s < n {
            let len = ATTN_CHUNK.min(n - s);
            let qc = q.narrow(1, s, len)?;
            let p = candle_nn::ops::softmax(&qc.matmul(&k)?, D::Minus1)?;
            parts.push(p.matmul(&v)?);
            s += len;
        }
        let o = self
            .out
            .forward(&Tensor::cat(&parts, 1)?)?
            .transpose(1, 2)?
            .reshape((b, c, h, w))?;
        o + x
    }
}

struct UpBlock {
    resnets: Vec<Resnet>,
    upsample: Option<Conv3>,
}

/// NEXUS's copy of the SD KL-VAE decoder (block channels 128, 256, 512, 512;
/// two layers per block; 32 groups), with shareable GroupNorm statistics.
pub struct VaeDecoder {
    post_quant_conv: Conv2d,
    conv_in: Conv3,
    mid_res0: Resnet,
    mid_attn: Attention,
    mid_res1: Resnet,
    up: Vec<UpBlock>,
    norm_out: GroupNorm,
    conv_out: Conv3,
    device: Device,
}

/// What a shared-statistics tiled decode did.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct SharedReport {
    /// Tiles per pass.
    pub tiles: usize,
    /// Passes over the up blocks (record passes + the final pass).
    pub passes: usize,
    /// GroupNorm layers whose statistics were shared.
    pub shared_norms: usize,
}

impl VaeDecoder {
    /// Loads the decoder half of `<dir>/diffusion_pytorch_model.safetensors`.
    ///
    /// # Errors
    /// `vae-weights-missing`, `vae-weights-too-large`, `vae-weights-invalid`,
    /// `vae-load-failed:<detail>` (wrong tensor names or shapes).
    pub fn load(dir: &Path) -> Result<Self, String> {
        let p = dir.join("diffusion_pytorch_model.safetensors");
        let meta = std::fs::metadata(&p).map_err(|_| "vae-weights-missing".to_string())?;
        // SECURITY: CWE-400 - size cap before reading.
        if meta.len() > MAX_VAE_BYTES {
            return Err("vae-weights-too-large".into());
        }
        let bytes = std::fs::read(&p).map_err(|_| "vae-weights-missing".to_string())?;
        // SECURITY: CWE-502 - safetensors parsed from memory, no pickle.
        let device = Device::Cpu;
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &device)
            .map_err(|_| "vae-weights-invalid".to_string())?;
        Self::from_vb(vb, device).map_err(|e| format!("vae-load-failed:{e}"))
    }

    fn from_vb(vb: VarBuilder, device: Device) -> candle_core::Result<Self> {
        let d = vb.pp("decoder");
        let chans = [512usize, 512, 256, 128];
        let mut up = Vec::new();
        for (i, &cout) in chans.iter().enumerate() {
            let cin = if i == 0 { chans[0] } else { chans[i - 1] };
            let b = d.pp("up_blocks").pp(i.to_string());
            let mut resnets = Vec::new();
            for r in 0..3 {
                resnets.push(Resnet::load(
                    if r == 0 { cin } else { cout },
                    cout,
                    b.pp("resnets").pp(r.to_string()),
                )?);
            }
            let upsample = if i + 1 < chans.len() {
                Some(conv3(cout, cout, b.pp("upsamplers.0.conv"))?)
            } else {
                None
            };
            up.push(UpBlock { resnets, upsample });
        }
        Ok(Self {
            post_quant_conv: conv1(4, 4, vb.pp("post_quant_conv"))?,
            conv_in: conv3(4, 512, d.pp("conv_in"))?,
            mid_res0: Resnet::load(512, 512, d.pp("mid_block.resnets.0"))?,
            mid_attn: Attention::load(512, d.pp("mid_block.attentions.0"))?,
            mid_res1: Resnet::load(512, 512, d.pp("mid_block.resnets.1"))?,
            up,
            norm_out: GroupNorm::load(128, d.pp("conv_norm_out"))?,
            conv_out: conv3(128, 3, d.pp("conv_out"))?,
            device,
        })
    }

    /// The device the weights live on.
    pub fn device(&self) -> &Device {
        &self.device
    }

    /// Latent-resolution part (exact on the whole latent): scaled latents
    /// `(1, 4, h, w)` to mid-block features `(1, 512, h, w)`.
    fn stem(&self, latents: &Tensor) -> Result<Tensor, String> {
        let (n, c, h, w) = latents.dims4().map_err(|_| "latents-shape".to_string())?;
        // SECURITY: CWE-400 - latent side capped before any work.
        if n != 1 || c != 4 || h == 0 || w == 0 || h > MAX_LATENT_SIDE || w > MAX_LATENT_SIDE {
            return Err("latents-shape".into());
        }
        let mut ctx = NormCtx {
            mode: Norms::Local,
            idx: 0,
        };
        let z = (latents / VAE_SCALE).map_err(e2s)?;
        let x = self.post_quant_conv.forward(&z).map_err(e2s)?;
        let x = self.conv_in.forward(&x).map_err(e2s)?;
        let x = self.mid_res0.forward(&x, &mut ctx).map_err(e2s)?;
        let x = self.mid_attn.forward(&x, &mut ctx).map_err(e2s)?;
        self.mid_res1.forward(&x, &mut ctx).map_err(e2s)
    }

    /// Up blocks and output head on mid features `(1, 512, th, tw)`;
    /// returns pixels in [0, 1] when `head` is true (else the norm-out input).
    fn tail(&self, x: &Tensor, ctx: &mut NormCtx, head: bool) -> candle_core::Result<Tensor> {
        let mut x = x.clone();
        for b in &self.up {
            for r in &b.resnets {
                x = r.forward(&x, ctx)?;
            }
            if let Some(u) = &b.upsample {
                // Upsample fused into the convolution bands.
                x = u.forward_pre(&x, true, &|t| Ok(t.clone()))?;
            }
        }
        let (mo, vo) = self.norm_out.stats(&x, ctx)?;
        if !head {
            // Statistics passes stop here (the head is not needed).
            return Ok(x);
        }
        let px = self.conv_out.forward_pre(&x, false, &|t| {
            candle_nn::ops::silu(&self.norm_out.apply(t, &mo, &vo)?)
        })?;
        // Pixels: decoder output is in [-1, 1].
        ((px * 0.5)? + 0.5)?.clamp(0.0, 1.0)
    }

    /// Untiled decode: scaled latents `(1, 4, h, w)` to channel-major pixels
    /// in [0, 1] (`3 * 8h * 8w`).
    pub fn decode_full(&self, latents: &Tensor) -> Result<Vec<f32>, String> {
        let m = self.stem(latents)?;
        let mut ctx = NormCtx {
            mode: Norms::Local,
            idx: 0,
        };
        self.tail(&m, &mut ctx, true)
            .and_then(|t| t.flatten_all())
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(e2s)
    }

    /// Runs the up path on `m` once, recording the GroupNorm statistics of
    /// the whole input under local normalisation. On the full mid features
    /// this gives the exact statistics of a full decode (same memory as a
    /// full decode).
    fn record_whole(&self, m: &Tensor) -> Result<Vec<GroupSums>, String> {
        let (_, _, h, w) = m.dims4().map_err(e2s)?;
        let mut acc = Vec::new();
        let mut ctx = NormCtx {
            mode: Norms::Record {
                fixed: None,
                acc: &mut acc,
                region: (0, h, 0, w),
                tile_h: h,
            },
            idx: 0,
        };
        self.tail(m, &mut ctx, false).map_err(e2s)?;
        // The context (which may hold a lock guard type) ends the borrow.
        drop(ctx);
        Ok(acc)
    }

    /// Tiled decode with GroupNorm statistics shared by all tiles (see the
    /// file header); `source` says where the statistics come from.
    ///
    /// # Errors
    /// `latents-shape`, `tile-spec-invalid`, `stats-source-invalid`, or a
    /// candle error string.
    pub fn decode_tiled_shared(
        &self,
        latents: &Tensor,
        spec: TileSpec,
        source: StatsSource,
    ) -> Result<(Vec<f32>, SharedReport), String> {
        spec.validate()?;
        source.validate()?;
        let m = self.stem(latents)?;
        let (_, _, h, w) = m.dims4().map_err(e2s)?;
        let (th, tw) = (spec.tile.min(h), spec.tile.min(w));
        let ys = tile_starts(h, th, spec.overlap);
        let xs = tile_starts(w, tw, spec.overlap);
        let mut passes = 1;
        if source == StatsSource::Synced {
            return self.decode_synced(&m, spec, &ys, &xs, th, tw);
        }
        let stats = match source {
            StatsSource::Oracle => {
                passes += 1;
                self.record_whole(&m)?
            }
            StatsSource::Synced => unreachable!("handled above"),
            StatsSource::Downscaled { side } => {
                // Area-average the mid features down to at most `side`
                // cells, decode that small picture once (a consistent run
                // of the whole network) and keep its statistics.
                let k = h.max(w).div_ceil(side).max(1);
                let small = if k == 1 {
                    m.clone()
                } else {
                    let (hc, wc) = ((h / k) * k, (w / k) * k);
                    m.narrow(2, 0, hc)
                        .and_then(|t| t.narrow(3, 0, wc))
                        .and_then(|t| t.contiguous())
                        .and_then(|t| t.avg_pool2d(k))
                        .map_err(e2s)?
                };
                passes += 1;
                self.record_whole(&small)?
            }
            StatsSource::Tiles { refine } => {
                let mut stats: Option<Vec<GroupSums>> = None;
                for _ in 0..=refine {
                    passes += 1;
                    let mut acc: Vec<GroupSums> = Vec::new();
                    for (yi, &y0) in ys.iter().enumerate() {
                        let (ry0, ry1) = owned(&ys, yi, th);
                        for (xi, &x0) in xs.iter().enumerate() {
                            let (rx0, rx1) = owned(&xs, xi, tw);
                            let tile = m
                                .narrow(2, y0, th)
                                .and_then(|t| t.narrow(3, x0, tw))
                                .and_then(|t| t.contiguous())
                                .map_err(e2s)?;
                            let mut ctx = NormCtx {
                                mode: Norms::Record {
                                    fixed: stats.as_deref(),
                                    acc: &mut acc,
                                    region: (ry0 - y0, ry1 - y0, rx0 - x0, rx1 - x0),
                                    tile_h: th,
                                },
                                idx: 0,
                            };
                            // The head (conv_out) is not needed to record statistics.
                            self.tail(&tile, &mut ctx, false).map_err(e2s)?;
                        }
                    }
                    stats = Some(acc);
                }
                stats.unwrap_or_default()
            }
        };
        let report = SharedReport {
            tiles: ys.len() * xs.len(),
            passes,
            shared_norms: stats.len(),
        };
        let px = decode_tiled_features(&m, spec, |t| {
            let mut ctx = NormCtx {
                mode: Norms::Fixed(&stats),
                idx: 0,
            };
            self.tail(t, &mut ctx, true).map_err(e2s)
        })?;
        Ok((px, report))
    }
}

impl VaeDecoder {
    /// `StatsSource::Synced`: one thread per tile, GroupNorm statistics
    /// merged across all tiles at every norm (exactly the full decode's
    /// statistics up to tile-border effects), one tile computing at a time.
    fn decode_synced(
        &self,
        m: &Tensor,
        spec: TileSpec,
        ys: &[usize],
        xs: &[usize],
        th: usize,
        tw: usize,
    ) -> Result<(Vec<f32>, SharedReport), String> {
        let n = ys.len() * xs.len();
        // SECURITY: CWE-400 - bounded thread count.
        if n > MAX_SYNC_TILES {
            return Err("too-many-tiles".into());
        }
        let hub = SyncHub::new(n);
        let mut jobs = Vec::with_capacity(n);
        for (yi, &y0) in ys.iter().enumerate() {
            let (ry0, ry1) = owned(ys, yi, th);
            for (xi, &x0) in xs.iter().enumerate() {
                let (rx0, rx1) = owned(xs, xi, tw);
                let tile = m
                    .narrow(2, y0, th)
                    .and_then(|t| t.narrow(3, x0, tw))
                    .and_then(|t| t.contiguous())
                    .map_err(e2s)?;
                jobs.push((tile, (ry0 - y0, ry1 - y0, rx0 - x0, rx1 - x0)));
            }
        }
        let results: Vec<Result<Tensor, String>> = std::thread::scope(|sc| {
            let handles: Vec<_> = jobs
                .iter()
                .map(|(tile, region)| {
                    let hub = &hub;
                    sc.spawn(move || {
                        let guard = hub.turn.lock().map_err(|_| "sync-poisoned".to_string())?;
                        let mut ctx = NormCtx {
                            mode: Norms::Synced {
                                hub,
                                guard: Some(guard),
                                region: *region,
                                tile_h: th,
                            },
                            idx: 0,
                        };
                        let r = self.tail(tile, &mut ctx, true).map_err(e2s);
                        if r.is_err() {
                            // Fail closed without leaving the others blocked.
                            hub.abort();
                        }
                        r
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("tile-thread-panicked".into()))
                })
                .collect()
        });
        let mut tiles = Vec::with_capacity(n);
        for r in results {
            tiles.push(r?);
        }
        let shared_norms = hub.slots.lock().map(|s| s.len()).unwrap_or(0);
        let mut it = tiles.into_iter();
        let px = decode_tiled_features(m, spec, |_| {
            it.next().ok_or_else(|| "tile-order".to_string())
        })?;
        Ok((
            px,
            SharedReport {
                tiles: n,
                passes: 1,
                shared_norms,
            },
        ))
    }
}

/// Where a shared-statistics tiled decode gets its GroupNorm statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatsSource {
    /// Record them over the tiles (locally normalised), then `refine` more
    /// passes normalising with the previous estimate (0..=`MAX_REFINE`).
    Tiles { refine: usize },
    /// One decode of the mid features area-averaged to at most `side` cells
    /// (8..=128): a consistent but lower-resolution estimate.
    Downscaled { side: usize },
    /// The statistics of a full decode (as much memory as a full decode;
    /// an upper bound for measurements, not for small machines).
    Oracle,
    /// Layer-synchronous tiles: exact statistics merged across tiles at
    /// every GroupNorm, one pass, one tile computing at a time.
    Synced,
}

impl StatsSource {
    /// SECURITY: CWE-20 / CWE-400 - bounded passes and sizes.
    pub fn validate(&self) -> Result<(), String> {
        match *self {
            StatsSource::Tiles { refine } if refine <= MAX_REFINE => Ok(()),
            StatsSource::Downscaled { side } if (8..=128).contains(&side) => Ok(()),
            StatsSource::Oracle | StatsSource::Synced => Ok(()),
            _ => Err("stats-source-invalid".into()),
        }
    }

    /// Parses `t<refine>`, `d<side>`, `oracle` or `synced`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let v = if s == "oracle" {
            StatsSource::Oracle
        } else if s == "synced" {
            StatsSource::Synced
        } else if let Some(n) = s.strip_prefix('t') {
            StatsSource::Tiles {
                refine: n.parse().map_err(|_| "stats-source-invalid")?,
            }
        } else if let Some(n) = s.strip_prefix('d') {
            StatsSource::Downscaled {
                side: n.parse().map_err(|_| "stats-source-invalid")?,
            }
        } else {
            return Err("stats-source-invalid".into());
        };
        v.validate()?;
        Ok(v)
    }
}

/// The part of tile `i` (starts `s`, length `t`) it alone accounts for: up
/// to the middle of each overlap, so every position is counted once.
fn owned(s: &[usize], i: usize, t: usize) -> (usize, usize) {
    let lo = if i == 0 {
        s[0]
    } else {
        (s[i - 1] + t + s[i]) / 2
    };
    let hi = if i + 1 == s.len() {
        s[i] + t
    } else {
        (s[i] + t + s[i + 1]) / 2
    };
    (lo, hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_statistics_equal_the_whole_set_even_with_a_large_mean() {
        // Two parts of one group, values around 1e4 with spread about 1.
        let a: Vec<f64> = (0..1000).map(|i| 1.0e4 + (i as f64 * 0.37).sin()).collect();
        let b: Vec<f64> = (0..500)
            .map(|i| 1.0e4 + 0.5 + (i as f64 * 0.11).cos())
            .collect();
        let stats = |v: &[f64]| {
            let m = v.iter().sum::<f64>() / v.len() as f64;
            (
                m,
                v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len() as f64,
            )
        };
        let mut g = GroupSums::default();
        for part in [&a[..], &b[..]] {
            let (m, v) = stats(part);
            g.add(part.len() as f64, &[m as f32], &[v as f32]);
        }
        let all: Vec<f64> = a.iter().chain(&b).copied().collect();
        let (m, v) = stats(&all);
        assert!((g.mean[0] - m).abs() < 1e-3, "{} {m}", g.mean[0]);
        assert!(
            (g.m2[0] / g.count - v).abs() / v < 1e-3,
            "{} {v}",
            g.m2[0] / g.count
        );
    }

    #[test]
    fn banded_convolution_equals_the_whole_convolution() {
        let dev = Device::Cpu;
        let vm = candle_nn::VarMap::new();
        let vb = VarBuilder::from_varmap(&vm, DType::F32, &dev);
        let c = conv3(8, 5, vb.pp("c")).unwrap();
        let x = Tensor::randn(0f32, 1.0, (1, 8, 37, 40), &dev).unwrap();
        let whole = c.0.forward(&x).unwrap();
        // The banded path with small bands (including a last short band).
        let id = |t: &Tensor| Ok(t.clone());
        let banded = c.forward_banded(&x, 8, false, &id).unwrap();
        // Upsample fused into the bands equals upsample then convolution.
        let up_whole = c.0.forward(&x.upsample_nearest2d(74, 80).unwrap()).unwrap();
        let up_banded = c.forward_banded(&x, 7, true, &id).unwrap();
        let du = (up_banded - &up_whole)
            .unwrap()
            .abs()
            .unwrap()
            .max_all()
            .unwrap()
            .to_scalar::<f32>()
            .unwrap();
        assert!(du < 1e-5, "upsampled {du}");
        let d = (banded - &whole)
            .unwrap()
            .abs()
            .unwrap()
            .max_all()
            .unwrap()
            .to_scalar::<f32>()
            .unwrap();
        assert!(d < 1e-5, "{d}");
        // The module path (no banding at this size) equals the plain conv too.
        let m = c.forward(&x).unwrap();
        assert_eq!(m.dims(), whole.dims());
    }

    #[test]
    fn owned_regions_partition_the_axis() {
        for (len, t, o) in [
            (64usize, 32usize, 8usize),
            (96, 32, 8),
            (40, 16, 4),
            (16, 32, 8),
        ] {
            let tt = t.min(len);
            let s = tile_starts(len, tt, o);
            let mut covered = vec![0u8; len];
            for i in 0..s.len() {
                let (a, b) = owned(&s, i, tt);
                assert!(
                    a >= s[i] && b <= s[i] + tt,
                    "{len} {t} {o}: inside its tile"
                );
                for c in &mut covered[a..b] {
                    *c += 1;
                }
            }
            assert!(
                covered.iter().all(|&c| c == 1),
                "{len} {t} {o}: {covered:?}"
            );
        }
    }

    /// Our decoder against candle's on the installed sd-vae-ft-mse
    /// (NEXUS_SD_VAE_DIR); tiled-shared with one tile equals the full decode.
    #[test]
    fn live_matches_candle_and_one_tile_is_exact() {
        let Ok(dir) = std::env::var("NEXUS_SD_VAE_DIR") else {
            return;
        };
        let dir = Path::new(&dir);
        let ours = VaeDecoder::load(dir).unwrap();
        let bytes = std::fs::read(dir.join("diffusion_pytorch_model.safetensors")).unwrap();
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &Device::Cpu).unwrap();
        use candle_transformers::models::stable_diffusion::vae;
        let cfg = vae::AutoEncoderKLConfig {
            block_out_channels: vec![128, 256, 512, 512],
            layers_per_block: 2,
            latent_channels: 4,
            norm_num_groups: 32,
            use_quant_conv: true,
            use_post_quant_conv: true,
        };
        let theirs = vae::AutoEncoderKL::new(vb, 3, 3, cfg).unwrap();
        let lat = (Tensor::randn(0f32, 1.0, (1, 4, 12, 16), &Device::Cpu).unwrap() * 0.8).unwrap();
        let a = ours.decode_full(&lat).unwrap();
        let b = ((theirs.decode(&(&lat / VAE_SCALE).unwrap()).unwrap() * 0.5).unwrap() + 0.5)
            .unwrap()
            .clamp(0f32, 1f32)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        let max = a
            .iter()
            .zip(&b)
            .map(|(x, y)| (x - y).abs())
            .fold(0f32, f32::max);
        assert!(max < 2e-3, "max abs diff {max}");
        let (c, rep) = ours
            .decode_tiled_shared(
                &lat,
                TileSpec {
                    tile: 16,
                    overlap: 4,
                },
                StatsSource::Tiles { refine: 0 },
            )
            .unwrap();
        assert_eq!(rep.tiles, 1);
        let max = a
            .iter()
            .zip(&c)
            .map(|(x, y)| (x - y).abs())
            .fold(0f32, f32::max);
        assert!(max < 2e-3, "one tile vs full {max}");
        assert_eq!(
            ours.decode_tiled_shared(
                &lat,
                TileSpec {
                    tile: 16,
                    overlap: 4
                },
                StatsSource::Tiles { refine: 9 }
            )
            .unwrap_err(),
            "stats-source-invalid"
        );
    }
}
