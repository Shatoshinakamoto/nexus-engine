// =============================================================================
// File: crates/nexus-runtime/src/sd_blocks/vae_encoder.rs
// Purpose: The SD VAE encoder that returns the posterior MEAN (its mode). candle 0.11.1's `AutoEncoderKL::encode`
//          only offers `sample()` (mean + std * unseeded noise) and keeps the mean private; InstructPix2Pix
//          conditions on the mode (diffusers `latent_dist.mode()`), so the encoder is reproduced here.
//          Copied from candle-transformers 0.11.1 `models/stable_diffusion/vae.rs` (`Encoder` + `quant_conv`,
//          MIT OR Apache-2.0, Copyright the candle authors), unchanged except that `encode_mean` keeps the first
//          half of the moment channels instead of building a distribution.
// Inputs/outputs: tensors only; the VarBuilder is the same size-capped, hashed VAE file the caller already read.
// Security: no `unsafe`, no file/network/env access; candle checks shapes on every op (CWE-20).
// Dependencies: candle-core / candle-nn / candle-transformers 0.11.1 (already in the lock).
// =============================================================================

use candle_core::{Result, Tensor};
use candle_nn as nn;
use candle_nn::Module;
use candle_transformers::models::stable_diffusion::unet_2d_blocks::{
    DownEncoderBlock2D, DownEncoderBlock2DConfig, UNetMidBlock2D, UNetMidBlock2DConfig,
};

/// VAE encoder + quant conv of the SD family (block widths 128/256/512/512, 2 layers, 32 groups).
pub struct VaeMeanEncoder {
    conv_in: nn::Conv2d,
    down_blocks: Vec<DownEncoderBlock2D>,
    mid_block: UNetMidBlock2D,
    conv_norm_out: nn::GroupNorm,
    conv_out: nn::Conv2d,
    quant_conv: nn::Conv2d,
    latent_channels: usize,
}

impl VaeMeanEncoder {
    /// `vs` is the VAE root (it reads `encoder.*` and `quant_conv.*`).
    pub fn new(
        vs: nn::VarBuilder,
        block_out_channels: &[usize],
        layers_per_block: usize,
        groups: usize,
        latent_channels: usize,
    ) -> Result<Self> {
        let enc = vs.pp("encoder");
        let conv_cfg = nn::Conv2dConfig {
            padding: 1,
            ..Default::default()
        };
        let conv_in = nn::conv2d(3, block_out_channels[0], 3, conv_cfg, enc.pp("conv_in"))?;
        let mut down_blocks = vec![];
        for index in 0..block_out_channels.len() {
            let out_channels = block_out_channels[index];
            let in_channels = if index > 0 {
                block_out_channels[index - 1]
            } else {
                block_out_channels[0]
            };
            let is_final = index + 1 == block_out_channels.len();
            let cfg = DownEncoderBlock2DConfig {
                num_layers: layers_per_block,
                resnet_eps: 1e-6,
                resnet_groups: groups,
                add_downsample: !is_final,
                downsample_padding: 0,
                ..Default::default()
            };
            down_blocks.push(DownEncoderBlock2D::new(
                enc.pp("down_blocks").pp(index.to_string()),
                in_channels,
                out_channels,
                cfg,
            )?);
        }
        let last = *block_out_channels.last().unwrap_or(&512);
        let mid_cfg = UNetMidBlock2DConfig {
            resnet_eps: 1e-6,
            output_scale_factor: 1.,
            attn_num_head_channels: None,
            resnet_groups: Some(groups),
            ..Default::default()
        };
        let mid_block = UNetMidBlock2D::new(enc.pp("mid_block"), last, None, mid_cfg)?;
        let conv_norm_out = nn::group_norm(groups, last, 1e-6, enc.pp("conv_norm_out"))?;
        let conv_out = nn::conv2d(last, 2 * latent_channels, 3, conv_cfg, enc.pp("conv_out"))?;
        let quant_conv = nn::conv2d(
            2 * latent_channels,
            2 * latent_channels,
            1,
            Default::default(),
            vs.pp("quant_conv"),
        )?;
        Ok(Self {
            conv_in,
            down_blocks,
            mid_block,
            conv_norm_out,
            conv_out,
            quant_conv,
            latent_channels,
        })
    }

    /// Posterior mean for pictures in -1..1, shape (B, 3, H, W) -> (B, latent, H/8, W/8).
    pub fn encode_mean(&self, xs: &Tensor) -> Result<Tensor> {
        let mut xs = xs.apply(&self.conv_in)?;
        for b in &self.down_blocks {
            xs = xs.apply(b)?;
        }
        let xs = self
            .mid_block
            .forward(&xs, None)?
            .apply(&self.conv_norm_out)?;
        let xs = nn::ops::silu(&xs)?.apply(&self.conv_out)?;
        let moments = self.quant_conv.forward(&xs)?;
        moments.narrow(1, 0, self.latent_channels)
    }
}
