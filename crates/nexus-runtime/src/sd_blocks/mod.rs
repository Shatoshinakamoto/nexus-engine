// =============================================================================
// File: crates/nexus-runtime/src/sd_blocks/mod.rs
// Purpose: Stable Diffusion 2.x building blocks (CLIP text encoder, attention, U-Net blocks) copied from
//          candle-transformers 0.11.1 (`models/stable_diffusion/{clip,attention,unet_2d_blocks}.rs`, MIT OR
//          Apache-2.0, Copyright the candle authors) with ONE behavioural change: the GELU can be the exact (erf)
//          one that PyTorch, transformers and diffusers use, instead of candle's tanh approximation.
// Why:     QA-05 (page 09) measured the native SD 2.1 picture against diffusers from identical starting noise:
//          SSIM 0.989, max 120/255. Rendering the reference in float64 moved it by at most 1/255, so float32
//          rounding was not the cause; rendering the reference with candle's tanh GELU in the CLIP MLP and the U-Net
//          GEGLU made it match NEXUS to max 1/255 (SSIM 0.99999). The approximation was the whole difference.
//          See HistoryTest run 2026-12-08 qa05-sd-drift and docs/features/native-multistep-diffusion.md.
// Inputs/outputs: tensors only; weights come from a VarBuilder the caller already size-capped and hashed.
// Trust boundary: none new - the same safetensors weights as before; no file, network or env access here.
// Security: no `unsafe`; shapes are checked by candle on every op (CWE-20); the copied code is otherwise
//          unchanged so upstream fixes can be diffed in (NIST SA-15 / SSDF PS.3 provenance kept in this header).
// NEXUS change (PRC-20 speed, 2026-12-12): fast.rs holds NEXUS CPU kernels (im2col 3x3 conv, layout-preserving
//          attention) used only by blocks built inside `fast::build_fast` (SDXL); resnet.rs is candle's ResnetBlock2D
//          vendored so its convolutions can use them, and vae.rs is candle's AutoEncoderKL vendored onto these
//          blocks (the SDXL VAE builds it inside `build_fast`). fast.rs has the one bounds-checked `unsafe` call (gemm).
// NEXUS change (LTX-E32, 2026-12-22): conv.rs holds the 3x3 and 1x1 convolutions (cut into cache-sized bands, and Winograd's
//          algorithm for SD-Turbo's opt-in fast kernels); par.rs runs the element-wise layers on every core with
//          candle's exact results (one `unsafe` call, candle's own sum over one live slice).
// Dependencies: candle-core / candle-nn / candle-transformers 0.11.1 and tracing 0.1.44 (all already in the
//          lockfile through candle; no new crate).
// =============================================================================
//! SD 2.x blocks with selectable exact GELU (vendored from candle-transformers 0.11.1, MIT OR Apache-2.0).
#![allow(dead_code, clippy::all, missing_docs)]

pub mod attention;
pub mod clip;
pub(crate) mod conv;
pub mod fast;
pub mod par;
/// Layers of Sana's autoencoder and transformer (LTX-E31).
pub mod planes;
pub mod resnet;
pub mod unet_2d_blocks;
pub mod vae;
pub mod vae_encoder;
