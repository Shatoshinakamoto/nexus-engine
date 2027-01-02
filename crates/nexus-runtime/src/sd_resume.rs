//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/sd_resume.rs
// Purpose: NXDB-41 latent-cache resume for the SD 2.x multi-step pipeline. A run stores the latent it reached
//          after some steps in an NXDB generation cache (`nexus_nxdb::imagegen::GenCache`, keyed by model, prompt,
//          seed and step); a later run of the same request finds the latest stored step and finishes from there
//          with `SdPipeline::generate_resumed` instead of starting again from noise. DDIM only (UniPC keeps a
//          history that one latent does not carry).
// Inputs:  a loaded `SdPipeline`, an `SdRequest`, a cache folder the caller owns.
// Outputs: RGB8 pixels (byte-identical to the uninterrupted run) and how many steps were skipped.
// Trust boundary: the cache folder is on disk, so every latent read back is untrusted data. NXDB checks each
//          entry's hash; the runtime checks the dtype, shape, length and that every value is finite.
// Security controls:
//   - CWE-20: `resume_model_id` folds EVERY setting other than prompt and seed (U-Net hash, adapters, steps, size,
//     guidance, negative prompt hash) into the cache key, so a latent of a different run is never found; the dtype
//     and shape stored with the entry must match; the latent is length- and finiteness-checked before use.
//   - CWE-532: prompts are never logged; NXDB stores only the prompt's SHA-256 as provenance.
//   - CWE-400: entry and total size caps come from the caller's `CacheLimits` (NXDB evicts the oldest past the cap).
//   - NIST SI-7: NXDB verifies each cached entry's hash on read; a corrupted entry reads as absent.
// Dependencies: nexus-nxdb (workspace path dependency, already used for `.nxdbp` weights), sha2 + hex (workspace).
// =============================================================================

use nexus_nxdb::imagegen::GenCache;
use sha2::{Digest, Sha256};

use crate::image_diffusion_sd::{SdPipeline, SdRequest, SdScheduler};

/// Cache model id for `req` on `pipe`: everything that changes a latent except the prompt and the seed (those are
/// separate key fields in NXDB). Fits NXDB's `[A-Za-z0-9._:+/-]{1,128}` model-id rule.
///
/// Example: `sd2/1a2b3c4d5e6f7a8b/a0/ddim20/512x512/g7.5/n9f86d081884c7d65`.
pub fn resume_model_id(pipe: &SdPipeline, req: &SdRequest<'_>) -> String {
    let short = |s: &str| {
        s.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(16)
            .collect::<String>()
    };
    let neg = hex::encode(Sha256::digest(req.negative.as_bytes()));
    let adapters = hex::encode(Sha256::digest(pipe.adapter_key.as_bytes()));
    let sched = match req.scheduler {
        SdScheduler::Ddim => "ddim",
        SdScheduler::UniPc => "unipc",
    };
    format!(
        "sd2/{}/a{}/{sched}{}/{}x{}/g{}/n{}",
        short(&pipe.model_sha256),
        &adapters[..8],
        req.steps,
        req.width,
        req.height,
        req.guidance,
        &neg[..16]
    )
}

/// What [`generate_with_cache`] did.
#[derive(Debug, Clone, Default)]
pub struct ResumeReport {
    /// Step the run started from (0 = no usable cached latent).
    pub resumed_from: usize,
    /// Latents written to the cache during this run.
    pub stored: usize,
}

/// Runs `req` through `cache`: resumes from the latest cached latent of this exact run (DDIM only) and stores the
/// latent before every `every`-th step it computes (`every` 0 = store nothing). A cached entry that fails any check
/// is ignored and the run starts from noise (fail safe: the result is the same, only slower).
///
/// # Errors
/// The pipeline's own errors; a cache write failure is returned as `cache-write: ...` (the pixels are not lost:
/// the caller may retry without a cache).
pub fn generate_with_cache(
    pipe: &SdPipeline,
    req: &SdRequest<'_>,
    cache: &mut GenCache,
    every: usize,
) -> Result<(Vec<u8>, ResumeReport), String> {
    let model = resume_model_id(pipe, req);
    let mut report = ResumeReport::default();
    let (lw, lh) = (req.width as u64 / 8, req.height as u64 / 8);
    let shape = format!("1x4x{lh}x{lw}");
    if req.scheduler == SdScheduler::Ddim && req.steps > 1 {
        if let Some(step) = cache.latest_step(&model, req.prompt, req.seed, req.steps - 1) {
            if let Some((bytes, prov)) = cache.get_latent(&model, req.prompt, req.seed, step) {
                // SECURITY: CWE-20 - dtype and shape recorded with the entry must be what this run expects.
                if step > 0 && prov.dtype == "F32" && prov.shape == shape && bytes.len() % 4 == 0 {
                    // clippy::chunks_exact_to_as_chunks (inherited main drift): len % 4 == 0 is
                    // checked above, so the remainder is empty; behaviour identical.
                    let lat: Vec<f32> = bytes
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| f32::from_le_bytes(*c))
                        .collect();
                    if let Ok(px) = pipe.generate_resumed(req, step as usize, &lat) {
                        report.resumed_from = step as usize;
                        return Ok((px, report));
                    }
                }
            }
        }
    }
    // Each latent is written as soon as the step reaches it, so a run that is stopped part way can be resumed.
    let mut stored = 0usize;
    let mut hook = |i: usize, _t: usize, x: &candle_core::Tensor, _e: &candle_core::Tensor| {
        if every > 0 && i > 0 && i.is_multiple_of(every) {
            let v = x
                .flatten_all()
                .and_then(|f| f.to_vec1::<f32>())
                .map_err(|e| e.to_string())?;
            let bytes: Vec<u8> = v.iter().flat_map(|f| f.to_le_bytes()).collect();
            cache
                .put_latent(
                    &model,
                    req.prompt,
                    req.seed,
                    i as u32,
                    "F32",
                    &[1, 4, lh, lw],
                    &bytes,
                )
                .map_err(|e| format!("cache-write: {e}"))?;
            stored += 1;
        }
        Ok(None)
    };
    let out = if req.scheduler == SdScheduler::Ddim {
        pipe.generate_with_hook(req, Some(&mut hook))?
    } else {
        pipe.generate(req)?
    };
    report.stored = stored;
    Ok((out, report))
}
