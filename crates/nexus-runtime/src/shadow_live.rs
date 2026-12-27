// =============================================================================
// File: crates/nexus-runtime/src/shadow_live.rs
// Purpose: CAP-432 in the running server: make a `.nxdelta` overlay from a changed copy of a model,
//          and answer one prompt with two overlays side by side (`shadow_clone::shadow_test`).
//          Each branch runs on a private temporary copy of the model file with only its own
//          changed tensors written over it; the model file itself is never written.
// Inputs:  model and overlay names inside the models folder (untrusted), a prompt (untrusted).
// Outputs: an overlay file (never overwritten); both answers and whether they differ.
// Security controls:
//   - CWE-22: names are validated; every path is joined from a validated name.
//   - CWE-345 / NIST SI-7: an overlay must carry the SHA-256 of this very model file and an intact
//     record chain, or nothing runs.
//   - CWE-400: model files up to 8 GiB, answers up to 512 tokens.
//   - CWE-377 / CWE-732: temporary copies are in a new owner-only folder and removed afterwards.
// Dependencies: crate::shadow_clone, crate::fourth_mode_core::NxDeltaOverlay, nexus_ollama.
// =============================================================================

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_ollama::nexus_format::NexusFile;
use sha2::{Digest, Sha256};

use crate::engine::NexusEngine;
use crate::error::{Result, RuntimeError};
use crate::fourth_mode::CognitiveGitRepo;
use crate::fourth_mode_core::NxDeltaOverlay;
use crate::sampler::GenParams;
use crate::shadow_clone::{discard, shadow_test, BranchView, ShadowReport, SharedBase};
use crate::ChatMessageInput;

const MAX_MODEL: u64 = 8 * 1024 * 1024 * 1024;
/// Largest answer of one branch.
pub const MAX_ANSWER_TOKENS: usize = 512;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("shadow test: {m}"))
}

/// `<models>/<name>.<ext>` for a plain name (CWE-22).
fn named(models_dir: &Path, name: &str, ext: &str) -> Result<PathBuf> {
    let plain = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !plain {
        return Err(bad("a name is letters, digits, '.', '_' or '-'"));
    }
    Ok(models_dir.join(format!("{name}.{ext}")))
}

fn model_file(models_dir: &Path, name: &str) -> Result<(PathBuf, NexusFile)> {
    let path = named(models_dir, name, "nexus")?;
    let md = path
        .symlink_metadata()
        .map_err(|_| bad("no such .nexus model"))?;
    if !md.is_file() || md.len() > MAX_MODEL {
        return Err(bad("the model must be a .nexus file of at most 8 GiB"));
    }
    let file = NexusFile::open(&path).map_err(|_| bad("the model file cannot be read"))?;
    Ok((path, file))
}

fn file_sha(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(hex::encode(h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// Writes `<name>.nxdelta`: the bytes of `candidate`'s tensors that differ from `model`'s. Both
/// files need the same tensors with the same sizes. Returns how many tensors differ.
pub fn make_delta(models_dir: &Path, model: &str, candidate: &str, name: &str) -> Result<usize> {
    let out = named(models_dir, name, "nxdelta")?;
    let (base_path, base) = model_file(models_dir, model)?;
    let (_, cand) = model_file(models_dir, candidate)?;
    if base.manifest().tensors.len() != cand.manifest().tensors.len() {
        return Err(bad("the two models do not have the same tensors"));
    }
    let mut overlay = NxDeltaOverlay::new(file_sha(&base_path)?);
    let mut changed = 0usize;
    for t in &base.manifest().tensors {
        let other = cand
            .tensor_entry(&t.name)
            .filter(|o| o.byte_len == t.byte_len && o.dtype == t.dtype && o.shape == t.shape)
            .ok_or_else(|| bad("the two models do not have the same tensors"))?;
        let a = base
            .tensor_file_bytes(t)
            .map_err(|_| bad("cannot read a tensor"))?;
        let b = cand
            .tensor_file_bytes(other)
            .map_err(|_| bad("cannot read a tensor"))?;
        let Some(first) = a.iter().zip(b).position(|(x, y)| x != y) else {
            continue;
        };
        let last = a.iter().zip(b).rposition(|(x, y)| x != y).unwrap_or(first);
        overlay.append(&t.name, first as u64, &b[first..=last])?;
        changed += 1;
    }
    if changed == 0 {
        return Err(bad("the two models have the same weights"));
    }
    let bytes = overlay.to_sidecar_bytes()?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .map_err(|_| bad("an overlay with this name exists or cannot be written"))?;
    f.write_all(&bytes)?;
    Ok(changed)
}

/// A new owner-only folder for the temporary copies, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let mut id = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id)
            .map_err(|_| bad("no random numbers"))?;
        let dir = std::env::temp_dir().join(format!("nexus-shadow-{}", hex::encode(id)));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One branch: the model with this view's tensors, answering `prompt` at temperature 0.
fn answer(
    model: &Path,
    copy: &Path,
    changed: &[(String, u64)],
    view: &BranchView<'_>,
    prompt: &str,
    max_tokens: usize,
) -> Result<String> {
    std::fs::copy(model, copy)?;
    let mut f = std::fs::OpenOptions::new().write(true).open(copy)?;
    for (tensor, at) in changed {
        f.seek(SeekFrom::Start(*at))?;
        f.write_all(&view.tensor(tensor)?)?;
    }
    drop(f);
    let file = NexusFile::open(copy).map_err(|_| bad("the changed model cannot be read"))?;
    let engine = NexusEngine::from_direct_file(file, None)?;
    let params = GenParams {
        max_tokens,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mut text = String::new();
    engine.generate_chat(
        &[ChatMessageInput {
            role: "user".into(),
            content: prompt.into(),
        }],
        &params,
        |_, piece| {
            text.push_str(piece);
            true
        },
    )?;
    Ok(text)
}

/// Answers `prompt` with `model` changed by overlay `delta_a` and by overlay `delta_b`, both at
/// once. `repo` is a copy of the session: the two branch commits are made on it and dropped.
pub fn run(
    models_dir: &Path,
    mut repo: CognitiveGitRepo,
    model: &str,
    delta_a: &str,
    delta_b: &str,
    prompt: &str,
    max_tokens: usize,
) -> Result<ShadowReport<String>> {
    if max_tokens == 0 || max_tokens > MAX_ANSWER_TOKENS {
        return Err(bad("max_tokens is 1..=512"));
    }
    let (path, file) = model_file(models_dir, model)?;
    let sha = file_sha(&path)?;
    let overlay = |name: &str| -> Result<NxDeltaOverlay> {
        let p = named(models_dir, name, "nxdelta")?;
        let md = p.symlink_metadata().map_err(|_| bad("no such overlay"))?;
        if !md.is_file() || md.len() > 256 * 1024 * 1024 {
            return Err(bad("an overlay is a file of at most 256 MiB"));
        }
        NxDeltaOverlay::from_sidecar_bytes(&std::fs::read(p)?, &sha)
    };
    let (a, b) = (overlay(delta_a)?, overlay(delta_b)?);
    // The shared trunk holds only the tensors an overlay touches; each with its place in the file.
    let mut tensors = BTreeMap::new();
    let mut places = Vec::new();
    for r in a.records.iter().chain(&b.records) {
        if tensors.contains_key(&r.tensor) {
            continue;
        }
        let entry = file
            .tensor_entry(&r.tensor)
            .ok_or_else(|| bad("an overlay names a tensor the model does not have"))?;
        let bytes: Arc<[u8]> = file
            .tensor_file_bytes(entry)
            .map_err(|_| bad("cannot read a tensor"))?
            .into();
        tensors.insert(r.tensor.clone(), bytes);
        places.push((
            r.tensor.clone(),
            u64::from(file.header().payload_offset) + entry.byte_offset,
        ));
    }
    let base = SharedBase {
        tensors,
        sha256: sha,
    };
    drop(file);
    let scratch = Scratch::new()?;
    let next = std::sync::atomic::AtomicUsize::new(0);
    let report = shadow_test(&mut repo, &base, &a, &b, prompt, |p, view| {
        let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let copy = scratch.0.join(format!("branch-{n}.nexus"));
        answer(&path, &copy, &places, view, p, max_tokens)
    })?;
    discard(&mut repo, &report)?;
    Ok(report)
}
