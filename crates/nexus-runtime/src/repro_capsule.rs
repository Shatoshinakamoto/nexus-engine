//! Deterministic seed and trajectory replay capsule, `.nxrepro` (fourth mode Domain XI, `CAP-426`; opt-in, 2026-12-07).
//!
//! # Purpose
//! When an agent step misbehaves, [`ReproCapsule::record`] runs it once and packs everything needed to
//! replay it exactly: the model file's SHA-256, the prompt text and its token ids (the prompt envelope),
//! the full sampling parameters including the RNG seed, the slice ids the caller ran, an optional state
//! checkpoint (SSM state or any opaque checkpoint bytes), the Airlock artifacts the step read, and the
//! produced token ids. [`ReproCapsule::replay`] re-runs the step on any machine and reports whether the
//! trajectory is identical, or the first token where it diverged.
//!
//! # File format
//! UTF-8 JSON object `{"format": "nexus-repro-v1", "body": {...}, "body_sha256": "<hex>"}`. The digest
//! is over the canonical (serde_json, struct field order) encoding of `body`.
//!
//! # Trust boundaries
//! A capsule may come from another machine or a bug report (untrusted). Loading checks size, format and
//! digest before use; replay refuses a model whose SHA-256 differs from the recorded one, and refuses a
//! prompt whose tokenization no longer matches the recorded token ids.
//!
//! # Security controls
//! - 16 MiB capsule cap, 256 artifacts, 4 MiB per artifact, 4 MiB checkpoint (CWE-400).
//! - SHA-256 over the body and over every artifact and checkpoint (CWE-345, NIST SI-7); the digest
//!   detects corruption, not forgery (no signature).
//! - Artifact ids allow-listed (`[A-Za-z0-9_:.-]`, at most 128 bytes) (CWE-20).
//! - Capsules contain the prompt and artifact bytes: treat them as sensitive and scrub secrets before
//!   sharing (the Airlock outbound filter applies to anything sent off-machine) (CWE-200).
//!
//! # Dependencies
//! `sha2`, `hex`, `base64` 0.22.1, `serde_json` (all already used by the runtime).

use std::path::Path;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, RuntimeError};
use crate::{GenParams, NexusEngine};

/// Format tag of version 1.
pub const REPRO_FORMAT: &str = "nexus-repro-v1";
/// Largest capsule file.
pub const MAX_CAPSULE_BYTES: usize = 16 * 1024 * 1024;
/// Most artifacts in one capsule.
pub const MAX_ARTIFACTS: usize = 256;
/// Largest artifact or checkpoint.
pub const MAX_BLOB_BYTES: usize = 4 * 1024 * 1024;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(format!("nxrepro: {}", msg.into()))
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// One Airlock artifact the step read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapsuleBlob {
    /// Artifact id (e.g. `art_<hash12>`).
    pub id: String,
    /// SHA-256 of the bytes.
    pub sha256: String,
    /// Bytes, base64 (standard alphabet).
    pub base64: String,
}

impl CapsuleBlob {
    /// Wraps bytes under an id.
    pub fn new(id: &str, bytes: &[u8]) -> Result<Self> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'))
        {
            return Err(bad("artifact id must be 1..=128 bytes of [A-Za-z0-9_:.-]"));
        }
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(bad("artifact or checkpoint exceeds 4 MiB"));
        }
        Ok(Self {
            id: id.into(),
            sha256: sha_hex(bytes),
            base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        })
    }

    /// Decodes and checks the bytes against the recorded digest.
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let b = base64::engine::general_purpose::STANDARD
            .decode(&self.base64)
            .map_err(|_| bad("blob is not valid base64"))?;
        if b.len() > MAX_BLOB_BYTES || sha_hex(&b) != self.sha256 {
            return Err(bad(format!("blob {} does not match its SHA-256", self.id)));
        }
        Ok(b)
    }
}

/// The recorded step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapsuleBody {
    /// SHA-256 of the `.nexus` model file.
    pub model_sha256: String,
    /// Model file name (informational; the digest is what binds).
    pub model_name: String,
    /// Prompt text.
    pub prompt: String,
    /// Prompt token ids as the engine tokenized them.
    pub prompt_token_ids: Vec<u32>,
    /// Sampling parameters, including the RNG seed.
    pub params: GenParams,
    /// Slice ids the caller ran this step on.
    pub slice_ids: Vec<String>,
    /// Optional state checkpoint (e.g. SSM state) bytes.
    pub checkpoint: Option<CapsuleBlob>,
    /// Airlock artifacts the step read.
    pub artifacts: Vec<CapsuleBlob>,
    /// Token ids the step produced.
    pub output_token_ids: Vec<u32>,
    /// SHA-256 of the produced text.
    pub output_text_sha256: String,
    /// `nexus-runtime` version that recorded it.
    pub runtime_version: String,
}

/// A `.nxrepro` capsule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReproCapsule {
    /// Always [`REPRO_FORMAT`].
    pub format: String,
    /// The recorded step.
    pub body: CapsuleBody,
    /// SHA-256 of the canonical body encoding.
    pub body_sha256: String,
}

/// Replay result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// True when every token matches.
    pub identical: bool,
    /// Index of the first differing token (or the shorter length when one ends early).
    pub first_divergence: Option<usize>,
    /// Tokens produced by the replay.
    pub replay_token_ids: Vec<u32>,
}

/// Streams a file through SHA-256 (models can be large).
pub fn file_sha256(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| bad(format!("cannot open model: {e}")))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| bad(format!("cannot read model: {e}")))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn body_digest(body: &CapsuleBody) -> Result<String> {
    let enc = serde_json::to_vec(body).map_err(|_| bad("cannot encode body"))?;
    Ok(sha_hex(&enc))
}

impl ReproCapsule {
    /// Runs one generation step on `engine` (loaded from `model_path`) and records it.
    pub fn record(
        engine: &NexusEngine,
        model_path: &Path,
        prompt: &str,
        params: &GenParams,
        slice_ids: Vec<String>,
        checkpoint: Option<CapsuleBlob>,
        artifacts: Vec<CapsuleBlob>,
    ) -> Result<(crate::GenerationResult, Self)> {
        if artifacts.len() > MAX_ARTIFACTS || slice_ids.len() > MAX_ARTIFACTS {
            return Err(bad("too many artifacts or slice ids (max 256)"));
        }
        let prompt_token_ids = engine.prompt_token_ids(prompt)?;
        let res = engine.generate(prompt, params, |_, _| true)?;
        let body = CapsuleBody {
            model_sha256: file_sha256(model_path)?,
            model_name: model_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            prompt: prompt.to_string(),
            prompt_token_ids,
            params: params.clone(),
            slice_ids,
            checkpoint,
            artifacts,
            output_token_ids: res.token_ids.clone(),
            output_text_sha256: sha_hex(res.text.as_bytes()),
            runtime_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let body_sha256 = body_digest(&body)?;
        let cap = Self {
            format: REPRO_FORMAT.into(),
            body,
            body_sha256,
        };
        if cap.to_bytes()?.len() > MAX_CAPSULE_BYTES {
            return Err(bad("capsule exceeds 16 MiB"));
        }
        Ok((res, cap))
    }

    /// Encodes the capsule (`.nxrepro` file bytes).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| bad("cannot encode capsule"))
    }

    /// Decodes a capsule and checks format, size, body digest and every blob digest.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CAPSULE_BYTES {
            return Err(bad("capsule exceeds 16 MiB"));
        }
        let cap: Self = serde_json::from_slice(bytes).map_err(|_| bad("not a valid capsule"))?;
        if cap.format != REPRO_FORMAT {
            return Err(bad("unknown capsule format"));
        }
        if body_digest(&cap.body)? != cap.body_sha256 {
            return Err(bad("body does not match body_sha256"));
        }
        if cap.body.artifacts.len() > MAX_ARTIFACTS {
            return Err(bad("too many artifacts"));
        }
        for b in cap.body.artifacts.iter().chain(cap.body.checkpoint.iter()) {
            b.bytes()?;
        }
        cap.body.params.validate()?;
        Ok(cap)
    }

    /// Replays the step on `engine` loaded from `model_path`.
    ///
    /// SECURITY: refuses a different model (SHA-256 mismatch) and a prompt whose tokenization
    /// changed, so a report never compares unlike runs (NIST SI-7).
    pub fn replay(&self, engine: &NexusEngine, model_path: &Path) -> Result<ReplayReport> {
        if file_sha256(model_path)? != self.body.model_sha256 {
            return Err(bad("model SHA-256 differs from the recorded model"));
        }
        if engine.prompt_token_ids(&self.body.prompt)? != self.body.prompt_token_ids {
            return Err(bad("prompt tokenization differs from the recording"));
        }
        let res = engine.generate(&self.body.prompt, &self.body.params, |_, _| true)?;
        let a = &self.body.output_token_ids;
        let b = &res.token_ids;
        let first_divergence = a
            .iter()
            .zip(b.iter())
            .position(|(x, y)| x != y)
            .or_else(|| (a.len() != b.len()).then(|| a.len().min(b.len())));
        Ok(ReplayReport {
            identical: first_divergence.is_none(),
            first_divergence,
            replay_token_ids: res.token_ids,
        })
    }
}
