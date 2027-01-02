//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/hier_stream.rs
// Purpose: Hierarchical interruptible streaming output (fourth mode CAP-433, Domain XI,
//          2026-12-08). An answer is split into a short executive answer and its proof sections.
//          The proof sections are archived first as Airlock artifacts (`art_proof_<24 hex>`, the
//          id is the SHA-256 of the section), then the stream emits the executive answer with the
//          proof handles as its FIRST frame. The client can stop there (interrupt) or expand any
//          handle later: expansion reads the archived bytes back and re-checks their hash, with no
//          model call (zero generation cost).
//
// Inputs:  executive text and proof sections (model output: treated as untrusted text), the
//          NexusStore, handles from clients (untrusted).
// Outputs: `Frame`s (executive frame first, then one per expanded section), expanded text.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345): handle = hash of content; expansion re-hashes and refuses a
//     mismatch, so an altered archive is detected.
//   - CWE-20 / CWE-22: handles must match `art_proof_[0-9a-f]{24}`; nothing else reaches the store.
//   - CWE-89: the store uses parameterized queries.
//   - CWE-400: executive answer <= 2,000 bytes; <= 64 sections of <= 1 MiB each; titles <= 120
//     bytes with control characters removed.
// Dependencies: nexus-store (workspace), sha2/hex, serde.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("hierarchical stream: {m}"))
}

/// Handle prefix.
pub const HANDLE_PREFIX: &str = "art_proof_";

/// One proof section's handle as shown in the executive frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofHandle {
    pub id: String,
    pub title: String,
    pub bytes: usize,
}

/// One stream frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Frame {
    Executive {
        text: String,
        proofs: Vec<ProofHandle>,
    },
    Proof {
        id: String,
        title: String,
        text: String,
    },
}

fn clean_title(t: &str) -> String {
    t.chars().filter(|c| !c.is_control()).take(120).collect()
}

/// Handle id of a section body.
pub fn handle_of(body: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "{HANDLE_PREFIX}{}",
        &hex::encode(Sha256::digest(body.as_bytes()))[..24]
    )
}

/// Archives the sections and returns the executive frame (send it first).
pub fn publish(
    store: &nexus_store::NexusStore,
    executive: &str,
    sections: &[(String, String)],
    now_ms: i64,
) -> Result<Frame> {
    if executive.trim().is_empty() || executive.len() > 2000 {
        return Err(bad("executive answer must be 1..=2000 bytes"));
    }
    if sections.len() > 64
        || sections
            .iter()
            .any(|(_, b)| b.is_empty() || b.len() > (1 << 20))
    {
        return Err(bad("at most 64 proof sections of 1..=1 MiB"));
    }
    let mut proofs = Vec::with_capacity(sections.len());
    for (title, body) in sections {
        let id = handle_of(body);
        let title = clean_title(title);
        let art = nexus_store::Artifact {
            id: id.clone(),
            tool_name: "hier_stream.proof".into(),
            args_hash: id[HANDLE_PREFIX.len()..].to_string(),
            raw_payload: body.as_bytes().to_vec(),
            byte_size: body.len(),
            structure_map: serde_json::json!({ "title": title }).to_string(),
            created_at: now_ms,
            ttl: None,
        };
        // Same content -> same id: an existing identical artifact is fine.
        if !store
            .artifact_exists(&id, now_ms)
            .map_err(|e| bad(&format!("store: {e}")))?
        {
            store
                .insert_artifact(&art)
                .map_err(|e| bad(&format!("store: {e}")))?;
        }
        proofs.push(ProofHandle {
            id,
            title,
            bytes: body.len(),
        });
    }
    Ok(Frame::Executive {
        text: executive.to_string(),
        proofs,
    })
}

/// Expands a handle from the archive (no model call) and re-checks its hash.
pub fn expand(store: &nexus_store::NexusStore, handle: &str, now_ms: i64) -> Result<Frame> {
    // SECURITY: strict handle syntax before any lookup (CWE-20).
    let ok = handle.strip_prefix(HANDLE_PREFIX).is_some_and(|h| {
        h.len() == 24
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !ok {
        return Err(bad("not a proof handle"));
    }
    let art = store
        .get_artifact(handle, now_ms)
        .map_err(|e| bad(&format!("store: {e}")))?
        .ok_or_else(|| bad("unknown proof handle"))?;
    let text = String::from_utf8(art.raw_payload).map_err(|_| bad("proof is not text"))?;
    // SECURITY: integrity re-check (SI-7, CWE-345).
    if handle_of(&text) != handle {
        return Err(bad("proof content does not match its handle"));
    }
    let title = serde_json::from_str::<serde_json::Value>(&art.structure_map)
        .ok()
        .and_then(|v| v["title"].as_str().map(clean_title))
        .unwrap_or_default();
    Ok(Frame::Proof {
        id: handle.to_string(),
        title,
        text,
    })
}

/// A stream the client can interrupt: `next()` yields the executive frame, then the requested
/// expansions in order; dropping it after the first frame costs nothing more.
pub struct HierStream<'a> {
    store: &'a nexus_store::NexusStore,
    first: Option<Frame>,
    wanted: std::collections::VecDeque<String>,
    now_ms: i64,
}

impl<'a> HierStream<'a> {
    pub fn new(store: &'a nexus_store::NexusStore, executive: Frame, now_ms: i64) -> Self {
        Self {
            store,
            first: Some(executive),
            wanted: Default::default(),
            now_ms,
        }
    }

    /// Queues an expansion request (click on a handle).
    pub fn request(&mut self, handle: &str) {
        if self.wanted.len() < 64 {
            self.wanted.push_back(handle.to_string());
        }
    }
}

impl Iterator for HierStream<'_> {
    type Item = Result<Frame>;
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(f) = self.first.take() {
            return Some(Ok(f));
        }
        let h = self.wanted.pop_front()?;
        Some(expand(self.store, &h, self.now_ms))
    }
}
