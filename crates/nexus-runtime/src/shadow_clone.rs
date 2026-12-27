//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/shadow_clone.rs
// Purpose: Ephemeral shadow-clone testing (fourth mode CAP-432, Domain XI, 2026-12-08).
//          Tests one prompt against two candidate `.nxdelta` versions side by side: the active
//          cognitive session is forked into two branches (`shadow-a`, `shadow-b`), and both run at
//          the same time on ONE shared copy of the base weights ("core trunk"). Each branch sees the
//          base plus its own overlay; tensors an overlay does not touch are read straight from the
//          shared base (no copy), touched tensors are materialised for that branch only.
//
// Inputs:  the shared base tensors (trusted, owned by the runtime), two overlays (untrusted until
//          verified: each must verify against the base digest), the cognitive repo, a prompt and
//          an evaluator (the caller's model step).
// Outputs: `ShadowReport` (both outputs, the two branch commits, whether they differ, and how
//          many tensors each branch had to materialise).
// Security controls:
//   - NIST SI-7 / CWE-345: both overlays are chain-verified against the base digest before use;
//     an overlay for another base or with a broken chain is refused before anything runs.
//   - Isolation between branches: each branch gets its own materialised tensors; the shared base
//     is only ever borrowed immutably (`Arc<[u8]>`), so one candidate cannot change the other's
//     weights or the base (CWE-362, CWE-664).
//   - CWE-400: prompt capped at 64 KiB; at most 4096 base tensors.
//   - The forks are ephemeral: `discard()` reverts HEAD to where it was.
// Dependencies: std, serde, sha2/hex (in the crate); in-crate `fourth_mode`, `fourth_mode_core`.
// =============================================================================

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::CognitiveGitRepo;
use crate::fourth_mode_core::NxDeltaOverlay;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("shadow clone: {m}"))
}

/// The shared base weights ("core trunk").
#[derive(Debug, Clone)]
pub struct SharedBase {
    pub tensors: BTreeMap<String, Arc<[u8]>>,
    /// SHA-256 over `name | len | bytes` of every tensor in name order.
    pub sha256: String,
}

impl SharedBase {
    /// Builds the base and its digest.
    pub fn new(tensors: BTreeMap<String, Vec<u8>>) -> Result<Self> {
        use sha2::{Digest, Sha256};
        if tensors.is_empty() || tensors.len() > 4096 {
            return Err(bad("1..=4096 tensors"));
        }
        let mut h = Sha256::new();
        for (k, v) in &tensors {
            h.update(k.as_bytes());
            h.update((v.len() as u64).to_le_bytes());
            h.update(v);
        }
        let sha256 = hex::encode(h.finalize());
        Ok(Self {
            tensors: tensors
                .into_iter()
                .map(|(k, v)| (k, Arc::from(v.into_boxed_slice())))
                .collect(),
            sha256,
        })
    }
}

/// One branch's view: base + overlay.
pub struct BranchView<'a> {
    base: &'a SharedBase,
    overlay: &'a NxDeltaOverlay,
    touched: std::collections::BTreeSet<String>,
}

impl<'a> BranchView<'a> {
    fn new(base: &'a SharedBase, overlay: &'a NxDeltaOverlay) -> Self {
        Self {
            base,
            overlay,
            touched: overlay.records.iter().map(|r| r.tensor.clone()).collect(),
        }
    }

    /// The tensor as this branch sees it: borrowed from the shared base when the overlay does
    /// not touch it, otherwise this branch's own materialised copy.
    pub fn tensor(&self, name: &str) -> Result<Cow<'a, [u8]>> {
        let b = self
            .base
            .tensors
            .get(name)
            .ok_or_else(|| bad("unknown tensor"))?;
        if self.touched.contains(name) {
            Ok(Cow::Owned(self.overlay.read_tensor(name, b)?))
        } else {
            Ok(Cow::Borrowed(&b[..]))
        }
    }

    /// Tensors this branch materialises.
    pub fn materialised(&self) -> usize {
        self.touched
            .iter()
            .filter(|t| self.base.tensors.contains_key(*t))
            .count()
    }
}

/// Result of one side-by-side test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowReport<O> {
    pub output_a: O,
    pub output_b: O,
    pub commit_a: String,
    pub commit_b: String,
    pub differs: bool,
    pub materialised_a: usize,
    pub materialised_b: usize,
    /// HEAD before the test (restored by `discard`).
    pub head_before: String,
}

/// Forks the session twice and runs `eval(prompt, view)` for v1 and v2 concurrently on the
/// shared base. HEAD ends on `commit_b`; call [`discard`] to return to `head_before`.
pub fn shadow_test<O, F>(
    repo: &mut CognitiveGitRepo,
    base: &SharedBase,
    v1: &NxDeltaOverlay,
    v2: &NxDeltaOverlay,
    prompt: &str,
    eval: F,
) -> Result<ShadowReport<O>>
where
    O: PartialEq + Send,
    F: Fn(&str, &BranchView<'_>) -> Result<O> + Sync,
{
    if prompt.is_empty() || prompt.len() > 64 * 1024 {
        return Err(bad("prompt must be 1..=65536 bytes"));
    }
    // SECURITY: both candidates must belong to this base and have intact chains (SI-7, CWE-345).
    v1.verify(&base.sha256)?;
    v2.verify(&base.sha256)?;
    let head_before = repo.head_commit_id.clone();
    let tag = |v: &NxDeltaOverlay| {
        v.records
            .last()
            .map(|r| r.hash[..12].to_string())
            .unwrap_or_else(|| "base".into())
    };
    let commit_a = repo.fork_with_anchors(
        "shadow-a",
        &[],
        [("nxdelta".to_string(), tag(v1))].into(),
        None,
        None,
    )?;
    repo.revert(&head_before, None)?;
    let commit_b = repo.fork_with_anchors(
        "shadow-b",
        &[],
        [("nxdelta".to_string(), tag(v2))].into(),
        None,
        None,
    )?;
    let (va, vb) = (BranchView::new(base, v1), BranchView::new(base, v2));
    let (ma, mb) = (va.materialised(), vb.materialised());
    // Both branches at the same time on the one shared base.
    let (ra, rb) = std::thread::scope(|s| {
        let ha = s.spawn(|| eval(prompt, &va));
        let hb = s.spawn(|| eval(prompt, &vb));
        (ha.join(), hb.join())
    });
    let output_a = ra.map_err(|_| bad("branch A panicked"))??;
    let output_b = rb.map_err(|_| bad("branch B panicked"))??;
    let differs = output_a != output_b;
    Ok(ShadowReport {
        output_a,
        output_b,
        commit_a,
        commit_b,
        differs,
        materialised_a: ma,
        materialised_b: mb,
        head_before,
    })
}

/// Ends the test: HEAD returns to where it was (the shadow commits stay in history, unreferenced
/// by HEAD, and can be inspected or pruned).
pub fn discard<O>(repo: &mut CognitiveGitRepo, report: &ShadowReport<O>) -> Result<()> {
    repo.revert(&report.head_before, None).map(|_| ())
}
