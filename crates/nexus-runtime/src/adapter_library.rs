// =============================================================================
// File: crates/nexus-runtime/src/adapter_library.rs
// Purpose: Rubik's Cube runtime RCR-5 part 2. A loaded model keeps a small library of verified LoRA adapters keyed
//          by their update digest (SHA-256 of the `.nxu`), so a request can name one (`nexus_adapter`) and run with
//          it as its own session adapter while other requests on the same model use other adapters or none. A
//          scoped, thread-local "request adapter" carries the choice from the HTTP handler into whichever session
//          path serves the request (serial, batched, pictures, injection) without changing their signatures.
// Inputs / trust boundaries: overlays enter only after `.nxu` verification against this exact base (done by the
//          caller, `LoraOverlay::from_nxu`); ids are hex digests checked against an allow-list format.
// Outputs: shared read-only `Arc<LoraOverlay>` handles; a listing with sizes for diagnostics.
// Security controls: bounded library (count and bytes, CWE-400); strict id format (CWE-20); overlays immutable
//          once registered (shared `Arc`); the request scope is restored on drop, so a choice cannot leak into a
//          later request on the same worker thread (CWE-668).
// Dependencies: standard library only.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::lora_overlay::LoraOverlay;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Most adapters one loaded model keeps for per-request use (`CWE-400`).
pub const MAX_LIBRARY_ADAPTERS: usize = 16;
/// Most adapter bytes (f32 factors) one loaded model keeps for per-request use (`CWE-400`).
pub const MAX_LIBRARY_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// True when `id` has the shape of an update digest (64 lowercase hex characters).
pub fn valid_adapter_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verified adapters of one loaded model, by update digest.
#[derive(Default)]
pub struct AdapterLibrary {
    entries: BTreeMap<String, Arc<LoraOverlay>>,
}

impl AdapterLibrary {
    /// Adds a verified overlay and returns its id; adding the same update again is a no-op.
    ///
    /// # Errors
    /// The overlay has no update id (it did not come from a verified `.nxu`), or the library is full.
    pub fn insert(&mut self, overlay: LoraOverlay) -> Result<String> {
        let id = overlay
            .update_id
            .clone()
            .filter(|i| valid_adapter_id(i))
            .ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "only verified .nxu updates can join the adapter library".into(),
                )
            })?;
        if self.entries.contains_key(&id) {
            return Ok(id);
        }
        let bytes: usize = self.entries.values().map(|o| o.bytes()).sum();
        // SECURITY: bounded count and memory (CWE-400).
        if self.entries.len() >= MAX_LIBRARY_ADAPTERS
            || bytes.saturating_add(overlay.bytes()) > MAX_LIBRARY_BYTES
        {
            return Err(RuntimeError::InvalidInput(
                "the adapter library of this model is full; remove an adapter first".into(),
            ));
        }
        self.entries.insert(id.clone(), Arc::new(overlay));
        Ok(id)
    }

    /// The adapter with this id, if registered.
    pub fn get(&self, id: &str) -> Option<Arc<LoraOverlay>> {
        if !valid_adapter_id(id) {
            return None;
        }
        self.entries.get(id).cloned()
    }

    /// Removes an adapter; requests already running with it keep their handle until they end.
    pub fn remove(&mut self, id: &str) -> bool {
        self.entries.remove(id).is_some()
    }

    /// `(id, projections, bytes)` of every adapter, in id order.
    pub fn list(&self) -> Vec<(String, usize, usize)> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), v.len(), v.bytes()))
            .collect()
    }
}

thread_local! {
    static REQUEST_ADAPTER: RefCell<Option<Arc<LoraOverlay>>> = const { RefCell::new(None) };
}

/// Sets the adapter for sessions started on this thread until the guard is dropped (RCR-5 part 2). Every session
/// constructor and the batching submit path read it, so the request runs with that adapter whichever path serves
/// it. Dropping the guard restores the previous value.
pub struct RequestAdapterGuard {
    prev: Option<Arc<LoraOverlay>>,
}

impl RequestAdapterGuard {
    /// Scopes `adapter` (or explicitly none) to sessions started on this thread.
    pub fn set(adapter: Option<Arc<LoraOverlay>>) -> Self {
        let prev = REQUEST_ADAPTER.with(|r| r.replace(adapter));
        Self { prev }
    }
}

impl Drop for RequestAdapterGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        REQUEST_ADAPTER.with(|r| *r.borrow_mut() = prev);
    }
}

/// The adapter scoped to this thread, if any.
pub(crate) fn request_adapter() -> Option<Arc<LoraOverlay>> {
    REQUEST_ADAPTER.with(|r| r.borrow().clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_format_is_allow_listed() {
        assert!(valid_adapter_id(&"ab".repeat(32)));
        assert!(!valid_adapter_id(&"AB".repeat(32)));
        assert!(!valid_adapter_id("../x"));
        assert!(!valid_adapter_id(&"a".repeat(63)));
    }

    #[test]
    fn guard_scopes_and_restores() {
        assert!(request_adapter().is_none());
        {
            let _g = RequestAdapterGuard::set(None);
            assert!(request_adapter().is_none());
        }
        assert!(request_adapter().is_none());
    }
}
