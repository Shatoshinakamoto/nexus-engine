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

/// Longest shown name of an adapter (characters).
const MAX_NAME_CHARS: usize = 64;

/// The name shown for an adapter: the stem of its file name, `[A-Za-z0-9 ._-]` only, at most 64 characters.
///
/// Security: the folder is dropped, so a listing never shows a path (CWE-200); odd characters are left out, so the
/// name cannot forge lines or hide text in a screen or a log (CWE-117, CWE-451).
pub fn shown_name(file: &std::path::Path) -> String {
    file.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
        .take(MAX_NAME_CHARS)
        .collect()
}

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
    /// The shown name of each adapter that has one ([`shown_name`]); the same keys as `entries`.
    names: BTreeMap<String, String>,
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
        self.names.remove(id);
        self.entries.remove(id).is_some()
    }

    /// Gives a registered adapter its shown name. An unknown id or an empty name changes nothing.
    pub fn set_name(&mut self, id: &str, name: &str) {
        if self.entries.contains_key(id) && !name.is_empty() {
            self.names.insert(id.to_string(), name.to_string());
        }
    }

    /// The shown name of an adapter, or an empty text.
    pub fn name(&self, id: &str) -> String {
        self.names.get(id).cloned().unwrap_or_default()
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
    fn a_shown_name_has_no_folder_and_no_odd_characters() {
        let name = |s: &str| shown_name(std::path::Path::new(s));
        assert_eq!(name("/home/ana/updates/My tone v1.2.nxu"), "My tone v1.2");
        assert_eq!(name("/a/x\n<b>\u{202e}y.nxu"), "xby");
        assert_eq!(name(&format!("/a/{}.nxu", "n".repeat(200))).len(), 64);
        assert_eq!(name("/"), "");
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
