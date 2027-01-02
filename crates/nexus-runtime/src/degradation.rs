//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/degradation.rs
// Purpose: The runtime's view of the degradation ladder (fourth mode CAP-440). The ladder itself
//          lives in `nexus_store::degradation`; this adds the live RAM reading.
// Security controls: unknown RAM counts as 0 free, so only the read-only evidence tier runs
//          (fail safe; CWE-400, NIST SP 800-53 SC-5).
// Dependencies: nexus-store, in-crate `power_budget`.
// =============================================================================

pub use nexus_store::degradation::*;
use nexus_store::{NexusStore, StoreError};

/// `serve` with the RAM this computer has free now.
pub trait ServeLive {
    /// # Errors
    /// As [`Ladder::serve`].
    fn serve_live(
        &self,
        request: &str,
        exec: &mut dyn ModeExecutor,
        store: &NexusStore,
    ) -> Result<Served, StoreError>;
}

impl ServeLive for Ladder {
    fn serve_live(
        &self,
        request: &str,
        exec: &mut dyn ModeExecutor,
        store: &NexusStore,
    ) -> Result<Served, StoreError> {
        let free = crate::power_budget::read_headroom()
            .ram_available_mb
            .unwrap_or(0);
        self.serve(request, free, exec, store)
    }
}
