// =============================================================================
// File: crates/nexus-nxdb/src/lib.rs
// Purpose: NXDB-50/60 — re-export the `nxdb` crate as `nexus_nxdb` so
//          nexus-runtime can load and run models stored in the native NXDB
//          model schema (`model.nxdbp` + per-block partitions).
// Inputs: none (re-export only).
// Outputs: public surface of the `nxdb` crate under the `nexus_nxdb` name.
// Security:
//   - NIST SP 800-161 / SSDF PS.3: no new code, only a re-export of the
//     owner-maintained `nxdb` crate (path dependency).
//   - CWE-22 / CWE-125 / CWE-400: all validation is performed by `nxdb`
//     (strict JSON parsing, allow-listed partition paths, chunk SHA-256
//     verification, bounded caps). This crate adds no bypass.
// =============================================================================

// SECURITY: re-export the authoritative NXDB implementation. The engine's
// NXDB-60 loader calls `nexus_nxdb::model::Model::open` which enforces the
// full validation chain (schema check, gap/offset bounds, per-chunk SHA-256).
pub use nxdb::*;
