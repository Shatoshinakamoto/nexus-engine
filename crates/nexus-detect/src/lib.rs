// =============================================================================
// File: crates/nexus-detect/src/lib.rs
// Security: NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-22, CWE-59, CWE-400.
// Purpose: Read-only detection of model files for the universal `.nxm` plan,
//          phase `UNX-P1` (page 04 of docs/roadmap/universal-nxm/):
//            - `acquire`: stage 0, safe acquisition inside approved roots
//              (`UNX-DET-01`);
//            - `registry`: the declarative format registry
//              (`registry/unx-formats.json`, `UNX-DOC-09`);
//            - `sniff`: stage 1, byte sniffing with extension-mismatch and
//              polyglot detection (`UNX-DET-02`);
//            - `zip`, `tar`: header-only archive readers used by the sniffer;
//            - `gguf`: bounded GGUF metadata reader (`UNX-FMT-03`);
//            - `safetensors`: strict safetensors header reader (`UNX-FMT-04`);
//            - `text`: display-safe text from model metadata (`UNX-SR-10`);
//            - `rules`: declarative rule engine, stage 4 (`UNX-DET-04`);
//            - `record`: Tag Record writer, record cache and local status
//              overlay, stage 7 (`UNX-DET-07`);
//            - `compat`: compatibility checker, stage 5 (`UNX-DET-06`);
//            - `fingerprint`: structural fingerprints, stage 3 (`UNX-DET-03`).
// Inputs:  Paths chosen by the user or found under an approved folder, and the
//          bytes of those files. All of it is untrusted.
// Outputs: Scan reports and sniff reports (plain data, serialisable to JSON).
// Trust boundary: Everything read from disk. Nothing read is executed,
//          imported, unpickled, rendered or extracted (`UNX-SR-01`).
// Security controls: see each module; the main ones are confinement to the
//          approved root with links checked on the opened file (CWE-22, CWE-59),
//          caps on sizes, counts and time decided before reading (CWE-400,
//          CWE-770), checked arithmetic (CWE-190), "bytes decide" (CWE-436,
//          `UNX-SR-02`), and no local paths in reports (CWE-200, `UNX-SR-11`).
// Dependencies: serde, serde_json, thiserror, regex, sha2 (all already pinned by
//          the workspace).
// =============================================================================

//! Read-only model detection: safe acquisition and format sniffing.
//!
//! ```no_run
//! use nexus_detect::{acquire::{ApprovedRoot, Limits}, registry::FormatRegistry, sniff::sniff_file};
//! let root = ApprovedRoot::new("/models")?;
//! let limits = Limits::default();
//! let registry = FormatRegistry::builtin();
//! let scan = nexus_detect::acquire::scan_root(&root, &limits)?;
//! for entry in &scan.files {
//!     let mut file = root.open(&entry.relative, &limits)?;
//!     let report = sniff_file(&mut file, registry, &limits)?;
//!     println!("{} -> {:?}", entry.relative.display(), report.format);
//! }
//! # Ok::<(), nexus_detect::DetectError>(())
//! ```

pub mod acquire;
pub mod capability_status;
pub mod catalog;
pub mod compat;
pub mod dated;
pub mod dduf;
pub mod fingerprint;
pub mod folders;
pub mod gguf;
pub mod grouping;
pub mod hub_tags;
pub mod image_ecosystem;
pub mod image_stores;
pub mod licence_detect;
pub mod license_aggregate;
pub mod lineage_and_fit;
pub mod ollama_store;
pub mod onnx;
pub mod optuna_store;
pub mod production_artifacts;
pub mod record;
pub mod registry;
pub mod rules;
pub mod safetensors;
pub mod sniff;
pub mod tagger;
mod tar;
pub mod task_roles;
pub mod text;
pub mod wave2;
mod zip;

/// Errors of the detection crate. Messages never contain file bytes or absolute paths.
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    /// Underlying I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// The path resolves outside the approved root (CWE-22, CWE-59).
    #[error("path is outside the approved root")]
    OutsideRoot,
    /// The path is not a regular file (directory, FIFO, device, socket).
    #[error("not a regular file")]
    NotRegularFile,
    /// The approved root is not a directory.
    #[error("approved root is not a directory")]
    RootNotDirectory,
    /// A size, count or time cap was reached (CWE-400).
    #[error("limit reached: {0}")]
    Limit(String),
    /// The format registry is malformed.
    #[error("format registry error: {0}")]
    Registry(String),
    /// A Tag Record, cache file or overlay is malformed or breaks a rule.
    #[error("tag record error: {0}")]
    Record(String),
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, DetectError>;
