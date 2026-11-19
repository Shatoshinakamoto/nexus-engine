// =============================================================================
// File: crates/nexus-ollama/src/error.rs
// Purpose: Shared structured error and Result types for Track 2 model
//          ingestion (Ollama/GGUF/safetensors) and `.nexus` v1 compilation.
// Inputs/Outputs: Emitted across all `nexus-ollama` modules and CLI handlers.
// Trust Boundaries: Untrusted model files, manifests, digests, and paths.
// Security Controls:
//   - NIST SP 800-53 SI-11 (Error Handling): Structured errors without raw
//     stack traces or internal memory exposure (CWE-209).
//   - OWASP ASVS L2 V7.4 (Error Handling): Fail-closed typed error taxonomy
//     covering digest mismatch (FIPS 180-4) and malformed inputs (CWE-20).
// Dependencies: `thiserror`, `serde_json`, `nexus_ternary_kernels`.
// =============================================================================

//! Error type shared by all `nexus-ollama` modules.

/// Crate error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Malformed or corrupt input.
    #[error("invalid format: {0}")]
    Format(String),
    /// Valid but unsupported feature.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// Digest mismatch (`FIPS 180-4`).
    #[error("digest mismatch for {what}: expected {expected}, got {actual}")]
    Digest {
        /// What was hashed.
        what: String,
        /// Expected hex digest.
        expected: String,
        /// Actual hex digest.
        actual: String,
    },
    /// Missing model / tensor / key.
    #[error("not found: {0}")]
    NotFound(String),
    /// Path traversal or unsafe identifier rejected (`CWE-22`).
    #[error("security violation: {0}")]
    Security(String),
    /// Underlying ternary kernel quantization/packing error.
    #[error("kernel error: {0}")]
    Kernel(String),
}

impl From<nexus_ternary_kernels::TernaryError> for Error {
    fn from(e: nexus_ternary_kernels::TernaryError) -> Self {
        Self::Kernel(e.to_string())
    }
}

/// Result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Shorthand to build an [`Error::Format`].
pub fn fmt_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Format(msg.into()))
}
