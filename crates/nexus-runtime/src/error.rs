// =============================================================================
// File: crates/nexus-runtime/src/error.rs
// Purpose: Structured error definitions (`RuntimeError` and `Result<T>`) for
//          the native `.nexus` v1 inference engine, hardware tiering planner,
//          tokenizer, sampler, and HTTP/SSE server.
// Inputs/Outputs: Maps I/O, format, kernel, input-validation, path-security,
//                 and serialization failures into clean diagnostic errors.
// Trust Boundaries: Untrusted `.nexus` model files, HTTP JSON requests, and
//                   filesystem paths supplied to CLI/API endpoints.
// Security Controls:
//   - NIST SP 800-53 SI-11 (Error Handling): Structured error variants avoid
//     leaking stack traces or sensitive filesystem internals to HTTP clients.
//   - OWASP ASVS L2 V7.4 (Error Handling) & V5.1 (Input Validation).
//   - CWE-209 (Generation of Error Message Containing Sensitive Information),
//     CWE-22 (Path Traversal), CWE-400 (Resource Exhaustion).
// Dependencies: `thiserror`, `serde_json`, `nexus-ollama`, `nexus-ternary-kernels`.
// =============================================================================

use thiserror::Error;

/// Unified error type for `nexus-runtime` engine, CLI, and HTTP server operations.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// Filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Malformed `.nexus` container, missing required tensor, or shape mismatch.
    #[error("Model format error: {0}")]
    Format(String),

    /// Underlying Track 2 compute kernel failure.
    #[error("Kernel error: {0}")]
    Kernel(#[from] nexus_ternary_kernels::TernaryError),

    /// Upstream model loader/compiler failure from `nexus-ollama`.
    #[error("Model container error: {0}")]
    Container(#[from] nexus_ollama::Error),

    /// Invalid caller input (empty prompt, invalid sampling parameters, context overflow).
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Requested model name or file was not found.
    #[error("Model not found: {0}")]
    ModelNotFound(String),

    /// Security policy violation (path traversal `CWE-22`, resource cap `CWE-400`).
    #[error("Security violation: {0}")]
    Security(String),

    /// JSON serialization or deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Convenience result alias for `nexus-runtime`.
pub type Result<T> = std::result::Result<T, RuntimeError>;
