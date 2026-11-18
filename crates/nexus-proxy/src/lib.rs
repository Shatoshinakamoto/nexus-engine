// =============================================================================
// File: crates/nexus-proxy/src/lib.rs
// Purpose: Configuration and foundational types for the NEXUS HTTP/SSE Reverse
//          Proxy, Tool Call Cache, Failure Memory, and Verifier (Track 1, M2).
// Inputs/Outputs: Provides validated proxy configuration defaults (`ProxyConfig`)
//                 binding to loopback `127.0.0.1:11435` and forwarding to
//                 upstream Ollama (`127.0.0.1:11434`).
// Trust Boundaries: Local HTTP/SSE proxy boundary between LLM clients, MCP tool
//                   executors, and upstream Ollama runtime.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection) & CM-6 (Configuration Settings):
//     Defaults bind strictly to loopback `127.0.0.1` rather than `0.0.0.0`.
//   - OWASP ASVS L2 V14.1 / CWE-400 (Resource Consumption): Enforces explicit
//     token budgets (`2048`), Airlock thresholds (`250`), and top-k tool routing
//     limits (`5`).
// Dependencies: `serde` for configuration serialization.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Configuration parameters for the `nexus-proxy` HTTP/SSE reverse proxy.
///
/// # Security
/// Defaults to loopback binding (`127.0.0.1:11435`) so the local LLM proxy is
/// never exposed on untrusted network interfaces by default (`NIST SC-7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Loopback or interface IP address to bind (default: `"127.0.0.1"`).
    pub host: String,
    /// TCP port to listen on (default: `11435`).
    pub port: u16,
    /// Upstream Ollama base URL (default: `"http://127.0.0.1:11434"`).
    pub ollama_url: String,
    /// Path to the unified SQLite state file (default: `"./nexus_state.db"`).
    pub db_path: String,
    /// Active prompt token budget (default: `2048`).
    pub token_budget: usize,
    /// Token threshold for Data Airlock interception (default: `250`).
    pub airlock_threshold: usize,
    /// Maximum number of compact `ToolCard` engrams routed per turn (default: `5`).
    pub top_k_tools: usize,
    /// Enables deterministic built-in mock Ollama upstream for headless testing.
    pub mock_ollama: bool,
}

impl Default for ProxyConfig {
    /// Returns secure loopback defaults for [`ProxyConfig`].
    ///
    /// # Security
    /// Binds to `127.0.0.1` (`NIST SC-7`) and caps `airlock_threshold` at `250`
    /// tokens (`CWE-400`).
    fn default() -> Self {
        // SECURITY: Default host is strictly loopback 127.0.0.1 (NIST SC-7, CWE-284).
        Self {
            host: "127.0.0.1".to_string(),
            port: 11435,
            ollama_url: "http://127.0.0.1:11434".to_string(),
            db_path: "./nexus_state.db".to_string(),
            token_budget: 2048,
            airlock_threshold: 250,
            top_k_tools: 5,
            mock_ollama: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_proxy_config_is_loopback_bound() {
        let cfg = ProxyConfig::default();
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 11435);
        assert_eq!(cfg.ollama_url, "http://127.0.0.1:11434");
        assert_eq!(cfg.airlock_threshold, 250);
        assert_eq!(cfg.top_k_tools, 5);
        assert!(!cfg.mock_ollama);
    }
}
