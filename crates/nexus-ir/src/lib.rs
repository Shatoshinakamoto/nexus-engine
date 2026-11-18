// =============================================================================
// File: crates/nexus-ir/src/lib.rs
// Purpose: Foundational types for Track 2 Zero-Copy Universal IR Inspector and
//          Paged Block Streamer (`.gguf` and `.safetensors` header inspection, M3).
// Inputs/Outputs: Defines `AttentionTopology` metadata used to compute exact
//                 per-token KV-cache memory footprints.
// Trust Boundaries: Untrusted model weight files mapped from disk.
// Security Controls:
//   - CWE-190 (Integer Overflow or Wraparound): Uses checked saturating math
//     when computing `kv_bytes_per_token`.
//   - NIST SP 800-53 SI-10 (Information Input Validation).
// Dependencies: `serde` for `.nexus-ir` JSON manifest serialization.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Standardized Attention Topology metadata ($L, H_q, H_{kv}, d_{head}$) for `.nexus-ir` manifests.
///
/// # Security
/// Uses saturating integer multiplication when computing per-token KV-cache byte
/// requirements to prevent integer overflow (`CWE-190`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionTopology {
    /// Total number of transformer layers ($L$).
    pub num_layers: usize,
    /// Number of query attention heads ($H_q$).
    pub num_q_heads: usize,
    /// Number of key/value attention heads ($H_{kv}$).
    pub num_kv_heads: usize,
    /// Dimension of each attention head ($d_{head}$).
    pub head_dim: usize,
    /// Exact FP16 KV-cache bytes required per token ($2 \times L \times H_{kv} \times d_{head} \times 2$).
    pub kv_bytes_per_token: usize,
}

impl AttentionTopology {
    /// Constructs a new [`AttentionTopology`] and computes `kv_bytes_per_token`
    /// using saturating arithmetic (`2 * L * H_kv * d_head * 2` bytes for FP16 K and V).
    ///
    /// # Security
    /// Prevents integer overflow (`CWE-190`) on adversarial model header dimensions.
    pub fn new(
        num_layers: usize,
        num_q_heads: usize,
        num_kv_heads: usize,
        head_dim: usize,
    ) -> Self {
        // SECURITY: Saturating multiplication prevents integer overflow on untrusted header values (CWE-190).
        let kv_bytes_per_token = 2usize
            .saturating_mul(num_layers)
            .saturating_mul(num_kv_heads)
            .saturating_mul(head_dim)
            .saturating_mul(2);
        Self {
            num_layers,
            num_q_heads,
            num_kv_heads,
            head_dim,
            kv_bytes_per_token,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attention_topology_kv_bytes_computation() {
        let topo = AttentionTopology::new(32, 32, 8, 128);
        assert_eq!(topo.kv_bytes_per_token, 2 * 32 * 8 * 128 * 2);
    }
}
