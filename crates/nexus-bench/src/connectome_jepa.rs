// =============================================================================
// File: crates/nexus-bench/src/connectome_jepa.rs
// Purpose: U23 (MaleCNS Connectome Lab bounded sparse circuit simulator) &
//          U24 (world-model-profile-v1 validator + V-JEPA 2/2.1 & CC-BY-NC
//          license provenance gate).
// Security references: NIST SP 800-53 AC-3 / SI-7 / SC-5, OWASP LLM06,
//                      CWE-20, CWE-400, CWE-345.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Hard resource caps for Connectome Lab subgraph simulation (CCR-5 / CWE-400).
pub const MAX_CONNECTOME_NEURONS: usize = 100_000;
pub const MAX_CONNECTOME_SYNAPSES: usize = 1_000_000;
pub const MAX_SIMULATION_TICKS: usize = 10_000;

/// Supported specialist world-model / connectome families (`world-model-profile-v1.schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorldModelFamily {
    ConnectomeLanguageModel,
    ConnectomeGraphEncoder,
    BrainGraphFoundationModel,
    IjepaEncoder,
    VjepaEncoder,
    JepaWorldModel,
    ActionConditionedWorldModel,
    HybridPredictiveModel,
}

/// Declarative, non-executable world model profile & provenance metadata (`world-model-profile-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldModelProfileV1 {
    pub schema_version: String,
    pub model_id: String,
    pub family: WorldModelFamily,
    pub parameter_count: u64,
    pub base_model_sha256: String,
    pub license_spdx: String,
    pub attribution_required: bool,
    pub commercial_distribution_allowed: bool,
    /// Must stay false: predictions are untrusted data and never grant execution authority.
    pub trusted_policy_authority: bool,
}

impl WorldModelProfileV1 {
    /// Validates digest format, license provenance gate, and untrusted-data boundary (U23, U24).
    pub fn validate(&self, for_commercial_bundle: bool) -> Result<(), String> {
        if self.schema_version != "world-model-profile-v1" {
            return Err("schema_version must be world-model-profile-v1".into());
        }
        if self.model_id.trim().is_empty() || self.parameter_count == 0 {
            return Err("model_id and positive parameter_count required".into());
        }
        if self.base_model_sha256.len() != 64
            || !self
                .base_model_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err("base_model_sha256 must be 64 hex chars".into());
        }
        if self.trusted_policy_authority {
            return Err(
                "world model / connectome predictions cannot act as trusted policy or actuator authority"
                    .into(),
            );
        }
        let lic = self.license_spdx.trim().to_ascii_uppercase();
        if lic.is_empty() || lic == "UNKNOWN" {
            return Err("license_spdx must be recorded explicitly before bundling".into());
        }
        if for_commercial_bundle && (lic.contains("-NC") || !self.commercial_distribution_allowed) {
            return Err(format!(
                "license {lic} prohibits commercial/public bundle redistribution"
            ));
        }
        if lic.starts_with("CC-BY") && !self.attribution_required {
            return Err(
                "CC-BY dataset/connectome artifacts require attribution_required=true".into(),
            );
        }
        Ok(())
    }
}

/// Directed synaptic edge inside a Connectome Lab subgraph.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SynapseEdge {
    pub pre: usize,
    pub post: usize,
    pub weight: f32,
}

/// Bounded sparse leaky-integrate-and-fire subgraph simulator (`ConnectomeLab`, U23).
#[derive(Debug, Clone)]
pub struct ConnectomeSubgraph {
    potentials: Vec<f32>,
    edges: Vec<SynapseEdge>,
    decay: f32,
    threshold: f32,
}

impl ConnectomeSubgraph {
    pub fn new(
        neuron_count: usize,
        edges: Vec<SynapseEdge>,
        decay: f32,
        threshold: f32,
    ) -> Result<Self, String> {
        if neuron_count == 0 || neuron_count > MAX_CONNECTOME_NEURONS {
            return Err(format!("neuron_count must be 1..={MAX_CONNECTOME_NEURONS}"));
        }
        if edges.len() > MAX_CONNECTOME_SYNAPSES {
            return Err(format!(
                "synapse count must be <= {MAX_CONNECTOME_SYNAPSES}"
            ));
        }
        for e in &edges {
            if e.pre >= neuron_count || e.post >= neuron_count || !e.weight.is_finite() {
                return Err("synapse index out of bounds or non-finite weight".into());
            }
        }
        Ok(Self {
            potentials: vec![0.0; neuron_count],
            edges,
            decay: decay.clamp(0.0, 1.0),
            threshold: threshold.max(0.01),
        })
    }

    /// Runs `ticks` bounded steps given external input currents and returns total spike counts per neuron.
    pub fn simulate(&mut self, external_input: &[f32], ticks: usize) -> Result<Vec<u32>, String> {
        if external_input.len() != self.potentials.len() {
            return Err("external_input length must match neuron_count".into());
        }
        if ticks == 0 || ticks > MAX_SIMULATION_TICKS {
            return Err(format!("ticks must be 1..={MAX_SIMULATION_TICKS}"));
        }
        let mut spikes = vec![0u32; self.potentials.len()];
        for _ in 0..ticks {
            let mut next_drive = vec![0.0f32; self.potentials.len()];
            let fired: Vec<bool> = self
                .potentials
                .iter()
                .map(|&p| p >= self.threshold)
                .collect();
            for (idx, &f) in fired.iter().enumerate() {
                if f {
                    spikes[idx] = spikes[idx].saturating_add(1);
                    self.potentials[idx] = 0.0;
                }
            }
            for e in &self.edges {
                if fired[e.pre] {
                    next_drive[e.post] += e.weight;
                }
            }
            for (i, p) in self.potentials.iter_mut().enumerate() {
                *p = (*p * self.decay) + external_input[i] + next_drive[i];
            }
        }
        Ok(spikes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u23_u24_world_model_license_gate_and_untrusted_boundary() {
        let nc_profile = WorldModelProfileV1 {
            schema_version: "world-model-profile-v1".into(),
            model_id: "ijepa-vith14".into(),
            family: WorldModelFamily::IjepaEncoder,
            parameter_count: 632_000_000,
            base_model_sha256: "a".repeat(64),
            license_spdx: "CC-BY-NC-4.0".into(),
            attribution_required: true,
            commercial_distribution_allowed: false,
            trusted_policy_authority: false,
        };
        nc_profile.validate(false).expect("local research allowed");
        assert!(nc_profile.validate(true).is_err());

        let malecns = WorldModelProfileV1 {
            schema_version: "world-model-profile-v1".into(),
            model_id: "malecns-subgraph-dn1".into(),
            family: WorldModelFamily::ConnectomeGraphEncoder,
            parameter_count: 166_000,
            base_model_sha256: "b".repeat(64),
            license_spdx: "CC-BY-4.0".into(),
            attribution_required: true,
            commercial_distribution_allowed: true,
            trusted_policy_authority: false,
        };
        malecns
            .validate(true)
            .expect("CC-BY with attribution valid");

        let unsafe_auth = WorldModelProfileV1 {
            trusted_policy_authority: true,
            ..malecns
        };
        assert!(unsafe_auth.validate(false).is_err());
    }

    #[test]
    fn u23_connectome_subgraph_simulates_and_enforces_caps() {
        let mut net = ConnectomeSubgraph::new(
            3,
            vec![
                SynapseEdge {
                    pre: 0,
                    post: 1,
                    weight: 1.5,
                },
                SynapseEdge {
                    pre: 1,
                    post: 2,
                    weight: 1.5,
                },
            ],
            0.5,
            1.0,
        )
        .expect("subgraph");
        let spikes = net.simulate(&[1.2, 0.0, 0.0], 5).expect("sim");
        assert!(spikes[0] >= 1 && spikes[1] >= 1);

        assert!(ConnectomeSubgraph::new(MAX_CONNECTOME_NEURONS + 1, vec![], 0.5, 1.0).is_err());
    }
}
