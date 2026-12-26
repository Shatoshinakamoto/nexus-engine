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

/// MaleCNS connectome neuron metadata record (`neuPrint` / MaleCNS CC-BY dataset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaleCNSNeuronRecord {
    pub body_id: u64,
    pub cell_type: String,
    pub neuropil: String,
    pub pre_synapses: u32,
    pub post_synapses: u32,
    pub attribution: String,
}

/// Imports a bounded MaleCNS circuit subset, enforcing CC-BY attribution metadata and graph caps.
pub fn import_malecns_subgraph(
    neurons: &[MaleCNSNeuronRecord],
    edges: Vec<SynapseEdge>,
    decay: f32,
    threshold: f32,
) -> Result<ConnectomeSubgraph, String> {
    if neurons.is_empty() || neurons.len() > MAX_CONNECTOME_NEURONS {
        return Err(format!(
            "MaleCNS subgraph neuron count must be 1..={MAX_CONNECTOME_NEURONS}"
        ));
    }
    for n in neurons {
        if n.cell_type.trim().is_empty() {
            return Err(format!("neuron {} missing cell_type", n.body_id));
        }
        if n.attribution.trim().is_empty() {
            return Err(format!(
                "neuron {} missing CC-BY MaleCNS attribution notice",
                n.body_id
            ));
        }
    }
    ConnectomeSubgraph::new(neurons.len(), edges, decay, threshold)
}

/// Sparse connectome / large-graph benchmark output (U23).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseGraphBenchmarkResult {
    pub neuron_count: usize,
    pub synapse_count: usize,
    pub ticks: usize,
    pub total_spikes: u64,
    pub synapse_evaluations: u64,
    pub elapsed_us: u64,
}

/// Benchmarks sparse connectome state updates as a reproducible sparse-graph stress kernel.
pub fn benchmark_sparse_connectome_graph(
    net: &mut ConnectomeSubgraph,
    external_input: &[f32],
    ticks: usize,
) -> Result<SparseGraphBenchmarkResult, String> {
    let start = std::time::Instant::now();
    let neuron_count = net.potentials.len();
    let synapse_count = net.edges.len();
    let spikes = net.simulate(external_input, ticks)?;
    let elapsed_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let total_spikes: u64 = spikes.iter().map(|&s| u64::from(s)).sum();
    Ok(SparseGraphBenchmarkResult {
        neuron_count,
        synapse_count,
        ticks,
        total_spikes,
        synapse_evaluations: (synapse_count as u64).saturating_mul(ticks as u64),
        elapsed_us,
    })
}

/// Proposed action emitted by a JEPA world model or adaptive connectome agent (`EnvironmentAdapter`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentActionProposal {
    pub action_id: String,
    pub confidence: f32,
    pub proposed_delta: f32,
    pub trusted_policy_authority: bool,
}

/// Result of passing an untrusted model/connectome proposal through the deterministic safety envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundedEnvironmentDecision {
    pub accepted: bool,
    pub action_id: String,
    pub clamped_delta: f32,
    pub reason: String,
}

/// Deterministic Rust safety envelope preventing JEPA/connectome outputs from acting as trusted policy.
#[derive(Debug, Clone, PartialEq)]
pub struct DeterministicSafetyEnvelope {
    pub allowed_actions: Vec<String>,
    pub max_abs_delta: f32,
    pub min_confidence: f32,
}

impl DeterministicSafetyEnvelope {
    pub fn evaluate(&self, proposal: &EnvironmentActionProposal) -> BoundedEnvironmentDecision {
        if proposal.trusted_policy_authority {
            return BoundedEnvironmentDecision {
                accepted: false,
                action_id: proposal.action_id.clone(),
                clamped_delta: 0.0,
                reason: "world-model/connectome predictions cannot hold trusted policy authority"
                    .into(),
            };
        }
        if !self
            .allowed_actions
            .iter()
            .any(|a| a == &proposal.action_id)
        {
            return BoundedEnvironmentDecision {
                accepted: false,
                action_id: proposal.action_id.clone(),
                clamped_delta: 0.0,
                reason: "action_id outside deterministic sandbox allowlist".into(),
            };
        }
        if !proposal.confidence.is_finite()
            || !proposal.proposed_delta.is_finite()
            || proposal.confidence < self.min_confidence
        {
            return BoundedEnvironmentDecision {
                accepted: false,
                action_id: proposal.action_id.clone(),
                clamped_delta: 0.0,
                reason: "proposal confidence or delta invalid / below threshold".into(),
            };
        }
        let cap = self.max_abs_delta.abs();
        let clamped = proposal.proposed_delta.clamp(-cap, cap);
        BoundedEnvironmentDecision {
            accepted: true,
            action_id: proposal.action_id.clone(),
            clamped_delta: clamped,
            reason: "accepted within deterministic safety envelope".into(),
        }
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

    #[test]
    fn u23_u24_malecns_import_sparse_bench_and_safety_envelope() {
        let missing_attr = vec![MaleCNSNeuronRecord {
            body_id: 1001,
            cell_type: "DNp01".into(),
            neuropil: "GNG".into(),
            pre_synapses: 12,
            post_synapses: 8,
            attribution: String::new(),
        }];
        assert!(import_malecns_subgraph(&missing_attr, vec![], 0.5, 1.0).is_err());

        let valid = vec![
            MaleCNSNeuronRecord {
                body_id: 1001,
                cell_type: "DNp01".into(),
                neuropil: "GNG".into(),
                pre_synapses: 12,
                post_synapses: 8,
                attribution: "MaleCNS (HHMI Janelia / Google Research, CC-BY-4.0)".into(),
            },
            MaleCNSNeuronRecord {
                body_id: 1002,
                cell_type: "DNa02".into(),
                neuropil: "LAL".into(),
                pre_synapses: 9,
                post_synapses: 14,
                attribution: "MaleCNS (HHMI Janelia / Google Research, CC-BY-4.0)".into(),
            },
        ];
        let mut net = import_malecns_subgraph(
            &valid,
            vec![SynapseEdge {
                pre: 0,
                post: 1,
                weight: 1.4,
            }],
            0.5,
            1.0,
        )
        .expect("malecns import");
        let bench = benchmark_sparse_connectome_graph(&mut net, &[1.5, 0.0], 10).expect("bench");
        assert_eq!(bench.neuron_count, 2);
        assert_eq!(bench.synapse_evaluations, 10);
        assert!(bench.total_spikes >= 1);

        let envelope = DeterministicSafetyEnvelope {
            allowed_actions: vec!["step_forward".into(), "turn_left".into()],
            max_abs_delta: 0.25,
            min_confidence: 0.6,
        };
        let clamped = envelope.evaluate(&EnvironmentActionProposal {
            action_id: "step_forward".into(),
            confidence: 0.9,
            proposed_delta: 4.5,
            trusted_policy_authority: false,
        });
        assert!(clamped.accepted);
        assert!((clamped.clamped_delta - 0.25).abs() < 1e-6);

        let blocked = envelope.evaluate(&EnvironmentActionProposal {
            action_id: "exec_shell".into(),
            confidence: 0.99,
            proposed_delta: 0.1,
            trusted_policy_authority: false,
        });
        assert!(!blocked.accepted);
    }
}
