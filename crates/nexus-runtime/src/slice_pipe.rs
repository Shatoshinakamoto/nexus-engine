// =============================================================================
// File: crates/nexus-runtime/src/slice_pipe.rs
// Purpose: Compositional sub-model piping (fourth mode CAP-431, Domain XI, 2026-12-08).
//          A pipe spec such as `1b:parser -> 1b:cwe-auditor -> 1b:rust-fixer` names a chain of
//          slices. `Pipe::run` feeds the first stage, then passes each stage's output to the next
//          as a BINARY Latent Thought Packet (CAP-406, `application/x-nexus-latent-v1`): every hop
//          is encoded to wire bytes (f16 anchors + epistemic fields + provenance + SHA-256
//          trailer) and decoded + validated by the receiver, exactly as between two processes or
//          mesh nodes. No text is generated between stages. The interface is the API
//          (`Pipe::parse` + `Pipe::run`; the title allows CLI or API).
//
// Inputs:  pipe spec (untrusted text), stage implementations (registered by the caller), the
//          initial anchor vector.
// Outputs: `PipeTrace` (final anchors, per-hop byte counts, provenance chain).
// Security controls:
//   - CWE-20: spec grammar `<size>:<name>` with size in {0.5b,1b,2b,7b,14b,32b,70b,600b} and name
//     `[a-z0-9-]{1,48}`, at most 8 stages; unknown stages are refused before anything runs.
//   - CWE-345: every hop goes through `LatentPacket::encode/decode` (checksum + field validation);
//     a stage that emits non-finite or wrong-width anchors stops the pipe.
//   - CWE-400: anchors <= 4,096 values; each hop <= 64 KiB (latent bus limit).
// Dependencies: crate::latent_bus.
// =============================================================================

use std::collections::BTreeMap;

use crate::error::{Result, RuntimeError};
use crate::latent_bus::LatentPacket;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("slice pipe: {m}"))
}

const SIZES: &[&str] = &["0.5b", "1b", "2b", "7b", "14b", "32b", "70b", "600b"];
const MAX_STAGES: usize = 8;

/// One stage of the spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageRef {
    pub size: String,
    pub name: String,
}

impl StageRef {
    /// Slice id used on the wire (`1b.parser`).
    pub fn slice_id(&self) -> String {
        format!("{}.{}", self.size, self.name)
    }
}

/// A slice that maps an incoming packet to its output anchors.
pub trait SliceStage {
    fn run(&mut self, input: &LatentPacket) -> Result<Vec<f32>>;
}

/// A real linear slice: ternary weights (-1/0/+1) times the input, then tanh.
pub struct TernaryLinearStage {
    pub rows: usize,
    pub cols: usize,
    pub weights: Vec<i8>,
}

impl SliceStage for TernaryLinearStage {
    fn run(&mut self, input: &LatentPacket) -> Result<Vec<f32>> {
        let x = input.anchors_f32();
        if x.len() != self.cols || self.weights.len() != self.rows * self.cols {
            return Err(bad("stage input width does not match its weights"));
        }
        Ok((0..self.rows)
            .map(|r| {
                let mut acc = 0.0f32;
                for (w, v) in self.weights[r * self.cols..(r + 1) * self.cols]
                    .iter()
                    .zip(&x)
                {
                    match w {
                        1 => acc += v,
                        -1 => acc -= v,
                        _ => {}
                    }
                }
                (acc / (self.cols as f32).sqrt()).tanh()
            })
            .collect())
    }
}

/// Parsed pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pipe {
    pub stages: Vec<StageRef>,
}

/// Per-hop record.
#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    pub from: String,
    pub to: String,
    pub wire_bytes: usize,
}

/// Result of a run.
#[derive(Debug, Clone, PartialEq)]
pub struct PipeTrace {
    pub output: Vec<f32>,
    pub hops: Vec<Hop>,
    /// Provenance ids accumulated along the pipe (one per stage).
    pub provenance: Vec<String>,
}

impl Pipe {
    /// Parses `size:name -> size:name ...`.
    pub fn parse(spec: &str) -> Result<Self> {
        if spec.len() > 1024 {
            return Err(bad("spec longer than 1 KiB"));
        }
        let mut stages = Vec::new();
        for part in spec.split("->").map(str::trim) {
            let (size, name) = part
                .split_once(':')
                .ok_or_else(|| bad("stage must be <size>:<name>"))?;
            let size = size.trim().to_ascii_lowercase();
            let name = name.trim();
            if !SIZES.contains(&size.as_str()) {
                return Err(bad("unknown slice size"));
            }
            // SECURITY: allow-listed names only (CWE-20).
            if name.is_empty()
                || name.len() > 48
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(bad("stage name must be [a-z0-9-]{1,48}"));
            }
            stages.push(StageRef {
                size,
                name: name.to_string(),
            });
        }
        if stages.is_empty() || stages.len() > MAX_STAGES {
            return Err(bad("a pipe has 1..=8 stages"));
        }
        Ok(Self { stages })
    }

    /// Runs the pipe; `registry` maps `size.name` to the stage implementation.
    pub fn run(
        &self,
        registry: &mut BTreeMap<String, Box<dyn SliceStage>>,
        input: &[f32],
    ) -> Result<PipeTrace> {
        for s in &self.stages {
            if !registry.contains_key(&s.slice_id()) {
                return Err(bad(&format!("no slice registered as {}", s.slice_id())));
            }
        }
        let mut packet = LatentPacket::new("pipe.input", &self.stages[0].slice_id(), input);
        packet.validate()?;
        let mut hops = Vec::new();
        let mut provenance = Vec::new();
        for (i, s) in self.stages.iter().enumerate() {
            // Wire hop: encode -> bytes -> decode (validation + checksum on the receiving side).
            let bytes = packet.encode()?;
            let received = LatentPacket::decode(&bytes)?;
            hops.push(Hop {
                from: received.sender.clone(),
                to: received.recipient.clone(),
                wire_bytes: bytes.len(),
            });
            let stage = registry
                .get_mut(&s.slice_id())
                .ok_or_else(|| bad("stage vanished"))?;
            let out = stage.run(&received)?;
            if out.is_empty() || out.len() > 4096 || out.iter().any(|v| !v.is_finite()) {
                return Err(bad(&format!(
                    "stage {} produced invalid anchors",
                    s.slice_id()
                )));
            }
            provenance = received.provenance_ids.clone();
            provenance.push(format!("stage:{}", s.slice_id()));
            let next = self
                .stages
                .get(i + 1)
                .map(|n| n.slice_id())
                .unwrap_or_else(|| "pipe.output".to_string());
            packet = LatentPacket::new(&s.slice_id(), &next, &out);
            packet.provenance_ids = provenance.clone();
            crate::telemetry_bus::publish(
                "slice_pipe.hop",
                &crate::telemetry_bus::id_of(&s.slice_id()),
                crate::telemetry_bus::TelemetryKind::Progress,
                (i + 1) as f64,
                Some(self.stages.len() as f64),
                i + 1 == self.stages.len(),
            );
        }
        let bytes = packet.encode()?;
        let last = LatentPacket::decode(&bytes)?;
        hops.push(Hop {
            from: last.sender.clone(),
            to: last.recipient.clone(),
            wire_bytes: bytes.len(),
        });
        Ok(PipeTrace {
            output: last.anchors_f32(),
            hops,
            provenance,
        })
    }
}
