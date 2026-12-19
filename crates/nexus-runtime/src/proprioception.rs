// =============================================================================
// File: crates/nexus-runtime/src/proprioception.rs
// Purpose: Live hardware-telemetry proprioception vector p_hw (fourth mode CAP-407, Domain XI
//          topic 4, 2026-12-08). Six live readings of the host
//            [free_ram_ratio, vram_pressure, nvme_fault_latency_ms, gpu_queue_depth,
//             battery_watts, target_tok_s_error]
//          are normalised to pressures, mapped to a fixed 64-D embedding, and injected every token
//          into (a) the lookahead router query (`HorizonRouter`, CAP-004 centroids are 64-D) and
//          (b) the `H_halt` early-exit / ponder controller (CAP-335/336): under pressure the router
//          prefetches a shorter horizon and fewer cells, and decoding exits earlier and ponders less.
//
// Inputs:  `power_budget::Headroom` (live RAM / thermal / battery readings, read-only) plus caller
//          supplied numbers (VRAM, NVMe latency, GPU queue, watts, tok/s error). All untrusted as
//          numbers: validated and clamped.
// Outputs: `ProprioVector`, `ProprioState` (vector + embedding + modulation), modulated router
//          predictions and decode traces.
// Security controls:
//   - CWE-20 / CWE-682: every field must be finite and in its documented range; NaN, inf or
//     out-of-range values are refused, so a broken sensor cannot steer decoding.
//   - CWE-400: the modulation only ever REDUCES work (shorter horizon, fewer cells, earlier exit,
//     fewer ponder steps); it can never raise work above the base configuration.
//   - GPU safety rule (2026-12-01): this module never probes a GPU. `vram_pressure` and
//     `gpu_queue_depth` default to 0 unless the caller passes readings it already has.
// Honest limits: the 64-D embedding is a fixed deterministic random-feature map (no trained
//   proprioception head ships yet); the router injection gain defaults to 0 so a model without a
//   head that was trained against it keeps its routing. The policy modulation is always active.
// Dependencies: std, serde (already used); `power_budget`, `fourth_mode_core::HorizonRouter`,
//   `fourth_mode_decode_controls` (in-crate).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_core::{HorizonRouter, PrefetchEntry};
use crate::fourth_mode_decode_controls::{
    ponder_decode_step, PonderConfig, PonderStack, TokenTrace,
};
use crate::power_budget::Headroom;

/// Dimension of the proprioception embedding (matches the 64-D router centroids).
pub const EMBED_DIM: usize = 64;
/// Number of raw readings.
pub const N_READINGS: usize = 6;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("proprioception: {m}"))
}

/// The six live readings (`p_hw`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProprioVector {
    /// Free RAM / total RAM, 0..=1.
    pub free_ram_ratio: f32,
    /// Used VRAM / total VRAM, 0..=1 (0 when not read: GPU rule).
    pub vram_pressure: f32,
    /// Recent page-fault service latency of the model file, ms, 0..=10_000.
    pub nvme_fault_latency_ms: f32,
    /// GPU submissions waiting, 0..=4096 (0 when not read).
    pub gpu_queue_depth: f32,
    /// Battery discharge power, W, 0..=1000 (0 on mains).
    pub battery_watts: f32,
    /// (target tok/s - measured tok/s) / target, -10..=10; positive = slower than target.
    pub target_tok_s_error: f32,
}

impl ProprioVector {
    /// An unloaded machine: everything free, nothing queued, on target.
    pub fn idle() -> Self {
        Self {
            free_ram_ratio: 1.0,
            vram_pressure: 0.0,
            nvme_fault_latency_ms: 0.0,
            gpu_queue_depth: 0.0,
            battery_watts: 0.0,
            target_tok_s_error: 0.0,
        }
    }

    /// Validates every field (finite and in range).
    ///
    /// Security: refuses NaN/inf/out-of-range readings (CWE-20, CWE-682) so a faulty sensor
    /// cannot drive the router or the halting head.
    pub fn validate(&self) -> Result<()> {
        let checks: [(&str, f32, f32, f32); N_READINGS] = [
            ("free_ram_ratio", self.free_ram_ratio, 0.0, 1.0),
            ("vram_pressure", self.vram_pressure, 0.0, 1.0),
            (
                "nvme_fault_latency_ms",
                self.nvme_fault_latency_ms,
                0.0,
                10_000.0,
            ),
            ("gpu_queue_depth", self.gpu_queue_depth, 0.0, 4096.0),
            ("battery_watts", self.battery_watts, 0.0, 1000.0),
            ("target_tok_s_error", self.target_tok_s_error, -10.0, 10.0),
        ];
        for (name, v, lo, hi) in checks {
            // SECURITY: `!(lo..=hi).contains(&v)` is also true for NaN (CWE-682).
            if !v.is_finite() || !(lo..=hi).contains(&v) {
                return Err(bad(&format!("{name} must be finite and in {lo}..={hi}")));
            }
        }
        Ok(())
    }

    /// Builds the vector from a live `Headroom` reading plus caller-supplied numbers.
    /// RAM unknown counts as free (1.0); a discharging battery with no wattage reading
    /// counts as 15 W (typical laptop draw) so battery use still registers as pressure.
    pub fn from_headroom(
        h: &Headroom,
        vram_pressure: f32,
        nvme_fault_latency_ms: f32,
        gpu_queue_depth: f32,
        battery_watts: Option<f32>,
        target_tok_s_error: f32,
    ) -> Result<Self> {
        let free = match (h.ram_available_mb, h.ram_total_mb) {
            (Some(a), Some(t)) if t > 0 => (a as f64 / t as f64).clamp(0.0, 1.0) as f32,
            _ => 1.0,
        };
        let watts = match (battery_watts, h.on_battery) {
            (Some(w), _) => w,
            (None, Some(true)) => 15.0,
            _ => 0.0,
        };
        let v = Self {
            free_ram_ratio: free,
            vram_pressure,
            nvme_fault_latency_ms,
            gpu_queue_depth,
            battery_watts: watts,
            target_tok_s_error,
        };
        v.validate()?;
        Ok(v)
    }

    /// Reads RAM / battery from the live machine (`power_budget::read_headroom`) with no GPU,
    /// NVMe or rate readings (zeros).
    pub fn live() -> Self {
        let h = crate::power_budget::read_headroom();
        Self::from_headroom(&h, 0.0, 0.0, 0.0, None, 0.0).unwrap_or_else(|_| Self::idle())
    }

    /// Each reading as a pressure in 0..=1 (0 = no pressure):
    /// 1 - free RAM, VRAM, latency / 50 ms, queue / 64, watts / 60 W, positive rate error.
    pub fn pressures(&self) -> [f32; N_READINGS] {
        [
            1.0 - self.free_ram_ratio,
            self.vram_pressure,
            (self.nvme_fault_latency_ms / 50.0).min(1.0),
            (self.gpu_queue_depth / 64.0).min(1.0),
            (self.battery_watts / 60.0).min(1.0),
            self.target_tok_s_error.clamp(0.0, 1.0),
        ]
    }

    /// Overall pressure: the largest single pressure (one exhausted resource is enough to slow
    /// down), 0..=1.
    pub fn pressure(&self) -> f32 {
        self.pressures().into_iter().fold(0.0, f32::max)
    }

    /// Fixed 64-D embedding: `tanh(W p + b)` with W (64 x 6) and b drawn once from a fixed
    /// splitmix64 stream (deterministic across machines and runs).
    pub fn embed(&self) -> [f32; EMBED_DIM] {
        let p = self.pressures();
        let mut seed = 0x5052_4F50_5249_4F31u64; // "PROPRIO1"
        let mut next = || {
            // splitmix64: deterministic, not used for any secret.
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            ((z >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) as f32
        };
        let mut out = [0f32; EMBED_DIM];
        for o in out.iter_mut() {
            let mut acc = next() * 0.1; // bias
            for x in p {
                acc += next() * x;
            }
            *o = acc.tanh();
        }
        out
    }
}

/// How the controller is changed for this token.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Modulation {
    /// Overall pressure 0..=1.
    pub pressure: f32,
    /// Lookahead horizon after modulation (1..=base).
    pub horizon_k: usize,
    /// Cells prefetched per layer after modulation (1..=base).
    pub top_n: usize,
    /// Early-exit threshold after modulation (<= base; lower = exits earlier).
    pub tau_exit: f32,
    /// Ponder steps after modulation (<= base).
    pub p_max: usize,
}

/// Policy: work shrinks linearly with pressure, never grows.
/// horizon and top_n scale by (1 - 0.75 p) (at least 1); tau_exit drops by up to 0.3 (not below
/// 0.5); p_max scales by (1 - p). Policy constants, not measured optima.
pub fn modulate(
    p: &ProprioVector,
    base_k: usize,
    base_top_n: usize,
    base: &PonderConfig,
) -> Result<Modulation> {
    p.validate()?;
    let pr = p.pressure();
    let shrink = |n: usize, f: f32| (((n as f32) * f).floor() as usize).clamp(1, n.max(1));
    let tau = (base.tau_exit - 0.3 * pr).max(0.5).min(base.tau_exit);
    Ok(Modulation {
        pressure: pr,
        horizon_k: shrink(base_k, 1.0 - 0.75 * pr),
        top_n: shrink(base_top_n, 1.0 - 0.75 * pr),
        tau_exit: tau,
        p_max: ((base.p_max as f32) * (1.0 - pr)).floor() as usize,
    })
}

/// Serializable topic state: the reading, its embedding and the modulation it produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProprioState {
    pub vector: ProprioVector,
    pub embedding: Vec<f32>,
    pub modulation: Modulation,
}

impl ProprioState {
    /// Builds the state from a vector and base controller settings.
    pub fn new(
        vector: ProprioVector,
        base_k: usize,
        base_top_n: usize,
        base: &PonderConfig,
    ) -> Result<Self> {
        let modulation = modulate(&vector, base_k, base_top_n, base)?;
        // Telemetry quality: each sample is published as `proprioception.sample` (value = overall
        // pressure 0..=1). SECURITY: numbers only, no host names or paths (CWE-200).
        crate::telemetry_bus::publish(
            "proprioception.sample",
            "p_hw",
            crate::telemetry_bus::TelemetryKind::Progress,
            modulation.pressure as f64,
            Some(1.0),
            true,
        );
        Ok(Self {
            vector,
            embedding: vector.embed().to_vec(),
            modulation,
        })
    }

    /// The state is consistent: vector valid, embedding is exactly `embed(vector)`, modulation is
    /// exactly what the policy gives (for the stored base values implied by the modulation).
    pub fn check(&self, base_k: usize, base_top_n: usize, base: &PonderConfig) -> Result<()> {
        self.vector.validate()?;
        if self.embedding.len() != EMBED_DIM
            || self
                .embedding
                .iter()
                .zip(self.vector.embed())
                .any(|(a, b)| *a != b)
        {
            return Err(bad("embedding does not match the vector"));
        }
        if modulate(&self.vector, base_k, base_top_n, base)? != self.modulation {
            return Err(bad("modulation does not match the policy"));
        }
        Ok(())
    }
}

/// Router prediction with `p_hw` injected: the horizon and top_n come from the modulation, and
/// when the router is 64-D the embedding is added to the query with `gain` (0 keeps the model's
/// own routing; a router trained with a proprioception head uses its trained gain).
pub fn predict_with_proprio(
    router: &HorizonRouter,
    hidden: &[f32],
    layer: usize,
    base_k: usize,
    base_top_n: usize,
    p: &ProprioVector,
    gain: f32,
) -> Result<(Vec<PrefetchEntry>, Modulation)> {
    if !gain.is_finite() || !(0.0..=4.0).contains(&gain) {
        return Err(bad("gain must be finite and in 0..=4"));
    }
    let m = modulate(p, base_k, base_top_n, &PonderConfig::default())?;
    let q: Vec<f32> = if router.dim == EMBED_DIM && gain > 0.0 {
        let e = p.embed();
        hidden
            .iter()
            .zip(e.iter())
            .map(|(h, x)| h + gain * x)
            .collect()
    } else {
        hidden.to_vec()
    };
    Ok((router.predict(&q, layer, m.horizon_k, m.top_n)?, m))
}

/// Decodes `n_tokens` tokens, reading `p_hw` from `source` before EVERY token and running the
/// `H_halt` controller with the modulated threshold and ponder budget.
/// Returns each token's trace with the modulation used for it.
pub fn decode_with_proprio<S: PonderStack>(
    stack: &S,
    base: &PonderConfig,
    source: &mut dyn FnMut(usize) -> ProprioVector,
    h: &mut [f32],
    n_tokens: usize,
) -> Result<Vec<(TokenTrace, Modulation)>> {
    if n_tokens == 0 || n_tokens > 65_536 {
        return Err(bad("n_tokens must be 1..=65536"));
    }
    let mut out = Vec::with_capacity(n_tokens);
    for t in 0..n_tokens {
        let p = source(t);
        let m = modulate(&p, 1, 1, base)?;
        let cfg = PonderConfig {
            tau_exit: m.tau_exit,
            p_max: m.p_max,
            ..*base
        };
        out.push((ponder_decode_step(stack, &cfg, h)?, m));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_has_no_pressure_and_bad_values_are_refused() {
        let i = ProprioVector::idle();
        assert_eq!(i.pressure(), 0.0);
        let m = modulate(&i, 8, 4, &PonderConfig::default()).unwrap();
        assert_eq!((m.horizon_k, m.top_n, m.p_max), (8, 4, 4));
        assert_eq!(m.tau_exit, 0.9);
        let mut b = i;
        b.free_ram_ratio = f32::NAN;
        assert!(b.validate().is_err());
        b.free_ram_ratio = 1.5;
        assert!(b.validate().is_err());
    }

    #[test]
    fn embedding_is_deterministic_and_bounded() {
        let v = ProprioVector {
            free_ram_ratio: 0.2,
            ..ProprioVector::idle()
        };
        assert_eq!(v.embed(), v.embed());
        assert!(v.embed().iter().all(|x| x.abs() <= 1.0));
        assert_ne!(v.embed(), ProprioVector::idle().embed());
    }
}
