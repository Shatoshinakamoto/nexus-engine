// =============================================================================
// File: crates/nexus-runtime/src/classical_quantum_math.rs
// Purpose: Unified Master Bundle mathematical, scientific, and classical
//          quantum-inspired runtime primitives for NEXUS Engine:
//            - `fibonacci_slice_schedule`: Fibonacci progressive slice sizing
//              under a RAM/layer budget to prevent sudden OOM spikes.
//            - `gaussian_kernel_weights`: Gaussian distance weighting for
//              outlier-resistant routing and confidence smoothing.
//            - `strassen_matmul_f32`: Recursive Strassen block matrix multiply
//              (power-of-two matrices, falling back to dense GEMM at leaf size).
//            - `interference_route_scores`: Classical quantum-inspired Dirac
//              amplitude interference router (constructive amplification of
//              coherent evidence, destructive cancellation of contradictions,
//              Born-rule |a|^2 normalization in O(N) classical time).
//            - `auto_select_execution_mode`: "Auto" execution mode selector
//              adapting to CPU/GPU/RAM/NVMe/HDD targets.
// Security Controls:
//   - CWE-20 / CWE-400: bounds matrix dimensions, slice counts, and clamps
//     non-finite floats cleanly without panicking.
// Dependencies: `serde`.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Generates a Fibonacci-scaled layer-slice schedule summing exactly to `total_layers`
/// while respecting `max_slice_layers` (prevents abrupt memory spikes on constrained hosts).
pub fn fibonacci_slice_schedule(total_layers: usize, max_slice_layers: usize) -> Vec<usize> {
    if total_layers == 0 {
        return Vec::new();
    }
    let cap = max_slice_layers.max(1);
    let mut out = Vec::new();
    let mut rem = total_layers;
    let (mut a, mut b) = (1usize, 1usize);
    while rem > 0 {
        let take = a.min(cap).min(rem);
        out.push(take);
        rem -= take;
        let next = a.saturating_add(b);
        a = b;
        b = next;
    }
    out
}

/// Computes normalized Gaussian kernel weights `exp(-0.5 * (d / sigma)^2)` over `distances`.
pub fn gaussian_kernel_weights(distances: &[f32], sigma: f32) -> Vec<f32> {
    if distances.is_empty() {
        return Vec::new();
    }
    let s = if sigma.is_finite() && sigma > 1e-6 {
        sigma
    } else {
        1.0
    };
    let mut raw: Vec<f32> = distances
        .iter()
        .map(|&d| {
            let x = if d.is_finite() { d / s } else { 10.0 };
            (-0.5 * x * x).exp()
        })
        .collect();
    let sum: f32 = raw.iter().sum();
    if sum > 0.0 {
        for w in &mut raw {
            *w /= sum;
        }
    }
    raw
}

/// Complex amplitude signal for one candidate route in classical quantum-inspired routing.
/// Positive phase (`0.0`) reinforces; opposite phase (`PI`) destructively interferes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RouteSignal {
    pub candidate_idx: usize,
    pub magnitude: f32,
    pub phase_rad: f32,
}

/// Combines multiple `RouteSignal`s per candidate via complex superposition and outputs
/// Born-rule normalized probabilities `|psi_i|^2 / sum_j |psi_j|^2` in O(signals) time.
pub fn interference_route_scores(num_candidates: usize, signals: &[RouteSignal]) -> Vec<f32> {
    if num_candidates == 0 {
        return Vec::new();
    }
    let mut re = vec![0.0f32; num_candidates];
    let mut im = vec![0.0f32; num_candidates];
    for s in signals {
        if s.candidate_idx >= num_candidates || !s.magnitude.is_finite() || !s.phase_rad.is_finite()
        {
            continue;
        }
        re[s.candidate_idx] += s.magnitude * s.phase_rad.cos();
        im[s.candidate_idx] += s.magnitude * s.phase_rad.sin();
    }
    let mut probs: Vec<f32> = re
        .iter()
        .zip(im.iter())
        .map(|(&r, &i)| r * r + i * i)
        .collect();
    let total: f32 = probs.iter().sum();
    if total > 0.0 {
        for p in &mut probs {
            *p /= total;
        }
    }
    probs
}

/// Standard dense square matrix multiplication `C = A * B` (`n x n`, row-major).
pub fn dense_matmul_f32(a: &[f32], b: &[f32], n: usize) -> Vec<f32> {
    let mut c = vec![0.0f32; n * n];
    for i in 0..n {
        for k in 0..n {
            let aik = a[i * n + k];
            for j in 0..n {
                c[i * n + j] += aik * b[k * n + j];
            }
        }
    }
    c
}

/// Strassen recursive block matrix multiplication for power-of-two `n x n` f32 matrices.
pub fn strassen_matmul_f32(a: &[f32], b: &[f32], n: usize) -> Result<Vec<f32>, String> {
    if n == 0 || !n.is_power_of_two() || a.len() != n * n || b.len() != n * n {
        return Err("strassen_matmul_f32 requires non-zero power-of-two square matrices".into());
    }
    if n <= 2 {
        return Ok(dense_matmul_f32(a, b, n));
    }
    let m = n / 2;
    let sub = |mat: &[f32], r0: usize, c0: usize| -> Vec<f32> {
        let mut out = vec![0.0f32; m * m];
        for i in 0..m {
            for j in 0..m {
                out[i * m + j] = mat[(r0 + i) * n + (c0 + j)];
            }
        }
        out
    };
    let add = |x: &[f32], y: &[f32]| -> Vec<f32> { x.iter().zip(y).map(|(u, v)| u + v).collect() };
    let diff = |x: &[f32], y: &[f32]| -> Vec<f32> { x.iter().zip(y).map(|(u, v)| u - v).collect() };

    let (a11, a12, a21, a22) = (sub(a, 0, 0), sub(a, 0, m), sub(a, m, 0), sub(a, m, m));
    let (b11, b12, b21, b22) = (sub(b, 0, 0), sub(b, 0, m), sub(b, m, 0), sub(b, m, m));

    let m1 = strassen_matmul_f32(&add(&a11, &a22), &add(&b11, &b22), m)?;
    let m2 = strassen_matmul_f32(&add(&a21, &a22), &b11, m)?;
    let m3 = strassen_matmul_f32(&a11, &diff(&b12, &b22), m)?;
    let m4 = strassen_matmul_f32(&a22, &diff(&b21, &b11), m)?;
    let m5 = strassen_matmul_f32(&add(&a11, &a12), &b22, m)?;
    let m6 = strassen_matmul_f32(&diff(&a21, &a11), &add(&b11, &b12), m)?;
    let m7 = strassen_matmul_f32(&diff(&a12, &a22), &add(&b21, &b22), m)?;

    let c11 = add(&diff(&add(&m1, &m4), &m5), &m7);
    let c12 = add(&m3, &m5);
    let c21 = add(&m2, &m4);
    let c22 = add(&diff(&add(&m1, &m3), &m2), &m6);

    let mut c = vec![0.0f32; n * n];
    for i in 0..m {
        for j in 0..m {
            c[i * n + j] = c11[i * m + j];
            c[i * n + (m + j)] = c12[i * m + j];
            c[(m + i) * n + j] = c21[i * m + j];
            c[(m + i) * n + (m + j)] = c22[i * m + j];
        }
    }
    Ok(c)
}

/// Hardware profile input for the Unified Bundle's `"Auto"` execution mode selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoHardwareProfile {
    pub model_bytes: u64,
    pub ram_available_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub storage_is_nvme: bool,
    pub is_ternary_or_mamba: bool,
}

/// Recommended `"Auto"` execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoExecutionMode {
    GpuResidentFull,
    RamPinnedTernaryMamba,
    DynamicSliceNvme,
    SequentialSliceHddSafe,
}

/// Selects the optimal `"Auto"` execution mode from hardware and model footprint.
pub fn auto_select_execution_mode(hw: AutoHardwareProfile) -> AutoExecutionMode {
    if hw.gpu_vram_bytes >= hw.model_bytes.saturating_mul(12) / 10 && hw.gpu_vram_bytes > 0 {
        AutoExecutionMode::GpuResidentFull
    } else if hw.ram_available_bytes >= hw.model_bytes.saturating_mul(11) / 10
        && hw.is_ternary_or_mamba
    {
        AutoExecutionMode::RamPinnedTernaryMamba
    } else if hw.storage_is_nvme {
        AutoExecutionMode::DynamicSliceNvme
    } else {
        AutoExecutionMode::SequentialSliceHddSafe
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f32::consts::PI;

    #[test]
    fn fibonacci_schedule_and_gaussian_weights_are_exact() {
        let sched = fibonacci_slice_schedule(16, 5);
        assert_eq!(sched.iter().sum::<usize>(), 16);
        assert!(sched.iter().all(|&s| s <= 5));
        assert_eq!(sched, vec![1, 1, 2, 3, 5, 4]);

        let w = gaussian_kernel_weights(&[0.0, 1.0, 3.0], 1.0);
        assert!((w.iter().sum::<f32>() - 1.0).abs() < 1e-5);
        assert!(w[0] > w[1] && w[1] > w[2]);
    }

    #[test]
    fn classical_quantum_interference_amplifies_coherent_and_cancels_contradiction() {
        let probs = interference_route_scores(
            2,
            &[
                // Candidate 0: two coherent positive-phase signals -> constructive (|2|^2 = 4)
                RouteSignal {
                    candidate_idx: 0,
                    magnitude: 1.0,
                    phase_rad: 0.0,
                },
                RouteSignal {
                    candidate_idx: 0,
                    magnitude: 1.0,
                    phase_rad: 0.0,
                },
                // Candidate 1: opposing phases -> destructive cancellation (|0|^2 = 0)
                RouteSignal {
                    candidate_idx: 1,
                    magnitude: 1.0,
                    phase_rad: 0.0,
                },
                RouteSignal {
                    candidate_idx: 1,
                    magnitude: 1.0,
                    phase_rad: PI,
                },
            ],
        );
        assert!(probs[0] > 0.999);
        assert!(probs[1] < 0.001);
    }

    #[test]
    fn strassen_matches_dense_matmul_exactly() {
        let n = 4;
        let a: Vec<f32> = (1..=16).map(|x| x as f32).collect();
        let b: Vec<f32> = (1..=16).rev().map(|x| x as f32).collect();
        let dense = dense_matmul_f32(&a, &b, n);
        let stras = strassen_matmul_f32(&a, &b, n).unwrap();
        for (x, y) in dense.iter().zip(stras.iter()) {
            assert!((x - y).abs() < 1e-4, "mismatch {x} vs {y}");
        }
    }

    #[test]
    fn auto_mode_adapts_to_gpu_ram_nvme_and_hdd() {
        assert_eq!(
            auto_select_execution_mode(AutoHardwareProfile {
                model_bytes: 5_000,
                ram_available_bytes: 16_000,
                gpu_vram_bytes: 8_000,
                storage_is_nvme: true,
                is_ternary_or_mamba: false
            }),
            AutoExecutionMode::GpuResidentFull
        );
        assert_eq!(
            auto_select_execution_mode(AutoHardwareProfile {
                model_bytes: 100_000,
                ram_available_bytes: 16_000,
                gpu_vram_bytes: 0,
                storage_is_nvme: false,
                is_ternary_or_mamba: false
            }),
            AutoExecutionMode::SequentialSliceHddSafe
        );
    }
}
