// =============================================================================
// Security references in this file: NIST SP 800-53 SI, NIST SC-24, CWE-754, CWE-1281, NIST AU-2, CWE-20, NIST SI-6, NIST SI-7 (cited in the comments below).
//
// File: crates/nexus-ternary-kernels/src/mount_probe.rs
// Purpose: CAP-436 (fourth mode, Domain XI) - a self-benchmarking known-answer micro-probe that
//          runs on every model mount. It pushes fixed test vectors through the kernels the
//          process will really use (AVX2 / NEON / the RTM-5 fast kernels, or a GPU Q8 tensor
//          when one was enabled) and compares every output bit with an answer computed
//          independently in integer arithmetic. If a SIMD kernel disagrees, the whole process
//          is switched to the verified scalar kernels (`simd_trusted() == false`) instead of
//          serving silently corrupted numbers; if even the scalar kernels disagree, the mount
//          fails closed.
//
//          Why the answers are exact: every probe input is a small integer (activations in
//          [-127, 127], Q8 quants in [-127, 127], F16 weights in [-8, 8]) and every scale is a
//          power of two, so every partial sum stays below 2^24 and is exactly representable in
//          f32. Any summation order (SIMD lanes, FMA, reassociation, int8 activations with
//          amax = 127) must therefore give the same bits; a difference means a broken kernel,
//          CPU, compiler or driver, never rounding.
//
//          "Cryptographic" test vector: the probe inputs come from a fixed SplitMix64 stream and
//          the SHA-256 of the expected outputs is pinned in `REFERENCE_SHA256`. The probe checks
//          that pin before trusting its own reference, so a corrupted build of this file cannot
//          quietly approve a wrong kernel.
// Inputs:  none from users; the probe vectors are generated in-process.
// Outputs: `MountProbeReport` (verdict, kernel path before/after, mismatching kernels,
//          elapsed microseconds); a process-wide trust flag read by every SIMD dispatch site.
// Trust boundaries: the CPU / GPU driver is the thing under test. Nothing here reads files.
// Security controls:
//   - NIST SP 800-53 SI-6 (security and privacy function verification) and SI-7 (software
//     integrity): known-answer self-test at mount, like the FIPS 140-3 power-on self-tests.
//   - Fail closed (NIST SC-24, CWE-754): a SIMD mismatch disables SIMD for the process; a scalar
//     mismatch refuses the mount. Trust is never re-enabled automatically.
//   - CWE-1281-style protection against silent wrong results from faulty hardware.
//   - NIST AU-2/AU-3: a fallback prints one dated, fixed-format warning naming the kernels.
//   - GPU rule (docs/security/gpu-safety-rules.md): this file never creates a GPU device. The GPU
//     check (`check_q8_known_answer`) only judges the output of a closure; the runtime calls it
//     with an adapter the operator already enabled for GPU offload.
// Dependencies: `sha2` (RustCrypto, workspace pin 0.10) for the pinned digest; std only otherwise.
// =============================================================================

use crate::TernaryError;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Process-wide trust in the SIMD kernels. Starts `true`; a failed probe sets it to `false` for
/// the rest of the process. Every SIMD dispatch site reads it (one relaxed load per call).
static SIMD_TRUSTED: AtomicBool = AtomicBool::new(true);

/// SHA-256 over the expected outputs (f32 little-endian, kernels in probe order). Changing the
/// probe vectors requires updating this pin on purpose (see `reference_digest_is_pinned`).
pub const REFERENCE_SHA256: &str =
    "77f08921501fe573e8390f864050bce0d980b8c93e49b6b8cba07a4c2c8c9700";

/// Fixed seed of the probe vector stream ("NXKAT1" in ASCII).
const SEED: u64 = 0x4E58_4B41_5431;

/// Probe shapes: odd column counts and tails exercise the scalar tails of the SIMD loops.
const DOT_LEN: usize = 67;
const TERN_ROWS: usize = 8;
const TERN_COLS: usize = 70;
const TERN_GROUP: usize = 16;
const Q8_ROWS: usize = 8;
const Q8_COLS: usize = 64;
const F16_ROWS: usize = 8;
const F16_COLS: usize = 67;

/// True while the SIMD kernels are trusted by this process.
pub fn simd_trusted() -> bool {
    SIMD_TRUSTED.load(Ordering::Relaxed)
}

/// True when the AVX2 kernels may run: the CPU has AVX2 and no probe has distrusted SIMD.
#[inline]
pub fn avx2_trusted() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        simd_trusted() && std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Name of the kernel path the dispatchers will take now ("avx2", "neon" or "scalar").
pub fn active_path() -> &'static str {
    if simd_trusted() {
        crate::simd::active_simd_name()
    } else {
        "scalar"
    }
}

/// Test-only reset of the trust flag. Hidden from docs; production code never re-trusts SIMD
/// after a failed probe (an operator restarts the process after fixing the machine).
#[doc(hidden)]
pub fn reset_trust_for_tests() {
    SIMD_TRUSTED.store(true, Ordering::Relaxed);
}

/// The four kernel entry points the probe exercises. Function pointers so tests can inject a
/// faulty kernel and see the fallback happen.
#[derive(Clone, Copy)]
pub struct KernelSet {
    /// FP32 dot product (attention scores).
    pub dot: fn(&[f32], &[f32]) -> f32,
    /// Grouped 1.58-bit ternary matvec.
    pub ternary:
        fn(usize, usize, usize, &[f32], &[u8], &[f32], &mut [f32]) -> Result<(), TernaryError>,
    /// Q8_0 matvec.
    pub q8: fn(usize, usize, &[u8], &[f32], &mut [f32]) -> Result<(), TernaryError>,
    /// F16 matvec.
    pub f16: fn(usize, usize, &[u8], &[f32], &mut [f32]) -> Result<(), TernaryError>,
}

impl KernelSet {
    /// The entry points model execution really uses (dispatchers incl. the RTM-5 fast kernels).
    pub fn active() -> Self {
        Self {
            dot: crate::simd::dot_f32_dispatch,
            ternary: crate::simd::matmul_grouped_ternary_dispatch,
            q8: crate::ops::matvec_q8_0,
            f16: crate::ops::matvec_f16,
        }
    }

    /// The exact scalar kernels (the fallback).
    pub fn scalar() -> Self {
        Self {
            dot: crate::simd::dot_f32_scalar,
            ternary: crate::simd::matmul_grouped_ternary_scalar,
            q8: crate::simd::matvec_q8_0_scalar,
            f16: crate::simd::matvec_f16_scalar,
        }
    }
}

/// Outcome of one mount probe.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVerdict {
    /// The active kernels returned every expected bit.
    Passed,
    /// The SIMD kernels disagreed; the process now uses the verified scalar kernels.
    FellBackToScalar,
    /// Even the scalar kernels (or the pinned reference) disagreed: the mount must be refused.
    Failed,
}

/// What a mount probe saw. Serialised into model status and test evidence.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MountProbeReport {
    /// Verdict (see [`ProbeVerdict`]).
    pub verdict: ProbeVerdict,
    /// Kernel path before the probe ("avx2", "neon", "scalar").
    pub path_before: &'static str,
    /// Kernel path after the probe.
    pub path_after: &'static str,
    /// Names of kernels whose output differed (e.g. "q8_0", "ternary").
    pub mismatches: Vec<String>,
    /// Wall time of the whole probe, microseconds (the self-benchmark; budget 1 ms in release).
    pub elapsed_us: u64,
    /// Pinned digest of the expected outputs.
    pub reference_sha256: &'static str,
}

impl MountProbeReport {
    /// True when the model may be mounted.
    pub fn mount_allowed(&self) -> bool {
        self.verdict != ProbeVerdict::Failed
    }
}

/// The generated probe inputs plus independently computed integer answers.
struct Vectors {
    dot_a: Vec<f32>,
    dot_b: Vec<f32>,
    tern_scales: Vec<f32>,
    tern_packed: Vec<u8>,
    tern_x: Vec<f32>,
    q8_data: Vec<u8>,
    q8_x: Vec<f32>,
    f16_data: Vec<u8>,
    f16_x: Vec<f32>,
    expected: Expected,
}

struct Expected {
    dot: f32,
    tern: Vec<f32>,
    q8: Vec<f32>,
    f16: Vec<f32>,
}

/// SplitMix64: tiny, fixed, well-known stream; only reproducibility matters here (not secrecy).
struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Integer in [-m, m].
    fn int(&mut self, m: i64) -> i64 {
        (self.next() % (2 * m as u64 + 1)) as i64 - m
    }
}

/// Activations in [-127, 127] with the first value of every 32-block forced to 127, so the
/// opt-in int8 kernel quantises with scale exactly 1.0 (exact, see the file header).
fn activations(rng: &mut SplitMix, n: usize) -> Vec<i64> {
    (0..n)
        .map(|i| if i % 32 == 0 { 127 } else { rng.int(127) })
        .collect()
}

fn build_vectors() -> Vectors {
    let mut rng = SplitMix(SEED);

    // Dot product.
    let a: Vec<i64> = (0..DOT_LEN).map(|_| rng.int(127)).collect();
    let b: Vec<i64> = (0..DOT_LEN).map(|_| rng.int(127)).collect();
    let dot = a.iter().zip(&b).map(|(x, y)| x * y).sum::<i64>() as f32;

    // Grouped ternary: codes 0b00/0b01/0b10/0b11 (0b11 is reserved = 0, CWE-20 path covered).
    let groups = TERN_COLS.div_ceil(TERN_GROUP);
    let row_bytes = TERN_COLS.div_ceil(4);
    let scale_choices = [0.25f32, 0.5, 1.0, 2.0];
    let mut tern_scales = Vec::with_capacity(TERN_ROWS * groups);
    let mut tern_packed = vec![0u8; TERN_ROWS * row_bytes];
    let tx = activations(&mut rng, TERN_COLS);
    let mut tern = Vec::with_capacity(TERN_ROWS);
    for r in 0..TERN_ROWS {
        let mut row_acc = 0.0f64;
        let mut codes = Vec::with_capacity(TERN_COLS);
        for c in 0..TERN_COLS {
            let code = (rng.next() % 4) as u8;
            tern_packed[r * row_bytes + c / 4] |= code << ((c % 4) * 2);
            codes.push(code);
        }
        for g in 0..groups {
            let s = scale_choices[(rng.next() % 4) as usize];
            tern_scales.push(s);
            let mut g_acc: i64 = 0;
            for c in g * TERN_GROUP..((g + 1) * TERN_GROUP).min(TERN_COLS) {
                match codes[c] {
                    0b01 => g_acc += tx[c],
                    0b10 => g_acc -= tx[c],
                    _ => {}
                }
            }
            row_acc += g_acc as f64 * f64::from(s);
        }
        tern.push(row_acc as f32);
    }

    // Q8_0: scale 0.5 (f16 0x3800), quants in [-127, 127].
    let blocks = Q8_COLS / 32;
    let qx = activations(&mut rng, Q8_COLS);
    let mut q8_data = Vec::with_capacity(Q8_ROWS * blocks * 34);
    let mut q8 = Vec::with_capacity(Q8_ROWS);
    for _ in 0..Q8_ROWS {
        let mut acc: i64 = 0;
        for b in 0..blocks {
            q8_data.extend_from_slice(&0x3800u16.to_le_bytes());
            for j in 0..32 {
                let q = rng.int(127);
                q8_data.push(q as i8 as u8);
                acc += q * qx[b * 32 + j];
            }
        }
        q8.push((acc as f64 * 0.5) as f32);
    }

    // F16: weights in [-8, 8] (exact in half precision).
    let fx = activations(&mut rng, F16_COLS);
    let mut f16_data = Vec::with_capacity(F16_ROWS * F16_COLS * 2);
    let mut f16 = Vec::with_capacity(F16_ROWS);
    for _ in 0..F16_ROWS {
        let mut acc: i64 = 0;
        for c in 0..F16_COLS {
            let w = rng.int(8);
            f16_data.extend_from_slice(&crate::ops::f32_to_f16(w as f32).to_le_bytes());
            acc += w * fx[c];
        }
        f16.push(acc as f32);
    }

    let f = |v: &[i64]| v.iter().map(|&i| i as f32).collect::<Vec<f32>>();
    Vectors {
        dot_a: f(&a),
        dot_b: f(&b),
        tern_scales,
        tern_packed,
        tern_x: f(&tx),
        q8_data,
        q8_x: f(&qx),
        f16_data,
        f16_x: f(&fx),
        expected: Expected { dot, tern, q8, f16 },
    }
}

/// SHA-256 (hex) of the expected outputs in probe order.
fn reference_digest(e: &Expected) -> String {
    let mut h = Sha256::new();
    h.update(e.dot.to_le_bytes());
    for v in e.tern.iter().chain(&e.q8).chain(&e.f16) {
        h.update(v.to_le_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Bit-exact comparison (`to_bits`), so -0.0 vs 0.0 or a NaN also count as mismatches.
fn same_bits(a: &[f32], b: &[f32]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.to_bits() == y.to_bits())
}

/// Runs the vectors through `set`; returns the names of mismatching (or erroring) kernels.
fn probe_set(v: &Vectors, set: &KernelSet) -> Vec<String> {
    let mut bad = Vec::new();
    if (set.dot)(&v.dot_a, &v.dot_b).to_bits() != v.expected.dot.to_bits() {
        bad.push("dot_f32".to_string());
    }
    let mut out = vec![0.0f32; TERN_ROWS];
    let ok = (set.ternary)(
        TERN_ROWS,
        TERN_COLS,
        TERN_GROUP,
        &v.tern_scales,
        &v.tern_packed,
        &v.tern_x,
        &mut out,
    );
    if ok.is_err() || !same_bits(&out, &v.expected.tern) {
        bad.push("ternary".to_string());
    }
    let mut out = vec![0.0f32; Q8_ROWS];
    let ok = (set.q8)(Q8_ROWS, Q8_COLS, &v.q8_data, &v.q8_x, &mut out);
    if ok.is_err() || !same_bits(&out, &v.expected.q8) {
        bad.push("q8_0".to_string());
    }
    let mut out = vec![0.0f32; F16_ROWS];
    let ok = (set.f16)(F16_ROWS, F16_COLS, &v.f16_data, &v.f16_x, &mut out);
    if ok.is_err() || !same_bits(&out, &v.expected.f16) {
        bad.push("f16".to_string());
    }
    bad
}

/// Runs the mount probe against the kernels the process really uses. Call on every model mount.
pub fn probe_on_mount() -> MountProbeReport {
    probe_with(&KernelSet::active())
}

/// Runs the mount probe against `active` (tests inject a faulty set here).
///
/// # Security
/// On a SIMD mismatch the process-wide trust flag is cleared before returning, so every later
/// dispatch takes the scalar kernels; the scalar kernels are then probed too and the verdict is
/// `Failed` if they disagree (fail closed, NIST SI-6 / SC-24).
pub fn probe_with(active: &KernelSet) -> MountProbeReport {
    probe_with_fallback(active, &KernelSet::scalar())
}

/// [`probe_with`] with an explicit fallback set (tests use it to reach the `Failed` verdict).
pub fn probe_with_fallback(active: &KernelSet, fallback: &KernelSet) -> MountProbeReport {
    let started = Instant::now();
    let path_before = active_path();
    let v = build_vectors();
    let finish = |verdict, mismatches, path_after| MountProbeReport {
        verdict,
        path_before,
        path_after,
        mismatches,
        elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        reference_sha256: REFERENCE_SHA256,
    };
    // SECURITY: the reference itself must match the pinned digest before it can judge kernels
    // (protects against a corrupted build of this file approving a wrong kernel, NIST SI-7).
    if reference_digest(&v.expected) != REFERENCE_SHA256 {
        return finish(
            ProbeVerdict::Failed,
            vec!["reference_digest".into()],
            active_path(),
        );
    }
    let bad = probe_set(&v, active);
    if bad.is_empty() {
        return finish(ProbeVerdict::Passed, bad, active_path());
    }
    // SECURITY: distrust SIMD for the whole process before anything else runs (fail closed).
    SIMD_TRUSTED.store(false, Ordering::Relaxed);
    // SECURITY (AU-3): one fixed-format line; kernel names come from this file, not from input.
    eprintln!(
        "[nexus-kernels] self-test before a model is mounted: kernels {:?} returned wrong known answers on path '{}'; this process now uses the verified scalar kernels",
        bad, path_before
    );
    let scalar_bad = probe_set(&v, fallback);
    if scalar_bad.is_empty() {
        finish(ProbeVerdict::FellBackToScalar, bad, active_path())
    } else {
        let mut all = bad;
        all.extend(scalar_bad.into_iter().map(|n| format!("scalar:{n}")));
        finish(ProbeVerdict::Failed, all, active_path())
    }
}

/// Shape and inputs of the GPU Q8 known-answer test: `(rows, cols, q8 bytes, activations)`.
pub fn q8_known_answer_inputs() -> (usize, usize, Vec<u8>, Vec<f32>) {
    let v = build_vectors();
    (Q8_ROWS, Q8_COLS, v.q8_data, v.q8_x)
}

/// Judges a GPU (or any other) Q8_0 kernel with the known-answer vectors.
///
/// `run(rows, cols, data, x)` must return the kernel's output. Returns `Err` with a short reason
/// when the kernel errors or any output bit differs; the caller must then keep that tensor on
/// the verified CPU kernels. This function itself never touches a GPU (GPU rule).
pub fn check_q8_known_answer<F>(run: F) -> Result<(), String>
where
    F: FnOnce(usize, usize, &[u8], &[f32]) -> Result<Vec<f32>, String>,
{
    let v = build_vectors();
    if reference_digest(&v.expected) != REFERENCE_SHA256 {
        return Err("known-answer reference does not match its pinned digest".into());
    }
    let got = run(Q8_ROWS, Q8_COLS, &v.q8_data, &v.q8_x)?;
    if same_bits(&got, &v.expected.q8) {
        Ok(())
    } else {
        Err("Q8_0 kernel returned wrong known answers".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pin must match the generator; update `REFERENCE_SHA256` only on purpose.
    #[test]
    fn reference_digest_is_pinned() {
        let v = build_vectors();
        assert_eq!(reference_digest(&v.expected), REFERENCE_SHA256);
    }

    /// The scalar kernels must reproduce the integer reference exactly.
    #[test]
    fn scalar_kernels_match_reference() {
        let v = build_vectors();
        assert!(probe_set(&v, &KernelSet::scalar()).is_empty());
    }
}
