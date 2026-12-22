// =============================================================================
// File: crates/nexus-runtime/src/compute.rs
// Purpose: MDC-4 (roadmap MULTI-DEVICE-COMPUTE-PLAN.md) — one compute backend
//          interface for NEXUS. A backend provides validated Q8_0 / F32 /
//          Ternary2BitGrouped matvecs and GQA decode attention; each reports
//          its capabilities (dtypes, submission caps, matrix units) so a
//          placement planner (MDC-9) can compare them before a device is
//          chosen. CPU is the baseline and is always available; wgpu and the
//          CubeCL backends become available when the caller passes a
//          pre-built `nexus_gpu_backends` handle (this module itself has no
//          hard dependency on that crate so the default CPU-only runtime
//          compiles without it).
// Inputs: validated tensor bytes from a `nexus_ollama::NexusFile` entry or
//         caller-validated `Q8Matrix`-shaped buffers, and an input `x`.
// Outputs: `Vec<f32>` results identical to the CPU reference within the
//          documented f32 reordering tolerance (`max_rel_error` below).
// Trust boundaries: model bytes are untrusted (validated before upload by
//          the caller's `Q8Matrix::new` / tensor entry shape check); the
//          GPU driver is trusted but may hang, so every GPU wait is bounded
//          by the caller's `nexus_gpu_backends::GpuQ8` (GS-4).
// Security controls:
//   - NIST SP 800-53 AC-3 (consent): `Compute::open` for a GPU backend is
//     only reached after the caller asked for it; no device is created on
//     start-up (GPU safety GS-1).
//   - NIST SP 800-53 SC-5 / CWE-400: `Compute::capabilities` reports every
//     submission cap a planner must respect (max matvec MACs, max attention
//     elements) so a device never silently runs a job it should refuse.
//   - NIST SP 800-53 SI-7 / CWE-682: `parity::run_all` is the one kernel
//     test suite every backend must pass before it may join a pool; a
//     backend that fails is refused, not silently used (MDC-SR-5).
//   - CWE-20 / CWE-125 / CWE-190: every public method validates shapes
//     against `rows`/`cols` before reading any bytes; no unbounded growth.
// Dependencies: `nexus_ternary_kernels` (CPU reference kernels), `serde`
//          (capability JSON), and — when the `gpu-backends` feature is on —
//          `nexus_gpu_backends` for the wgpu/CubeCL implementations.
// =============================================================================

use crate::error::{Result, RuntimeError};
// SECURITY (CWE-190/CWE-125): every kernel below validates its own shapes;
// we forward the raw byte slices without copying so a caller that mapped
// a `.nexus` file zero-copy still runs on the same bytes (CWE-400).
use nexus_ollama::NexusTensorDtype;
use nexus_ternary_kernels::grouped::matmul_packed_bytes;
use nexus_ternary_kernels::ops::{
    gqa_attention_step, matvec_f16, matvec_f32, matvec_q4_0, matvec_q8_0,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::time::Duration;

/// GGML Q8_0 block size (f16 scale + 32 i8 quants) used by the parity
/// fixture; 34 bytes per 32 weights.
const Q8_BLOCK_BYTES: usize = 34;

/// One multiply-add a backend may put in one submission. The CPU backend
/// reports `u64::MAX` (no cap on the CPU); GPU backends report
/// `nexus_gpu_backends::MAX_SUBMISSION_MACS` (256 Mi, the GPU safety cap).
/// SECURITY (NIST SC-5 / CWE-400): a planner must never let a device take
/// on a matrix larger than its `max_matvec_macs`.
pub const CPU_MAX_MATVEC_MACS: u64 = u64::MAX;

/// Parity tolerance used by `parity::run_all`: largest relative error
/// against the largest reference magnitude. f32 reordering on a GPU can
/// legitimately differ by ~1e-5..1e-4; a wrong byte or scale is orders of
/// magnitude larger. Mirrors `nexus_gpu_backends::q8::max_rel_error`.
pub const PARITY_TOLERANCE: f64 = 1e-3;

/// dtypes a backend can execute matvecs on, by canonical `NexusTensorDtype`
/// name. The CPU backend supports every `.nexus` dtype; today's wgpu
/// backend supports only `Q8_0` (the WGSL kernel); the CubeCL backends
/// also only `Q8_0` so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Dtype {
    F32,
    F16,
    Q8_0,
    Q4_0,
    Ternary2BitGrouped,
    Q4K,
    Q5K,
    Q6K,
    Bf16,
    /// BML-1: an in-place 1-3.5 bit GGML block type (Q2_K, Q3_K, IQ1..IQ4_XS).
    LowBit(nexus_ollama::LowBitKind),
}

impl Dtype {
    fn all() -> BTreeSet<Dtype> {
        let mut set = BTreeSet::from([
            Dtype::F32,
            Dtype::F16,
            Dtype::Q8_0,
            Dtype::Q4_0,
            Dtype::Ternary2BitGrouped,
            Dtype::Q4K,
            Dtype::Q5K,
            Dtype::Q6K,
            Dtype::Bf16,
        ]);
        // BML-1: the CPU backend runs every in-place low-bit kind (`lowbit.rs`).
        set.extend(nexus_ollama::LowBitKind::ALL.into_iter().map(Dtype::LowBit));
        set
    }
}

impl From<Dtype> for NexusTensorDtype {
    fn from(d: Dtype) -> Self {
        match d {
            Dtype::F32 => NexusTensorDtype::F32,
            Dtype::F16 => NexusTensorDtype::F16,
            Dtype::Q8_0 => NexusTensorDtype::Q8_0,
            Dtype::Q4_0 => NexusTensorDtype::Q4_0,
            Dtype::Ternary2BitGrouped => NexusTensorDtype::Ternary2BitGrouped,
            Dtype::Q4K => NexusTensorDtype::Q4_K,
            Dtype::Q5K => NexusTensorDtype::Q5_K,
            Dtype::Q6K => NexusTensorDtype::Q6_K,
            Dtype::Bf16 => NexusTensorDtype::BF16,
            Dtype::LowBit(k) => NexusTensorDtype::LowBit(k),
        }
    }
}

impl From<NexusTensorDtype> for Dtype {
    fn from(d: NexusTensorDtype) -> Self {
        match d {
            NexusTensorDtype::F32 => Dtype::F32,
            NexusTensorDtype::F16 => Dtype::F16,
            NexusTensorDtype::Q8_0 => Dtype::Q8_0,
            NexusTensorDtype::Q4_0 => Dtype::Q4_0,
            NexusTensorDtype::Ternary2BitGrouped => Dtype::Ternary2BitGrouped,
            NexusTensorDtype::Q4_K => Dtype::Q4K,
            NexusTensorDtype::Q5_K => Dtype::Q5K,
            NexusTensorDtype::Q6_K => Dtype::Q6K,
            NexusTensorDtype::BF16 => Dtype::Bf16,
            NexusTensorDtype::LowBit(k) => Dtype::LowBit(k),
        }
    }
}

/// A capability snapshot a backend reports for a specific device. The
/// planner (MDC-9) uses these to choose which device a layer/expert goes
/// on; no device is created by reporting them.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ComputeCapabilities {
    /// Stable name of the backend (`"cpu"`, `"wgpu"`, `"cubecl-wgpu"`, ...).
    pub backend: String,
    /// Device name as the backend reports it.
    pub device: String,
    /// dtypes this backend can run matvecs on.
    pub dtypes: BTreeSet<Dtype>,
    /// One submission's largest matvec multiply-add count. `u64::MAX` for CPU.
    pub max_matvec_macs: u64,
    /// One submission's largest attention `n * d` element count; `0` means
    /// the backend has no attention kernel at all today.
    pub max_attention_elements: usize,
    /// Whether the backend's kernel uses hardware matrix units (tensor
    /// cores / matrix cores / XMX). Today: `false` for CPU and all current
    /// WGSL/CubeCL kernels; CUDA/ROCm backends set it true when they use
    /// cuBLAS/rocBLAS.
    pub uses_matrix_units: bool,
    /// Whether the backend's attention kernel is single-head only
    /// (the current CubeCL kernel shape) rather than full GQA.
    pub attention_single_head_only: bool,
    /// Whether the backend is a real GPU (as opposed to a CPU fallback
    /// labelled `"cpu"`).
    pub is_gpu: bool,
}

/// A compute backend NEXUS may run model work on. Implemented by
/// [`CpuBackend`] (always available) and, when the `gpu-backends` feature
/// is on, by `WgpuBackend` and `CubeclBackend` in `mod gpu`.
pub trait Compute: Send + Sync {
    /// Human-readable backend name, e.g. `"cpu"` or `"wgpu"`.
    fn name(&self) -> &str;

    /// Report this backend's capabilities (no device created; read-only).
    fn capabilities(&self) -> ComputeCapabilities;

    /// `out = W * x` for one row-major F32 weight matrix.
    fn matvec_f32(&self, rows: usize, cols: usize, w: &[f32], x: &[f32]) -> Result<Vec<f32>>;

    /// `out = W * x` on a raw little-endian F16 weight matrix (`rows * cols * 2` bytes).
    fn matvec_f16(&self, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Result<Vec<f32>>;

    /// `out = W * x` on raw GGML Q8_0 block bytes (`rows * cols / 32 * 34` bytes, `cols % 32 == 0`).
    fn matvec_q8_0(&self, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Result<Vec<f32>>;

    /// `out = W * x` on raw GGML Q4_0 block bytes (`rows * cols / 32 * 18` bytes, `cols % 32 == 0`).
    fn matvec_q4_0(&self, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Result<Vec<f32>>;

    /// `out = W * x` on NEXUS 1.58-bit grouped ternary bytes
    /// (`scales_le_bytes || row_aligned_packed`, `group_size` columns per f32 Absmean scale).
    fn matvec_ternary_grouped(
        &self,
        rows: usize,
        cols: usize,
        group_size: usize,
        scales_le: &[u8],
        packed: &[u8],
        x: &[f32],
    ) -> Result<Vec<f32>>;

    /// GQA decode attention step: `q` has `num_q_heads * head_dim` values,
    /// `k_cache` / `v_cache` each have at least `seq_len * num_kv_heads * head_dim`.
    /// `num_q_heads` must be a multiple of `num_kv_heads` (GQA group size).
    fn gqa_attention_step(
        &self,
        q: &[f32],
        k_cache: &[f32],
        v_cache: &[f32],
        seq_len: usize,
        num_q_heads: usize,
        num_kv_heads: usize,
        head_dim: usize,
    ) -> Result<Vec<f32>>;
}

/// The CPU baseline. Always present, no device to create; every method is
/// a direct call into the existing `nexus_ternary_kernels` SIMD kernels,
/// so a `CpuBackend` result is by construction bit-identical to the
/// production CPU path. Construct with `CpuBackend` (zero-sized).
///
/// # Security
/// GS-1: a CPU backend creates no device and runs no kernel at start-up;
/// every method runs on the host's cores when the caller asks for it.
#[derive(Default, Debug, Clone, Copy)]
pub struct CpuBackend;

impl CpuBackend {
    /// New handle (a no-op: the struct is zero-sized). Provided so call
    /// sites read `CpuBackend::new()` like every other backend's
    /// constructor; see `GpuCompute::open` for the GPU side.
    pub fn new() -> Self {
        Self
    }
}

impl Compute for CpuBackend {
    fn name(&self) -> &str {
        "cpu"
    }

    fn capabilities(&self) -> ComputeCapabilities {
        ComputeCapabilities {
            backend: "cpu".into(),
            device: "all cores".into(),
            dtypes: Dtype::all(),
            max_matvec_macs: CPU_MAX_MATVEC_MACS,
            // No single-cap on the CPU attention kernel (it runs one q-head
            // at a time over `seq_len` positions); report 0 so a planner
            // does not assume a bound here.
            max_attention_elements: 0,
            uses_matrix_units: false,
            // CPU runs full GQA, not single-head-only.
            attention_single_head_only: false,
            is_gpu: false,
        }
    }

    fn matvec_f32(&self, rows: usize, cols: usize, w: &[f32], x: &[f32]) -> Result<Vec<f32>> {
        let mut out = vec![0f32; rows];
        matvec_f32(rows, cols, w, x, &mut out)
            .map_err(|e| RuntimeError::InvalidInput(format!("CPU matvec_f32: {e}")))?;
        Ok(out)
    }

    fn matvec_f16(&self, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Result<Vec<f32>> {
        let mut out = vec![0f32; rows];
        matvec_f16(rows, cols, data, x, &mut out)
            .map_err(|e| RuntimeError::InvalidInput(format!("CPU matvec_f16: {e}")))?;
        Ok(out)
    }

    fn matvec_q8_0(&self, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Result<Vec<f32>> {
        let mut out = vec![0f32; rows];
        matvec_q8_0(rows, cols, data, x, &mut out)
            .map_err(|e| RuntimeError::InvalidInput(format!("CPU matvec_q8_0: {e}")))?;
        Ok(out)
    }

    fn matvec_q4_0(&self, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Result<Vec<f32>> {
        let mut out = vec![0f32; rows];
        matvec_q4_0(rows, cols, data, x, &mut out)
            .map_err(|e| RuntimeError::InvalidInput(format!("CPU matvec_q4_0: {e}")))?;
        Ok(out)
    }

    fn matvec_ternary_grouped(
        &self,
        rows: usize,
        cols: usize,
        group_size: usize,
        scales_le: &[u8],
        packed: &[u8],
        x: &[f32],
    ) -> Result<Vec<f32>> {
        let mut out = vec![0f32; rows];
        matmul_packed_bytes(rows, cols, group_size, scales_le, packed, x, &mut out)
            .map_err(|e| RuntimeError::InvalidInput(format!("CPU matvec_ternary_grouped: {e}")))?;
        Ok(out)
    }

    fn gqa_attention_step(
        &self,
        q: &[f32],
        k_cache: &[f32],
        v_cache: &[f32],
        seq_len: usize,
        num_q_heads: usize,
        num_kv_heads: usize,
        head_dim: usize,
    ) -> Result<Vec<f32>> {
        let mut out = vec![0f32; num_q_heads * head_dim];
        gqa_attention_step(
            q,
            k_cache,
            v_cache,
            seq_len,
            num_q_heads,
            num_kv_heads,
            head_dim,
            &mut out,
        )
        .map_err(|e| RuntimeError::InvalidInput(format!("CPU gqa_attention_step: {e}")))?;
        Ok(out)
    }
}

/// Largest relative error against the largest reference magnitude, same
/// formula `nexus_gpu_backends::q8::max_rel_error` uses so a backend's
/// result is comparable on either side of the trait.
pub fn max_rel_error(got: &[f32], want: &[f32]) -> f64 {
    if got.len() != want.len() {
        return f64::INFINITY;
    }
    let scale = want
        .iter()
        .fold(0f64, |m, &w| m.max(f64::from(w).abs()))
        .max(1e-30);
    got.iter()
        .zip(want)
        .map(|(&g, &w)| {
            if !g.is_finite() {
                f64::INFINITY
            } else {
                (f64::from(g) - f64::from(w)).abs() / scale
            }
        })
        .fold(0f64, f64::max)
}

/// One parity check: run `k` against every `Compute` and compare the result
/// to the CPU reference within `PARITY_TOLERANCE`.
#[derive(Debug, Clone, Serialize)]
pub struct ParityCase {
    /// Human label, e.g. `"q8_0:128x256"`.
    pub label: String,
    /// `true` when the backend's answer matched the CPU within tolerance.
    pub ok: bool,
    /// Largest relative error observed (against the CPU reference).
    pub max_rel: f64,
}

/// One parity report for one backend device against the CPU reference.
#[derive(Debug, Clone, Serialize)]
pub struct ParityReport {
    /// The backend's reported capabilities (for the archived run).
    pub capabilities: ComputeCapabilities,
    /// One row per check run, in order.
    pub cases: Vec<ParityCase>,
    /// Wall-clock for the whole report (device init + all checks).
    pub elapsed: Duration,
}

/// Deterministic pseudo-random bytes for the parity fixtures: a plain
/// xorshift, not a CSPRNG — the fixture is test data, never a secret
/// (same convention as `nexus_gpu_backends::q8::XorShift`).
pub(crate) struct ParityRng(pub u64);

impl ParityRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn f32(&mut self) -> f32 {
        // In [-1, 1), enough range that a wrong byte shows up.
        (self.next_u64() >> 40) as f32 / (1u64 << 23) as f32 - 1.0
    }
}

/// Every matvec + attention shape the trait requires a backend to pass
/// before it may join a device pool (MDC-SR-5).
pub mod parity {
    use super::*;

    /// All the deterministic kernel-call fixtures a parity run uses, owned
    /// (no `&'static` leaks) so a caller can drop it and reclaim the bytes
    /// when done.
    pub struct Fixture {
        pub f32_w: Vec<f32>,
        pub f32_x: Vec<f32>,
        pub q8: Vec<u8>,
        pub q4: Vec<u8>,
        pub scales: Vec<u8>,
        pub packed: Vec<u8>,
        pub q: Vec<f32>,
        pub k: Vec<f32>,
        pub v: Vec<f32>,
        pub rows: usize,
        pub cols: usize,
        pub group_size: usize,
        pub gqa: (usize, usize, usize), // seq_len, num_q_heads, num_kv_heads
        pub head_dim: usize,
    }

    /// Build every deterministic fixture used by `run_all`. Kept a
    /// separate fn so a test can reuse the same bytes on both sides of a
    /// comparison and only the *device* differs.
    ///
    /// # Security
    /// The fixtures are deterministic test data (no CSPRNG needed); the
    /// `ParityRng` seed is the caller's choice, so two backends can be
    /// compared against the *same* bytes with the same seed. Owned `Vec`s
    /// so a caller can drop the fixture and reclaim the bytes (no leaks).
    pub fn build_fixtures(seed: u64) -> Fixture {
        let (rows, cols, group_size) = (128usize, 256usize, 32usize);
        let mut rng = ParityRng(seed | 1);
        let f32_w: Vec<f32> = (0..rows * cols).map(|_| rng.f32()).collect();
        let f32_x: Vec<f32> = (0..cols).map(|_| rng.f32()).collect();
        // Q8_0: valid 34-byte blocks with in-range i8 quants so the
        // reference kernel accepts them.
        let q8_blocks = rows * (cols / 32);
        let mut q8: Vec<u8> = Vec::with_capacity(q8_blocks * Q8_BLOCK_BYTES);
        for _ in 0..q8_blocks {
            // The scale is read by the q8 kernel as an f16 bit pattern (F16C).
            // Restrict to a small positive normal range (0x4000..0x6000 -> 8.0..24.0)
            // so no non-finite f16 value (inf/NaN, exponent 0x1F) is ever produced:
            // that would turn a whole row into NaN/inf and the parity check would
            // fail on its own CPU reference.
            let scale = 0x4000u16 + ((rng.next_u64() % 0x2000) as u16);
            q8.extend_from_slice(&scale.to_le_bytes());
            for _ in 0..32 {
                q8.push((rng.next_u64() % 251) as u8); // i8 in [-127, 127]
            }
        }
        // Q4_0: each 32-block is 18 bytes (f16 scale + 16 nibble bytes).
        // Same f16 scale-range fix as Q8_0: keep the pattern in 0x4000..0x6000
        // (8.0..24.0) so the kernel's F16C conversion never yields inf/NaN.
        let q4_blocks = rows * (cols / 32);
        let mut q4: Vec<u8> = Vec::with_capacity(q4_blocks * 18);
        for _ in 0..q4_blocks {
            let scale: u16 = 0x4000 + ((rng.next_u64() % 0x2000) as u16);
            q4.extend_from_slice(&scale.to_le_bytes());
            for _ in 0..16 {
                q4.push((rng.next_u64() & 0xff) as u8);
            }
        }
        // Ternary2BitGrouped: scales are f32 LE, packed bytes are
        // `rows * ceil(cols / 4)` with code `0b11` -> 0 (safe on corrupt).
        let groups = rows * (cols / group_size);
        let scales: Vec<u8> = (0..groups)
            .map(|_| rng.next_u64() % 0x3f80_0000) // small positive f32 pattern
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let packed_len = rows * (cols / 4);
        let packed: Vec<u8> = (0..packed_len)
            .map(|_| (rng.next_u64() & 0xff) as u8)
            .collect();
        // GQA: 4 q-heads, 2 kv-heads (group 2), head_dim 32, seq_len 16.
        let head_dim = 32;
        let gqa = (16usize, 4usize, 2usize);
        let q: Vec<f32> = (0..gqa.1 * head_dim).map(|_| rng.f32()).collect();
        let kv_len = gqa.0 * gqa.2 * head_dim;
        let k: Vec<f32> = (0..kv_len).map(|_| rng.f32()).collect();
        let v: Vec<f32> = (0..kv_len).map(|_| rng.f32()).collect();
        Fixture {
            f32_w,
            f32_x,
            q8,
            q4,
            scales,
            packed,
            q,
            k,
            v,
            rows,
            cols,
            group_size,
            gqa,
            head_dim,
        }
    }

    /// Run the whole suite against one backend and record every result.
    /// This is the MDC-SR-5 gate: a backend that returns `ok == false` on
    /// any case may not join a device pool.
    pub fn run_all<B: Compute>(b: &B, fixture: &Fixture) -> Result<Vec<ParityCase>> {
        let mut cases = Vec::new();
        let (rows, cols, group_size) = (fixture.rows, fixture.cols, fixture.group_size);

        let got = b.matvec_f32(rows, cols, &fixture.f32_w, &fixture.f32_x)?;
        let want = CpuBackend::new().matvec_f32(rows, cols, &fixture.f32_w, &fixture.f32_x)?;
        let e = max_rel_error(&got, &want);
        cases.push(ParityCase {
            label: format!("f32:{rows}x{cols}"),
            ok: e <= PARITY_TOLERANCE,
            max_rel: e,
        });

        let got = b.matvec_q8_0(rows, cols, &fixture.q8, &fixture.f32_x)?;
        let want = CpuBackend::new().matvec_q8_0(rows, cols, &fixture.q8, &fixture.f32_x)?;
        let e = max_rel_error(&got, &want);
        cases.push(ParityCase {
            label: format!("q8_0:{rows}x{cols}"),
            ok: e <= PARITY_TOLERANCE,
            max_rel: e,
        });

        let got = b.matvec_q4_0(rows, cols, &fixture.q4, &fixture.f32_x)?;
        let want = CpuBackend::new().matvec_q4_0(rows, cols, &fixture.q4, &fixture.f32_x)?;
        let e = max_rel_error(&got, &want);
        cases.push(ParityCase {
            label: format!("q4_0:{rows}x{cols}"),
            ok: e <= PARITY_TOLERANCE,
            max_rel: e,
        });

        let got = b.matvec_ternary_grouped(
            rows,
            cols,
            group_size,
            &fixture.scales,
            &fixture.packed,
            &fixture.f32_x,
        )?;
        let want = CpuBackend::new().matvec_ternary_grouped(
            rows,
            cols,
            group_size,
            &fixture.scales,
            &fixture.packed,
            &fixture.f32_x,
        )?;
        let e = max_rel_error(&got, &want);
        cases.push(ParityCase {
            label: format!("ternary:{rows}x{cols}/g{group_size}"),
            ok: e <= PARITY_TOLERANCE,
            max_rel: e,
        });

        let (n, qh, kvh) = fixture.gqa;
        let hd = fixture.head_dim;
        let caps = b.capabilities();
        if caps.attention_single_head_only {
            // Single-head-only backends (today's CubeCL kernel) only get
            // the num_q_heads == num_kv_heads == 1 case, which is what
            // `gqa_attention_step` reduces to for one group.
            let got = b.gqa_attention_step(&fixture.q, &fixture.k, &fixture.v, n, 1, 1, hd)?;
            let want = CpuBackend::new()
                .gqa_attention_step(&fixture.q, &fixture.k, &fixture.v, n, 1, 1, hd)?;
            let e = max_rel_error(&got, &want);
            cases.push(ParityCase {
                label: format!("gqa-1x1:{n}x{hd}"),
                ok: e <= PARITY_TOLERANCE,
                max_rel: e,
            });
        } else {
            let got = b.gqa_attention_step(&fixture.q, &fixture.k, &fixture.v, n, qh, kvh, hd)?;
            let want = CpuBackend::new()
                .gqa_attention_step(&fixture.q, &fixture.k, &fixture.v, n, qh, kvh, hd)?;
            let e = max_rel_error(&got, &want);
            cases.push(ParityCase {
                label: format!("gqa:{qh}q/{kvh}kv:{n}x{hd}"),
                ok: e <= PARITY_TOLERANCE,
                max_rel: e,
            });
        }
        Ok(cases)
    }
}

/// Optional GPU backend wrapper. Enabled by the `gpu-backends` feature;
/// the default CPU-only runtime compiles without `nexus-gpu-backends`
/// (CM-7 least functionality) but can still take a `CpuBackend`.
#[cfg(feature = "gpu-backends")]
mod gpu {
    // SECURITY: every function that creates a device is reached only after
    // the caller passed a backend and index from `open`; `list` (below) and
    // `capabilities` (through `GpuCompute::capabilities`) create nothing.
    use super::*;
    use nexus_gpu_backends::{
        attention_decode, list_devices, BackendKind, GpuError, GpuQ8, OpenOptions, Q8Matrix,
    };
    use std::sync::Mutex;

    /// A GPU-backed `Compute` over one already-opened `nexus_gpu_backends`
    /// Q8 handle. Only `matvec_q8_0` has a kernel today on the WGSL
    /// backend; other dtypes fall back to the CPU reference so a planner
    /// can still move non-Q8 tensors onto the same process (the GPU is
    /// not touched by those calls — they run on the CPU of this
    /// process, not on the device).
    pub struct GpuCompute {
        kind: BackendKind,
        index: usize,
        caps: ComputeCapabilities,
        /// `GpuQ8::matvec` needs `&mut`, so the handle is `Mutex`-guarded;
        /// the `Compute` trait is `Send + Sync` so a planner may share one
        /// `GpuCompute` across threads while the lock serialises the calls.
        q8: Mutex<Option<GpuQ8>>,
    }

    impl GpuCompute {
        /// List the devices of one backend without creating a device
        /// (GS-1): the caller's consent decision comes before this.
        pub fn list(kind: BackendKind) -> Result<Vec<String>> {
            list_devices(kind)
                .map(|d| d.into_iter().map(|i| i.name).collect())
                .map_err(to_rt)
        }

        /// Open a device and report its capabilities. No kernel runs yet.
        pub fn open(kind: BackendKind, index: usize) -> Result<Self> {
            let dev = list_devices(kind)
                .map_err(to_rt)?
                .into_iter()
                .nth(index)
                .ok_or_else(|| {
                    RuntimeError::InvalidInput(format!("no device {index} on {kind}"))
                })?;
            let caps = ComputeCapabilities {
                backend: kind.as_str().to_string(),
                device: dev.name.clone(),
                dtypes: {
                    let mut s = BTreeSet::new();
                    s.insert(Dtype::Q8_0);
                    s
                },
                max_matvec_macs: nexus_gpu_backends::MAX_SUBMISSION_MACS,
                max_attention_elements: if kind.has_attention() {
                    nexus_gpu_backends::q8::MAX_ATTENTION_ELEMENTS
                } else {
                    0
                },
                uses_matrix_units: false,
                attention_single_head_only: kind.has_attention(),
                is_gpu: true,
            };
            Ok(Self {
                kind,
                index,
                caps,
                q8: Mutex::new(None),
            })
        }

        /// Upload a Q8_0 matrix to the device once; later `matvec_q8_0`
        /// calls reuse the upload (device already created; the matrix is
        /// resident on the GPU). Callers must pass consent (GS-1).
        /// SECURITY: the lock is only held for the duration of the upload;
        /// the caller's `Q8Matrix` bytes are already validated so there is
        /// no untrusted-input window under the lock (CWE-400).
        pub fn upload_q8(&self, m: &Q8Matrix) -> Result<()> {
            let mut slot = self.q8.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_some() {
                return Err(RuntimeError::InvalidInput(
                    "this GpuCompute already has a Q8 matrix; close and reopen to change it".into(),
                ));
            }
            let handle = GpuQ8::open(
                OpenOptions {
                    kind: self.kind,
                    device_index: self.index,
                    allow_software: false,
                },
                m,
            )
            .map_err(to_rt)?;
            *slot = Some(handle);
            Ok(())
        }
    }

    fn to_rt(e: GpuError) -> RuntimeError {
        RuntimeError::InvalidInput(e.to_string())
    }

    impl Compute for GpuCompute {
        fn name(&self) -> &str {
            &self.caps.backend
        }

        fn capabilities(&self) -> ComputeCapabilities {
            self.caps.clone()
        }

        fn matvec_q8_0(
            &self,
            _rows: usize,
            _cols: usize,
            _data: &[u8],
            x: &[f32],
        ) -> Result<Vec<f32>> {
            // The GPU path only accepts a caller-uploaded matrix (the trait's
            // per-call `data` arg would re-upload every call, which the
            // GPU safety caps do not allow); `x` is the same input.
            let mut slot = self.q8.lock().unwrap_or_else(|p| p.into_inner());
            if slot.is_none() {
                // Fall back to CPU so the trait call is not an error just
                // because the caller has not uploaded yet; documented so a
                // planner knows this device has no resident matrix.
                return CpuBackend::new().matvec_q8_0(_rows, _cols, _data, x);
            }
            let handle = slot
                .as_mut()
                .ok_or_else(|| RuntimeError::InvalidInput("Q8 matrix not uploaded".to_string()))?;
            handle.matvec(x).map_err(to_rt)
        }

        // Every other kernel runs on the CPU of this process today: the
        // wgpu 0.20 WGSL layer only has a Q8_0 matvec kernel, and the
        // CubeCL layer only adds an attention kernel (no F16/Q4/ternary
        // yet), so the honest capability report above says Q8_0 only and
        // the methods below forward to `CpuBackend` so the trait still
        // returns a correct answer for the shapes a planner may send.
        fn matvec_f32(&self, r: usize, c: usize, w: &[f32], x: &[f32]) -> Result<Vec<f32>> {
            CpuBackend::new().matvec_f32(r, c, w, x)
        }
        fn matvec_f16(&self, r: usize, c: usize, d: &[u8], x: &[f32]) -> Result<Vec<f32>> {
            CpuBackend::new().matvec_f16(r, c, d, x)
        }
        fn matvec_q4_0(&self, r: usize, c: usize, d: &[u8], x: &[f32]) -> Result<Vec<f32>> {
            CpuBackend::new().matvec_q4_0(r, c, d, x)
        }
        fn matvec_ternary_grouped(
            &self,
            r: usize,
            c: usize,
            g: usize,
            s: &[u8],
            p: &[u8],
            x: &[f32],
        ) -> Result<Vec<f32>> {
            CpuBackend::new().matvec_ternary_grouped(r, c, g, s, p, x)
        }
        fn gqa_attention_step(
            &self,
            q: &[f32],
            k: &[f32],
            v: &[f32],
            n: usize,
            qh: usize,
            kvh: usize,
            hd: usize,
        ) -> Result<Vec<f32>> {
            if !self.kind.has_attention() {
                return CpuBackend::new().gqa_attention_step(q, k, v, n, qh, kvh, hd);
            }
            // The CubeCL kernel today is single-head; the full GQA check
            // is only valid when the planner has reduced the request to
            // `num_q_heads == num_kv_heads == 1`.
            if qh == 1 && kvh == 1 {
                let (out, _iters) = attention_decode(
                    OpenOptions {
                        kind: self.kind,
                        device_index: self.index,
                        allow_software: false,
                    },
                    q,
                    k,
                    v,
                    n,
                    hd,
                    1,
                )
                .map_err(to_rt)?;
                Ok(out)
            } else {
                CpuBackend::new().gqa_attention_step(q, k, v, n, qh, kvh, hd)
            }
        }
    }
}

#[cfg(feature = "gpu-backends")]
pub use gpu::GpuCompute;

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic fixtures reused by every test so a wrong byte in the
    /// fixture is caught on every backend, not just the one that happened
    /// to build it.
    fn fixture_q8() -> (usize, usize, std::vec::Vec<u8>, std::vec::Vec<f32>) {
        let mut rng = ParityRng(42);
        let (rows, cols) = (64, 128);
        let blocks = rows * (cols / 32);
        let mut data: Vec<u8> = Vec::with_capacity(blocks * Q8_BLOCK_BYTES);
        for _ in 0..blocks {
            // f16 scale, positive normal range 8.0..24.0 (0x4000..0x6000) so the
            // CPU reference matvec never produces NaN/inf.
            let scale: u16 = 0x4000 + ((rng.next_u64() % 0x2000) as u16);
            data.extend_from_slice(&scale.to_le_bytes());
            for _ in 0..32 {
                data.push((rng.next_u64() % 251) as u8);
            }
        }
        let x: Vec<f32> = (0..cols).map(|_| rng.f32()).collect();
        (rows, cols, data, x)
    }

    #[test]
    fn cpu_backend_passes_its_own_parity_suite() {
        let b = CpuBackend::new();
        let fx = parity::build_fixtures(7);
        let cases = parity::run_all(&b, &fx).expect("CPU suite runs without error");
        for c in &cases {
            assert!(c.ok, "case {} failed on CPU itself ({c:?})", c.label);
        }
        assert!(
            cases.len() >= 5,
            "expected at least 5 checks, got {cases:?}"
        );
    }

    #[test]
    fn cpu_backend_capabilities_report_no_matrix_units_and_all_dtypes() {
        let caps = CpuBackend::new().capabilities();
        assert!(!caps.is_gpu);
        assert!(!caps.uses_matrix_units);
        assert!(!caps.attention_single_head_only);
        // Nine .nexus dtypes plus the BML-1 in-place low-bit kinds.
        assert_eq!(
            caps.dtypes.len(),
            9 + nexus_ollama::LowBitKind::ALL.len(),
            "CPU supports every .nexus dtype"
        );
        assert_eq!(caps.max_matvec_macs, CPU_MAX_MATVEC_MACS);
    }

    #[test]
    fn cpu_q8_matches_its_own_reference() {
        let (rows, cols, data, x) = fixture_q8();
        let a = CpuBackend::new()
            .matvec_q8_0(rows, cols, &data, &x)
            .unwrap();
        let b = CpuBackend::new()
            .matvec_q8_0(rows, cols, &data, &x)
            .unwrap();
        assert!(max_rel_error(&a, &b) == 0.0, "CPU is deterministic");
    }

    #[test]
    fn dtype_round_trips_through_nexus_tensor_dtype() {
        for d in Dtype::all() {
            let n: NexusTensorDtype = d.into();
            let back: Dtype = n.into();
            assert_eq!(d, back, "{d:?} did not round-trip");
        }
    }

    #[test]
    fn bad_shapes_are_refused_on_the_cpu_backend() {
        let b = CpuBackend::new();
        // Q8 with cols not divisible by 32 must be refused by the kernel.
        assert!(b.matvec_q8_0(1, 33, &[0; 34], &[0f32; 33]).is_err());
        // F32 with a weight vector that is too short must be refused.
        assert!(b.matvec_f32(2, 4, &[0f32; 8 - 1], &[0f32; 4]).is_err());
        // GQA with heads not divisible by kv heads must be refused.
        assert!(b
            .gqa_attention_step(
                &[0f32; 32],
                &[0f32; 16 * 2 * 32],
                &[0f32; 16 * 2 * 32],
                16,
                3,
                2,
                32
            )
            .is_err());
    }

    #[test]
    fn parity_suite_records_every_case_label() {
        let b = CpuBackend::new();
        let fx = parity::build_fixtures(3);
        let cases = parity::run_all(&b, &fx).unwrap();
        let labels: Vec<&str> = cases.iter().map(|c| c.label.as_str()).collect();
        for expected in [
            "f32:128x256",
            "q8_0:128x256",
            "q4_0:128x256",
            "ternary:128x256/g32",
        ] {
            assert!(
                labels.iter().any(|l| l.starts_with(expected)),
                "{labels:?} missing {expected}"
            );
        }
        assert!(
            labels.iter().any(|l| l.starts_with("gqa:")),
            "expected the GQA case on a full-GQA backend, got {labels:?}"
        );
    }
}
