// =============================================================================
// File: crates/nexus-runtime/src/input_panel.rs
// Purpose: BML-13 (docs/research/tpu-big-model-lessons.md). The opt-in matrix kernels that lay their INPUTS out for the
//          processor before they meet the weights. This file decides whether a product uses them and holds the layout
//          (the "panel") while the rows of the matrix are spread over the threads:
//          - `NEXUS_PANEL_KERNELS=1`: `panel.rs` of nexus-ternary-kernels. Same bits as the kernels in use without it.
//          - `NEXUS_CPU_KERNELS=int16`: `panel_int16.rs`. Whole-number arithmetic on inputs rounded to 16 bits; much
//            faster, off by about 0.003 %. Every product with a Q4_K, Q5_K, Q6_K or Q8_0 matrix then uses it, whatever
//            its size, so a result does not depend on batching or threads.
//          `engine.rs` asks once per product, or once for several matrices that meet the same input, and shares the
//          panel between all row shards. Without a panel the kernels of BSL-7, RTM-5 and RTM-6 run as before.
// Inputs:  activations and the types of the weight matrices. Outputs: the products.
// Trust boundaries: weight bytes come from model files; the kernels check every length before they read or write.
// Security controls:
//   - CWE-125 / CWE-787: weight bytes and outputs that do not have exactly the expected size are refused by the kernels.
//   - CWE-400: a panel is at most one copy of its inputs (`MAX_PROMPT_BLOCK` at most) and is freed with the product.
//   - CWE-20: both switches are matched against allow-lists in nexus-ternary-kernels.
// Dependencies: `nexus_ollama` (tensor types) and `nexus_ternary_kernels`.
// Remove: delete this file, its lines in lib.rs and the lines marked BML-13 in `engine.rs`.
// =============================================================================

use crate::error::Result;
use nexus_ollama::NexusTensorDtype;
use nexus_ternary_kernels::fast_kernels::{cpu_kernel_mode, CpuKernelMode};
use nexus_ternary_kernels::panel::{panel_kernels_enabled, panel_sizes, Panel, PanelKind};
use nexus_ternary_kernels::panel_int16::Int16Panel;
use std::sync::atomic::{AtomicU64, Ordering};

/// Fewest rows for which the same-bits kernels are worth a copy of the inputs. The copy takes about as long as 5 to 15
/// rows of the product (measured with 2,048 columns).
const EXACT_MIN_ROWS: usize = 32;

/// Numbers of inputs for which the same-bits kernel of Q8_0 is faster than the kernel in use without the switch.
const EXACT_Q8_INPUTS: std::ops::RangeInclusive<usize> = 2..=6;

/// Products that used a panel (observability for tests and `/api/ps`, like `sharded_matvec_count`).
static PANEL_MATVECS: AtomicU64 = AtomicU64::new(0);

/// BML-13: how often inputs were laid out for the panel kernels so far in this process: once per product, or once for a
/// group of matrices that meet the same input.
pub fn panel_matvec_count() -> u64 {
    PANEL_MATVECS.load(Ordering::Relaxed)
}

/// The panel kernel for `inputs` inputs and a matrix of type `dtype` under the switches of this process. `None` = the
/// kernels in use without the switches.
fn kernel(dtype: NexusTensorDtype, inputs: usize) -> Option<PanelKind> {
    // `NEXUS_KQUANT_PORTABLE=1` asks for the plain K-quant code, to rule vector code out as the cause of a problem.
    use nexus_ternary_kernels::kquant::use_avx2;
    let mode = cpu_kernel_mode();
    let int16 = mode == CpuKernelMode::Int16;
    if !int16 && !panel_kernels_enabled() {
        return None;
    }
    match dtype {
        NexusTensorDtype::Q4_K if use_avx2() => Some(PanelKind::Q4K),
        NexusTensorDtype::Q5_K if use_avx2() => Some(PanelKind::Q5K),
        NexusTensorDtype::Q6_K if use_avx2() => Some(PanelKind::Q6K),
        // The panel kernel of Q8_0 has the bits of the `exact` mode only.
        NexusTensorDtype::Q8_0
            if int16 || (mode == CpuKernelMode::Exact && EXACT_Q8_INPUTS.contains(&inputs)) =>
        {
            Some(PanelKind::Q8)
        }
        _ => None,
    }
}

/// Up to `PANEL_MAX` inputs, laid out for one of the two families of kernels.
pub(crate) enum InputPanel {
    /// `NEXUS_PANEL_KERNELS=1`.
    Exact(Panel),
    /// `NEXUS_CPU_KERNELS=int16`.
    Int16(Int16Panel),
}

impl InputPanel {
    /// Lays out `xs`; `None` when the processor lacks the instructions or failed the self-test of the mount.
    fn new(xs: &[&[f32]]) -> Option<Self> {
        match cpu_kernel_mode() {
            CpuKernelMode::Int16 => Int16Panel::new(xs).map(Self::Int16),
            _ => Panel::new(xs).map(Self::Exact),
        }
    }

    /// Whether `rows` rows are enough to use a panel. The whole-number kernels always run, because they round.
    fn enough_rows(rows: usize) -> bool {
        rows >= EXACT_MIN_ROWS || cpu_kernel_mode() == CpuKernelMode::Int16
    }

    /// The layout of the single input `x` for the matrices of types `dtypes`, `rows` rows in all, that it is about to
    /// meet. `None` when none of them has a panel kernel or a panel is not worth it.
    pub(crate) fn for_one(dtypes: &[NexusTensorDtype], rows: usize, x: &[f32]) -> Option<Self> {
        if !Self::enough_rows(rows) || !dtypes.iter().any(|&d| kernel(d, 1).is_some()) {
            return None;
        }
        let panel = Self::new(&[x])?;
        PANEL_MATVECS.fetch_add(1, Ordering::Relaxed);
        Some(panel)
    }

    /// The layouts of the inputs `xs` of a batched product with a matrix of type `dtype`, in input order. Empty when the
    /// type has no panel kernel or a panel is not worth it.
    pub(crate) fn for_batch(dtype: NexusTensorDtype, rows: usize, xs: &[&[f32]]) -> Vec<Self> {
        if !Self::enough_rows(rows) || !panel_sizes(xs.len()).all(|n| kernel(dtype, n).is_some()) {
            return Vec::new();
        }
        let mut rest = xs;
        let mut panels = Vec::new();
        for n in panel_sizes(xs.len()) {
            // `panel_sizes` adds up to `xs.len()`, so the split is always inside the slice.
            let (group, tail) = rest.split_at(n);
            let Some(panel) = Self::new(group) else {
                return Vec::new();
            };
            panels.push(panel);
            rest = tail;
        }
        if !panels.is_empty() {
            PANEL_MATVECS.fetch_add(1, Ordering::Relaxed);
        }
        panels
    }

    /// Number of inputs.
    pub(crate) fn inputs(&self) -> usize {
        match self {
            Self::Exact(p) => p.inputs(),
            Self::Int16(p) => p.inputs(),
        }
    }

    /// `outs[i] = W x_i` for `rows` rows of a matrix of type `dtype`. `Ok(false)` = this type has no panel kernel and
    /// nothing was written; the caller then runs the kernel it would use without a panel.
    ///
    /// # Errors
    /// Weight bytes or outputs that do not have the size that `rows` and the inputs ask for.
    ///
    /// # Security
    /// All sizes are checked in the kernels before any read or write (CWE-125, CWE-787).
    pub(crate) fn matvec(
        &self,
        dtype: NexusTensorDtype,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
    ) -> Result<bool> {
        let Some(kind) = kernel(dtype, self.inputs()) else {
            return Ok(false);
        };
        match self {
            Self::Exact(p) => p.matvec(kind, rows, data, outs)?,
            Self::Int16(p) => p.matvec(kind, rows, data, outs)?,
        }
        Ok(true)
    }
}
