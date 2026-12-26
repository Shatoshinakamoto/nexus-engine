//! panel_kernel_lab: speed of the BML-13 kernels on this processor, without a model.
//!
//! Purpose: `NEXUS_PANEL_KERNELS=1` and `NEXUS_CPU_KERNELS=int16` are opt-in until they are measured on more
//! processors (docs/research/tpu-big-model-lessons.md, row BML-PC-5). This lab multiplies one matrix after the other
//! with 1, 4 and 8 inputs on one thread and prints how many multiplications per nanosecond each kernel does. It stops
//! with an error when the panel kernels do not give the bits of the kernels in use without a switch, and prints how far
//! the whole-number kernels are off.
//! Usage: `cargo run --release -p nexus-ternary-kernels --example panel_kernel_lab -- [COLUMNS]`. COLUMNS is rounded to
//! a multiple of 256 between 256 and 16,384 (default 2,048).
//! Inputs: random weights and inputs from a fixed seed; no files and no network. Outputs: a table on stdout.
//!
//! Security: developer tool, never shipped and never given untrusted input (NIST SP 800-218 PW.8). Memory is bounded by
//! `COLUMNS` (CWE-400). The random numbers are for test data only (CWE-338 does not apply).
//! Dependencies: std and this crate.

use nexus_ternary_kernels::fast_kernels::{
    features_ok, q8_multi_with_mode, q8_with_mode, CpuKernelMode,
};
use nexus_ternary_kernels::kquant::{
    matvec_q4_k, matvec_q5_k, matvec_q6_k, try_matvec_k_multi, QK_K,
};
use nexus_ternary_kernels::panel::{Panel, PanelKind};
use nexus_ternary_kernels::panel_int16::Int16Panel;
use std::time::Instant;

/// Bytes of one matrix: about what one thread gets of a large matrix at a time.
const MATRIX_BYTES: usize = 256 * 1024;

/// Matrices in a row, so that the weights do not fit in the second-level cache.
const MATRICES: usize = 24;

/// Repeats per number; the best one counts, because everything that disturbs a run makes it slower.
const REPEATS: usize = 12;

/// The three kernels in the order of the table.
const KERNELS: [&str; 3] = ["default", "panel", "int16"];

/// xorshift64: the same numbers in every run.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Random blocks of type `kind`, with block scales that are ordinary half-precision numbers instead of NaN or infinity.
fn weights(kind: PanelKind, bytes: usize, numbers: &mut Numbers) -> Vec<u8> {
    let mut data: Vec<u8> = (0..bytes).map(|_| (numbers.next() >> 20) as u8).collect();
    // Byte positions of the upper halves of the scales in a block.
    let scales: &[usize] = match kind {
        PanelKind::Q4K | PanelKind::Q5K => &[1, 3],
        PanelKind::Q6K => &[209],
        PanelKind::Q8 => &[1],
    };
    for block in data.chunks_exact_mut(kind.block_bytes()) {
        for &at in scales {
            block[at] = 0x20 + (block[at] & 3);
        }
    }
    data
}

/// One product with the kernel that runs without any switch. A single input has kernels of its own for every type; the
/// ones for several inputs are slower with one.
fn default_kernel(
    kind: PanelKind,
    rows: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) {
    let cols = xs[0].len();
    let done = match (kind, xs) {
        (PanelKind::Q8, [x]) => q8_with_mode(CpuKernelMode::Exact, rows, cols, data, x, outs[0])
            .expect("the kernel takes these sizes"),
        (PanelKind::Q8, _) => q8_multi_with_mode(CpuKernelMode::Exact, rows, cols, data, xs, outs)
            .expect("the kernel takes these sizes"),
        (PanelKind::Q4K, [x]) => matvec_q4_k(rows, cols, data, x, outs[0]),
        (PanelKind::Q5K, [x]) => matvec_q5_k(rows, cols, data, x, outs[0]),
        (PanelKind::Q6K, [x]) => matvec_q6_k(rows, cols, data, x, outs[0]),
        _ => try_matvec_k_multi(kind.as_str(), rows, cols, data, xs, outs)
            .expect("the kernel takes these sizes"),
    };
    done.expect("sizes fit");
}

/// Multiplies all matrices with the inputs `xs`. Returns the products of the last matrix and the nanoseconds it took,
/// the layout of the inputs included.
fn run(
    kernel: &str,
    kind: PanelKind,
    rows: usize,
    data: &[u8],
    xs: &[&[f32]],
) -> (Vec<Vec<f32>>, f64) {
    let mut products = vec![vec![0.0f32; rows]; xs.len()];
    let start = Instant::now();
    for matrix in data.chunks_exact(data.len() / MATRICES) {
        let mut outs: Vec<&mut [f32]> = products.iter_mut().map(|v| v.as_mut_slice()).collect();
        match kernel {
            "default" => default_kernel(kind, rows, matrix, xs, &mut outs),
            "panel" => Panel::new(xs)
                .expect("checked processor")
                .matvec(kind, rows, matrix, &mut outs)
                .expect("sizes fit"),
            _ => Int16Panel::new(xs)
                .expect("checked processor")
                .matvec(kind, rows, matrix, &mut outs)
                .expect("sizes fit"),
        }
    }
    (products, start.elapsed().as_nanos() as f64)
}

/// Root mean square of the difference between `got` and `want`, as a share of `want`.
fn relative_error(got: &[Vec<f32>], want: &[Vec<f32>]) -> f64 {
    let (mut difference, mut size) = (0.0f64, 0.0f64);
    for (&g, &w) in got.iter().flatten().zip(want.iter().flatten()) {
        difference += (f64::from(g) - f64::from(w)).powi(2);
        size += f64::from(w).powi(2);
    }
    (difference / size).sqrt()
}

fn main() {
    if !features_ok() {
        eprintln!("this processor lacks AVX2, FMA or F16C; the BML-13 kernels do not run on it");
        std::process::exit(1);
    }
    // SECURITY: bounded size (CWE-400).
    let cols = std::env::args()
        .nth(1)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(2048)
        .clamp(QK_K, 64 * QK_K)
        / QK_K
        * QK_K;
    let mut numbers = Numbers(88_172_645_463_325_252);
    let inputs: Vec<Vec<f32>> = (0..8)
        .map(|_| {
            (0..cols)
                .map(|_| (numbers.next() % 2001) as f32 / 1000.0 - 1.0)
                .collect()
        })
        .collect();
    println!("{cols} columns, one thread, multiplications per nanosecond, best of {REPEATS}");
    println!(
        "weights  inputs  {:>8} {:>8} {:>8}  int16 is off by",
        KERNELS[0], KERNELS[1], KERNELS[2]
    );
    for kind in PanelKind::ALL {
        let row_bytes = cols / kind.block_elems() * kind.block_bytes();
        let rows = (MATRIX_BYTES / row_bytes).max(1);
        let data = weights(kind, MATRICES * rows * row_bytes, &mut numbers);
        for n in [1usize, 4, 8] {
            let xs: Vec<&[f32]> = inputs[..n].iter().map(|v| v.as_slice()).collect();
            let work = (MATRICES * rows * cols * n) as f64;
            let mut speed = [0.0f64; 3];
            let mut error = 0.0;
            for _ in 0..REPEATS {
                let (want, ns) = run(KERNELS[0], kind, rows, &data, &xs);
                speed[0] = speed[0].max(work / ns);
                let (same, ns) = run(KERNELS[1], kind, rows, &data, &xs);
                speed[1] = speed[1].max(work / ns);
                let bits = |v: &[Vec<f32>]| -> Vec<u32> {
                    v.iter().flatten().map(|x| x.to_bits()).collect()
                };
                assert!(
                    bits(&same) == bits(&want),
                    "{} n={n}: other bits",
                    kind.as_str()
                );
                let (close, ns) = run(KERNELS[2], kind, rows, &data, &xs);
                speed[2] = speed[2].max(work / ns);
                error = relative_error(&close, &want);
            }
            println!(
                "{:<8} {n:>6}  {:>8.1} {:>8.1} {:>8.1}  {:.4} %",
                kind.as_str(),
                speed[0],
                speed[1],
                speed[2],
                error * 100.0
            );
        }
    }
}
