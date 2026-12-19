// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]
// =============================================================================
// File: crates/nexus-ternary-kernels/src/main.rs
// Purpose: CLI entrypoint for Track 2 1.58-Bit Ternary Execution Kernels
//          (`nexus-ternary`, Milestone 3).
// Commands:
//   - `nexus-ternary quantize --rows R --cols C --input <json> [--output <file>]`
//   - `nexus-ternary matmul --rows R --cols C --weights <file> --input <json> [--backend auto|cpu|simd|wgpu]`
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - CWE-209 (Generation of Error Message Containing Sensitive Information):
//     All failures print clean, structured error messages without stack traces
//     or raw panics.
//   - CWE-369 (Divide by Zero prevention): Safe handling when alpha == 0.0.
//   - CWE-125 / CWE-787: Strict validation of dimensions against buffer lengths.
// Dependencies: `clap`, `nexus-ternary-kernels`, `serde_json`.
// =============================================================================

use clap::{Parser, Subcommand};
use nexus_ternary_kernels::{Backend, QuantizedTernaryMatrix};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

#[derive(Parser, Debug)]
#[command(
    name = "nexus-ternary",
    author = "NEXUS Engine Contributors",
    version = "0.1.0",
    about = "1.58-bit ternary quantization and multi-backend zero-skipping matrix multiplication"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Absmean quantize a float weight matrix into 2-bit packed physical storage
    Quantize {
        /// Number of rows
        #[arg(long)]
        rows: usize,

        /// Number of columns
        #[arg(long)]
        cols: usize,

        /// Path to JSON file containing weight matrix
        #[arg(long)]
        input: PathBuf,

        /// Optional output file for quantized JSON manifest
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Perform zero-skipping matrix-vector multiplication
    Matmul {
        /// Number of rows
        #[arg(long)]
        rows: usize,

        /// Number of columns
        #[arg(long)]
        cols: usize,

        /// Path to weights file (raw float JSON or quantized JSON)
        #[arg(long)]
        weights: PathBuf,

        /// Path to input vector x JSON file
        #[arg(long)]
        input: PathBuf,

        /// Execution backend: auto, cpu, simd, or wgpu (defaults to auto)
        #[arg(long, default_value = "auto")]
        backend: String,
    },
}

fn parse_float_array(val: &Value) -> Option<Vec<f32>> {
    match val {
        Value::Array(arr) => {
            if arr.is_empty() {
                return Some(Vec::new());
            }
            if arr[0].is_array() {
                // 2D matrix
                let mut flat = Vec::new();
                for row in arr {
                    if let Value::Array(r) = row {
                        for item in r {
                            flat.push(item.as_f64()? as f32);
                        }
                    } else {
                        return None;
                    }
                }
                Some(flat)
            } else {
                let mut flat = Vec::with_capacity(arr.len());
                for item in arr {
                    flat.push(item.as_f64()? as f32);
                }
                Some(flat)
            }
        }
        Value::Object(map) => {
            if let Some(arr) = map
                .get("weights")
                .or_else(|| map.get("matrix"))
                .or_else(|| map.get("input"))
                .or_else(|| map.get("x"))
            {
                parse_float_array(arr)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    match cli.command {
        Commands::Quantize {
            rows,
            cols,
            input,
            output,
        } => {
            if rows == 0 || cols == 0 {
                eprintln!(
                    "Error: rows ({}) and cols ({}) must be greater than 0",
                    rows, cols
                );
                return ExitCode::FAILURE;
            }

            if !input.exists() {
                eprintln!("Error: Input file '{}' not found", input.display());
                return ExitCode::FAILURE;
            }

            let content = match fs::read_to_string(&input) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error reading input file: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let json_val: Value = match serde_json::from_str(&content) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing input JSON: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let weights = match parse_float_array(&json_val) {
                Some(w) => w,
                None => {
                    eprintln!("Error: Input JSON must be an array of numbers or object containing weights");
                    return ExitCode::FAILURE;
                }
            };

            let Some(expected_elems) = rows.checked_mul(cols) else {
                eprintln!("Error: Matrix dimensions {rows}x{cols} overflow usize");
                return ExitCode::FAILURE;
            };
            if weights.len() != expected_elems {
                eprintln!(
                    "Error: Matrix dimension mismatch: expected {} elements ({}x{}), found {}",
                    expected_elems,
                    rows,
                    cols,
                    weights.len()
                );
                return ExitCode::FAILURE;
            }

            let quantized = match QuantizedTernaryMatrix::quantize(rows, cols, &weights) {
                Ok(q) => q,
                Err(e) => {
                    eprintln!("Quantization error: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let out_json = serde_json::json!({
                "rows": quantized.rows,
                "cols": quantized.cols,
                "alpha": quantized.alpha,
                "scale": quantized.alpha,
                "packed_bytes": quantized.packed_bytes,
                "packed": quantized.packed_bytes,
            });

            let out_str = match serde_json::to_string_pretty(&out_json) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Error serializing quantized JSON: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            if let Some(out_path) = output {
                if let Some(parent) = out_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(e) = fs::write(&out_path, out_str) {
                    eprintln!("Error writing output file: {}", e);
                    return ExitCode::FAILURE;
                }
            } else {
                println!("{}", out_str);
            }

            ExitCode::SUCCESS
        }
        Commands::Matmul {
            rows,
            cols,
            weights,
            input,
            backend,
        } => {
            if rows == 0 || cols == 0 {
                eprintln!(
                    "Error: rows ({}) and cols ({}) must be greater than 0",
                    rows, cols
                );
                return ExitCode::FAILURE;
            }

            let backend_target = match Backend::from_str(&backend) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            if !weights.exists() {
                eprintln!("Error: Weights file '{}' not found", weights.display());
                return ExitCode::FAILURE;
            }
            if !input.exists() {
                eprintln!("Error: Input vector file '{}' not found", input.display());
                return ExitCode::FAILURE;
            }

            let weights_content = match fs::read_to_string(&weights) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error reading weights file: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let weights_json: Value = match serde_json::from_str(&weights_content) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing weights JSON: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let Some(num_elems) = rows.checked_mul(cols) else {
                eprintln!("Error: Matrix dimensions {rows}x{cols} overflow usize");
                return ExitCode::FAILURE;
            };

            // Check if weights_json is already quantized or raw floats
            let matrix = if let Value::Object(ref map) = weights_json {
                if let Some(packed_val) = map.get("packed_bytes").or_else(|| map.get("packed")) {
                    // Already quantized
                    let alpha = map
                        .get("alpha")
                        .or_else(|| map.get("scale"))
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);

                    let packed_bytes: Vec<u8> = match packed_val.as_array() {
                        Some(arr) => {
                            let mut bytes = Vec::with_capacity(arr.len());
                            for v in arr {
                                let Some(n) = v.as_u64().and_then(|n| u8::try_from(n).ok()) else {
                                    eprintln!(
                                        "Error: 'packed_bytes' entries must be integers in 0..=255"
                                    );
                                    return ExitCode::FAILURE;
                                };
                                bytes.push(n);
                            }
                            bytes
                        }
                        None => {
                            eprintln!("Error: 'packed_bytes' must be an array of integers");
                            return ExitCode::FAILURE;
                        }
                    };

                    let expected_bytes = num_elems.div_ceil(4);
                    if packed_bytes.len() != expected_bytes {
                        eprintln!(
                            "Error: Packed bytes length mismatch: expected {} bytes for {}x{} matrix, found {}",
                            expected_bytes, rows, cols, packed_bytes.len()
                        );
                        return ExitCode::FAILURE;
                    }

                    QuantizedTernaryMatrix {
                        rows,
                        cols,
                        alpha,
                        packed_bytes,
                    }
                } else if let Some(floats) = parse_float_array(&weights_json) {
                    if floats.len() != num_elems {
                        eprintln!(
                            "Error: Weight array length mismatch: expected {} elements ({}x{}), found {}",
                            num_elems, rows, cols, floats.len()
                        );
                        return ExitCode::FAILURE;
                    }
                    match QuantizedTernaryMatrix::quantize(rows, cols, &floats) {
                        Ok(q) => q,
                        Err(e) => {
                            eprintln!("Error quantizing weights: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    eprintln!("Error: Unrecognized weights JSON structure");
                    return ExitCode::FAILURE;
                }
            } else if let Some(floats) = parse_float_array(&weights_json) {
                if floats.len() != num_elems {
                    eprintln!(
                        "Error: Weight array length mismatch: expected {} elements ({}x{}), found {}",
                        num_elems, rows, cols, floats.len()
                    );
                    return ExitCode::FAILURE;
                }
                match QuantizedTernaryMatrix::quantize(rows, cols, &floats) {
                    Ok(q) => q,
                    Err(e) => {
                        eprintln!("Error quantizing weights: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                eprintln!("Error: Invalid weights JSON format");
                return ExitCode::FAILURE;
            };

            let input_content = match fs::read_to_string(&input) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error reading input file: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let input_json: Value = match serde_json::from_str(&input_content) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing input JSON: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let x = match parse_float_array(&input_json) {
                Some(v) => v,
                None => {
                    eprintln!("Error: Input JSON must be an array of floats");
                    return ExitCode::FAILURE;
                }
            };

            if x.len() != cols {
                eprintln!(
                    "Error: Input vector length mismatch: expected {} elements, found {}",
                    cols,
                    x.len()
                );
                return ExitCode::FAILURE;
            }

            let y = match matrix.matmul(&x, backend_target) {
                Ok(res) => res,
                Err(e) => {
                    eprintln!("Matmul error: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let out_str = match serde_json::to_string(&y) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Error serializing result vector: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            println!("{}", out_str);
            ExitCode::SUCCESS
        }
    }
}
