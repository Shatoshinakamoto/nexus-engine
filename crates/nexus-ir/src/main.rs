// =============================================================================
// File: crates/nexus-ir/src/main.rs
// Purpose: CLI entrypoint for Track 2 Zero-Copy Universal IR Inspector & Router
//          (`nexus-ir`, Milestone 3).
// Commands:
//   - `nexus-ir inspect <path> [--output <file>]`
//   - `nexus-ir route <manifest.json> --domain <domain>`
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - CWE-209 (Generation of Error Message Containing Sensitive Information):
//     All failures print clean, structured error messages without stack traces
//     or raw panics.
// Dependencies: `clap`, `nexus-ir`, `serde_json`.
// =============================================================================

use clap::{Parser, Subcommand};
use nexus_ir::{inspect_model_file, route_manifest, NexusIrManifest};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "nexus-ir",
    author = "NEXUS Engine Contributors",
    version = "0.1.0",
    about = "Zero-copy Universal IR inspector (.gguf & .safetensors) and CPU Lookahead Router"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Zero-copy inspect a model file (.safetensors or .gguf) and output a .nexus-ir manifest
    Inspect {
        /// Path to the model file (.safetensors or .gguf)
        path: PathBuf,

        /// Optional output file path for the JSON manifest (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Run the CPU Lookahead Router on a .nexus-ir manifest for a specific domain
    Route {
        /// Path to the .nexus-ir manifest JSON file
        manifest: PathBuf,

        /// Operational domain: coding, math, tool_routing, or summarization
        #[arg(short, long)]
        domain: String,
    },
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
        Commands::Inspect { path, output } => {
            if !path.exists() {
                eprintln!("Error: File not found at path '{}'", path.display());
                return ExitCode::FAILURE;
            }

            match inspect_model_file(&path) {
                Ok(manifest) => {
                    let json_str = match serde_json::to_string_pretty(&manifest) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("Error serializing manifest JSON: {}", e);
                            return ExitCode::FAILURE;
                        }
                    };

                    if let Some(out_path) = output {
                        if let Some(parent) = out_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::write(&out_path, json_str) {
                            eprintln!("Error writing manifest to '{}': {}", out_path.display(), e);
                            return ExitCode::FAILURE;
                        }
                    } else {
                        println!("{}", json_str);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error inspecting model file '{}': {}", path.display(), e);
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Route { manifest, domain } => {
            if !manifest.exists() {
                eprintln!("Error: Manifest file not found at '{}'", manifest.display());
                return ExitCode::FAILURE;
            }

            let content = match fs::read_to_string(&manifest) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error reading manifest file: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            let manifest_obj: NexusIrManifest = match serde_json::from_str(&content) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("Error parsing manifest JSON: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            match route_manifest(&manifest_obj, &domain) {
                Ok(decision) => {
                    match serde_json::to_string_pretty(&decision) {
                        Ok(s) => println!("{}", s),
                        Err(e) => {
                            eprintln!("Error serializing routing decision: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error routing manifest: {}", e);
                    ExitCode::FAILURE
                }
            }
        }
    }
}
