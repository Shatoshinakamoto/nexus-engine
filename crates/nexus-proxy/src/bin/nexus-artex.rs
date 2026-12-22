// =============================================================================
// Security references in this file: NIST AC-3, CWE-522, CWE-494, NIST SI-7, CWE-73, CWE-276 (cited in the comments below).
//
// File: crates/nexus-proxy/src/bin/nexus-artex.rs
// Purpose: `nexus-artex` — a small, opt-in command-line client for the arm's-length
//          ARTEX adapter (crate::artex). It lets a developer drive their OWN,
//          separately installed ARTEX from the terminal without writing Rust:
//            nexus-artex status                     show whether it is enabled/configured
//            nexus-artex health                     ping the developer's ARTEX
//            nexus-artex engagement --name N --goal G --target T [--target T2 ...]
//                                                   create an authorized engagement
//            nexus-artex findings                   list findings (read-only)
//            nexus-artex install --repo R --tag V --asset A --sha256 H --out FILE
//                                                   download + SHA-256-verify the dev's
//                                                   own pinned ARTEX release (no run)
//          It talks ONLY to the endpoint the developer configured via env; it bundles
//          nothing offensive and runs nothing itself. ARTEX owns scope and the
//          human-approval gate on every active/offensive step.
// Inputs:  env (NEXUS_ARTEX=1, NEXUS_ARTEX_ENDPOINT, NEXUS_ARTEX_TOKEN,
//          NEXUS_ARTEX_AUTHORIZED; NEXUS_ARTEX_INSTALL=1 for install) and CLI flags.
// Outputs: the ARTEX endpoint's JSON on stdout; errors (never the token) on stderr,
//          non-zero exit. For install, the verified bytes are written to --out.
// Security controls:
//   - NIST AC-3 / CM-7: every subcommand fails closed unless the adapter is enabled and
//     fully configured (the master switch + endpoint + token + authorization assertion).
//   - CWE-522/532: the token is read from env and never printed; errors are the adapter's
//     fixed messages.
//   - CWE-494 / NIST SI-7: install verifies the pinned SHA-256 before writing, and never
//     executes the downloaded file.
//   - CWE-73: --out is written exactly as given by the developer (their own machine);
//     the file is created with 0600 where the platform supports it.
// Dependencies: nexus_proxy::artex, clap, reqwest, tokio, serde_json. No ARTEX code.
// =============================================================================

use clap::{Parser, Subcommand};
use nexus_proxy::artex::{self, ArtexClient, ArtexConfig, Engagement, InstallSpec};

#[derive(Parser, Debug)]
#[command(
    name = "nexus-artex",
    about = "Opt-in CLI for the arm's-length ARTEX adapter (drives your own developer-run ARTEX; authorized use only)",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Show whether the adapter is enabled and fully configured (no secrets printed).
    Status,
    /// Ping the developer's ARTEX health endpoint.
    Health,
    /// Create an authorized engagement on the developer's ARTEX. Requires
    /// NEXUS_ARTEX_AUTHORIZED to be set to the engagement you are authorized for.
    Engagement {
        /// Engagement name.
        #[arg(long)]
        name: String,
        /// Goal, in your words.
        #[arg(long)]
        goal: String,
        /// An in-scope target you are authorized to test. Repeatable.
        #[arg(long = "target", required = true)]
        targets: Vec<String>,
    },
    /// List findings from the developer's ARTEX (read-only).
    Findings,
    /// Download and SHA-256-verify your own pinned ARTEX release (never runs it).
    /// Requires NEXUS_ARTEX_INSTALL=1.
    Install {
        /// owner/repo of your chosen ARTEX source.
        #[arg(long)]
        repo: String,
        /// Release tag.
        #[arg(long)]
        tag: String,
        /// Exact asset file name.
        #[arg(long)]
        asset: String,
        /// Expected lower-case hex SHA-256 of the asset.
        #[arg(long)]
        sha256: String,
        /// Output file to write the verified bytes to.
        #[arg(long)]
        out: std::path::PathBuf,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    // SECURITY (NTI-92): install the workspace aws-lc-rs TLS provider before any HTTPS/TLS client exists, so every
    // connection offers the hybrid X25519MLKEM768 group first (FIPS 203); reqwest has no ring fallback any more.
    nexus_tls::install_default_provider();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(msg) => {
            // SECURITY: `msg` is an adapter error string, which never contains the token.
            eprintln!("nexus-artex: {msg}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    // The ARTEX server is on this computer or the person's own network; the pinned download is on the internet.
    let http = nexus_tls::RoutedClient::new(|b| b).map_err(|e| e.to_string())?;
    match cli.cmd {
        Cmd::Status => {
            let cfg = ArtexConfig::from_env();
            let configured = cfg.is_ok();
            let endpoint = cfg.as_ref().ok().map(|c| c.base().to_string());
            let out = serde_json::json!({
                "enabled": std::env::var(artex::ENABLE_ENV).ok().as_deref() == Some("1"),
                "configured": configured,
                "endpoint": endpoint,
            });
            println!("{out:#}");
            Ok(())
        }
        Cmd::Health => {
            let cfg = ArtexConfig::from_env().map_err(|e| e.to_string())?;
            let v = ArtexClient::new(&cfg, &http)
                .health()
                .await
                .map_err(|e| e.to_string())?;
            println!("{v:#}");
            Ok(())
        }
        Cmd::Engagement {
            name,
            goal,
            targets,
        } => {
            let cfg = ArtexConfig::from_env().map_err(|e| e.to_string())?;
            let eng = Engagement {
                name,
                goal,
                scope_targets: targets,
            };
            let v = ArtexClient::new(&cfg, &http)
                .create_engagement(&eng)
                .await
                .map_err(|e| e.to_string())?;
            println!("{v:#}");
            Ok(())
        }
        Cmd::Findings => {
            let cfg = ArtexConfig::from_env().map_err(|e| e.to_string())?;
            let v = ArtexClient::new(&cfg, &http)
                .findings()
                .await
                .map_err(|e| e.to_string())?;
            println!("{v:#}");
            Ok(())
        }
        Cmd::Install {
            repo,
            tag,
            asset,
            sha256,
            out,
        } => {
            let spec = InstallSpec {
                repo,
                tag,
                asset,
                sha256,
            };
            let bytes = artex::download_pinned(&spec, &http)
                .await
                .map_err(|e| e.to_string())?;
            write_private(&out, &bytes)
                .map_err(|e| format!("could not write {}: {e}", out.display()))?;
            println!(
                "wrote {} bytes to {} (SHA-256 verified; not executed)",
                bytes.len(),
                out.display()
            );
            Ok(())
        }
    }
}

/// Writes `bytes` to `path`, creating it 0600 on Unix (CWE-276: not world-readable).
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)
}
