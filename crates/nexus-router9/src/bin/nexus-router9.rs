//! File: crates/nexus-router9/src/bin/nexus-router9.rs
//!
//! Purpose: standalone NEXUS 9router endpoint. Point Claude Code (ANTHROPIC_BASE_URL), Hermes / Codex / OpenCode
//! (OpenAI base URL .../v1) at it.
//! Usage: nexus-router9 [--host 127.0.0.1] [--port 20129] [--config PATH] [--print-default-config] [--new-key APP]
//! Security: binds 127.0.0.1 by default. Any other address needs NEXUS_ROUTER9_KEY (model calls) and
//! NEXUS_MANAGEMENT_TOKEN (status, settings, warm pool, benchmark), so without a secret a network gets no more than
//! /health and the built-in provider list (NIST SC-7, AC-3; CWE-306). Requests of web pages are refused (CWE-350,
//! CWE-352).

use clap::Parser;
use std::net::IpAddr;

#[derive(Parser)]
#[command(
    name = "nexus-router9",
    about = "NEXUS 9router port: combos and fallback over local and cloud models"
)]
struct Args {
    /// Address to listen on. Non-loopback needs NEXUS_ROUTER9_KEY and NEXUS_MANAGEMENT_TOKEN.
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Port (9router uses 20128; NEXUS uses 20129 so both can run side by side).
    #[arg(long, default_value_t = 20129)]
    port: u16,
    /// Config file (JSON). Default: $NEXUS_ROUTER9_CONFIG or ~/.nexus/router9.json.
    #[arg(long)]
    config: Option<std::path::PathBuf>,
    /// Print the default config and exit.
    #[arg(long)]
    print_default_config: bool,
    /// Make a key for one app, print it once with the entry for "clients" in the config file, and exit.
    #[arg(long, value_name = "APP")]
    new_key: Option<String>,
}

#[tokio::main]
async fn main() {
    // SECURITY (NTI-92): install the workspace aws-lc-rs TLS provider before any HTTPS/TLS client exists, so every
    // connection offers the hybrid X25519MLKEM768 group first (FIPS 203); reqwest has no ring fallback any more.
    nexus_tls::install_default_provider();
    let a = Args::parse();
    if a.print_default_config {
        println!(
            "{}",
            serde_json::to_string_pretty(&nexus_router9::Config::default()).unwrap_or_default()
        );
        return;
    }
    if let Some(name) = a.new_key {
        match nexus_router9::spend::new_key() {
            Ok(key) => {
                // SECURITY: shown once, never written to a file; the config gets only its SHA-256 (CWE-256).
                println!("Key for the app (shown only now): {key}");
                let entry = serde_json::json!({"name": name, "key_sha256": nexus_router9::spend::key_hash(&key), "models": [], "per_minute": 0});
                println!("Entry for \"clients\": {entry}");
            }
            Err(e) => {
                eprintln!("no key was made: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let ip: IpAddr = match a.host.parse() {
        Ok(ip) => ip,
        Err(_) => {
            eprintln!("--host must be an IP address");
            std::process::exit(2);
        }
    };
    // SECURITY: refuse a network bind without both secrets (CWE-306). The key guards the model calls; the settings and
    // the pool ask for the management token, and only when one is set, so without it they would be open to the network.
    if !ip.is_loopback() {
        for name in ["NEXUS_ROUTER9_KEY", "NEXUS_MANAGEMENT_TOKEN"] {
            if std::env::var(name).map_or(true, |k| k.len() < 16) {
                eprintln!("refusing to listen on {ip} without {name} (16+ characters)");
                std::process::exit(2);
            }
        }
    }
    let path = a.config.unwrap_or_else(nexus_router9::default_config_path);
    let cfg = match nexus_router9::load_config(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config {}: {e}", path.display());
            std::process::exit(2);
        }
    };
    let state = nexus_router9::AppState::new(cfg, Some(path.clone()));
    let app = nexus_router9::build_standalone_router(state);
    let listener = match tokio::net::TcpListener::bind((ip, a.port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on {ip}:{}: {}", a.port, e.kind());
            std::process::exit(1);
        }
    };
    eprintln!(
        "nexus-router9 listening on http://{ip}:{} (config {})",
        a.port,
        path.display()
    );
    // LAT-P2: TCP_NODELAY on accepted sockets so streamed chunks leave at once (same bytes, timing only).
    if let Err(e) = axum::serve(listener, app).tcp_nodelay(true).await {
        eprintln!("server stopped: {e}");
        std::process::exit(1);
    }
}
