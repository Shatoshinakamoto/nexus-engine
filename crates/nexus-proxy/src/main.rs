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
// File: crates/nexus-proxy/src/main.rs
// Purpose: CLI entrypoint for the NEXUS HTTP/SSE Reverse Proxy (Track 1 - M2).
// Inputs/Outputs: Parses command-line arguments and launches the Axum server.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection): Default loopback binding.
//   - NIST SP 800-53 CM-6 (Configuration Settings).
// =============================================================================

use clap::Parser;
use nexus_proxy::{run_server, ProxyConfig};

/// Command-line arguments for the `nexus-proxy` binary.
#[derive(Debug, Parser)]
#[command(
    name = "nexus-proxy",
    about = "NEXUS High-Speed HTTP/SSE Reverse Proxy & Middleware Pipeline",
    version
)]
pub struct CliArgs {
    /// Host or IP address to bind (default: 127.0.0.1)
    #[arg(long, default_value = "127.0.0.1", env = "NEXUS_PROXY_HOST")]
    pub host: String,

    /// TCP port to listen on (default: 11435)
    #[arg(long, default_value_t = 11435, env = "NEXUS_PROXY_PORT")]
    pub port: u16,

    /// Upstream Ollama base URL (default: http://127.0.0.1:11434)
    #[arg(
        long,
        default_value = "http://127.0.0.1:11434",
        env = "NEXUS_OLLAMA_URL"
    )]
    pub ollama_url: String,

    /// Optional native NEXUS runtime base URL (for example http://127.0.0.1:11436). When set, chat for the models
    /// the runtime lists goes to the runtime and `/api/tags` lists both upstreams. Same rules as --ollama-url:
    /// HTTP(S), no credentials, loopback unless NEXUS_ALLOW_REMOTE_OLLAMA=1 (then other computers over HTTPS).
    #[arg(long, env = "NEXUS_RUNTIME_URL")]
    pub runtime_url: Option<String>,

    /// Path to SQLite database state file (default: ./nexus_state.db)
    #[arg(long, default_value = "./nexus_state.db", env = "NEXUS_DB_PATH")]
    pub db_path: String,

    /// Token budget for prompt packing (default: 2048)
    #[arg(long, default_value_t = 2048, env = "NEXUS_TOKEN_BUDGET")]
    pub token_budget: usize,

    /// Threshold above which tool outputs are intercepted by Data Airlock (default: 250)
    #[arg(long, default_value_t = 250, env = "NEXUS_AIRLOCK_THRESHOLD")]
    pub airlock_threshold: usize,

    /// Maximum number of tool card engrams routed per turn (default: 5)
    #[arg(long, default_value_t = 5, env = "NEXUS_TOP_K_TOOLS")]
    pub top_k_tools: usize,

    /// Enables deterministic built-in mock Ollama upstream for headless verification.
    ///
    /// Accepts `--mock-ollama`, `--mock-ollama=true/false`, and the
    /// `NEXUS_MOCK_OLLAMA` environment variable with `1/0/true/false`
    /// (`SECURITY`: boolean parsing is explicit so a stray `0` can never
    /// silently enable the mock upstream).
    #[arg(
        long,
        env = "NEXUS_MOCK_OLLAMA",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        default_value = "false",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub mock_ollama: bool,

    /// Optional profile. `p2p-ai` makes the proxy a P2P-AI node backend: token required, only the node's routes,
    /// a fresh session per request, limits; it also allows a non-loopback --host.
    #[arg(long, env = "NEXUS_PROFILE", value_parser = ["p2p-ai"])]
    pub profile: Option<String>,

    /// File holding the P2P-AI bearer token (at least 32 bytes). Required with --profile p2p-ai; a file, never
    /// a command-line value, so the token is not visible in the process list.
    #[arg(long, env = "NEXUS_P2P_TOKEN_FILE")]
    pub p2p_token_file: Option<std::path::PathBuf>,

    /// P2P-AI profile: largest request body in bytes (1 KiB to 64 MiB).
    #[arg(long, env = "NEXUS_P2P_MAX_BODY_BYTES", default_value_t = 4 * 1024 * 1024,
          value_parser = clap::value_parser!(u64).range(1024..=64 * 1024 * 1024))]
    pub p2p_max_body_bytes: u64,

    /// P2P-AI profile: largest max_tokens / num_predict a request may ask for (1 to 131072).
    #[arg(long, env = "NEXUS_P2P_MAX_TOKENS", default_value_t = 4096,
          value_parser = clap::value_parser!(u64).range(1..=131_072))]
    pub p2p_max_tokens: u64,

    /// P2P-AI profile: requests served at once (1 to 256); one more gets HTTP 503.
    #[arg(long, env = "NEXUS_P2P_MAX_CONCURRENT", default_value_t = 8,
          value_parser = clap::value_parser!(u64).range(1..=256))]
    pub p2p_max_concurrent: u64,

    /// Other inference engines on this computer, as a JSON array: `[{"label","url","models"}]` (loopback only unless
    /// remote is allowed). An entry with a `token` is refused here, because other users can read command lines. For an
    /// engine that needs one, set the environment variable NEXUS_REGISTERED_ENGINES to the list instead; this option
    /// wins when both are set.
    // SECURITY: no `env = ...` here, although the variable exists. The help text would print its value with the tokens
    // in it, and the check for tokens could not tell the two sources apart (CWE-214, CWE-532).
    #[arg(long)]
    pub registered_engines: Option<String>,

    /// Serve the 9router endpoint under /r9 (off by default; the same as NEXUS_ROUTER9=1). It reads its settings from
    /// ~/.nexus/router9.json, or from the file in NEXUS_ROUTER9_CONFIG.
    #[arg(long, default_value_t = false)]
    pub router9: bool,
}

impl From<CliArgs> for ProxyConfig {
    fn from(args: CliArgs) -> Self {
        Self {
            host: args.host,
            port: args.port,
            ollama_url: args.ollama_url,
            db_path: args.db_path,
            token_budget: args.token_budget,
            airlock_threshold: args.airlock_threshold,
            top_k_tools: args.top_k_tools,
            mock_ollama: args.mock_ollama,
            // An empty value (for example an empty environment variable) means "no runtime upstream".
            runtime_url: args.runtime_url.filter(|u| !u.trim().is_empty()),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // SECURITY (NTI-92): install the workspace aws-lc-rs TLS provider before any HTTPS/TLS client exists, so every
    // connection offers the hybrid X25519MLKEM768 group first (FIPS 203); reqwest has no ring fallback any more.
    nexus_tls::install_default_provider();
    let args = CliArgs::parse();
    if let Some(raw_engines) = &args.registered_engines {
        let remote = nexus_proxy::engine_registry::RemoteUpstreams::from_env();
        nexus_proxy::engine_registry::EngineRegistry::from_command_line(raw_engines, remote)
            .map_err(|e| format!("invalid --registered-engines: {e}"))?;
        nexus_proxy::engine_registry::EngineRegistry::install_cli_override(
            args.registered_engines.clone(),
        );
    } else {
        // A broken list stops the start here too, not only the first request that needs it.
        nexus_proxy::engine_registry::EngineRegistry::from_env()
            .map_err(|e| format!("invalid NEXUS_REGISTERED_ENGINES: {e}"))?;
    }
    if args.router9 {
        nexus_proxy::server::turn_on_router9();
    }
    // Backend idea 13: the P2P-AI profile, fixed for the life of the process.
    let profile = match args.profile.as_deref() {
        Some(nexus_proxy::p2p_profile::PROFILE_NAME) => {
            let path = args
                .p2p_token_file
                .as_deref()
                .ok_or("--profile p2p-ai needs --p2p-token-file (or NEXUS_P2P_TOKEN_FILE)")?;
            Some(nexus_proxy::p2p_profile::P2pProfile {
                service: "nexus-proxy",
                engine_version: env!("CARGO_PKG_VERSION"),
                allowed_routes: nexus_proxy::p2p_profile::PROXY_ROUTES,
                session_routes: nexus_proxy::p2p_profile::PROXY_SESSION_ROUTES,
                features: nexus_proxy::p2p_profile::PROXY_FEATURES,
                token: nexus_proxy::p2p_profile::read_token_file(path)?,
                max_body_bytes: args.p2p_max_body_bytes as usize,
                max_tokens: args.p2p_max_tokens,
                max_concurrent: args.p2p_max_concurrent as usize,
            })
        }
        _ => None,
    };
    let profile_on = profile.is_some();
    nexus_proxy::p2p_profile::install(profile);
    let config: ProxyConfig = args.into();
    if profile_on {
        println!("nexus-proxy: P2P-AI profile on (token required, node routes only, fresh session per request)");
    }

    println!(
        "Starting nexus-proxy on {}:{} -> upstream {} (mock_ollama: {})",
        config.host, config.port, config.ollama_url, config.mock_ollama
    );
    if let Some(rt) = &config.runtime_url {
        println!("nexus-proxy: native runtime upstream {rt} (its models are routed there)");
    }
    // Said at the start, so that the refusals of the approval gate do not look like a fault (NIST AC-5).
    if nexus_proxy::mcp_nx::exec_gate::enabled()
        && !nexus_proxy::mcp_nx::exec_gate::approver_token_configured()
    {
        println!("nexus-proxy: the approval gate is on, but NEXUS_MCP_NX_APPROVER_TOKEN is not set or is the same as NEXUS_MANAGEMENT_TOKEN; every tool call that writes or deletes is refused");
    }

    run_server(config).await
}
