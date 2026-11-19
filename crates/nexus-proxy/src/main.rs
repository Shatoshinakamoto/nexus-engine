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
    #[arg(long, default_value = "http://127.0.0.1:11434", env = "NEXUS_OLLAMA_URL")]
    pub ollama_url: String,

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

    /// Enables deterministic built-in mock Ollama upstream for headless verification
    #[arg(long)]
    pub mock_ollama: bool,
}

/// Parses common environment boolean spellings without relying on platform-specific
/// shell truthiness. Invalid values fail closed instead of silently selecting a mode.
fn parse_env_bool(value: &str) -> Result<bool, &'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        _ => Err("NEXUS_MOCK_OLLAMA must be one of 1/0, true/false, yes/no, or on/off"),
    }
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
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut args = CliArgs::parse();

    // SECURITY: support Compose's documented 1/0 values and common boolean
    // spellings; an explicit --mock-ollama CLI flag remains an enable override.
    if !args.mock_ollama {
        if let Ok(raw_mock) = std::env::var("NEXUS_MOCK_OLLAMA") {
            args.mock_ollama = parse_env_bool(&raw_mock)
                .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message))?;
        }
    }

    let config: ProxyConfig = args.into();

    println!(
        "Starting nexus-proxy on {}:{} -> upstream {} (mock_ollama: {})",
        config.host, config.port, config.ollama_url, config.mock_ollama
    );

    run_server(config).await
}


#[cfg(test)]
mod tests {
    use super::parse_env_bool;

    #[test]
    fn mock_mode_environment_accepts_common_boolean_spellings() {
        for value in ["1", "true", "TRUE", "yes", "on"] {
            assert_eq!(parse_env_bool(value), Ok(true), "value: {value}");
        }
        for value in ["0", "false", "FALSE", "no", "off", ""] {
            assert_eq!(parse_env_bool(value), Ok(false), "value: {value}");
        }
    }

    #[test]
    fn mock_mode_environment_rejects_ambiguous_values() {
        assert!(parse_env_bool("enabled-ish").is_err());
    }
}
