//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/engine_allowlist.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: ALR-3 — fail-closed external engine launch-spec validator enforcing
//          command basename allow-listing, shell-free arguments, loopback-only
//          bind hosts, secret-scrubbed environment keys, bounded restarts, and
//          safe health-probe paths, for a supervisor that starts engines (none exists yet).
// Security Controls (CWE-20, CWE-22, CWE-78, CWE-400, CWE-522, CWE-918):
//   - Rejects shell interpreters, path traversal (`..`), shell metacharacters,
//     non-loopback bind addresses, and credential-like env variable names.
// Dependencies: Rust standard library + `serde`.
// =============================================================================

//! Fail-closed allow-list validator for external engine subprocess specs (`ALR-3`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Maximum automatic restarts allowed for a supervised engine (`CWE-400`).
pub const MAX_ENGINE_RESTARTS: u32 = 5;
/// Maximum argument count accepted per engine launch spec (`CWE-400`).
pub const MAX_ENGINE_ARGS: usize = 64;

/// Approved engine command basenames (lowercase comparison, `.exe` stripped).
const ALLOWED_COMMANDS: [&str; 6] = [
    "nexus-runtime",
    "nexus-engine-py",
    "llama-server",
    "ollama",
    "python",
    "python3",
];

/// Launch specification submitted for a supervised alternative engine (`ALR-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineLaunchSpec {
    pub id: String,
    pub command: String,
    pub args: Vec<String>,
    pub bind_host: String,
    pub port: u16,
    pub health_path: String,
    pub max_restarts: u32,
    pub env: BTreeMap<String, String>,
}

fn is_secret_env_name(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    [
        "TOKEN",
        "KEY",
        "SECRET",
        "PASSWORD",
        "CREDENTIAL",
        "COOKIE",
        "AUTH",
    ]
    .iter()
    .any(|needle| up.contains(needle))
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "[::1]" | "localhost")
}

/// Validates `spec` strictly before supervisor launch; returns normalized command basename on success.
pub fn validate_engine_launch_spec(spec: &EngineLaunchSpec) -> Result<String, String> {
    let id = spec.id.trim();
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("engine id must be 1..64 ASCII [A-Za-z0-9._-]".into());
    }
    let cmd = spec.command.trim();
    if cmd.is_empty() || cmd.contains('\0') || cmd.contains("..") {
        return Err("command path is empty or contains traversal/NUL".into());
    }
    let base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "command basename could not be parsed".to_string())?
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    if !ALLOWED_COMMANDS.contains(&stem) {
        return Err(format!("command '{stem}' is not in the engine allow-list"));
    }
    if spec.args.len() > MAX_ENGINE_ARGS {
        return Err("too many command arguments".into());
    }
    for a in &spec.args {
        if a.contains('\0')
            || a.contains('\n')
            || a.contains('\r')
            || a.contains(';')
            || a.contains('|')
            || a.contains('&')
            || a.contains('`')
            || a.contains("$(")
        {
            return Err("argument contains forbidden shell control characters".into());
        }
    }
    if !is_loopback_host(spec.bind_host.trim()) {
        return Err("external engine bind_host must be loopback only".into());
    }
    if spec.port == 0 {
        return Err("engine port must be non-zero".into());
    }
    let hp = spec.health_path.trim();
    if !hp.starts_with('/') || hp.contains("..") || hp.contains('?') || hp.contains('#') {
        return Err("health_path must be a clean absolute path starting with '/'".into());
    }
    if spec.max_restarts > MAX_ENGINE_RESTARTS {
        return Err(format!("max_restarts exceeds cap ({MAX_ENGINE_RESTARTS})"));
    }
    for (k, v) in &spec.env {
        if k.is_empty()
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || is_secret_env_name(k)
        {
            return Err(format!("environment key '{k}' is forbidden or secret-like"));
        }
        if v.contains('\0') {
            return Err("environment value contains NUL byte".into());
        }
    }
    Ok(stem.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_spec() -> EngineLaunchSpec {
        let mut env = BTreeMap::new();
        env.insert("OMP_NUM_THREADS".into(), "4".into());
        EngineLaunchSpec {
            id: "llama-local".into(),
            command: "llama-server.exe".into(),
            args: vec!["--port".into(), "11440".into()],
            bind_host: "127.0.0.1".into(),
            port: 11440,
            health_path: "/health".into(),
            max_restarts: 2,
            env,
        }
    }

    #[test]
    fn accepts_allowlisted_loopback_spec() {
        assert_eq!(
            validate_engine_launch_spec(&good_spec()).unwrap(),
            "llama-server"
        );
    }

    #[test]
    fn refuses_shell_traversal_non_loopback_and_secret_env() {
        let mut s = good_spec();
        s.command = "powershell.exe".into();
        assert!(validate_engine_launch_spec(&s).is_err());

        let mut s = good_spec();
        s.command = "../evil/ollama".into();
        assert!(validate_engine_launch_spec(&s).is_err());

        let mut s = good_spec();
        s.bind_host = "0.0.0.0".into();
        assert!(validate_engine_launch_spec(&s).is_err());

        let mut s = good_spec();
        s.args.push("foo;rm".into());
        assert!(validate_engine_launch_spec(&s).is_err());

        let mut s = good_spec();
        s.env.insert("OPENAI_API_KEY".into(), "sk-secret".into());
        assert!(validate_engine_launch_spec(&s).is_err());

        let mut s = good_spec();
        s.max_restarts = 99;
        assert!(validate_engine_launch_spec(&s).is_err());
    }
}
