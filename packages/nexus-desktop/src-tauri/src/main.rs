// =============================================================================
// File: packages/nexus-desktop/src-tauri/src/main.rs
// Purpose: Standalone Tauri v2 desktop launcher entry point for NexusEngineLLM
//          Desktop Studio (Feature F-27).
// Inputs/Outputs: Launches native desktop window targeting the loopback
//                 Studio UI (`http://127.0.0.1:11438`) and manages local
//                 loopback sidecar configuration (`nexus-proxy`, `nexus-runtime`).
// Trust Boundaries: Native OS desktop process <-> WebView UI <-> Loopback HTTP.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection): Loopback-only service URLs.
//   - CWE-78 (Command Injection): Sidecar executables are fixed compile-time
//     constants with static argv arrays (never shell-interpolated).
//   - CWE-918 (SSRF): Rejects any non-loopback endpoint configuration.
//   - OWASP ASVS L2 V14.4: Paired with strict CSP in `tauri.conf.json`.
// Dependencies: `tauri`, `serde`, `serde_json` (standalone Cargo package).
// =============================================================================

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;

/// Fixed loopback Studio UI URL hosted by `@nexus-engine/nexus-desktop`.
pub const DEFAULT_STUDIO_URL: &str = "http://127.0.0.1:11438";

/// Fixed loopback sidecar service endpoints (`NIST SC-7`, `CWE-918`).
#[derive(Debug, Clone, Serialize)]
pub struct SidecarEndpoints {
    pub studio_url: &'static str,
    pub nexus_proxy_url: &'static str,
    pub nexus_runtime_url: &'static str,
    pub ollama_url: &'static str,
}

impl Default for SidecarEndpoints {
    fn default() -> Self {
        Self {
            studio_url: DEFAULT_STUDIO_URL,
            nexus_proxy_url: "http://127.0.0.1:11435",
            nexus_runtime_url: "http://127.0.0.1:11436",
            ollama_url: "http://127.0.0.1:11434",
        }
    }
}

/// Validates that an endpoint URL strictly references a loopback host (`CWE-918`).
pub fn is_loopback_endpoint(url: &str) -> bool {
    // SECURITY: Enforce loopback-only target scheme and host (NIST SC-7, CWE-918).
    let rest = if let Some(r) = url.strip_prefix("http://127.0.0.1:") {
        r
    } else if let Some(r) = url.strip_prefix("http://localhost:") {
        r
    } else if let Some(r) = url.strip_prefix("http://[::1]:") {
        r
    } else {
        return false;
    };
    !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
        && rest.parse::<u16>().is_ok()
}

/// Returns compile-time static CLI arguments for allow-listed local sidecars (`CWE-78`).
pub fn sidecar_launch_args(service_name: &str) -> Option<&'static [&'static str]> {
    match service_name {
        "nexus-proxy" => Some(&[
            "--host",
            "127.0.0.1",
            "--port",
            "11435",
            "--ollama-url",
            "http://127.0.0.1:11434",
        ]),
        "nexus-runtime" => Some(&["serve", "--host", "127.0.0.1", "--port", "11436"]),
        "nexus-desktop" => Some(&[
            "--host",
            "127.0.0.1",
            "--port",
            "11438",
            "--proxy-url",
            "http://127.0.0.1:11435",
            "--runtime-url",
            "http://127.0.0.1:11436",
            "--ollama-url",
            "http://127.0.0.1:11434",
        ]),
        _ => None,
    }
}

/// Tauri IPC command returning verified loopback sidecar endpoints.
#[cfg(feature = "native-webview")]
#[tauri::command]
fn get_sidecar_endpoints() -> SidecarEndpoints {
    SidecarEndpoints::default()
}

/// Tauri IPC command returning allow-listed static sidecar arguments.
#[cfg(feature = "native-webview")]
#[tauri::command]
fn get_sidecar_launch_args(service_name: String) -> Option<Vec<&'static str>> {
    sidecar_launch_args(&service_name).map(|args| args.to_vec())
}

fn main() {
    let endpoints = SidecarEndpoints::default();
    assert!(
        is_loopback_endpoint(endpoints.studio_url)
            && is_loopback_endpoint(endpoints.nexus_proxy_url)
            && is_loopback_endpoint(endpoints.nexus_runtime_url)
            && is_loopback_endpoint(endpoints.ollama_url),
        "Security invariant violated: all sidecar endpoints must bind to loopback (NIST SC-7)"
    );

    #[cfg(feature = "native-webview")]
    {
        tauri::Builder::default()
            .invoke_handler(tauri::generate_handler![
                get_sidecar_endpoints,
                get_sidecar_launch_args
            ])
            .run(tauri::generate_context!())
            .expect("error while running NexusEngineLLM Tauri desktop application");
    }

    #[cfg(not(feature = "native-webview"))]
    {
        println!(
            "NexusEngineLLM Desktop Tauri scaffold ready. Build with native WebView enabled via `cargo tauri build` or launch local Studio server with `npm start --workspace @nexus-engine/nexus-desktop` ({}).",
            endpoints.studio_url
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_loopback_endpoints_and_static_sidecar_allowlist() {
        assert!(is_loopback_endpoint("http://127.0.0.1:11438"));
        assert!(is_loopback_endpoint("http://localhost:11435"));
        assert!(is_loopback_endpoint("http://[::1]:11436"));
        assert!(!is_loopback_endpoint("http://127.0.0.1.evil.com:11438"));
        assert!(!is_loopback_endpoint("https://example.com:443"));
        assert!(sidecar_launch_args("nexus-proxy").is_some());
        assert!(sidecar_launch_args("nexus-runtime").is_some());
        assert!(sidecar_launch_args("nexus-desktop").is_some());
        assert!(sidecar_launch_args("bash -c id").is_none());
    }
}
