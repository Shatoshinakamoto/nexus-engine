// =============================================================================
// File: deprecated/nexus-desktop/src-tauri/src/main.rs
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

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Fixed loopback Studio UI URL hosted by `@nexus-engine/nexus-desktop`.
pub const DEFAULT_STUDIO_URL: &str = "http://127.0.0.1:11438";
pub const DEFAULT_PROXY_URL: &str = "http://127.0.0.1:11435";
pub const DEFAULT_RUNTIME_URL: &str = "http://127.0.0.1:11436";
pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";

/// Loopback sidecar service endpoints (`NIST SC-7`, `CWE-918`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarEndpoints {
    pub studio_url: String,
    pub nexus_proxy_url: String,
    pub nexus_runtime_url: String,
    pub ollama_url: String,
}

impl Default for SidecarEndpoints {
    fn default() -> Self {
        Self {
            studio_url: DEFAULT_STUDIO_URL.to_string(),
            nexus_proxy_url: DEFAULT_PROXY_URL.to_string(),
            nexus_runtime_url: DEFAULT_RUNTIME_URL.to_string(),
            ollama_url: DEFAULT_OLLAMA_URL.to_string(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedStudioSettings {
    proxy_url: Option<String>,
    runtime_url: Option<String>,
    ollama_url: Option<String>,
}

/// Validates that an endpoint URL strictly references a loopback host (`CWE-918`).
pub fn is_loopback_endpoint(url: &str) -> bool {
    // SECURITY: Enforce loopback-only target scheme and host without credentials/userinfo (NIST SC-7, CWE-918).
    let rest = if let Some(r) = url.strip_prefix("http://127.0.0.1:") {
        r
    } else if let Some(r) = url.strip_prefix("http://localhost:") {
        r
    } else if let Some(r) = url.strip_prefix("http://[::1]:") {
        r
    } else if let Some(r) = url.strip_prefix("https://127.0.0.1:") {
        r
    } else if let Some(r) = url.strip_prefix("https://localhost:") {
        r
    } else if let Some(r) = url.strip_prefix("https://[::1]:") {
        r
    } else {
        return false;
    };
    let port_str = rest.split('/').next().unwrap_or("");
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && matches!(port_str.parse::<u16>(), Ok(p) if p >= 1)
}

/// Loads loopback sidecar URLs from a `studio-settings.json` path, falling back cleanly on missing or non-loopback entries.
pub fn resolve_endpoints_from_file(settings_path: Option<&Path>) -> SidecarEndpoints {
    let mut endpoints = SidecarEndpoints::default();
    let Some(path) = settings_path else {
        return endpoints;
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return endpoints;
    };
    let Ok(parsed) = serde_json::from_str::<PersistedStudioSettings>(&raw) else {
        return endpoints;
    };
    if let Some(proxy) = parsed.proxy_url {
        let trimmed = proxy.trim().trim_end_matches('/').to_string();
        if is_loopback_endpoint(&trimmed) {
            endpoints.nexus_proxy_url = trimmed;
        }
    }
    if let Some(runtime) = parsed.runtime_url {
        let trimmed = runtime.trim().trim_end_matches('/').to_string();
        if is_loopback_endpoint(&trimmed) {
            endpoints.nexus_runtime_url = trimmed;
        }
    }
    if let Some(ollama) = parsed.ollama_url {
        let trimmed = ollama.trim().trim_end_matches('/').to_string();
        if is_loopback_endpoint(&trimmed) {
            endpoints.ollama_url = trimmed;
        }
    }
    endpoints
}

/// Discovers the default Studio settings file under `$NEXUS_STUDIO_DATA_DIR` or `~/.nexus-studio`.
pub fn default_studio_settings_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("NEXUS_STUDIO_DATA_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir).join("studio-settings.json"));
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".nexus-studio").join("studio-settings.json"))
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

/// Builds validated launch arguments using persisted loopback URLs (`CWE-78`, `CWE-918`).
pub fn resolved_sidecar_launch_args(
    service_name: &str,
    endpoints: &SidecarEndpoints,
) -> Option<Vec<String>> {
    fn parse_host_port(url: &str, fallback_port: &str) -> (String, String) {
        let stripped = url
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        if let Some(rest) = stripped.strip_prefix("[::1]:") {
            let port = rest.split('/').next().unwrap_or(fallback_port);
            return ("::1".to_string(), port.to_string());
        }
        let mut parts = stripped.split(':');
        let host = parts.next().unwrap_or("127.0.0.1").to_string();
        let port = parts
            .next()
            .and_then(|p| p.split('/').next())
            .filter(|p| !p.is_empty())
            .unwrap_or(fallback_port)
            .to_string();
        (host, port)
    }

    match service_name {
        "nexus-proxy" => {
            if !is_loopback_endpoint(&endpoints.nexus_proxy_url)
                || !is_loopback_endpoint(&endpoints.ollama_url)
            {
                return None;
            }
            let (host, port) = parse_host_port(&endpoints.nexus_proxy_url, "11435");
            Some(vec![
                "--host".into(),
                host,
                "--port".into(),
                port,
                "--ollama-url".into(),
                endpoints.ollama_url.clone(),
            ])
        }
        "nexus-runtime" => {
            if !is_loopback_endpoint(&endpoints.nexus_runtime_url) {
                return None;
            }
            let (host, port) = parse_host_port(&endpoints.nexus_runtime_url, "11436");
            Some(vec!["serve".into(), "--host".into(), host, "--port".into(), port])
        }
        "nexus-desktop" => {
            if !is_loopback_endpoint(&endpoints.studio_url)
                || !is_loopback_endpoint(&endpoints.nexus_proxy_url)
                || !is_loopback_endpoint(&endpoints.nexus_runtime_url)
                || !is_loopback_endpoint(&endpoints.ollama_url)
            {
                return None;
            }
            let (host, port) = parse_host_port(&endpoints.studio_url, "11438");
            Some(vec![
                "--host".into(),
                host,
                "--port".into(),
                port,
                "--proxy-url".into(),
                endpoints.nexus_proxy_url.clone(),
                "--runtime-url".into(),
                endpoints.nexus_runtime_url.clone(),
                "--ollama-url".into(),
                endpoints.ollama_url.clone(),
            ])
        }
        _ => None,
    }
}

/// Tauri IPC command returning verified loopback sidecar endpoints.
#[cfg(feature = "native-webview")]
#[tauri::command]
fn get_sidecar_endpoints() -> SidecarEndpoints {
    resolve_endpoints_from_file(default_studio_settings_path().as_deref())
}

/// Tauri IPC command returning allow-listed sidecar arguments aligned with persisted settings.
#[cfg(feature = "native-webview")]
#[tauri::command]
fn get_sidecar_launch_args(service_name: String) -> Option<Vec<String>> {
    let endpoints = resolve_endpoints_from_file(default_studio_settings_path().as_deref());
    resolved_sidecar_launch_args(&service_name, &endpoints)
}

fn main() {
    let endpoints = resolve_endpoints_from_file(default_studio_settings_path().as_deref());
    assert!(
        is_loopback_endpoint(&endpoints.studio_url)
            && is_loopback_endpoint(&endpoints.nexus_proxy_url)
            && is_loopback_endpoint(&endpoints.nexus_runtime_url)
            && is_loopback_endpoint(&endpoints.ollama_url),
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
            "NexusEngineLLM Desktop Tauri scaffold ready (proxy={}, runtime={}, ollama={}). Build with native WebView enabled via `cargo tauri build` or launch local Studio server with `npm start --workspace @nexus-engine/nexus-desktop` ({}).",
            endpoints.nexus_proxy_url,
            endpoints.nexus_runtime_url,
            endpoints.ollama_url,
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
        assert!(!is_loopback_endpoint("http://127.0.0.1:0"));
        assert!(!is_loopback_endpoint("http://127.0.0.1.evil.com:11438"));
        assert!(!is_loopback_endpoint("https://example.com:443"));
        assert!(sidecar_launch_args("nexus-proxy").is_some());
        assert!(sidecar_launch_args("nexus-runtime").is_some());
        assert!(sidecar_launch_args("nexus-desktop").is_some());
        assert!(sidecar_launch_args("bash -c id").is_none());
    }

    #[test]
    fn resolves_persisted_studio_settings_and_rejects_non_loopback_overrides() {
        let dir = std::env::temp_dir().join(format!(
            "nexus_tauri_settings_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("studio-settings.json");
        fs::write(
            &file,
            r#"{
                "proxyUrl": "http://localhost:12435/",
                "runtimeUrl": "http://169.254.169.254:11436",
                "ollamaUrl": "http://[::1]:11434"
            }"#,
        )
        .unwrap();

        let resolved = resolve_endpoints_from_file(Some(&file));
        assert_eq!(resolved.nexus_proxy_url, "http://localhost:12435");
        assert_eq!(resolved.nexus_runtime_url, DEFAULT_RUNTIME_URL);
        assert_eq!(resolved.ollama_url, "http://[::1]:11434");

        let args = resolved_sidecar_launch_args("nexus-proxy", &resolved).unwrap();
        assert_eq!(
            args,
            vec![
                "--host",
                "localhost",
                "--port",
                "12435",
                "--ollama-url",
                "http://[::1]:11434"
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
