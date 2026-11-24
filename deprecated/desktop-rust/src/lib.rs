// =============================================================================
// File: deprecated/desktop-rust/src/lib.rs
// Purpose: Library surface for the Tauri Command Center shell (models, catalog,
//          graph, loopback HTTP proxy client, and supervised child process guard).
// Security:
//   - CWE-918: Loopback-only host and port >= 1 validation for supervised proxy.
//   - CWE-400: Automatic child termination and wait() in `Drop` prevents orphan daemons.
// =============================================================================

pub mod catalog;
pub mod graph;
pub mod models;
pub mod proxy_client;

use std::collections::BTreeMap;
use std::process::{Child, Command};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyLaunchSpec {
    pub host: String,
    pub port: u16,
    pub base_url: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// Validates and builds fixed-argv launch parameters for `nexus-proxy` (no shell interpolation).
pub fn build_proxy_launch_spec(
    host: Option<&str>,
    port: Option<u16>,
    mock_ollama: Option<bool>,
) -> Result<ProxyLaunchSpec, String> {
    let raw_host = host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1");
    let lower = raw_host.to_ascii_lowercase();
    if !matches!(lower.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]") {
        return Err(format!(
            "Refusing non-loopback proxy bind host '{raw_host}' (NIST SC-7)"
        ));
    }
    let port = port.unwrap_or(11435);
    if port == 0 {
        return Err("Proxy port must be >= 1".to_string());
    }
    let clean_host = lower.trim_matches(|c| c == '[' || c == ']').to_string();
    let url_host = if clean_host == "::1" {
        "[::1]".to_string()
    } else {
        clean_host.clone()
    };

    let mock_flag = match mock_ollama {
        Some(true) => "1".to_string(),
        Some(false) => "0".to_string(),
        None => std::env::var("NEXUS_MOCK_OLLAMA").unwrap_or_else(|_| "0".to_string()),
    };

    let mut env = BTreeMap::new();
    env.insert("NEXUS_MOCK_OLLAMA".to_string(), mock_flag);
    for passthrough in ["NEXUS_MOCK_TOOLS", "NEXUS_ALLOW_WRITE_TOOLS", "NEXUS_FS_ROOT"] {
        if let Ok(val) = std::env::var(passthrough) {
            if !val.trim().is_empty() {
                env.insert(passthrough.to_string(), val);
            }
        }
    }

    Ok(ProxyLaunchSpec {
        host: clean_host.clone(),
        port,
        base_url: format!("http://{url_host}:{port}"),
        args: vec![
            "--host".to_string(),
            clean_host,
            "--port".to_string(),
            port.to_string(),
        ],
        env,
    })
}

/// Supervised handle to the child `nexus-proxy` process with leak-free `Drop` reaping.
pub struct ProxyProcess {
    pub child: Mutex<Option<Child>>,
    pub base_url: Mutex<String>,
}

impl Default for ProxyProcess {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyProcess {
    pub fn new() -> Self {
        let initial_url = std::env::var("NEXUS_PROXY_URL")
            .ok()
            .filter(|u| proxy_client::parse_loopback_base_url(u, false).is_ok())
            .unwrap_or_else(|| "http://127.0.0.1:11435".to_string());
        Self {
            child: Mutex::new(None),
            base_url: Mutex::new(initial_url),
        }
    }

    pub fn is_running(&self) -> bool {
        self.child
            .lock()
            .map(|mut guard| {
                if let Some(child) = guard.as_mut() {
                    match child.try_wait() {
                        Ok(None) => true,
                        Ok(Some(_)) | Err(_) => {
                            *guard = None;
                            false
                        }
                    }
                } else {
                    false
                }
            })
            .unwrap_or(false)
    }

    pub fn start(
        &self,
        binary: &str,
        host: Option<&str>,
        port: Option<u16>,
        mock_ollama: Option<bool>,
    ) -> Result<ProxyLaunchSpec, String> {
        let spec = build_proxy_launch_spec(host, port, mock_ollama)?;
        let mut guard = self.child.lock().map_err(|e| e.to_string())?;
        if let Some(child) = guard.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return Ok(spec);
            }
            *guard = None;
        }
        let child = Command::new(binary)
            .args(&spec.args)
            .envs(&spec.env)
            .spawn()
            .map_err(|e| format!("failed to spawn {binary}: {e}"))?;
        *guard = Some(child);
        if let Ok(mut url_guard) = self.base_url.lock() {
            *url_guard = spec.base_url.clone();
        }
        Ok(spec)
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

impl Drop for ProxyProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_launch_spec_loopback_port_and_configurable_mock() {
        assert!(build_proxy_launch_spec(Some("evil.example"), Some(11435), None).is_err());
        assert!(build_proxy_launch_spec(Some("127.0.0.1"), Some(0), None).is_err());

        let spec = build_proxy_launch_spec(Some("localhost"), Some(12435), Some(false)).unwrap();
        assert_eq!(spec.base_url, "http://localhost:12435");
        assert_eq!(spec.env.get("NEXUS_MOCK_OLLAMA").unwrap(), "0");
        assert_eq!(spec.args, vec!["--host", "localhost", "--port", "12435"]);

        let v6 = build_proxy_launch_spec(Some("[::1]"), Some(11435), Some(true)).unwrap();
        assert_eq!(v6.base_url, "http://[::1]:11435");
        assert_eq!(v6.env.get("NEXUS_MOCK_OLLAMA").unwrap(), "1");
    }

    #[test]
    fn dropping_proxy_process_reaps_running_child() {
        let sleeper = Command::new("sh")
            .args(["-c", "sleep 30"])
            .spawn();
        let Ok(child) = sleeper else {
            return;
        };
        let pid = child.id();
        {
            let proc_guard = ProxyProcess::new();
            *proc_guard.child.lock().unwrap() = Some(child);
            assert!(proc_guard.is_running());
        }
        // After Drop ran, `ps` / /proc/<pid> should not remain live
        #[cfg(target_os = "linux")]
        {
            let proc_dir = std::path::PathBuf::from(format!("/proc/{pid}"));
            if proc_dir.exists() {
                let stat = std::fs::read_to_string(proc_dir.join("stat")).unwrap_or_default();
                assert!(
                    stat.is_empty() || stat.contains(" Z "),
                    "expected child process {pid} to be terminated & reaped on Drop"
                );
            }
        }
        let _ = pid;
    }
}
