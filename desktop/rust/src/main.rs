// =============================================================================
// File: desktop/rust/src/main.rs
// Purpose: Tauri 2 entry point for the Rust + React/TypeScript Command Center.
//          Wraps nexus-proxy as a sidecar and exposes the same read-only
//          commands the Electron bridge offers (models, catalog, graph).
// Status: SCAFFOLD — commands are wired but the shell has not been built here
//         (no cargo / webkit2gtk in the build environment). See README.md.
// =============================================================================

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use nexus_desktop_lib::models;

use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Mutex;

use serde::Serialize;
use tauri::State;

/// Handle to the supervised `nexus-proxy` process.
struct ProxyProcess(Mutex<Option<Child>>);

#[derive(Serialize)]
struct Health {
    status: String,
    supervised: bool,
}

#[tauri::command]
fn proxy_health(process: State<'_, ProxyProcess>) -> Health {
    let supervised = process
        .0
        .lock()
        .map(|guard| guard.as_ref().is_some_and(|child| child.id() > 0))
        .unwrap_or(false);
    Health {
        status: if supervised { "ok".into() } else { "stopped".into() },
        supervised,
    }
}

#[tauri::command]
fn scan_models(roots: Option<Vec<String>>) -> Vec<serde_json::Value> {
    let roots = roots.unwrap_or_else(default_roots);
    let mut out = Vec::new();
    for root in roots {
        let (files, _errors) = models::scan_root(&PathBuf::from(root));
        for file in files {
            out.push(serde_json::json!({
                "name": file.name,
                "path": file.path.to_string_lossy(),
                "format": file.format.id(),
                "bytes": file.bytes,
                "convertible": file.convertible,
                "arch": models::arch_hint(&file.name),
            }));
        }
    }
    out
}

fn default_roots() -> Vec<String> {
    let mut roots = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        roots.push(home.join(".ollama/models").to_string_lossy().to_string());
        roots.push(home.join("models").to_string_lossy().to_string());
        roots.push(home.join(".cache/huggingface/hub").to_string_lossy().to_string());
        roots.push(home.join(".lmstudio/models").to_string_lossy().to_string());
    }
    roots
}

/// Spawn `nexus-proxy` on loopback. Uses an argument array — never a shell.
#[tauri::command]
fn start_proxy(process: State<'_, ProxyProcess>, port: Option<u16>) -> Result<bool, String> {
    let mut guard = process.0.lock().map_err(|e| e.to_string())?;
    if guard.is_some() {
        return Ok(true);
    }
    let child = Command::new("nexus-proxy")
        .args(["--host", "127.0.0.1", "--port", &port.unwrap_or(11435).to_string()])
        .env("NEXUS_MOCK_OLLAMA", "1")
        .spawn()
        .map_err(|error| format!("failed to spawn nexus-proxy: {error}"))?;
    *guard = Some(child);
    Ok(true)
}

#[tauri::command]
fn stop_proxy(process: State<'_, ProxyProcess>) -> Result<bool, String> {
    let mut guard = process.0.lock().map_err(|e| e.to_string())?;
    if let Some(mut child) = guard.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(true)
}

fn main() {
    tauri::Builder::default()
        .manage(ProxyProcess(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![
            proxy_health,
            scan_models,
            start_proxy,
            stop_proxy
        ])
        .run(tauri::generate_context!())
        .expect("error while running the NEXUS desktop shell");
}
