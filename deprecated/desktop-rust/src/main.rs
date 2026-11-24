// =============================================================================
// File: deprecated/desktop-rust/src/main.rs
// Purpose: Tauri 2 entry point for the Rust + React/TypeScript Command Center.
//          Gated behind `--features native-webview` so headless environments can
//          compile and run `cargo test` cleanly without OS WebKitGTK headers.
// =============================================================================

#![cfg_attr(
    all(feature = "native-webview", not(debug_assertions)),
    windows_subsystem = "windows"
)]

#[cfg(feature = "native-webview")]
mod tauri_app {
    use nexus_desktop_lib::catalog;
    use nexus_desktop_lib::graph::GraphSession;
    use nexus_desktop_lib::models;
    use nexus_desktop_lib::proxy_client::ProxyClient;
    use nexus_desktop_lib::ProxyProcess;
    use serde::Serialize;
    use serde_json::Value;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use tauri::{Manager, State};

    struct GraphState(Mutex<GraphSession>);

    #[derive(Serialize)]
    struct Health {
        status: String,
        supervised: bool,
        base_url: String,
    }

    #[tauri::command]
    fn proxy_health(process: State<'_, ProxyProcess>) -> Health {
        let base_url = process
            .base_url
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "http://127.0.0.1:11435".to_string());
        if let Ok(client) = ProxyClient::new(&base_url, 1500, false) {
            if client.call_action("health", None).is_ok() {
                return Health {
                    status: "ok".into(),
                    supervised: process.is_running(),
                    base_url,
                };
            }
        }
        let supervised = process.is_running();
        Health {
            status: if supervised {
                "starting".into()
            } else {
                "stopped".into()
            },
            supervised,
            base_url,
        }
    }

    #[tauri::command]
    fn scan_models(roots: Option<Vec<String>>) -> Vec<Value> {
        let roots = roots
            .filter(|v| !v.is_empty())
            .unwrap_or_else(default_roots);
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
        if let Ok(raw) = std::env::var("NEXUS_MODEL_DIRS") {
            let custom: Vec<String> = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            if !custom.is_empty() {
                return custom;
            }
        }
        let mut roots = Vec::new();
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let home = PathBuf::from(home);
            roots.push(home.join(".ollama").join("models").to_string_lossy().to_string());
            roots.push(home.join("models").to_string_lossy().to_string());
            roots.push(
                home.join(".cache")
                    .join("huggingface")
                    .join("hub")
                    .to_string_lossy()
                    .to_string(),
            );
            roots.push(home.join(".lmstudio").join("models").to_string_lossy().to_string());
            roots.push(
                home.join(".cache")
                    .join("nexus")
                    .join("models")
                    .to_string_lossy()
                    .to_string(),
            );
        }
        roots
    }

    #[tauri::command]
    fn start_proxy(
        process: State<'_, ProxyProcess>,
        host: Option<String>,
        port: Option<u16>,
        mock_ollama: Option<bool>,
    ) -> Result<bool, String> {
        let binary = std::env::var("NEXUS_PROXY_BIN").unwrap_or_else(|_| "nexus-proxy".to_string());
        process.start(&binary, host.as_deref(), port, mock_ollama)?;
        Ok(true)
    }

    #[tauri::command]
    fn stop_proxy(process: State<'_, ProxyProcess>) -> Result<bool, String> {
        process.stop();
        Ok(true)
    }

    #[tauri::command]
    fn catalog_sources() -> Value {
        catalog::sources_as_json()
    }

    #[tauri::command]
    fn catalog_plan(
        source: String,
        model_ref: String,
        target: Option<String>,
    ) -> Result<Value, String> {
        let plan = catalog::build_pull_plan(&source, &model_ref, target.as_deref())?;
        serde_json::to_value(plan).map_err(|e| e.to_string())
    }

    #[tauri::command]
    fn graph_get(graph_state: State<'_, GraphState>, reload: Option<bool>) -> Result<Value, String> {
        let mut guard = graph_state.0.lock().map_err(|e| e.to_string())?;
        Ok(if reload.unwrap_or(false) {
            guard.reload()
        } else {
            guard.snapshot()
        })
    }

    #[tauri::command]
    fn graph_apply(graph_state: State<'_, GraphState>, op: Value) -> Result<Value, String> {
        let mut guard = graph_state.0.lock().map_err(|e| e.to_string())?;
        Ok(guard.apply(&op))
    }

    #[tauri::command]
    fn proxy_call(
        process: State<'_, ProxyProcess>,
        action: String,
        body: Option<Value>,
    ) -> Value {
        let base_url = process
            .base_url
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "http://127.0.0.1:11435".to_string());
        match ProxyClient::new(&base_url, 30_000, false)
            .and_then(|c| c.call_action(&action, body.as_ref()))
        {
            Ok(resp) => serde_json::json!({
                "ok": true,
                "status": resp.status,
                "data": resp.data,
                "headers": resp.headers,
            }),
            Err(error) => serde_json::json!({
                "ok": false,
                "error": error,
            }),
        }
    }

    pub fn run() {
        tauri::Builder::default()
            .setup(|app| {
                let graph_path = app
                    .path()
                    .app_data_dir()
                    .ok()
                    .map(|dir| dir.join("swarm-graph.json"));
                app.manage(GraphState(Mutex::new(GraphSession::new(graph_path))));
                Ok(())
            })
            .manage(ProxyProcess::new())
            .invoke_handler(tauri::generate_handler![
                proxy_health,
                scan_models,
                start_proxy,
                stop_proxy,
                catalog_sources,
                catalog_plan,
                graph_get,
                graph_apply,
                proxy_call,
            ])
            .run(tauri::generate_context!())
            .expect("error while running the NEXUS desktop shell");
    }
}

#[cfg(feature = "native-webview")]
fn main() {
    tauri_app::run();
}

#[cfg(not(feature = "native-webview"))]
fn main() {
    eprintln!(
        "Built nexus-desktop in headless check mode. Pass '--features native-webview' on systems with OS WebView libraries to run the GUI shell."
    );
}
