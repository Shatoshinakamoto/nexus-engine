// =============================================================================
// File: crates/nexus-proxy/src/routes/tags.rs
// Purpose: Tags / Model listing endpoint for nexus-proxy (Track 1 - Feature F-04).
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::{json, Value};

use crate::error::ProxyError;
use crate::server::AppState;

/// `GET /v1/nexus/engines`: redacted summary of operator-registered ALR-2 engines (`token` never serialized).
pub async fn registered_engines_handler() -> Result<impl IntoResponse, ProxyError> {
    let engines = match crate::engine_registry::EngineRegistry::from_env() {
        Ok(Some(reg)) => reg.summaries(),
        Ok(None) => Vec::new(),
        Err(e) => return Err(ProxyError::BadRequest(e)),
    };
    Ok(Json(json!({ "engines": engines })))
}

/// `GET /api/tags` handler.
pub async fn tags_handler(State(state): State<AppState>) -> Result<impl IntoResponse, ProxyError> {
    if !state.config.mock_ollama {
        let registered = crate::upstream::registered_models()?;
        if state.config.runtime_url.is_none() && registered.is_empty() {
            // Single upstream: Ollama's answer is passed through unchanged, exactly as before.
            return fetch_ollama_tags(&state).await.map(Json);
        }
        let ollama = fetch_ollama_tags(&state).await;
        // Multi-upstream catalog: native runtime + operator-registered ALR-2 engines + Ollama.
        let runtime = crate::upstream::runtime_models(&state).await;
        return match ollama {
            Ok(val) => Ok(Json(crate::upstream::merge_catalog_with_registered(
                Some(val),
                &runtime,
                &registered,
            ))),
            // SECURITY: fail closed when no upstream has a catalog; when only Ollama is down other
            // upstreams' models are still offered (availability, NIST SC-5) without exposing the Ollama error.
            Err(e) if runtime.is_empty() && registered.is_empty() => Err(e),
            Err(_) => Ok(Json(crate::upstream::merge_catalog_with_registered(
                None,
                &runtime,
                &registered,
            ))),
        };
    }

    // Fixture catalog is available only when mock mode is explicitly enabled.
    Ok(Json(json!({
        "nexus_execution_mode": "mock",
        "models": [
            {
                "name": "llama3.2:latest",
                "model": "llama3.2:latest",
                "modified_at": "2026-11-18T00:00:00.000000000Z",
                "size": 2048000000u64,
                "digest": "sha256:a1b2c3d4e5f60000000000000000000000000000000000000000000000000000",
                "details": {
                    "parent_model": "",
                    "format": "gguf",
                    "family": "llama",
                    "families": ["llama"],
                    "parameter_size": "3.2B",
                    "quantization_level": "Q4_K_M"
                }
            },
            {
                "name": "nomic-embed-text:latest",
                "model": "nomic-embed-text:latest",
                "modified_at": "2026-11-18T00:00:00.000000000Z",
                "size": 274000000u64,
                "digest": "sha256:b2c3d4e5f6a10000000000000000000000000000000000000000000000000000",
                "details": {
                    "parent_model": "",
                    "format": "gguf",
                    "family": "nomic",
                    "families": ["nomic"],
                    "parameter_size": "137M",
                    "quantization_level": "F16"
                }
            }
        ]
    })))
}

/// Reads and checks Ollama's `/api/tags` (fails closed with a generic message on any problem).
async fn fetch_ollama_tags(state: &AppState) -> Result<Value, ProxyError> {
    let upstream_url = format!("{}/api/tags", state.config.ollama_url.trim_end_matches('/'));
    state.gate_upstream(&upstream_url).await?;
    let resp = state
        .http_client
        .get(&upstream_url)
        .send()
        .await
        .map_err(|_| {
            ProxyError::Upstream("Ollama model catalog service unavailable".to_string())
        })?;
    if !resp.status().is_success() {
        return Err(ProxyError::Upstream(format!(
            "Ollama model catalog service returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let val = resp.json::<Value>().await.map_err(|_| {
        ProxyError::Upstream("Ollama model catalog service returned invalid JSON".to_string())
    })?;
    if val.get("models").and_then(Value::as_array).is_none() {
        return Err(ProxyError::Upstream(
            "Ollama model catalog service returned invalid models".to_string(),
        ));
    }
    Ok(val)
}

/// `GET /v1/models`: the models of the runtime, of the registered engines and of Ollama in OpenAI shape, or labeled
/// mock fixtures.
pub async fn openai_models_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    if state.config.mock_ollama {
        return Ok(Json(json!({
            "object": "list",
            "nexus_execution_mode": "mock",
            "data": [
                {
                    "id": "llama3.2:latest",
                    "object": "model",
                    "created": 1763424000u64,
                    "owned_by": "nexus-mock"
                },
                {
                    "id": "nomic-embed-text:latest",
                    "object": "model",
                    "created": 1763424000u64,
                    "owned_by": "nexus-mock"
                }
            ]
        })));
    }

    // The operator's registered engines are part of the catalog here too, as in `/api/tags`; a broken engine list
    // fails closed with the same error.
    let registered = crate::upstream::registered_models()?;
    let ollama = ollama_openai_models(&state).await;
    // NXDB-PC-26: with a runtime configured its models are listed too (as `/api/tags` already does), so
    // `/v1/models` keeps working while Ollama is off. With Ollama alone the answer is exactly Ollama's, as before.
    let runtime = crate::upstream::runtime_models(&state).await;
    if runtime.is_empty() && registered.is_empty() {
        return ollama.map(Json);
    }
    // SECURITY: when only Ollama is down, its error is not passed on (CWE-209); the other upstreams' models still
    // serve (availability, NIST SC-5).
    let merged = merge_openai_models(&runtime, &registered, ollama.ok().as_ref());
    Ok(Json(merged))
}

/// The model list in OpenAI shape over all upstreams, in the order in which requests are routed
/// (`crate::upstream::for_model_checked`): the runtime, then the registered engines, then Ollama.
///
/// `runtime` and `registered` hold catalog entries with a checked `name`; `ollama` is Ollama's own list, or `None`
/// when it did not answer. A name that is listed already is not listed again.
/// SECURITY: a registered engine shows up only as `owned_by: "registered-engine"`; its address and its token are not
/// part of the answer (CWE-200).
fn merge_openai_models(runtime: &[Value], registered: &[Value], ollama: Option<&Value>) -> Value {
    let mut taken = std::collections::HashSet::new();
    let mut data: Vec<Value> = Vec::new();
    for (entries, owner) in [
        (runtime, "nexus-runtime"),
        (registered, "registered-engine"),
    ] {
        for id in entries
            .iter()
            .filter_map(|m| m.get("name").and_then(Value::as_str))
        {
            if taken.insert(id.to_string()) {
                data.push(json!({
                    "id": id,
                    "object": "model",
                    "created": 1763424000u64,
                    "owned_by": owner
                }));
            }
        }
    }
    for m in ollama
        .and_then(|v| v.get("data"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if m.get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| taken.insert(id.to_string()))
        {
            data.push(m.clone());
        }
    }
    json!({ "object": "list", "data": data })
}

/// Ollama's model list in OpenAI shape: its own `/v1/models`, else built from `/api/tags` (fails closed with a
/// generic message on any problem).
async fn ollama_openai_models(state: &AppState) -> Result<Value, ProxyError> {
    let base = state.config.ollama_url.trim_end_matches('/');
    let openai_url = format!("{base}/v1/models");
    state.gate_upstream(&openai_url).await?;
    if let Ok(resp) = state.http_client.get(&openai_url).send().await {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<Value>().await {
                if val.get("data").and_then(Value::as_array).is_some() {
                    return Ok(val);
                }
            }
        }
    }

    // Fallback cleanly to Ollama `/api/tags` when targeting an Ollama server without `/v1/models`.
    let tags_url = format!("{base}/api/tags");
    state.gate_upstream(&tags_url).await?;
    let resp = state.http_client.get(&tags_url).send().await.map_err(|_| {
        ProxyError::Upstream("Upstream model catalog service unavailable".to_string())
    })?;
    if !resp.status().is_success() {
        return Err(ProxyError::Upstream(format!(
            "Upstream model catalog service returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let val = resp.json::<Value>().await.map_err(|_| {
        ProxyError::Upstream("Upstream model catalog returned invalid JSON".to_string())
    })?;
    let models = val.get("models").and_then(Value::as_array).ok_or_else(|| {
        ProxyError::Upstream("Upstream model catalog returned invalid models".to_string())
    })?;
    let data: Vec<Value> = models
        .iter()
        .filter_map(|m| {
            m.get("name")
                .or_else(|| m.get("model"))
                .and_then(Value::as_str)
                .map(|id| {
                    json!({
                        "id": id,
                        "object": "model",
                        "created": 1763424000u64,
                        "owned_by": "ollama-upstream"
                    })
                })
        })
        .collect();
    Ok(json!({
        "object": "list",
        "data": data,
    }))
}

/// `POST /api/show` handler returning model details from live Ollama or labeled mock fixture.
pub async fn api_show_handler(
    State(state): State<AppState>,
    Json(raw_body): Json<Value>,
) -> Result<impl IntoResponse, ProxyError> {
    let model = raw_body
        .get("model")
        .or_else(|| raw_body.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProxyError::BadRequest("Missing or empty 'model' or 'name'".to_string()))?
        .to_string();

    if state.config.mock_ollama {
        let low = model.to_ascii_lowercase();
        let mut caps = Vec::new();
        if low.contains("embed") || low.contains("bge") || low.contains("nomic") {
            caps.push("embedding");
        } else {
            caps.push("completion");
            caps.push("tools");
            if low.contains("vl") || low.contains("vision") || low.contains("llava") {
                caps.push("vision");
            }
            if low.contains("r1") || low.contains("qwq") || low.contains("think") {
                caps.push("thinking");
            }
        }
        return Ok(Json(json!({
            "nexus_execution_mode": "mock",
            "modelfile": format!("# Mock NEXUS Modelfile for {model}"),
            "parameters": "temperature 0.2\nnum_ctx 8192",
            "template": "{{ .Prompt }}",
            "capabilities": caps,
            "details": {
                "format": "gguf",
                "family": "llama",
                "parameter_size": "3.2B",
                "quantization_level": "Q4_K_M"
            },
            "model_info": {
                "general.architecture": "llama",
                "general.basename": model
            }
        })));
    }

    // SECURITY: per-model choice between operator-validated upstreams only (CWE-918); see crate::upstream.
    let upstream = crate::upstream::for_model_checked(&state, &model).await?;
    let upstream_url = format!("{}/api/show", upstream.base());
    state.gate_upstream(&upstream_url).await?;
    let resp = crate::upstream::apply_auth(state.http_client.post(&upstream_url), &upstream)
        .json(&raw_body)
        .send()
        .await
        .map_err(|_| ProxyError::Upstream("Upstream Ollama /api/show unavailable".to_string()))?;
    if !resp.status().is_success() {
        return Err(ProxyError::Upstream(format!(
            "Upstream Ollama /api/show returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let mut val = resp.json::<Value>().await.map_err(|_| {
        ProxyError::Upstream("Upstream Ollama /api/show returned invalid JSON".to_string())
    })?;
    // UNX-API-02: Ensure `/api/show` always surfaces derived Ollama-dialect `capabilities`
    // when an older upstream omits the field.
    if let Some(obj) = val.as_object_mut() {
        if !obj.contains_key("capabilities") {
            let mut derived = Vec::new();
            let tpl = obj.get("template").and_then(Value::as_str).unwrap_or("");
            let fam = obj
                .get("details")
                .and_then(|d| d.get("family"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if fam.contains("bert")
                || fam.contains("nomic")
                || model.to_ascii_lowercase().contains("embed")
            {
                derived.push("embedding");
            } else {
                derived.push("completion");
                if tpl.contains(".Tools") || tpl.contains("tool_call") {
                    derived.push("tools");
                }
                if obj.contains_key("projector_info") {
                    derived.push("vision");
                }
            }
            obj.insert("capabilities".to_string(), json!(derived));
        }
    }
    Ok(Json(val))
}

/// Most loaded models kept from one upstream's `/api/ps` (CWE-400).
const MAX_LOADED_MODELS: usize = 256;
/// Largest `/api/ps` body read from an upstream (CWE-400).
const MAX_PS_BYTES: usize = 4 * 1024 * 1024;
/// Time allowed for one upstream's `/api/ps`, so that a hanging service cannot hide the other one's models.
const PS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Asks one upstream for its loaded models. `label` names it in the error text.
///
/// Security: `base` is an operator-configured upstream and passes the same egress gate as every other call (CWE-918);
/// the body is size-capped (CWE-400) and errors carry no upstream text (CWE-209).
async fn upstream_ps(state: &AppState, base: &str, label: &str) -> Result<Value, ProxyError> {
    let upstream_url = format!("{}/api/ps", base.trim_end_matches('/'));
    state.gate_upstream(&upstream_url).await?;
    let resp = state
        .http_client
        .get(&upstream_url)
        .timeout(PS_TIMEOUT)
        .send()
        .await
        .map_err(|_| ProxyError::Upstream(format!("Upstream {label} /api/ps unavailable")))?;
    if !resp.status().is_success() {
        return Err(ProxyError::Upstream(format!(
            "Upstream {label} /api/ps returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let val = crate::upstream::read_capped(resp, MAX_PS_BYTES)
        .await
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .ok_or_else(|| {
            ProxyError::Upstream(format!("Upstream {label} /api/ps returned invalid JSON"))
        })?;
    if val.get("models").and_then(Value::as_array).is_none() {
        return Err(ProxyError::Upstream(format!(
            "Upstream {label} /api/ps returned invalid models list"
        )));
    }
    Ok(val)
}

/// The models of one `/api/ps` body, each marked with the upstream that holds it.
/// Security: the mark is set here, whatever the upstream sent, and the count is capped (CWE-20, CWE-400).
fn marked_models(body: &Value, upstream: &str) -> Vec<Value> {
    body["models"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["name"].as_str().is_some_and(|n| !n.is_empty()))
        .take(MAX_LOADED_MODELS)
        .cloned()
        .map(|mut m| {
            m["nexus_upstream"] = json!(upstream);
            m
        })
        .collect()
}

/// `GET /api/ps`: the models in memory now.
///
/// Without a native runtime this is Ollama's answer as it is (or the labeled mock fixture). With one, it is the
/// runtime's models followed by Ollama's, each with `nexus_upstream`; a service that does not answer is left out and
/// named in `nexus_unavailable`. It fails only when neither answers. Until 2026-12-26 only Ollama was asked, so models
/// loaded in the runtime never appeared here.
pub async fn api_ps_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    if state.config.mock_ollama {
        return Ok(Json(json!({
            "nexus_execution_mode": "mock",
            "models": []
        })));
    }
    let Some(runtime_url) = state.config.runtime_url.as_deref() else {
        return Ok(Json(
            upstream_ps(&state, &state.config.ollama_url, "Ollama").await?,
        ));
    };
    let (runtime, ollama) = tokio::join!(
        upstream_ps(&state, runtime_url, "NEXUS runtime"),
        upstream_ps(&state, &state.config.ollama_url, "Ollama"),
    );
    let mut unavailable = Vec::new();
    let mut out = match (&runtime, &ollama) {
        (Err(_), Err(_)) => return runtime.map(Json),
        // The runtime's other fields (memory, media engines) stay as they are.
        (Ok(body), _) => body.clone(),
        _ => {
            unavailable.push("runtime");
            json!({})
        }
    };
    let mut models = runtime.map_or_else(|_| Vec::new(), |b| marked_models(&b, "runtime"));
    match ollama {
        Ok(b) => models.extend(marked_models(&b, "ollama")),
        Err(_) => unavailable.push("ollama"),
    }
    out["models"] = Value::Array(models);
    if !unavailable.is_empty() {
        out["nexus_unavailable"] = json!(unavailable);
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FailureMemory, ProxyConfig, ToolCache, Verifier};
    use axum::{http::StatusCode, routing::get, Router};
    use nexus_airlock::Airlock;
    use nexus_store::NexusStore;
    use std::sync::Arc;

    fn test_state(mock_ollama: bool, url: String) -> AppState {
        AppState {
            config: ProxyConfig {
                mock_ollama,
                ollama_url: url,
                ..ProxyConfig::default()
            },
            store: Arc::new(NexusStore::open_in_memory().unwrap()),
            airlock: Arc::new(Airlock::with_threshold(250)),
            cache: Arc::new(ToolCache::new()),
            failure_memory: Arc::new(FailureMemory::new()),
            verifier: Arc::new(Verifier::new()),
            http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
            mcp_gateway: None,
            vision_cache: Default::default(),
            runtime_tuning: Default::default(),
            offline_policy: Default::default(),
        }
    }

    async fn invoke(state: AppState) -> (StatusCode, Value) {
        let response = match tags_handler(State(state)).await {
            Ok(response) => response.into_response(),
            Err(error) => error.into_response(),
        };
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 32768)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn live_catalog_passthrough_and_fail_closed() {
        let cases = [
            (StatusCode::OK, r#"{"models":[{"name":"upstream"}]}"#, true),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"sensitive detail"}"#,
                false,
            ),
            (StatusCode::OK, "not json", false),
            (StatusCode::OK, r#"{"error":"bad response"}"#, false),
            (StatusCode::OK, r#"{"models":{}}"#, false),
        ];
        for (status, body, succeeds) in cases {
            let app = Router::new().route("/api/tags", get(move || async move { (status, body) }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let (code, response) = invoke(test_state(false, url)).await;
            task.abort();
            if succeeds {
                assert_eq!(code, StatusCode::OK);
                assert_eq!(response, serde_json::from_str::<Value>(body).unwrap());
            } else {
                assert_eq!(code, StatusCode::BAD_GATEWAY);
                assert!(response.get("models").is_none());
                assert!(!response.to_string().contains("sensitive detail"));
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let (code, response) = invoke(test_state(false, url)).await;
        assert_eq!(code, StatusCode::BAD_GATEWAY);
        assert!(response.get("models").is_none());
    }

    /// `/v1/models` lists the registered engines' models too, in routing order, each name once and without the
    /// engine's label, address or token.
    #[test]
    fn openai_list_holds_runtime_then_registered_then_ollama() {
        let runtime = [json!({"name": "native-qwen"})];
        let registered = [
            json!({"name": "native-qwen", "nexus_upstream": "local-vllm"}),
            json!({"name": "custom-coder-7b", "nexus_upstream": "local-vllm"}),
        ];
        let ollama = json!({"object": "list", "data": [
            {"id": "custom-coder-7b", "object": "model", "owned_by": "library"},
            {"id": "llama3.2:latest", "object": "model", "owned_by": "library"},
            {"object": "model"}
        ]});
        let got = merge_openai_models(&runtime, &registered, Some(&ollama));
        assert_eq!(got["object"], "list");
        let rows: Vec<(&str, &str)> = got["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["id"].as_str().unwrap(), m["owned_by"].as_str().unwrap()))
            .collect();
        assert_eq!(
            rows,
            [
                ("native-qwen", "nexus-runtime"),
                ("custom-coder-7b", "registered-engine"),
                ("llama3.2:latest", "library")
            ]
        );
        assert!(!got.to_string().contains("local-vllm"));

        // Ollama does not answer: the engines' models are still listed.
        let without = merge_openai_models(&[], &registered, None);
        assert_eq!(without["data"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn mock_catalog_is_labeled() {
        let (code, response) = invoke(test_state(true, "http://127.0.0.1:1".to_string())).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(response["nexus_execution_mode"], "mock");
        assert!(!response["models"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn runtime_models_are_listed_and_survive_an_ollama_outage() {
        let rt_app = Router::new().route(
            "/api/tags",
            get(|| async { r#"{"models":[{"name":"gemma3-4b"},{"name":"bad\u0007"}]}"# }),
        );
        let rt_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rt_url = format!("http://{}", rt_listener.local_addr().unwrap());
        let rt_task = tokio::spawn(async move { axum::serve(rt_listener, rt_app).await.unwrap() });
        let ol_app = Router::new().route(
            "/api/tags",
            get(|| async { r#"{"models":[{"name":"llama3.2:latest"}]}"# }),
        );
        let ol_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ol_url = format!("http://{}", ol_listener.local_addr().unwrap());
        let ol_task = tokio::spawn(async move { axum::serve(ol_listener, ol_app).await.unwrap() });

        let mut st = test_state(false, ol_url);
        st.config.runtime_url = Some(rt_url.clone());
        let (code, response) = invoke(st).await;
        assert_eq!(code, StatusCode::OK);
        let names: Vec<_> = response["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["name"].as_str().unwrap().to_string(),
                    m["nexus_upstream"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("gemma3-4b".to_string(), "runtime".to_string()),
                ("llama3.2:latest".to_string(), "ollama".to_string())
            ]
        );
        ol_task.abort();

        // Ollama gone: the runtime's models are still offered.
        let mut st = test_state(false, "http://127.0.0.1:1".to_string());
        st.config.runtime_url = Some(rt_url);
        let (code, response) = invoke(st).await;
        rt_task.abort();
        assert_eq!(code, StatusCode::OK);
        assert_eq!(response["models"].as_array().unwrap().len(), 1);
    }

    /// Serves a fixed `/api/ps` answer on a free loopback port.
    async fn ps_service(body: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new().route("/api/ps", get(move || async move { body }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, task)
    }

    async fn ps(ollama: &str, runtime: Option<&str>) -> (StatusCode, Value) {
        let mut st = test_state(false, ollama.to_string());
        st.config.runtime_url = runtime.map(str::to_string);
        let response = match api_ps_handler(State(st)).await {
            Ok(r) => r.into_response(),
            Err(e) => e.into_response(),
        };
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// Owner report 2026-12-26: models loaded in the native runtime were missing from the loaded list.
    #[tokio::test]
    async fn loaded_models_of_the_runtime_and_ollama_are_one_list() {
        const DOWN: &str = "http://127.0.0.1:1";
        let (rt, rt_task) = ps_service(
            r#"{"models":[{"name":"qwen","nexus_upstream":"forged"},{"size":1}],"nexus_components":[{"name":"music-musicgen"}]}"#,
        )
        .await;
        let (ol, ol_task) = ps_service(r#"{"models":[{"name":"llama3.2:latest"}]}"#).await;
        let names = |v: &Value| -> Vec<String> {
            v["models"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| {
                    format!(
                        "{}={}",
                        m["nexus_upstream"].as_str().unwrap_or("-"),
                        m["name"].as_str().unwrap()
                    )
                })
                .collect()
        };
        let (code, v) = ps(&ol, Some(&rt)).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(names(&v), ["runtime=qwen", "ollama=llama3.2:latest"]);
        assert_eq!(v["nexus_components"][0]["name"], "music-musicgen");
        assert!(v.get("nexus_unavailable").is_none());

        // One service down: the other one's models stay, and the answer says who is missing.
        let (_, v) = ps(DOWN, Some(&rt)).await;
        assert_eq!(
            (names(&v), &v["nexus_unavailable"]),
            (vec!["runtime=qwen".to_string()], &json!(["ollama"]))
        );
        let (_, v) = ps(&ol, Some(DOWN)).await;
        assert_eq!(
            (names(&v), &v["nexus_unavailable"]),
            (
                vec!["ollama=llama3.2:latest".to_string()],
                &json!(["runtime"])
            )
        );
        // Both down: an error, never an empty list that looks like "nothing is loaded".
        assert!(!ps(DOWN, Some(DOWN)).await.0.is_success());

        // Without a runtime the answer is Ollama's own, unchanged.
        let (_, v) = ps(&ol, None).await;
        assert_eq!(v, json!({"models":[{"name":"llama3.2:latest"}]}));
        assert!(!ps(DOWN, None).await.0.is_success());
        rt_task.abort();
        ol_task.abort();
    }
}
