// =============================================================================
// File: crates/nexus-runtime/tests/nti79_lmstudio_ws.rs
// Purpose: Proves NTI-79 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the opt-in WebSocket subset of the
//          LM Studio SDK protocol on the native runtime speaks the frames the MIT-licensed SDK sends and expects
//          (docs/research/nti-items/08-lmstudio-sdk-protocol.md): the authentication packet, `rpcCall` /
//          `rpcResult` / `rpcError`, `channelCreate` / `channelSend` / `channelClose` / `channelError`,
//          `keepAlive` / `keepAliveAck`, model load (`getOrLoad`, `loadModel`), `predict` with `cancel`, tokenize,
//          countTokens, listLoaded, getModelInfo, unloadModel, and the `system` namespace.
//          Also proves the refusals: off by default, cross-origin pages, wrong passkeys, non-auth first frames,
//          unknown message types, tool settings, file parts and namespace mix-ups.
// Inputs/Outputs: a synthetic model compiled into a scratch directory under CARGO_TARGET_TMPDIR (removed on drop),
//                 a server on 127.0.0.1 with an OS-assigned port. No network beyond loopback, no real weights.
//                 The real `@lmstudio/sdk` run is the gate script scripts/research/nti79_sdk_examples.mjs.
// Security controls exercised: NIST CM-7 (off by default), CWE-1385 / CWE-346 (Origin refused before upgrade),
//   CWE-306 (passkey = management token), CWE-20 (strict frames, refused settings), CWE-22 (model names checked).
// Dependencies: nexus_runtime, nexus_ollama fixture builders, tokio-tungstenite =0.24.0 + reqwest + tokio (existing
//               dev-dependencies).
// =============================================================================

use futures_util::{SinkExt, StreamExt};
use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;

/// Test-only management token (not a secret: it guards a loopback server that lives for one test).
const TOKEN: &str = "nti79-test-token";

/// The layer's switch is a process-wide environment variable, so tests that flip it run one at a time.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nti79_{tag}_{}", std::process::id())),
    )
}

/// Compiles the synthetic dense model to `<dir>/models/tiny.nexus` and returns the models directory.
fn build_model(dir: &Path) -> PathBuf {
    let models = dir.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&src, &models.join("tiny.nexus"), &opts).unwrap();
    models
}

/// Starts the runtime (with the management token when `token` is true) and returns `host:port`.
async fn serve(dir: &Path, token: bool) -> String {
    let models = build_model(dir);
    let mut state = RuntimeAppState::new(&models, Some(512));
    if token {
        state.management_token = Some(TOKEN.to_string());
    }
    let app = build_router(Arc::new(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr.to_string()
}

fn set_switch(on: bool) {
    if on {
        std::env::set_var("NEXUS_LMSTUDIO_API", "1");
    } else {
        std::env::remove_var("NEXUS_LMSTUDIO_API");
    }
}

/// Opens `ws://addr/path`, optionally with a browser `Origin`. `Err(status)` when the upgrade is refused.
async fn connect(addr: &str, path: &str, origin: Option<&str>) -> Result<Ws, u16> {
    let mut rq = format!("ws://{addr}{path}").into_client_request().unwrap();
    if let Some(o) = origin {
        rq.headers_mut().insert("origin", o.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(rq).await {
        Ok((s, _)) => Ok(s),
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("ws connect: {e}"),
    }
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(WsMsg::Text(v.to_string())).await.unwrap();
}

/// Next JSON frame, or `None` when the server closed the socket. Fails the test after 120 s.
async fn recv(ws: &mut Ws) -> Option<Value> {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(120), ws.next())
            .await
            .expect("frame within 120 s");
        match m {
            Some(Ok(WsMsg::Text(t))) => return Some(serde_json::from_str(&t).unwrap()),
            Some(Ok(WsMsg::Ping(_) | WsMsg::Pong(_))) => continue,
            _ => return None,
        }
    }
}

/// Sends the SDK's authentication packet and returns the server's answer.
async fn auth(ws: &mut Ws, passkey: &str) -> Value {
    send(
        ws,
        json!({"authVersion": 1, "clientIdentifier": "guest:test", "clientPasskey": passkey}),
    )
    .await;
    recv(ws).await.expect("auth answer")
}

/// Opens and authenticates a namespace socket with the test token.
async fn open(addr: &str, ns: &str) -> Ws {
    let mut ws = connect(addr, ns, None).await.expect("upgrade");
    assert_eq!(auth(&mut ws, TOKEN).await, json!({"success": true}));
    ws
}

/// One RPC round trip (`rpcResult` or `rpcError` frame, skipping nothing: the tests run one call at a time).
async fn rpc(ws: &mut Ws, call_id: i64, endpoint: &str, parameter: Value) -> Value {
    send(
        ws,
        json!({"type": "rpcCall", "endpoint": endpoint, "callId": call_id, "parameter": parameter}),
    )
    .await;
    let v = recv(ws).await.expect("rpc answer");
    assert_eq!(v["callId"], call_id, "{v}");
    v
}

/// Runs a channel to its end and returns the `channelSend` messages plus the final frame
/// (`channelClose` or `channelError`).
async fn run_channel(ws: &mut Ws, id: i64, endpoint: &str, param: Value) -> (Vec<Value>, Value) {
    send(ws, json!({"type": "channelCreate", "endpoint": endpoint, "channelId": id, "creationParameter": param})).await;
    let mut msgs = Vec::new();
    loop {
        let v = recv(ws).await.expect("channel frame");
        assert_eq!(v["channelId"], id, "{v}");
        match v["type"].as_str() {
            Some("channelSend") => msgs.push(v["message"].clone()),
            Some("channelClose" | "channelError") => return (msgs, v),
            other => panic!("unexpected frame {other:?}: {v}"),
        }
    }
}

fn tiny_ref() -> Value {
    json!({"type": "instanceReference", "instanceReference": "tiny"})
}

/// The SDK's predict creation parameter (README example shape), with the given config fields.
fn predict_param(text: &str, fields: Value) -> Value {
    json!({
        "modelSpecifier": tiny_ref(),
        "history": {"messages": [{"role": "user", "content": [{"type": "text", "text": text}]}]},
        "predictionConfigStack": {"layers": [{"layerName": "apiOverride", "config": {"fields": fields}}]},
        "ignoreServerSessionConfig": true
    })
}

/// NIST CM-7: with the switch unset the namespaces answer 404, upgrade or not.
#[tokio::test]
async fn the_sockets_are_off_unless_switched_on() {
    let _g = ENV_LOCK.lock().await;
    set_switch(false);
    let s = scratch("off");
    let addr = serve(&s.0, true).await;
    for ns in ["/llm", "/embedding", "/system"] {
        assert_eq!(connect(&addr, ns, None).await.err(), Some(404), "{ns}");
        let r = nexus_tls::http_get(format!("http://{addr}{ns}"))
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{ns}");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["error"]["type"], "not_enabled");
    }
}

/// CWE-1385 / CWE-346 / CWE-306 / CWE-20: cross-origin pages, wrong passkeys, a non-auth first frame and unknown
/// message types are refused; native clients without an Origin, and local app origins, are let in.
#[tokio::test]
async fn cross_origin_pages_wrong_passkeys_and_bad_frames_are_refused() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("refuse");
    let addr = serve(&s.0, true).await;

    // SECURITY (CWE-1385): a web page on another site cannot open the socket (browsers send no preflight).
    assert_eq!(
        connect(&addr, "/llm", Some("https://evil.example"))
            .await
            .err(),
        Some(403)
    );
    assert_eq!(
        connect(&addr, "/system", Some("null")).await.err(),
        Some(403)
    );
    // A local app origin is allowed to upgrade (it still has to authenticate).
    let mut ws = connect(&addr, "/system", Some("http://localhost:5173"))
        .await
        .expect("local origin");
    assert_eq!(auth(&mut ws, TOKEN).await["success"], true);

    // A plain GET without upgrade headers is told to upgrade.
    let r = nexus_tls::http_get(format!("http://{addr}/llm"))
        .await
        .unwrap();
    assert_eq!(r.status(), 426);

    // SECURITY (CWE-306): the wrong passkey is refused and the socket closed; the answer never echoes the value.
    let mut ws = connect(&addr, "/llm", None).await.unwrap();
    let v = auth(&mut ws, "wrong-passkey").await;
    assert_eq!(v["success"], false);
    assert!(!v.to_string().contains("wrong-passkey"));
    assert!(recv(&mut ws).await.is_none(), "closed after a failed auth");

    // The SDK `apiToken` form only works when the management token has LM Studio's shape (not this one).
    let mut ws = connect(&addr, "/llm", None).await.unwrap();
    send(
        &mut ws,
        json!({"authVersion": 1, "clientIdentifier": "nti79-te", "clientPasskey": "st-token"}),
    )
    .await;
    assert_eq!(recv(&mut ws).await.unwrap()["success"], false);

    // SECURITY (CWE-20): a first frame that is not the auth packet ends the session.
    let mut ws = connect(&addr, "/llm", None).await.unwrap();
    send(&mut ws, json!({"type": "keepAlive"})).await;
    assert_eq!(recv(&mut ws).await.unwrap()["success"], false);
    assert!(recv(&mut ws).await.is_none());

    // SECURITY (CWE-20): after auth, an unknown message type closes the socket.
    let mut ws = open(&addr, "/llm").await;
    send(&mut ws, json!({"type": "keepAlive"})).await;
    assert_eq!(
        recv(&mut ws).await.unwrap(),
        json!({"type": "keepAliveAck"})
    );
    send(&mut ws, json!({"type": "pdsOpen", "id": 1})).await;
    assert!(
        recv(&mut ws).await.is_none(),
        "unknown frame type closes the socket"
    );
}

/// The `system` namespace: version, the downloaded-model list in the SDK's `modelInfo` shape, keepAlive, and
/// `rpcError` for everything NEXUS does not serve.
#[tokio::test]
async fn the_system_namespace_lists_models_with_sdk_shapes() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("system");
    let addr = serve(&s.0, true).await;
    let mut ws = open(&addr, "/system").await;

    let v = rpc(&mut ws, 0, "version", Value::Null).await;
    assert_eq!(v["type"], "rpcResult");
    assert!(v["result"]["version"]
        .as_str()
        .is_some_and(|x| !x.is_empty()));
    assert!(v["result"]["build"].is_u64());

    let v = rpc(&mut ws, 1, "listDownloadedModels", Value::Null).await;
    let list = v["result"].as_array().expect("model list");
    let tiny = list
        .iter()
        .find(|m| m["modelKey"] == "tiny")
        .expect("tiny listed");
    assert_eq!(tiny["type"], "llm");
    assert_eq!(
        tiny["format"], "gguf",
        "native models report LM Studio's gguf format name (documented)"
    );
    assert!(tiny["sizeBytes"].as_u64().unwrap() > 0);
    assert_eq!(tiny["vision"], false);
    assert_eq!(tiny["trainedForToolUse"], false);
    assert!(tiny["deviceIdentifier"].is_null());
    // SECURITY (CWE-200): no absolute host path is reported.
    let path = tiny["path"].as_str().unwrap();
    assert!(!path.starts_with('/') && !path.contains(":\\"), "{path}");
    assert!(!tiny.to_string().contains(env!("CARGO_TARGET_TMPDIR")));

    send(&mut ws, json!({"type": "keepAlive"})).await;
    assert_eq!(recv(&mut ws).await.unwrap()["type"], "keepAliveAck");

    let v = rpc(&mut ws, 2, "notify", json!({"title": "x"})).await;
    assert_eq!(v["type"], "rpcError");
    assert!(v["error"]["title"]
        .as_str()
        .unwrap()
        .contains("not supported by NEXUS"));

    // Signals (live model lists) are not served: the subscription gets a signalError, the socket stays open.
    send(&mut ws, json!({"type": "signalSubscribe", "endpoint": "alive", "subscribeId": 7, "creationParameter": null}))
        .await;
    let v = recv(&mut ws).await.unwrap();
    assert_eq!(v["type"], "signalError");
    assert_eq!(v["subscribeId"], 7);
    assert_eq!(
        rpc(&mut ws, 3, "version", Value::Null).await["type"],
        "rpcResult"
    );
}

/// The README flow: `client.llm.model("tiny")` (getOrLoad), `.respond(...)` (predict), then the model RPCs and
/// unload. Fragments carry LM Studio's fields; `success` carries stats with a stop reason and token counts.
#[tokio::test]
async fn get_or_load_predict_tokenize_and_unload_follow_the_sdk_flow() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("llm");
    let addr = serve(&s.0, true).await;
    let mut ws = open(&addr, "/llm").await;

    // getOrLoad on a model that is not loaded: startLoading, loadProgress, loadSuccess, channelClose.
    let (msgs, end) = run_channel(
        &mut ws,
        0,
        "getOrLoad",
        json!({"identifier": "tiny", "loadConfigStack": {"layers": []}}),
    )
    .await;
    assert_eq!(end["type"], "channelClose", "{end}");
    let kinds: Vec<&str> = msgs.iter().map(|m| m["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["startLoading", "loadProgress", "loadSuccess"]);
    let info = msgs[2]["info"].clone();
    assert_eq!(info["identifier"], "tiny");
    assert_eq!(info["instanceReference"], "tiny");
    assert!(info["contextLength"].as_u64().unwrap() > 0);
    assert!(info["ttlMs"].is_null());

    // getOrLoad again: alreadyLoaded.
    let (msgs, _) = run_channel(
        &mut ws,
        1,
        "getOrLoad",
        json!({"identifier": "tiny", "loadConfigStack": {"layers": []}}),
    )
    .await;
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["type"], "alreadyLoaded");

    // Model RPCs.
    let v = rpc(&mut ws, 10, "listLoaded", Value::Null).await;
    assert_eq!(v["result"][0]["identifier"], "tiny");
    let v = rpc(
        &mut ws,
        11,
        "getModelInfo",
        json!({"specifier": tiny_ref(), "throwIfNotFound": true}),
    )
    .await;
    assert_eq!(v["result"]["modelKey"], "tiny");
    let v = rpc(
        &mut ws,
        12,
        "tokenize",
        json!({"specifier": tiny_ref(), "inputString": "hello there"}),
    )
    .await;
    let tokens = v["result"]["tokens"].as_array().expect("tokens").len();
    assert!(tokens > 0);
    let v = rpc(
        &mut ws,
        13,
        "countTokens",
        json!({"specifier": tiny_ref(), "inputString": "hello there"}),
    )
    .await;
    assert_eq!(v["result"]["tokenCount"].as_u64(), Some(tokens as u64));
    // getLoadConfig reports the context length under LM Studio's key (the SDK's getContextLength() reads it).
    let v = rpc(
        &mut ws,
        14,
        "getLoadConfig",
        json!({"specifier": tiny_ref()}),
    )
    .await;
    let field = &v["result"]["fields"][0];
    assert_eq!(field["key"], "llm.load.contextLength");
    assert_eq!(field["value"], info["contextLength"]);
    // `client.llm.model()` with no key: an empty query means "any loaded model".
    let any = json!({"type": "query", "query": {}});
    let v = rpc(
        &mut ws,
        16,
        "getModelInfo",
        json!({"specifier": any, "throwIfNotFound": true}),
    )
    .await;
    assert_eq!(v["result"]["identifier"], "tiny");
    let vision = json!({"type": "query", "query": {"vision": true}});
    let v = rpc(
        &mut ws,
        17,
        "getModelInfo",
        json!({"specifier": vision, "throwIfNotFound": false}),
    )
    .await;
    assert!(
        v.get("result").is_none(),
        "NEXUS never claims a vision model here"
    );
    // applyPromptTemplate renders the runtime's own chat template.
    let history = json!({"messages": [{"role": "user", "content": [{"type": "text", "text": "hello there"}]}]});
    let v = rpc(
        &mut ws,
        18,
        "applyPromptTemplate",
        json!({"specifier": tiny_ref(), "history": history, "predictionConfigStack": {"layers": []}, "opts": {}}),
    )
    .await;
    assert!(
        v["result"]["formatted"]
            .as_str()
            .unwrap()
            .contains("hello there"),
        "{v}"
    );
    // SECURITY (CWE-22): a path-shaped model name is refused.
    let bad = json!({"type": "instanceReference", "instanceReference": "../../etc/passwd"});
    let v = rpc(
        &mut ws,
        15,
        "getModelInfo",
        json!({"specifier": bad, "throwIfNotFound": false}),
    )
    .await;
    assert_eq!(v["type"], "rpcError");

    // predict: fragments, then success with stats; the channel closes.
    let fields = json!([
        {"key": "llm.prediction.temperature", "value": 0},
        {"key": "llm.prediction.maxPredictedTokens", "value": {"checked": true, "value": 8}}
    ]);
    let (msgs, end) =
        run_channel(&mut ws, 2, "predict", predict_param("hello there", fields)).await;
    assert_eq!(end["type"], "channelClose", "{end}");
    let (last, frags) = msgs.split_last().unwrap();
    assert!(!frags.is_empty(), "at least one fragment");
    for f in frags {
        assert_eq!(f["type"], "fragment");
        let fr = &f["fragment"];
        assert!(fr["content"].is_string());
        assert!(fr["tokensCount"].is_u64());
        assert_eq!(fr["containsDrafted"], false);
        assert_eq!(fr["reasoningType"], "none");
        assert_eq!(fr["isStructural"], false);
    }
    assert_eq!(last["type"], "success");
    let stats = &last["stats"];
    let reason = stats["stopReason"].as_str().unwrap();
    assert!(
        ["eosFound", "maxPredictedTokensReached"].contains(&reason),
        "{reason}"
    );
    let predicted = stats["predictedTokensCount"].as_u64().unwrap();
    assert!((1..=8).contains(&predicted), "{predicted}");
    assert_eq!(
        stats["totalTokensCount"].as_u64().unwrap(),
        stats["promptTokensCount"].as_u64().unwrap() + predicted
    );
    assert!(stats["timeToFirstTokenSec"].as_f64().unwrap() >= 0.0);
    assert_eq!(last["modelInfo"]["identifier"], "tiny");
    assert_eq!(
        last["loadModelConfig"]["fields"][0]["key"],
        "llm.load.contextLength"
    );

    // A handle from `client.llm.model()` (no key) predicts on the loaded model.
    let mut anyp = predict_param(
        "hello there",
        json!([{"key": "llm.prediction.maxPredictedTokens", "value": {"checked": true, "value": 2}}]),
    );
    anyp["modelSpecifier"] = json!({"type": "query", "query": {}});
    let (msgs, end) = run_channel(&mut ws, 3, "predict", anyp).await;
    assert_eq!(end["type"], "channelClose", "{end}");
    assert_eq!(msgs.last().unwrap()["modelInfo"]["identifier"], "tiny");

    // unloadModel answers `undefined` (no `result` key); the model is gone from listLoaded.
    let v = rpc(&mut ws, 20, "unloadModel", json!({"identifier": "tiny"})).await;
    assert_eq!(v["type"], "rpcResult");
    assert!(v.get("result").is_none(), "{v}");
    assert_eq!(
        rpc(&mut ws, 21, "listLoaded", Value::Null).await["result"],
        json!([])
    );
    let v = rpc(
        &mut ws,
        22,
        "getModelInfo",
        json!({"specifier": tiny_ref(), "throwIfNotFound": false}),
    )
    .await;
    assert!(v.get("result").is_none(), "not loaded: undefined");
    let v = rpc(&mut ws, 23, "unloadModel", json!({"identifier": "tiny"})).await;
    assert_eq!(v["type"], "rpcError");
}

/// `loadModel` (as `lms load` sends it), the SDK `cancel` message, and predict refusals.
#[tokio::test]
async fn load_model_cancel_and_predict_refusals() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("cancel");
    let addr = serve(&s.0, true).await;
    let mut ws = open(&addr, "/llm").await;

    // NEXUS keeps one instance per model: a custom instance name is refused, the plain load works.
    let (_, end) = run_channel(
        &mut ws,
        0,
        "loadModel",
        json!({"modelKey": "tiny", "identifier": "my-copy", "loadConfigStack": {"layers": []}}),
    )
    .await;
    assert_eq!(end["type"], "channelError");
    let (msgs, end) = run_channel(
        &mut ws,
        1,
        "loadModel",
        json!({"modelKey": "tiny", "loadConfigStack": {"layers": []}}),
    )
    .await;
    assert_eq!(end["type"], "channelClose", "{end}");
    let kinds: Vec<&str> = msgs.iter().map(|m| m["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["resolved", "progress", "success"]);
    // A model that is not in the models folder is refused (nothing is downloaded).
    let (_, end) = run_channel(
        &mut ws,
        2,
        "loadModel",
        json!({"modelKey": "not-here", "loadConfigStack": {"layers": []}}),
    )
    .await;
    assert_eq!(end["type"], "channelError");

    // cancel: sent right after channelCreate; the prediction ends with stopReason userStopped.
    send(
        &mut ws,
        json!({"type": "channelCreate", "endpoint": "predict", "channelId": 3,
               "creationParameter": predict_param("hello there", json!([]))}),
    )
    .await;
    send(
        &mut ws,
        json!({"type": "channelSend", "channelId": 3, "message": {"type": "cancel"}, "ackId": 5}),
    )
    .await;
    let mut saw_ack = false;
    let success = loop {
        let v = recv(&mut ws).await.expect("frame");
        match (v["type"].as_str(), v["message"]["type"].as_str()) {
            (Some("channelAck"), _) => {
                assert_eq!(v["ackId"], 5);
                saw_ack = true;
            }
            (Some("channelSend"), Some("success")) => break v["message"].clone(),
            (Some("channelSend"), _) => {}
            other => panic!("unexpected {other:?}: {v}"),
        }
    };
    assert!(saw_ack, "channelSend with ackId is acknowledged");
    assert_eq!(success["stats"]["stopReason"], "userStopped");
    assert_eq!(recv(&mut ws).await.unwrap()["type"], "channelClose");

    // SECURITY (CWE-20): tools, file parts, tool roles and out-of-range settings are refused, not ignored.
    let tools =
        json!([{"key": "llm.prediction.tools", "value": {"type": "toolArray", "tools": []}}]);
    let (_, end) = run_channel(&mut ws, 4, "predict", predict_param("hi", tools)).await;
    assert_eq!(end["type"], "channelError");
    assert!(end["error"]["title"]
        .as_str()
        .unwrap()
        .contains("not supported"));
    let mut file = predict_param("hi", json!([]));
    file["history"]["messages"][0]["content"] =
        json!([{"type": "file", "fileType": "image", "identifier": "f1"}]);
    assert_eq!(
        run_channel(&mut ws, 5, "predict", file).await.1["type"],
        "channelError"
    );
    let hot = json!([{"key": "llm.prediction.temperature", "value": 50}]);
    assert_eq!(
        run_channel(&mut ws, 6, "predict", predict_param("hi", hot))
            .await
            .1["type"],
        "channelError"
    );
    // Unserved channel endpoints answer channelError, the socket stays usable.
    let (_, end) = run_channel(&mut ws, 7, "generateWithGenerator", json!({})).await;
    assert_eq!(end["type"], "channelError");
    assert_eq!(
        rpc(&mut ws, 30, "listLoaded", Value::Null).await["type"],
        "rpcResult"
    );

    // The embedding namespace refuses chat models, and the llm namespace has no embedString.
    let mut emb = open(&addr, "/embedding").await;
    let (_, end) = run_channel(
        &mut emb,
        0,
        "getOrLoad",
        json!({"identifier": "tiny", "loadConfigStack": {"layers": []}}),
    )
    .await;
    assert_eq!(end["type"], "channelError");
    let v = rpc(
        &mut ws,
        31,
        "embedString",
        json!({"modelSpecifier": tiny_ref(), "inputString": "x"}),
    )
    .await;
    assert_eq!(v["type"], "rpcError");
}

/// Without a management token any well-formed auth packet passes (loopback bind + Origin/Host checks protect it,
/// as for the REST layer), but a rebound DNS name in `Host` is refused (CWE-350).
#[tokio::test]
async fn without_a_token_the_host_must_be_local() {
    let _g = ENV_LOCK.lock().await;
    set_switch(true);
    let s = scratch("notoken");
    let addr = serve(&s.0, false).await;
    let mut ws = connect(&addr, "/system", None).await.unwrap();
    assert_eq!(
        auth(&mut ws, "any-random-guest-passkey").await["success"],
        true
    );

    let mut rq = format!("ws://{addr}/system").into_client_request().unwrap();
    rq.headers_mut()
        .insert("host", "rebind.example:1234".parse().unwrap());
    match tokio_tungstenite::connect_async(rq).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status().as_u16(), 403),
        other => panic!("expected 403, got {:?}", other.map(|_| ())),
    }
}
