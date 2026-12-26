// =============================================================================
// File: crates/nexus-proxy/src/routes/mcp_nx_grid.rs
// Purpose: Fourth mode Domain XIV grid routes over the MCP-NX tool layer (Domain VIII), all opt-in (NEXUS_MCP_NX=1):
//   POST /v1/nexus/mcp/tools/route       rank the tool catalogue for a task description
//   POST /v1/nexus/mcp/tools/pin         pin / re-pin / unpin a tool's schema fingerprint (rug-pull drift check)
//   POST /v1/nexus/mcp/tools/pipe        stage an untrusted tool output as a handle and resolve a reference into it
//   POST /v1/nexus/mcp/wasi/synthesize   compile and fixture-test a proposed WebAssembly micro-tool, return an approval id
// Inputs:  small JSON bodies (<= 1 MiB via the default body limit); tool ids and names are allow-listed.
// Outputs: JSON; tool entries never carry embeddings, tags or signatures (CWE-200).
// Trust boundary: management gate (Origin + token, same as the listing route). Tool outputs and WASM sources are untrusted.
// Security controls: CWE-306 management gate; CWE-345 / NIST SI-7 SHA-256 schema pinning with drift refusal;
//   CWE-400 bounded query, k, output size, fixtures, pin count and fuel-limited sandbox; OWASP LLM01 staged outputs are
//   marked untrusted and wrapped in a quarantine span; synthesized tools are never mounted here, and the caller gets the
//   id of the approval card and never the signed card (NIST AC-5, CWE-862).
// Dependencies: axum, serde_json, crate::mcp_nx (pinning, pipe, wasi_tool, approval), getrandom.
// =============================================================================

use std::sync::{Mutex, OnceLock};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::mcp_nx::approval::ApprovalGate;
use crate::mcp_nx::catalog::{ToolSource, ToolSpec};
use crate::mcp_nx::pinning::PinStore;
use crate::mcp_nx::pipe::PipeBroker;
use crate::mcp_nx::wasi_tool::{Fixture, MicroToolLimits, Proposal};
use crate::routes::mcp_nx::{guard, mcp_nx_enabled, tool_entry};
use crate::server::AppState;

fn fail(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({"error": msg, "code": code}))).into_response()
}

/// Opt-in switch plus management gate; `Some(response)` means refuse.
fn gate(headers: &HeaderMap) -> Option<Response> {
    if !mcp_nx_enabled() {
        return Some(fail(
            StatusCode::NOT_FOUND,
            "mcp_nx_off",
            "MCP-NX routes are off; start the proxy with NEXUS_MCP_NX=1",
        ));
    }
    guard(headers)
}

fn cards(state: &AppState) -> Result<Vec<nexus_store::ToolCard>, Response> {
    state.store.list_tool_cards().map_err(|_| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
            "tool store unavailable",
        )
    })
}

fn words(s: &str) -> Vec<String> {
    s.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(str::to_string)
        .collect()
}

// ----------------------------------------------------------------------------- tools/route

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteBody {
    /// Task description, 1..=1024 bytes.
    pub query: String,
    /// How many tools to return, 1..=20 (default 5).
    pub k: Option<usize>,
    /// Only this side-effect class.
    pub class: Option<String>,
}

/// `POST /v1/nexus/mcp/tools/route`: deterministic lexical ranking (word overlap with name, purpose and tags, name hits
/// weigh double); ties break by tool id. Tools with no overlap are not returned.
pub async fn route_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<RouteBody>,
) -> Response {
    if let Some(r) = gate(&headers) {
        return r;
    }
    let k = b.k.unwrap_or(5);
    if b.query.trim().is_empty()
        || b.query.len() > 1024
        || !(1..=20).contains(&k)
        || b.class
            .as_deref()
            .is_some_and(|c| !["readonly", "write", "destructive"].contains(&c))
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid",
            "query 1..=1024 bytes, k 1..=20, class readonly|write|destructive",
        );
    }
    let cards = match cards(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let q = words(&b.query);
    let mut scored: Vec<(usize, &nexus_store::ToolCard)> = cards
        .iter()
        .filter(|c| b.class.as_deref().is_none_or(|k| k == c.side_effect_level))
        .map(|c| {
            let name = words(&c.tool_name);
            let rest = words(&format!("{} {}", c.one_line_purpose, c.capability_tags));
            (
                q.iter()
                    .map(|w| {
                        2 * name.iter().filter(|n| *n == w).count()
                            + rest.iter().filter(|n| *n == w).count()
                    })
                    .sum::<usize>(),
                c,
            )
        })
        .filter(|(s, _)| *s > 0)
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    let tools: Vec<Value> = scored
        .into_iter()
        .take(k)
        .map(|(s, c)| {
            let mut e = tool_entry(c);
            e["score"] = json!(s);
            e
        })
        .collect();
    Json(json!({"count": tools.len(), "tools": tools})).into_response()
}

// ----------------------------------------------------------------------------- tools/pin

fn pins() -> &'static Mutex<PinStore> {
    static P: OnceLock<Mutex<PinStore>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(PinStore::new()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinBody {
    pub tool_id: String,
    /// Remove the pin instead of setting it.
    #[serde(default)]
    pub unpin: bool,
    /// Accept a changed schema and pin the new fingerprint.
    #[serde(default)]
    pub repin: bool,
}

fn spec_of(c: &nexus_store::ToolCard) -> Option<ToolSpec> {
    Some(ToolSpec {
        server: c.server_name.clone(),
        name: c.tool_name.clone(),
        description: c.one_line_purpose.clone(),
        input_schema: serde_json::from_str(&c.full_schema_json).ok()?,
        side_effect: c.side_effect_level.clone(),
        source: ToolSource::Mcp,
    })
}

/// `POST /v1/nexus/mcp/tools/pin`: pins the SHA-256 fingerprint of a catalogue tool (name, description, schema). An
/// already pinned tool whose fingerprint changed answers 409 `drift` until `repin` is set (rug-pull defence, CAP-284).
pub async fn pin_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<PinBody>,
) -> Response {
    if let Some(r) = gate(&headers) {
        return r;
    }
    if !crate::mcp_nx::catalog::valid_tool_id(&b.tool_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid", "bad tool id");
    }
    if b.unpin {
        let removed = pins()
            .lock()
            .map(|mut p| p.unpin(&b.tool_id))
            .unwrap_or(false);
        return Json(json!({"tool_id": b.tool_id, "unpinned": removed})).into_response();
    }
    let cards = match cards(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(spec) = cards.iter().find(|c| c.id == b.tool_id).and_then(spec_of) else {
        return fail(
            StatusCode::NOT_FOUND,
            "not_found",
            "tool not in the catalogue",
        );
    };
    let fp = crate::mcp_nx::pinning::fingerprint(&spec);
    let Ok(mut store) = pins().lock() else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "pin store unavailable",
        );
    };
    let previous = store.get(&b.tool_id).map(str::to_string);
    if let Some(prev) = &previous {
        if *prev != fp && !b.repin {
            return (StatusCode::CONFLICT, Json(json!({"error": "tool changed since it was pinned", "code": "drift", "pinned": prev, "current": fp}))).into_response();
        }
    }
    match store.pin(&spec) {
        Ok(f) => Json(json!({"tool_id": b.tool_id, "fingerprint": f, "previous": previous, "changed": previous.as_deref().is_some_and(|p| p != f), "pins": store.all().len()})).into_response(),
        Err(_) => fail(StatusCode::BAD_REQUEST, "invalid", "tool could not be pinned"),
    }
}

// ----------------------------------------------------------------------------- tools/pipe

fn broker() -> &'static Mutex<PipeBroker> {
    static B: OnceLock<Mutex<PipeBroker>> = OnceLock::new();
    B.get_or_init(|| Mutex::new(PipeBroker::new()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeBody {
    /// Producer tool id (`server:tool`).
    pub producer: String,
    /// Raw tool output (<= 256 KiB); staged as an untrusted artifact.
    pub output: Option<String>,
    /// Reference to resolve: `art_<12hex>` plus an optional `#jsonpath:` or `#bytes:` fragment. Defaults to the staged output.
    pub reference: Option<String>,
}

/// `POST /v1/nexus/mcp/tools/pipe`: stages an output (content-addressed handle, marked untrusted) and/or resolves a
/// reference into a staged artifact, so one tool's result can feed another's arguments without passing through the model.
/// The returned text view is wrapped in a quarantine span.
pub async fn pipe_handler(headers: HeaderMap, Json(b): Json<PipeBody>) -> Response {
    if let Some(r) = gate(&headers) {
        return r;
    }
    if b.output.is_none() && b.reference.is_none() {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid",
            "give output, reference or both",
        );
    }
    if b.output
        .as_ref()
        .is_some_and(|o| o.is_empty() || o.len() > 256 * 1024)
        || b.reference.as_ref().is_some_and(|r| r.len() > 512)
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid",
            "output 1..=262144 bytes, reference <= 512 bytes",
        );
    }
    let Ok(mut br) = broker().lock() else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "broker unavailable",
        );
    };
    let mut handle = None;
    if let Some(o) = &b.output {
        match br.stage(&b.producer, o.clone().into_bytes(), true) {
            Ok(h) => handle = Some(h),
            Err(e) => return fail(StatusCode::BAD_REQUEST, "refused", &e.to_string()),
        }
    }
    let reference = b
        .reference
        .clone()
        .or_else(|| handle.clone())
        .unwrap_or_default();
    match br.resolve_ref(&reference) {
        Ok((value, used)) => {
            let text = match &value {
                Value::String(s) => s.clone(),
                v => v.to_string(),
            };
            Json(json!({"handle": used, "staged": handle.is_some(), "tainted": br.is_tainted(&used), "verified": br.verify(&used), "value": value,
                "quarantined_text": crate::mcp_nx::pipe::quarantine_wrap(&b.producer, &text)}))
            .into_response()
        }
        Err(e) => fail(StatusCode::BAD_REQUEST, "unresolved", &e.to_string()),
    }
}

// ----------------------------------------------------------------------------- savepoint state (Domain XIV column 8)

/// The in-memory state of the MCP grid routes (pinned fingerprints, staged pipe artifacts), captured by the proxy's
/// savepoint participant (`xiv_proxy_host.rs`) so a failed `x-nexus-savepoint` call is undone here as well. The approval
/// gate used by `wasi/synthesize` keeps no per-call state (it only signs cards), so it is not part of the image.
pub(crate) struct GridState {
    pins: PinStore,
    broker: PipeBroker,
}

/// Copies the current pins and pipe artifacts.
/// SECURITY: the locks are taken in a fixed order (pins, then broker) everywhere here, so capture and restore cannot
/// deadlock with each other (CWE-833); a poisoned lock is recovered (the data is plain maps, no invariant spans a panic).
pub(crate) fn grid_capture() -> GridState {
    let pins = pins().lock().unwrap_or_else(|e| e.into_inner()).clone();
    let broker = broker().lock().unwrap_or_else(|e| e.into_inner()).clone();
    GridState { pins, broker }
}

/// Puts a captured image back (every pin and artifact exactly as captured).
pub(crate) fn grid_restore(img: GridState) {
    let mut p = pins().lock().unwrap_or_else(|e| e.into_inner());
    let mut b = broker().lock().unwrap_or_else(|e| e.into_inner());
    *p = img.pins;
    *b = img.broker;
}

/// Content digest of an image: pins (tool id -> fingerprint) and the pipe broker's handles.
pub(crate) fn grid_digest_of(img: &GridState) -> String {
    let mut line = String::new();
    for (k, v) in img.pins.all() {
        line.push_str(&format!("{k}\t{v}\n"));
    }
    line.push_str(&img.broker.state_digest());
    crate::mcp_nx::sha256_hex(line.as_bytes())
}

/// Content digest of the live state (same form as [`grid_digest_of`]).
pub(crate) fn grid_digest() -> String {
    grid_digest_of(&grid_capture())
}

// ----------------------------------------------------------------------------- wasi/synthesize

fn approval_gate() -> &'static ApprovalGate {
    static G: OnceLock<ApprovalGate> = OnceLock::new();
    G.get_or_init(|| {
        let mut key = [0u8; 32];
        // SECURITY: per-process approval key from the OS CSPRNG (NIST SP 800-57); never logged or returned.
        getrandom::getrandom(&mut key).expect("system RNG available");
        ApprovalGate::new(&key, true, 10 * 60 * 1000).expect("32-byte key")
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureIn {
    pub input: String,
    pub expected_stdout: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynthBody {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    /// WebAssembly text (WAT); compiled in the fuel-limited, import-free sandbox.
    pub source_wat: String,
    pub fixtures: Vec<FixtureIn>,
}

/// `POST /v1/nexus/mcp/wasi/synthesize`: compiles a proposed micro-tool and runs every fixture in the sandbox (no clock,
/// random or file grants). On success returns the fixture results, the code digest, and the id and a short summary of
/// the approval that mounting would need. The tool is NOT mounted, and no route of this proxy mounts it. Failing
/// fixtures answer 400 with the indices.
///
/// # Security
/// The signed card is what a mount accepts as the person's yes. It stays in the proxy, as in `mcp_nx::exec_gate`, so
/// the caller (often a model) cannot approve its own tool with it (NIST AC-5, CWE-862).
pub async fn synthesize_handler(headers: HeaderMap, Json(b): Json<SynthBody>) -> Response {
    if let Some(r) = gate(&headers) {
        return r;
    }
    if b.source_wat.len() > 256 * 1024
        || b.fixtures.len() > 16
        || b.fixtures
            .iter()
            .any(|f| f.input.len() > 64 * 1024 || f.expected_stdout.len() > 64 * 1024)
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid",
            "source <= 256 KiB, <= 16 fixtures of <= 64 KiB",
        );
    }
    let proposal = Proposal {
        name: b.name.clone(),
        description: b.description.clone(),
        source: b.source_wat.clone().into_bytes(),
        input_schema: b.input_schema.clone(),
        fixtures: b
            .fixtures
            .iter()
            .map(|f| Fixture {
                input: f.input.clone().into_bytes(),
                expected_stdout: f.expected_stdout.clone().into_bytes(),
            })
            .collect(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let limits = MicroToolLimits {
        fuel: 5_000_000,
        memory_bytes: 4 * 1024 * 1024,
        ..MicroToolLimits::default()
    };
    // Compilation and fixtures are CPU-bound: run them off the async workers.
    let res = tokio::task::spawn_blocking(move || {
        crate::mcp_nx::wasi_tool::verify_proposal(&proposal, limits, approval_gate(), now)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(json!({
            "name": b.name,
            "code_sha256": v.tool.code_sha256,
            "fixtures": v.results.iter().map(|r| json!({"index": r.index, "passed": r.passed, "fuel_used": r.fuel_used})).collect::<Vec<_>>(),
            // SECURITY: the id approves nothing, so the caller may have it; the signature is left out (NIST AC-5).
            "approval_id": v.card.id,
            "summary": format!("The micro-tool {} passed its tests and is not mounted; a person has to approve it first (approval {}). This proxy has no route that mounts it.", b.name, v.card.id),
            "mounted": false,
        }))
        .into_response(),
        Ok(Err(e)) => fail(StatusCode::BAD_REQUEST, "refused", &e.to_string()),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal", "synthesis task failed"),
    }
}
