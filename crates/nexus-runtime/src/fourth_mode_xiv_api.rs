//! Fourth mode Domain XIV API endpoints (CAP-544, 550, 552, 554, 559, 560), opt-in, 2026-12-08.
//!
//! Security references in this file: NIST SI-10, OWASP ASVS V5, CWE-400, CWE-770, CWE-20, CWE-362, CWE-89, CWE-330 (cited in the comments below).
//!
//! Purpose: the runtime routes the encyclopedia's Domain XIV promises that were still missing:
//! * CAP-544 `POST /v1/nexus/stream/state-patch`: atomic, schema-validated RFC 6902 JSON Patch
//!   batches (or a state delta turned into patches), persisted in SQLite and streamed as NDJSON
//!   with provenance citations.
//! * CAP-550 `POST /v1/nexus/debug/breakpoint` (+ WebSocket `GET /v1/nexus/debug/breakpoint/ws`):
//!   a step-through debugger over a real generation session: pauses on `<COMPUTE_TRAP>`, text,
//!   token-id, entropy, logit-delta (state delta) and output-cell watchpoints; status, step,
//!   continue, edit working memory (injected into the live context), live sampler edits, abort.
//! * CAP-552 `POST /v1/nexus/tuner/profile`: paired local trials of real decode configurations
//!   (matvec threads, speculation mode, prefill chunk) against a target tok/s, RAM cap and quality
//!   floor; returns the best measured configuration or an evidence-based infeasibility report.
//! * CAP-554 `GET /v1/nexus/atlas/map`: the slice atlas of a loaded model (layers, attention / FFN /
//!   expert / embedding slices, parameter counts, 64-D weight-space centroids, `.nxdelta` growth
//!   history from the model's sidecar).
//! * CAP-559 NEXUS-Wire v1 `GET /v1/nexus/wire` (WebSocket): multiplexed binary frames carrying the
//!   six typed heads (text, epistemic, compute trap, state delta, halt, pointer) of many streams,
//!   plus latent-bus packets, on one connection beside the SSE and NDJSON surfaces.
//! * CAP-560 polyglot gateway: OpenAI Assistants (`/v1/assistants`, `/v1/threads/...`) and an MCP
//!   server (`POST /mcp`, JSON-RPC 2.0) as dialect adapters next to the existing OpenAI chat,
//!   Responses, Anthropic messages and Ollama routes. All of them decode through the one neutral
//!   chat handler, so one prompt gives one answer whichever dialect asks.
//!
//! Trust boundaries: every request body, WebSocket frame, patch, schema, watchpoint and sidecar is
//! untrusted. Debugger, tuner, atlas, state-patch and wire routes are management routes (token,
//! no cross-origin; see `MANAGEMENT_PREFIXES` in `server.rs`). Assistants and MCP are inference
//! routes like `/v1/chat/completions`, off by default (dialect adapters), with unguessable ids.
//!
//! Security controls (NIST SI-10, SC-5, AU-10; OWASP ASVS V5; CWE references inline):
//! * Size caps on every list, string, frame, state and session count (CWE-400, CWE-770).
//! * JSON Pointer parsing per RFC 6901 with strict `~0`/`~1` escapes and canonical indices (CWE-20).
//! * Patch batches are atomic (applied to a copy, committed only after schema validation, CWE-362
//!   lost-update avoided by one SQLite transaction per batch); SQL uses bound parameters (CWE-89).
//! * Debug sessions: at most 8, worker threads bounded and stopped on abort, idle timeout or drop
//!   (CWE-400); session ids are 128-bit CSPRNG values (`ring`, CWE-330).
//! * Wire frames: fixed 16-byte header, magic + version checked, payload length capped at 1 MiB,
//!   unknown channels refused with an error frame (CWE-20); JSON never parsed from binary channels.
//! * Sidecar growth history is verified against the model file's SHA-256 before use (NIST SI-7).
//! * Errors answer with a short code and message, no internals (CWE-209).
//!
//! Dependencies: axum `ws` feature (tokio-tungstenite =0.24.0, checked on OSV 2026-12-08: no
//! advisories), rusqlite, ring, sha2, serde_json, futures-util, all already in the workspace.

use crate::error::{Result, RuntimeError};
use crate::server::RuntimeAppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// A 128-bit random id (`prefix_<32 hex>`). SECURITY: CSPRNG (`ring`), never a counter (CWE-330).
pub fn random_id(prefix: &str) -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    format!("{prefix}_{}", hex::encode(b))
}

fn api_err(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (
        status,
        Json(json!({"error": {"code": code, "message": msg.into()}})),
    )
        .into_response()
}

fn runtime_err(e: RuntimeError) -> Response {
    match e {
        RuntimeError::InvalidInput(m) => api_err(StatusCode::BAD_REQUEST, "invalid_request", m),
        RuntimeError::Security(m) => api_err(StatusCode::FORBIDDEN, "refused", m),
        other => api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "failed",
            other.to_string(),
        ),
    }
}

/// Where the XIV routes keep their small databases: `NEXUS_XIV_DATA_DIR`, else
/// `<models_dir>/.nexus-xiv/`.
fn data_dir(state: &RuntimeAppState) -> std::path::PathBuf {
    data_dir_for(&state.models_dir)
}

/// The Domain XIV data folder for `models` (the operator's `NEXUS_XIV_DATA_DIR`, else `<models>/.nexus-xiv`).
pub(crate) fn data_dir_for(models: &std::path::Path) -> std::path::PathBuf {
    std::env::var_os("NEXUS_XIV_DATA_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| models.join(".nexus-xiv"))
}

// =================================================================================================
// CAP-544 RFC 6902 JSON Patch + schema subset + SQLite state stream
// =================================================================================================

/// SECURITY: caps for the patch engine (CWE-400).
pub const MAX_PATCH_OPS: usize = 1024;
pub const MAX_PATCH_BATCHES: usize = 256;
pub const MAX_STATE_BYTES: usize = 1 << 20;

/// Splits an RFC 6901 JSON Pointer into unescaped reference tokens.
pub fn pointer_tokens(p: &str) -> Result<Vec<String>> {
    if p.is_empty() {
        return Ok(vec![]);
    }
    if !p.starts_with('/') || p.len() > 4096 {
        return Err(bad(
            "json pointer must be empty or start with '/' (max 4096 bytes)",
        ));
    }
    p[1..]
        .split('/')
        .map(|t| {
            // SECURITY: only `~0` and `~1` are valid escapes (RFC 6901 section 3, CWE-20).
            let mut out = String::with_capacity(t.len());
            let mut it = t.chars();
            while let Some(c) = it.next() {
                if c == '~' {
                    match it.next() {
                        Some('0') => out.push('~'),
                        Some('1') => out.push('/'),
                        _ => return Err(bad("json pointer: bad '~' escape")),
                    }
                } else {
                    out.push(c);
                }
            }
            Ok(out)
        })
        .collect()
}

fn array_index(tok: &str, len: usize, allow_end: bool) -> Result<usize> {
    if allow_end && tok == "-" {
        return Ok(len);
    }
    // SECURITY: canonical decimal index only (no sign, no leading zero), RFC 6901 section 4.
    if tok.is_empty()
        || !tok.bytes().all(|b| b.is_ascii_digit())
        || (tok.len() > 1 && tok.starts_with('0'))
    {
        return Err(bad(format!("json pointer: `{tok}` is not an array index")));
    }
    let i: usize = tok
        .parse()
        .map_err(|_| bad("json pointer: index too large"))?;
    if i > len || (!allow_end && i == len) {
        return Err(bad("json pointer: array index out of range"));
    }
    Ok(i)
}

fn resolve<'a>(doc: &'a Value, toks: &[String]) -> Result<&'a Value> {
    let mut cur = doc;
    for t in toks {
        cur = match cur {
            Value::Object(m) => m
                .get(t)
                .ok_or_else(|| bad(format!("path member `{t}` does not exist")))?,
            Value::Array(a) => &a[array_index(t, a.len(), false)?],
            _ => return Err(bad("path goes through a scalar")),
        };
    }
    Ok(cur)
}

fn resolve_mut<'a>(doc: &'a mut Value, toks: &[String]) -> Result<&'a mut Value> {
    let mut cur = doc;
    for t in toks {
        cur = match cur {
            Value::Object(m) => m
                .get_mut(t)
                .ok_or_else(|| bad(format!("path member `{t}` does not exist")))?,
            Value::Array(a) => {
                let i = array_index(t, a.len(), false)?;
                &mut a[i]
            }
            _ => return Err(bad("path goes through a scalar")),
        };
    }
    Ok(cur)
}

fn add_at(doc: &mut Value, toks: &[String], v: Value) -> Result<()> {
    let Some((last, parent)) = toks.split_last() else {
        *doc = v;
        return Ok(());
    };
    match resolve_mut(doc, parent)? {
        Value::Object(m) => {
            m.insert(last.clone(), v);
        }
        Value::Array(a) => {
            let i = array_index(last, a.len(), true)?;
            a.insert(i, v);
        }
        _ => return Err(bad("add: parent is not a container")),
    }
    Ok(())
}

fn remove_at(doc: &mut Value, toks: &[String]) -> Result<Value> {
    let (last, parent) = toks
        .split_last()
        .ok_or_else(|| bad("remove: the whole document cannot be removed"))?;
    match resolve_mut(doc, parent)? {
        Value::Object(m) => m
            .remove(last)
            .ok_or_else(|| bad(format!("remove: `{last}` does not exist"))),
        Value::Array(a) => {
            let i = array_index(last, a.len(), false)?;
            Ok(a.remove(i))
        }
        _ => Err(bad("remove: parent is not a container")),
    }
}

/// JSON equality for the `test` op: numbers compare by value (`1` == `1.0`), RFC 6902 4.6.
pub fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_eq(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| json_eq(v, w)))
        }
        _ => a == b,
    }
}

/// Applies one RFC 6902 operation (`add`, `remove`, `replace`, `move`, `copy`, `test`) in place.
pub fn apply_op(doc: &mut Value, op: &Value) -> Result<()> {
    let name = op
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("patch op needs `op`"))?;
    let path = pointer_tokens(
        op.get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("patch op needs `path`"))?,
    )?;
    let value = || {
        op.get("value")
            .cloned()
            .ok_or_else(|| bad(format!("`{name}` needs `value`")))
    };
    let from = || -> Result<Vec<String>> {
        pointer_tokens(
            op.get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| bad(format!("`{name}` needs `from`")))?,
        )
    };
    match name {
        "add" => add_at(doc, &path, value()?),
        "remove" => remove_at(doc, &path).map(|_| ()),
        "replace" => {
            let v = value()?;
            *resolve_mut(doc, &path)? = v;
            Ok(())
        }
        "move" => {
            let f = from()?;
            // RFC 6902 4.4: a location cannot be moved into one of its own children.
            if path.len() > f.len() && path[..f.len()] == f[..] {
                return Err(bad("move: `from` is a prefix of `path`"));
            }
            let v = remove_at(doc, &f)?;
            add_at(doc, &path, v)
        }
        "copy" => {
            let v = resolve(doc, &from()?)?.clone();
            add_at(doc, &path, v)
        }
        "test" => {
            if json_eq(resolve(doc, &path)?, &value()?) {
                Ok(())
            } else {
                Err(bad("test failed"))
            }
        }
        other => Err(bad(format!("unknown patch op `{other}`"))),
    }
}

/// Applies a whole batch atomically: on any error the input document is unchanged.
pub fn apply_patch(doc: &Value, ops: &[Value]) -> Result<Value> {
    if ops.len() > MAX_PATCH_OPS {
        return Err(bad("too many patch ops in one batch"));
    }
    let mut d = doc.clone();
    for (i, op) in ops.iter().enumerate() {
        apply_op(&mut d, op).map_err(|e| bad(format!("op {i}: {e}")))?;
    }
    Ok(d)
}

fn escape_token(t: &str) -> String {
    t.replace('~', "~0").replace('/', "~1")
}

/// Turns a state delta (`a` -> `b`) into RFC 6902 ops: objects member by member, equal-length
/// arrays element by element, anything else one `replace`. `apply_patch(a, diff(a, b)) == b`.
pub fn diff_patch(a: &Value, b: &Value) -> Vec<Value> {
    fn go(a: &Value, b: &Value, path: &str, out: &mut Vec<Value>) {
        if json_eq(a, b) {
            return;
        }
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                for k in x.keys().filter(|k| !y.contains_key(*k)) {
                    out.push(
                        json!({"op": "remove", "path": format!("{path}/{}", escape_token(k))}),
                    );
                }
                for (k, v) in y {
                    let p = format!("{path}/{}", escape_token(k));
                    match x.get(k) {
                        Some(old) => go(old, v, &p, out),
                        None => out.push(json!({"op": "add", "path": p, "value": v})),
                    }
                }
            }
            (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
                for (i, (p, q)) in x.iter().zip(y).enumerate() {
                    go(p, q, &format!("{path}/{i}"), out);
                }
            }
            _ => out.push(json!({"op": "replace", "path": path, "value": b})),
        }
    }
    let mut out = Vec::new();
    go(a, b, "", &mut out);
    out
}

/// Validates `v` against a JSON Schema subset: `type` (string or list), `properties`, `required`,
/// `additionalProperties` (bool), `items`, `enum`, `minimum`, `maximum`, `minLength`, `maxLength`,
/// `maxItems`. Unknown keywords are refused so a schema never silently means less than it says.
pub fn validate_schema(schema: &Value, v: &Value, at: &str) -> Result<()> {
    let s = schema
        .as_object()
        .ok_or_else(|| bad("schema must be an object"))?;
    const KNOWN: [&str; 14] = [
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "maxItems",
        "title",
        "description",
        "$schema",
    ];
    if let Some(k) = s.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(bad(format!("schema keyword `{k}` is not supported")));
    }
    let fail = |m: String| {
        Err(bad(format!(
            "schema: {} {m}",
            if at.is_empty() { "/" } else { at }
        )))
    };
    if let Some(t) = s.get("type") {
        let types: Vec<&str> = match t {
            Value::String(x) => vec![x.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => return Err(bad("schema: bad `type`")),
        };
        let ok = types.iter().any(|t| match *t {
            "object" => v.is_object(),
            "array" => v.is_array(),
            "string" => v.is_string(),
            "boolean" => v.is_boolean(),
            "null" => v.is_null(),
            "number" => v.is_number(),
            "integer" => v.as_f64().is_some_and(|f| f.fract() == 0.0),
            _ => false,
        });
        if !ok {
            return fail(format!("is not of type {types:?}"));
        }
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        if !e.iter().any(|x| json_eq(x, v)) {
            return fail("is not one of the enum values".into());
        }
    }
    if let Some(n) = v.as_f64() {
        if s.get("minimum")
            .and_then(Value::as_f64)
            .is_some_and(|m| n < m)
            || s.get("maximum")
                .and_then(Value::as_f64)
                .is_some_and(|m| n > m)
        {
            return fail("is out of range".into());
        }
    }
    if let Some(st) = v.as_str() {
        let n = st.chars().count() as u64;
        if s.get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|m| n < m)
            || s.get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|m| n > m)
        {
            return fail("has a bad length".into());
        }
    }
    if let Some(a) = v.as_array() {
        if s.get("maxItems")
            .and_then(Value::as_u64)
            .is_some_and(|m| a.len() as u64 > m)
        {
            return fail("has too many items".into());
        }
        if let Some(items) = s.get("items") {
            for (i, x) in a.iter().enumerate() {
                validate_schema(items, x, &format!("{at}/{i}"))?;
            }
        }
    }
    if let Some(o) = v.as_object() {
        let props = s.get("properties").and_then(Value::as_object);
        for r in s
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !o.contains_key(r) {
                return fail(format!("misses required `{r}`"));
            }
        }
        for (k, x) in o {
            match props.and_then(|p| p.get(k)) {
                Some(ps) => validate_schema(ps, x, &format!("{at}/{}", escape_token(k)))?,
                None if s.get("additionalProperties") == Some(&Value::Bool(false)) => {
                    return fail(format!("has unexpected `{k}`"))
                }
                None => {}
            }
        }
    }
    Ok(())
}

fn citation_ok(c: &str) -> bool {
    // SECURITY: short printable references only (CWE-117 log/stream injection).
    !c.is_empty() && c.len() <= 512 && !c.chars().any(char::is_control)
}

/// Request body of `POST /v1/nexus/stream/state-patch`.
#[derive(Debug, Deserialize)]
pub struct StatePatchRequest {
    pub stream_id: String,
    #[serde(default)]
    pub schema: Option<Value>,
    #[serde(default)]
    pub base: Option<Value>,
    #[serde(default)]
    pub batches: Option<Vec<PatchBatch>>,
    /// A full next state: the server derives the RFC 6902 delta (the `H_state_delta` form).
    #[serde(default)]
    pub next: Option<Value>,
    #[serde(default)]
    pub citations: Vec<String>,
}

/// One atomic batch.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PatchBatch {
    pub ops: Vec<Value>,
    #[serde(default)]
    pub citations: Vec<String>,
}

/// SQLite-backed state streams.
pub struct StateStore {
    con: rusqlite::Connection,
}

impl StateStore {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let con = rusqlite::Connection::open(path).map_err(|e| bad(format!("state db: {e}")))?;
        con.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS state_streams(stream_id TEXT PRIMARY KEY, schema TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS state_patches(stream_id TEXT NOT NULL, seq INTEGER NOT NULL, ops TEXT NOT NULL,
               citations TEXT NOT NULL, state TEXT NOT NULL, state_sha256 TEXT NOT NULL, created_ms INTEGER NOT NULL,
               PRIMARY KEY(stream_id, seq));",
        )
        .map_err(|e| bad(format!("state db: {e}")))?;
        Ok(Self { con })
    }
    /// (schema, last seq, state) of a stream.
    pub fn latest(&self, stream: &str) -> Result<Option<(Value, i64, Value)>> {
        use rusqlite::OptionalExtension;
        let schema: Option<String> = self
            .con
            .query_row(
                "SELECT schema FROM state_streams WHERE stream_id = ?1",
                [stream],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| bad(e.to_string()))?;
        let Some(schema) = schema else {
            return Ok(None);
        };
        let last: Option<(i64, String)> = self.con.query_row("SELECT seq, state FROM state_patches WHERE stream_id = ?1 ORDER BY seq DESC LIMIT 1", [stream], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(|e| bad(e.to_string()))?;
        let (seq, st) = last.unwrap_or((0, "null".into()));
        Ok(Some((
            serde_json::from_str(&schema)?,
            seq,
            serde_json::from_str(&st)?,
        )))
    }
    /// Commits one batch (one transaction; SECURITY: bound parameters only, CWE-89).
    pub fn commit(
        &mut self,
        stream: &str,
        schema: &Value,
        seq: i64,
        batch: &PatchBatch,
        state: &Value,
    ) -> Result<String> {
        let st = serde_json::to_string(state)?;
        let sha = sha_hex(st.as_bytes());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let tx = self.con.transaction().map_err(|e| bad(e.to_string()))?;
        tx.execute(
            "INSERT OR IGNORE INTO state_streams(stream_id, schema) VALUES (?1, ?2)",
            rusqlite::params![stream, serde_json::to_string(schema)?],
        )
        .map_err(|e| bad(e.to_string()))?;
        tx.execute(
            "INSERT INTO state_patches(stream_id, seq, ops, citations, state, state_sha256, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![stream, seq, serde_json::to_string(&batch.ops)?, serde_json::to_string(&batch.citations)?, st, sha, now],
        )
        .map_err(|e| bad(e.to_string()))?;
        tx.commit().map_err(|e| bad(e.to_string()))?;
        Ok(sha)
    }
}

static STATE_DB_LOCK: Mutex<()> = Mutex::new(());

/// Runs a state-patch request and returns the NDJSON lines (also used by NEXUS-Wire).
pub fn run_state_patch(db: &std::path::Path, req: StatePatchRequest) -> Result<Vec<Value>> {
    if req.stream_id.is_empty()
        || req.stream_id.len() > 128
        || !req
            .stream_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err(bad("stream_id: 1..128 of [A-Za-z0-9-_.:]"));
    }
    let _g = STATE_DB_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut store = StateStore::open(db)?;
    let (schema, mut seq, mut state) = match (store.latest(&req.stream_id)?, req.schema, req.base) {
        (Some((s, q, st)), sch, None) => {
            if sch.as_ref().is_some_and(|x| !json_eq(x, &s)) {
                return Err(RuntimeError::Security(
                    "stream exists with another schema".into(),
                ));
            }
            (s, q, st)
        }
        (Some(_), _, Some(_)) => return Err(bad("stream exists: omit `base` to continue it")),
        (None, Some(s), Some(b)) => {
            validate_schema(&s, &b, "")?;
            (s, 0, b)
        }
        (None, _, _) => return Err(bad("a new stream needs `schema` and `base`")),
    };
    let batches = match (req.batches, req.next) {
        (Some(b), None) => b,
        (None, Some(n)) => vec![PatchBatch {
            ops: diff_patch(&state, &n),
            citations: req.citations,
        }],
        _ => return Err(bad("give exactly one of `batches` or `next`")),
    };
    if batches.len() > MAX_PATCH_BATCHES {
        return Err(bad("too many batches"));
    }
    let mut lines = Vec::new();
    for (i, b) in batches.into_iter().enumerate() {
        let res = (|| -> Result<Value> {
            if let Some(c) = b.citations.iter().find(|c| !citation_ok(c)) {
                return Err(bad(format!(
                    "bad citation `{}`",
                    c.chars().take(40).collect::<String>()
                )));
            }
            let next = apply_patch(&state, &b.ops)?;
            validate_schema(&schema, &next, "")?;
            if serde_json::to_vec(&next)?.len() > MAX_STATE_BYTES {
                return Err(bad("state over 1 MiB"));
            }
            Ok(next)
        })();
        match res {
            Ok(next) => {
                seq += 1;
                let sha = store.commit(&req.stream_id, &schema, seq, &b, &next)?;
                state = next;
                lines.push(json!({"stream_id": req.stream_id, "batch": i, "seq": seq, "ops": b.ops, "citations": b.citations, "state_sha256": sha}));
            }
            Err(e) => lines.push(json!({"stream_id": req.stream_id, "batch": i, "rejected": true, "error": e.to_string()})),
        }
    }
    let st = serde_json::to_string(&state)?;
    lines.push(json!({"stream_id": req.stream_id, "done": true, "last_seq": seq, "state": state, "state_sha256": sha_hex(st.as_bytes())}));
    Ok(lines)
}

/// `POST /v1/nexus/stream/state-patch` (CAP-544): NDJSON, one line per batch then a `done` line.
pub async fn handle_state_patch(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<StatePatchRequest>,
) -> Response {
    let db = data_dir(&state).join("state_patch.db");
    match tokio::task::spawn_blocking(move || run_state_patch(&db, req)).await {
        Ok(Ok(lines)) => {
            let chunks: Vec<std::result::Result<String, std::convert::Infallible>> =
                lines.into_iter().map(|l| Ok(format!("{l}\n"))).collect();
            let body = axum::body::Body::from_stream(futures_util::stream::iter(chunks));
            (
                [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
                body,
            )
                .into_response()
        }
        Ok(Err(e)) => runtime_err(e),
        Err(_) => api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
            "state-patch worker stopped",
        ),
    }
}

// =================================================================================================
// Shared: one real generation, stepped token by token
// =================================================================================================

/// Shannon entropy (nats) and top probability of a logits vector (softmax in f64).
pub fn logit_stats(l: &[f32]) -> (f64, f64) {
    if l.is_empty() {
        return (0.0, 0.0);
    }
    let m = l.iter().copied().fold(f32::NEG_INFINITY, f32::max) as f64;
    let ex: Vec<f64> = l.iter().map(|x| (*x as f64 - m).exp()).collect();
    let z: f64 = ex.iter().sum();
    let h = -ex
        .iter()
        .map(|e| e / z)
        .filter(|p| *p > 0.0)
        .map(|p| p * p.ln())
        .sum::<f64>();
    (h, ex.iter().cloned().fold(0.0, f64::max) / z)
}

fn gen_params(max_tokens: usize, temperature: f32, seed: u64) -> crate::GenParams {
    crate::GenParams {
        max_tokens: max_tokens.clamp(1, 4096),
        temperature,
        seed,
        ..Default::default()
    }
}

// =================================================================================================
// CAP-550 step-through debugger
// =================================================================================================

/// Watchpoints of a debug session.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Watch {
    /// Pause when the generated text gains a `<COMPUTE_TRAP` tag.
    #[serde(default)]
    pub compute_trap: bool,
    /// Pause when the generated text gains one of these substrings (max 16, 128 bytes each).
    #[serde(default)]
    pub text_contains: Vec<String>,
    /// Pause when one of these token ids is generated (max 64).
    #[serde(default)]
    pub token_ids: Vec<u32>,
    /// Pause every N generated tokens.
    #[serde(default)]
    pub every_n_tokens: Option<usize>,
    /// Pause when the next-token entropy (nats) is above this.
    #[serde(default)]
    pub entropy_above: Option<f64>,
    /// State-delta watchpoint: pause when the L2 change of the logits vector between two steps is above this.
    #[serde(default)]
    pub logit_delta_above: Option<f64>,
    /// Output-cell activation watchpoints: pause when a vocabulary cell's logit is above a value.
    #[serde(default)]
    pub cell_logit_above: Vec<(u32, f32)>,
}

impl Watch {
    fn validate(&self) -> Result<()> {
        if self.text_contains.len() > 16
            || self
                .text_contains
                .iter()
                .any(|s| s.is_empty() || s.len() > 128)
            || self.token_ids.len() > 64
            || self.cell_logit_above.len() > 64
            || self.every_n_tokens == Some(0)
        {
            return Err(bad("watch: at most 16 texts (1..128 bytes), 64 token ids, 64 cells; every_n_tokens >= 1"));
        }
        Ok(())
    }
}

/// What one generated token looked like.
#[derive(Debug, Clone, Serialize)]
pub struct DebugToken {
    pub index: usize,
    pub id: u32,
    pub piece: String,
    pub entropy: f64,
    pub top_prob: f64,
}

/// Why the session paused (or stopped).
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub token_index: usize,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct DebugView {
    session: String,
    model: String,
    state: String,
    reason: Option<Hit>,
    tokens: Vec<DebugToken>,
    text: String,
    hits: Vec<Hit>,
    memory: BTreeMap<String, String>,
    top_logits: Vec<(u32, f32)>,
    context_tokens: usize,
    /// Tokens the engine has fed into the live KV context from memory edits (engine counter).
    injected_tokens: usize,
    version: u64,
    error: Option<String>,
}

impl DebugView {
    /// Adds checked tokens (the newest 4,096 stay) and shows the checked text.
    fn show(&mut self, tokens: &mut Vec<DebugToken>, text: &str) {
        self.tokens.append(tokens);
        let cut = self.tokens.len().saturating_sub(4096);
        self.tokens.drain(..cut);
        self.text = text.to_string();
    }
}

enum Cmd {
    Continue,
    Step(usize),
    Edit(String, String),
    Params(crate::sampler::LiveParams),
    Abort,
}

struct DebugSession {
    view: Mutex<DebugView>,
    /// The prompt and every accepted working-memory edit, in order. SECURITY: the content check looks at all of it at
    /// once, so a request cannot be cut into harmless pieces (CWE-693). The lock is held during the check.
    asked: tokio::sync::Mutex<String>,
    changed: Condvar,
    tx: Mutex<std::sync::mpsc::Sender<Cmd>>,
    created: Instant,
}

static DEBUG: OnceLock<Mutex<HashMap<String, Arc<DebugSession>>>> = OnceLock::new();
const MAX_DEBUG_SESSIONS: usize = 8;
const PAUSE_IDLE: Duration = Duration::from_secs(600);

fn sessions() -> &'static Mutex<HashMap<String, Arc<DebugSession>>> {
    DEBUG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn top_k(l: &[f32], k: usize) -> Vec<(u32, f32)> {
    let mut v: Vec<(u32, f32)> = l.iter().enumerate().map(|(i, x)| (i as u32, *x)).collect();
    v.sort_by(|a, b| b.1.total_cmp(&a.1));
    v.truncate(k);
    v
}

/// Runs one debugged generation on its own thread and keeps the view of the session up to date.
///
/// SECURITY (CWE-693): `gate` is the same content check as for a streamed chat answer. A token (its text, its number and
/// the numbers of the likeliest next tokens, which can be turned back into text) enters the view only when the text
/// around it has been checked: in windows while the model runs, and the whole text at every pause and at the end. A
/// refused text ends the session as `failed` with the name of the rule.
#[allow(clippy::too_many_arguments)] // one internal caller; each argument is a separate owned part of the session
fn debug_worker(
    engine: Arc<crate::NexusEngine>,
    prompt: String,
    params: crate::GenParams,
    watch: Watch,
    mut gate: crate::media_stream_gate::StreamGate,
    sess: Arc<DebugSession>,
    rx: std::sync::mpsc::Receiver<Cmd>,
) {
    use crate::media_stream_gate::Step;
    let publish = |f: &mut dyn FnMut(&mut DebugView)| {
        let mut v = sess.view.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut v);
        v.version += 1;
        sess.changed.notify_all();
    };
    let mut run = || -> Result<()> {
        let ids = engine.prompt_token_ids(&prompt)?;
        let mut s = engine.begin_session(ids, &params, crate::engine::SpecOptions::off())?;
        s.prefill(usize::MAX)?;
        let mut prev: Option<Vec<f32>> = None;
        let mut paused = false;
        let mut steps_left: Option<usize> = None;
        let mut trap_seen = 0usize;
        let mut text_seen: Vec<usize> = vec![0; watch.text_contains.len()];
        let mut index = 0usize;
        let mut text = String::new();
        // Tokens that wait for the content check, each with the length of the text up to its end.
        let mut held: VecDeque<(usize, DebugToken)> = VecDeque::new();
        // How much of the text the check has let through while the model runs, and how much of it the view shows.
        let (mut cleared, mut shown) = (0usize, 0usize);
        loop {
            if s.is_done() {
                if let Step::Block(refusal) = gate.finish() {
                    return Err(RuntimeError::Security(refusal));
                }
                let mut rest: Vec<DebugToken> = held.drain(..).map(|(_, t)| t).collect();
                publish(&mut |v| {
                    v.show(&mut rest, &text);
                    v.state = "finished".into();
                });
                return Ok(());
            }
            if paused {
                match rx.recv_timeout(PAUSE_IDLE) {
                    Ok(Cmd::Continue) => {
                        paused = false;
                        steps_left = None;
                    }
                    Ok(Cmd::Step(n)) => {
                        paused = false;
                        steps_left = Some(n.max(1));
                    }
                    Ok(Cmd::Edit(slot, value)) => {
                        // Working-memory edit: the slot goes into the live context (KV) before the next step.
                        s.inject_text(&format!("\n[{slot}] {value}\n"))?;
                        publish(&mut |v| {
                            v.memory.insert(slot.clone(), value.clone());
                        });
                    }
                    Ok(Cmd::Params(p)) => s.set_live_params(&p)?,
                    Ok(Cmd::Abort) | Err(_) => {
                        s.cancel();
                        publish(&mut |v| v.state = "aborted".into());
                        return Ok(());
                    }
                }
                if paused {
                    continue;
                }
                publish(&mut |v| {
                    v.state = "running".into();
                    v.reason = None;
                });
            }
            let mut new: Vec<(u32, String)> = Vec::new();
            s.step(&mut |id, piece| {
                new.push((id, piece.to_string()));
                true
            })?;
            let logits = s.current_logits().to_vec();
            let (h, top) = logit_stats(&logits);
            let delta = prev.as_ref().filter(|p| p.len() == logits.len()).map(|p| {
                p.iter()
                    .zip(&logits)
                    .map(|(a, b)| ((a - b) as f64).powi(2))
                    .sum::<f64>()
                    .sqrt()
            });
            prev = Some(logits.clone());
            let mut hit: Option<Hit> = None;
            for (id, piece) in new {
                text.push_str(&piece);
                match gate.push(&piece) {
                    Step::Release(t) => cleared += t.len(),
                    Step::Block(refusal) => return Err(RuntimeError::Security(refusal)),
                }
                let mk = |kind: &str, detail: String| Hit {
                    token_index: index,
                    kind: kind.into(),
                    detail,
                };
                if hit.is_none() {
                    if watch.token_ids.contains(&id) {
                        hit = Some(mk("token_id", id.to_string()));
                    } else if watch.compute_trap
                        && text.matches("<COMPUTE_TRAP").count() > trap_seen
                    {
                        hit = Some(mk("compute_trap", "<COMPUTE_TRAP> emitted".into()));
                    } else if let Some((k, w)) = watch
                        .text_contains
                        .iter()
                        .enumerate()
                        .find(|(k, w)| text.matches(w.as_str()).count() > text_seen[*k])
                    {
                        hit = Some(mk("text", w.clone()));
                        text_seen[k] = text.matches(w.as_str()).count();
                    } else if watch
                        .every_n_tokens
                        .is_some_and(|n| (index + 1).is_multiple_of(n))
                    {
                        hit = Some(mk("every_n_tokens", (index + 1).to_string()));
                    }
                }
                trap_seen = text.matches("<COMPUTE_TRAP").count();
                held.push_back((
                    text.len(),
                    DebugToken {
                        index,
                        id,
                        piece,
                        entropy: h,
                        top_prob: top,
                    },
                ));
                index += 1;
            }
            if hit.is_none() {
                let i = index.saturating_sub(1);
                if watch.entropy_above.is_some_and(|e| h > e) {
                    hit = Some(Hit {
                        token_index: i,
                        kind: "entropy".into(),
                        detail: format!("{h:.4} nats"),
                    });
                } else if let (Some(lim), Some(d)) = (watch.logit_delta_above, delta) {
                    if d > lim {
                        hit = Some(Hit {
                            token_index: i,
                            kind: "state_delta".into(),
                            detail: format!("logit L2 change {d:.4}"),
                        });
                    }
                }
                if hit.is_none() {
                    if let Some((c, lim)) = watch
                        .cell_logit_above
                        .iter()
                        .find(|(c, lim)| logits.get(*c as usize).is_some_and(|x| x > lim))
                    {
                        hit = Some(Hit {
                            token_index: i,
                            kind: "cell_activation".into(),
                            detail: format!("cell {c} logit above {lim}"),
                        });
                    }
                }
            }
            if let Some(n) = steps_left.as_mut() {
                *n -= 1;
                if *n == 0 && hit.is_none() {
                    hit = Some(Hit {
                        token_index: index.saturating_sub(1),
                        kind: "step".into(),
                        detail: "step complete".into(),
                    });
                }
            }
            let inj = s.injected_tokens();
            let ctx = s.prompt_len() + inj + s.generated();
            // SECURITY: at a pause the person sees everything, so everything is checked first.
            if hit.is_some() {
                gate.check_full(&text).map_err(RuntimeError::Security)?;
                shown = text.len();
            } else {
                shown = shown.max(cleared);
            }
            let mut ready = Vec::new();
            while held.front().is_some_and(|(end, _)| *end <= shown) {
                ready.extend(held.pop_front().map(|(_, t)| t));
            }
            let tl = if hit.is_some() {
                top_k(&logits, 5)
            } else {
                Vec::new()
            };
            publish(&mut |v| {
                v.show(&mut ready, &text[..shown]);
                v.context_tokens = ctx;
                v.injected_tokens = inj;
                v.top_logits = tl.clone();
                if let Some(h) = &hit {
                    v.state = "paused".into();
                    v.reason = Some(h.clone());
                    v.hits.push(h.clone());
                }
            });
            if hit.is_some() {
                paused = true;
                steps_left = None;
            }
        }
    };
    if let Err(e) = run() {
        publish(&mut |v| {
            v.state = "failed".into();
            v.error = Some(e.to_string());
        });
    }
}

/// Request body of `POST /v1/nexus/debug/breakpoint`.
#[derive(Debug, Deserialize)]
pub struct DebugRequest {
    pub action: String,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub watch: Option<Watch>,
    #[serde(default)]
    pub steps: Option<usize>,
    #[serde(default)]
    pub slot: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub params: Option<crate::sampler::LiveParams>,
    /// How long to wait for the session to pause or finish before answering (ms, max 30 000).
    #[serde(default)]
    pub wait_ms: Option<u64>,
}

fn wait_settled(s: &DebugSession, after: u64, wait: Duration) -> Value {
    let deadline = Instant::now() + wait;
    let mut v = s.view.lock().unwrap_or_else(|p| p.into_inner());
    while v.version <= after || v.state == "running" {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        v = s
            .changed
            .wait_timeout(v, deadline - now)
            .map(|(g, _)| g)
            .unwrap_or_else(|p| p.into_inner().0);
        if v.state != "running" && v.version > after {
            break;
        }
    }
    serde_json::to_value(&*v).unwrap_or(Value::Null)
}

/// Runs one debugger action (used by the POST route and the WebSocket).
pub async fn debug_action(
    state: Arc<RuntimeAppState>,
    req: DebugRequest,
) -> std::result::Result<Value, Response> {
    let wait = Duration::from_millis(req.wait_ms.unwrap_or(10_000).min(30_000));
    if req.action == "start" {
        let model = req.model.clone().ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "start needs `model`",
            )
        })?;
        let prompt = req.prompt.clone().unwrap_or_default();
        if prompt.len() > 128 * 1024 {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "prompt over 128 KiB",
            ));
        }
        let watch = req.watch.clone().unwrap_or_default();
        watch.validate().map_err(runtime_err)?;
        // SECURITY: the same check as a chat prompt, before the model is loaded (CWE-693).
        crate::server::gate_chat_text(&state, &prompt, crate::media_content_gate::Stage::Prompt)
            .await
            .map_err(IntoResponse::into_response)?;
        let engine = state
            .get_or_load_engine(&model)
            .await
            .map_err(runtime_err)?;
        let id = random_id("dbg");
        let (tx, rx) = std::sync::mpsc::channel();
        let sess = Arc::new(DebugSession {
            view: Mutex::new(DebugView {
                session: id.clone(),
                model,
                state: "running".into(),
                reason: None,
                tokens: vec![],
                text: String::new(),
                hits: vec![],
                memory: BTreeMap::new(),
                top_logits: vec![],
                context_tokens: 0,
                injected_tokens: 0,
                version: 0,
                error: None,
            }),
            asked: tokio::sync::Mutex::new(prompt.clone()),
            changed: Condvar::new(),
            tx: Mutex::new(tx),
            created: Instant::now(),
        });
        {
            let mut all = sessions().lock().unwrap_or_else(|p| p.into_inner());
            if all.len() >= MAX_DEBUG_SESSIONS {
                // Evict the oldest finished session; refuse when all are live (CWE-400).
                let done: Option<String> = all
                    .iter()
                    .filter(|(_, s)| {
                        s.view
                            .lock()
                            .map(|v| v.state != "running" && v.state != "paused")
                            .unwrap_or(true)
                    })
                    .min_by_key(|(_, s)| s.created)
                    .map(|(k, _)| k.clone());
                match done {
                    Some(k) => {
                        all.remove(&k);
                    }
                    None => {
                        return Err(api_err(
                            StatusCode::TOO_MANY_REQUESTS,
                            "busy",
                            "8 debug sessions are live; abort one first",
                        ))
                    }
                }
            }
            all.insert(id.clone(), Arc::clone(&sess));
        }
        let params = gen_params(
            req.max_tokens.unwrap_or(64),
            req.temperature.unwrap_or(0.0),
            req.seed.unwrap_or(0),
        );
        let s2 = Arc::clone(&sess);
        let gate = crate::media_stream_gate::StreamGate::new(&state, "debugger").await;
        std::thread::Builder::new()
            .name("nexus-debug".into())
            .spawn(move || debug_worker(engine, prompt, params, watch, gate, s2, rx))
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, "failed", e.to_string()))?;
        let s3 = Arc::clone(&sess);
        return tokio::task::spawn_blocking(move || wait_settled(&s3, 0, wait))
            .await
            .map_err(|_| api_err(StatusCode::INTERNAL_SERVER_ERROR, "failed", "wait"));
    }
    let id = req.session.clone().ok_or_else(|| {
        api_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "`session` is required",
        )
    })?;
    let sess = sessions()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&id)
        .cloned()
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "not_found", "no such debug session"))?;
    let before = sess.view.lock().map(|v| v.version).unwrap_or(0);
    let cmd = match req.action.as_str() {
        "status" => None,
        "continue" => Some(Cmd::Continue),
        "step" => Some(Cmd::Step(req.steps.unwrap_or(1).min(4096))),
        "edit" => {
            let (slot, value) = (
                req.slot.clone().unwrap_or_default(),
                req.value.clone().unwrap_or_default(),
            );
            // SECURITY: slot names are short identifiers; values are bounded (CWE-20, CWE-400).
            if slot.is_empty()
                || slot.len() > 64
                || !slot
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                || value.len() > 4096
            {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "edit: slot [A-Za-z0-9_-]{1,64}, value <= 4096 bytes",
                ));
            }
            // SECURITY: an edit goes into the model like a prompt, so it is checked like one, together with the prompt
            // and the edits before it.
            let mut asked = sess.asked.lock().await;
            let all = format!("{asked}\n[{slot}] {value}\n");
            crate::server::gate_chat_text(&state, &all, crate::media_content_gate::Stage::Prompt)
                .await
                .map_err(IntoResponse::into_response)?;
            *asked = all;
            Some(Cmd::Edit(slot, value))
        }
        "set_params" => Some(Cmd::Params(req.params.clone().ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "set_params needs `params`",
            )
        })?)),
        "abort" => Some(Cmd::Abort),
        _ => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "action: start|status|continue|step|edit|set_params|abort",
            ))
        }
    };
    let Some(cmd) = cmd else {
        return Ok(
            serde_json::to_value(&*sess.view.lock().unwrap_or_else(|p| p.into_inner()))
                .unwrap_or(Value::Null),
        );
    };
    let settles = matches!(cmd, Cmd::Continue | Cmd::Step(_) | Cmd::Abort);
    {
        let st = sess
            .view
            .lock()
            .map(|v| v.state.clone())
            .unwrap_or_default();
        if st != "paused" {
            return Err(api_err(
                StatusCode::CONFLICT,
                "not_paused",
                format!("session is {st}; commands apply to a paused session"),
            ));
        }
    }
    sess.tx
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .send(cmd)
        .map_err(|_| api_err(StatusCode::GONE, "gone", "session worker has stopped"))?;
    let s3 = Arc::clone(&sess);
    let w = if settles {
        wait
    } else {
        Duration::from_millis(2000)
    };
    tokio::task::spawn_blocking(move || wait_settled(&s3, before, w))
        .await
        .map_err(|_| api_err(StatusCode::INTERNAL_SERVER_ERROR, "failed", "wait"))
}

/// `POST /v1/nexus/debug/breakpoint` (CAP-550).
pub async fn handle_debug(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DebugRequest>,
) -> Response {
    match debug_action(state, req).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

/// Query of the debugger WebSocket.
#[derive(Debug, Deserialize)]
pub struct DebugWsQuery {
    pub session: String,
}

/// `GET /v1/nexus/debug/breakpoint/ws?session=...`: pushes the session view as a JSON text message
/// whenever it changes; JSON text messages from the client are debugger actions on that session.
pub async fn handle_debug_ws(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<DebugWsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(sess) = sessions()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&q.session)
        .cloned()
    else {
        return api_err(StatusCode::NOT_FOUND, "not_found", "no such debug session");
    };
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |mut sock: WebSocket| async move {
            let mut seen = u64::MAX;
            loop {
                let (ver, snap) = {
                    let v = sess.view.lock().unwrap_or_else(|p| p.into_inner());
                    (v.version, serde_json::to_string(&*v).unwrap_or_default())
                };
                if ver != seen {
                    seen = ver;
                    if sock.send(Message::Text(snap)).await.is_err() {
                        return;
                    }
                }
                match tokio::time::timeout(Duration::from_millis(50), sock.recv()).await {
                    Ok(Some(Ok(Message::Text(t)))) => {
                        let mut req: DebugRequest = match serde_json::from_str(&t) {
                            Ok(r) => r,
                            Err(_) => {
                                let _ = sock
                                    .send(Message::Text(
                                        json!({"error": {"code": "invalid_request"}}).to_string(),
                                    ))
                                    .await;
                                continue;
                            }
                        };
                        req.session = Some(q.session.clone());
                        req.wait_ms = Some(0);
                        if let Err(r) = debug_action(Arc::clone(&state), req).await {
                            let _ = sock
                                .send(Message::Text(
                                    json!({"error": {"code": r.status().as_u16()}}).to_string(),
                                ))
                                .await;
                        }
                    }
                    Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return,
                    _ => {}
                }
            }
        })
}

// =================================================================================================
// CAP-552 tuner: paired local trials
// =================================================================================================

/// Request body of `POST /v1/nexus/tuner/profile`.
#[derive(Debug, Deserialize)]
pub struct TunerRequest {
    pub model: String,
    pub target_tok_per_sec: f64,
    #[serde(default)]
    pub max_ram_gb: Option<f64>,
    #[serde(default)]
    pub min_quality_floor: Option<f64>,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub prompt: Option<String>,
    /// Paired repeats per configuration (1..=5, default 2).
    #[serde(default)]
    pub repeats: Option<usize>,
}

/// One trial configuration.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TrialConfig {
    pub matvec_threads: usize,
    pub speculation: String,
    pub prefill_chunk: usize,
}

/// One measured configuration.
#[derive(Debug, Clone, Serialize)]
pub struct TrialResult {
    pub config: TrialConfig,
    pub decode_tok_per_sec: Vec<f64>,
    pub median_tok_per_sec: f64,
    pub ttft_ms: f64,
    pub ram_gb: f64,
    pub quality: f64,
    pub eligible: bool,
    pub note: String,
}

fn run_trial(
    engine: &crate::NexusEngine,
    prompt: &str,
    max_tokens: usize,
    cfg: &TrialConfig,
) -> Result<(Vec<u32>, f64, f64, usize)> {
    let _serial = (cfg.matvec_threads == 1).then(crate::SerialMatvecGuard::enter);
    let spec = match cfg.speculation.as_str() {
        "prompt_lookup" => {
            let mut s = crate::engine::SpecOptions::off();
            s.enabled = true;
            s
        }
        "early_exit" => {
            let layers = engine.manifest().architecture.num_layers;
            crate::engine::SpecOptions::early_exit((layers * 3 / 4).max(1), 4)
        }
        _ => crate::engine::SpecOptions::off(),
    };
    let ids = engine.prompt_token_ids(prompt)?;
    let params = gen_params(max_tokens, 0.0, 0);
    let t0 = Instant::now();
    let mut s = engine.begin_session(ids, &params, spec)?;
    while s.needs_prefill() {
        s.prefill(cfg.prefill_chunk)?;
    }
    let ttft = t0.elapsed().as_secs_f64() * 1000.0;
    let mut out = Vec::new();
    let t1 = Instant::now();
    while !s.is_done() {
        s.step(&mut |id, _| {
            out.push(id);
            true
        })?;
    }
    let dt = t1.elapsed().as_secs_f64().max(1e-9);
    let kv = s.kv_stored_bytes();
    Ok((out.clone(), out.len() as f64 / dt, ttft, kv))
}

/// The speed that memory allows when every token reads all weights once: `bandwidth` (bytes per second) divided by
/// `weight_bytes`. `plain` is the best speed that was measured without drafting.
///
/// `None` when the measurement is faster than that: then a token does not read all of the file (experts that are not
/// picked, a lookup table, weights that are held in a second form), so the quotient limits nothing and must not be
/// named as a reason.
pub fn bandwidth_bound(bandwidth: f64, weight_bytes: f64, plain: f64) -> Option<f64> {
    let bound = bandwidth / weight_bytes.max(1.0);
    (bound.is_finite() && bound > 0.0 && plain <= bound).then_some(bound)
}

/// Runs the paired trials and the decision (blocking; CPU only).
pub fn run_tuner(engine: &crate::NexusEngine, req: &TunerRequest) -> Result<Value> {
    if !(req.target_tok_per_sec.is_finite() && req.target_tok_per_sec > 0.0) {
        return Err(bad("target_tok_per_sec must be a positive number"));
    }
    let floor = req.min_quality_floor.unwrap_or(0.95);
    if !(0.0..=1.0).contains(&floor) {
        return Err(bad("min_quality_floor must be in [0, 1]"));
    }
    let max_tokens = req.max_tokens.unwrap_or(32).clamp(4, 256);
    let repeats = req.repeats.unwrap_or(2).clamp(1, 5);
    let prompt = req.prompt.clone().unwrap_or_else(|| {
        "List the planets of the solar system in order from the sun, one per line.".into()
    });
    if prompt.len() > 8192 {
        return Err(bad("prompt over 8 KiB"));
    }
    let default_threads = crate::matvec_threads();
    let mut configs = Vec::new();
    for th in [default_threads, 1]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .rev()
    {
        for spec in ["off", "prompt_lookup", "early_exit"] {
            for chunk in [usize::MAX, 16] {
                configs.push(TrialConfig {
                    matvec_threads: th,
                    speculation: spec.into(),
                    prefill_chunk: chunk,
                });
            }
        }
    }
    let model_gb = engine.file().file_size() as f64 / 1e9;
    let reference_cfg = TrialConfig {
        matvec_threads: default_threads,
        speculation: "off".into(),
        prefill_chunk: usize::MAX,
    };
    let (reference, ..) = run_trial(engine, &prompt, max_tokens, &reference_cfg)?;
    // Paired, interleaved repeats: every configuration runs once per round, so drift (thermal,
    // other load) hits all of them alike.
    let mut samples: Vec<Vec<(f64, f64, usize, f64, String)>> = vec![Vec::new(); configs.len()];
    for _ in 0..repeats {
        for (i, c) in configs.iter().enumerate() {
            match run_trial(engine, &prompt, max_tokens, c) {
                Ok((toks, tps, ttft, kv)) => {
                    let n = reference.len().max(toks.len()).max(1);
                    let same = reference
                        .iter()
                        .zip(&toks)
                        .take_while(|(a, b)| a == b)
                        .count();
                    samples[i].push((tps, ttft, kv, same as f64 / n as f64, String::new()));
                }
                Err(e) => samples[i].push((0.0, 0.0, 0, 0.0, e.to_string())),
            }
        }
    }
    let mut results = Vec::new();
    for (c, s) in configs.into_iter().zip(samples) {
        let mut tps: Vec<f64> = s.iter().map(|x| x.0).collect();
        let mut sorted = tps.clone();
        sorted.sort_by(f64::total_cmp);
        let med = sorted[sorted.len() / 2];
        let ram = model_gb + s.iter().map(|x| x.2).max().unwrap_or(0) as f64 / 1e9;
        let quality = s.iter().map(|x| x.3).fold(1.0, f64::min);
        let err = s.iter().find(|x| !x.4.is_empty()).map(|x| x.4.clone());
        let ram_ok = req.max_ram_gb.is_none_or(|m| ram <= m);
        let eligible = err.is_none() && ram_ok && quality >= floor;
        let note = match (&err, ram_ok, quality >= floor) {
            (Some(e), ..) => format!("refused: {e}"),
            (None, false, _) => "over the RAM cap".into(),
            (None, true, false) => "below the quality floor".into(),
            _ => "ok".into(),
        };
        tps.iter_mut()
            .for_each(|x| *x = (*x * 100.0).round() / 100.0);
        results.push(TrialResult {
            config: c,
            decode_tok_per_sec: tps,
            median_tok_per_sec: med,
            ttft_ms: s.iter().map(|x| x.1).sum::<f64>() / s.len() as f64,
            ram_gb: ram,
            quality,
            eligible,
            note,
        });
    }
    let best = results
        .iter()
        .filter(|r| r.eligible)
        .max_by(|a, b| a.median_tok_per_sec.total_cmp(&b.median_tok_per_sec))
        .cloned();
    // All processor threads over a buffer that no cache holds; read once per process.
    let bw = crate::mem_bandwidth::cached().peak_mb_s as f64 * 1e6;
    let weight_bytes = engine.file().file_size() as f64;
    let plain = results
        .iter()
        .filter(|r| r.config.speculation == "off")
        .map(|r| r.median_tok_per_sec)
        .fold(0.0, f64::max);
    let bound = bandwidth_bound(bw, weight_bytes, plain);
    let feasible = best
        .as_ref()
        .is_some_and(|b| b.median_tok_per_sec >= req.target_tok_per_sec);
    let mut out = json!({
        "model": req.model, "target_tok_per_sec": req.target_tok_per_sec, "max_ram_gb": req.max_ram_gb, "min_quality_floor": floor,
        "feasible": feasible, "best": best, "trials": results, "repeats": repeats, "max_tokens": max_tokens,
        "backends": {"cpu_simd": "measured (kernels pick AVX2 / NEON at run time)", "wgpu": "not tried: GPU work needs the owner's opt-in (PC pass)"},
        "evidence": {"memory_bandwidth_gb_s": bw / 1e9, "weight_bytes": weight_bytes, "bandwidth_bound_tok_per_sec": bound},
    });
    if !feasible {
        let best_tps = best.as_ref().map(|b| b.median_tok_per_sec).unwrap_or(0.0);
        out["infeasibility"] = json!({
            "best_measured_tok_per_sec": best_tps,
            "shortfall_ratio": if best_tps > 0.0 { req.target_tok_per_sec / best_tps } else { f64::INFINITY },
            "reason": if let Some(bound) = bound.filter(|b| req.target_tok_per_sec > *b) {
                format!("the target is above the memory-bandwidth bound of this machine for this model ({bound:.1} tok/s = {:.2} GB/s / {:.1} MB of weights per token)", bw / 1e9, weight_bytes / 1e6)
            } else if best.is_none() {
                "no configuration met the RAM cap and quality floor".to_string()
            } else {
                "no measured configuration reached the target on this machine".to_string()
            },
        });
        if !out["infeasibility"]["shortfall_ratio"].is_number() {
            out["infeasibility"]["shortfall_ratio"] = Value::Null;
        }
    }
    Ok(out)
}

/// `POST /v1/nexus/tuner/profile` (CAP-552).
pub async fn handle_tuner_profile(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<TunerRequest>,
) -> Response {
    let engine = match state.get_or_load_engine(&req.model).await {
        Ok(e) => e,
        Err(e) => return runtime_err(e),
    };
    // SECURITY: one tuner run at a time (CPU-heavy, CWE-400).
    static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let Ok(_g) = BUSY.try_lock() else {
        return api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "busy",
            "a tuner run is already going",
        );
    };
    match tokio::task::spawn_blocking(move || run_tuner(&engine, &req)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => runtime_err(e),
        Err(_) => api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
            "tuner worker stopped",
        ),
    }
}

// =================================================================================================
// CAP-554 slice atlas
// =================================================================================================

/// Role and slice key of a tensor name (GGUF `blk.N.` and HF `model.layers.N.` naming).
pub fn slice_of(name: &str) -> (Option<usize>, String, String) {
    let n = name.to_ascii_lowercase();
    let layer = ["blk.", "model.layers.", "layers.", "transformer.h."]
        .iter()
        .find_map(|p| {
            n.strip_prefix(p)
                .and_then(|r| r.split('.').next())
                .and_then(|x| x.parse::<usize>().ok())
        });
    let role = if n.contains("exps") || n.contains("experts") {
        "experts"
    } else if n.contains("attn")
        || n.contains("attention")
        || n.contains("q_proj")
        || n.contains("k_proj")
        || n.contains("v_proj")
        || n.contains("o_proj")
    {
        "attention"
    } else if n.contains("ffn")
        || n.contains("mlp")
        || n.contains("gate")
        || n.contains("up_proj")
        || n.contains("down_proj")
    {
        "ffn"
    } else if n.contains("norm") {
        "norm"
    } else if n.contains("embd") || n.contains("embed") {
        "embedding"
    } else if n.starts_with("output") || n.contains("lm_head") {
        "output"
    } else {
        "other"
    };
    let key = match layer {
        Some(l) => format!("L{l}.{role}"),
        None => format!("global.{role}"),
    };
    (layer, role.to_string(), key)
}

/// 64-D weight-space centroid: a fixed seeded +-1 random projection of (a strided sample of) the
/// slice's weights, L2-normalised. Deterministic; distinct weights give distinct centroids.
pub fn weight_centroid(chunks: &[Vec<f32>], dims: usize) -> Vec<f32> {
    let mut c = vec![0f64; dims];
    let mut k = 0u64;
    for w in chunks {
        let stride = (w.len() / 65_536).max(1);
        for x in w.iter().step_by(stride) {
            let h = Sha256::digest(k.to_le_bytes());
            for (j, cj) in c.iter_mut().enumerate() {
                let bit = h[j / 8 % 32] >> (j % 8) & 1;
                *cj += if bit == 1 { *x as f64 } else { -(*x as f64) };
            }
            k += 1;
        }
    }
    let n = c.iter().map(|x| x * x).sum::<f64>().sqrt().max(1e-12);
    c.iter().map(|x| (x / n) as f32).collect()
}

/// Query of `GET /v1/nexus/atlas/map`.
#[derive(Debug, Deserialize)]
pub struct AtlasQuery {
    pub model: String,
    #[serde(default)]
    pub centroids: Option<bool>,
}

/// Builds the atlas of a loaded engine (blocking: reads weights for the centroids).
pub fn build_atlas(
    engine: &crate::NexusEngine,
    models_dir: &std::path::Path,
    model: &str,
    with_centroids: bool,
) -> Result<Value> {
    let nf = engine.file();
    let m = nf.manifest();
    let mut slices: BTreeMap<
        String,
        (
            Option<usize>,
            String,
            u64,
            u64,
            Vec<String>,
            BTreeMap<String, u64>,
        ),
    > = BTreeMap::new();
    let mut total = 0u64;
    for t in &m.tensors {
        let (layer, role, key) = slice_of(&t.name);
        let params = t.shape.iter().product::<usize>() as u64;
        total += params;
        let e = slices
            .entry(key)
            .or_insert((layer, role, 0, 0, vec![], BTreeMap::new()));
        e.2 += params;
        e.3 += t.byte_len;
        e.4.push(t.name.clone());
        *e.5.entry(format!("{:?}", t.dtype).to_ascii_lowercase())
            .or_insert(0) += params;
    }
    // Growth history: `<model>.nxdelta` beside the model, verified against the model's SHA-256.
    let mut history: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut history_note = "no .nxdelta sidecar".to_string();
    let side = models_dir.join(format!("{model}.nxdelta"));
    if side.is_file() {
        let bytes = std::fs::read(&side)?;
        let base = {
            let mut h = Sha256::new();
            let mut f = std::fs::File::open(&nf.path)?;
            std::io::copy(&mut f, &mut h)?;
            hex::encode(h.finalize())
        };
        let ov = crate::fourth_mode_core::NxDeltaOverlay::from_sidecar_bytes(&bytes, &base)?;
        history_note = format!("{} verified records", ov.records.len());
        for (i, r) in ov.records.iter().enumerate() {
            let (_, _, key) = slice_of(&r.tensor);
            history.entry(key).or_default().push(json!({"seq": i + 1, "tensor": r.tensor, "offset": r.offset, "bytes": r.bytes.len(), "hash": r.hash}));
        }
    }
    let mut layers: BTreeMap<usize, Vec<Value>> = BTreeMap::new();
    let mut globals = Vec::new();
    for (key, (layer, role, params, bytes, tensors, dtypes)) in &slices {
        let centroid = if with_centroids {
            let mut chunks = Vec::new();
            for t in tensors.iter().take(64) {
                if let Ok(w) = nf.read_tensor_f32(t) {
                    chunks.push(w);
                }
            }
            Some(weight_centroid(&chunks, 64))
        } else {
            None
        };
        let mut tags = vec![role.clone()];
        tags.extend(dtypes.keys().cloned());
        let v = json!({"slice": key, "layer": layer, "role": role, "tags": tags, "parameters": params, "bytes": bytes, "tensors": tensors.len(), "tensor_names": tensors,
                       "centroid_64d": centroid, "growth": history.get(key).cloned().unwrap_or_default()});
        match layer {
            Some(l) => layers.entry(*l).or_default().push(v),
            None => globals.push(v),
        }
    }
    Ok(json!({
        "model": model, "architecture": m.architecture.family, "total_parameters": total, "slice_count": slices.len(),
        "layers": layers.into_iter().map(|(l, s)| json!({"layer": l, "slices": s})).collect::<Vec<_>>(),
        "globals": globals, "growth_history": history_note,
    }))
}

/// `GET /v1/nexus/atlas/map?model=...` (CAP-554).
pub async fn handle_atlas_map(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<AtlasQuery>,
) -> Response {
    let clean = match crate::server::validate_model_name(&q.model) {
        Ok(c) => c,
        Err(e) => return runtime_err(e),
    };
    let engine = match state.get_or_load_engine(&clean).await {
        Ok(e) => e,
        Err(e) => return runtime_err(e),
    };
    let dir = state.models_dir.clone();
    let with = q.centroids.unwrap_or(true);
    match tokio::task::spawn_blocking(move || build_atlas(&engine, &dir, &clean, with)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => runtime_err(e),
        Err(_) => api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
            "atlas worker stopped",
        ),
    }
}

// =================================================================================================
// CAP-559 NEXUS-Wire v1
// =================================================================================================

/// NEXUS-Wire v1 frame header size and caps.
pub const WIRE_MAGIC: &[u8; 4] = b"NXW1";
pub const WIRE_HEADER: usize = 16;
pub const WIRE_MAX_PAYLOAD: usize = 1 << 20;
pub const WIRE_MAX_STREAMS: usize = 8;

/// Channels. 1..=6 are the six typed output heads of CAP-321.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[repr(u8)]
pub enum WireChannel {
    Control = 0,
    Text = 1,
    Epistemic = 2,
    ComputeTrap = 3,
    StateDelta = 4,
    Halt = 5,
    Pointer = 6,
    Latent = 7,
}

impl WireChannel {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Control,
            1 => Self::Text,
            2 => Self::Epistemic,
            3 => Self::ComputeTrap,
            4 => Self::StateDelta,
            5 => Self::Halt,
            6 => Self::Pointer,
            7 => Self::Latent,
            _ => return None,
        })
    }
}

/// Flag bits.
pub const WIRE_END: u8 = 1;
pub const WIRE_ERROR: u8 = 2;

/// One frame.
#[derive(Debug, Clone, PartialEq)]
pub struct WireFrame {
    pub channel: WireChannel,
    pub flags: u8,
    pub stream: u32,
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl WireFrame {
    /// `NXW1 | ver u8 | channel u8 | flags u8 | 0 u8 | stream u32 LE | seq u32 LE` + payload
    /// (the payload length is the rest of the WebSocket binary message).
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.payload.len() > WIRE_MAX_PAYLOAD {
            return Err(bad("wire: payload over 1 MiB"));
        }
        let mut v = Vec::with_capacity(WIRE_HEADER + self.payload.len());
        v.extend_from_slice(WIRE_MAGIC);
        v.extend_from_slice(&[1, self.channel as u8, self.flags, 0]);
        v.extend_from_slice(&self.stream.to_le_bytes());
        v.extend_from_slice(&self.seq.to_le_bytes());
        v.extend_from_slice(&self.payload);
        Ok(v)
    }
    /// Strict decode (SECURITY: magic, version, reserved byte, channel and size checked, CWE-20).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < WIRE_HEADER
            || &b[..4] != WIRE_MAGIC
            || b[4] != 1
            || b[7] != 0
            || b.len() - WIRE_HEADER > WIRE_MAX_PAYLOAD
        {
            return Err(bad("wire: bad frame header"));
        }
        let channel = WireChannel::from_u8(b[5]).ok_or_else(|| bad("wire: unknown channel"))?;
        Ok(Self {
            channel,
            flags: b[6],
            stream: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            seq: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            payload: b[WIRE_HEADER..].to_vec(),
        })
    }
}

fn json_frame(channel: WireChannel, flags: u8, stream: u32, seq: u32, v: &Value) -> WireFrame {
    WireFrame {
        channel,
        flags,
        stream,
        seq,
        payload: v.to_string().into_bytes(),
    }
}

/// Streams one generation's six typed heads as frames on `tx` (blocking, in a worker thread).
///
/// SECURITY (CWE-693): `gate` is the same content check as for a streamed chat answer. All frames of a token, also the
/// one with its number, wait until the text around the token has been checked. A refused text ends the stream with an
/// error frame that names the rule, and the waiting frames are never sent.
fn wire_generate(
    engine: Arc<crate::NexusEngine>,
    stream: u32,
    prompt: String,
    params: crate::GenParams,
    mut gate: crate::media_stream_gate::StreamGate,
    tx: tokio::sync::mpsc::Sender<WireFrame>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
) {
    use crate::media_stream_gate::Step;
    let mut seq = 0u32;
    let mut send = |ch: WireChannel, flags: u8, payload: Vec<u8>| -> bool {
        seq += 1;
        tx.blocking_send(WireFrame {
            channel: ch,
            flags,
            stream,
            seq,
            payload,
        })
        .is_ok()
    };
    let res = (|| -> Result<(String, usize)> {
        let ids = engine.prompt_token_ids(&prompt)?;
        let mut s = engine.begin_session(ids, &params, crate::engine::SpecOptions::off())?;
        s.prefill(usize::MAX)?;
        let mut text = String::new();
        let mut index = 0usize;
        // The frames of each token that waits, with the length of the text up to its end, and how much of the text the
        // check has let through.
        let mut held: VecDeque<(usize, Vec<(WireChannel, Vec<u8>)>)> = VecDeque::new();
        let mut cleared = 0usize;
        while !s.is_done() {
            // `{"op":"cancel"}` on the control channel stops the stream between tokens.
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                s.cancel();
                return Ok(("cancelled".into(), index));
            }
            let mut pieces: Vec<(u32, String)> = Vec::new();
            s.step(&mut |id, p| {
                pieces.push((id, p.to_string()));
                true
            })?;
            let (h, top) = logit_stats(s.current_logits());
            for (id, p) in pieces {
                let before_traps = text.matches("<COMPUTE_TRAP").count();
                let before_ptrs = text.matches("<COPY_SPAN").count();
                text.push_str(&p);
                match gate.push(&p) {
                    Step::Release(t) => cleared += t.len(),
                    Step::Block(refusal) => return Err(RuntimeError::Security(refusal)),
                }
                let at = || json!({"token_index": index}).to_string().into_bytes();
                let mut frames = Vec::with_capacity(2);
                if !p.is_empty() {
                    frames.push((WireChannel::Text, p.into_bytes()));
                }
                frames.push((
                    WireChannel::Epistemic,
                    json!({"token_index": index, "token_id": id, "entropy": h, "top_prob": top})
                        .to_string()
                        .into_bytes(),
                ));
                if text.matches("<COMPUTE_TRAP").count() > before_traps {
                    frames.push((WireChannel::ComputeTrap, at()));
                }
                if text.matches("<COPY_SPAN").count() > before_ptrs {
                    frames.push((WireChannel::Pointer, at()));
                }
                held.push_back((text.len(), frames));
                index += 1;
            }
            while held.front().is_some_and(|(end, _)| *end <= cleared) {
                for (channel, payload) in held.pop_front().into_iter().flat_map(|(_, f)| f) {
                    if !send(channel, 0, payload) {
                        return Err(bad("client gone"));
                    }
                }
            }
        }
        if let Step::Block(refusal) = gate.finish() {
            return Err(RuntimeError::Security(refusal));
        }
        for (channel, payload) in held.into_iter().flat_map(|(_, f)| f) {
            if !send(channel, 0, payload) {
                return Err(bad("client gone"));
            }
        }
        let r = s.finish(&mut |_, _| true);
        Ok((r.finish_reason, index))
    })();
    let halt = match res {
        Ok((reason, n)) => (0, json!({"finish_reason": reason, "tokens": n})),
        Err(e) => (WIRE_ERROR, json!({"error": e.to_string()})),
    };
    send(
        WireChannel::Halt,
        WIRE_END | halt.0,
        halt.1.to_string().into_bytes(),
    );
}

/// `GET /v1/nexus/wire` (CAP-559): NEXUS-Wire v1 over a WebSocket.
///
/// Client -> server: binary frames. Channel 0 (control) carries JSON:
/// `{"op":"generate","model","prompt","max_tokens","temperature","seed"}` starts stream `stream`;
/// `{"op":"state_patch", ...StatePatchRequest}` answers on channel 4; `{"op":"cancel"}` ends a
/// stream. Channel 7 frames are latent-bus packets (`application/x-nexus-latent-v1`), answered on
/// channel 7. Server -> client: frames of every live stream interleaved; each stream ends with a
/// `halt` frame flagged END.
pub async fn handle_wire(
    State(state): State<Arc<RuntimeAppState>>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.max_message_size(WIRE_HEADER + WIRE_MAX_PAYLOAD)
        .on_upgrade(move |sock| wire_session(state, sock))
}

async fn wire_session(state: Arc<RuntimeAppState>, sock: WebSocket) {
    use futures_util::{SinkExt, StreamExt};
    let (mut sink, mut source) = sock.split();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<WireFrame>(256);
    let writer = tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            let Ok(b) = f.encode() else { continue };
            if sink.send(Message::Binary(b)).await.is_err() {
                break;
            }
        }
    });
    // Live streams and their cancel flags (SECURITY: at most 8 per socket, CWE-400).
    let live: Arc<Mutex<HashMap<u32, Arc<std::sync::atomic::AtomicBool>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let err = |tx: &tokio::sync::mpsc::Sender<WireFrame>, stream: u32, msg: &str| {
        let _ = tx.try_send(json_frame(
            WireChannel::Control,
            WIRE_ERROR | WIRE_END,
            stream,
            0,
            &json!({"error": msg}),
        ));
    };
    while let Some(Ok(msg)) = source.next().await {
        let bytes = match msg {
            Message::Binary(b) => b,
            Message::Close(_) => break,
            _ => continue,
        };
        let f = match WireFrame::decode(&bytes) {
            Ok(f) => f,
            Err(e) => {
                err(&tx, 0, &e.to_string());
                continue;
            }
        };
        match f.channel {
            WireChannel::Control => {
                let Ok(v) = serde_json::from_slice::<Value>(&f.payload) else {
                    err(&tx, f.stream, "control payload is not JSON");
                    continue;
                };
                match v.get("op").and_then(Value::as_str) {
                    Some("generate") => {
                        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        {
                            let mut l = live.lock().unwrap_or_else(|p| p.into_inner());
                            if l.len() >= WIRE_MAX_STREAMS || l.contains_key(&f.stream) {
                                err(&tx, f.stream, "stream id in use or 8 streams live");
                                continue;
                            }
                            l.insert(f.stream, Arc::clone(&cancel));
                        }
                        let model = v
                            .get("model")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let prompt = v
                            .get("prompt")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let params = gen_params(
                            v.get("max_tokens").and_then(Value::as_u64).unwrap_or(64) as usize,
                            v.get("temperature").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                            v.get("seed").and_then(Value::as_u64).unwrap_or(0),
                        );
                        // SECURITY: the same check as a chat prompt, before the model is loaded (CWE-693).
                        let loaded = match crate::server::gate_chat_text(
                            &state,
                            &prompt,
                            crate::media_content_gate::Stage::Prompt,
                        )
                        .await
                        {
                            Ok(()) => state.get_or_load_engine(&model).await,
                            Err(refusal) => Err(refusal.0),
                        };
                        let engine = match loaded {
                            Ok(e) => e,
                            Err(e) => {
                                live.lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .remove(&f.stream);
                                err(&tx, f.stream, &e.to_string());
                                continue;
                            }
                        };
                        let gate =
                            crate::media_stream_gate::StreamGate::new(&state, "wire-stream").await;
                        let (tx2, live2, stream) = (tx.clone(), Arc::clone(&live), f.stream);
                        tokio::task::spawn_blocking(move || {
                            wire_generate(engine, stream, prompt, params, gate, tx2, cancel);
                            live2
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&stream);
                        });
                    }
                    Some("state_patch") => {
                        let db = data_dir(&state).join("state_patch.db");
                        let (tx2, stream) = (tx.clone(), f.stream);
                        tokio::task::spawn_blocking(move || {
                            let lines = serde_json::from_value::<StatePatchRequest>(v)
                                .map_err(|e| bad(e.to_string()))
                                .and_then(|r| run_state_patch(&db, r));
                            match lines {
                                Ok(lines) => {
                                    let n = lines.len();
                                    for (i, l) in lines.iter().enumerate() {
                                        let _ = tx2.blocking_send(json_frame(
                                            WireChannel::StateDelta,
                                            if i + 1 == n { WIRE_END } else { 0 },
                                            stream,
                                            i as u32 + 1,
                                            l,
                                        ));
                                    }
                                }
                                Err(e) => {
                                    let _ = tx2.blocking_send(json_frame(
                                        WireChannel::StateDelta,
                                        WIRE_END | WIRE_ERROR,
                                        stream,
                                        1,
                                        &json!({"error": e.to_string()}),
                                    ));
                                }
                            }
                        });
                    }
                    Some("cancel") => match live
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get(&f.stream)
                    {
                        Some(c) => c.store(true, std::sync::atomic::Ordering::Relaxed),
                        None => err(&tx, f.stream, "no such live stream"),
                    },
                    _ => err(&tx, f.stream, "unknown control op"),
                }
            }
            WireChannel::Latent => {
                let out = state
                    .latent_bus
                    .lock()
                    .map_err(|_| bad("latent bus poisoned"))
                    .and_then(|mut b| b.exchange(&f.payload));
                let frame = match out {
                    Ok(o) => json_frame(
                        WireChannel::Latent,
                        WIRE_END,
                        f.stream,
                        f.seq,
                        &json!({"delivered": o.delivered, "sender_backlog": o.sender_backlog, "reply_hex": o.reply.as_ref().map(hex::encode)}),
                    ),
                    Err(e) => json_frame(
                        WireChannel::Latent,
                        WIRE_END | WIRE_ERROR,
                        f.stream,
                        f.seq,
                        &json!({"error": e.to_string()}),
                    ),
                };
                let _ = tx.send(frame).await;
            }
            _ => err(
                &tx,
                f.stream,
                "clients send on the control (0) or latent (7) channel only",
            ),
        }
    }
    drop(tx);
    let _ = writer.await;
}

// =================================================================================================
// CAP-560 polyglot gateway: OpenAI Assistants + MCP server (dialect adapters)
// =================================================================================================

async fn neutral_chat(
    state: Arc<RuntimeAppState>,
    model: &str,
    messages: Vec<Value>,
    max_tokens: Option<u64>,
    temperature: Option<f64>,
) -> std::result::Result<Value, Response> {
    let body = json!({"model": model, "messages": messages, "max_tokens": max_tokens.unwrap_or(256), "temperature": temperature.unwrap_or(0.0), "stream": false});
    let req: crate::server::OpenAiChatRequest = serde_json::from_value(body)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;
    let resp = match crate::server::handle_v1_chat_completions(State(state), Json(req)).await {
        Ok(r) => r,
        Err(e) => return Err(e.into_response()),
    };
    let status = resp.status();
    let bytes = axum::body::to_bytes(
        resp.into_body(),
        crate::api_surface::LIMIT_TEXT_BYTES as usize,
    )
    .await
    .unwrap_or_default();
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if !status.is_success() {
        return Err((status, Json(v)).into_response());
    }
    Ok(v)
}

#[derive(Default)]
struct AssistStore {
    assistants: BTreeMap<String, Value>,
    threads: BTreeMap<String, (Vec<Value>, BTreeMap<String, Value>)>,
    order: VecDeque<String>,
}

static ASSIST: OnceLock<tokio::sync::Mutex<AssistStore>> = OnceLock::new();
const MAX_THREADS: usize = 1024;
const MAX_THREAD_MESSAGES: usize = 256;

fn assist() -> &'static tokio::sync::Mutex<AssistStore> {
    ASSIST.get_or_init(Default::default)
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn assistants_on(state: &RuntimeAppState) -> Option<Response> {
    (!state.dialect_adapters.read().await.contains("openai-assistants")).then(|| (StatusCode::NOT_FOUND, Json(json!({"refused": "dialect-disabled:openai-assistants", "note": "enable it via POST /v1/nexus/dialects"}))).into_response())
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(|p| {
                p.get("text")
                    .and_then(|t| t.get("value").or(Some(t)))
                    .and_then(Value::as_str)
            })
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

/// `POST /v1/assistants`.
pub async fn handle_assistant_create(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<Value>,
) -> Response {
    if let Some(r) = assistants_on(&state).await {
        return r;
    }
    let model = b.get("model").and_then(Value::as_str).unwrap_or("");
    let instr = b.get("instructions").and_then(Value::as_str).unwrap_or("");
    if model.is_empty() || instr.len() > 32 * 1024 {
        return api_err(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "assistant needs `model`; instructions <= 32 KiB",
        );
    }
    let id = random_id("asst");
    let a = json!({"id": id, "object": "assistant", "created_at": now_s(), "model": model, "instructions": instr, "name": b.get("name").cloned().unwrap_or(Value::Null), "tools": []});
    let mut st = assist().lock().await;
    if st.assistants.len() >= MAX_THREADS {
        return api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit",
            "assistant store full",
        );
    }
    st.assistants.insert(id, a.clone());
    Json(a).into_response()
}

/// `GET /v1/assistants/{id}`.
pub async fn handle_assistant_get(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
) -> Response {
    if let Some(r) = assistants_on(&state).await {
        return r;
    }
    match assist().lock().await.assistants.get(&id) {
        Some(a) => Json(a.clone()).into_response(),
        None => api_err(StatusCode::NOT_FOUND, "not_found", "no such assistant"),
    }
}

/// `POST /v1/threads`.
pub async fn handle_thread_create(
    State(state): State<Arc<RuntimeAppState>>,
    body: Option<Json<Value>>,
) -> Response {
    if let Some(r) = assistants_on(&state).await {
        return r;
    }
    let id = random_id("thread");
    let mut st = assist().lock().await;
    if st.threads.len() >= MAX_THREADS {
        // SECURITY: bounded store; the oldest thread is dropped (CWE-400).
        if let Some(old) = st.order.pop_front() {
            st.threads.remove(&old);
        }
    }
    let mut msgs = Vec::new();
    for m in body
        .as_ref()
        .and_then(|b| b.get("messages"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_THREAD_MESSAGES)
    {
        msgs.push(json!({"id": random_id("msg"), "object": "thread.message", "created_at": now_s(), "thread_id": id, "role": m.get("role").and_then(Value::as_str).unwrap_or("user"),
                         "content": [{"type": "text", "text": {"value": text_of(m.get("content").unwrap_or(&Value::Null)), "annotations": []}}]}));
    }
    st.threads.insert(id.clone(), (msgs, BTreeMap::new()));
    st.order.push_back(id.clone());
    Json(json!({"id": id, "object": "thread", "created_at": now_s(), "metadata": {}}))
        .into_response()
}

/// `POST /v1/threads/{id}/messages`.
pub async fn handle_thread_message_add(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
    Json(b): Json<Value>,
) -> Response {
    if let Some(r) = assistants_on(&state).await {
        return r;
    }
    let role = b.get("role").and_then(Value::as_str).unwrap_or("user");
    if role != "user" && role != "assistant" {
        return api_err(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "role must be user or assistant",
        );
    }
    let text = text_of(b.get("content").unwrap_or(&Value::Null));
    if text.len() > 128 * 1024 {
        return api_err(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "content over 128 KiB",
        );
    }
    let mut st = assist().lock().await;
    let Some((msgs, _)) = st.threads.get_mut(&id) else {
        return api_err(StatusCode::NOT_FOUND, "not_found", "no such thread");
    };
    if msgs.len() >= MAX_THREAD_MESSAGES {
        return api_err(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "thread is full (256 messages)",
        );
    }
    let m = json!({"id": random_id("msg"), "object": "thread.message", "created_at": now_s(), "thread_id": id, "role": role, "content": [{"type": "text", "text": {"value": text, "annotations": []}}]});
    msgs.push(m.clone());
    Json(m).into_response()
}

/// `GET /v1/threads/{id}/messages` (newest first, like OpenAI's default `order=desc`).
pub async fn handle_thread_messages(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
) -> Response {
    if let Some(r) = assistants_on(&state).await {
        return r;
    }
    match assist().lock().await.threads.get(&id) {
        Some((m, _)) => {
            Json(json!({"object": "list", "data": m.iter().rev().cloned().collect::<Vec<_>>()}))
                .into_response()
        }
        None => api_err(StatusCode::NOT_FOUND, "not_found", "no such thread"),
    }
}

/// `POST /v1/threads/{id}/runs`: runs the assistant on the thread (synchronously; the run is
/// returned `completed` and the answer is appended as an assistant message).
pub async fn handle_thread_run(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
    Json(b): Json<Value>,
) -> Response {
    if let Some(r) = assistants_on(&state).await {
        return r;
    }
    let asst_id = b
        .get("assistant_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (asst, msgs) = {
        let st = assist().lock().await;
        let Some(a) = st.assistants.get(&asst_id).cloned() else {
            return api_err(StatusCode::NOT_FOUND, "not_found", "no such assistant");
        };
        let Some((m, _)) = st.threads.get(&id) else {
            return api_err(StatusCode::NOT_FOUND, "not_found", "no such thread");
        };
        (a, m.clone())
    };
    let mut chat = Vec::new();
    let instr = asst["instructions"].as_str().unwrap_or("");
    if !instr.is_empty() {
        chat.push(json!({"role": "system", "content": instr}));
    }
    for m in &msgs {
        chat.push(json!({"role": m["role"], "content": text_of(&m["content"])}));
    }
    let model = asst["model"].as_str().unwrap_or("").to_string();
    let run_id = random_id("run");
    let out = neutral_chat(
        Arc::clone(&state),
        &model,
        chat,
        b.get("max_completion_tokens").and_then(Value::as_u64),
        b.get("temperature").and_then(Value::as_f64),
    )
    .await;
    let mut st = assist().lock().await;
    let Some((m, runs)) = st.threads.get_mut(&id) else {
        return api_err(StatusCode::NOT_FOUND, "not_found", "thread was dropped");
    };
    let run = match out {
        Ok(v) => {
            let answer = v["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or("")
                .to_string();
            if m.len() < MAX_THREAD_MESSAGES {
                m.push(json!({"id": random_id("msg"), "object": "thread.message", "created_at": now_s(), "thread_id": id, "role": "assistant", "assistant_id": asst_id, "run_id": run_id,
                              "content": [{"type": "text", "text": {"value": answer, "annotations": []}}]}));
            }
            json!({"id": run_id, "object": "thread.run", "created_at": now_s(), "thread_id": id, "assistant_id": asst_id, "model": model, "status": "completed", "usage": v.get("usage").cloned().unwrap_or(Value::Null)})
        }
        Err(r) => {
            json!({"id": run_id, "object": "thread.run", "thread_id": id, "assistant_id": asst_id, "status": "failed", "last_error": {"code": "server_error", "message": format!("decode failed with HTTP {}", r.status().as_u16())}})
        }
    };
    if runs.len() < MAX_THREAD_MESSAGES {
        runs.insert(run_id, run.clone());
    }
    Json(run).into_response()
}

/// `GET /v1/threads/{id}/runs/{run_id}`.
pub async fn handle_thread_run_get(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath((id, run)): AxPath<(String, String)>,
) -> Response {
    if let Some(r) = assistants_on(&state).await {
        return r;
    }
    match assist()
        .lock()
        .await
        .threads
        .get(&id)
        .and_then(|(_, r)| r.get(&run))
    {
        Some(v) => Json(v.clone()).into_response(),
        None => api_err(StatusCode::NOT_FOUND, "not_found", "no such run"),
    }
}

/// MCP protocol revision this server speaks.
pub const MCP_PROTOCOL: &str = "2025-06-18";

/// `POST /mcp` (CAP-560): a Streamable-HTTP MCP server (JSON responses) exposing NEXUS as tools:
/// `nexus_chat` (decode through the neutral chat surface) and `nexus_models` (installed models).
pub async fn handle_mcp(
    State(state): State<Arc<RuntimeAppState>>,
    headers: axum::http::HeaderMap,
    Json(msg): Json<Value>,
) -> Response {
    if !state.dialect_adapters.read().await.contains("mcp-server") {
        return (StatusCode::NOT_FOUND, Json(json!({"refused": "dialect-disabled:mcp-server", "note": "enable it via POST /v1/nexus/dialects"}))).into_response();
    }
    // SECURITY: the MCP Streamable HTTP transport requires servers to validate Origin against DNS rebinding;
    // a browser Origin that is not a local one is refused (CWE-346/CWE-350).
    if let Some(o) = headers.get(axum::http::header::ORIGIN) {
        if !o
            .to_str()
            .map(crate::server::is_allowed_localhost_origin)
            .unwrap_or(false)
        {
            return api_err(
                StatusCode::FORBIDDEN,
                "origin_refused",
                "cross-origin MCP call refused",
            );
        }
    }
    let id = msg.get("id").cloned();
    let reply = |result: std::result::Result<Value, (i64, String)>| -> Response {
        match result {
            Ok(r) => Json(json!({"jsonrpc": "2.0", "id": id.clone().unwrap_or(Value::Null), "result": r})).into_response(),
            Err((code, m)) => Json(json!({"jsonrpc": "2.0", "id": id.clone().unwrap_or(Value::Null), "error": {"code": code, "message": m}})).into_response(),
        }
    };
    // SECURITY: JSON-RPC 2.0 envelope checked first (CWE-20).
    if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return reply(Err((
            -32600,
            "invalid request: jsonrpc must be \"2.0\"".into(),
        )));
    }
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    if id.is_none() {
        // Notifications (e.g. `notifications/initialized`) get no body.
        return StatusCode::ACCEPTED.into_response();
    }
    match method {
        "initialize" => reply(Ok(
            json!({"protocolVersion": MCP_PROTOCOL, "capabilities": {"tools": {"listChanged": false}}, "serverInfo": {"name": "nexus-runtime", "version": env!("CARGO_PKG_VERSION")}}),
        )),
        "ping" => reply(Ok(json!({}))),
        "tools/list" => reply(Ok(json!({"tools": [
            {"name": "nexus_chat", "description": "Answer a chat with a local NEXUS model.", "inputSchema": {"type": "object", "required": ["model", "messages"], "properties": {
                "model": {"type": "string"}, "messages": {"type": "array", "items": {"type": "object", "properties": {"role": {"type": "string"}, "content": {"type": "string"}}}},
                "max_tokens": {"type": "integer"}, "temperature": {"type": "number"}}}},
            {"name": "nexus_models", "description": "List the models installed in this NEXUS runtime.", "inputSchema": {"type": "object", "properties": {}}}
        ]}))),
        "tools/call" => {
            let p = msg.get("params").cloned().unwrap_or(Value::Null);
            let args = p.get("arguments").cloned().unwrap_or(json!({}));
            match p.get("name").and_then(Value::as_str) {
                Some("nexus_chat") => {
                    let model = args
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let messages = args
                        .get("messages")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    if model.is_empty() || messages.is_empty() || messages.len() > 256 {
                        return reply(Err((
                            -32602,
                            "nexus_chat needs model and 1..256 messages".into(),
                        )));
                    }
                    match neutral_chat(
                        Arc::clone(&state),
                        &model,
                        messages,
                        args.get("max_tokens").and_then(Value::as_u64),
                        args.get("temperature").and_then(Value::as_f64),
                    )
                    .await
                    {
                        Ok(v) => {
                            let text = v["choices"][0]["message"]["content"]
                                .as_str()
                                .unwrap_or("")
                                .to_string();
                            reply(Ok(
                                json!({"content": [{"type": "text", "text": text}], "isError": false, "structuredContent": {"model": model, "usage": v.get("usage")}}),
                            ))
                        }
                        Err(r) => reply(Ok(
                            json!({"content": [{"type": "text", "text": format!("decode failed with HTTP {}", r.status().as_u16())}], "isError": true}),
                        )),
                    }
                }
                Some("nexus_models") => {
                    let mut names: Vec<String> = std::fs::read_dir(&state.models_dir)
                        .map(|d| {
                            d.filter_map(|e| e.ok())
                                .filter(|e| e.path().is_file())
                                .map(|e| e.file_name().to_string_lossy().into_owned())
                                .filter(|n| !n.starts_with('.'))
                                .collect()
                        })
                        .unwrap_or_default();
                    names.sort();
                    names.truncate(512);
                    reply(Ok(
                        json!({"content": [{"type": "text", "text": names.join("\n")}], "isError": false}),
                    ))
                }
                _ => reply(Err((-32602, "unknown tool".into()))),
            }
        }
        _ => reply(Err((-32601, "method not found".into()))),
    }
}
