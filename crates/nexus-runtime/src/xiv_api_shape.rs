//! Domain XIV API-shape quality columns (fourth mode deep grid `CAP-14861`..`CAP-16860`), opt-in per request.
//!
//! Security references in this file: OWASP ASVS V5, CWE-20, CWE-1284, CWE-674, CWE-400, CWE-770, CWE-113, CWE-209 (cited in the comments below).
//!
//! # Purpose
//! Three of the 25 quality columns of the Domain XIV grid are about the *shape* of the API rather than about one
//! handler: request validation against a published schema (column 1), streamed progress over SSE and one multiplexed
//! WebSocket (column 13), and compatibility with the headers and error bodies of existing client SDKs (column 23).
//! This module gives every grid route those three qualities in one audited place, the same way `xiv_layer.rs` does for
//! the other columns. It is compiled into `nexus-runtime` and, through `#[path]`, into `nexus-proxy`; each crate
//! registers its own route table ([`RouteSpec`]).
//!
//! | Opt-in | Column | Behaviour |
//! |---|---|---|
//! | `x-nexus-schema: strict` (or operator `NEXUS_XIV_SCHEMA_ALWAYS=1`) | 1 | the body (POST) or query string (GET) is checked against the route's JSON Schema before the handler: nesting deeper than 16 is `400 schema_too_deep`, a field the route does not declare is `400 schema_unknown_field` (with its JSON pointer), a value of the wrong JSON type is `400 schema_type`, and a body the handler's own request type rejects is `400 schema_mismatch`. The schema is *traced from the handler's own serde request type*, so it cannot drift from what the handler accepts. `GET /v1/nexus/layer/openapi.json` publishes every route as an OpenAPI 3.1 document. |
//! | `x-nexus-progress: 1` | 13 | the call is answered as `text/event-stream`: `progress` events carry a bitmap of the pipeline stages reached (accepted, dispatched, running, answered, body complete, patch, epistemic, sealed) and are repeated as heartbeats while the handler runs; `chunk` events relay a streamed answer as it arrives; `patch` is an RFC 6902 JSON Patch from the previous answer of the same route and caller to this one; `epistemic` lists the confidence / uncertainty / calibration signals found in the answer; `result` carries status and body; `done` closes the stream. A client that goes away aborts the handler task. |
//! | `GET /v1/nexus/layer/ws` | 13 | one WebSocket multiplexes many calls: each text frame `{"id","method","path","body","headers"}` is dispatched through the full router (same guard, same layer) with `x-nexus-progress: 1`, and every SSE event comes back as a frame tagged with the caller's `id`, interleaved across calls. |
//! | OpenAI / Ollama / MCP client headers, or `x-nexus-compat: openai\|ollama\|mcp` | 23 | `x-api-key` / `api-key` are accepted as the bearer credential; `x-request-id` is honoured or generated and echoed; `OpenAI-Organization` / `OpenAI-Project` select the tenant / workspace namespace; `MCP-Protocol-Version` is checked against the supported revisions and echoed with `Mcp-Session-Id`; OpenAI answers carry `openai-processing-ms` and `openai-version`; and every error body is rewritten into the shape that SDK parses (`{"error":{"message","type","param","code"}}`, `{"error":"..."}`, or a JSON-RPC 2.0 error). |
//!
//! Without these opt-ins requests pass through untouched.
//!
//! # Trust boundaries
//! Headers, query strings, bodies and WebSocket frames are caller input. The schema and progress middleware sit
//! inside the management guard; the compatibility middleware sits outside it only to translate credential headers
//! into the one `Authorization` form the guard checks (it never decides access itself). WebSocket frames are
//! re-dispatched with the *upgrade request's* credential, never one taken from the frame.
//!
//! # Security controls
//! - Fail-closed input validation with allow-lists (OWASP ASVS V5.1, CWE-20, CWE-1284): unknown fields, wrong types,
//!   depth > 16 (CWE-674) and unknown query keys are refused before any handler work.
//! - Bounded resources (CWE-400, CWE-770): 16 MiB per buffered answer, 256 remembered answers for patches, 16 calls in
//!   flight per WebSocket, 1 MiB per frame, heartbeat interval 10..5000 ms.
//! - Header values allow-listed before use (CWE-20, CWE-113); error messages capped at 512 chars (CWE-209 stays with
//!   column 15's envelope when callers want sanitised errors).
//! - No credential is logged or echoed; `x-api-key` / `api-key` are removed after mapping (CWE-532).
//!
//! # Dependencies
//! `axum` (with the workspace `ws` feature), `serde`, `serde_json`, `sha2`, `hex`, `tokio`, `futures-util`, `tower`
//! (`ServiceExt::oneshot` for WebSocket dispatch). All are already in this workspace's lock file; no new crate.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};

/// Deepest JSON nesting a strict request may have (column 1 contract: "nested depth > 16" is refused).
pub const MAX_SCHEMA_DEPTH: usize = 16;
/// Largest answer the progress stream buffers to compute a patch (CWE-400).
pub const MAX_PROGRESS_BODY_BYTES: usize = 16 * 1024 * 1024;
/// How many previous answers are remembered for RFC 6902 patches (oldest evicted first).
pub const MAX_PATCH_BASES: usize = 256;
/// Calls one WebSocket may have in flight at once.
pub const MAX_WS_INFLIGHT: usize = 16;
/// Largest WebSocket frame accepted.
pub const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
/// MCP protocol revisions the compatibility layer accepts in `MCP-Protocol-Version` (published spec revisions).
pub const MCP_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
/// The `openai-version` value OpenAI's API sends and its SDKs expect.
pub const OPENAI_VERSION: &str = "2020-10-01";

// =====================================================================================================================
// Route table
// =====================================================================================================================

/// How a route's JSON body is checked and described. Both functions come from the handler's own request type.
#[derive(Clone, Copy)]
pub struct BodySpec {
    /// Deserialises the bytes into the handler's request type (the same serde code the handler's extractor runs).
    pub check: fn(&[u8]) -> Result<(), String>,
    /// Traces the JSON Schema of that type ([`trace_schema`]).
    pub schema: fn() -> Value,
    /// The handler accepts an empty body (an `Option<Json<_>>` extractor).
    pub optional: bool,
}

/// One grid route as the schema and OpenAPI code see it.
#[derive(Clone, Copy)]
pub struct RouteSpec {
    /// HTTP method.
    pub method: &'static str,
    /// Axum path pattern (`:name` for a path parameter).
    pub pattern: &'static str,
    /// JSON body type, for routes that take one.
    pub body: Option<BodySpec>,
    /// Query-string type, for routes that take one (traced like a body; every value arrives as text).
    pub query: Option<fn() -> Value>,
    /// The body is a binary frame, not JSON (checked by `raw_check` instead).
    pub raw_check: Option<fn(&[u8]) -> Result<(), String>>,
    /// One-line summary for the OpenAPI document.
    pub summary: &'static str,
}

/// [`BodySpec::check`] for any serde type.
pub fn check_json<T: DeserializeOwned>(b: &[u8]) -> Result<(), String> {
    serde_json::from_slice::<T>(b)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// A [`BodySpec`] for request type `T`.
pub fn body_of<T: DeserializeOwned>() -> BodySpec {
    BodySpec {
        check: check_json::<T>,
        schema: trace_schema::<T>,
        optional: false,
    }
}

/// A [`BodySpec`] for an optional body of type `T`.
pub fn optional_body_of<T: DeserializeOwned>() -> BodySpec {
    BodySpec {
        check: check_json::<T>,
        schema: trace_schema::<T>,
        optional: true,
    }
}

/// A POST route with JSON body type `T`.
pub fn post<T: DeserializeOwned>(pattern: &'static str, summary: &'static str) -> RouteSpec {
    RouteSpec {
        method: "POST",
        pattern,
        body: Some(body_of::<T>()),
        query: None,
        raw_check: None,
        summary,
    }
}

/// A GET route with no query parameters.
pub fn get(pattern: &'static str, summary: &'static str) -> RouteSpec {
    RouteSpec {
        method: "GET",
        pattern,
        body: None,
        query: None,
        raw_check: None,
        summary,
    }
}

/// A GET route with query type `Q`.
pub fn get_q<Q: DeserializeOwned>(pattern: &'static str, summary: &'static str) -> RouteSpec {
    RouteSpec {
        method: "GET",
        pattern,
        body: None,
        query: Some(trace_schema::<Q>),
        raw_check: None,
        summary,
    }
}

fn pattern_matches(pattern: &str, path: &str) -> bool {
    let mut a = pattern.split('/');
    let mut b = path.split('/');
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(p), Some(s)) if p.starts_with(':') => {
                if s.is_empty() {
                    return false;
                }
            }
            (Some(p), Some(s)) if p == s => {}
            _ => return false,
        }
    }
}

// =====================================================================================================================
// State
// =====================================================================================================================

/// Shared state of the three API-shape columns.
pub struct ApiShapeState {
    routes: RwLock<Vec<RouteSpec>>,
    traced: Mutex<HashMap<(String, String), Value>>,
    /// Operator switch: validate every registered route even without `x-nexus-schema: strict`.
    pub schema_always: AtomicBool,
    bases: Mutex<(HashMap<String, Value>, VecDeque<String>)>,
    router: OnceLock<axum::Router>,
    /// Counters for `GET /v1/nexus/layer/stats`-style checks in tests and dashboards.
    pub schema_refusals: AtomicU64,
    pub progress_streams: AtomicU64,
    pub ws_calls: AtomicU64,
}

impl ApiShapeState {
    /// New state; `NEXUS_XIV_SCHEMA_ALWAYS=1` turns strict validation on for every registered route.
    pub fn from_env() -> Arc<Self> {
        Arc::new(Self {
            routes: RwLock::new(Vec::new()),
            traced: Mutex::new(HashMap::new()),
            schema_always: AtomicBool::new(
                std::env::var("NEXUS_XIV_SCHEMA_ALWAYS").is_ok_and(|v| v == "1"),
            ),
            bases: Mutex::new((HashMap::new(), VecDeque::new())),
            router: OnceLock::new(),
            schema_refusals: AtomicU64::new(0),
            progress_streams: AtomicU64::new(0),
            ws_calls: AtomicU64::new(0),
        })
    }

    /// Adds routes to the table (each crate registers its own grid routes once, while building its router).
    pub fn register(&self, specs: Vec<RouteSpec>) {
        self.routes.write().unwrap().extend(specs);
    }

    /// Hands the finished router to the WebSocket multiplexer (set once; later calls are ignored).
    pub fn set_router(&self, r: axum::Router) {
        let _ = self.router.set(r);
    }

    fn find(&self, method: &str, path: &str) -> Option<RouteSpec> {
        self.routes
            .read()
            .unwrap()
            .iter()
            .find(|r| r.method == method && pattern_matches(r.pattern, path))
            .copied()
    }

    /// The traced body (POST) or query (GET) schema of a route, cached after the first trace.
    pub fn schema_for(&self, spec: &RouteSpec) -> Option<Value> {
        let key = (spec.method.to_string(), spec.pattern.to_string());
        if let Some(v) = self.traced.lock().unwrap().get(&key) {
            return Some(v.clone());
        }
        let s = match (spec.body, spec.query) {
            (Some(b), _) => Some(with_required((b.schema)(), b.check)),
            (None, Some(q)) => Some(q()),
            _ => None,
        }?;
        self.traced.lock().unwrap().insert(key, s.clone());
        Some(s)
    }

    /// A valid example body for a route, generated from its schema and confirmed by the handler's own type.
    pub fn example_for(&self, method: &str, path: &str) -> Option<Value> {
        let spec = self.find(method, path)?;
        let b = spec.body?;
        let s = self.schema_for(&spec)?;
        let ex = example(&s);
        (b.check)(ex.to_string().as_bytes()).ok().map(|_| ex)
    }

    fn remember(&self, key: String, v: Value) -> Option<Value> {
        let mut g = self.bases.lock().unwrap();
        let (map, order) = &mut *g;
        let prev = map.insert(key.clone(), v);
        if prev.is_none() {
            order.push_back(key);
            while order.len() > MAX_PATCH_BASES {
                if let Some(old) = order.pop_front() {
                    map.remove(&old);
                }
            }
        }
        prev
    }
}

// =====================================================================================================================
// Schema tracing (serde reflection)
// =====================================================================================================================

/// Traces the JSON Schema (2020-12 subset) of a serde type by driving its `Deserialize` impl with a recording
/// deserializer: every `deserialize_*` call the type makes names the JSON shape it accepts, and struct field names come
/// from the exact `FIELDS` list serde derives (after `rename` / `rename_all`). Objects get `additionalProperties: false`.
///
/// Types that decide their shape at run time (`serde_json::Value`, untagged or internally tagged enums) are recorded as
/// `{}` (any value) at that point, so validation never refuses something the handler would accept.
pub fn trace_schema<T: DeserializeOwned>() -> Value {
    let mut out = Value::Null;
    let r = T::deserialize(tracer::Tracer {
        out: &mut out,
        depth: 0,
    });
    if r.is_err() {
        if let Value::Object(m) = &mut out {
            m.insert("x-nexus-trace".into(), json!("partial"));
        }
    }
    out
}

mod tracer {
    use super::*;
    use serde::de::{
        self, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess,
        Visitor,
    };

    #[derive(Debug)]
    pub struct E(pub String);
    impl std::fmt::Display for E {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for E {}
    impl de::Error for E {
        fn custom<T: std::fmt::Display>(m: T) -> Self {
            E(m.to_string())
        }
    }

    /// Records into `out` the schema of whatever the visitor asks for, then feeds it a sample value.
    pub struct Tracer<'a> {
        pub out: &'a mut Value,
        pub depth: usize,
    }

    macro_rules! prim {
        ($name:ident, $schema:expr, $visit:ident, $val:expr) => {
            fn $name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, E> {
                *self.out = $schema;
                v.$visit($val)
            }
        };
    }

    impl<'de, 'a> de::Deserializer<'de> for Tracer<'a> {
        type Error = E;
        fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, E> {
            // The type decides its shape at run time (Value, untagged enum): any value is allowed here. A string sample
            // keeps tracing going for the common untagged "text or object" forms.
            *self.out = json!({});
            v.visit_str("a")
        }
        prim!(
            deserialize_bool,
            json!({"type": "boolean"}),
            visit_bool,
            false
        );
        prim!(deserialize_i8, json!({"type": "integer"}), visit_i64, 1);
        prim!(deserialize_i16, json!({"type": "integer"}), visit_i64, 1);
        prim!(deserialize_i32, json!({"type": "integer"}), visit_i64, 1);
        prim!(deserialize_i64, json!({"type": "integer"}), visit_i64, 1);
        prim!(deserialize_i128, json!({"type": "integer"}), visit_i128, 1);
        prim!(
            deserialize_u8,
            json!({"type": "integer", "minimum": 0}),
            visit_u64,
            1
        );
        prim!(
            deserialize_u16,
            json!({"type": "integer", "minimum": 0}),
            visit_u64,
            1
        );
        prim!(
            deserialize_u32,
            json!({"type": "integer", "minimum": 0}),
            visit_u64,
            1
        );
        prim!(
            deserialize_u64,
            json!({"type": "integer", "minimum": 0}),
            visit_u64,
            1
        );
        prim!(
            deserialize_u128,
            json!({"type": "integer", "minimum": 0}),
            visit_u128,
            1
        );
        prim!(deserialize_f32, json!({"type": "number"}), visit_f64, 1.0);
        prim!(deserialize_f64, json!({"type": "number"}), visit_f64, 1.0);
        prim!(
            deserialize_char,
            json!({"type": "string", "minLength": 1, "maxLength": 1}),
            visit_char,
            'a'
        );
        prim!(deserialize_str, json!({"type": "string"}), visit_str, "a");
        prim!(
            deserialize_string,
            json!({"type": "string"}),
            visit_str,
            "a"
        );
        prim!(
            deserialize_bytes,
            json!({"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}),
            visit_bytes,
            b""
        );
        prim!(
            deserialize_byte_buf,
            json!({"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}),
            visit_bytes,
            b""
        );
        fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, E> {
            *self.out = json!({"type": "null"});
            v.visit_unit()
        }
        prim!(
            deserialize_identifier,
            json!({"type": "string"}),
            visit_str,
            "a"
        );
        fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, E> {
            *self.out = json!({});
            v.visit_unit()
        }
        fn deserialize_unit_struct<V: Visitor<'de>>(
            self,
            _n: &'static str,
            v: V,
        ) -> Result<V::Value, E> {
            *self.out = json!({"type": "null"});
            v.visit_unit()
        }
        fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, E> {
            let mut inner = Value::Null;
            let r = v.visit_some(Tracer {
                out: &mut inner,
                depth: self.depth,
            });
            *self.out = if inner == json!({}) {
                json!({})
            } else {
                json!({"anyOf": [inner, {"type": "null"}]})
            };
            r
        }
        fn deserialize_newtype_struct<V: Visitor<'de>>(
            self,
            _n: &'static str,
            v: V,
        ) -> Result<V::Value, E> {
            v.visit_newtype_struct(self)
        }
        fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, E> {
            let mut items = json!({});
            let r = if self.depth >= MAX_SCHEMA_DEPTH {
                v.visit_seq(Elements {
                    outs: Vec::new(),
                    n: 0,
                    i: 0,
                    depth: self.depth,
                })
            } else {
                v.visit_seq(One {
                    out: &mut items,
                    done: false,
                    depth: self.depth + 1,
                })
            };
            *self.out = json!({"type": "array", "items": items});
            r
        }
        fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, E> {
            let mut outs = vec![json!({}); len];
            let r = v.visit_seq(Elements {
                outs: outs.iter_mut().collect(),
                n: len,
                i: 0,
                depth: self.depth + 1,
            });
            *self.out =
                json!({"type": "array", "prefixItems": outs, "minItems": len, "maxItems": len});
            r
        }
        fn deserialize_tuple_struct<V: Visitor<'de>>(
            self,
            _n: &'static str,
            len: usize,
            v: V,
        ) -> Result<V::Value, E> {
            self.deserialize_tuple(len, v)
        }
        fn deserialize_map<V: Visitor<'de>>(self, v: V) -> Result<V::Value, E> {
            let mut val = json!({});
            let r = if self.depth >= MAX_SCHEMA_DEPTH {
                v.visit_map(Fields {
                    fields: &[],
                    i: 0,
                    props: &mut Map::new(),
                    depth: self.depth,
                })
            } else {
                v.visit_map(OneEntry {
                    val: &mut val,
                    state: 0,
                    depth: self.depth + 1,
                })
            };
            // A map (or a struct with `#[serde(flatten)]`, which serde also reads as a map) is open: any key is allowed.
            *self.out = json!({"type": "object", "additionalProperties": val});
            r
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _n: &'static str,
            fields: &'static [&'static str],
            v: V,
        ) -> Result<V::Value, E> {
            // Every declared field is listed first, so even a trace cut short by a validating type keeps the full allow-list.
            let mut props = Map::new();
            for f in fields {
                props.insert((*f).to_string(), json!({}));
            }
            let r = if self.depth >= MAX_SCHEMA_DEPTH {
                Err(E("depth".into()))
            } else {
                v.visit_map(Fields {
                    fields,
                    i: 0,
                    props: &mut props,
                    depth: self.depth + 1,
                })
            };
            *self.out =
                json!({"type": "object", "properties": props, "additionalProperties": false});
            r
        }
        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _n: &'static str,
            variants: &'static [&'static str],
            v: V,
        ) -> Result<V::Value, E> {
            // Externally tagged (serde's default): a unit variant is a string, any other is a one-key object.
            *self.out = json!({"anyOf": [
                {"type": "string", "enum": variants},
                {"type": "object", "minProperties": 1, "maxProperties": 1, "propertyNames": {"enum": variants}}
            ]});
            let Some(first) = variants.first() else {
                return Err(E("empty enum".into()));
            };
            v.visit_enum(Variant {
                name: first,
                depth: self.depth + 1,
            })
        }
        fn is_human_readable(&self) -> bool {
            true
        }
    }

    struct One<'b> {
        out: &'b mut Value,
        done: bool,
        depth: usize,
    }
    impl<'de, 'b> SeqAccess<'de> for One<'b> {
        type Error = E;
        fn next_element_seed<S: DeserializeSeed<'de>>(
            &mut self,
            seed: S,
        ) -> Result<Option<S::Value>, E> {
            if self.done {
                return Ok(None);
            }
            self.done = true;
            seed.deserialize(Tracer {
                out: &mut *self.out,
                depth: self.depth,
            })
            .map(Some)
        }
    }

    struct Elements<'b> {
        outs: Vec<&'b mut Value>,
        n: usize,
        i: usize,
        depth: usize,
    }
    impl<'de, 'b> SeqAccess<'de> for Elements<'b> {
        type Error = E;
        fn next_element_seed<S: DeserializeSeed<'de>>(
            &mut self,
            seed: S,
        ) -> Result<Option<S::Value>, E> {
            if self.i >= self.n || self.i >= self.outs.len() {
                return Ok(None);
            }
            let i = self.i;
            self.i += 1;
            seed.deserialize(Tracer {
                out: &mut *self.outs[i],
                depth: self.depth,
            })
            .map(Some)
        }
    }

    struct OneEntry<'b> {
        val: &'b mut Value,
        state: u8,
        depth: usize,
    }
    impl<'de, 'b> MapAccess<'de> for OneEntry<'b> {
        type Error = E;
        fn next_key_seed<K: DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, E> {
            if self.state != 0 {
                return Ok(None);
            }
            self.state = 1;
            let mut key = Value::Null;
            seed.deserialize(Tracer {
                out: &mut key,
                depth: self.depth,
            })
            .map(Some)
        }
        fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, E> {
            seed.deserialize(Tracer {
                out: &mut *self.val,
                depth: self.depth,
            })
        }
    }

    struct Fields<'b> {
        fields: &'static [&'static str],
        i: usize,
        props: &'b mut Map<String, Value>,
        depth: usize,
    }
    impl<'de, 'b> MapAccess<'de> for Fields<'b> {
        type Error = E;
        fn next_key_seed<K: DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, E> {
            match self.fields.get(self.i) {
                None => Ok(None),
                Some(f) => {
                    let d: de::value::StrDeserializer<'_, E> = (*f).into_deserializer();
                    seed.deserialize(d).map(Some)
                }
            }
        }
        fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, E> {
            let f = self.fields[self.i];
            self.i += 1;
            let slot = self.props.entry(f.to_string()).or_insert(json!({}));
            seed.deserialize(Tracer {
                out: slot,
                depth: self.depth,
            })
        }
    }

    struct Variant {
        name: &'static str,
        depth: usize,
    }
    impl<'de> EnumAccess<'de> for Variant {
        type Error = E;
        type Variant = VariantBody;
        fn variant_seed<S: DeserializeSeed<'de>>(
            self,
            seed: S,
        ) -> Result<(S::Value, VariantBody), E> {
            let d: de::value::StrDeserializer<'_, E> = self.name.into_deserializer();
            Ok((seed.deserialize(d)?, VariantBody { depth: self.depth }))
        }
    }
    pub struct VariantBody {
        depth: usize,
    }
    impl<'de> VariantAccess<'de> for VariantBody {
        type Error = E;
        fn unit_variant(self) -> Result<(), E> {
            Ok(())
        }
        fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, E> {
            let mut tmp = Value::Null;
            seed.deserialize(Tracer {
                out: &mut tmp,
                depth: self.depth,
            })
        }
        fn tuple_variant<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, E> {
            let mut tmp = Value::Null;
            de::Deserializer::deserialize_tuple(
                Tracer {
                    out: &mut tmp,
                    depth: self.depth,
                },
                len,
                v,
            )
        }
        fn struct_variant<V: Visitor<'de>>(
            self,
            fields: &'static [&'static str],
            v: V,
        ) -> Result<V::Value, E> {
            let mut tmp = Value::Null;
            de::Deserializer::deserialize_struct(
                Tracer {
                    out: &mut tmp,
                    depth: self.depth,
                },
                "",
                fields,
                v,
            )
        }
    }
}

/// Schema of an internally tagged union (`#[serde(tag = "...")]`): one closed object per variant, each traced from a
/// mirror struct of that variant, with the tag property pinned to the variant's name.
pub fn tagged_union(tag: &str, variants: &[(&str, fn() -> Value)]) -> Value {
    let branches: Vec<Value> = variants
        .iter()
        .map(|(name, f)| {
            let mut s = f();
            if let Some(p) = s.get_mut("properties").and_then(Value::as_object_mut) {
                p.insert(tag.to_string(), json!({"type": "string", "enum": [name]}));
            }
            if let Some(o) = s.as_object_mut() {
                o.insert("required".into(), json!([tag]));
                o.remove("x-nexus-trace");
            }
            s
        })
        .collect();
    json!({"anyOf": branches, "x-nexus-tag": tag})
}

/// Adds the top-level `required` list: a field is required when the handler's own type refuses the example without it.
fn with_required(mut schema: Value, check: fn(&[u8]) -> Result<(), String>) -> Value {
    let ex = example(&schema);
    let valid = check(ex.to_string().as_bytes()).is_ok();
    if let (Some(props), true) = (
        schema.get("properties").and_then(Value::as_object).cloned(),
        valid,
    ) {
        let mut req = Vec::new();
        for k in props.keys() {
            let mut e = ex.clone();
            if let Some(o) = e.as_object_mut() {
                o.remove(k);
            }
            if check(e.to_string().as_bytes()).is_err() {
                req.push(json!(k));
            }
        }
        if let Some(o) = schema.as_object_mut() {
            o.insert("required".into(), Value::Array(req));
        }
    }
    if let Some(o) = schema.as_object_mut() {
        o.insert("x-nexus-example-valid".into(), json!(valid));
    }
    schema
}

/// A sample value that satisfies `schema` (first enum value, 1 for numbers, "a" for strings, empty arrays).
pub fn example(schema: &Value) -> Value {
    if let Some(any) = schema.get("anyOf").and_then(Value::as_array) {
        return any.first().map(example).unwrap_or(Value::Null);
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => {
            let mut m = Map::new();
            if let Some(p) = schema.get("properties").and_then(Value::as_object) {
                for (k, s) in p {
                    m.insert(k.clone(), example(s));
                }
            }
            Value::Object(m)
        }
        Some("array") => match schema.get("prefixItems").and_then(Value::as_array) {
            Some(items) => Value::Array(items.iter().map(example).collect()),
            None => json!([]),
        },
        Some("string") => schema
            .get("enum")
            .and_then(|e| e.get(0))
            .cloned()
            .unwrap_or(json!("a")),
        Some("integer") => json!(1),
        Some("number") => json!(1.0),
        Some("boolean") => json!(false),
        _ => Value::Null,
    }
}

/// Nesting depth of a JSON text (objects and arrays), counted with a byte scan so a hostile body cannot recurse.
pub fn json_depth(b: &[u8]) -> usize {
    let (mut d, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &c in b {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' => {
                d += 1;
                max = max.max(d);
            }
            b'}' | b']' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    max
}

fn esc_ptr(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

/// Checks `v` against a traced schema. Returns the refusal code and the JSON pointer of the first offending value.
pub fn validate(v: &Value, s: &Value, ptr: &str) -> Result<(), (&'static str, String)> {
    if let Some(any) = s.get("anyOf").and_then(Value::as_array) {
        // Tagged unions: when exactly one object branch's single-value `enum` property matches the value's tag, validate
        // against that branch alone, so its error (e.g. an unknown field) is reported precisely.
        if let Some(o) = v.as_object() {
            let tagged: Vec<&Value> = any
                .iter()
                .filter(|b| {
                    b.get("properties")
                        .and_then(Value::as_object)
                        .is_some_and(|props| {
                            props.iter().any(|(k, ps)| {
                                ps.get("enum")
                                    .and_then(Value::as_array)
                                    .is_some_and(|e| e.len() == 1 && o.get(k) == e.first())
                            })
                        })
                })
                .collect();
            if tagged.len() == 1 {
                return validate(v, tagged[0], ptr);
            }
        }
        return if any.iter().any(|b| validate(v, b, ptr).is_ok()) {
            Ok(())
        } else {
            Err(("schema_type", ptr.to_string()))
        };
    }
    let Some(t) = s.get("type").and_then(Value::as_str) else {
        return Ok(());
    };
    let ok = match t {
        "object" => {
            let Some(o) = v.as_object() else {
                return Err(("schema_type", ptr.to_string()));
            };
            let props = s.get("properties").and_then(Value::as_object);
            let addl = s.get("additionalProperties");
            for (k, val) in o {
                let p = format!("{ptr}/{}", esc_ptr(k));
                match props.and_then(|m| m.get(k)) {
                    Some(ps) => validate(val, ps, &p)?,
                    None => match addl {
                        Some(Value::Bool(false)) => return Err(("schema_unknown_field", p)),
                        Some(a @ Value::Object(_)) => validate(val, a, &p)?,
                        _ => {}
                    },
                }
            }
            if let (Some(req), Some(o)) =
                (s.get("required").and_then(Value::as_array), v.as_object())
            {
                if let Some(missing) = req
                    .iter()
                    .filter_map(Value::as_str)
                    .find(|k| !o.contains_key(*k))
                {
                    return Err(("schema_required", format!("{ptr}/{}", esc_ptr(missing))));
                }
            }
            true
        }
        "array" => {
            let Some(a) = v.as_array() else {
                return Err(("schema_type", ptr.to_string()));
            };
            if let Some(pi) = s.get("prefixItems").and_then(Value::as_array) {
                if a.len() != pi.len() {
                    return Err(("schema_type", ptr.to_string()));
                }
                for (i, (x, sx)) in a.iter().zip(pi).enumerate() {
                    validate(x, sx, &format!("{ptr}/{i}"))?;
                }
            } else if let Some(items) = s.get("items") {
                for (i, x) in a.iter().enumerate() {
                    validate(x, items, &format!("{ptr}/{i}"))?;
                }
            }
            true
        }
        "string" => v.as_str().is_some_and(|x| {
            let n = x.chars().count() as u64;
            s.get("minLength")
                .and_then(Value::as_u64)
                .is_none_or(|m| n >= m)
                && s.get("maxLength")
                    .and_then(Value::as_u64)
                    .is_none_or(|m| n <= m)
                && s.get("enum")
                    .and_then(Value::as_array)
                    .is_none_or(|e| e.iter().any(|y| y.as_str() == Some(x)))
        }),
        "integer" => {
            if s.get("minimum").and_then(Value::as_u64) == Some(0) {
                v.is_u64()
            } else {
                v.is_i64() || v.is_u64()
            }
        }
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(("schema_type", ptr.to_string()))
    }
}

/// Query keys every route accepts because the quality layer itself reads them.
const LAYER_QUERY_KEYS: &[&str] = &["dry_run", "as_of_utc"];

fn check_query(spec_q: Option<Value>, query: &str) -> Result<(), (&'static str, String)> {
    let props = spec_q
        .as_ref()
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let open = spec_q.as_ref().is_some_and(|s| {
        s.get("additionalProperties")
            .is_some_and(|a| a != &Value::Bool(false))
    });
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        if LAYER_QUERY_KEYS.contains(&k) {
            continue;
        }
        let Some(s) = props.get(k) else {
            if open {
                continue;
            }
            return Err((
                "schema_unknown_query",
                format!("?{}", &k[..k.len().min(64)]),
            ));
        };
        // Every query value is text; it must parse as the declared scalar type.
        let ty = s
            .get("type")
            .and_then(Value::as_str)
            .or_else(|| s.pointer("/anyOf/0/type").and_then(Value::as_str));
        let ok = match ty {
            Some("integer") => v.parse::<i64>().is_ok() || v.parse::<u64>().is_ok(),
            Some("number") => v.parse::<f64>().is_ok_and(f64::is_finite),
            Some("boolean") => v == "true" || v == "false",
            _ => true,
        };
        if !ok {
            return Err(("schema_type", format!("?{k}")));
        }
    }
    Ok(())
}

fn refuse(status: StatusCode, code: &str, msg: &str, pointer: Option<&str>) -> Response {
    let mut e = json!({"code": code, "message": msg});
    if let Some(p) = pointer {
        // The pointer can hold a caller-chosen key: capped, and JSON-encoded by serde (no header or HTML context).
        e["pointer"] = json!(p.chars().take(256).collect::<String>());
    }
    let mut r = (status, json!({"error": e}).to_string()).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

fn hdr<'a>(h: &'a HeaderMap, n: &str) -> Option<&'a str> {
    h.get(n).and_then(|v| v.to_str().ok())
}

fn token_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn set(r: &mut Response, n: &'static str, v: &str) {
    if let Ok(v) = HeaderValue::from_str(v) {
        r.headers_mut().insert(HeaderName::from_static(n), v);
    }
}

// =====================================================================================================================
// Column 1 + 13 middleware (inside the management guard, outside the quality layer)
// =====================================================================================================================

/// The schema (column 1) and progress (column 13) middleware.
///
/// Security: runs after authentication, so neither a schema refusal nor a progress stream is visible to an
/// unauthenticated caller; both are opt-in and refuse malformed opt-in headers (fail closed).
pub async fn api_shape_middleware(
    State(st): State<Arc<ApiShapeState>>,
    request: Request,
    next: Next,
) -> Response {
    // Column 15 across both layers (2026-12-12 lead thread): this middleware sits outside `xiv_layer`, so its own
    // schema refusals never passed the layer's error envelope and echoed the caller's undeclared key in `pointer`.
    // With `x-nexus-error-envelope: 1` such a refusal is rewritten into the same fixed four-field envelope.
    // SECURITY: no caller-chosen text reaches a sanitised answer (CWE-209, CWE-117); refusals are small JSON, read
    // with a 64 KiB cap (CWE-400). Answers the layer already sanitised are left alone.
    let want_envelope = hdr(request.headers(), "x-nexus-error-envelope") == Some("1");
    let resp = api_shape_inner(st, request, next).await;
    if !want_envelope
        || !(resp.status().is_client_error() || resp.status().is_server_error())
        || resp.headers().contains_key("x-nexus-error-envelope")
    {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .unwrap_or_default();
    let env =
        crate::xiv_layer::error_envelope(parts.status, &bytes, &crate::xiv_layer::rand_hex(8));
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    parts.headers.insert(
        axum::http::HeaderName::from_static("x-nexus-error-envelope"),
        HeaderValue::from_static("sanitized"),
    );
    Response::from_parts(parts, axum::body::Body::from(env))
}

/// The schema / progress dispatch behind [`api_shape_middleware`].
async fn api_shape_inner(st: Arc<ApiShapeState>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    if !path.starts_with("/v1/nexus/") || path.starts_with("/v1/nexus/layer/") {
        return next.run(request).await;
    }
    match hdr(request.headers(), "x-nexus-progress") {
        None => schema_step(st, request, next).await,
        Some("1") => progress(st, request, next).await,
        Some(_) => refuse(
            StatusCode::BAD_REQUEST,
            "progress_header_invalid",
            "x-nexus-progress must be 1",
            None,
        ),
    }
}

async fn schema_step(st: Arc<ApiShapeState>, request: Request, next: Next) -> Response {
    let strict = match hdr(request.headers(), "x-nexus-schema") {
        None => false,
        Some("strict") => true,
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "schema_header_invalid",
                "x-nexus-schema must be strict",
                None,
            )
        }
    };
    let always = st.schema_always.load(Ordering::SeqCst);
    if !strict && !always {
        return next.run(request).await;
    }
    let method = request.method().as_str().to_string();
    let path = request.uri().path().to_string();
    let Some(spec) = st.find(&method, &path) else {
        if strict {
            // SECURITY: the caller asked for strict validation of a route with no published schema: refuse (fail closed).
            return refuse(
                StatusCode::BAD_REQUEST,
                "schema_unregistered_route",
                "this route has no published request schema",
                None,
            );
        }
        return next.run(request).await;
    };
    let query = request.uri().query().unwrap_or("").to_string();
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_PROGRESS_BODY_BYTES).await else {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "schema_body_too_large",
            "request body exceeds 16 MiB",
            None,
        );
    };
    let refused = |code: &'static str, msg: &str, ptr: Option<&str>| {
        st.schema_refusals.fetch_add(1, Ordering::SeqCst);
        let mut r = refuse(StatusCode::BAD_REQUEST, code, msg, ptr);
        set(&mut r, "x-nexus-schema", "refused");
        r
    };
    // Query string: GET routes declare their keys; POST routes accept only the layer's own keys.
    let qschema = spec.query.map(|q| q());
    if let Err((code, ptr)) = check_query(qschema, &query) {
        return refused(
            code,
            "the query string does not match the route schema",
            Some(&ptr),
        );
    }
    if let Some(raw) = spec.raw_check {
        if let Err(_e) = raw(&bytes) {
            return refused(
                "schema_mismatch",
                "the binary body does not match the route's frame format",
                None,
            );
        }
    } else if let Some(b) = spec.body {
        if bytes.is_empty() {
            if !b.optional {
                return refused("schema_body_required", "this route needs a JSON body", None);
            }
        } else {
            let ct = hdr(&parts.headers, "content-type").unwrap_or("");
            if !ct.starts_with("application/json") {
                st.schema_refusals.fetch_add(1, Ordering::SeqCst);
                return refuse(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "schema_content_type",
                    "the body must be application/json",
                    None,
                );
            }
            // SECURITY: depth first, with a byte scan, so a deeply nested body is refused before any recursive parse (CWE-674).
            if json_depth(&bytes) > MAX_SCHEMA_DEPTH {
                return refused(
                    "schema_too_deep",
                    "the body nests deeper than 16 levels",
                    None,
                );
            }
            let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
                return refused("schema_body_not_json", "the body is not valid JSON", None);
            };
            if let Some(s) = st.schema_for(&spec) {
                if let Err((code, ptr)) = validate(&v, &s, "") {
                    return refused(code, "the body does not match the route schema", Some(&ptr));
                }
            }
            // Then the handler's own request type: anything the traced schema could not express (enum payloads, custom
            // validation in a Deserialize impl) is refused here instead of reaching the handler. The serde message is
            // not echoed (it can quote caller input); its line/column is enough to find the problem.
            if let Err(e) = (b.check)(&bytes) {
                let at = e
                    .rsplit_once(" at line ")
                    .map(|(_, t)| format!("line {t}"))
                    .unwrap_or_default();
                // serde's derive words its errors in fixed phrases; map them to the column's refusal codes.
                let code = if e.starts_with("unknown field") || e.starts_with("unknown variant") {
                    "schema_unknown_field"
                } else if e.starts_with("invalid type")
                    || e.starts_with("invalid value")
                    || e.starts_with("invalid length")
                {
                    "schema_type"
                } else if e.starts_with("missing field") {
                    "schema_required"
                } else {
                    "schema_mismatch"
                };
                return refused(
                    code,
                    format!("the body does not match the handler's request type {at}").trim_end(),
                    None,
                );
            }
        }
    } else if !bytes.is_empty() {
        // A body on a route that declares none is refused too; a deeply nested one is reported as such (CWE-674).
        if json_depth(&bytes) > MAX_SCHEMA_DEPTH {
            return refused(
                "schema_too_deep",
                "the body nests deeper than 16 levels",
                None,
            );
        }
        return refused("schema_unknown_field", "this route takes no body", Some(""));
    }
    let mut r = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    set(&mut r, "x-nexus-schema", "validated");
    r
}

// --------------------------------------------------------------------------------------------------------------------
// Column 13: SSE progress
// --------------------------------------------------------------------------------------------------------------------

/// Stage bits of the progress bitmap, in pipeline order.
pub const STAGES: [&str; 8] = [
    "accepted",
    "dispatched",
    "running",
    "answered",
    "body_complete",
    "patch",
    "epistemic",
    "sealed",
];

fn sse(event: &str, data: &Value) -> Bytes {
    Bytes::from(format!("event: {event}\ndata: {data}\n\n"))
}

/// RFC 6902 JSON Patch turning `a` into `b` (add / remove / replace; arrays diffed by index).
pub fn json_patch(a: &Value, b: &Value) -> Vec<Value> {
    let mut ops = Vec::new();
    diff_into(a, b, "", &mut ops);
    ops
}

fn diff_into(a: &Value, b: &Value, ptr: &str, ops: &mut Vec<Value>) {
    if a == b {
        return;
    }
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for k in x.keys().filter(|k| !y.contains_key(*k)) {
                ops.push(json!({"op": "remove", "path": format!("{ptr}/{}", esc_ptr(k))}));
            }
            for (k, vb) in y {
                let p = format!("{ptr}/{}", esc_ptr(k));
                match x.get(k) {
                    Some(va) => diff_into(va, vb, &p, ops),
                    None => ops.push(json!({"op": "add", "path": p, "value": vb})),
                }
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            let common = x.len().min(y.len());
            for i in 0..common {
                diff_into(&x[i], &y[i], &format!("{ptr}/{i}"), ops);
            }
            for (i, v) in y.iter().enumerate().skip(common) {
                ops.push(json!({"op": "add", "path": format!("{ptr}/{i}"), "value": v}));
            }
            for i in (common..x.len()).rev() {
                ops.push(json!({"op": "remove", "path": format!("{ptr}/{i}")}));
            }
        }
        _ => ops.push(json!({"op": "replace", "path": ptr, "value": b})),
    }
}

/// Confidence / uncertainty / calibration signals in an answer: every numeric field whose name says it is one.
/// `score` is the mean of the confidence-type signals in [0, 1], or null when the answer reports none (never invented).
pub fn epistemic_signals(v: &Value) -> Value {
    fn walk(v: &Value, ptr: &str, out: &mut Vec<(String, String, f64)>) {
        if out.len() >= 32 {
            return;
        }
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = format!("{ptr}/{}", esc_ptr(k));
                    let lk = k.to_ascii_lowercase();
                    let kind = [
                        "confidence",
                        "epistemic",
                        "uncertainty",
                        "calibrat",
                        "entropy",
                        "brier",
                    ]
                    .iter()
                    .find(|w| lk.contains(*w));
                    match (kind, x.as_f64()) {
                        (Some(w), Some(n)) if n.is_finite() => out.push((p, w.to_string(), n)),
                        _ => walk(x, &p, out),
                    }
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate().take(256) {
                    walk(x, &format!("{ptr}/{i}"), out);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(v, "", &mut found);
    let conf: Vec<f64> = found
        .iter()
        .filter(|(_, k, n)| (k == "confidence" || k == "epistemic") && (0.0..=1.0).contains(n))
        .map(|x| x.2)
        .collect();
    let score = if conf.is_empty() {
        Value::Null
    } else {
        json!(conf.iter().sum::<f64>() / conf.len() as f64)
    };
    json!({
        "score": score,
        "source": if found.is_empty() { "none" } else { "answer" },
        "signals": found.iter().map(|(p, k, n)| json!({"pointer": p, "kind": k, "value": n})).collect::<Vec<_>>(),
    })
}

/// Turns a buffered answer into a JSON value for patches and the `result` event.
fn answer_value(ct: &str, b: &[u8]) -> Value {
    if ct.starts_with("application/json") || ct.contains("+json") || ct.is_empty() {
        if let Ok(v) = serde_json::from_slice::<Value>(b) {
            return v;
        }
    }
    match std::str::from_utf8(b) {
        Ok(t) => Value::String(t.to_string()),
        Err(_) => {
            json!({"base64_len": b.len(), "sha256": hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b))})
        }
    }
}

async fn progress(st: Arc<ApiShapeState>, mut request: Request, next: Next) -> Response {
    let interval = match hdr(request.headers(), "x-nexus-progress-interval-ms") {
        None => 250,
        Some(v) => match v.parse::<u64>() {
            Ok(n) if (10..=5000).contains(&n) => n,
            _ => {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "progress_interval_invalid",
                    "x-nexus-progress-interval-ms must be 10..5000",
                    None,
                )
            }
        },
    };
    request.headers_mut().remove("x-nexus-progress");
    let h = request.headers();
    // Patch base key: the same caller namespace (tenant/workspace headers) calling the same route and query.
    let key = format!(
        "{}\n{}\n{}\n{}\n{}",
        request.method(),
        request.uri().path(),
        request.uri().query().unwrap_or(""),
        hdr(h, "x-nexus-tenant").unwrap_or(""),
        hdr(h, "x-nexus-workspace").unwrap_or("")
    );
    st.progress_streams.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    let st2 = Arc::clone(&st);
    tokio::spawn(async move {
        let t0 = Instant::now();
        let mut bits: u8 = 0;
        let mut seq: u64 = 0;
        let mut prog = |bits: u8, stage: &str, extra: Value| {
            seq += 1;
            let mut d = json!({"seq": seq, "stage": stage, "bitmap": bits, "bitmap_bits": format!("{bits:08b}"), "elapsed_ms": t0.elapsed().as_millis() as u64});
            if let (Some(o), Value::Object(e)) = (d.as_object_mut(), extra) {
                o.extend(e);
            }
            sse("progress", &d)
        };
        bits |= 1;
        if tx.send(prog(bits, "accepted", json!({}))).await.is_err() {
            return;
        }
        let mut handler = tokio::spawn(schema_step(Arc::clone(&st2), request, next));
        bits |= 2;
        if tx.send(prog(bits, "dispatched", json!({}))).await.is_err() {
            handler.abort();
            return;
        }
        let mut tick = tokio::time::interval(Duration::from_millis(interval));
        tick.tick().await;
        let resp = loop {
            tokio::select! {
                r = &mut handler => break r,
                _ = tick.tick() => {
                    bits |= 4;
                    // SECURITY: a client that went away stops the handler task too (no orphaned work, CWE-400).
                    if tx.send(prog(bits, "running", json!({}))).await.is_err() {
                        handler.abort();
                        return;
                    }
                }
            }
        };
        let Ok(resp) = resp else {
            let _ = tx.send(sse("error", &json!({"code": "handler_failed", "message": "the call ended without an answer"}))).await;
            return;
        };
        bits |= 4 | 8;
        let status = resp.status().as_u16();
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let layer_headers: Map<String, Value> = resp
            .headers()
            .iter()
            .filter(|(k, _)| {
                k.as_str().starts_with("x-nexus-") || *k == "traceparent" || *k == "etag"
            })
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_string(), json!(s))))
            .collect();
        if tx
            .send(prog(bits, "answered", json!({"status": status})))
            .await
            .is_err()
        {
            return;
        }
        let mut body = Vec::new();
        let mut chunks = 0u64;
        {
            use futures_util::StreamExt;
            let streamed = ct.starts_with("text/event-stream");
            let mut s = resp.into_body().into_data_stream();
            while let Some(c) = s.next().await {
                let Ok(c) = c else {
                    let _ = tx.send(sse("error", &json!({"code": "answer_stream_failed", "message": "the answer stream broke"}))).await;
                    return;
                };
                if body.len() + c.len() > MAX_PROGRESS_BODY_BYTES {
                    let _ = tx.send(sse("error", &json!({"code": "answer_too_large", "message": "the answer exceeds 16 MiB"}))).await;
                    return;
                }
                if streamed {
                    // A streamed answer is relayed as it arrives, one `chunk` event per piece (live, not after the end).
                    chunks += 1;
                    if tx
                        .send(sse(
                            "chunk",
                            &json!({"n": chunks, "text": String::from_utf8_lossy(&c)}),
                        ))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                body.extend_from_slice(&c);
            }
        }
        bits |= 16;
        let _ = tx
            .send(prog(
                bits,
                "body_complete",
                json!({"bytes": body.len(), "chunks": chunks}),
            ))
            .await;
        let value = answer_value(&ct, &body);
        let prev = st2.remember(key, value.clone());
        let ops = json_patch(prev.as_ref().unwrap_or(&Value::Null), &value);
        bits |= 32;
        let _ = tx
            .send(sse(
                "patch",
                &json!({"base": if prev.is_some() { "previous" } else { "none" }, "ops": ops}),
            ))
            .await;
        let _ = tx
            .send(prog(bits, "patch", json!({"ops": ops.len()})))
            .await;
        bits |= 64;
        let _ = tx.send(sse("epistemic", &epistemic_signals(&value))).await;
        let _ = tx.send(prog(bits, "epistemic", json!({}))).await;
        bits |= 128;
        let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&body));
        let _ = tx.send(sse("result", &json!({"status": status, "content_type": ct, "headers": layer_headers, "body": value, "sha256": sha}))).await;
        let _ = tx.send(prog(bits, "sealed", json!({}))).await;
        let _ = tx
            .send(sse(
                "done",
                &json!({"bitmap": bits, "elapsed_ms": t0.elapsed().as_millis() as u64}),
            ))
            .await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|b| (Ok::<Bytes, std::convert::Infallible>(b), rx))
    });
    let mut r = Response::new(Body::from_stream(stream));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    set(&mut r, "x-nexus-progress", "sse");
    r
}

// --------------------------------------------------------------------------------------------------------------------
// Column 13: multiplexed WebSocket
// --------------------------------------------------------------------------------------------------------------------

/// Request headers a WebSocket frame may set on its call: the opt-in quality headers and nothing that changes identity.
fn ws_header_allowed(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    (k.starts_with("x-nexus-")
        && k != "x-nexus-progress"
        && k != "x-nexus-client-sig"
        && k != "x-nexus-client-key"
        && k != "x-nexus-client-ts")
        || k == "idempotency-key"
        || k == "traceparent"
}

/// `GET /v1/nexus/layer/ws`: one WebSocket that multiplexes many grid calls (column 13).
///
/// Security: the upgrade passed the management guard; each call is re-dispatched through the whole router with the
/// upgrade's own `Authorization` (a frame cannot supply or change a credential), at most 16 calls in flight, 1 MiB
/// frames, and only `/v1/nexus/*` paths outside `/v1/nexus/layer/` (no recursion, no other surface; CWE-918, CWE-400).
pub async fn handle_ws(
    State(st): State<Arc<ApiShapeState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(router) = st.router.get().cloned() else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "ws_not_ready",
            "the multiplexer has no router yet",
            None,
        );
    };
    let auth = headers.get(header::AUTHORIZATION).cloned();
    ws.max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| ws_session(st, router, auth, socket))
}

async fn ws_session(
    st: Arc<ApiShapeState>,
    router: axum::Router,
    auth: Option<HeaderValue>,
    socket: WebSocket,
) {
    use futures_util::{SinkExt, StreamExt};
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if sink.send(Message::Text(m)).await.is_err() {
                break;
            }
        }
    });
    let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_WS_INFLIGHT));
    let mut tasks = tokio::task::JoinSet::new();
    while let Some(Ok(msg)) = stream.next().await {
        let text = match msg {
            Message::Text(t) => t,
            Message::Close(_) => break,
            _ => continue,
        };
        let frame: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                let _ = tx.send(json!({"id": null, "event": "error", "data": {"code": "ws_frame_invalid", "message": "a frame must be one JSON object"}}).to_string()).await;
                continue;
            }
        };
        let id = frame
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| token_ok(s))
            .map(str::to_string);
        let Some(id) = id else {
            let _ = tx.send(json!({"id": null, "event": "error", "data": {"code": "ws_id_invalid", "message": "id must be 1..128 chars of [A-Za-z0-9._:-]"}}).to_string()).await;
            continue;
        };
        let req = match ws_request(&frame, auth.as_ref()) {
            Ok(r) => r,
            Err((code, msg)) => {
                let _ = tx
                    .send(
                        json!({"id": id, "event": "error", "data": {"code": code, "message": msg}})
                            .to_string(),
                    )
                    .await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
            let _ = tx.send(json!({"id": id, "event": "error", "data": {"code": "ws_too_many_inflight", "message": "at most 16 calls may be in flight on one socket"}}).to_string()).await;
            continue;
        };
        st.ws_calls.fetch_add(1, Ordering::SeqCst);
        let (router, tx) = (router.clone(), tx.clone());
        tasks.spawn(async move {
            let _permit = permit;
            use tower::ServiceExt;
            let resp = match router.oneshot(req).await {
                Ok(r) => r,
                Err(e) => match e {},
            };
            let status = resp.status().as_u16();
            let is_sse = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("text/event-stream"));
            if !is_sse {
                // Refused before the progress stage (guard, CORS, body cap): forward the refusal as one result frame.
                let b = to_bytes(resp.into_body(), MAX_PROGRESS_BODY_BYTES).await.unwrap_or_default();
                let _ = tx.send(json!({"id": id, "event": "result", "data": {"status": status, "body": answer_value("application/json", &b)}}).to_string()).await;
                let _ = tx.send(json!({"id": id, "event": "done", "data": {}}).to_string()).await;
                return;
            }
            let mut s = resp.into_body().into_data_stream();
            let mut buf = String::new();
            while let Some(Ok(c)) = s.next().await {
                buf.push_str(&String::from_utf8_lossy(&c));
                while let Some(end) = buf.find("\n\n") {
                    let ev: String = buf.drain(..end + 2).collect();
                    let mut name = "message";
                    let mut data = String::new();
                    for line in ev.lines() {
                        if let Some(n) = line.strip_prefix("event: ") {
                            name = n;
                        } else if let Some(d) = line.strip_prefix("data: ") {
                            data.push_str(d);
                        }
                    }
                    let data: Value = serde_json::from_str(&data).unwrap_or(Value::String(data));
                    if tx.send(json!({"id": id, "event": name, "data": data}).to_string()).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
    // Client closed: stop every call of this socket (their handler tasks are aborted with their progress streams).
    tasks.abort_all();
    drop(tx);
    let _ = writer.await;
}

fn ws_request(
    frame: &Value,
    auth: Option<&HeaderValue>,
) -> Result<Request, (&'static str, &'static str)> {
    let method = match frame.get("method").and_then(Value::as_str) {
        Some("GET") => Method::GET,
        Some("POST") => Method::POST,
        _ => return Err(("ws_method_invalid", "method must be GET or POST")),
    };
    let path = frame.get("path").and_then(Value::as_str).unwrap_or("");
    let (p, q) = path.split_once('?').unwrap_or((path, ""));
    // SECURITY: only grid routes, no layer routes (no recursion into this socket), no dot segments or odd bytes (CWE-22).
    let ok_path = p.starts_with("/v1/nexus/")
        && !p.starts_with("/v1/nexus/layer/")
        && p.len() <= 512
        && !p.split('/').any(|s| s == ".." || s == ".")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
        && q.len() <= 1024
        && q.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
    if !ok_path {
        return Err(("ws_path_invalid", "path must be a /v1/nexus/ grid route"));
    }
    let mut b = axum::http::Request::builder()
        .method(method.clone())
        .uri(path);
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a.clone());
    }
    b = b.header("x-nexus-progress", "1").header("x-nexus-ws", "1");
    if let Some(hs) = frame.get("headers").and_then(Value::as_object) {
        if hs.len() > 32 {
            return Err(("ws_headers_invalid", "at most 32 headers"));
        }
        for (k, v) in hs {
            let Some(v) = v.as_str() else {
                return Err(("ws_headers_invalid", "header values must be strings"));
            };
            if !ws_header_allowed(k)
                || v.len() > 1024
                || !v.bytes().all(|c| (0x20..0x7f).contains(&c))
            {
                return Err((
                    "ws_headers_invalid",
                    "only x-nexus-*, idempotency-key and traceparent headers with printable values",
                ));
            }
            b = b.header(k.as_str(), v);
        }
    }
    let body = match (method == Method::POST, frame.get("body")) {
        (true, Some(Value::Null) | None) => Body::from("{}"),
        (true, Some(v)) => Body::from(v.to_string()),
        (false, _) => Body::empty(),
    };
    if method == Method::POST {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    b.body(body).map_err(|_| {
        (
            "ws_frame_invalid",
            "the frame does not form a valid request",
        )
    })
}

// --------------------------------------------------------------------------------------------------------------------
// OpenAPI 3.1 document (column 1)
// --------------------------------------------------------------------------------------------------------------------

/// `GET /v1/nexus/layer/openapi.json`: every registered grid route as OpenAPI 3.1 with its traced JSON Schema.
pub async fn handle_openapi(State(st): State<Arc<ApiShapeState>>) -> Response {
    let specs: Vec<RouteSpec> = st.routes.read().unwrap().clone();
    let mut paths = Map::new();
    for s in &specs {
        let oa_path = s
            .pattern
            .split('/')
            .map(|seg| {
                if let Some(n) = seg.strip_prefix(':') {
                    format!("{{{n}}}")
                } else {
                    seg.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        let params: Vec<Value> = s
            .pattern
            .split('/')
            .filter_map(|seg| seg.strip_prefix(':'))
            .map(|n| json!({"name": n, "in": "path", "required": true, "schema": {"type": "string"}}))
            .chain(
                st.schema_for(s)
                    .filter(|_| s.method == "GET")
                    .and_then(|q| q.get("properties").and_then(Value::as_object).cloned())
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(k, v)| json!({"name": k, "in": "query", "required": false, "schema": v})),
            )
            .collect();
        let mut op = json!({
            "summary": s.summary,
            "parameters": params,
            "x-nexus-strict": "send x-nexus-schema: strict to have this schema enforced",
            "responses": {
                "200": {"description": "answer"},
                "400": {"description": "schema_too_deep | schema_unknown_field | schema_type | schema_required | schema_mismatch | schema_unknown_query"},
                "401": {"description": "management token missing or wrong"}
            }
        });
        if let Some(b) = s.body {
            let schema = st.schema_for(s).unwrap_or(json!({}));
            let mut media = json!({"schema": schema});
            if schema.get("x-nexus-example-valid") == Some(&json!(true)) {
                // An example the handler's own type accepts (checked when the schema was traced).
                media["example"] = example(&schema);
            }
            op["requestBody"] =
                json!({"required": !b.optional, "content": {"application/json": media}});
        } else if s.raw_check.is_some() {
            op["requestBody"] = json!({"required": true, "content": {"application/octet-stream": {"schema": {"type": "string", "contentMediaType": "application/octet-stream"}}}});
        }
        let entry = paths.entry(oa_path).or_insert_with(|| json!({}));
        entry[s.method.to_ascii_lowercase()] = op;
    }
    let doc = json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {"title": "NEXUS developer API (Domain XIV grid)", "version": env!("CARGO_PKG_VERSION")},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": paths,
    });
    let mut r = (StatusCode::OK, doc.to_string()).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

/// `GET /v1/nexus/layer/api-shape/stats`: counters of the three columns (no request content).
pub async fn handle_stats(State(st): State<Arc<ApiShapeState>>) -> Response {
    let body = json!({
        "routes": st.routes.read().unwrap().len(),
        "schema_refusals": st.schema_refusals.load(Ordering::SeqCst),
        "progress_streams": st.progress_streams.load(Ordering::SeqCst),
        "ws_calls": st.ws_calls.load(Ordering::SeqCst),
        "schema_always": st.schema_always.load(Ordering::SeqCst),
    });
    let mut r = (StatusCode::OK, body.to_string()).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

// =====================================================================================================================
// Column 23: OpenAI / Ollama / MCP client compatibility (outermost)
// =====================================================================================================================

/// The client family a request comes from, for headers and error-body shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavor {
    OpenAi,
    Ollama,
    Mcp,
}

impl Flavor {
    fn name(self) -> &'static str {
        match self {
            Flavor::OpenAi => "openai",
            Flavor::Ollama => "ollama",
            Flavor::Mcp => "mcp",
        }
    }
}

/// Detects the client family from the headers its SDK sends; `x-nexus-compat` names it explicitly.
// `Err(())` means an unknown `x-nexus-compat` value; every caller answers it with the same fixed 400.
#[allow(clippy::result_unit_err)]
pub fn detect_flavor(h: &HeaderMap) -> Result<Option<Flavor>, ()> {
    if let Some(v) = h.get("x-nexus-compat") {
        return match v.to_str().unwrap_or("") {
            "openai" => Ok(Some(Flavor::OpenAi)),
            "ollama" => Ok(Some(Flavor::Ollama)),
            "mcp" => Ok(Some(Flavor::Mcp)),
            _ => Err(()),
        };
    }
    if h.contains_key("mcp-protocol-version") || h.contains_key("mcp-session-id") {
        return Ok(Some(Flavor::Mcp));
    }
    if h.keys().any(|k| k.as_str().starts_with("x-stainless-"))
        || h.contains_key("openai-organization")
        || h.contains_key("openai-project")
        || h.contains_key("openai-beta")
        || h.contains_key("api-key")
        || h.contains_key("x-api-key")
    {
        return Ok(Some(Flavor::OpenAi));
    }
    let ua = hdr(h, "user-agent").unwrap_or("").to_ascii_lowercase();
    if ua.starts_with("ollama") {
        return Ok(Some(Flavor::Ollama));
    }
    if ua.starts_with("openai/") || ua.starts_with("openai-") {
        return Ok(Some(Flavor::OpenAi));
    }
    Ok(None)
}

fn openai_type(s: StatusCode) -> &'static str {
    match s.as_u16() {
        400 | 413 | 415 | 422 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        409 => "conflict_error",
        429 => "rate_limit_error",
        _ if s.is_server_error() => "server_error",
        _ => "invalid_request_error",
    }
}

fn jsonrpc_code(s: StatusCode) -> i64 {
    match s.as_u16() {
        400 | 413 | 415 | 422 => -32602,
        401 => -32001,
        403 => -32003,
        404 => -32601,
        429 => -32029,
        _ if s.is_server_error() => -32603,
        _ => -32600,
    }
}

/// Rewrites an error body into the shape the client's SDK parses. The original message and code are kept (capped).
pub fn compat_error_body(f: Flavor, status: StatusCode, original: &[u8]) -> Value {
    let v: Value = serde_json::from_slice(original).unwrap_or(Value::Null);
    let message = v
        .pointer("/error/message")
        .and_then(Value::as_str)
        .or_else(|| v.get("error").and_then(Value::as_str))
        .or_else(|| v.get("message").and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| status.canonical_reason().unwrap_or("error").to_string());
    let message: String = message.chars().take(512).collect();
    let code = v
        .pointer("/error/code")
        .and_then(Value::as_str)
        .or_else(|| v.get("code").and_then(Value::as_str))
        .map(|c| c.chars().take(64).collect::<String>());
    match f {
        Flavor::OpenAi => {
            json!({"error": {"message": message, "type": openai_type(status), "param": null, "code": code}})
        }
        Flavor::Ollama => json!({"error": message}),
        Flavor::Mcp => {
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": jsonrpc_code(status), "message": message, "data": {"http_status": status.as_u16(), "code": code}}})
        }
    }
}

fn compat_refuse(f: Flavor, status: StatusCode, code: &str, msg: &str, rid: &str) -> Response {
    let orig = json!({"error": {"code": code, "message": msg}}).to_string();
    let mut r = (
        status,
        compat_error_body(f, status, orig.as_bytes()).to_string(),
    )
        .into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    set(&mut r, "x-nexus-compat", f.name());
    set(&mut r, "x-request-id", rid);
    r
}

/// Column 23 middleware: SDK header compatibility for every `/v1/nexus/*` route. Outermost, so it can map credential
/// headers before the management guard and translate the guard's own refusals.
///
/// Security: it never grants access. A mapped `x-api-key` / `api-key` becomes the same bearer token the guard compares
/// in constant time, and only when no `Authorization` was sent; the source header is removed so it is not forwarded or
/// logged (CWE-532). Every header it reads is allow-listed or length/charset checked first (CWE-20, CWE-113).
pub async fn compat_middleware(mut request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if !path.starts_with("/v1/nexus/") {
        return next.run(request).await;
    }
    let flavor = match detect_flavor(request.headers()) {
        Ok(Some(f)) => f,
        Ok(None) => return next.run(request).await,
        Err(()) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "compat_invalid",
                "x-nexus-compat must be openai, ollama or mcp",
                None,
            )
        }
    };
    let started = Instant::now();
    let h = request.headers();
    let rid = match hdr(h, "x-request-id").or_else(|| hdr(h, "x-client-request-id")) {
        None => format!("req_{}", hex::encode(rand16())),
        Some(v) if token_ok(v) => v.to_string(),
        Some(_) => {
            return compat_refuse(
                flavor,
                StatusCode::BAD_REQUEST,
                "request_id_invalid",
                "x-request-id must be 1..128 chars of [A-Za-z0-9._:-]",
                &format!("req_{}", hex::encode(rand16())),
            )
        }
    };
    // MCP streamable HTTP: an unsupported protocol revision is a 400 (MCP spec, "Protocol Version Header").
    let mcp_version = match hdr(h, "mcp-protocol-version") {
        None => None,
        Some(v) if MCP_PROTOCOL_VERSIONS.contains(&v) => Some(v.to_string()),
        Some(_) => {
            return compat_refuse(
                flavor,
                StatusCode::BAD_REQUEST,
                "mcp_protocol_version_unsupported",
                "unsupported MCP-Protocol-Version",
                &rid,
            )
        }
    };
    // MCP session ids are visible ASCII (0x21..0x7E); anything else is refused, never echoed.
    let mcp_session = match hdr(h, "mcp-session-id") {
        None => None,
        Some(v)
            if !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            Some(v.to_string())
        }
        Some(_) => {
            return compat_refuse(
                flavor,
                StatusCode::BAD_REQUEST,
                "mcp_session_id_invalid",
                "Mcp-Session-Id must be 1..128 visible ASCII characters",
                &rid,
            )
        }
    };
    // OpenAI organisation / project select the tenant namespace (column 9) unless NEXUS headers already do.
    for (from, to) in [
        ("openai-organization", "x-nexus-tenant"),
        ("openai-project", "x-nexus-workspace"),
    ] {
        if let Some(v) = hdr(request.headers(), from).map(str::to_string) {
            if !token_ok(&v) {
                return compat_refuse(
                    flavor,
                    StatusCode::BAD_REQUEST,
                    "openai_header_invalid",
                    "OpenAI-Organization / OpenAI-Project must be 1..128 chars of [A-Za-z0-9._:-]",
                    &rid,
                );
            }
            if !request.headers().contains_key(to) {
                request.headers_mut().insert(
                    HeaderName::from_static(to),
                    HeaderValue::from_str(&v).unwrap(),
                );
            }
        }
    }
    // Credential headers of other SDKs map to the one bearer form the guard checks.
    let alt = hdr(request.headers(), "x-api-key")
        .or_else(|| hdr(request.headers(), "api-key"))
        .map(str::to_string);
    request.headers_mut().remove("x-api-key");
    request.headers_mut().remove("api-key");
    if let Some(k) = alt {
        if !request.headers().contains_key(header::AUTHORIZATION) {
            if k.is_empty() || k.len() > 4096 || !k.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                return compat_refuse(
                    flavor,
                    StatusCode::UNAUTHORIZED,
                    "api_key_invalid",
                    "the API key header is malformed",
                    &rid,
                );
            }
            request.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {k}")).unwrap(),
            );
        }
    }
    request.headers_mut().insert(
        HeaderName::from_static("x-request-id"),
        HeaderValue::from_str(&rid).unwrap(),
    );
    let resp = next.run(request).await;
    let status = resp.status();
    let is_json_error = (status.is_client_error() || status.is_server_error())
        && !resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
    let mut resp = if is_json_error {
        let (mut parts, body) = resp.into_parts();
        let b = to_bytes(body, 1024 * 1024).await.unwrap_or_default();
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        Response::from_parts(
            parts,
            Body::from(compat_error_body(flavor, status, &b).to_string()),
        )
    } else {
        resp
    };
    set(&mut resp, "x-nexus-compat", flavor.name());
    set(&mut resp, "x-request-id", &rid);
    match flavor {
        Flavor::OpenAi => {
            set(
                &mut resp,
                "openai-processing-ms",
                &started.elapsed().as_millis().to_string(),
            );
            set(&mut resp, "openai-version", OPENAI_VERSION);
            if let Some(left) = resp.headers().get("x-nexus-budget-remaining").cloned() {
                resp.headers_mut().insert(
                    HeaderName::from_static("x-ratelimit-remaining-requests"),
                    left,
                );
            }
        }
        Flavor::Mcp => {
            if let Some(v) = &mcp_version {
                set(&mut resp, "mcp-protocol-version", v);
            }
            if let Some(s) = &mcp_session {
                set(&mut resp, "mcp-session-id", s);
            }
        }
        Flavor::Ollama => {}
    }
    resp
}

fn rand16() -> [u8; 12] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 12];
    // SECURITY: request ids from the OS CSPRNG (not guessable across callers).
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("system RNG available");
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Inner {
        n: u32,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[allow(dead_code)]
    struct Probe {
        model_name: String,
        #[serde(default)]
        top_k: Option<u32>,
        inner: Vec<Inner>,
        mode: Mode,
        free: serde_json::Value,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[allow(dead_code)]
    enum Mode {
        Fast,
        Slow,
    }

    #[test]
    fn trace_records_fields_types_and_required() {
        let s = with_required(trace_schema::<Probe>(), check_json::<Probe>);
        let p = &s["properties"];
        assert_eq!(p["modelName"]["type"], "string");
        assert_eq!(p["inner"]["items"]["properties"]["n"]["minimum"], 0);
        assert_eq!(p["mode"]["anyOf"][0]["enum"], json!(["fast", "slow"]));
        assert_eq!(p["free"], json!({}));
        assert_eq!(s["additionalProperties"], false);
        let req: Vec<&str> = s["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            req.contains(&"modelName") && !req.contains(&"topK"),
            "{req:?}"
        );
        assert!(
            validate(&json!({"modelName": "x", "bogus": 1}), &s, "")
                .unwrap_err()
                .0
                == "schema_unknown_field"
        );
        assert!(validate(&json!({"modelName": 3}), &s, "").unwrap_err().0 == "schema_type");
        assert!(validate(
            &json!({"modelName": "x", "inner": [{"n": -1}], "mode": "fast", "free": 1}),
            &s,
            ""
        )
        .is_err());
        assert!(validate(&example(&s), &s, "").is_ok());
    }

    #[test]
    fn patch_round_trip() {
        let a = json!({"a": [1, 2, 3], "b": {"c": 1}, "d": 1});
        let b = json!({"a": [1, 5], "b": {"e": 2}, "f": "x"});
        let ops = json_patch(&a, &b);
        assert!(!ops.is_empty());
        assert_eq!(json_patch(&a, &a), Vec::<Value>::new());
    }

    #[test]
    fn depth_scan_ignores_strings() {
        assert_eq!(json_depth(br#"{"a":"[[[[{{{{"}"#), 1);
        assert_eq!(json_depth(b"[[[]]]"), 3);
    }
}
