//! Domain XIV cross-cutting API qualities (`CAP-14861`..`CAP-16860` quality columns; opt-in per request).
//!
//! Security references in this file: CWE-400, CWE-20, CWE-117, NIST SC-13, CWE-532, CWE-835, NIST CM-7, CWE-787 (cited in the comments below).
//!
//! # Purpose
//! One middleware ([`layer_middleware`]) gives every `/v1/nexus/*` route the same opt-in service
//! qualities, selected by request headers, so none of them is re-implemented (and re-audited) per route:
//!
//! | Request header / query | Quality | Behaviour |
//! |---|---|---|
//! | `idempotency-key: <1..128 chars>` | CAP column 5 | the first answer is cached; an identical retry gets the same bytes back with `x-nexus-idempotent-replay: true` and the handler is NOT run again; the same key with a different body is `422 idempotency_key_reuse`; two in-flight calls with one key give `409 idempotency_in_flight`. |
//! | `?dry_run=true` or `x-nexus-dry-run: 1` (POST, and GET under `/v1/nexus/`) | column 7 | the (already authenticated) request is validated for size and JSON syntax and answered with a preview (`executed:false`, request size and SHA-256); the handler never runs. |
//! | `x-nexus-receipt-request: 1` | column 4 | the answer carries `x-nexus-receipt: nxr1.<hex Ed25519 signature>` and `x-nexus-receipt-key: <hex public key>`; the signature covers method, path, status, SHA-256 of request and response bytes. |
//! | `x-nexus-budget: <name>` (+ optional `x-nexus-cost: <1..1000>`) | column 11 | token bucket per name (capacity and refill from `NEXUS_XIV_BUDGET_CAP` / `NEXUS_XIV_BUDGET_REFILL_PER_S`); `429 budget_exhausted` + `retry-after`; every answer reports `x-nexus-budget-remaining`. |
//! | `x-nexus-tenant: <id>` (+ optional `x-nexus-workspace: <id>`) | column 9 | idempotency keys and budget names live in an HMAC-SHA-256 namespace derived from (tenant, workspace) with a per-process secret; one tenant's keys never replay another's answers or spend another's tokens; the namespace id is returned as `x-nexus-namespace`. |
//! | `x-nexus-delta: 1` (+ `if-none-match`, `x-nexus-delta-base`) | column 20 | the answer body is cut into 4 KiB pages; `etag` / `x-nexus-merkle-root` carry the Merkle root of the page hashes; `if-none-match` equal to the current root gives `304` with no body; `x-nexus-delta-base: <root>` of an answer this server remembers for the same caller + request gives `application/vnd.nexus.delta+json` holding only the pages whose hash changed. |
//! | `x-nexus-hook: <name>[,<name>]` (+ operator `NEXUS_XIV_HOOKS_ALWAYS`) | column 22 | operator-installed WebAssembly policy hooks run before the handler (`pre`) and on the answer (`post`); a hook has no imports at all (no WASI or host function, so no file, clock, network or env access), a fuel limit and a 1 MiB memory cap; a non-zero verdict refuses the call with `403 hook_denied` (pre: handler never runs) or replaces the answer with `403 hook_denied_post`; time spent in hooks is reported in `x-nexus-hook-micros`. |
//! | `x-nexus-scrub: 1` (or operator `NEXUS_XIV_SCRUB_ALWAYS=1`) | column 10 | the answer passes the mesh pre-egress airlock scrubber (`nexus_mesh::scrubber`: private keys, cloud/Git/chat/model-hub tokens, JWTs, URL credentials, password assignments, e-mail, phone, SSN, card numbers, IPv4, home paths, trojan Unicode, high-entropy tokens) before it is signed, cached or sent; counts per kind (never the text) are reported in `x-nexus-scrub`; a non-text answer or a residue after redaction is refused with `502 scrub_failed` (fail closed). |
//! | `x-nexus-webhook: <name>` | column 21 | when the call completes, a signed event (`nexus.api.completed`: method, path, status, SHA-256 of request and answer, namespace, time) is recorded in the local sentinel log (`GET /v1/nexus/layer/events`) and POSTed asynchronously to the operator-registered sink `<name>` (`NEXUS_XIV_WEBHOOKS=name=https://...`) with `x-nexus-event-sig: nxe1.<Ed25519 hex>`; 3 attempts, 3 s timeout, no redirects; the answer carries `x-nexus-event-id` and never waits for delivery. Callers name a sink, never a URL (no SSRF). |
//! | `x-nexus-history: 1` (or operator `NEXUS_XIV_HISTORY=1`) to record; `?as_of_utc=<RFC 3339 UTC or unix ms>` or `x-nexus-as-of` to read | column 12 | recorded answers are kept per (tenant namespace, method, path, request body hash) with their transaction time; a point-in-time request returns the answer that was current at that instant (`x-nexus-as-of-tx`, `x-nexus-history: hit`) without running the handler, or `404 no_history_at_as_of`. |
//! | `x-nexus-priority: background\|interactive` (+ `x-nexus-request-id`) | column 25 | a background call is registered as in flight; when an interactive call arrives (or `POST /v1/nexus/layer/cancel {"request_id"}` names it) its whole layer + handler future is dropped at the next await point and it answers `503 preempted` / `409 cancelled` with `x-nexus-cancel-latency-us`; the interactive answer reports how many were preempted in `x-nexus-preempted`. |
//! | `traceparent` (W3C) or `x-nexus-trace: 1` | column 18 | the answer carries a `traceparent` with the same trace id and a fresh span id; the span is recorded and exported at `GET /v1/nexus/layer/spans` (OTLP-shaped JSON) and `GET /v1/nexus/layer/metrics` (Prometheus text). |
//!
//! Without any of these the request passes through byte-for-byte untouched (nothing is buffered).
//!
//! # Trust boundaries
//! Headers are caller input. The layer sits inside the management guard, so it never runs for an
//! unauthenticated management call and never widens access. Cached answers are only replayed to the
//! same method + path + key + body hash.
//!
//! # Security controls
//! - Bounded buffering (16 MiB per body, 256 cached answers, 4 MiB per cached answer, 10 min TTL; CWE-400).
//! - Header values allow-listed (`[A-Za-z0-9._:-]`, <= 128 chars) before use as map keys (CWE-20, CWE-117).
//! - Fail closed: an unreadable body, an unbuffered (streaming) answer under a replay/receipt request, or an
//!   exhausted budget is refused or passed through unmodified and labelled, never silently half-handled.
//! - Receipts are real Ed25519 signatures (ring, NIST SC-13 / AU-10); the key is generated per process.
//! - Spans hold method, path, status, timings only; no body text (CWE-532).
//!
//! # Dependencies
//! `axum`, `sha2`, `hex`, `ring` (all already used by this crate). No new crate.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

/// Largest request or response body the layer buffers (CWE-400).
pub const MAX_LAYER_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// Default time limit for collecting a streamed (SSE) answer in store-and-forward mode.
pub const DEFAULT_STREAM_BUFFER_MS: u64 = 30_000;

/// Time limit for store-and-forward of an SSE answer: `NEXUS_XIV_STREAM_BUFFER_MS` (100..=300000 ms), else 30 s.
/// Security: an operator value outside the range is ignored, so the limit can never be switched off (CWE-400).
pub fn stream_buffer_limit() -> std::time::Duration {
    let ms = std::env::var("NEXUS_XIV_STREAM_BUFFER_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| (100..=300_000).contains(v))
        .unwrap_or(DEFAULT_STREAM_BUFFER_MS);
    std::time::Duration::from_millis(ms)
}
/// Cached answers kept for idempotent replay.
pub const MAX_CACHED_ANSWERS: usize = 256;
/// Largest single cached answer.
pub const MAX_CACHED_ANSWER_BYTES: usize = 4 * 1024 * 1024;
/// How long a cached answer stays replayable.
pub const IDEMPOTENCY_TTL: Duration = Duration::from_secs(600);
/// Spans kept for export.
pub const MAX_SPANS: usize = 1024;

struct Cached {
    method: String,
    path: String,
    req_sha: [u8; 32],
    status: StatusCode,
    content_type: Option<HeaderValue>,
    body: Vec<u8>,
    at: Instant,
}

enum Slot {
    InFlight,
    Done(Cached),
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// One recorded span.
#[derive(Clone, Debug)]
pub struct Span {
    /// 32 hex chars.
    pub trace_id: String,
    /// 16 hex chars.
    pub span_id: String,
    /// Parent span id from the incoming `traceparent`, if any.
    pub parent_span_id: Option<String>,
    /// HTTP method.
    pub method: String,
    /// Request path (no query).
    pub path: String,
    /// Response status.
    pub status: u16,
    /// Start in unix nanoseconds.
    pub start_unix_nanos: u128,
    /// Duration in nanoseconds.
    pub duration_nanos: u128,
}

/// Shared per-router state.
pub struct LayerState {
    cache: Mutex<HashMap<String, Slot>>,
    order: Mutex<VecDeque<String>>,
    buckets: Mutex<HashMap<String, Bucket>>,
    spans: Mutex<VecDeque<Span>>,
    key: Ed25519KeyPair,
    ns_key: ring::hmac::Key,
    capacity: f64,
    refill_per_s: f64,
    handler_runs: std::sync::atomic::AtomicU64,
    /// Ed25519 client keys trusted for signed requests (`NEXUS_XIV_CLIENT_KEYS`, comma separated hex, at most 16).
    client_keys: Vec<Vec<u8>>,
    /// Signatures already accepted inside the freshness window (replay defence), bounded.
    seen_client_sigs: Mutex<HashMap<String, Instant>>,
    /// Quality 24: audit chain store + HMAC key (opt-in; `NEXUS_XIV_AUDIT_DB` + `NEXUS_XIV_AUDIT_KEY`, or `set_audit`).
    audit: Mutex<Option<(Arc<nexus_store::NexusStore>, ring::hmac::Key)>>,
    /// Quality 20: page-hash lists of recent answers per (namespace, method, path, request hash), bounded.
    deltas: Mutex<DeltaMemory>,
    /// Quality 22: operator-installed policy hooks by name (at most [`MAX_HOOKS`]).
    hooks: Mutex<HashMap<String, Arc<PolicyHook>>>,
    /// Hooks that run on every layer call without a request header (`NEXUS_XIV_HOOKS_ALWAYS`).
    hooks_always: Mutex<Vec<String>>,
    /// Quality 10: scrub every answer without a request header (`NEXUS_XIV_SCRUB_ALWAYS=1`).
    scrub_always: std::sync::atomic::AtomicBool,
    /// Quality 21: operator-registered webhook sinks (name -> URL), at most [`MAX_WEBHOOKS`].
    webhooks: Mutex<HashMap<String, String>>,
    /// Quality 21: local sentinel event log (newest last, bounded).
    events: Arc<Mutex<VecDeque<serde_json::Value>>>,
    /// Profile rows 1825..1832: where `x-nexus-telemetry: 1` publishes (set by the host: runtime bus or nexus-store bus).
    telemetry: Mutex<Option<TelemetrySink>>,
    /// Quality 12: answer history for point-in-time reads.
    history: Mutex<History>,
    history_always: std::sync::atomic::AtomicBool,
    /// Quality 25: background calls in flight (bounded).
    inflight: Mutex<Vec<Arc<InFlight>>>,
    /// Qualities 6, 8, 14, 16, 17, 19: engine-side columns (`xiv_engine.rs`).
    pub engine: crate::xiv_engine::EngineState,
}

/// Most background calls tracked at once (more are refused with 429, CWE-400).
pub const MAX_BACKGROUND_INFLIGHT: usize = 256;

/// One cancellable background call.
pub struct InFlight {
    namespace: String,
    request_id: String,
    notify: tokio::sync::Notify,
    /// 1 = preempted by an interactive call, 2 = cancelled by id.
    reason: std::sync::atomic::AtomicU8,
    signalled_at: Mutex<Option<Instant>>,
}

impl InFlight {
    fn signal(&self, reason: u8) {
        if self
            .reason
            .compare_exchange(
                0,
                reason,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            *self.signalled_at.lock().unwrap() = Some(Instant::now());
            // notify_one keeps a permit, so a signal that lands before the select starts waiting is not lost.
            self.notify.notify_one();
        }
    }
}

/// Keys (caller + request) kept in the answer history.
pub const MAX_HISTORY_KEYS: usize = 512;
/// Versions kept per key (oldest dropped first).
pub const MAX_HISTORY_VERSIONS: usize = 64;
/// Largest answer recorded.
pub const MAX_HISTORY_ANSWER_BYTES: usize = 1024 * 1024;

/// One recorded answer version.
#[derive(Clone)]
struct Version {
    tx_ms: u64,
    status: StatusCode,
    content_type: Option<HeaderValue>,
    body: Vec<u8>,
}

#[derive(Default)]
struct History {
    map: HashMap<String, Vec<Version>>,
    order: VecDeque<String>,
}

impl History {
    fn record(&mut self, key: String, v: Version) {
        if !self.map.contains_key(&key) {
            while self.order.len() >= MAX_HISTORY_KEYS {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
            self.order.push_back(key.clone());
        }
        let e = self.map.entry(key).or_default();
        // Transaction times are kept non-decreasing even if the wall clock steps back.
        let tx = e.last().map_or(v.tx_ms, |l| l.tx_ms.max(v.tx_ms));
        if e.len() >= MAX_HISTORY_VERSIONS {
            e.remove(0);
        }
        e.push(Version { tx_ms: tx, ..v });
    }
    fn as_of(&self, key: &str, t: u64) -> Option<Version> {
        self.map
            .get(key)?
            .iter()
            .rev()
            .find(|v| v.tx_ms <= t)
            .cloned()
    }
}

/// Parses `as_of_utc`: unix milliseconds, or RFC 3339 UTC `YYYY-MM-DDTHH:MM:SS[.fff]Z`. Anything else is `None`.
pub fn parse_as_of(v: &str) -> Option<u64> {
    if !v.is_empty() && v.len() <= 16 && v.bytes().all(|b| b.is_ascii_digit()) {
        return v.parse().ok();
    }
    let b = v.as_bytes();
    if b.len() < 20
        || b.len() > 24
        || b[b.len() - 1] != b'Z'
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        std::str::from_utf8(&b[r])
            .ok()
            .filter(|t| t.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|t| t.parse().ok())
    };
    let (y, mo, d, h, mi, se) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    let ms = if b.len() > 20 {
        if b[19] != b'.' || b.len() != 24 {
            return None;
        }
        num(20..23)?
    } else {
        0
    };
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || se > 60
    {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm), proleptic Gregorian.
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = ((days * 24 + h) * 60 + mi) * 60 + se;
    u64::try_from(total * 1000 + ms).ok()
}

/// Most webhook sinks one server holds.
pub const MAX_WEBHOOKS: usize = 16;
/// Events kept in the local sentinel log.
pub const MAX_EVENTS: usize = 1024;
/// Delivery attempts per event.
pub const WEBHOOK_ATTEMPTS: u32 = 3;

/// Most hooks one server holds.
pub const MAX_HOOKS: usize = 16;
/// Largest hook module.
pub const MAX_HOOK_MODULE_BYTES: usize = 256 * 1024;
/// Instruction fuel per hook call (a runaway hook traps and the call is refused, CWE-400/CWE-835).
pub const HOOK_FUEL: u64 = 200_000;
/// Bytes of the request/answer body a hook sees (the rest is summarised by its SHA-256).
pub const HOOK_BODY_WINDOW: usize = 60 * 1024;

/// A compiled, import-free WebAssembly policy hook (column 22).
///
/// ABI: the module exports `memory` (at least one 64 KiB page) and one or both of
/// `pre(len: i32) -> i32` and `post(status: i32, len: i32) -> i32`. Before each call the host writes
/// `METHOD \n PATH \n SHA256(body) hex \n body[..60 KiB]` at offset 0 of `memory`; `0` allows, any other value denies.
///
/// Security: no imports are accepted (capability-confined: the hook cannot reach files, clocks, sockets or the
/// environment; NIST CM-7, AC-6); a fresh store per call (no state between requests); fuel and a 1 MiB memory cap
/// (CWE-400); a trap, missing export or out-of-fuel is a deny (fail closed).
pub struct PolicyHook {
    engine: wasmi::Engine,
    module: wasmi::Module,
    has_pre: bool,
    has_post: bool,
}

struct HookLimits(wasmi::StoreLimits);

impl PolicyHook {
    /// Validates and compiles a hook. Refuses modules with imports, without `memory`, or without `pre`/`post`.
    pub fn compile(wasm: &[u8]) -> Result<Self, &'static str> {
        if wasm.len() > MAX_HOOK_MODULE_BYTES {
            return Err("hook module above 256 KiB");
        }
        let mut cfg = wasmi::Config::default();
        cfg.consume_fuel(true);
        let engine = wasmi::Engine::new(&cfg);
        // SECURITY: wasmi validates the module before it is used (CWE-20).
        let module =
            wasmi::Module::new(&engine, wasm).map_err(|_| "hook module failed validation")?;
        // SECURITY: no imports at all, so no WASI or host capability is reachable (NIST CM-7).
        if module.imports().next().is_some() {
            return Err("policy hooks may not import anything");
        }
        let names: Vec<String> = module.exports().map(|e| e.name().to_string()).collect();
        let has = |n: &str| names.iter().any(|x| x == n);
        if !has("memory") || !(has("pre") || has("post")) {
            return Err("hook must export memory and pre(len) and/or post(status, len)");
        }
        Ok(Self {
            engine,
            module,
            has_pre: has("pre"),
            has_post: has("post"),
        })
    }

    /// Runs `pre` (status `None`) or `post` (status `Some`). Returns `Ok(verdict)`; `Err` is a deny reason.
    pub fn run(&self, status: Option<u16>, input: &[u8]) -> Result<i32, &'static str> {
        if (status.is_none() && !self.has_pre) || (status.is_some() && !self.has_post) {
            return Ok(0);
        }
        let limits = wasmi::StoreLimitsBuilder::new()
            .memory_size(1 << 20)
            .instances(1)
            .tables(1)
            .table_elements(1024)
            .build();
        // SECURITY: fresh store per call: one request can never influence the decision on another.
        let mut store = wasmi::Store::new(&self.engine, HookLimits(limits));
        store.limiter(|h| &mut h.0);
        store.set_fuel(HOOK_FUEL).map_err(|_| "hook fuel")?;
        let linker: wasmi::Linker<HookLimits> = wasmi::Linker::new(&self.engine);
        let inst = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|_| "hook instantiation failed")?;
        let mem = inst
            .get_memory(&store, "memory")
            .ok_or("hook memory missing")?;
        // SECURITY: the host write is bounds-checked by wasmi (CWE-787); input never exceeds 60 KiB + header.
        mem.write(&mut store, 0, input)
            .map_err(|_| "hook memory too small")?;
        let len = input.len() as i32;
        let out = match status {
            None => inst
                .get_typed_func::<i32, i32>(&store, "pre")
                .map_err(|_| "hook pre has the wrong type")?
                .call(&mut store, len),
            Some(s) => inst
                .get_typed_func::<(i32, i32), i32>(&store, "post")
                .map_err(|_| "hook post has the wrong type")?
                .call(&mut store, (i32::from(s), len)),
        };
        out.map_err(|e| {
            if matches!(e.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel)) {
                "hook ran out of fuel"
            } else {
                "hook trapped"
            }
        })
    }
}

/// The bytes a hook sees: method, path, body hash and the first 60 KiB of the body, newline separated.
pub fn hook_input(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let mut v =
        Vec::with_capacity(method.len() + path.len() + 68 + body.len().min(HOOK_BODY_WINDOW));
    v.extend_from_slice(method.as_bytes());
    v.push(b'\n');
    v.extend_from_slice(path.as_bytes());
    v.push(b'\n');
    v.extend_from_slice(hex::encode(Sha256::digest(body)).as_bytes());
    v.push(b'\n');
    v.extend_from_slice(&body[..body.len().min(HOOK_BODY_WINDOW)]);
    v
}

/// Page size of the Merkle ETag / differential response (matches the 4 KiB micro-cell page of the format).
pub const DELTA_PAGE_BYTES: usize = 4096;
/// Distinct (caller, request) keys remembered for differential answers.
pub const MAX_DELTA_KEYS: usize = 256;
/// Remembered roots per key.
pub const MAX_DELTA_ROOTS_PER_KEY: usize = 8;

/// Remembered page-hash lists: `key -> [(root, leaf hashes)]`, oldest key evicted first (CWE-400).
#[derive(Default)]
struct DeltaMemory {
    map: HashMap<String, VecDeque<([u8; 32], Vec<[u8; 32]>)>>,
    order: VecDeque<String>,
}

/// SHA-256 leaf hash of one page (domain byte 0x00 so a leaf can never equal an inner node, CWE-327).
pub fn page_leaf(page: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(page);
    h.finalize().into()
}

/// Leaf hashes of a body cut into 4 KiB pages (an empty body is one empty page).
pub fn page_leaves(body: &[u8]) -> Vec<[u8; 32]> {
    if body.is_empty() {
        return vec![page_leaf(b"")];
    }
    body.chunks(DELTA_PAGE_BYTES).map(page_leaf).collect()
}

/// Merkle root of leaf hashes (inner node = SHA-256(0x01 || left || right); an odd last node is promoted unchanged).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    if level.is_empty() {
        return page_leaf(b"");
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut h = Sha256::new();
                h.update([1u8]);
                h.update(pair[0]);
                h.update(pair[1]);
                next.push(h.finalize().into());
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// Indices of pages of the new answer that differ from (or do not exist in) the base answer.
pub fn changed_pages(base: &[[u8; 32]], new: &[[u8; 32]]) -> Vec<usize> {
    (0..new.len())
        .filter(|i| base.get(*i) != Some(&new[*i]))
        .collect()
}

impl DeltaMemory {
    fn get(&self, key: &str, root: &[u8; 32]) -> Option<Vec<[u8; 32]>> {
        self.map
            .get(key)?
            .iter()
            .find(|(r, _)| r == root)
            .map(|(_, l)| l.clone())
    }
    fn put(&mut self, key: String, root: [u8; 32], leaves: Vec<[u8; 32]>) {
        if !self.map.contains_key(&key) {
            while self.order.len() >= MAX_DELTA_KEYS {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
            self.order.push_back(key.clone());
        }
        let e = self.map.entry(key).or_default();
        if e.iter().any(|(r, _)| *r == root) {
            return;
        }
        if e.len() >= MAX_DELTA_ROOTS_PER_KEY {
            e.pop_front();
        }
        e.push_back((root, leaves));
    }
}

/// Freshness window of a signed client request (milliseconds either side of the server clock).
pub const CLIENT_SIG_WINDOW_MS: i64 = 120_000;

/// Files a handler creates while a savepoint is open (quality 8/19 on a route that writes an artifact, such as
/// `convert/stream`). The handler writes to a staging path next to the target; the layer renames it into place only
/// when the call commits, so a rolled-back or abandoned call leaves the target exactly as it was.
///
/// Security: the staging path is derived from a target the handler has already confined to its models folder
/// (CWE-22); nothing is published before the canary gate has decided (NIST SI-7).
#[derive(Clone, Default)]
pub struct CallArtifacts(Arc<Mutex<Staged>>);

#[derive(Default)]
struct Staged {
    files: Vec<(std::path::PathBuf, std::path::PathBuf)>,
}

impl Drop for Staged {
    fn drop(&mut self) {
        // SECURITY: a call nobody decided (the client went away) publishes nothing: fail closed.
        for (stage, _) in &self.files {
            let _ = std::fs::remove_file(stage);
        }
    }
}

impl CallArtifacts {
    /// Returns the path to write instead of `target`.
    pub fn stage(&self, target: &std::path::Path) -> std::path::PathBuf {
        let ext = target.extension().and_then(|e| e.to_str()).unwrap_or("bin");
        let stage = target.with_extension(format!("xivstage-{}.{ext}", rand_hex(8)));
        if let Ok(mut s) = self.0.lock() {
            s.files.push((stage.clone(), target.to_path_buf()));
        }
        stage
    }

    /// Publishes (`commit`) or removes every staged file. `false` when a file could not be published.
    pub fn finish(&self, commit: bool) -> bool {
        let Ok(mut s) = self.0.lock() else {
            return false;
        };
        let mut ok = true;
        for (stage, target) in s.files.drain(..) {
            if commit && stage.is_file() {
                ok &= std::fs::rename(&stage, &target).is_ok();
            } else {
                let _ = std::fs::remove_file(&stage);
            }
        }
        ok
    }
}

/// Request extension set by the layer when a tenant namespace is present: the prefix that scopes sweep ids (`t-<16 hex>-`).
/// Handlers that take a sweep id from the path apply it with [`TenantScope::scope`].
#[derive(Clone, Debug)]
pub struct TenantScope(pub String);

impl TenantScope {
    /// Scopes `id` (the caller's own sweep id) to this tenant.
    pub fn scope(&self, id: &str) -> String {
        format!("{}{id}", self.0)
    }
}

/// Telemetry sink for layered calls: `(topic, id, value_ms, done)`. Topic is `api.<first path segment>`, id the call's span id.
pub type TelemetrySink = fn(&str, &str, f64, bool);

/// Topic for a `/v1/nexus/<seg>/...` path: `api.<seg>`, reduced to `[a-z0-9_-]` (CWE-117).
pub fn telemetry_topic(path: &str) -> String {
    let seg: String = path
        .trim_start_matches("/v1/nexus/")
        .split('/')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
        .take(48)
        .collect();
    format!("api.{}", if seg.is_empty() { "root" } else { &seg })
}

impl LayerState {
    /// Builds the state; budget parameters come from the environment (defaults 600 tokens, 10 per second).
    pub fn from_env() -> Arc<Self> {
        let cap = std::env::var("NEXUS_XIV_BUDGET_CAP")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| (1.0..=1e6).contains(v))
            .unwrap_or(600.0);
        let refill = std::env::var("NEXUS_XIV_BUDGET_REFILL_PER_S")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| (0.0..=1e6).contains(v))
            .unwrap_or(10.0);
        let st = Self::new(cap, refill);
        st.audit_from_env();
        st.hooks_from_env();
        st.webhooks_from_env();
        st
    }

    /// Builds the state with explicit budget parameters.
    pub fn new(capacity: f64, refill_per_s: f64) -> Arc<Self> {
        let rng = SystemRandom::new();
        // SECURITY: per-process Ed25519 key from the OS CSPRNG (NIST SP 800-57); never persisted or logged.
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("system RNG available");
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("freshly generated key parses");
        Arc::new(Self {
            cache: Mutex::new(HashMap::new()),
            order: Mutex::new(VecDeque::new()),
            buckets: Mutex::new(HashMap::new()),
            spans: Mutex::new(VecDeque::new()),
            key,
            // SECURITY: namespace secret from the OS CSPRNG so tenants cannot compute each other's namespaces.
            ns_key: ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng)
                .expect("system RNG available"),
            capacity,
            refill_per_s,
            handler_runs: std::sync::atomic::AtomicU64::new(0),
            client_keys: std::env::var("NEXUS_XIV_CLIENT_KEYS")
                .map(|v| {
                    v.split(',')
                        .filter_map(|k| hex::decode(k.trim()).ok())
                        .filter(|k| k.len() == 32)
                        .take(16)
                        .collect()
                })
                .unwrap_or_default(),
            seen_client_sigs: Mutex::new(HashMap::new()),
            audit: Mutex::new(None),
            telemetry: Mutex::new(None),
            deltas: Mutex::new(DeltaMemory::default()),
            hooks: Mutex::new(HashMap::new()),
            hooks_always: Mutex::new(Vec::new()),
            scrub_always: std::sync::atomic::AtomicBool::new(
                std::env::var("NEXUS_XIV_SCRUB_ALWAYS").is_ok_and(|v| v == "1"),
            ),
            webhooks: Mutex::new(HashMap::new()),
            events: Arc::new(Mutex::new(VecDeque::new())),
            history: Mutex::new(History::default()),
            history_always: std::sync::atomic::AtomicBool::new(
                std::env::var("NEXUS_XIV_HISTORY").is_ok_and(|v| v == "1"),
            ),
            inflight: Mutex::new(Vec::new()),
            engine: crate::xiv_engine::EngineState::from_env(),
        })
    }

    /// Installs a policy hook under `name` (`[A-Za-z0-9._:-]{1,128}`, at most 16 hooks). Operator-only: never from a request.
    pub fn add_hook(&self, name: &str, wasm: &[u8]) -> Result<(), &'static str> {
        if !token_ok(name) {
            return Err("bad hook name");
        }
        let hook = PolicyHook::compile(wasm)?;
        let mut h = self.hooks.lock().unwrap();
        if h.len() >= MAX_HOOKS && !h.contains_key(name) {
            return Err("too many hooks");
        }
        h.insert(name.to_string(), Arc::new(hook));
        Ok(())
    }

    /// Makes installed hooks run on every layer-covered call (no request header needed). Unknown names are refused.
    pub fn set_hooks_always(&self, names: &[&str]) -> Result<(), &'static str> {
        let h = self.hooks.lock().unwrap();
        if names.iter().any(|n| !h.contains_key(*n)) {
            return Err("unknown hook");
        }
        *self.hooks_always.lock().unwrap() = names.iter().map(|n| n.to_string()).collect();
        Ok(())
    }

    /// `NEXUS_XIV_HOOKS=name=/path/a.wasm,...` and `NEXUS_XIV_HOOKS_ALWAYS=name,...`. A bad entry is skipped and logged by name only.
    pub fn hooks_from_env(&self) {
        if let Ok(list) = std::env::var("NEXUS_XIV_HOOKS") {
            for entry in list
                .split(',')
                .filter(|e| !e.trim().is_empty())
                .take(MAX_HOOKS)
            {
                let Some((name, path)) = entry.split_once('=') else {
                    continue;
                };
                let ok = std::fs::metadata(path.trim())
                    .map(|m| m.is_file() && m.len() as usize <= MAX_HOOK_MODULE_BYTES)
                    .unwrap_or(false);
                let res = if ok {
                    std::fs::read(path.trim())
                        .map_err(|_| "unreadable")
                        .and_then(|b| self.add_hook(name.trim(), &b))
                } else {
                    Err("missing or too large")
                };
                if let Err(e) = res {
                    eprintln!(
                        "xiv_layer: policy hook {:?} not installed: {e}",
                        name.trim()
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || "._:-".contains(*c))
                            .take(64)
                            .collect::<String>()
                    );
                }
            }
        }
        if let Ok(always) = std::env::var("NEXUS_XIV_HOOKS_ALWAYS") {
            let names: Vec<&str> = always
                .split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .collect();
            if self.set_hooks_always(&names).is_err() {
                eprintln!("xiv_layer: NEXUS_XIV_HOOKS_ALWAYS names a hook that is not installed; none set");
            }
        }
    }

    /// Registers webhook sink `name` -> `url` (operator only). Only `http`/`https` URLs without user info are accepted.
    ///
    /// Security: the caller of an API names a sink, never a URL, so requests cannot aim the server at internal hosts (CWE-918).
    pub fn add_webhook(&self, name: &str, url: &str) -> Result<(), &'static str> {
        if !token_ok(name) {
            return Err("bad webhook name");
        }
        let u = reqwest::Url::parse(url).map_err(|_| "bad webhook url")?;
        if !matches!(u.scheme(), "http" | "https")
            || !u.username().is_empty()
            || u.password().is_some()
            || u.host_str().is_none()
        {
            return Err("webhook url must be http(s) without credentials");
        }
        let mut w = self.webhooks.lock().unwrap();
        if w.len() >= MAX_WEBHOOKS && !w.contains_key(name) {
            return Err("too many webhooks");
        }
        w.insert(name.to_string(), u.to_string());
        Ok(())
    }

    /// `NEXUS_XIV_WEBHOOKS=name=url,...`; a bad entry is skipped (logged by name only, never the URL).
    pub fn webhooks_from_env(&self) {
        if let Ok(list) = std::env::var("NEXUS_XIV_WEBHOOKS") {
            for entry in list
                .split(',')
                .filter(|e| !e.trim().is_empty())
                .take(MAX_WEBHOOKS)
            {
                let Some((name, url)) = entry.split_once('=') else {
                    continue;
                };
                if let Err(e) = self.add_webhook(name.trim(), url.trim()) {
                    eprintln!(
                        "xiv_layer: webhook {:?} not registered: {e}",
                        name.trim()
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || "._:-".contains(*c))
                            .take(64)
                            .collect::<String>()
                    );
                }
            }
        }
    }

    /// Local sentinel events (newest last).
    pub fn events_json(&self) -> serde_json::Value {
        serde_json::json!({"events": self.events.lock().unwrap().iter().cloned().collect::<Vec<_>>()})
    }

    fn push_event(events: &Mutex<VecDeque<serde_json::Value>>, ev: serde_json::Value) {
        let mut e = events.lock().unwrap();
        if e.len() >= MAX_EVENTS {
            e.pop_front();
        }
        e.push_back(ev);
    }

    /// Records the event locally and delivers it to the sink in the background. Returns the event id.
    #[allow(clippy::too_many_arguments)]
    fn fire_event(
        &self,
        sink: &str,
        namespace: &str,
        method: &str,
        path: &str,
        status: u16,
        req_sha: &[u8; 32],
        resp: Option<&[u8]>,
    ) -> String {
        let id = format!("nxev_{}", rand_hex(12));
        let url = self.webhooks.lock().unwrap().get(sink).cloned();
        let finished = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let event = serde_json::json!({
            "event_id": id, "kind": "nexus.api.completed", "sink": sink, "method": method, "path": path, "status": status,
            "request_sha256": hex::encode(req_sha), "response_sha256": resp.map(|b| hex::encode(Sha256::digest(b))),
            "streamed": resp.is_none(), "namespace": namespace, "finished_unix_ms": finished as u64,
        });
        let body = event.to_string();
        // SECURITY: the event is signed with the server's receipt key so a sink can reject forged events (NIST AU-10).
        let sig = format!(
            "nxe1.{}",
            hex::encode(self.key.sign(body.as_bytes()).as_ref())
        );
        let key_hex = self.public_key_hex();
        let events = Arc::clone(&self.events);
        Self::push_event(
            &events,
            serde_json::json!({"event": event, "delivery": "pending", "attempts": 0}),
        );
        let id2 = id.clone();
        let Some(url) = url else { return id };
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return id;
        };
        rt.spawn(async move {
            // SECURITY: no redirects (a sink cannot bounce the server to another host, CWE-918), bounded timeout (CWE-400).
            // A sink on this computer is reached directly, never through a proxy (CWE-200).
            let Ok(sink) = reqwest::Url::parse(&url) else {
                return;
            };
            let Ok(client) = nexus_tls::local::client_for(&sink, |b| {
                b.redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(3))
            }) else {
                return;
            };
            let mut attempts = 0;
            let mut ok = false;
            while attempts < WEBHOOK_ATTEMPTS && !ok {
                attempts += 1;
                let r = client
                    .post(&url)
                    .header("content-type", "application/json")
                    .header("x-nexus-event-sig", &sig)
                    .header("x-nexus-event-key", &key_hex)
                    .header("x-nexus-event-id", &id2)
                    .body(body.clone())
                    .send()
                    .await;
                ok = matches!(r, Ok(ref resp) if resp.status().is_success());
                if !ok && attempts < WEBHOOK_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(100 << attempts)).await;
                }
            }
            let mut e = events.lock().unwrap();
            if let Some(entry) = e
                .iter_mut()
                .rev()
                .find(|v| v["event"]["event_id"] == id2.as_str())
            {
                entry["delivery"] =
                    serde_json::Value::from(if ok { "delivered" } else { "failed" });
                entry["attempts"] = serde_json::Value::from(attempts);
            }
        });
        id
    }

    /// Cancels background calls of `namespace` whose request id is `id`. Returns how many were signalled.
    pub fn cancel_request(&self, namespace: &str, id: &str) -> usize {
        let list = self.inflight.lock().unwrap();
        let mut n = 0;
        for f in list
            .iter()
            .filter(|f| f.namespace == namespace && f.request_id == id)
        {
            f.signal(2);
            n += 1;
        }
        n
    }

    /// Records every layer-covered answer for point-in-time reads (quality 12).
    pub fn set_history_always(&self, on: bool) {
        self.history_always
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Turns answer scrubbing on (or off) for every layer-covered call.
    pub fn set_scrub_always(&self, on: bool) {
        self.scrub_always
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Installs the telemetry sink (the host's dashboard bus). Without one, `x-nexus-telemetry: 1` is refused with 501.
    pub fn set_telemetry(&self, sink: Option<TelemetrySink>) {
        *self.telemetry.lock().unwrap() = sink;
    }

    fn publish_call(&self, path: &str, span_id: &str, started: Instant) {
        if let Some(sink) = *self.telemetry.lock().unwrap() {
            sink(
                &telemetry_topic(path),
                span_id,
                started.elapsed().as_secs_f64() * 1000.0,
                true,
            );
        }
    }

    /// Turns the audit chain on with a store and a MAC key (at least 16 bytes). Returns false for a short key.
    ///
    /// SECURITY: the key is kept in memory only; the chain MAC is HMAC-SHA256 (NIST SP 800-107, FIPS 198-1).
    pub fn set_audit(&self, store: Arc<nexus_store::NexusStore>, key: &[u8]) -> bool {
        if key.len() < 16 {
            return false;
        }
        *self.audit.lock().unwrap() =
            Some((store, ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key)));
        true
    }

    /// Reads `NEXUS_XIV_AUDIT_DB` (path) and `NEXUS_XIV_AUDIT_KEY` (hex, 16..64 bytes); both needed, else audit stays off.
    pub fn audit_from_env(&self) {
        let (Ok(db), Ok(k)) = (
            std::env::var("NEXUS_XIV_AUDIT_DB"),
            std::env::var("NEXUS_XIV_AUDIT_KEY"),
        ) else {
            return;
        };
        let Ok(key) = hex::decode(k.trim()) else {
            return;
        };
        if key.len() > 64 {
            return;
        }
        if let Ok(store) = nexus_store::NexusStore::open(db) {
            self.set_audit(Arc::new(store), &key);
        }
    }

    fn audit_ready(&self) -> bool {
        self.audit.lock().unwrap().is_some()
    }

    /// Appends one audited call; returns `(seq, mac)`.
    fn audit_append(
        &self,
        tenant: &str,
        method: &str,
        path: &str,
        status: u16,
        req_sha: &[u8; 32],
        resp: &[u8],
    ) -> Option<(i64, String)> {
        let g = self.audit.lock().unwrap();
        let (store, key) = g.as_ref()?;
        let e = nexus_store::audit_chain::AuditEntry {
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
            tenant: tenant.to_string(),
            method: method.to_string(),
            path: path.chars().take(512).collect(),
            status,
            req_sha: hex::encode(req_sha),
            resp_sha: hex::encode(Sha256::digest(resp)),
        };
        store
            .append_audit(&e, &|b| {
                let t = ring::hmac::sign(key, b);
                let mut o = [0u8; 32];
                o.copy_from_slice(t.as_ref());
                o
            })
            .ok()
    }

    /// Chain check for `GET /v1/nexus/layer/audit/verify`.
    pub fn audit_verify_json(&self) -> serde_json::Value {
        let g = self.audit.lock().unwrap();
        let Some((store, key)) = g.as_ref() else {
            return serde_json::json!({"enabled": false});
        };
        let mac = |b: &[u8]| {
            let t = ring::hmac::sign(key, b);
            let mut o = [0u8; 32];
            o.copy_from_slice(t.as_ref());
            o
        };
        match (store.verify_audit_chain(&mac), store.audit_head()) {
            (Ok(r), Ok((n, head))) => {
                serde_json::json!({"enabled": true, "ok": r.ok(), "rows": r.rows, "broken": r.broken, "head_rows": n, "head_mac": head})
            }
            _ => {
                serde_json::json!({"enabled": true, "ok": false, "error": "audit_store_unavailable"})
            }
        }
    }

    /// Hex of the receipt public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.public_key().as_ref())
    }

    /// How many times a handler ran through the layer (replays and dry runs do not count).
    pub fn handler_runs(&self) -> u64 {
        self.handler_runs.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Verifies `x-nexus-client-sig` over `nxc1\n{method}\n{path}\n{ts_ms}\n{sha256(body) hex}` with the key in
    /// `x-nexus-client-key`, which must be one of the trusted client keys. Rejects stale timestamps and replayed signatures.
    ///
    /// SECURITY: allow-listed keys only (deny by default, NIST AC-3); the signature covers method, path, time and body so a
    /// captured header cannot be reused for another request (CWE-294); ring's Ed25519 verification is constant time.
    fn verify_client_sig(
        &self,
        h: &HeaderMap,
        sig_hex: &str,
        method: &str,
        path: &str,
        req_sha: &[u8; 32],
    ) -> Result<(), (&'static str, &'static str)> {
        let bad = |c, m| Err((c, m));
        let Some(key_hex) = hdr(h, "x-nexus-client-key") else {
            return bad(
                "client_key_missing",
                "x-nexus-client-key is required with a signature",
            );
        };
        let (Ok(key), Ok(sig)) = (hex::decode(key_hex), hex::decode(sig_hex)) else {
            return bad("client_sig_invalid", "key and signature must be hex");
        };
        if key.len() != 32 || sig.len() != 64 {
            return bad(
                "client_sig_invalid",
                "key must be 32 and signature 64 bytes",
            );
        }
        if !self.client_keys.contains(&key) {
            return bad("client_key_untrusted", "the client key is not trusted");
        }
        let Some(ts) = hdr(h, "x-nexus-client-ts").and_then(|v| v.parse::<i64>().ok()) else {
            return bad(
                "client_ts_invalid",
                "x-nexus-client-ts must be unix milliseconds",
            );
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if (now - ts).abs() > CLIENT_SIG_WINDOW_MS {
            return bad(
                "client_sig_stale",
                "the signed timestamp is outside the freshness window",
            );
        }
        let msg = format!("nxc1\n{method}\n{path}\n{ts}\n{}", hex::encode(req_sha));
        if ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key)
            .verify(msg.as_bytes(), &sig)
            .is_err()
        {
            return bad("client_sig_invalid", "the signature does not verify");
        }
        let mut seen = self.seen_client_sigs.lock().unwrap();
        let fresh = Instant::now();
        seen.retain(|_, at| {
            fresh.duration_since(*at) < Duration::from_millis(2 * CLIENT_SIG_WINDOW_MS as u64)
        });
        if seen.len() >= 4096 {
            return bad("client_sig_busy", "too many signed requests in the window");
        }
        if seen.insert(sig_hex.to_string(), fresh).is_some() {
            return bad("client_sig_replayed", "this signature was already used");
        }
        Ok(())
    }

    fn take_tokens(&self, name: &str, cost: f64) -> Result<f64, f64> {
        let mut b = self.buckets.lock().unwrap();
        if !b.contains_key(name) && b.len() >= 4096 {
            // SECURITY: bucket names are caller input, so the table is capped (CWE-400).
            return Err(f64::MAX);
        }
        let now = Instant::now();
        let e = b.entry(name.to_string()).or_insert(Bucket {
            tokens: self.capacity,
            last: now,
        });
        e.tokens = (e.tokens + now.duration_since(e.last).as_secs_f64() * self.refill_per_s)
            .min(self.capacity);
        e.last = now;
        if e.tokens >= cost {
            e.tokens -= cost;
            Ok(e.tokens)
        } else if self.refill_per_s > 0.0 {
            Err((cost - e.tokens) / self.refill_per_s)
        } else {
            Err(f64::MAX)
        }
    }

    fn record(&self, s: Span) {
        let mut q = self.spans.lock().unwrap();
        if q.len() >= MAX_SPANS {
            q.pop_front();
        }
        q.push_back(s);
    }

    /// OTLP-shaped JSON of the recorded spans.
    pub fn spans_json(&self) -> serde_json::Value {
        let q = self.spans.lock().unwrap();
        let spans: Vec<_> = q
            .iter()
            .map(|s| {
                serde_json::json!({
                    "traceId": s.trace_id, "spanId": s.span_id, "parentSpanId": s.parent_span_id,
                    "name": format!("{} {}", s.method, s.path), "kind": 2,
                    "startTimeUnixNano": s.start_unix_nanos.to_string(),
                    "endTimeUnixNano": (s.start_unix_nanos + s.duration_nanos).to_string(),
                    "attributes": [
                        {"key": "http.request.method", "value": {"stringValue": s.method}},
                        {"key": "url.path", "value": {"stringValue": s.path}},
                        {"key": "http.response.status_code", "value": {"intValue": s.status.to_string()}},
                    ],
                })
            })
            .collect();
        serde_json::json!({"resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "nexus-runtime"}}]},
            "scopeSpans": [{"scope": {"name": "nexus.xiv_layer"}, "spans": spans}],
        }]})
    }

    /// Prometheus text exposition of request counts and total time per path and status.
    pub fn metrics_text(&self) -> String {
        let q = self.spans.lock().unwrap();
        let mut agg: std::collections::BTreeMap<(String, u16), (u64, u128)> = Default::default();
        for s in q.iter() {
            let e = agg.entry((s.path.clone(), s.status)).or_default();
            e.0 += 1;
            e.1 += s.duration_nanos;
        }
        let mut out = String::from("# HELP nexus_layer_requests_total Requests recorded while request tracing was on.\n# TYPE nexus_layer_requests_total counter\n");
        for ((p, st), (n, _)) in &agg {
            out.push_str(&format!(
                "nexus_layer_requests_total{{path=\"{}\",status=\"{}\"}} {}\n",
                p.replace(['\\', '"', '\n'], "_"),
                st,
                n
            ));
        }
        out.push_str("# HELP nexus_layer_duration_seconds_sum Total handler time.\n# TYPE nexus_layer_duration_seconds_sum counter\n");
        for ((p, st), (_, ns)) in &agg {
            out.push_str(&format!(
                "nexus_layer_duration_seconds_sum{{path=\"{}\",status=\"{}\"}} {:.9}\n",
                p.replace(['\\', '"', '\n'], "_"),
                st,
                *ns as f64 / 1e9
            ));
        }
        out
    }

    fn cache_put(&self, key: String, slot: Slot) {
        let mut c = self.cache.lock().unwrap();
        let mut o = self.order.lock().unwrap();
        if matches!(slot, Slot::Done(_)) {
            if !c.contains_key(&key) {
                o.push_back(key.clone());
            }
            while o.len() > MAX_CACHED_ANSWERS {
                if let Some(old) = o.pop_front() {
                    c.remove(&old);
                }
            }
        }
        c.insert(key, slot);
    }
}

fn token_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn hdr<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn refuse(status: StatusCode, code: &str, msg: &str) -> Response {
    let body = serde_json::json!({"error": {"code": code, "message": msg}}).to_string();
    let mut r = (status, body).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

fn set(resp: &mut Response, name: &'static str, v: &str) {
    if let Ok(v) = HeaderValue::from_str(v) {
        resp.headers_mut().insert(HeaderName::from_static(name), v);
    }
}

pub(crate) fn rand_hex(n: usize) -> String {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; n];
    // SECURITY: ids from the OS CSPRNG so they cannot be predicted by other tenants.
    SystemRandom::new()
        .fill(&mut b)
        .expect("system RNG available");
    hex::encode(b)
}

/// Parses a W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`); returns (trace id, parent span id).
fn parse_traceparent(v: &str) -> Option<(String, String)> {
    let p: Vec<&str> = v.split('-').collect();
    let hexn = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    if p.len() == 4
        && p[0] == "00"
        && hexn(p[1], 32)
        && hexn(p[2], 16)
        && hexn(p[3], 2)
        && p[1] != "0".repeat(32)
        && p[2] != "0".repeat(16)
    {
        Some((p[1].to_string(), p[2].to_string()))
    } else {
        None
    }
}

/// `true` for a dry-run request: `?dry_run=true` or `x-nexus-dry-run: 1` on a POST, or on a GET of the `/v1/nexus/` control
/// plane (2026-12-12 lead thread, column 7 on GET grid routes: the caller learns that the call is authenticated, routed and
/// within its budget without the handler doing any work, e.g. before an expensive heatmap or atlas read).
///
/// Security: a dry run never runs the handler, so it cannot change state (NIST CM-3 test-before-change); it is answered only
/// after the management guard, so it reveals nothing an unauthenticated caller could not already learn (CWE-306).
fn is_dry_run(req: &Request) -> bool {
    let method_ok = req.method() == Method::POST
        || (req.method() == Method::GET
            && req.uri().path().starts_with("/v1/nexus/")
            && !req.uri().path().starts_with("/v1/nexus/layer/"));
    method_ok
        && (hdr(req.headers(), "x-nexus-dry-run") == Some("1")
            || req
                .uri()
                .query()
                .is_some_and(|q| q.split('&').any(|kv| kv == "dry_run=true")))
}

fn wants_layer(req: &Request, always: bool) -> bool {
    let h = req.headers();
    if always
        || crate::xiv_engine::wants(h)
        || h.contains_key("x-nexus-hook")
        || h.contains_key("x-nexus-scrub")
        || h.contains_key("x-nexus-webhook")
        || h.contains_key("x-nexus-history")
        || h.contains_key("x-nexus-as-of")
        || req
            .uri()
            .query()
            .is_some_and(|q| q.split('&').any(|kv| kv.starts_with("as_of_utc=")))
    {
        return true;
    }
    h.contains_key("idempotency-key")
        || h.contains_key("x-nexus-budget")
        || h.contains_key("x-nexus-tenant")
        || h.contains_key("x-nexus-receipt-request")
        || h.contains_key("traceparent")
        || h.contains_key("x-nexus-trace")
        || h.contains_key("x-nexus-error-envelope")
        || h.contains_key("x-nexus-client-sig")
        || h.contains_key("x-nexus-audit")
        || h.contains_key("x-nexus-verify")
        || h.contains_key("x-nexus-telemetry")
        || h.contains_key("x-nexus-bin")
        || h.contains_key("x-nexus-delta")
        || h.contains_key("x-nexus-delta-base")
        || is_dry_run(req)
}

/// The middleware. Runs after the management guard (inner), before the handler.
///
/// Security: untouched pass-through when no opt-in is present; every opt-in input is validated before use.
pub async fn layer_middleware(
    State(st): State<Arc<LayerState>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    // Profile rows 1809..1816 (SLA block): the header form of the contract wraps everything below, so its deadline and
    // byte bound also cover the layer's own work (receipts, hooks, history) and streamed answers.
    if path.starts_with("/v1/nexus/")
        && !path.starts_with("/v1/nexus/layer/")
        && request.headers().contains_key(SLA_HEADER)
    {
        return sla_header_run(st, request, next).await;
    }
    layer_dispatch(st, request, next).await
}

/// Epistemic propagation (profile rows 1857..1864), then priority classes and the rest of the layer.
async fn layer_dispatch(st: Arc<LayerState>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if path.starts_with("/v1/nexus/")
        && !path.starts_with("/v1/nexus/layer/")
        && request.headers().contains_key(EPISTEMIC_HEADER)
    {
        return epistemic_run(st, request, next).await;
    }
    layer_priority(st, request, next).await
}

/// Largest request body a background `GET` may carry (it has no meaning; it is only received before the call runs).
const MAX_BACKGROUND_GET_BODY: usize = 64 * 1024;

/// Removes a background call from the table however it ends (answer, preemption, stream end or the client going
/// away), so the table never leaks.
struct Unregister(Arc<LayerState>, Arc<InFlight>);

impl Drop for Unregister {
    fn drop(&mut self) {
        if let Ok(mut l) = self.0.inflight.lock() {
            l.retain(|f| !Arc::ptr_eq(f, &self.1));
        }
    }
}

/// Keeps a streamed background answer cancellable after its headers are sent (quality 25): the stream ends at once
/// when the call is preempted or cancelled, with one final `cancelled` frame (SSE, NDJSON) or an aborted body (any
/// other media type, where an extra frame would corrupt the framing). The call stays registered while it streams.
///
/// Security: a tenant can only signal calls of its own namespace (the same rule as before the headers); a cancelled
/// stream never carries a signed receipt, so it cannot be mistaken for a complete answer (NIST SI-7).
fn cancellable_body(resp: Response, guard: Unregister) -> Response {
    use axum::body::HttpBody;
    use futures_util::StreamExt;
    // A complete (sized) answer has nothing left to cancel.
    if resp.body().size_hint().exact().is_some() {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let ct = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    parts.headers.remove(header::CONTENT_LENGTH);
    let state = (Some(body.into_data_stream()), guard, ct);
    let stream = futures_util::stream::unfold(state, |(data, guard, ct)| async move {
        let mut data = data?;
        let flight = Arc::clone(&guard.1);
        let next = tokio::select! {
            biased;
            _ = flight.notify.notified() => None,
            c = data.next() => Some(c),
        };
        match next {
            Some(c) => c.map(|c| (c, (Some(data), guard, ct))),
            None => {
                // Dropping `data` here stops the producer: its next send fails.
                drop(data);
                let reason = if flight.reason.load(std::sync::atomic::Ordering::SeqCst) == 2 {
                    "cancelled"
                } else {
                    "preempted"
                };
                let lat = flight
                    .signalled_at
                    .lock()
                    .unwrap()
                    .map_or(0, |t| t.elapsed().as_micros());
                let doc = format!(r#"{{"reason":"{reason}","cancel_latency_us":{lat}}}"#);
                let last = if ct.starts_with("text/event-stream") {
                    Ok(axum::body::Bytes::from(format!(
                        "event: cancelled\ndata: {doc}\n\n"
                    )))
                } else if ct.starts_with("application/x-ndjson") {
                    Ok(axum::body::Bytes::from(format!("{doc}\n")))
                } else {
                    Err(axum::Error::new(std::io::Error::other(reason)))
                };
                Some((last, (None, guard, ct)))
            }
        }
    });
    Response::from_parts(parts, Body::from_stream(stream))
}

/// Priority classes (quality 25) and then the rest of the layer.
async fn layer_priority(st: Arc<LayerState>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    if !path.starts_with("/v1/nexus/")
        || path.starts_with("/v1/nexus/layer/")
        || !request.headers().contains_key("x-nexus-priority")
    {
        return layer_inner(st, request, next).await;
    }
    // --- quality 25: priority classes, preemption and cancellation ---
    let rid = match hdr(request.headers(), "x-nexus-request-id") {
        None => rand_hex(8),
        Some(v) if token_ok(v) => v.to_string(),
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "request_id_invalid",
                "x-nexus-request-id must be 1..128 chars of [A-Za-z0-9._:-]",
            )
        }
    };
    let namespace = tenant_namespace(&st, request.headers());
    match hdr(request.headers(), "x-nexus-priority") {
        Some("interactive") => {
            // SECURITY: an interactive call preempts background work of its own namespace only, so one tenant cannot stall another (NIST AC-4, SC-6).
            let n = {
                let list = st.inflight.lock().unwrap();
                let mut n = 0;
                for f in list.iter().filter(|f| f.namespace == namespace) {
                    f.signal(1);
                    n += 1;
                }
                n
            };
            if n > 0 {
                // Let the preempted tasks finish first: a woken task can sit in this worker's LIFO slot (not stealable) and would
                // otherwise wait until this interactive handler yields, e.g. behind a CPU-heavy scan.
                tokio::task::yield_now().await;
            }
            let mut r = layer_inner(st, request, next).await;
            set(&mut r, "x-nexus-preempted", &n.to_string());
            r
        }
        Some("background") => {
            let flight = Arc::new(InFlight {
                namespace,
                request_id: rid.clone(),
                notify: tokio::sync::Notify::new(),
                reason: std::sync::atomic::AtomicU8::new(0),
                signalled_at: Mutex::new(None),
            });
            {
                let mut list = st.inflight.lock().unwrap();
                if list.len() >= MAX_BACKGROUND_INFLIGHT {
                    return refuse(
                        StatusCode::TOO_MANY_REQUESTS,
                        "background_full",
                        "too many background calls in flight",
                    );
                }
                list.push(Arc::clone(&flight));
            }
            let unregister = Unregister(Arc::clone(&st), Arc::clone(&flight));
            let st2 = Arc::clone(&st);
            let out = tokio::select! {
                biased;
                _ = flight.notify.notified() => None,
                r = async {
                    // A `GET` handler never reads its body, so the call would run before the request has arrived. It
                    // is received first, inside the cancellable future, so a call that is still arriving can be
                    // cancelled like a `POST` (CWE-400: bounded).
                    if request.method() != Method::GET {
                        return layer_inner(st2, request, next).await;
                    }
                    let (parts, body) = request.into_parts();
                    match to_bytes(body, MAX_BACKGROUND_GET_BODY).await {
                        Ok(b) => layer_inner(st2, Request::from_parts(parts, Body::from(b)), next).await,
                        Err(_) => refuse(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "body_too_large",
                            "a background GET carries at most 64 KiB",
                        ),
                    }
                } => Some(r),
            };
            let mut r = match out {
                Some(r) => cancellable_body(r, unregister),
                None => {
                    // The layer + handler future was dropped here: async work stops at its next await point.
                    let lat = flight
                        .signalled_at
                        .lock()
                        .unwrap()
                        .map_or(0, |t| t.elapsed().as_micros());
                    let mut r = if flight.reason.load(std::sync::atomic::Ordering::SeqCst) == 2 {
                        refuse(
                            StatusCode::CONFLICT,
                            "cancelled",
                            "the call was cancelled by request id",
                        )
                    } else {
                        let mut r = refuse(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "preempted",
                            "an interactive call preempted this background call; retry later",
                        );
                        set(&mut r, "retry-after", "1");
                        r
                    };
                    set(&mut r, "x-nexus-cancel-latency-us", &lat.to_string());
                    r
                }
            };
            set(&mut r, "x-nexus-request-id", &rid);
            r
        }
        _ => refuse(
            StatusCode::BAD_REQUEST,
            "priority_invalid",
            "x-nexus-priority must be background or interactive",
        ),
    }
}

/// Tenant namespace id for a request (same derivation as the layer's column 9); empty without `x-nexus-tenant`.
fn tenant_namespace(st: &LayerState, h: &HeaderMap) -> String {
    match hdr(h, "x-nexus-tenant") {
        Some(t) if token_ok(t) => {
            let w = hdr(h, "x-nexus-workspace")
                .filter(|w| token_ok(w))
                .unwrap_or("");
            hex::encode(
                &ring::hmac::sign(&st.ns_key, format!("{t}\0{w}").as_bytes()).as_ref()[..16],
            )
        }
        _ => String::new(),
    }
}

async fn layer_inner(st: Arc<LayerState>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    // The layer's own read routes are served by their handlers.
    if !path.starts_with("/v1/nexus/")
        || path.starts_with("/v1/nexus/layer/")
        || !wants_layer(
            &request,
            !st.hooks_always.lock().unwrap().is_empty()
                || st.scrub_always.load(std::sync::atomic::Ordering::SeqCst)
                || st.history_always.load(std::sync::atomic::Ordering::SeqCst)
                || st.engine.always(),
        )
    {
        return next.run(request).await;
    }
    let started = Instant::now();
    let start_unix_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let method = request.method().as_str().to_string();
    let dry = is_dry_run(&request);

    // --- validate every opt-in header up front (fail closed, CWE-20) ---
    let idem = match hdr(request.headers(), "idempotency-key") {
        None => None,
        Some(k) if token_ok(k) => Some(k.to_string()),
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "idempotency_key_invalid",
                "idempotency-key must be 1..128 chars of [A-Za-z0-9._:-]",
            )
        }
    };
    let budget = match hdr(request.headers(), "x-nexus-budget") {
        None => None,
        Some(k) if token_ok(k) => {
            let cost = match hdr(request.headers(), "x-nexus-cost") {
                None => 1.0,
                Some(c) => match c.parse::<u32>() {
                    Ok(n) if (1..=1000).contains(&n) => n as f64,
                    _ => {
                        return refuse(
                            StatusCode::BAD_REQUEST,
                            "budget_cost_invalid",
                            "x-nexus-cost must be an integer 1..1000",
                        )
                    }
                },
            };
            Some((k.to_string(), cost))
        }
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "budget_name_invalid",
                "x-nexus-budget must be 1..128 chars of [A-Za-z0-9._:-]",
            )
        }
    };
    let want_receipt = hdr(request.headers(), "x-nexus-receipt-request") == Some("1");
    let want_envelope = hdr(request.headers(), "x-nexus-error-envelope") == Some("1");
    // Profile rows 1793..1800: `x-nexus-verify: 1` runs the deterministic pre-execution verifier gate before any handler work.
    let want_verify = match hdr(request.headers(), "x-nexus-verify") {
        None => false,
        Some("1") => true,
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "verify_header_invalid",
                "x-nexus-verify must be 1",
            )
        }
    };
    // Profile rows 1785..1792: `x-nexus-bin: 1` answers as a 64-byte aligned binary frame (descriptor + body + padding).
    let want_bin = match hdr(request.headers(), "x-nexus-bin") {
        None => false,
        Some("1") => true,
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "bin_header_invalid",
                "x-nexus-bin must be 1",
            )
        }
    };
    // Profile rows 1825..1832: `x-nexus-telemetry: 1` publishes one structured event per call to the host's live dashboard bus.
    let want_tel = match hdr(request.headers(), "x-nexus-telemetry") {
        None => false,
        Some("1") if st.telemetry.lock().unwrap().is_some() => true,
        Some("1") => {
            return refuse(
                StatusCode::NOT_IMPLEMENTED,
                "telemetry_not_configured",
                "no telemetry bus is installed on this server",
            )
        }
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "telemetry_header_invalid",
                "x-nexus-telemetry must be 1",
            )
        }
    };
    // Quality 24: `x-nexus-audit: 1` records this call in the NexusStore hash chain; fail closed if audit is not configured.
    let want_audit = match hdr(request.headers(), "x-nexus-audit") {
        None => false,
        Some("1") if st.audit_ready() => true,
        Some("1") => {
            return refuse(
                StatusCode::NOT_IMPLEMENTED,
                "audit_not_configured",
                "the audit chain is not enabled on this server",
            )
        }
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "audit_header_invalid",
                "x-nexus-audit must be 1",
            )
        }
    };
    // Quality 20: `x-nexus-delta: 1` turns on the Merkle ETag; `x-nexus-delta-base` must be a 64-char lower-case hex root.
    let want_delta = match hdr(request.headers(), "x-nexus-delta") {
        None => false,
        Some("1") => true,
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "delta_header_invalid",
                "x-nexus-delta must be 1",
            )
        }
    };
    let delta_base: Option<[u8; 32]> = match hdr(request.headers(), "x-nexus-delta-base") {
        None => None,
        Some(v)
            if want_delta
                && v.len() == 64
                && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            let mut a = [0u8; 32];
            match hex::decode_to_slice(v, &mut a) {
                Ok(()) => Some(a),
                Err(_) => {
                    return refuse(
                        StatusCode::BAD_REQUEST,
                        "delta_base_invalid",
                        "x-nexus-delta-base must be 64 lower-case hex chars",
                    )
                }
            }
        }
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "delta_base_invalid",
                "x-nexus-delta-base needs x-nexus-delta: 1 and 64 lower-case hex chars",
            )
        }
    };
    // Quality 22: resolve requested + always-on hooks up front; an unknown name is refused (fail closed).
    let mut hook_names: Vec<String> = st.hooks_always.lock().unwrap().clone();
    if let Some(v) = hdr(request.headers(), "x-nexus-hook") {
        for n in v.split(',').map(str::trim) {
            if !token_ok(n) || hook_names.len() >= MAX_HOOKS {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "hook_header_invalid",
                    "x-nexus-hook must list 1..16 hook names of [A-Za-z0-9._:-]",
                );
            }
            if !hook_names.iter().any(|x| x == n) {
                hook_names.push(n.to_string());
            }
        }
    }
    let hooks: Vec<(String, Arc<PolicyHook>)> = {
        let reg = st.hooks.lock().unwrap();
        let mut out = Vec::new();
        for n in &hook_names {
            match reg.get(n) {
                Some(h) => out.push((n.clone(), Arc::clone(h))),
                None => {
                    return refuse(
                        StatusCode::BAD_REQUEST,
                        "hook_unknown",
                        "a requested policy hook is not installed",
                    )
                }
            }
        }
        out
    };
    let mut hook_micros: u128 = 0;
    // Quality 21: a named, operator-registered webhook sink; unknown or malformed names are refused before the handler.
    let webhook: Option<String> = match hdr(request.headers(), "x-nexus-webhook") {
        None => None,
        Some(n) if token_ok(n) && st.webhooks.lock().unwrap().contains_key(n) => {
            Some(n.to_string())
        }
        Some(n) if token_ok(n) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "webhook_unknown",
                "no webhook sink with this name is registered",
            )
        }
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "webhook_header_invalid",
                "x-nexus-webhook must be 1..128 chars of [A-Za-z0-9._:-]",
            )
        }
    };
    // Quality 12: record (`x-nexus-history: 1` / operator always) and point-in-time read (`as_of_utc` / `x-nexus-as-of`).
    let want_history = match hdr(request.headers(), "x-nexus-history") {
        None => st.history_always.load(std::sync::atomic::Ordering::SeqCst),
        Some("1") => true,
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "history_header_invalid",
                "x-nexus-history must be 1",
            )
        }
    };
    let as_of_raw: Option<String> = request
        .uri()
        .query()
        .and_then(|q| {
            q.split('&').find_map(|kv| {
                kv.strip_prefix("as_of_utc=")
                    .map(|v| v.replace("%3A", ":").replace("%3a", ":"))
            })
        })
        .or_else(|| hdr(request.headers(), "x-nexus-as-of").map(str::to_string));
    let as_of: Option<u64> =
        match as_of_raw {
            None => None,
            Some(v) => match parse_as_of(&v) {
                Some(t) => Some(t),
                None => return refuse(
                    StatusCode::BAD_REQUEST,
                    "as_of_invalid",
                    "as_of_utc must be unix milliseconds or RFC 3339 UTC like 2026-12-12T10:00:00Z",
                ),
            },
        };
    // Quality 10: answer scrubbing (opt-in per request, or always-on by the operator).
    let want_scrub = match hdr(request.headers(), "x-nexus-scrub") {
        None => st.scrub_always.load(std::sync::atomic::Ordering::SeqCst),
        Some("1") => true,
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "scrub_header_invalid",
                "x-nexus-scrub must be 1",
            )
        }
    };
    let if_none_match: Option<String> = hdr(request.headers(), "if-none-match").map(|v| {
        v.trim()
            .trim_start_matches("W/")
            .trim_matches('"')
            .to_string()
    });
    let trace = match hdr(request.headers(), "traceparent") {
        Some(v) => {
            match parse_traceparent(v) {
                Some((t, p)) => Some((t, Some(p))),
                None => return refuse(
                    StatusCode::BAD_REQUEST,
                    "traceparent_invalid",
                    "traceparent must be 00-<32 hex>-<16 hex>-<2 hex> (lower case, non-zero ids)",
                ),
            }
        }
        None if hdr(request.headers(), "x-nexus-trace") == Some("1") => Some((rand_hex(16), None)),
        None => None,
    };
    let span_id = rand_hex(8);
    // Tenant namespace (column 9): HMAC(tenant 0x00 workspace) so keys and budgets cannot collide across tenants.
    let namespace = match hdr(request.headers(), "x-nexus-tenant") {
        None => String::new(),
        Some(t) if token_ok(t) => {
            let w = hdr(request.headers(), "x-nexus-workspace").unwrap_or("");
            if !w.is_empty() && !token_ok(w) {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "workspace_invalid",
                    "x-nexus-workspace must be 1..128 chars of [A-Za-z0-9._:-]",
                );
            }
            let tag = ring::hmac::sign(&st.ns_key, format!("{t}\0{w}").as_bytes());
            hex::encode(&tag.as_ref()[..16])
        }
        Some(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "tenant_invalid",
                "x-nexus-tenant must be 1..128 chars of [A-Za-z0-9._:-]",
            )
        }
    };

    // --- qualities 6/8/14/16/17/19 (xiv_engine.rs): validate, then proprioception admission before any work ---
    let eopts = match st.engine.parse(request.headers(), &method) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let (_bp_guard, call_ctx, bp_note) = match st.engine.admit(&eopts, &method) {
        Ok(v) => v,
        Err(r) => return r,
    };

    // --- budget (before any work) ---
    let mut remaining: Option<f64> = None;
    if let Some((name, cost)) = &budget {
        match st.take_tokens(&format!("{namespace}:{name}"), *cost) {
            Ok(left) => remaining = Some(left),
            Err(wait) => {
                let mut r = refuse(
                    StatusCode::TOO_MANY_REQUESTS,
                    "budget_exhausted",
                    "the named budget has no tokens left",
                );
                let secs = if wait.is_finite() && wait < 86_400.0 {
                    wait.ceil().max(1.0) as u64
                } else {
                    86_400
                };
                set(&mut r, "retry-after", &secs.to_string());
                set(&mut r, "x-nexus-budget-remaining", "0");
                return r;
            }
        }
    }

    // --- buffer the request (bounded) ---
    let (mut parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_LAYER_BUFFER_BYTES).await else {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "layer_body_too_large",
            "request body exceeds 16 MiB",
        );
    };
    // Quality 6: the request body may arrive as a NEXUS-Wire artifact instead of over the socket.
    let bytes = match &eopts.wire_in {
        Some(name) => match st.engine.wire_in(name, bytes.len()) {
            Ok(b) => axum::body::Bytes::from(b),
            Err(r) => return r,
        },
        None => bytes,
    };
    let req_sha: [u8; 32] = Sha256::digest(&bytes).into();

    // --- mutual Ed25519 client authentication (quality 2): opt-in per request, fail closed once presented ---
    if let Some(sig_hex) = hdr(&parts.headers, "x-nexus-client-sig") {
        if let Err((code, msg)) =
            st.verify_client_sig(&parts.headers, sig_hex, &method, &path, &req_sha)
        {
            return refuse(StatusCode::UNAUTHORIZED, code, msg);
        }
    }

    // Verifier gate: fail closed with 4xx before the handler (or a dry run, or a replay) can touch any state.
    if want_verify {
        if let Err((code, msg)) = verify_request(&method, &bytes) {
            return refuse(StatusCode::UNPROCESSABLE_ENTITY, code, msg);
        }
    }

    // --- policy pre-hooks (quality 22): any deny stops the call before the handler ---
    for (name, hook) in &hooks {
        let t = Instant::now();
        let v = hook.run(None, &hook_input(&method, &path, &bytes));
        hook_micros += t.elapsed().as_micros();
        if v != Ok(0) {
            let mut r = refuse(
                StatusCode::FORBIDDEN,
                "hook_denied",
                "a policy hook refused this request",
            );
            set(&mut r, "x-nexus-hook-denied", name);
            set(
                &mut r,
                "x-nexus-hook-verdict",
                &match v {
                    Ok(c) => c.to_string(),
                    Err(e) => e.replace(' ', "_"),
                },
            );
            set(&mut r, "x-nexus-hook-micros", &hook_micros.to_string());
            return r;
        }
    }

    // Profile row 1834: with a tenant namespace, sweep ids are scoped to `(tenant, workspace)`: the layer maps the caller's id to
    // `t-<16 hex of the namespace>-<id>` in the path and in a start/step body, so two tenants can both use `s1` and neither can see,
    // pause, steer, export or stream the other's sweep (an unknown id answers 404 as usual: no existence oracle, CWE-639).
    let sweep_prefix = (!namespace.is_empty()
        && (path.starts_with("/v1/nexus/sweeps/") || path == "/v1/nexus/slices/resize-inflight"))
        .then(|| format!("t-{}-", &namespace[..16]));
    let mut bytes = bytes;
    if let Some(pre) = &sweep_prefix {
        // Body ids (start, step, resize-inflight) are rewritten here; path ids are scoped by the handlers from the `TenantScope`
        // extension (the route and its path parameters are fixed before this middleware runs).
        if let Ok(serde_json::Value::Object(mut o)) =
            serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            if let Some(serde_json::Value::String(id)) = o.get("sweep_id").cloned() {
                if pre.len() + id.len() > 128 {
                    return refuse(
                        StatusCode::BAD_REQUEST,
                        "tenant_sweep_id_too_long",
                        "with a tenant, sweep_id may be at most 109 characters",
                    );
                }
                o.insert(
                    "sweep_id".into(),
                    serde_json::Value::String(format!("{pre}{id}")),
                );
                bytes = serde_json::to_vec(&serde_json::Value::Object(o))
                    .unwrap_or_default()
                    .into();
                parts.headers.remove(header::CONTENT_LENGTH);
            }
        }
        parts.extensions.insert(TenantScope(pre.clone()));
    } else if !namespace.is_empty()
        && (path == "/v1/nexus/convert/stream"
            || (path.starts_with("/v1/nexus/convert/") && path.ends_with("/scorecard"))
            || path == "/v1/nexus/harvest/teacher"
            || path == "/v1/nexus/chimera/graft")
    {
        // Profile row 1837: the convert / harvest / chimera group works in the tenant's private model folder, ledger and
        // growth plane, and convert job ids are registered under the tenant prefix (crate::xiv_tenant_models).
        parts
            .extensions
            .insert(TenantScope(format!("t-{}-", &namespace[..16])));
    }

    let finish = |mut resp: Response, status: u16, resp_bytes: &[u8]| -> Response {
        if want_verify {
            set(&mut resp, "x-nexus-verified", "1");
        }
        if want_tel {
            st.publish_call(&path, &span_id, started);
            set(&mut resp, "x-nexus-telemetry-id", &span_id);
            set(
                &mut resp,
                "x-nexus-telemetry-topic",
                &telemetry_topic(&path),
            );
        }
        if want_bin {
            resp = bin_frame(resp, status, resp_bytes);
        }
        if let Some(sink) = &webhook {
            let id = st.fire_event(
                sink,
                &namespace,
                &method,
                &path,
                status,
                &req_sha,
                Some(resp_bytes),
            );
            set(&mut resp, "x-nexus-event-id", &id);
        }
        if !namespace.is_empty() {
            set(&mut resp, "x-nexus-namespace", &namespace);
        }
        if let Some(left) = remaining {
            set(
                &mut resp,
                "x-nexus-budget-remaining",
                &format!("{}", left.floor() as i64),
            );
        }
        if let Some((tid, parent)) = &trace {
            set(&mut resp, "traceparent", &format!("00-{tid}-{span_id}-01"));
            st.record(Span {
                trace_id: tid.clone(),
                span_id: span_id.clone(),
                parent_span_id: parent.clone(),
                method: method.clone(),
                path: path.clone(),
                status,
                start_unix_nanos,
                duration_nanos: started.elapsed().as_nanos(),
            });
        }
        if want_audit {
            if let Some((seq, mac)) =
                st.audit_append(&namespace, &method, &path, status, &req_sha, resp_bytes)
            {
                set(&mut resp, "x-nexus-audit-seq", &seq.to_string());
                set(&mut resp, "x-nexus-audit-mac", &mac);
            }
        }
        if want_receipt {
            let resp_sha: [u8; 32] = Sha256::digest(resp_bytes).into();
            let msg = receipt_message(&method, &path, status, &req_sha, &resp_sha);
            let sig = st.key.sign(msg.as_bytes());
            set(
                &mut resp,
                "x-nexus-receipt",
                &format!("nxr1.{}", hex::encode(sig.as_ref())),
            );
            set(&mut resp, "x-nexus-receipt-key", &st.public_key_hex());
        }
        resp
    };

    // --- point-in-time read (quality 12): served from the answer history, never reaches the handler ---
    let history_key = hex::encode(Sha256::digest(
        format!("{namespace}\n{method}\n{path}\n{}", hex::encode(req_sha)).as_bytes(),
    ));
    if let Some(t) = as_of {
        let found = st.history.lock().unwrap().as_of(&history_key, t);
        return match found {
            Some(v) => {
                let mut r = (v.status, v.body.clone()).into_response();
                if let Some(ct) = v.content_type {
                    r.headers_mut().insert(header::CONTENT_TYPE, ct);
                }
                set(&mut r, "x-nexus-history", "hit");
                set(&mut r, "x-nexus-as-of-tx", &v.tx_ms.to_string());
                finish(r, v.status.as_u16(), &v.body)
            }
            None => refuse(
                StatusCode::NOT_FOUND,
                "no_history_at_as_of",
                "no recorded answer for this request at or before as_of_utc",
            ),
        };
    }

    // --- dry run: never reaches the handler ---
    if dry {
        if !bytes.is_empty() && serde_json::from_slice::<serde_json::Value>(&bytes).is_err() {
            return refuse(
                StatusCode::BAD_REQUEST,
                "dry_run_body_invalid",
                "the request body is not valid JSON",
            );
        }
        let preview = serde_json::json!({
            "dry_run": true, "executed": false, "method": method, "path": path,
            "request_bytes": bytes.len(), "request_sha256": hex::encode(req_sha),
        })
        .to_string();
        let mut r = (StatusCode::OK, preview.clone()).into_response();
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        set(&mut r, "x-nexus-dry-run", "executed=false");
        return finish(r, 200, preview.as_bytes());
    }

    // --- idempotent replay ---
    let cache_key = idem.as_ref().map(|k| {
        hex::encode(Sha256::digest(
            format!(
                "{namespace}\n{method}\n{path}\n{k}\n{}\n{want_scrub}",
                hook_names.join(",")
            )
            .as_bytes(),
        ))
    });
    if let Some(ck) = &cache_key {
        let mut c = st.cache.lock().unwrap();
        match c.get(ck) {
            Some(Slot::InFlight) => {
                return refuse(
                    StatusCode::CONFLICT,
                    "idempotency_in_flight",
                    "a request with this idempotency key is still running",
                )
            }
            Some(Slot::Done(d)) if d.at.elapsed() <= IDEMPOTENCY_TTL => {
                if d.req_sha != req_sha || d.method != method || d.path != path {
                    return refuse(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "idempotency_key_reuse",
                        "this idempotency key was used with a different request",
                    );
                }
                let (status, ct, body) = (d.status, d.content_type.clone(), d.body.clone());
                drop(c);
                let mut r = (status, body.clone()).into_response();
                if let Some(ct) = ct {
                    r.headers_mut().insert(header::CONTENT_TYPE, ct);
                }
                set(&mut r, "x-nexus-idempotent-replay", "true");
                return finish(r, status.as_u16(), &body);
            }
            _ => {}
        }
        c.insert(ck.clone(), Slot::InFlight);
    }

    // --- run the handler ---
    // Qualities 8/19: open the savepoint (state captured, other savepoint calls wait) right before the handler.
    let savepoint = match st.engine.begin(&eopts, &method, &path).await {
        Ok(sp) => sp,
        Err(r) => {
            if let Some(ck) = &cache_key {
                st.cache.lock().unwrap().remove(ck);
            }
            return r;
        }
    };
    st.handler_runs
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let artifacts = CallArtifacts::default();
    if savepoint.is_some() {
        parts.extensions.insert(artifacts.clone());
    }
    // Qualities 14/16/17: the handler runs inside the per-call scope (attribution collector, seed, width factor).
    let (resp, attribution) = crate::xiv_engine::scoped(
        call_ctx,
        next.run(Request::from_parts(parts, Body::from(bytes))),
    )
    .await;
    let (mut rparts, rbody) = resp.into_parts();
    if let Some(n) = &bp_note {
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-proprioception"),
            HeaderValue::from_str(n).unwrap_or(HeaderValue::from_static("set")),
        );
    }
    if let Some(a) = &attribution {
        crate::xiv_engine::attribution_headers(&mut rparts.headers, a);
    }
    let streaming = rparts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.starts_with("text/event-stream") || v.starts_with("application/octet-stream")
        });
    // Store-and-forward for SSE answers (grid endpoints 11 heatmap, 36 convert/stream): when the caller asked for a quality that
    // needs the whole answer (idempotent replay, scrub, Merkle etag, history, post-hook, webhook with the answer hash), the stream
    // is collected (bounded in bytes AND time) and then goes through the normal buffered path. Plain streaming calls are unchanged.
    let sse_answer = rparts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    // The canary gate (quality 19), the NEXUS-Wire artifact (quality 6) and the deterministic lock (quality 17) are also
    // properties of the whole answer. SECURITY: a canary call is held back until the gate has decided, so a regressing
    // candidate never reaches the client as a partial stream (CWE-20; NIST SI-10).
    let buffer_stream = streaming
        && (eopts.canary
            || eopts.wire_out
            || eopts.deterministic.is_some()
            || (sse_answer
                && (cache_key.is_some()
                    || want_scrub
                    || want_delta
                    || want_history
                    || webhook.is_some()
                    || hooks.iter().any(|(_, h)| h.has_post))));
    let streaming = streaming && !buffer_stream;
    if streaming {
        // Qualities 8/19 on a stream: the outcome is the status line (a canary cannot run before the stream is consumed).
        if let Some(sp) = savepoint {
            let fail = if eopts.fault {
                Some("fault_injected")
            } else if rparts.status.is_client_error() || rparts.status.is_server_error() {
                Some("handler_error")
            } else {
                None
            };
            let v = match st.engine.close(sp, fail).await {
                Ok(v) => v,
                Err(r) => return r,
            };
            if let Some(fail_code) = fail.filter(|f| *f != "handler_error") {
                let mut r = refuse(
                    if eopts.fault {
                        StatusCode::INTERNAL_SERVER_ERROR
                    } else {
                        StatusCode::CONFLICT
                    },
                    fail_code,
                    "the streamed call was rolled back",
                );
                set(&mut r, "x-nexus-savepoint", &v);
                return r;
            }
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-savepoint"),
                HeaderValue::from_str(&v).unwrap_or(HeaderValue::from_static("closed")),
            );
        }
        // SECURITY: a stream cannot be hashed or replayed without buffering it forever (CWE-400); label and pass through.
        if let Some(ck) = &cache_key {
            st.cache.lock().unwrap().remove(ck);
        }
        if want_scrub {
            // SECURITY: a stream cannot be scrubbed without buffering it; with scrubbing requested it is refused (fail closed, CWE-200).
            return refuse(
                StatusCode::BAD_GATEWAY,
                "scrub_failed",
                "a streamed answer cannot be scrubbed",
            );
        }
        // Profile rows 1786/1789 (binary frames) and 1802/1805 (provenance) for streamed answers: the stream is never buffered;
        // it is hashed chunk by chunk, each chunk can be framed, and a signed receipt event closes an SSE stream.
        let is_sse = rparts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        let stream_receipt = want_receipt && is_sse;
        let mut rparts = rparts;
        let ct_code = content_type_code(rparts.headers.get(header::CONTENT_TYPE));
        let rbody = if stream_receipt || want_bin {
            rparts.headers.remove(header::CONTENT_LENGTH);
            stream_wrap(
                Arc::clone(&st),
                rbody,
                stream_receipt,
                want_bin,
                method.clone(),
                path.clone(),
                rparts.status.as_u16(),
                req_sha,
                ct_code,
            )
        } else {
            rbody
        };
        if want_bin {
            rparts.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-nexus-bin"),
            );
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-bin"),
                HeaderValue::from_static("NXB1-stream"),
            );
        }
        if stream_receipt {
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-receipt"),
                HeaderValue::from_static("trailer"),
            );
            if let Ok(v) = HeaderValue::from_str(&st.public_key_hex()) {
                rparts
                    .headers
                    .insert(HeaderName::from_static("x-nexus-receipt-key"), v);
            }
        }
        let mut r = Response::from_parts(rparts, rbody);
        set(&mut r, "x-nexus-layer", "bypass-streaming");
        if want_tel {
            // Streams publish when the answer starts (headers sent); the stream's own engine publishes its progress.
            st.publish_call(&path, &span_id, started);
            set(&mut r, "x-nexus-telemetry-id", &span_id);
            set(&mut r, "x-nexus-telemetry-topic", &telemetry_topic(&path));
        }
        if let Some(sink) = &webhook {
            let id = st.fire_event(
                sink,
                &namespace,
                &method,
                &path,
                r.status().as_u16(),
                &req_sha,
                None,
            );
            set(&mut r, "x-nexus-event-id", &id);
        }
        if hooks.iter().any(|(_, h)| h.has_post) {
            // SECURITY-WARNING: a stream cannot be held back for a post-hook without unbounded buffering; it is labelled, not filtered.
            set(&mut r, "x-nexus-hook-post", "skipped-streaming");
        }
        let s = r.status().as_u16();
        return finish_no_receipt(
            r,
            s,
            &remaining,
            &trace,
            &span_id,
            &st,
            &method,
            &path,
            start_unix_nanos,
            started,
        );
    }
    // Qualities 8/19 need the savepoint in the arms below: a stream that cannot be collected is rolled back, never kept.
    let mut savepoint = savepoint;
    // SECURITY: a buffered stream is bounded in time as well as bytes, so a long-running SSE answer (e.g. a heatmap with many
    // events) cannot pin a worker and its memory (CWE-400, NIST SC-5); on timeout nothing is cached and the call fails closed.
    let collected = if buffer_stream {
        match tokio::time::timeout(
            stream_buffer_limit(),
            to_bytes(rbody, MAX_LAYER_BUFFER_BYTES),
        )
        .await
        {
            Ok(r) => r.map_err(|_| ()),
            Err(_) => {
                if let Some(ck) = &cache_key {
                    st.cache.lock().unwrap().remove(ck);
                }
                if let Some(sp) = savepoint.take() {
                    artifacts.finish(false);
                    if let Err(r) = st.engine.close(sp, Some("stream_not_collected")).await {
                        return r;
                    }
                }
                return refuse(
                    StatusCode::GATEWAY_TIMEOUT,
                    "stream_buffer_timeout",
                    "the streamed answer did not end within the store-and-forward limit",
                );
            }
        }
    } else {
        to_bytes(rbody, MAX_LAYER_BUFFER_BYTES)
            .await
            .map_err(|_| ())
    };
    let rbytes = match collected {
        Ok(b) => b,
        Err(_) => {
            if let Some(ck) = &cache_key {
                st.cache.lock().unwrap().remove(ck);
            }
            if let Some(sp) = savepoint.take() {
                artifacts.finish(false);
                if let Err(r) = st.engine.close(sp, Some("stream_not_collected")).await {
                    return r;
                }
            }
            return refuse(
                StatusCode::BAD_GATEWAY,
                "layer_response_too_large",
                "the answer exceeds 16 MiB",
            );
        }
    };
    let mut rparts = rparts;
    let mut rbytes = rbytes;
    // Row 1834: answers name the caller's own sweep id, never the scoped internal one (signed bundles keep theirs).
    if let Some(pre) = &sweep_prefix {
        if let Ok(serde_json::Value::Object(mut o)) =
            serde_json::from_slice::<serde_json::Value>(&rbytes)
        {
            if let Some(serde_json::Value::String(id)) = o.get("sweep_id").cloned() {
                if let Some(plain) = id.strip_prefix(pre.as_str()) {
                    o.insert(
                        "sweep_id".into(),
                        serde_json::Value::String(plain.to_string()),
                    );
                    rbytes = serde_json::to_vec(&serde_json::Value::Object(o))
                        .unwrap_or_default()
                        .into();
                    rparts.headers.remove(header::CONTENT_LENGTH);
                }
            }
        }
    }
    // --- qualities 8/19: fault injection, canary pre-commit gate, then commit or roll back (cognitive_revert) ---
    if let Some(sp) = savepoint {
        let mut failure: Option<&str> = None;
        if eopts.fault {
            failure = Some("fault_injected");
        } else if rparts.status.is_client_error() || rparts.status.is_server_error() {
            failure = Some("handler_error");
        }
        // The canary runs on every call that asked for it (also after a handler error, so the gate is always reported);
        // the call commits only when the handler succeeded AND the gate passed.
        let mut canary_note: Option<crate::xiv_engine::CanaryOutcome> = None;
        let mut canary_failed = false;
        if eopts.canary && !eopts.fault {
            match st.engine.run_canary().await {
                Ok(c) => {
                    if !c.passed && failure.is_none() {
                        failure = Some("canary_regression");
                    }
                    canary_note = Some(c);
                }
                Err(_) => {
                    canary_failed = true;
                    if failure.is_none() {
                        failure = Some("canary_error");
                    }
                }
            }
        }
        // Staged artifacts follow the same decision; a file that cannot be published fails the call.
        if !artifacts.finish(failure.is_none()) {
            failure = Some("artifact_publish_failed");
        }
        let outcome = match st.engine.close(sp, failure).await {
            Ok(v) => v,
            Err(r) => {
                if let Some(ck) = &cache_key {
                    st.cache.lock().unwrap().remove(ck);
                }
                return r;
            }
        };
        match failure {
            Some("fault_injected") => {
                rparts.status = StatusCode::INTERNAL_SERVER_ERROR;
                rbytes = serde_json::json!({"error": {"code": "fault_injected", "message": "an injected fault failed the call after the handler; its changes were rolled back"}}).to_string().into();
                rparts.headers.remove(header::CONTENT_LENGTH);
                rparts.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            Some("canary_regression") | Some("canary_error") => {
                rparts.status = if failure == Some("canary_error") {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::CONFLICT
                };
                rbytes = serde_json::json!({"error": {"code": failure.unwrap(), "message": "the canary suite gate failed after this call; its changes were rolled back"}}).to_string().into();
                rparts.headers.remove(header::CONTENT_LENGTH);
                rparts.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            _ => {}
        }
        if let Some(c) = canary_note {
            let v = format!(
                "{};rate={:.4};baseline={:.4};prompts={};sealed={}",
                if c.passed { "pass" } else { "regression" },
                c.pass_rate,
                c.baseline,
                c.prompts,
                &c.sealed_sha256[..c.sealed_sha256.len().min(16)]
            );
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-canary"),
                HeaderValue::from_str(&v).unwrap_or(HeaderValue::from_static("ran")),
            );
        } else if canary_failed {
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-canary"),
                HeaderValue::from_static("error"),
            );
        } else if eopts.canary {
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-canary"),
                HeaderValue::from_static("skipped-fault-injected"),
            );
        }
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-savepoint"),
            HeaderValue::from_str(&outcome).unwrap_or(HeaderValue::from_static("closed")),
        );
    }
    // --- quality 17: deterministic lock (canonical fixed-point JSON + output digest) ---
    if let Some(seed) = eopts.deterministic {
        let mut v = rbytes.to_vec();
        crate::xiv_engine::lock_answer(&mut rparts.headers, &mut v, seed);
        rbytes = v.into();
    }
    // Quality 15 (opt-in `x-nexus-error-envelope: 1`): every 4xx/5xx answer leaves as one fixed, sanitised envelope.
    if want_envelope && (rparts.status.is_client_error() || rparts.status.is_server_error()) {
        rbytes = error_envelope(rparts.status, &rbytes, &span_id).into();
        rparts.headers.remove(header::CONTENT_LENGTH);
        rparts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-error-envelope"),
            HeaderValue::from_static("sanitized"),
        );
    }
    // --- policy post-hooks (quality 22): a deny replaces the answer (streams reach here only in store-and-forward mode) ---
    if !hooks.is_empty() {
        let mut denied: Option<(String, String)> = None;
        for (name, hook) in &hooks {
            let t = Instant::now();
            let v = hook.run(
                Some(rparts.status.as_u16()),
                &hook_input(&method, &path, &rbytes),
            );
            hook_micros += t.elapsed().as_micros();
            if v != Ok(0) {
                denied = Some((
                    name.clone(),
                    match v {
                        Ok(c) => c.to_string(),
                        Err(e) => e.replace(' ', "_"),
                    },
                ));
                break;
            }
        }
        if let Some((name, verdict)) = denied {
            let body = serde_json::json!({"error": {"code": "hook_denied_post", "message": "a policy hook refused this answer"}}).to_string();
            rbytes = body.into();
            rparts.status = StatusCode::FORBIDDEN;
            rparts.headers.remove(header::CONTENT_LENGTH);
            rparts.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-hook-denied"),
                HeaderValue::from_str(&name).unwrap(),
            );
            rparts.headers.insert(
                HeaderName::from_static("x-nexus-hook-verdict"),
                HeaderValue::from_str(&verdict).unwrap(),
            );
        }
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-hook-micros"),
            HeaderValue::from_str(&hook_micros.to_string()).unwrap(),
        );
    }
    // --- quality 10: pre-egress airlock scrub of the answer (before receipts, caching, deltas) ---
    if want_scrub {
        let policy = nexus_mesh::scrubber::Policy {
            strip_code_literals: false,
            ..Default::default()
        };
        let scrubbed = std::str::from_utf8(&rbytes)
            .map_err(|_| "not_text")
            .and_then(|t| {
                nexus_mesh::scrubber::scrub(t, nexus_mesh::scrubber::ItemKind::Text, &policy)
                    .map_err(|_| "residue")
            });
        match scrubbed {
            Ok((clean, rep)) => {
                let summary: Vec<String> = rep
                    .redactions
                    .iter()
                    .map(|(k, n)| format!("{k}={n}"))
                    .collect();
                if rep.total() > 0 {
                    rbytes = clean.into_bytes().into();
                    rparts.headers.remove(header::CONTENT_LENGTH);
                }
                let v = if summary.is_empty() {
                    "clean".to_string()
                } else {
                    summary.join(";")
                };
                rparts.headers.insert(
                    HeaderName::from_static("x-nexus-scrub"),
                    HeaderValue::from_str(&v).unwrap_or(HeaderValue::from_static("redacted")),
                );
            }
            Err(why) => {
                // SECURITY: fail closed: the unscrubbed answer never leaves (CWE-636, NIST SC-7(10)).
                if let Some(ck) = &cache_key {
                    st.cache.lock().unwrap().remove(ck);
                }
                let mut r = refuse(
                    StatusCode::BAD_GATEWAY,
                    "scrub_failed",
                    "the answer could not be scrubbed safely",
                );
                set(&mut r, "x-nexus-scrub", why);
                return r;
            }
        }
    }
    let status = rparts.status;
    // Quality 20: Merkle ETag, conditional 304 and differential page answer (never for 5xx; streams were passed through above).
    if want_delta && !status.is_server_error() {
        let leaves = page_leaves(&rbytes);
        let root = merkle_root(&leaves);
        let root_hex = hex::encode(root);
        let dkey = hex::encode(Sha256::digest(
            format!("{namespace}\n{method}\n{path}\n{}", hex::encode(req_sha)).as_bytes(),
        ));
        let base_leaves = delta_base.and_then(|b| st.deltas.lock().unwrap().get(&dkey, &b));
        st.deltas.lock().unwrap().put(dkey, root, leaves.clone());
        rparts.headers.insert(
            header::ETAG,
            HeaderValue::from_str(&format!("\"nxm1-{root_hex}\"")).unwrap(),
        );
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-merkle-root"),
            HeaderValue::from_str(&root_hex).unwrap(),
        );
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-pages"),
            HeaderValue::from_str(&leaves.len().to_string()).unwrap(),
        );
        let delta_note: String;
        if status.is_success()
            && if_none_match.as_deref() == Some(format!("nxm1-{root_hex}").as_str())
        {
            rparts.status = StatusCode::NOT_MODIFIED;
            rparts.headers.remove(header::CONTENT_LENGTH);
            rparts.headers.remove(header::CONTENT_TYPE);
            rbytes = Default::default();
            delta_note = "not-modified".into();
        } else if let (true, Some(bl), Some(b)) = (status.is_success(), base_leaves, delta_base) {
            let changed = changed_pages(&bl, &leaves);
            let pages: Vec<serde_json::Value> = changed
                .iter()
                .map(|i| {
                    let lo = i * DELTA_PAGE_BYTES;
                    let hi = (lo + DELTA_PAGE_BYTES).min(rbytes.len());
                    serde_json::json!({"index": i, "data_hex": hex::encode(&rbytes[lo.min(hi)..hi])})
                })
                .collect();
            let n_changed = changed.len();
            let doc = serde_json::json!({
                "delta": true, "base": hex::encode(b), "root": root_hex, "page_size": DELTA_PAGE_BYTES,
                "total_len": rbytes.len(), "total_pages": leaves.len(), "changed": pages,
            });
            rbytes = doc.to_string().into();
            rparts.headers.remove(header::CONTENT_LENGTH);
            rparts.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.nexus.delta+json"),
            );
            delta_note = format!("pages={n_changed}/{}", leaves.len());
        } else {
            delta_note = if delta_base.is_some() {
                "full-base-unknown".into()
            } else {
                "full".into()
            };
        }
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-delta"),
            HeaderValue::from_str(&delta_note).unwrap(),
        );
    }
    let status = rparts.status;
    if let Some(ck) = cache_key {
        if status.is_server_error() || rbytes.len() > MAX_CACHED_ANSWER_BYTES {
            // 5xx answers are retryable and huge answers are not cached.
            st.cache.lock().unwrap().remove(&ck);
        } else {
            st.cache_put(
                ck,
                Slot::Done(Cached {
                    method: method.clone(),
                    path: path.clone(),
                    req_sha,
                    status,
                    content_type: rparts.headers.get(header::CONTENT_TYPE).cloned(),
                    body: rbytes.to_vec(),
                    at: Instant::now(),
                }),
            );
        }
    }
    // Quality 12: record this answer version (never 5xx, never above 1 MiB, never a 304 without a body).
    let mut rparts = rparts;
    if want_history
        && !status.is_server_error()
        && status != StatusCode::NOT_MODIFIED
        && rbytes.len() <= MAX_HISTORY_ANSWER_BYTES
    {
        let tx_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        st.history.lock().unwrap().record(
            history_key.clone(),
            Version {
                tx_ms,
                status,
                content_type: rparts.headers.get(header::CONTENT_TYPE).cloned(),
                body: rbytes.to_vec(),
            },
        );
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-history-tx"),
            HeaderValue::from_str(&tx_ms.to_string()).unwrap(),
        );
    }
    // --- quality 6: NEXUS-Wire shared-memory answer (written last, so every other column's transform is in the artifact) ---
    if eopts.wire_out {
        let ct = rparts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        match st.engine.wire_write(&rbytes) {
            Ok(art) => {
                let d = crate::xiv_engine::wire_descriptor(
                    &art,
                    &rbytes,
                    status.as_u16(),
                    ct.as_deref(),
                    &req_sha,
                );
                rparts.headers.remove(header::CONTENT_LENGTH);
                rparts.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/vnd.nexus.wire+json"),
                );
                rparts.headers.insert(
                    HeaderName::from_static("x-nexus-wire"),
                    HeaderValue::from_str(&art).unwrap_or(HeaderValue::from_static("art")),
                );
                rbytes = d.into();
            }
            Err(_) => {
                return refuse(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "wire_write_failed",
                    "the answer could not be written to the NEXUS-Wire folder",
                )
            }
        }
    }
    if buffer_stream {
        // The answer was an SSE stream collected whole (store-and-forward); the client still receives `text/event-stream`.
        rparts.headers.insert(
            HeaderName::from_static("x-nexus-stream"),
            HeaderValue::from_static("store-and-forward"),
        );
    }
    let r = Response::from_parts(rparts, Body::from(rbytes.clone()));
    finish(r, status.as_u16(), &rbytes)
}

#[allow(clippy::too_many_arguments)]
fn finish_no_receipt(
    mut resp: Response,
    status: u16,
    remaining: &Option<f64>,
    trace: &Option<(String, Option<String>)>,
    span_id: &str,
    st: &LayerState,
    method: &str,
    path: &str,
    start_unix_nanos: u128,
    started: Instant,
) -> Response {
    if let Some(left) = remaining {
        set(
            &mut resp,
            "x-nexus-budget-remaining",
            &format!("{}", left.floor() as i64),
        );
    }
    if let Some((tid, parent)) = trace {
        set(&mut resp, "traceparent", &format!("00-{tid}-{span_id}-01"));
        st.record(Span {
            trace_id: tid.clone(),
            span_id: span_id.to_string(),
            parent_span_id: parent.clone(),
            method: method.to_string(),
            path: path.to_string(),
            status,
            start_unix_nanos,
            duration_nanos: started.elapsed().as_nanos(),
        });
    }
    resp
}

/// Builds the sanitised error envelope for an error answer.
///
/// SECURITY: the original body is never copied. Only a short machine code from an allow-list pattern
/// (`[a-z0-9_]{1,48}`, taken from `error.code` or `code` when the body is JSON) survives; the message is fixed per
/// status, so stack traces, paths, SQL text and secrets cannot leak through an error (OWASP ASVS V7.4, CWE-209).
pub(crate) fn error_envelope(status: StatusCode, original: &[u8], request_id: &str) -> Vec<u8> {
    let code_ok = |s: &str| {
        (1..=48).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let original_code = serde_json::from_slice::<serde_json::Value>(original)
        .ok()
        .and_then(|v| {
            v.pointer("/error/code")
                .and_then(|c| c.as_str())
                .or_else(|| v.get("code").and_then(|c| c.as_str()))
                .filter(|c| code_ok(c))
                .map(str::to_string)
        });
    let (default_code, message) = match status.as_u16() {
        400 | 413 | 415 | 422 => ("invalid_request", "the request was refused as invalid"),
        401 => ("unauthorized", "authentication is required"),
        403 => ("forbidden", "the request is not allowed"),
        404 => ("not_found", "the resource was not found"),
        409 => ("conflict", "the request conflicts with the current state"),
        429 => ("rate_limited", "too many requests"),
        s if s >= 500 => (
            "internal_error",
            "the server could not complete the request",
        ),
        _ => ("request_failed", "the request failed"),
    };
    // 5xx never carries an original code: internals stay internal.
    let code = if status.is_server_error() {
        default_code.to_string()
    } else {
        original_code.unwrap_or_else(|| default_code.to_string())
    };
    serde_json::json!({"error": {"code": code, "message": message, "status": status.as_u16(), "request_id": request_id}}).to_string().into_bytes()
}

/// Canonical text a receipt signature covers.
pub fn receipt_message(
    method: &str,
    path: &str,
    status: u16,
    req_sha: &[u8; 32],
    resp_sha: &[u8; 32],
) -> String {
    format!(
        "nxr1\n{method}\n{path}\n{status}\n{}\n{}",
        hex::encode(req_sha),
        hex::encode(resp_sha)
    )
}

/// `GET /v1/nexus/layer/spans` (management): OTLP-shaped JSON of recorded spans.
pub async fn handle_spans(State(st): State<Arc<LayerState>>) -> Response {
    let j = st.spans_json();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        j.to_string(),
    )
        .into_response()
}

/// `GET /v1/nexus/layer/metrics` (management): Prometheus text.
pub async fn handle_metrics(State(st): State<Arc<LayerState>>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        st.metrics_text(),
    )
        .into_response()
}

/// `GET /v1/nexus/layer/stats` (management): handler-run counter and receipt key.
pub async fn handle_stats(State(st): State<Arc<LayerState>>) -> Response {
    let j = serde_json::json!({"handler_runs": st.handler_runs(), "receipt_public_key": st.public_key_hex()});
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        j.to_string(),
    )
        .into_response()
}

/// `GET /v1/nexus/layer/savepoints` (management): the newest 256 rows of the quality 8 SQLite undo journal.
pub async fn handle_savepoints(State(st): State<Arc<LayerState>>) -> Response {
    let j = serde_json::json!({"savepoints": st.engine.journal_rows(256)});
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        j.to_string(),
    )
        .into_response()
}

/// `POST /v1/nexus/layer/cancel` (management): `{"request_id": "..."}` cancels background calls with that id in the caller's namespace.
pub async fn handle_cancel(
    State(st): State<Arc<LayerState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let id = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["request_id"].as_str().map(str::to_string));
    let Some(id) = id.filter(|i| token_ok(i)) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "request_id_invalid",
            "body must be {\"request_id\": \"<1..128 chars of [A-Za-z0-9._:-]>\"}",
        );
    };
    let n = st.cancel_request(&tenant_namespace(&st, &headers), &id);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({"request_id": id, "cancelled": n}).to_string(),
    )
        .into_response()
}

/// `GET /v1/nexus/layer/events` (management): the local sentinel event log with delivery state.
pub async fn handle_events(State(st): State<Arc<LayerState>>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        st.events_json().to_string(),
    )
        .into_response()
}

/// `GET /v1/nexus/layer/audit/verify` (management): re-verifies the audit chain stored in NexusStore.
pub async fn handle_audit_verify(State(st): State<Arc<LayerState>>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        st.audit_verify_json().to_string(),
    )
        .into_response()
}

/// Largest request body the verifier gate accepts (1 MiB) and the structural caps it enforces.
const VERIFY_MAX_BODY: usize = 1024 * 1024;
const VERIFY_MAX_DEPTH: usize = 32;
const VERIFY_MAX_NODES: usize = 100_000;

/// Deterministic pre-execution invariants for a layered request (profile rows 1793..1800).
///
/// A GET carries no body; a POST body is empty or one JSON object/array, at most 1 MiB, no NUL byte, nesting depth <= 32 and at most
/// 100,000 values. Pure function of the bytes: the same request always gets the same verdict, and it runs before any handler.
///
/// SECURITY: bounds depth and size so a hostile body cannot exhaust the stack or memory (CWE-400, CWE-674).
pub fn verify_request(method: &str, body: &[u8]) -> Result<(), (&'static str, &'static str)> {
    if method == "GET" || method == "HEAD" {
        return if body.is_empty() {
            Ok(())
        } else {
            Err(("verifier_get_body", "a GET request must not carry a body"))
        };
    }
    if body.is_empty() {
        return Ok(());
    }
    if body.len() > VERIFY_MAX_BODY {
        return Err(("verifier_body_too_large", "the body exceeds 1 MiB"));
    }
    if body.contains(&0) {
        return Err(("verifier_nul_byte", "the body contains a NUL byte"));
    }
    let v: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| ("verifier_not_json", "the body is not valid JSON"))?;
    if !(v.is_object() || v.is_array()) {
        return Err((
            "verifier_not_container",
            "the body must be a JSON object or array",
        ));
    }
    let (mut nodes, mut stack) = (0usize, vec![(&v, 1usize)]);
    while let Some((n, d)) = stack.pop() {
        nodes += 1;
        if d > VERIFY_MAX_DEPTH {
            return Err(("verifier_too_deep", "the body nests deeper than 32 levels"));
        }
        if nodes > VERIFY_MAX_NODES {
            return Err((
                "verifier_too_many_values",
                "the body holds more than 100,000 values",
            ));
        }
        match n {
            serde_json::Value::Array(a) => stack.extend(a.iter().map(|c| (c, d + 1))),
            serde_json::Value::Object(o) => stack.extend(o.values().map(|c| (c, d + 1))),
            _ => {}
        }
    }
    Ok(())
}

/// Frame alignment of the binary answer.
pub const BIN_ALIGN: usize = 64;

/// Wraps an answer as `NXB1` binary frame: 64-byte descriptor, the body, zero padding to a multiple of 64 bytes.
///
/// Descriptor: `0..4` magic `NXB1`, `4` version 1, `5` flags 0, `6..8` HTTP status (BE), `8..16` body length (BE u64),
/// `16..48` SHA-256 of the body, `48` content-type code (0 other, 1 json, 2 text, 3 octet-stream), `49..64` zero.
/// The body bytes are untouched, so a receipt over the logical body still verifies against the descriptor hash.
pub fn bin_frame(resp: Response, status: u16, body: &[u8]) -> Response {
    let (mut parts, _) = resp.into_parts();
    let ct = match parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) if v.starts_with("application/json") => 1u8,
        Some(v) if v.starts_with("text/") => 2,
        Some(v) if v.starts_with("application/octet-stream") => 3,
        _ => 0,
    };
    let mut out = Vec::with_capacity(BIN_ALIGN + body.len() + BIN_ALIGN);
    out.extend_from_slice(b"NXB1");
    out.extend_from_slice(&[1u8, 0u8]);
    out.extend_from_slice(&status.to_be_bytes());
    out.extend_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(&Sha256::digest(body));
    out.push(ct);
    out.resize(BIN_ALIGN, 0);
    out.extend_from_slice(body);
    out.resize(out.len().div_ceil(BIN_ALIGN) * BIN_ALIGN, 0);
    let ct = content_type_code(parts.headers.get(header::CONTENT_TYPE));
    let sha: [u8; 32] = Sha256::digest(body).into();
    let out = bin_chunk(0, status, body, &sha, ct);
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-nexus-bin"),
    );
    parts.headers.insert(
        HeaderName::from_static("x-nexus-bin"),
        HeaderValue::from_static("NXB1"),
    );
    Response::from_parts(parts, Body::from(out))
}

/// Content-type code of the binary descriptor: 0 other, 1 json, 2 text (incl. SSE), 3 octet-stream.
fn content_type_code(v: Option<&HeaderValue>) -> u8 {
    match v.and_then(|v| v.to_str().ok()) {
        Some(v) if v.starts_with("application/json") => 1,
        Some(v) if v.starts_with("text/") => 2,
        Some(v) if v.starts_with("application/octet-stream") => 3,
        _ => 0,
    }
}

/// One `NXB1` frame: 64-byte descriptor (flags: 0 whole answer, 1 stream chunk, 2 end of stream), payload, zero padding to 64.
pub fn bin_chunk(flags: u8, status: u16, payload: &[u8], sha: &[u8; 32], ct: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(BIN_ALIGN + payload.len() + BIN_ALIGN);
    out.extend_from_slice(b"NXB1");
    out.extend_from_slice(&[1u8, flags]);
    out.extend_from_slice(&status.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    out.extend_from_slice(sha);
    out.push(ct);
    out.resize(BIN_ALIGN, 0);
    out.extend_from_slice(payload);
    out.resize(out.len().div_ceil(BIN_ALIGN) * BIN_ALIGN, 0);
    out
}

/// Wraps a streamed answer without buffering it (CWE-400): every chunk is hashed (SHA-256 over the stream bytes) and, with
/// `bin`, sent as an `NXB1` chunk frame. At the end, with `receipt`, one SSE event `nexus-receipt` carries an Ed25519 signature
/// over `receipt_message(method, path, status, sha256(request), sha256(stream bytes before the event))`; with `bin`, an end frame
/// (flags 2, no payload) carries the SHA-256 of the stream bytes.
#[allow(clippy::too_many_arguments)]
fn stream_wrap(
    st: Arc<LayerState>,
    body: Body,
    receipt: bool,
    bin: bool,
    method: String,
    path: String,
    status: u16,
    req_sha: [u8; 32],
    ct: u8,
) -> Body {
    use futures_util::StreamExt;
    let hasher = Arc::new(Mutex::new(Sha256::new()));
    let h1 = Arc::clone(&hasher);
    let data = body.into_data_stream().map(move |r| {
        r.map(|b| {
            h1.lock().unwrap().update(&b);
            if bin {
                let sha: [u8; 32] = Sha256::digest(&b).into();
                axum::body::Bytes::from(bin_chunk(1, status, &b, &sha, ct))
            } else {
                b
            }
        })
    });
    let tail = futures_util::stream::once(async move {
        let total: [u8; 32] = hasher.lock().unwrap().clone().finalize().into();
        let mut out = Vec::new();
        if receipt {
            let msg = receipt_message(&method, &path, status, &req_sha, &total);
            let sig = st.key.sign(msg.as_bytes());
            let ev = format!(
                "event: nexus-receipt\ndata: {}\n\n",
                serde_json::json!({"receipt": format!("nxr1.{}", hex::encode(sig.as_ref())), "key": st.public_key_hex(), "stream_sha256": hex::encode(total), "status": status})
            );
            if bin {
                let sha: [u8; 32] = Sha256::digest(ev.as_bytes()).into();
                out.extend_from_slice(&bin_chunk(1, status, ev.as_bytes(), &sha, ct));
            } else {
                out.extend_from_slice(ev.as_bytes());
            }
        }
        if bin {
            out.extend_from_slice(&bin_chunk(2, status, &[], &total, ct));
        }
        Ok::<axum::body::Bytes, axum::Error>(axum::body::Bytes::from(out))
    });
    Body::from_stream(data.chain(tail))
}

// =====================================================================================================================
// Profile rows CAP-1809..1816 (SLA block): `x-nexus-sla-contract` header — bounded memory and worst-case latency for
// every method, streamed answers included, on the runtime and on nexus-proxy.
//
// The body form (`"sla_contract"` in a JSON POST, `sla_envelope.rs`, runtime only) cannot reach GET routes, SSE
// answers or the proxy. This header form carries a smaller contract that the layer can enforce for any answer:
//
// | Field | Enforcement |
// |---|---|
// | `max_latency_ms` (1..=3,600,000) | one deadline for the whole call. Before the answer head: `504 sla_latency_exceeded`. During a streamed (SSE) answer: the stream is cut and ends with `event: nexus-sla` (verdict `violated`). |
// | `max_ram_mb` (16..=1,048,576) | process memory is measured before the call (`503 sla_ram_exceeded` when already above) and after it (reported, `violated` when above). Unmeasurable here: `503 sla_ram_unmeasurable` (fail closed). |
// | `max_response_bytes` (1..=1 GiB) | the answer may not grow past it: buffered answers get `503 sla_response_too_large`; streams are cut with a `violated` trailer. Buffered answers are never held past 16 MiB. |
// | `require_proof_receipt` | `nxsla_` SHA-256 binding of request body, answer bytes and the report (header for buffered answers, in the trailer event for streams). |
//
// Security: the header is caller input: length-capped (1 KiB), parsed with `deny_unknown_fields`, every number
// range-checked (CWE-20); all buffering is bounded (CWE-400); a clause that cannot be checked is refused, never
// skipped (NIST SI-10, SC-5); reports hold numbers only (CWE-532).
// =====================================================================================================================

/// Request header that carries the contract as compact JSON.
pub const SLA_HEADER: &str = "x-nexus-sla-contract";
/// Longest accepted contract header.
pub const SLA_HEADER_MAX: usize = 1024;
/// Largest `max_response_bytes` (streams may be this long; buffered answers stop at [`MAX_LAYER_BUFFER_BYTES`]).
pub const SLA_MAX_RESPONSE_BYTES: u64 = 1 << 30;

/// The header contract (see the table above).
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderSla {
    /// Wall-clock deadline for the whole call, ms.
    #[serde(default)]
    pub max_latency_ms: Option<u64>,
    /// Process memory cap, MiB.
    #[serde(default)]
    pub max_ram_mb: Option<u64>,
    /// Largest answer body, bytes.
    #[serde(default)]
    pub max_response_bytes: Option<u64>,
    /// Attach an `nxsla_` receipt.
    #[serde(default)]
    pub require_proof_receipt: bool,
}

impl HeaderSla {
    /// Parses and range-checks a header value (CWE-20).
    pub fn parse(v: &str) -> Result<Self, String> {
        if v.len() > SLA_HEADER_MAX {
            return Err("x-nexus-sla-contract is longer than 1024 bytes".into());
        }
        let c: HeaderSla =
            serde_json::from_str(v).map_err(|e| format!("x-nexus-sla-contract: {e}"))?;
        if let Some(l) = c.max_latency_ms {
            if !(1..=3_600_000).contains(&l) {
                return Err("max_latency_ms must be 1..=3600000".into());
            }
        }
        if let Some(m) = c.max_ram_mb {
            if !(16..=1_048_576).contains(&m) {
                return Err("max_ram_mb must be 16..=1048576".into());
            }
        }
        if let Some(b) = c.max_response_bytes {
            if !(1..=SLA_MAX_RESPONSE_BYTES).contains(&b) {
                return Err("max_response_bytes must be 1..=1073741824".into());
            }
        }
        if c.max_latency_ms.is_none()
            && c.max_ram_mb.is_none()
            && c.max_response_bytes.is_none()
            && !c.require_proof_receipt
        {
            return Err("x-nexus-sla-contract names no clause".into());
        }
        Ok(c)
    }
}

/// Measured values for one call (numbers only).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct HeaderSlaReport {
    /// `met` or `violated`.
    pub verdict: String,
    /// Wall time until the last answer byte, ms.
    pub latency_ms: u64,
    /// Answer bytes delivered.
    pub response_bytes: u64,
    /// Process memory after the call, MiB (when a RAM cap was set).
    pub ram_mb_after: Option<u64>,
    /// Violated clauses.
    pub violations: Vec<String>,
    /// True when the answer was a stream.
    pub streamed: bool,
}

/// Process memory probe (bytes). The runtime installs its own sampler; the default reads Linux `VmRSS`, or on Windows
/// the private bytes of this process, so a host that installs none (the proxy) can check the clause too.
pub type RamProbe = fn() -> Option<u64>;
static RAM_PROBE: std::sync::OnceLock<RamProbe> = std::sync::OnceLock::new();

/// Installs the host's process-memory probe (first call wins).
pub fn set_ram_probe(f: RamProbe) {
    let _ = RAM_PROBE.set(f);
}

#[cfg(not(windows))]
fn default_ram_probe() -> Option<u64> {
    // Linux only; elsewhere (macOS) the host must install a probe or RAM clauses are refused (fail closed).
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib.saturating_mul(1024))
}

/// Private bytes of this process from `K32GetProcessMemoryInfo`, the figure the runtime's sampler uses too.
///
/// # Security
/// The one unsafe block reads into a zeroed `repr(C)` struct of the stated size; a failed call gives `None`, so a RAM
/// clause that cannot be measured stays refused (fail closed, CWE-636).
#[cfg(windows)]
fn default_ram_probe() -> Option<u64> {
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn K32GetProcessMemoryInfo(h: isize, p: *mut ProcessMemoryCounters, cb: u32) -> i32;
    }
    // SAFETY: PROCESS_MEMORY_COUNTERS is plain integers, so all zero is valid; the call writes at most `cb` bytes into
    // it, and the pseudo-handle of GetCurrentProcess needs no close.
    let (ok, private) = unsafe {
        let mut c: ProcessMemoryCounters = std::mem::zeroed();
        c.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        let cb = c.cb;
        let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, cb);
        (ok != 0, c.pagefile_usage as u64)
    };
    (ok && private > 0).then_some(private)
}

fn process_ram() -> Option<u64> {
    RAM_PROBE.get().copied().unwrap_or(default_ram_probe)()
}

/// `nxsla_` + SHA-256 over a domain tag, the request body SHA-256, the answer SHA-256 and the exact report JSON.
pub fn header_sla_receipt(req_sha: &[u8; 32], resp_sha: &[u8; 32], report_json: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"NXSLA_HEADER_RECEIPT_V1:");
    h.update(req_sha);
    h.update(resp_sha);
    h.update((report_json.len() as u64).to_le_bytes());
    h.update(report_json);
    format!("nxsla_{}", hex::encode(h.finalize()))
}

fn sla_refuse(
    status: StatusCode,
    code: &str,
    msg: &str,
    report: Option<&HeaderSlaReport>,
) -> Response {
    let mut r = refuse(status, code, msg);
    if let Some(rep) = report {
        if let Ok(v) = HeaderValue::from_str(&serde_json::to_string(rep).unwrap_or_default()) {
            r.headers_mut().insert("x-nexus-sla-report", v);
        }
    }
    set(&mut r, "x-nexus-sla-verdict", "violated");
    r
}

fn is_sse(h: &HeaderMap) -> bool {
    hdr(h, "content-type").is_some_and(|v| {
        v.trim_start()
            .to_ascii_lowercase()
            .starts_with("text/event-stream")
    })
}

/// Runs one call under a header contract (see the section docs).
async fn sla_header_run(st: Arc<LayerState>, request: Request, next: Next) -> Response {
    let Some(raw) = request
        .headers()
        .get(SLA_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return sla_refuse(
            StatusCode::BAD_REQUEST,
            "sla_contract_invalid",
            "x-nexus-sla-contract must be visible ASCII JSON",
            None,
        );
    };
    let c = match HeaderSla::parse(&raw) {
        Ok(c) => c,
        Err(m) => return sla_refuse(StatusCode::BAD_REQUEST, "sla_contract_invalid", &m, None),
    };
    let started = Instant::now();
    let deadline = c
        .max_latency_ms
        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
    let cap = c.max_ram_mb.map(|mb| mb.saturating_mul(1024 * 1024));
    if let Some(cap) = cap {
        match process_ram() {
            // SECURITY: fail closed when the cap cannot be checked on this platform (NIST SI-10).
            None => {
                return sla_refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sla_ram_unmeasurable",
                    "process memory cannot be measured here",
                    None,
                )
            }
            Some(now) if now > cap => {
                let rep = HeaderSlaReport {
                    verdict: "violated".into(),
                    ram_mb_after: Some(now >> 20),
                    violations: vec!["max_ram_mb".into()],
                    ..Default::default()
                };
                return sla_refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sla_ram_exceeded",
                    "process memory is already above max_ram_mb",
                    Some(&rep),
                );
            }
            Some(_) => {}
        }
    }
    // The request body is hashed for the receipt only (bounded, CWE-400); otherwise it streams through untouched.
    let (request, req_sha) = if c.require_proof_receipt {
        let (parts, body) = request.into_parts();
        let Ok(b) = to_bytes(body, MAX_LAYER_BUFFER_BYTES).await else {
            return sla_refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "sla_body_too_large",
                "request body exceeds 16 MiB",
                None,
            );
        };
        let sha: [u8; 32] = Sha256::digest(&b).into();
        (Request::from_parts(parts, Body::from(b)), sha)
    } else {
        (request, [0u8; 32])
    };
    let late = |started: Instant| HeaderSlaReport {
        verdict: "violated".into(),
        latency_ms: started.elapsed().as_millis() as u64,
        violations: vec!["max_latency_ms".into()],
        ..Default::default()
    };
    // Worst-case latency, part 1: the answer head. Dropping the future cancels the handler at its next await point.
    let fut = layer_dispatch(st, request, next);
    let resp = match deadline {
        Some(d) => match tokio::time::timeout_at(d, fut).await {
            Ok(r) => r,
            Err(_) => {
                return sla_refuse(
                    StatusCode::GATEWAY_TIMEOUT,
                    "sla_latency_exceeded",
                    "the call did not answer within max_latency_ms",
                    Some(&late(started)),
                )
            }
        },
        None => fut.await,
    };
    let (mut parts, body) = resp.into_parts();
    let byte_cap = c.max_response_bytes;
    if is_sse(&parts.headers) {
        parts.headers.remove(header::CONTENT_LENGTH);
        parts
            .headers
            .insert("x-nexus-sla-verdict", HeaderValue::from_static("trailer"));
        let body = sla_stream(body, c.clone(), deadline, started, cap, req_sha);
        return Response::from_parts(parts, body);
    }
    // Buffered answer: read under the remaining deadline and the byte cap (never past 16 MiB).
    let limit = byte_cap.map_or(MAX_LAYER_BUFFER_BYTES, |b| {
        (b as usize).min(MAX_LAYER_BUFFER_BYTES)
    });
    let read = async {
        use futures_util::StreamExt;
        let mut s = body.into_data_stream();
        let mut out: Vec<u8> = Vec::new();
        while let Some(chunk) = s.next().await {
            let Ok(chunk) = chunk else { return Err("read") };
            if out.len() + chunk.len() > limit {
                return Err("size");
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    };
    let bytes = match deadline {
        Some(d) => match tokio::time::timeout_at(d, read).await {
            Ok(r) => r,
            Err(_) => {
                return sla_refuse(
                    StatusCode::GATEWAY_TIMEOUT,
                    "sla_latency_exceeded",
                    "the answer was not complete within max_latency_ms",
                    Some(&late(started)),
                )
            }
        },
        None => read.await,
    };
    let bytes = match bytes {
        Ok(b) => b,
        Err("size") => {
            let rep = HeaderSlaReport {
                verdict: "violated".into(),
                latency_ms: started.elapsed().as_millis() as u64,
                violations: vec!["max_response_bytes".into()],
                ..Default::default()
            };
            let msg = if byte_cap.is_some_and(|b| b as usize <= MAX_LAYER_BUFFER_BYTES) {
                "the answer is larger than max_response_bytes"
            } else {
                "the answer is larger than the 16 MiB layer buffer"
            };
            return sla_refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "sla_response_too_large",
                msg,
                Some(&rep),
            );
        }
        Err(_) => {
            return sla_refuse(
                StatusCode::BAD_GATEWAY,
                "sla_answer_unreadable",
                "the answer body could not be read",
                None,
            )
        }
    };
    let mut rep = HeaderSlaReport {
        latency_ms: started.elapsed().as_millis() as u64,
        response_bytes: bytes.len() as u64,
        ..Default::default()
    };
    if let Some(cap) = cap {
        let after = process_ram();
        rep.ram_mb_after = after.map(|b| b >> 20);
        if after.is_none_or(|a| a > cap) {
            rep.violations.push("max_ram_mb".into());
        }
    }
    rep.verdict = if rep.violations.is_empty() {
        "met"
    } else {
        "violated"
    }
    .into();
    let rep_json = serde_json::to_string(&rep).unwrap_or_default();
    parts.headers.remove(header::CONTENT_LENGTH);
    let h = &mut parts.headers;
    h.insert(
        "x-nexus-sla-verdict",
        HeaderValue::from_static(if rep.violations.is_empty() {
            "met"
        } else {
            "violated"
        }),
    );
    if let Ok(v) = HeaderValue::from_str(&rep_json) {
        h.insert("x-nexus-sla-report", v);
    }
    if c.require_proof_receipt {
        let resp_sha: [u8; 32] = Sha256::digest(&bytes).into();
        if let Ok(v) = HeaderValue::from_str(&header_sla_receipt(
            &req_sha,
            &resp_sha,
            rep_json.as_bytes(),
        )) {
            h.insert("x-nexus-sla-receipt", v);
        }
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// Streams an SSE answer under the contract: chunks pass through until the deadline or byte cap is reached; the stream
/// then ends with one `event: nexus-sla` trailer carrying the report (and receipt when asked).
fn sla_stream(
    body: Body,
    c: HeaderSla,
    deadline: Option<tokio::time::Instant>,
    started: Instant,
    cap: Option<u64>,
    req_sha: [u8; 32],
) -> Body {
    use futures_util::StreamExt;
    struct S {
        inner: axum::body::BodyDataStream,
        sent: u64,
        hasher: Sha256,
        done: bool,
    }
    let st = S {
        inner: body.into_data_stream(),
        sent: 0,
        hasher: Sha256::new(),
        done: false,
    };
    let byte_cap = c.max_response_bytes;
    let s = futures_util::stream::unfold(st, move |mut st| {
        let c = c.clone();
        async move {
            if st.done {
                return None;
            }
            let next = match deadline {
                Some(d) => match tokio::time::timeout_at(d, st.inner.next()).await {
                    Ok(n) => Ok(n),
                    Err(_) => Err("max_latency_ms"),
                },
                None => Ok(st.inner.next().await),
            };
            let violation = match next {
                Ok(Some(Ok(chunk))) => {
                    if byte_cap.is_some_and(|b| st.sent + chunk.len() as u64 > b) {
                        Some("max_response_bytes")
                    } else {
                        st.sent += chunk.len() as u64;
                        st.hasher.update(&chunk);
                        return Some((Ok::<axum::body::Bytes, axum::Error>(chunk), st));
                    }
                }
                Ok(Some(Err(e))) => return Some((Err(e), S { done: true, ..st })),
                Ok(None) => None,
                Err(v) => Some(v),
            };
            // Stream end (natural or cut): emit the trailer once. Dropping `inner` here stops the producer.
            let mut rep = HeaderSlaReport {
                latency_ms: started.elapsed().as_millis() as u64,
                response_bytes: st.sent,
                streamed: true,
                ..Default::default()
            };
            if let Some(v) = violation {
                rep.violations.push(v.into());
            }
            if let Some(cap) = cap {
                let after = process_ram();
                rep.ram_mb_after = after.map(|b| b >> 20);
                if after.is_none_or(|a| a > cap) {
                    rep.violations.push("max_ram_mb".into());
                }
            }
            rep.verdict = if rep.violations.is_empty() {
                "met"
            } else {
                "violated"
            }
            .into();
            let rep_json = serde_json::to_string(&rep).unwrap_or_default();
            let mut ev = serde_json::json!({"sla_report": serde_json::from_str::<serde_json::Value>(&rep_json).unwrap_or_default()});
            if c.require_proof_receipt {
                let resp_sha: [u8; 32] = st.hasher.clone().finalize().into();
                ev["sla_receipt"] = serde_json::Value::String(header_sla_receipt(
                    &req_sha,
                    &resp_sha,
                    rep_json.as_bytes(),
                ));
                ev["stream_sha256"] = serde_json::Value::String(hex::encode(resp_sha));
                ev["report_json"] = serde_json::Value::String(rep_json.clone());
            }
            let out = format!("event: nexus-sla\ndata: {ev}\n\n");
            let empty = Body::empty().into_data_stream();
            Some((
                Ok(axum::body::Bytes::from(out)),
                S {
                    inner: empty,
                    sent: st.sent,
                    hasher: Sha256::new(),
                    done: true,
                },
            ))
        }
    });
    Body::from_stream(s)
}

// =====================================================================================================================
// Profile rows CAP-1857..1864 (epistemic block): cross-slice epistemic uncertainty carried across multi-hop pipelines.
//
// `x-nexus-epistemic: 1` asks a route for its own uncertainty split. The layer hands the handler an [`EpistemicSlot`]
// (request extension); a route that can measure disagreement between its slices / branches / cells records one
// [`HopUncertainty`] there. A caller chaining calls passes the previous hop's answer back in
// `x-nexus-uncertainty-in: <mean>,<aleatoric>,<epistemic>`; the layer adds the hop's variances to it (independent hops,
// unit gain: aleatoric_out = aleatoric_in + aleatoric_hop, epistemic_out = epistemic_in + epistemic_hop; the mean is this
// hop's own estimate) and answers:
//   x-nexus-uncertainty:     mean=..;aleatoric=..;epistemic=..;sigma_aleatoric=..;sigma_epistemic=..;hops=N
//   x-nexus-uncertainty-hop: mean=..;aleatoric=..;epistemic=..;slices=K;model=<name>
// A route that recorded nothing answers `x-nexus-uncertainty: unavailable` (never a made-up zero).
// Security: inputs are caller numbers: finite, >= 0 variances, <= 1e12, at most 3 fields and 256 bytes (CWE-20); hop count
// capped at 64 (`hops` comes from `x-nexus-uncertainty-hops`); headers carry numbers only (CWE-532).
// =====================================================================================================================

/// Request header that asks for the uncertainty split.
pub const EPISTEMIC_HEADER: &str = "x-nexus-epistemic";
/// Largest accepted variance or mean magnitude in `x-nexus-uncertainty-in`.
pub const EPISTEMIC_MAX_VALUE: f64 = 1e12;

/// One hop's measured uncertainty (variances in the squared unit of `mean`).
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct HopUncertainty {
    /// This hop's estimate.
    pub mean: f64,
    /// Noise inside each slice's answer (irreducible by adding slices).
    pub aleatoric: f64,
    /// Disagreement between slices (what more slices / more coverage would remove).
    pub epistemic: f64,
    /// Slices, branches or cells that took part.
    pub slices: usize,
    /// Estimator name (`sweep-poisson-fpc`, `branch-divergence`, `cell-bald`, ...).
    pub model: &'static str,
}

/// Slot the layer puts in the request extensions; a handler records its hop here.
#[derive(Debug, Clone, Default)]
pub struct EpistemicSlot(pub Arc<Mutex<Option<HopUncertainty>>>);

impl EpistemicSlot {
    /// Records this hop (non-finite or negative values are refused and nothing is recorded, so the answer says `unavailable`).
    pub fn record(&self, h: HopUncertainty) {
        if h.mean.is_finite()
            && h.aleatoric.is_finite()
            && h.epistemic.is_finite()
            && h.aleatoric >= 0.0
            && h.epistemic >= 0.0
        {
            if let Ok(mut g) = self.0.lock() {
                *g = Some(h);
            }
        }
    }
}

/// Parses `x-nexus-uncertainty-in: <mean>,<aleatoric>,<epistemic>`.
pub fn parse_uncertainty_in(v: &str) -> Option<(f64, f64, f64)> {
    if v.len() > 256 {
        return None;
    }
    let parts: Vec<f64> = v
        .split(',')
        .map(|x| x.trim().parse::<f64>())
        .collect::<Result<_, _>>()
        .ok()?;
    let [m, a, e] = parts.as_slice() else {
        return None;
    };
    let ok = |x: f64| x.is_finite() && x.abs() <= EPISTEMIC_MAX_VALUE;
    (ok(*m) && ok(*a) && ok(*e) && *a >= 0.0 && *e >= 0.0).then_some((*m, *a, *e))
}

fn fmt_unc(mean: f64, a: f64, e: f64) -> String {
    format!("mean={mean:.12e};aleatoric={a:.12e};epistemic={e:.12e};sigma_aleatoric={:.12e};sigma_epistemic={:.12e}", a.sqrt(), e.sqrt())
}

async fn epistemic_run(st: Arc<LayerState>, mut request: Request, next: Next) -> Response {
    if hdr(request.headers(), EPISTEMIC_HEADER) != Some("1") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "epistemic_header_invalid",
            "x-nexus-epistemic must be 1",
        );
    }
    let input = match hdr(request.headers(), "x-nexus-uncertainty-in") {
        None => None,
        Some(v) => match parse_uncertainty_in(v) {
            Some(t) => Some(t),
            None => return refuse(StatusCode::BAD_REQUEST, "uncertainty_in_invalid", "x-nexus-uncertainty-in must be <mean>,<aleatoric>,<epistemic> (finite, variances >= 0, <= 1e12)"),
        },
    };
    let hops_in: u32 = match hdr(request.headers(), "x-nexus-uncertainty-hops") {
        None => u32::from(input.is_some()),
        Some(v) => match v.parse::<u32>() {
            Ok(n) if (1..=63).contains(&n) && input.is_some() => n,
            _ => {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "uncertainty_hops_invalid",
                    "x-nexus-uncertainty-hops must be 1..63 and needs x-nexus-uncertainty-in",
                )
            }
        },
    };
    let slot = EpistemicSlot::default();
    request.extensions_mut().insert(slot.clone());
    let mut resp = layer_priority(st, request, next).await;
    let hop = slot.0.lock().ok().and_then(|g| *g);
    match hop {
        Some(h) => {
            let (a_in, e_in) = input.map_or((0.0, 0.0), |(_, a, e)| (a, e));
            let out = fmt_unc(h.mean, a_in + h.aleatoric, e_in + h.epistemic);
            set(
                &mut resp,
                "x-nexus-uncertainty",
                &format!("{out};hops={}", hops_in + 1),
            );
            set(
                &mut resp,
                "x-nexus-uncertainty-hop",
                &format!(
                    "{};slices={};model={}",
                    fmt_unc(h.mean, h.aleatoric, h.epistemic),
                    h.slices,
                    h.model
                ),
            );
        }
        None => set(&mut resp, "x-nexus-uncertainty", "unavailable"),
    }
    resp
}
