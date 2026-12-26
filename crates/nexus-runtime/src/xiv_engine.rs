//! Domain XIV engine quality columns of the deep API grid (opt-in per request, shared by nexus-runtime and nexus-proxy).
//!
//! Security references in this file: CWE-22, CWE-59, CWE-345, CWE-400, CWE-89, CWE-113, CWE-276, CWE-732 (cited in the comments below).
//!
//! # Purpose
//! The cross-cutting API layer (`xiv_layer.rs`) calls into this module for six quality columns that need the engine
//! underneath rather than only HTTP plumbing. Each is selected by a request header (or an operator switch) and does
//! nothing otherwise:
//!
//! | Request header | Column | Behaviour |
//! |---|---|---|
//! | `x-nexus-wire: shm` / `x-nexus-wire-in: art_<12 hex>` | 6 | NEXUS-Wire v1 shared-memory transport: the answer bytes are written once to a content-addressed artifact `art_<first 12 hex of SHA-256>` in the operator's shared-memory folder (`NEXUS_XIV_WIRE_DIR`, e.g. a tmpfs such as `/dev/shm/...`) and the HTTP answer is only a small descriptor (`application/vnd.nexus.wire+json`); a request body can likewise be passed by artifact name instead of over the socket. The client maps the file; nothing is re-encoded. |
//! | `x-nexus-savepoint: 1` | 8 | transactional savepoint: the host's mutable state (runtime: Cognitive Git SSM state, dataset ledger, sweeps, quorums, governor, growth plane + its on-disk overlay; proxy: the SQLite-NX database) is captured before the handler; any downstream error (4xx/5xx answer, an injected fault, or a failed canary gate) restores it (`cognitive_revert`) and the outcome is journaled in a SQLite undo journal (`SAVEPOINT` / `RELEASE` / `ROLLBACK TO`). |
//! | `x-nexus-attribution: 1` | 14 | micro-cell attribution footer: the exact growth-plane cell ids (`cell_l*_k*`) and SEG 4 engram nodes the handler created, read, split, removed or activated are collected in a per-call scope and returned in `x-nexus-cells`, `x-nexus-engram-nodes` and `x-nexus-attribution` (counts + digest). |
//! | `x-nexus-backpressure: 1` (or `NEXUS_XIV_BACKPRESSURE_ALWAYS=1`) | 16 | hardware proprioception: RAM / thermal / battery headroom (`power_budget`) gives a width factor and a concurrency cap; the factor is handed to the handler (slice planners step `#B` down with it), calls above the cap and state-changing calls at the critical level (factor 0.25) are shed with `503 backpressure_shed` + `retry-after` instead of risking an OOM kill. |
//! | `x-nexus-deterministic: 1` (+ `x-nexus-seed: <u64>`) | 17 | deterministic lock: the handler runs with a fixed seed in scope, and a JSON answer is re-encoded canonically (sorted keys, every non-integer number snapped to a 2^-24 fixed-point grid with integer arithmetic and printed as its exact decimal); `x-nexus-output-digest` is the SHA-256 of those bytes, so two machines that agree on the value agree on the bytes. |
//! | `x-nexus-canary: 1` | 19 | canary regression pre-commit check: after the handler, the operator's sealed 128-prompt canary suite runs on its model; a pass-rate drop below the sealed baseline (minus tolerance) rolls the call back (savepoint) and answers `409 canary_regression`. |
//!
//! # Trust boundaries
//! Headers are caller input (the layer runs after the management guard). Artifact names, the wire folder, the
//! proprioception root, the canary suite and the fault-injection switch are operator settings, never caller paths.
//!
//! # Security controls
//! - CWE-22 / CWE-59: artifact names must match `art_[0-9a-f]{12}`; the file is opened only inside the operator folder,
//!   symlinks and non-regular files are refused; artifacts are created `0600` in a `0700` folder (Unix).
//! - CWE-345: an input artifact's SHA-256 must start with the 12 hex digits of its name (content addressing).
//! - CWE-400: artifacts <= 16 MiB, at most 256 kept per process (oldest removed), canary <= 128 prompts per call,
//!   attribution lists <= 64 ids per header, journal rows bounded.
//! - Fail closed: an unreadable artifact, an unconfigured feature, a failed snapshot or a canary error refuses the call;
//!   a failed restore is reported as `500 savepoint_restore_failed` (never a silent half-state).
//! - CWE-89: the SQLite journal uses parameterised statements only.
//! - Fault injection (`x-nexus-fault`) works only when the operator sets `NEXUS_XIV_FAULT_INJECTION=1`.
//!
//! # Dependencies
//! `tokio`, `axum`, `sha2`, `hex`, `serde_json`, `rusqlite` (all already in both crates); `crate::power_budget`.

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

/// Largest artifact passed over NEXUS-Wire (CWE-400).
pub const MAX_WIRE_BYTES: usize = 16 * 1024 * 1024;
/// Artifacts this process keeps in the wire folder before removing the oldest.
pub const MAX_WIRE_ARTIFACTS: usize = 256;
/// Prompts in the sealed canary suite (encyclopedia: "128-prompt SEG 5 canary suite").
pub const CANARY_PROMPTS: usize = 128;
/// Ids listed per attribution header.
pub const MAX_ATTRIBUTION_LIST: usize = 64;
/// Fixed-point scale of the deterministic lock: numbers are snapped to multiples of 2^-24.
pub const FIXED_FRAC_BITS: u32 = 24;
/// Rows kept in the savepoint journal.
pub const MAX_JOURNAL_ROWS: i64 = 4096;

/// Boxed future used by the host traits (no extra crate for async traits).
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Opaque host snapshot.
pub type Snapshot = Box<dyn std::any::Any + Send>;

/// The host's mutable state that a savepoint captures and restores (`cognitive_revert`).
pub trait SavepointHost: Send + Sync {
    /// Captures the state. Must not observe a half-applied handler (the layer holds the savepoint gate).
    fn snapshot(&self) -> BoxFut<'_, Result<(Snapshot, String), String>>;
    /// Restores a snapshot taken by [`SavepointHost::snapshot`].
    fn restore(&self, snap: Snapshot) -> BoxFut<'_, Result<(), String>>;
    /// Short digest of the current state (for the journal and tests).
    fn digest(&self) -> BoxFut<'_, String>;
}

/// Outcome of one canary run.
#[derive(Debug, Clone, PartialEq)]
pub struct CanaryOutcome {
    /// Whether the gate passed (rate + tolerance >= baseline).
    pub passed: bool,
    /// Pass rate on this run.
    pub pass_rate: f32,
    /// Sealed baseline.
    pub baseline: f32,
    /// Number of prompts run.
    pub prompts: usize,
    /// Sealed suite hash.
    pub sealed_sha256: String,
}

/// Runs the operator's sealed canary suite on the current model state.
pub trait CanaryRunner: Send + Sync {
    /// Runs every prompt and gates against the sealed baseline.
    fn run(&self) -> BoxFut<'_, Result<CanaryOutcome, String>>;
}

// ---------------------------------------------------------------------------------------------------------------------
// Per-call scopes (attribution, seed, width factor)
// ---------------------------------------------------------------------------------------------------------------------

/// What one call touched (column 14).
#[derive(Debug, Default, Clone)]
pub struct Attribution {
    /// Growth-plane cell ids, in first-touch order, deduplicated.
    pub cells: Vec<String>,
    /// SEG 4 engram nodes (`seg4:<pack>` or `seg4:<pack>#<key>`), deduplicated.
    pub engrams: Vec<String>,
    seen: BTreeSet<String>,
}

impl Attribution {
    fn push(&mut self, cell: bool, id: &str) {
        // SECURITY: ids are bounded and allow-listed before they can reach a header (CWE-113 header injection).
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-#".contains(&b))
        {
            return;
        }
        if self.seen.len() >= 4096
            || !self
                .seen
                .insert(format!("{}{id}", if cell { 'c' } else { 'e' }))
        {
            return;
        }
        if cell {
            self.cells.push(id.to_string())
        } else {
            self.engrams.push(id.to_string())
        }
    }
}

/// Per-call context carried by the scope.
#[derive(Clone)]
pub struct CallCtx {
    attribution: Option<Arc<Mutex<Attribution>>>,
    seed: Option<u64>,
    width_factor: f32,
    avail_mb: Option<f64>,
}

impl Default for CallCtx {
    fn default() -> Self {
        Self {
            attribution: None,
            seed: None,
            width_factor: 1.0,
            avail_mb: None,
        }
    }
}

tokio::task_local! {
    static CTX: CallCtx;
}

thread_local! {
    static BLOCKING_CTX: std::cell::RefCell<Option<CallCtx>> = const { std::cell::RefCell::new(None) };
}

fn with_ctx<T>(f: impl Fn(&CallCtx) -> T) -> Option<T> {
    if let Ok(v) = CTX.try_with(|c| f(c)) {
        return Some(v);
    }
    BLOCKING_CTX.with(|b| b.borrow().as_ref().map(&f))
}

/// The current call's context, to hand to a blocking thread.
pub fn current_ctx() -> Option<CallCtx> {
    with_ctx(|c| c.clone())
}

/// `tokio::task::spawn_blocking` that carries the per-call scope (attribution, seed, width factor) into the blocking thread.
pub fn spawn_blocking<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let ctx = current_ctx();
    tokio::task::spawn_blocking(move || {
        BLOCKING_CTX.with(|b| *b.borrow_mut() = ctx);
        let out = f();
        BLOCKING_CTX.with(|b| *b.borrow_mut() = None);
        out
    })
}

/// Records that the current call touched growth-plane cell `id` (no-op outside an attribution scope).
pub fn touch_cell(id: &str) {
    with_ctx(|c| {
        if let Some(a) = &c.attribution {
            a.lock().unwrap_or_else(|p| p.into_inner()).push(true, id);
        }
    });
}

/// Records that the current call touched SEG 4 engram node `id` (`<pack>` or `<pack>#<key>`).
pub fn touch_engram(id: &str) {
    let tagged = format!("seg4:{id}");
    with_ctx(|c| {
        if let Some(a) = &c.attribution {
            a.lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(false, &tagged);
        }
    });
}

/// Seed fixed by `x-nexus-deterministic` for this call, if any.
pub fn det_seed() -> Option<u64> {
    with_ctx(|c| c.seed).flatten()
}

/// Width factor (0.25..=1.0) from the proprioception reading of this call; 1.0 outside backpressure mode.
pub fn width_factor() -> f32 {
    with_ctx(|c| c.width_factor).unwrap_or(1.0)
}

/// Available RAM (MiB) the proprioception probe read for this call, if backpressure mode is on and it was measured.
pub fn proprio_available_mb() -> Option<f64> {
    with_ctx(|c| c.avail_mb).flatten()
}

// ---------------------------------------------------------------------------------------------------------------------
// Options parsed from the request
// ---------------------------------------------------------------------------------------------------------------------

/// Engine-quality options of one request.
#[derive(Debug, Default, Clone)]
pub struct Opts {
    /// Column 6: answer over the wire folder.
    pub wire_out: bool,
    /// Column 6: request body taken from this artifact.
    pub wire_in: Option<String>,
    /// Column 8.
    pub savepoint: bool,
    /// Column 8 testing: fail after the handler (operator-enabled only).
    pub fault: bool,
    /// Column 14.
    pub attribution: bool,
    /// Column 16.
    pub backpressure: bool,
    /// Column 17: Some(seed).
    pub deterministic: Option<u64>,
    /// Column 19.
    pub canary: bool,
}

impl Opts {
    /// True when any engine quality is requested (or the operator turned backpressure on for every call).
    pub fn any(&self) -> bool {
        self.wire_out
            || self.wire_in.is_some()
            || self.savepoint
            || self.fault
            || self.attribution
            || self.backpressure
            || self.deterministic.is_some()
            || self.canary
    }
}

/// Request headers that make the layer engage for these columns.
pub fn wants(h: &HeaderMap) -> bool {
    [
        "x-nexus-wire",
        "x-nexus-wire-in",
        "x-nexus-savepoint",
        "x-nexus-fault",
        "x-nexus-attribution",
        "x-nexus-backpressure",
        "x-nexus-deterministic",
        "x-nexus-canary",
    ]
    .iter()
    .any(|k| h.contains_key(*k))
}

fn hv<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k).and_then(|v| v.to_str().ok())
}

/// Machine-readable refusal in the layer's error shape.
pub fn refuse(status: StatusCode, code: &str, msg: &str) -> Response {
    let body = serde_json::json!({"error": {"code": code, "message": msg}}).to_string();
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

fn set(h: &mut HeaderMap, k: &'static str, v: &str) {
    if let Ok(v) = HeaderValue::from_str(v) {
        h.insert(HeaderName::from_static(k), v);
    }
}

/// Valid NEXUS-Wire artifact name (`art_` + 12 lower-case hex).
pub fn art_name_ok(n: &str) -> bool {
    n.len() == 16
        && n.starts_with("art_")
        && n[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Content-addressed artifact name for `bytes`.
pub fn art_name(bytes: &[u8]) -> String {
    format!("art_{}", &hex::encode(Sha256::digest(bytes))[..12])
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

/// Engine-quality state held by the layer.
pub struct EngineState {
    wire_dir: Mutex<Option<PathBuf>>,
    wire_written: Mutex<VecDeque<PathBuf>>,
    host: Mutex<Option<Arc<dyn SavepointHost>>>,
    gate: Arc<tokio::sync::Mutex<()>>,
    journal: Mutex<Option<rusqlite::Connection>>,
    fault_injection: AtomicBool,
    proprio_root: Mutex<Option<PathBuf>>,
    cores: AtomicUsize,
    backpressure_always: AtomicBool,
    bp_inflight: Arc<AtomicUsize>,
    canary: Mutex<Option<Arc<dyn CanaryRunner>>>,
}

impl Default for EngineState {
    fn default() -> Self {
        Self::from_env()
    }
}

impl EngineState {
    /// Reads `NEXUS_XIV_WIRE_DIR`, `NEXUS_XIV_FAULT_INJECTION`, `NEXUS_XIV_PROPRIO_ROOT`, `NEXUS_XIV_BACKPRESSURE_ALWAYS`.
    pub fn from_env() -> Self {
        let s = Self {
            wire_dir: Mutex::new(None),
            wire_written: Mutex::new(VecDeque::new()),
            host: Mutex::new(None),
            gate: Arc::new(tokio::sync::Mutex::new(())),
            journal: Mutex::new(None),
            fault_injection: AtomicBool::new(
                std::env::var("NEXUS_XIV_FAULT_INJECTION").is_ok_and(|v| v == "1"),
            ),
            proprio_root: Mutex::new(
                std::env::var("NEXUS_XIV_PROPRIO_ROOT")
                    .ok()
                    .map(PathBuf::from),
            ),
            cores: AtomicUsize::new(
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
            ),
            backpressure_always: AtomicBool::new(
                std::env::var("NEXUS_XIV_BACKPRESSURE_ALWAYS").is_ok_and(|v| v == "1"),
            ),
            bp_inflight: Arc::new(AtomicUsize::new(0)),
            canary: Mutex::new(None),
        };
        if let Ok(d) = std::env::var("NEXUS_XIV_WIRE_DIR") {
            if let Err(e) = s.set_wire_dir(Path::new(&d)) {
                eprintln!("xiv_engine: NEXUS-Wire folder not usable: {e}");
            }
        }
        if let Ok(p) = std::env::var("NEXUS_XIV_SAVEPOINT_JOURNAL") {
            if let Err(e) = s.open_journal(Path::new(&p)) {
                eprintln!("xiv_engine: savepoint journal not usable: {e}");
            }
        }
        s
    }

    /// Operator: sets the NEXUS-Wire folder (created `0700` on Unix).
    pub fn set_wire_dir(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|_| "cannot create the wire folder".to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // SECURITY: owner-only folder so other local users cannot read or plant artifacts (CWE-276, CWE-732).
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| "cannot restrict the wire folder".to_string())?;
        }
        *self.wire_dir.lock().unwrap() = Some(dir.to_path_buf());
        Ok(())
    }

    /// The configured wire folder.
    pub fn wire_dir(&self) -> Option<PathBuf> {
        self.wire_dir.lock().unwrap().clone()
    }

    /// Host side: installs the savepoint participant (runtime state or proxy database).
    pub fn set_savepoint_host(&self, host: Arc<dyn SavepointHost>) {
        *self.host.lock().unwrap() = Some(host);
    }

    /// Current host state digest (None without a host).
    pub async fn host_digest(&self) -> Option<String> {
        let h = self.host.lock().unwrap().clone()?;
        Some(h.digest().await)
    }

    /// Operator: opens (or creates) the SQLite undo journal; without one an in-memory journal is used.
    pub fn open_journal(&self, path: &Path) -> Result<(), String> {
        let c = rusqlite::Connection::open(path)
            .map_err(|_| "cannot open the savepoint journal".to_string())?;
        Self::init_journal(&c)?;
        *self.journal.lock().unwrap() = Some(c);
        Ok(())
    }

    fn init_journal(c: &rusqlite::Connection) -> Result<(), String> {
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS xiv_savepoints (id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, method TEXT NOT NULL, \
             path TEXT NOT NULL, before_digest TEXT NOT NULL, after_digest TEXT, outcome TEXT NOT NULL, reason TEXT);",
        )
        .map_err(|_| "cannot create the journal table".to_string())
    }

    /// Operator: turns fault injection on or off (`x-nexus-fault` is refused while off).
    pub fn set_fault_injection(&self, on: bool) {
        self.fault_injection.store(on, Ordering::SeqCst);
    }

    /// Operator / tests: proprioception root laid out like `/` (`proc/meminfo`, `sys/class/...`), and core count.
    pub fn set_proprio(&self, root: Option<PathBuf>, cores: usize) {
        *self.proprio_root.lock().unwrap() = root;
        self.cores.store(cores.max(1), Ordering::SeqCst);
    }

    /// Operator: backpressure for every call without a header.
    pub fn set_backpressure_always(&self, on: bool) {
        self.backpressure_always.store(on, Ordering::SeqCst);
    }

    /// True when an operator switch makes the layer engage on every call.
    pub fn always(&self) -> bool {
        self.backpressure_always.load(Ordering::SeqCst)
    }

    /// Host side: installs the canary runner (the operator's sealed suite on its model).
    pub fn set_canary(&self, runner: Option<Arc<dyn CanaryRunner>>) {
        *self.canary.lock().unwrap() = runner;
    }

    /// Journal rows (newest last), for `GET /v1/nexus/layer/savepoints` and tests.
    pub fn journal_rows(&self, limit: usize) -> Vec<serde_json::Value> {
        let g = self.journal.lock().unwrap();
        let c = match g.as_ref() {
            Some(c) => c,
            None => return Vec::new(),
        };
        let mut out = Vec::new();
        if let Ok(mut s) = c.prepare("SELECT id, at_ms, method, path, before_digest, after_digest, outcome, reason FROM xiv_savepoints ORDER BY id DESC LIMIT ?1") {
            let rows = s.query_map(rusqlite::params![limit.min(1024) as i64], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?, "at_ms": r.get::<_, i64>(1)?, "method": r.get::<_, String>(2)?, "path": r.get::<_, String>(3)?,
                    "before_digest": r.get::<_, String>(4)?, "after_digest": r.get::<_, Option<String>>(5)?, "outcome": r.get::<_, String>(6)?,
                    "reason": r.get::<_, Option<String>>(7)?,
                }))
            });
            if let Ok(rows) = rows {
                out.extend(rows.flatten());
            }
        }
        out.reverse();
        out
    }

    /// Parses and validates this request's engine-quality headers (fail closed on anything malformed).
    pub fn parse(&self, h: &HeaderMap, method: &str) -> Result<Opts, Response> {
        let mut o = Opts::default();
        let flag = |k: &str, code: &str| -> Result<bool, Response> {
            match hv(h, k) {
                None => Ok(false),
                Some("1") => Ok(true),
                Some(_) => Err(refuse(
                    StatusCode::BAD_REQUEST,
                    code,
                    &format!("{k} must be 1"),
                )),
            }
        };
        o.wire_out = match hv(h, "x-nexus-wire") {
            None => false,
            Some("shm") => true,
            Some(_) => {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    "wire_header_invalid",
                    "x-nexus-wire must be shm",
                ))
            }
        };
        if let Some(n) = hv(h, "x-nexus-wire-in") {
            if !art_name_ok(n) {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    "wire_in_invalid",
                    "x-nexus-wire-in must be art_ followed by 12 lower-case hex digits",
                ));
            }
            if method != "POST" {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    "wire_in_invalid",
                    "x-nexus-wire-in needs a POST",
                ));
            }
            o.wire_in = Some(n.to_string());
        }
        if (o.wire_out || o.wire_in.is_some()) && self.wire_dir().is_none() {
            return Err(refuse(
                StatusCode::NOT_IMPLEMENTED,
                "wire_not_configured",
                "no NEXUS-Wire shared-memory folder is configured on this server",
            ));
        }
        o.savepoint = flag("x-nexus-savepoint", "savepoint_header_invalid")?;
        o.fault = match hv(h, "x-nexus-fault") {
            None => false,
            Some("after-handler") if self.fault_injection.load(Ordering::SeqCst) => true,
            Some("after-handler") => {
                return Err(refuse(
                    StatusCode::FORBIDDEN,
                    "fault_injection_disabled",
                    "fault injection is not enabled on this server",
                ))
            }
            Some(_) => {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    "fault_header_invalid",
                    "x-nexus-fault must be after-handler",
                ))
            }
        };
        o.attribution = flag("x-nexus-attribution", "attribution_header_invalid")?;
        o.backpressure =
            flag("x-nexus-backpressure", "backpressure_header_invalid")? || self.always();
        let det = flag("x-nexus-deterministic", "deterministic_header_invalid")?;
        let seed = match hv(h, "x-nexus-seed") {
            None => 0,
            Some(s) => match s.parse::<u64>() {
                Ok(v) if s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()) => v,
                _ => {
                    return Err(refuse(
                        StatusCode::BAD_REQUEST,
                        "seed_invalid",
                        "x-nexus-seed must be a decimal u64",
                    ))
                }
            },
        };
        o.deterministic = det.then_some(seed);
        o.canary = flag("x-nexus-canary", "canary_header_invalid")?;
        if (o.savepoint || o.canary) && self.host.lock().unwrap().is_none() {
            return Err(refuse(
                StatusCode::NOT_IMPLEMENTED,
                "savepoint_not_configured",
                "this server has no savepoint participant",
            ));
        }
        if o.canary && self.canary.lock().unwrap().is_none() {
            return Err(refuse(
                StatusCode::NOT_IMPLEMENTED,
                "canary_not_configured",
                "no sealed canary suite is installed on this server",
            ));
        }
        Ok(o)
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Column 16: proprioception backpressure
    // -----------------------------------------------------------------------------------------------------------------

    /// Admission under backpressure. Returns the in-flight guard and the per-call context, or a `503` shed answer.
    pub fn admit(
        &self,
        o: &Opts,
        method: &str,
    ) -> Result<(Option<InflightGuard>, CallCtx, Option<String>), Response> {
        let mut ctx = CallCtx {
            seed: o.deterministic,
            ..CallCtx::default()
        };
        if o.attribution {
            ctx.attribution = Some(Arc::new(Mutex::new(Attribution::default())));
        }
        if !o.backpressure {
            return Ok((None, ctx, None));
        }
        let root = self.proprio_root.lock().unwrap().clone();
        let head = match &root {
            Some(r) => crate::power_budget::read_headroom_from(r),
            None => crate::power_budget::read_headroom(),
        };
        let sc = crate::power_budget::scale(&head, self.cores.load(Ordering::SeqCst));
        let level = if sc.width_factor >= 1.0 {
            0
        } else if sc.width_factor >= 0.75 {
            1
        } else if sc.width_factor >= 0.5 {
            2
        } else {
            3
        };
        let free = match (head.ram_available_mb, head.ram_total_mb) {
            (Some(a), Some(t)) if t > 0 => format!("{:.3}", a as f64 / t as f64),
            _ => "unknown".into(),
        };
        let note = format!(
            "factor={:.2};level={level};ram_free={free};concurrency={};measured={}",
            sc.width_factor, sc.max_concurrency, head.measured
        );
        let shed = |why: &str| {
            let mut r = refuse(StatusCode::SERVICE_UNAVAILABLE, "backpressure_shed", why);
            set(
                r.headers_mut(),
                "retry-after",
                if level >= 3 { "5" } else { "1" },
            );
            set(r.headers_mut(), "x-nexus-proprioception", &note);
            r
        };
        // SECURITY: at the critical level a state-changing call is shed rather than risking an OOM kill (CWE-400, NIST SC-5, SC-6).
        if level >= 3 && method != "GET" {
            return Err(shed(
                "the machine is at critical memory, thermal or battery headroom; retry later",
            ));
        }
        let n = self.bp_inflight.fetch_add(1, Ordering::SeqCst) + 1;
        let guard = InflightGuard(Arc::clone(&self.bp_inflight));
        if n > sc.max_concurrency {
            drop(guard);
            return Err(shed(
                "too many calls in flight for the current headroom; retry later",
            ));
        }
        ctx.width_factor = sc.width_factor;
        ctx.avail_mb = head.ram_available_mb.map(|v| v as f64);
        Ok((Some(guard), ctx, Some(note)))
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Column 6: NEXUS-Wire
    // -----------------------------------------------------------------------------------------------------------------

    /// Reads the request body from a wire artifact (the HTTP body must be empty).
    pub fn wire_in(&self, name: &str, http_body_len: usize) -> Result<Vec<u8>, Response> {
        if http_body_len != 0 {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "wire_in_with_body",
                "send either a body or x-nexus-wire-in, not both",
            ));
        }
        let dir = self.wire_dir().ok_or_else(|| {
            refuse(
                StatusCode::NOT_IMPLEMENTED,
                "wire_not_configured",
                "no NEXUS-Wire folder",
            )
        })?;
        let p = dir.join(name);
        // SECURITY: no symlinks or special files (CWE-59); bounded size (CWE-400).
        let md = std::fs::symlink_metadata(&p).map_err(|_| {
            refuse(
                StatusCode::NOT_FOUND,
                "wire_artifact_missing",
                "no such artifact in the wire folder",
            )
        })?;
        if !md.file_type().is_file() || md.len() as usize > MAX_WIRE_BYTES {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "wire_artifact_invalid",
                "the artifact is not a regular file of at most 16 MiB",
            ));
        }
        let b = std::fs::read(&p).map_err(|_| {
            refuse(
                StatusCode::NOT_FOUND,
                "wire_artifact_missing",
                "the artifact could not be read",
            )
        })?;
        // SECURITY: content addressing: the name must match the bytes (CWE-345).
        if art_name(&b) != name {
            return Err(refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "wire_artifact_tampered",
                "the artifact bytes do not match its name",
            ));
        }
        Ok(b)
    }

    /// Writes `bytes` as a content-addressed artifact and returns its name.
    pub fn wire_write(&self, bytes: &[u8]) -> Result<String, String> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err("answer too large for the wire".into());
        }
        let dir = self.wire_dir().ok_or("no wire folder")?;
        let name = art_name(bytes);
        let target = dir.join(&name);
        if std::fs::read(&target).map(|b| b == bytes).unwrap_or(false) {
            return Ok(name);
        }
        let tmp = dir.join(format!(".tmp-{}-{}", name, std::process::id()));
        {
            use std::io::Write;
            let mut oo = std::fs::OpenOptions::new();
            oo.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // SECURITY: owner-only artifact (CWE-276).
                oo.mode(0o600);
            }
            let mut f = oo.open(&tmp).map_err(|_| "cannot create the artifact")?;
            f.write_all(bytes)
                .map_err(|_| "cannot write the artifact")?;
            f.sync_data().ok();
        }
        // Atomic publish: a reader never sees a half-written artifact.
        std::fs::rename(&tmp, &target).map_err(|_| "cannot publish the artifact")?;
        let mut w = self.wire_written.lock().unwrap();
        w.push_back(target);
        while w.len() > MAX_WIRE_ARTIFACTS {
            if let Some(old) = w.pop_front() {
                let _ = std::fs::remove_file(old);
            }
        }
        Ok(name)
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Columns 8 + 19: savepoint, canary
    // -----------------------------------------------------------------------------------------------------------------

    /// Opens a savepoint when columns 8 or 19 ask for one (serialises savepoint calls with the gate).
    pub async fn begin(
        &self,
        o: &Opts,
        method: &str,
        path: &str,
    ) -> Result<Option<Savepoint>, Response> {
        if !(o.savepoint || o.canary) {
            return Ok(None);
        }
        let host = self.host.lock().unwrap().clone().ok_or_else(|| {
            refuse(
                StatusCode::NOT_IMPLEMENTED,
                "savepoint_not_configured",
                "no savepoint participant",
            )
        })?;
        let guard = Arc::clone(&self.gate).lock_owned().await;
        let (snap, digest) = host.snapshot().await.map_err(|_| {
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "savepoint_failed",
                "the state could not be captured; nothing was run",
            )
        })?;
        let row = self.journal_open(method, path, &digest);
        Ok(Some(Savepoint {
            _guard: guard,
            host,
            snap: Some(snap),
            before: digest,
            row,
        }))
    }

    fn with_journal<T>(&self, f: impl FnOnce(&mut rusqlite::Connection) -> Option<T>) -> Option<T> {
        let mut g = self.journal.lock().unwrap();
        if g.is_none() {
            let c = rusqlite::Connection::open_in_memory().ok()?;
            Self::init_journal(&c).ok()?;
            *g = Some(c);
        }
        f(g.as_mut()?)
    }

    fn journal_open(&self, method: &str, path: &str, before: &str) -> Option<i64> {
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.with_journal(|c| {
            // SECURITY: parameterised statements only (CWE-89). The open row is committed before the handler runs, so a crash
            // mid-call leaves an `open` row naming the pre-image digest (undo journal).
            c.execute("INSERT INTO xiv_savepoints (at_ms, method, path, before_digest, outcome) VALUES (?1, ?2, ?3, ?4, 'open')", rusqlite::params![at, method, path, before]).ok()?;
            let id = c.last_insert_rowid();
            c.execute("DELETE FROM xiv_savepoints WHERE id <= ?1", rusqlite::params![id - MAX_JOURNAL_ROWS]).ok();
            Some(id)
        })
    }

    fn journal_close(&self, row: Option<i64>, outcome: &str, after: &str, reason: Option<&str>) {
        let Some(id) = row else { return };
        self.with_journal(|c| {
            // SQLite SAVEPOINT around the outcome update: the row and its outcome change together or not at all.
            let tx = c.savepoint().ok()?;
            tx.execute("UPDATE xiv_savepoints SET outcome = ?1, after_digest = ?2, reason = ?3 WHERE id = ?4", rusqlite::params![outcome, after, reason, id]).ok()?;
            tx.commit().ok()
        });
    }

    /// Runs the canary gate (column 19).
    pub async fn run_canary(&self) -> Result<CanaryOutcome, String> {
        let r = self.canary.lock().unwrap().clone().ok_or("no canary")?;
        r.run().await
    }

    /// Closes a savepoint: commit when `failure` is None, else restore the snapshot (`cognitive_revert`).
    /// Returns the header value describing the outcome, or an error answer when the restore itself failed.
    pub async fn close(
        &self,
        mut sp: Savepoint,
        failure: Option<&str>,
    ) -> Result<String, Response> {
        match failure {
            None => {
                let after = sp.host.digest().await;
                self.journal_close(sp.row, "committed", &after, None);
                Ok(format!(
                    "committed;before={};after={after}",
                    short(&sp.before)
                ))
            }
            Some(why) => {
                let snap = sp.snap.take().expect("snapshot taken once");
                // Profile rows 1817..1824: the recovery time is measured and reported (`restore_us`), not assumed.
                let t_restore = std::time::Instant::now();
                match sp.host.restore(snap).await {
                    Ok(()) => {
                        let restore_us = t_restore.elapsed().as_micros();
                        let after = sp.host.digest().await;
                        let ok = after == sp.before;
                        self.journal_close(
                            sp.row,
                            if ok {
                                "rolled_back"
                            } else {
                                "rollback_mismatch"
                            },
                            &after,
                            Some(why),
                        );
                        if !ok {
                            return Err(refuse(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "savepoint_restore_failed",
                                "the state could not be restored exactly",
                            ));
                        }
                        Ok(format!(
                            "rolled-back;reason={why};state={};restore_us={restore_us}",
                            short(&after)
                        ))
                    }
                    Err(_) => {
                        self.journal_close(sp.row, "restore_failed", "", Some(why));
                        Err(refuse(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "savepoint_restore_failed",
                            "the state could not be restored",
                        ))
                    }
                }
            }
        }
    }
}

fn short(d: &str) -> &str {
    &d[..d.len().min(16)]
}

/// Holds a slot of the backpressure in-flight counter.
pub struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An open savepoint. Dropping it without [`EngineState::close`] keeps the handler's changes (e.g. the client went away
/// mid-call): the journal row stays `open`, which marks the call for review.
pub struct Savepoint {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    host: Arc<dyn SavepointHost>,
    snap: Option<Snapshot>,
    before: String,
    row: Option<i64>,
}

/// Runs `fut` inside the per-call scope; returns its output and what it touched.
pub async fn scoped<F: Future>(ctx: CallCtx, fut: F) -> (F::Output, Option<Attribution>) {
    let a = ctx.attribution.clone();
    let out = CTX.scope(ctx, fut).await;
    (
        out,
        a.map(|a| a.lock().unwrap_or_else(|p| p.into_inner()).clone()),
    )
}

/// Writes the attribution footer headers (column 14).
pub fn attribution_headers(h: &mut HeaderMap, a: &Attribution) {
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.iter()
                .take(MAX_ATTRIBUTION_LIST)
                .cloned()
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    set(h, "x-nexus-cells", &list(&a.cells));
    set(h, "x-nexus-engram-nodes", &list(&a.engrams));
    let mut d = Sha256::new();
    for c in &a.cells {
        d.update(c.as_bytes());
        d.update(b"\n");
    }
    d.update(b"--\n");
    for e in &a.engrams {
        d.update(e.as_bytes());
        d.update(b"\n");
    }
    let trunc = a.cells.len() > MAX_ATTRIBUTION_LIST || a.engrams.len() > MAX_ATTRIBUTION_LIST;
    set(
        h,
        "x-nexus-attribution",
        &format!(
            "cells={};engrams={};truncated={trunc};digest={}",
            a.cells.len(),
            a.engrams.len(),
            &hex::encode(d.finalize())[..16]
        ),
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Column 17: canonical fixed-point encoding
// ---------------------------------------------------------------------------------------------------------------------

/// Exact decimal of `q / 2^FIXED_FRAC_BITS` using integer arithmetic only (bit-identical on every platform).
pub fn fixed_decimal(q: i128) -> String {
    let neg = q < 0;
    let a = q.unsigned_abs();
    let one = 1u128 << FIXED_FRAC_BITS;
    let whole = a / one;
    let frac = a % one;
    // frac / 2^24 = frac * 5^24 / 10^24: an exact 24-digit decimal fraction.
    let digits = frac * 5u128.pow(FIXED_FRAC_BITS);
    let mut s = if neg && a != 0 {
        format!("-{whole}")
    } else {
        whole.to_string()
    };
    if digits != 0 {
        let f = format!("{digits:024}");
        s.push('.');
        s.push_str(f.trim_end_matches('0'));
    }
    s
}

/// Snaps a finite float to the fixed-point grid (round half to even; IEEE multiply by a power of two is exact).
pub fn to_fixed(x: f64) -> Option<i128> {
    if !x.is_finite() || x.abs() >= 2f64.powi(100) {
        return None;
    }
    Some((x * (1u64 << FIXED_FRAC_BITS) as f64).round_ties_even() as i128)
}

fn canon_into(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                match n.as_f64().and_then(to_fixed) {
                    Some(q) => out.push_str(&fixed_decimal(q)),
                    None => out.push_str("null"),
                }
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into()))
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canon_into(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()));
                out.push(':');
                canon_into(&m[*k], out);
            }
            out.push('}');
        }
    }
}

/// Canonical bytes of a JSON answer (None when the bytes are not JSON: those are locked as-is).
pub fn canonical_json(bytes: &[u8]) -> Option<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let mut s = String::with_capacity(bytes.len());
    canon_into(&v, &mut s);
    Some(s.into_bytes())
}

/// Keys that are wall-clock or process-memory measurements. A locked answer is the *result* of a call, so a locked
/// stream leaves them out; an unlocked call still reports them.
const STREAM_MEASUREMENT_KEYS: [&str; 3] =
    ["elapsed_ms", "peak_rss_growth_bytes", "within_ram_ceiling"];

/// Canonical form of one JSON document of a stream, or `None` when it is not JSON. A progress document
/// (`phase: hash` without the final digest) is sent on a timer, so it is not part of the locked answer: `Some(None)`.
fn canonical_stream_doc(text: &str) -> Option<Option<String>> {
    let mut v: serde_json::Value = serde_json::from_str(text).ok()?;
    if let Some(o) = v.as_object_mut() {
        if o.get("phase").and_then(|p| p.as_str()) == Some("hash") && !o.contains_key("sha256") {
            return Some(None);
        }
        for k in STREAM_MEASUREMENT_KEYS {
            o.remove(k);
        }
    }
    let mut s = String::with_capacity(text.len());
    canon_into(&v, &mut s);
    Some(Some(s))
}

/// Canonical form of a whole stored stream (quality 17 on SSE and NDJSON answers): every JSON document is written in
/// the canonical fixed-point form, keep-alive comments and timer-driven progress frames are dropped, and the frames
/// keep their order. `None` for any other media type, or when a document is not JSON (the answer is then `raw`).
pub fn canonical_stream(content_type: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut out = String::with_capacity(text.len());
    if content_type.starts_with("text/event-stream") {
        for frame in text.split("\n\n").filter(|f| !f.is_empty()) {
            let mut event = None;
            let mut data = Vec::new();
            for line in frame.lines() {
                if let Some(v) = line.strip_prefix("event:") {
                    event = Some(v.trim());
                } else if let Some(v) = line.strip_prefix("data:") {
                    data.push(v.strip_prefix(' ').unwrap_or(v));
                }
            }
            if data.is_empty() {
                continue;
            }
            let Some(doc) = canonical_stream_doc(&data.join("\n"))? else {
                continue;
            };
            if let Some(e) = event {
                out.push_str("event: ");
                out.push_str(e);
                out.push('\n');
            }
            out.push_str("data: ");
            out.push_str(&doc);
            out.push_str("\n\n");
        }
    } else if content_type.starts_with("application/x-ndjson") {
        for line in text.lines().filter(|l| !l.is_empty()) {
            if let Some(doc) = canonical_stream_doc(line)? {
                out.push_str(&doc);
                out.push('\n');
            }
        }
    } else {
        return None;
    }
    Some(out.into_bytes())
}

/// Applies the deterministic lock to an answer: canonical body (JSON, SSE or NDJSON) and its digest headers.
pub fn lock_answer(h: &mut HeaderMap, body: &mut Vec<u8>, seed: u64) {
    let canon = canonical_json(body).or_else(|| {
        let ct = h
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())?;
        canonical_stream(ct, body)
    });
    let kind = if let Some(c) = canon {
        *body = c;
        h.remove(axum::http::header::CONTENT_LENGTH);
        "fixed-q24"
    } else {
        "raw"
    };
    set(h, "x-nexus-deterministic", kind);
    set(h, "x-nexus-seed", &seed.to_string());
    set(
        h,
        "x-nexus-output-digest",
        &hex::encode(Sha256::digest(&body[..])),
    );
}

/// Builds the NEXUS-Wire descriptor answer for an answer already written as `art`.
pub fn wire_descriptor(
    art: &str,
    bytes: &[u8],
    status: u16,
    content_type: Option<&str>,
    req_sha: &[u8; 32],
) -> Vec<u8> {
    serde_json::json!({
        "wire": "nexus-wire-v1", "transport": "shm-file", "art": art, "len": bytes.len(),
        "sha256": hex::encode(Sha256::digest(bytes)), "status": status, "content_type": content_type,
        "request_sha256": hex::encode(req_sha),
    })
    .to_string()
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_point_is_exact_and_platform_free() {
        assert_eq!(fixed_decimal(to_fixed(1.0).unwrap()), "1");
        assert_eq!(fixed_decimal(to_fixed(-0.5).unwrap()), "-0.5");
        assert_eq!(
            fixed_decimal(to_fixed(0.1).unwrap()),
            "0.100000023841857910156250".trim_end_matches('0')
        );
        // One ulp of noise around 1.0 collapses to the same bytes.
        assert_eq!(to_fixed(1.0), to_fixed(1.0 + f64::EPSILON));
        assert_eq!(to_fixed(1.0), to_fixed(1.0 - f64::EPSILON / 2.0));
        assert_eq!(
            canonical_json(br#"{"b":1.0000000000000002,"a":[2,0.5]}"#).unwrap(),
            br#"{"a":[2,0.5],"b":1}"#.to_vec()
        );
    }

    #[test]
    fn art_names() {
        assert!(art_name_ok(&art_name(b"x")));
        assert!(!art_name_ok("art_../../etc00"));
        assert!(!art_name_ok("art_ABCDEF012345"));
    }
}
