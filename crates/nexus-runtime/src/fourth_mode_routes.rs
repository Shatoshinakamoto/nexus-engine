// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_routes.rs
// @security NIST SP 800-53 AC-3 / SI-10 / SC-13 / AU-10, OWASP API Security Top 10 (API4, API8),
//           OWASP ASVS L2 V5.1, CWE-20 / CWE-306 / CWE-400 / CWE-94
// Purpose: Fourth mode Domain XIV developer API routes for Domain IX (2026-12-07, opt-in):
//            POST /v1/nexus/contracts/trap          register a custom <COMPUTE_TRAP> (CAP-542)
//            GET  /v1/nexus/contracts/trap          list registered traps
//            POST /v1/nexus/contracts/trap/invoke   run one trap, timed, with a signed receipt
//            POST /v1/nexus/verify/proof            standalone verification oracle (CAP-548)
//            GET  /v1/nexus/verify/key              the oracle's ECDSA P-256 public key
// Inputs:  JSON bodies from local clients (UNTRUSTED).
// Outputs: JSON results with `nexus_proof_receipt` objects signed by a per-process key.
// Security controls:
//   - CWE-306: every POST here is in the server's management prefix list, so when a
//     management token is configured the routes require it (`server.rs`).
//   - CWE-94: a custom trap is a declarative arithmetic template over named numeric
//     parameters, evaluated by the bounded recursive-descent evaluator; no code, WASI or
//     dynamic library is ever loaded. Names, parameters and expressions are allow-listed.
//   - CWE-400: at most 256 traps, 8 parameters, 512-byte expressions; every oracle has its
//     own input caps (see fourth_mode_traps.rs).
//   - NIST AU-10: verdicts carry ECDSA P-256 receipts; the key is generated from the OS RNG
//     at first use and never leaves the process (limit: receipts do not survive a restart's
//     key change; the key route lets clients pin the current key).
// Dependencies: fourth_mode_traps, fourth_mode_typed_output, fourth_mode_domains (SAT),
//          fourth_mode (math evaluator), axum, serde_json.
// =============================================================================

use crate::error::RuntimeError;
use crate::fourth_mode_traps as traps;
use crate::fourth_mode_typed_output::{self as typed, NxSigner, ProofReceipt};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

type ApiResult = std::result::Result<Json<Value>, crate::server::ApiError>;

fn bad(msg: impl Into<String>) -> crate::server::ApiError {
    crate::server::ApiError(RuntimeError::InvalidInput(msg.into()))
}

/// The per-process ECDSA P-256 key that signs oracle receipts and identity headers (CAP-395).
pub(crate) fn process_signer() -> Option<&'static NxSigner> {
    static S: OnceLock<Option<NxSigner>> = OnceLock::new();
    S.get_or_init(|| NxSigner::generate().ok()).as_ref()
}

fn signer() -> std::result::Result<&'static NxSigner, crate::server::ApiError> {
    process_signer().ok_or_else(|| bad("signing key unavailable"))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// =============================================================================
// CAP-542: custom trap registry
// =============================================================================

/// A registered declarative trap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomTrap {
    pub name: String,
    pub params: Vec<String>,
    pub expression: String,
    #[serde(default)]
    pub description: String,
}

/// Most traps one process keeps. SECURITY: CWE-400.
pub const MAX_CUSTOM_TRAPS: usize = 256;

fn registry() -> &'static Mutex<BTreeMap<String, CustomTrap>> {
    static R: OnceLock<Mutex<BTreeMap<String, CustomTrap>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn valid_name(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Substitutes numeric arguments for parameter names (whole identifiers only) and runs the
/// bounded evaluator. Every parameter must be bound to a finite number.
pub fn invoke_custom_trap(
    t: &CustomTrap,
    args: &BTreeMap<String, f64>,
) -> std::result::Result<f64, String> {
    for p in &t.params {
        match args.get(p) {
            // Bounded magnitude keeps the substituted text short and exact (CWE-400).
            Some(v) if v.is_finite() && v.abs() <= 1e15 => {}
            _ => {
                return Err(format!(
                    "parameter {p} needs a finite number with |x| <= 1e15"
                ))
            }
        }
    }
    if args.keys().any(|k| !t.params.contains(k)) {
        return Err("unknown argument".into());
    }
    let mut out = String::with_capacity(t.expression.len() + 32);
    let b = t.expression.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_lowercase() {
            let st = i;
            while i < b.len()
                && (b[i].is_ascii_lowercase() || b[i].is_ascii_digit() || b[i] == b'_')
            {
                i += 1;
            }
            let id = &t.expression[st..i];
            let v = args
                .get(id)
                .ok_or_else(|| format!("unknown identifier {id}"))?;
            // Parenthesised so a negative argument keeps operator precedence.
            out.push_str(&format!("({v})"));
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    crate::fourth_mode::eval_deterministic_compute_trap(&out).map_err(|e| e.to_string())
}

/// Validates and stores a trap; a dry run with every parameter = 1 must evaluate.
pub fn register_custom_trap(t: CustomTrap) -> std::result::Result<usize, String> {
    if !valid_name(&t.name, 48) {
        return Err("name must be [a-z][a-z0-9_]{0,47}".into());
    }
    if t.params.len() > 8 || t.params.iter().any(|p| !valid_name(p, 32)) {
        return Err("at most 8 parameters named [a-z][a-z0-9_]{0,31}".into());
    }
    if t.expression.is_empty()
        || t.expression.len() > 512
        || !t
            .expression
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_+-*/%(). ".contains(&c))
    {
        return Err(
            "expression: 1..512 chars of parameters, digits, + - * / % ( ) . and spaces".into(),
        );
    }
    if t.description.len() > 1024 {
        return Err("description above 1 KiB".into());
    }
    let ones: BTreeMap<String, f64> = t.params.iter().map(|p| (p.clone(), 1.0)).collect();
    invoke_custom_trap(&t, &ones).map_err(|e| format!("dry run failed: {e}"))?;
    let mut r = registry()
        .lock()
        .map_err(|_| "registry poisoned".to_string())?;
    if !r.contains_key(&t.name) && r.len() >= MAX_CUSTOM_TRAPS {
        return Err("trap registry is full".into());
    }
    r.insert(t.name.clone(), t);
    Ok(r.len())
}

/// `POST /v1/nexus/contracts/trap`
pub(crate) async fn handle_register_trap(Json(t): Json<CustomTrap>) -> ApiResult {
    let n = register_custom_trap(t.clone()).map_err(bad)?;
    Ok(Json(
        json!({"registered": t.name, "params": t.params, "traps": n}),
    ))
}

/// `GET /v1/nexus/contracts/trap`
pub(crate) async fn handle_list_traps() -> ApiResult {
    let r = registry().lock().map_err(|_| bad("registry poisoned"))?;
    Ok(Json(json!({"traps": r.values().collect::<Vec<_>>()})))
}

#[derive(Debug, Deserialize)]
pub struct InvokeBody {
    pub name: String,
    #[serde(default)]
    pub args: BTreeMap<String, f64>,
}

/// `POST /v1/nexus/contracts/trap/invoke`: runs the trap and reports the measured time.
pub(crate) async fn handle_invoke_trap(Json(b): Json<InvokeBody>) -> ApiResult {
    let t = registry()
        .lock()
        .map_err(|_| bad("registry poisoned"))?
        .get(&b.name)
        .cloned()
        .ok_or_else(|| bad("unknown trap"))?;
    let t0 = std::time::Instant::now();
    let v = invoke_custom_trap(&t, &b.args).map_err(bad)?;
    let micros = t0.elapsed().as_secs_f64() * 1e6;
    let subject = serde_json::to_vec(&json!({"trap": t.name, "args": b.args, "result": v}))
        .unwrap_or_default();
    let receipt = ProofReceipt::issue(
        signer()?,
        true,
        "custom_trap",
        "art_00000000",
        &subject,
        &format!("trap {}", t.name),
        now_unix(),
    )
    .map_err(crate::server::ApiError)?;
    Ok(Json(
        json!({"name": t.name, "result": v, "elapsed_us": micros, "nexus_proof_receipt": receipt}),
    ))
}

// =============================================================================
// CAP-548: standalone verification oracle
// =============================================================================

/// `POST /v1/nexus/verify/proof` body: `{"oracle": "...", ...oracle fields}`.
#[derive(Debug, Deserialize)]
pub struct ProofBody {
    pub oracle: String,
    #[serde(flatten)]
    pub input: Value,
}

fn s<'a>(v: &'a Value, k: &str) -> std::result::Result<&'a str, crate::server::ApiError> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(format!("missing string field {k}")))
}

fn str_list(v: &Value, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .take(10_000)
                .collect()
        })
        .unwrap_or_default()
}

/// Runs one oracle; returns `(verified, result)`.
pub(crate) fn run_oracle(
    oracle: &str,
    i: &Value,
) -> std::result::Result<(bool, Value), crate::server::ApiError> {
    let e = crate::server::ApiError;
    Ok(match oracle {
        "math_trap" => {
            let v =
                crate::fourth_mode::eval_deterministic_compute_trap(s(i, "expr")?).map_err(e)?;
            let ok = i
                .get("expect")
                .and_then(Value::as_f64)
                .is_none_or(|x| x == v);
            (ok, json!(v))
        }
        "regex_verify" => {
            let (p, n) = (str_list(i, "positives"), str_list(i, "negatives"));
            let pr: Vec<&str> = p.iter().map(String::as_str).collect();
            let nr: Vec<&str> = n.iter().map(String::as_str).collect();
            let v = traps::verify_regex(s(i, "pattern")?, &pr, &nr).map_err(e)?;
            (v.ok, serde_json::to_value(v).unwrap_or(Value::Null))
        }
        "json_patch" => {
            let doc = i.get("doc").ok_or_else(|| bad("missing doc"))?;
            let patch = i.get("patch").ok_or_else(|| bad("missing patch"))?;
            match traps::apply_json_patch(doc, patch) {
                Ok(out) => (i.get("expect").is_none_or(|x| *x == out), out),
                Err(err) => (false, json!({"error": err.to_string()})),
            }
        }
        "sqlite_explain" => {
            let v = traps::verify_sql_query(s(i, "schema")?, s(i, "query")?).map_err(e)?;
            (
                v.ok && v.full_scans.is_empty(),
                serde_json::to_value(v).unwrap_or(Value::Null),
            )
        }
        "hash_trap" => {
            let op: traps::HashOp =
                serde_json::from_value(i.get("op").cloned().unwrap_or(Value::Null))
                    .map_err(|_| bad("bad op"))?;
            let out = traps::hash_trap(op, s(i, "input")?.as_bytes()).map_err(e)?;
            (
                i.get("expect")
                    .and_then(Value::as_str)
                    .is_none_or(|x| x.eq_ignore_ascii_case(&out)),
                json!(out),
            )
        }
        "temporal_trap" => {
            let c = traps::Cron::parse(s(i, "cron")?).map_err(e)?;
            let after = traps::parse_rfc3339(s(i, "after")?).map_err(e)?;
            let next = c
                .next_after(after)
                .map(|t| traps::format_at_offset(t, 0).unwrap_or_default());
            (next.is_some(), json!({"next": next}))
        }
        "diagram_verify" => {
            let kind: traps::DiagramKind =
                serde_json::from_value(i.get("kind").cloned().unwrap_or(Value::Null))
                    .map_err(|_| bad("bad kind"))?;
            match traps::verify_diagram(kind, s(i, "source")?, true) {
                Ok(fixed) => (true, json!({"source": fixed})),
                Err(err) => (false, json!({"error": err})),
            }
        }
        "citation_verify" => {
            let arts: BTreeMap<String, Vec<u8>> = i
                .get("artifacts")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .take(256)
                        .filter_map(|(k, v)| v.as_str().map(|t| (k.clone(), t.as_bytes().to_vec())))
                        .collect()
                })
                .unwrap_or_default();
            let r = typed::verify_citation_spans(s(i, "text")?, &arts).map_err(e)?;
            (
                r.iter().all(|q| q.exact),
                serde_json::to_value(r).unwrap_or(Value::Null),
            )
        }
        "sat_solver" => {
            let n = i
                .get("num_vars")
                .and_then(Value::as_u64)
                .ok_or_else(|| bad("missing num_vars"))? as usize;
            let clauses: Vec<Vec<i32>> =
                serde_json::from_value(i.get("clauses").cloned().unwrap_or(Value::Null))
                    .map_err(|_| bad("clauses must be [[int]]"))?;
            match crate::fourth_mode_domains::solve_sat_cnf_checked(n, &clauses).map_err(e)? {
                Some(a) => (true, json!({"satisfiable": true, "assignment": a})),
                None => (true, json!({"satisfiable": false})),
            }
        }
        "ast_parse" => match typed::tokenize_rust_like(s(i, "code")?) {
            Ok(t) => (true, json!({"tokens": t.len()})),
            Err(err) => (false, json!({"error": err.to_string()})),
        },
        other => return Err(bad(format!("unknown oracle {other}"))),
    })
}

/// `POST /v1/nexus/verify/proof`
pub(crate) async fn handle_verify_proof(Json(b): Json<ProofBody>) -> ApiResult {
    if !typed::PROOF_ORACLES.contains(&b.oracle.as_str()) {
        return Err(bad("unknown oracle"));
    }
    let (verified, result) = run_oracle(&b.oracle, &b.input)?;
    let subject =
        serde_json::to_vec(&json!({"oracle": b.oracle, "input": b.input, "result": result}))
            .unwrap_or_default();
    let receipt = ProofReceipt::issue(
        signer()?,
        verified,
        &b.oracle,
        "art_00000000",
        &subject,
        "standalone oracle",
        now_unix(),
    )
    .map_err(crate::server::ApiError)?;
    Ok(Json(
        json!({"oracle": b.oracle, "verified": verified, "result": result, "nexus_proof_receipt": receipt}),
    ))
}

/// `GET /v1/nexus/verify/key`
pub(crate) async fn handle_verify_key() -> ApiResult {
    let k = signer()?;
    Ok(Json(
        json!({"alg": "ecdsa-p256-sha256", "public_key": k.public_key_hex(), "key_id": k.key_id()}),
    ))
}
