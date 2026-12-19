// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/sandbox.rs
// Purpose: Safe ways for a model to use SQL and multi-step writes in SQLite-NX:
//   - `sandboxed_select` (CAP-267): model-written SQL runs with SQLite's own
//     sqlite3_set_authorizer in read-only mode over tenant-scoped views only; ATTACH,
//     PRAGMA, writes, transactions and unknown functions are refused by the engine itself.
//   - `table_concept_map` (CAP-253): schema + null ratio + distinct count + min/median/max
//     + 3 sample rows for any result set, so a 100k-row answer becomes a short summary.
//   - `subgoal` / `speculative_subgoal` (CAP-249): SAVEPOINT nexus_subgoal_k around a
//     sub-goal plus a snapshot of caller state (e.g. SSM state); verifier failure, an error
//     or a panic rolls back BOTH the database and the state.
//   - `simulate_migration` / `approve_migration` / `apply_migration` (CAP-256): a
//     model-proposed migration runs first in an in-memory copy of the database, is checked
//     with PRAGMA foreign_key_check + integrity_check, and is applied to the real database
//     only after a human sign-off bound to the exact SQL and the exact database image.
//   - `actr_activation` / `rank_actr` (CAP-265): ACT-R base-level activation ln(sum t^-d)
//     blended with BM25, cosine and confidence.
// Security controls: CWE-89 (authorizer + bound parameters), CWE-400 (progress-handler step
//   budget, row caps, SQL length cap), CWE-73/CWE-22 (ATTACH and VACUUM INTO refused, so SQL
//   cannot reach other files), NIST AC-6 least privilege, NIST CM-3 change control with
//   sign-off, CWE-367 (sign-off pinned to the database image hash).
// Dependencies: rusqlite (hooks, serialize), sha2, serde_json.
// =============================================================================

use super::{validate_tenant, SqliteNx};
use crate::StoreError;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::ValueRef;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_SQL_BYTES: usize = 4096;
pub const MAX_SANDBOX_ROWS: usize = 10_000;
pub const MAX_SANDBOX_PARAMS: usize = 32;
/// Progress-handler calls (every 1,000 VM steps) before a statement is interrupted.
pub const SANDBOX_STEP_BUDGET: u64 = 20_000;

/// Tenant views a sandboxed query may read: (view name, underlying table, column list).
pub const SANDBOX_VIEWS: &[(&str, &str, &str)] = &[
    ("claims", "nx_claims", "id, subject, predicate, object, valid_from, valid_until, recorded_at, superseded_at, source_artifact, line_start, line_end"),
    ("claim_edges", "nx_claim_edges", "id, from_claim, to_claim, relation, recorded_at, resolved_at"),
    ("docs", "nx_docs", "doc_id, body, valid_from, valid_until, recorded_at, superseded_at"),
    ("doc_edges", "nx_doc_edges", "src, dst, relation"),
    ("files", "nx_twin_files", "path, sha256"),
    ("symbols", "nx_twin_symbols", "path, qual_name, short_name, kind, line"),
    ("calls", "nx_twin_calls", "path, caller, caller_short, callee_short, line"),
    ("taint", "nx_twin_taint", "path, function, variable, source, sink, line"),
];

/// Pure, deterministic SQL functions a sandboxed query may call.
pub const SANDBOX_FUNCTIONS: &[&str] = &[
    "count",
    "sum",
    "total",
    "avg",
    "min",
    "max",
    "group_concat",
    "abs",
    "round",
    "length",
    "lower",
    "upper",
    "substr",
    "substring",
    "trim",
    "ltrim",
    "rtrim",
    "instr",
    "replace",
    "coalesce",
    "ifnull",
    "nullif",
    "iif",
    "typeof",
    "like",
    "glob",
    "printf",
    "format",
    "cast",
    "row_number",
    "rank",
    "dense_rank",
];

/// Result of a sandboxed SELECT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
    pub concept_map: ConceptMap,
}

/// Per-column profile (CAP-253).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColumnProfile {
    pub name: String,
    /// integer | real | text | bool | null | mixed
    pub kind: String,
    pub null_ratio: f64,
    pub distinct: usize,
    pub min: Option<f64>,
    pub median: Option<f64>,
    pub max: Option<f64>,
}

/// Compact summary of a result set (CAP-253).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConceptMap {
    pub row_count: usize,
    pub columns: Vec<ColumnProfile>,
    pub sample_rows: Vec<Vec<Value>>,
}

fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "real",
        Value::String(_) => "text",
        _ => "text",
    }
}

/// Builds a concept map for `rows` (each row as long as `columns`).
///
/// Median of an even count is the mean of the two middle values. Numeric stats use the
/// column's numeric (integer/real) cells only.
pub fn table_concept_map(columns: &[String], rows: &[Vec<Value>]) -> ConceptMap {
    let n = rows.len();
    let mut profiles = Vec::with_capacity(columns.len());
    for (ci, name) in columns.iter().enumerate() {
        let cells: Vec<&Value> = rows
            .iter()
            .map(|r| r.get(ci).unwrap_or(&Value::Null))
            .collect();
        let nulls = cells.iter().filter(|v| v.is_null()).count();
        let kinds: BTreeSet<&str> = cells
            .iter()
            .filter(|v| !v.is_null())
            .map(|v| kind_of(v))
            .collect();
        let kind = match kinds.len() {
            0 => "null".to_string(),
            1 => kinds
                .iter()
                .next()
                .map(|s| s.to_string())
                .unwrap_or_default(),
            _ if kinds.iter().all(|k| *k == "integer" || *k == "real") => "real".to_string(),
            _ => "mixed".to_string(),
        };
        let distinct = cells
            .iter()
            .filter(|v| !v.is_null())
            .map(|v| v.to_string())
            .collect::<BTreeSet<_>>()
            .len();
        let mut nums: Vec<f64> = cells
            .iter()
            .filter_map(|v| v.as_f64())
            .filter(|x| x.is_finite())
            .collect();
        nums.sort_by(f64::total_cmp);
        let (min, median, max) = if nums.is_empty() {
            (None, None, None)
        } else {
            let m = nums.len();
            let med = if m % 2 == 1 {
                nums[m / 2]
            } else {
                (nums[m / 2 - 1] + nums[m / 2]) / 2.0
            };
            (Some(nums[0]), Some(med), Some(nums[m - 1]))
        };
        profiles.push(ColumnProfile {
            name: name.clone(),
            kind,
            null_ratio: if n == 0 { 0.0 } else { nulls as f64 / n as f64 },
            distinct,
            min,
            median,
            max,
        });
    }
    ConceptMap {
        row_count: n,
        columns: profiles,
        sample_rows: rows.iter().take(3).cloned().collect(),
    }
}

pub(crate) fn to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(format!("<blob {} bytes>", b.len())),
    }
}

pub(crate) fn to_sql(v: &Value) -> Result<rusqlite::types::Value, StoreError> {
    use rusqlite::types::Value as V;
    Ok(match v {
        Value::Null => V::Null,
        Value::Bool(b) => V::Integer(*b as i64),
        Value::Number(n) if n.is_i64() => V::Integer(n.as_i64().unwrap_or(0)),
        Value::Number(n) => V::Real(n.as_f64().unwrap_or(0.0)),
        Value::String(s) if s.len() <= 4096 => V::Text(s.clone()),
        _ => {
            return Err(StoreError::Validation(
                "params must be null/bool/number/string<=4096".into(),
            ))
        }
    })
}

/// Read-only authorizer decision (CAP-267). Pure so it can be unit-tested.
///
/// Allows: SELECT, reads of the sandbox views' underlying tables *when reached through one
/// of those views*, allow-listed functions, recursive CTEs. Everything else is denied.
pub fn readonly_decision(ctx: &AuthContext<'_>) -> Authorization {
    let views: BTreeSet<&str> = SANDBOX_VIEWS.iter().map(|v| v.0).collect();
    let tables: BTreeSet<&str> = SANDBOX_VIEWS.iter().map(|v| v.1).collect();
    match &ctx.action {
        AuthAction::Select | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Read { table_name, .. } => {
            let via_view = ctx.accessor.is_some_and(|a| views.contains(a));
            if views.contains(table_name) || (via_view && tables.contains(table_name)) {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        AuthAction::Function { function_name } => {
            if SANDBOX_FUNCTIONS.contains(&function_name.to_ascii_lowercase().as_str()) {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        _ => Authorization::Deny,
    }
}

/// Migration authorizer: schema and data changes allowed, but no ATTACH/DETACH (other
/// files), no PRAGMA (writable_schema, foreign_keys=OFF ...), no transaction control.
fn migration_decision(ctx: &AuthContext<'_>) -> Authorization {
    match &ctx.action {
        AuthAction::Attach { .. }
        | AuthAction::Detach { .. }
        | AuthAction::Pragma { .. }
        | AuthAction::Transaction { .. }
        | AuthAction::Savepoint { .. }
        | AuthAction::CreateVtable { .. }
        | AuthAction::DropVtable { .. }
        | AuthAction::Unknown { .. } => Authorization::Deny,
        AuthAction::Function { function_name }
            if function_name.eq_ignore_ascii_case("load_extension") =>
        {
            Authorization::Deny
        }
        _ => Authorization::Allow,
    }
}

/// Installs a step budget; returns nothing, clears with `clear_limits`.
/// `deadline` is the caller's SLA deadline (if any): the composed handler honours both, so the
/// sandbox budget never drops an SLA in force (qualities.rs, CAP-1277).
fn set_step_budget(
    conn: &mut Connection,
    deadline: Option<std::time::Instant>,
) -> Result<(), StoreError> {
    crate::conncell::install_progress(conn, deadline, Some(SANDBOX_STEP_BUDGET))?;
    Ok(())
}

/// Removes the authorizer and the step budget; an SLA deadline in force stays installed.
fn clear_limits(conn: &mut Connection, deadline: Option<std::time::Instant>) {
    let _ = conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    let _ = crate::conncell::install_progress(conn, deadline, None);
}

/// Rejects SQL containing VACUUM (VACUUM INTO writes a new file) or NUL bytes.
fn precheck_sql(sql: &str) -> Result<(), StoreError> {
    if sql.is_empty() || sql.len() > MAX_SQL_BYTES || sql.contains('\0') {
        return Err(StoreError::Validation(format!(
            "sql must be 1..={MAX_SQL_BYTES} bytes"
        )));
    }
    let lower = sql.to_ascii_lowercase();
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|t| t == "vacuum")
    {
        return Err(StoreError::Validation("VACUUM is not allowed".into()));
    }
    Ok(())
}

/// Outcome of a speculative sub-goal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SubgoalOutcome<T> {
    Committed(T),
    /// The verifier refused the result; database and state are back to the savepoint.
    RolledBack,
}

/// Rolls back the savepoint if dropped before `done` (error or panic paths).
struct SavepointGuard<'c> {
    conn: &'c Connection,
    name: String,
    done: bool,
}

impl Drop for SavepointGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self
                .conn
                // SECURITY: savepoint name is built from a u32 counter only (CWE-89).
                .execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {0}; RELEASE SAVEPOINT {0};",
                    self.name
                ));
        }
    }
}

/// Runs `body` as sub-goal `k` on an already-locked connection (use this for nesting).
///
/// `state` is snapshotted first; if `body` errors, panics or `verify` returns false, the
/// database rolls back to `SAVEPOINT nexus_subgoal_k` and `state` is restored.
///
/// # Security
/// The savepoint name is built from a `u32` only (no caller text in SQL, CWE-89).
pub fn subgoal<S: Clone, T>(
    conn: &Connection,
    k: u32,
    state: &mut S,
    body: impl FnOnce(&Connection, &mut S) -> Result<T, StoreError>,
    verify: impl FnOnce(&T, &S, &Connection) -> bool,
) -> Result<SubgoalOutcome<T>, StoreError> {
    let name = format!("nexus_subgoal_{k}");
    let snapshot = state.clone();
    // SECURITY: savepoint name is built from a u32 counter only (CWE-89).
    conn.execute_batch(&format!("SAVEPOINT {name};"))?;
    let mut guard = SavepointGuard {
        conn,
        name: name.clone(),
        done: false,
    };
    let restore = |state: &mut S| *state = snapshot.clone();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(conn, state)));
    match result {
        Ok(Ok(v)) if verify(&v, state, conn) => {
            // SECURITY: savepoint name is built from a u32 counter only (CWE-89).
            conn.execute_batch(&format!("RELEASE SAVEPOINT {name};"))?;
            guard.done = true;
            Ok(SubgoalOutcome::Committed(v))
        }
        Ok(Ok(_)) => {
            restore(state);
            drop(guard);
            Ok(SubgoalOutcome::RolledBack)
        }
        Ok(Err(e)) => {
            restore(state);
            drop(guard);
            Err(e)
        }
        Err(p) => {
            restore(state);
            drop(guard);
            std::panic::resume_unwind(p)
        }
    }
}

/// Report of a dry-run migration (CAP-256).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// SHA-256 over (database image, SQL); a sign-off names this token.
    pub token: String,
    pub executed: bool,
    pub error: Option<String>,
    /// (table, rowid, parent table) from PRAGMA foreign_key_check.
    pub fk_violations: Vec<(String, i64, String)>,
    pub integrity: String,
    /// True when the copy executed and passed both checks.
    pub ok: bool,
}

fn image_hash(conn: &mut Connection) -> Result<[u8; 32], StoreError> {
    let data = conn.serialize("main")?;
    Ok(Sha256::digest(&data[..]).into())
}

fn migration_token(image: &[u8; 32], sql: &str) -> String {
    let mut d = Sha256::new();
    d.update(b"nx-migration-v1\0");
    d.update(image);
    d.update(sql.as_bytes());
    hex::encode(d.finalize())
}

/// Runs the migration on `conn` under the migration authorizer + step budget, then checks.
fn run_and_check(
    conn: &mut Connection,
    sql: &str,
) -> (Option<String>, Vec<(String, i64, String)>, String) {
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    let setup = conn
        .authorizer(Some(|c: AuthContext<'_>| migration_decision(&c)))
        .map_err(StoreError::from)
        .and_then(|_| set_step_budget(conn, None));
    let err = match setup {
        Err(e) => Some(e.to_string()),
        Ok(()) => conn.execute_batch(sql).err().map(|e| e.to_string()),
    };
    clear_limits(conn, None);
    let mut fk = Vec::new();
    if let Ok(mut st) = conn.prepare("PRAGMA foreign_key_check") {
        if let Ok(rows) = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?.unwrap_or(-1),
                r.get::<_, String>(2)?,
            ))
        }) {
            fk = rows.filter_map(Result::ok).collect();
        }
    }
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap_or_else(|_| "integrity_check failed to run".into());
    (err, fk, integrity)
}

/// ACT-R base-level activation: ln( sum_k (age_k)^-decay ), ages in seconds (min 1 s).
/// Returns -inf for no accesses.
pub fn actr_activation(now_ms: i64, access_ms: &[i64], decay: f64) -> f64 {
    let s: f64 = access_ms
        .iter()
        .map(|&t| (((now_ms - t).max(1000)) as f64 / 1000.0).powf(-decay))
        .sum();
    s.ln()
}

/// One memory candidate for [`rank_actr`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActrCandidate {
    pub id: String,
    /// BM25 relevance already normalised to [0, 1].
    pub bm25_norm: f64,
    pub cosine: f64,
    pub access_ms: Vec<i64>,
    pub confidence: f64,
}

/// Weights for [`rank_actr`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ActrWeights {
    pub bm25: f64,
    pub cosine: f64,
    pub activation: f64,
    pub confidence: f64,
    pub decay: f64,
}

impl Default for ActrWeights {
    /// decay 0.5 is the ACT-R standard value (Anderson & Lebiere 1998).
    fn default() -> Self {
        Self {
            bm25: 1.0,
            cosine: 1.0,
            activation: 0.25,
            confidence: 0.5,
            decay: 0.5,
        }
    }
}

/// Ranks candidates by bm25 + cosine + activation + confidence (weighted); a candidate with
/// no accesses gets activation clamped to -10 so it is ranked, not dropped. Ties by id.
pub fn rank_actr(cands: &[ActrCandidate], now_ms: i64, w: ActrWeights) -> Vec<(String, f64)> {
    let mut v: Vec<(String, f64)> = cands
        .iter()
        .map(|c| {
            let a = actr_activation(now_ms, &c.access_ms, w.decay).max(-10.0);
            (
                c.id.clone(),
                w.bm25 * c.bm25_norm
                    + w.cosine * c.cosine
                    + w.activation * a
                    + w.confidence * c.confidence,
            )
        })
        .collect();
    v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

impl SqliteNx {
    /// Runs one model-written SELECT against the tenant's read-only views (CAP-267).
    ///
    /// # Security
    /// - The tenant is allow-listed before it is placed in the temp view text.
    /// - `sqlite3_set_authorizer` refuses at prepare time anything but SELECT, reads through
    ///   the tenant views, allow-listed functions and recursive CTEs (CWE-89, NIST AC-6).
    /// - A progress-handler step budget interrupts runaway queries; rows capped (CWE-400).
    /// - Only one statement: rusqlite refuses trailing statements.
    pub fn sandboxed_select(
        &self,
        tenant: &str,
        sql: &str,
        params: &[Value],
        max_rows: usize,
    ) -> Result<TableResult, StoreError> {
        validate_tenant(tenant)?;
        precheck_sql(sql)?;
        if params.len() > MAX_SANDBOX_PARAMS {
            return Err(StoreError::Validation("too many params".into()));
        }
        let max_rows = max_rows.clamp(1, MAX_SANDBOX_ROWS);
        let bound: Vec<rusqlite::types::Value> =
            params.iter().map(to_sql).collect::<Result<_, _>>()?;
        let mut conn = self.lock();
        // CAP-270: tables under a differential-privacy budget are never exposed as raw rows;
        // their sandbox view is simply not created, so a query naming it is refused.
        let restricted: BTreeSet<String> = {
            let mut st = conn.prepare("SELECT table_name FROM nx_dp_tables WHERE tenant = ?1")?;
            let v = st
                .query_map([tenant], |r| r.get::<_, String>(0))?
                .collect::<Result<_, _>>()?;
            v
        };
        let mut ddl = String::new();
        for (view, table, cols) in SANDBOX_VIEWS {
            if restricted.contains(*table) {
                // SECURITY: view names are constants from SANDBOX_VIEWS (CWE-89).
                ddl.push_str(&format!("DROP VIEW IF EXISTS temp.{view};"));
                continue;
            }
            // SECURITY: names/columns are constants; tenant passed validate_tenant (CWE-89).
            ddl.push_str(&format!(
                "DROP VIEW IF EXISTS temp.{view}; CREATE TEMP VIEW {view} AS SELECT {cols} FROM main.{table} WHERE tenant = '{tenant}';"
            ));
        }
        conn.execute_batch(&ddl)?;
        conn.authorizer(Some(|c: AuthContext<'_>| readonly_decision(&c)))?;
        let deadline = self.conn.deadline();
        set_step_budget(&mut conn, deadline)?;
        let result = (|| -> Result<TableResult, StoreError> {
            // SECURITY: authorizer refusals, syntax errors and stacked statements all surface
            // as one fixed message (no SQLite internals to the caller, CWE-209).
            let mut st = conn.prepare(sql).map_err(|_| {
                StoreError::Validation(
                    "refused by the read-only sandbox: one SELECT over the tenant views (claims, claim_edges, docs, doc_edges, files, symbols, calls, taint)".into(),
                )
            })?;
            if !st.readonly() {
                return Err(StoreError::Validation(
                    "only read-only statements are allowed".into(),
                ));
            }
            let columns: Vec<String> = st.column_names().map(String::from).collect();
            let ncol = columns.len();
            let mut rows = Vec::new();
            let mut truncated = false;
            let mut q = st
                .query(rusqlite::params_from_iter(bound.iter()))
                .map_err(|_| {
                    StoreError::Validation("query parameters do not match the statement".into())
                })?;
            let step_err = |e: rusqlite::Error| match e.sqlite_error_code() {
                Some(rusqlite::ErrorCode::OperationInterrupted) => {
                    StoreError::Validation("query stopped: sandbox step budget exceeded".into())
                }
                _ => StoreError::Validation("query failed in the read-only sandbox".into()),
            };
            while let Some(r) = q.next().map_err(step_err)? {
                if rows.len() == max_rows {
                    truncated = true;
                    break;
                }
                rows.push(
                    (0..ncol)
                        .map(|i| r.get_ref(i).map(to_json))
                        .collect::<Result<Vec<_>, _>>()?,
                );
            }
            let concept_map = table_concept_map(&columns, &rows);
            // Telemetry (off unless enabled): rows returned; never the SQL or the values (CWE-200).
            crate::telemetry::publish(
                "db.sandbox",
                "select",
                crate::telemetry::TelemetryKind::Progress,
                rows.len() as f64,
                Some(max_rows as f64),
                true,
            );
            Ok(TableResult {
                columns,
                rows,
                truncated,
                concept_map,
            })
        })();
        clear_limits(&mut conn, deadline);
        let mut drop_ddl = String::new();
        for (view, _, _) in SANDBOX_VIEWS {
            // SECURITY: view names are constants from SANDBOX_VIEWS (CWE-89).
            drop_ddl.push_str(&format!("DROP VIEW IF EXISTS temp.{view};"));
        }
        conn.execute_batch(&drop_ddl)?;
        result
    }

    /// Runs `body` as a savepoint-bound sub-goal on this database (CAP-249).
    /// For nested sub-goals call [`subgoal`] with the connection `body` receives.
    pub fn speculative_subgoal<S: Clone, T>(
        &self,
        k: u32,
        state: &mut S,
        body: impl FnOnce(&Connection, &mut S) -> Result<T, StoreError>,
        verify: impl FnOnce(&T, &S, &Connection) -> bool,
    ) -> Result<SubgoalOutcome<T>, StoreError> {
        let conn = self.lock();
        let out = subgoal(&conn, k, state, body, verify);
        // Telemetry (off unless enabled): 1 = committed, 0 = rolled back or failed.
        let committed = matches!(out, Ok(SubgoalOutcome::Committed(_)));
        crate::telemetry::publish(
            "db.subgoal",
            &format!("subgoal-{k}"),
            crate::telemetry::TelemetryKind::Progress,
            committed as u8 as f64,
            Some(1.0),
            true,
        );
        out
    }

    /// Dry-runs a migration in an in-memory copy and reports (CAP-256). The real database is
    /// not touched.
    pub fn simulate_migration(&self, sql: &str) -> Result<MigrationReport, StoreError> {
        precheck_sql(sql)?;
        let mut conn = self.lock();
        let data = conn.serialize("main")?;
        let image: [u8; 32] = Sha256::digest(&data[..]).into();
        let mut bytes = data.to_vec();
        drop(data);
        // A WAL-mode header (bytes 18/19 = 2) cannot be opened from memory; mark legacy.
        if bytes.len() > 19 {
            bytes[18] = 1;
            bytes[19] = 1;
        }
        drop(conn);
        let mut copy = Connection::open_in_memory()?;
        let n = bytes.len();
        copy.deserialize_read_exact("main", &bytes[..], n, false)?;
        let (error, fk_violations, integrity) = run_and_check(&mut copy, sql);
        let ok = error.is_none() && fk_violations.is_empty() && integrity == "ok";
        Ok(MigrationReport {
            token: migration_token(&image, sql),
            executed: error.is_none(),
            error,
            fk_violations,
            integrity,
            ok,
        })
    }

    /// Records a human sign-off for a simulated migration token.
    ///
    /// # Preconditions
    /// The caller is an authenticated human operator (the HTTP layer requires the management
    /// token); a model must not call this.
    pub fn approve_migration(
        &self,
        token: &str,
        approver: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StoreError::Validation("token must be 64 hex chars".into()));
        }
        super::validate_text("approver", approver, 128)?;
        self.signoffs()
            .insert(token.to_ascii_lowercase(), (approver.to_string(), now));
        Ok(())
    }

    /// Applies a migration to the real database. Refused unless a sign-off exists for the
    /// token of (current image, sql) — so the database must be unchanged since the simulation
    /// that was approved. Runs in a savepoint and rolls back if any check fails.
    pub fn apply_migration(&self, sql: &str) -> Result<MigrationReport, StoreError> {
        precheck_sql(sql)?;
        let mut conn = self.lock();
        let token = migration_token(&image_hash(&mut conn)?, sql);
        if !self.signoffs().contains_key(&token) {
            return Err(StoreError::Validation(
                "no sign-off for this migration on this database state; simulate and approve first"
                    .into(),
            ));
        }
        conn.execute_batch("SAVEPOINT nexus_migration;")?;
        let (error, fk_violations, integrity) = run_and_check(&mut conn, sql);
        let ok = error.is_none() && fk_violations.is_empty() && integrity == "ok";
        if ok {
            conn.execute_batch("RELEASE SAVEPOINT nexus_migration;")?;
            self.signoffs().remove(&token);
        } else {
            conn.execute_batch(
                "ROLLBACK TO SAVEPOINT nexus_migration; RELEASE SAVEPOINT nexus_migration;",
            )?;
        }
        Ok(MigrationReport {
            token,
            executed: error.is_none(),
            error,
            fk_violations,
            integrity,
            ok,
        })
    }
}
