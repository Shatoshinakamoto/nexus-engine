// =============================================================================
// File: crates/nexus-federation/src/artifacts.rs
// Purpose: CAP-263. Exposes tabular Airlock artifacts (`art_<hash12>`, stored in `NexusStore`), Arrow IPC
//          artifacts and `.nxdataset` JSONL files as tables of a sealed DuckDB engine, so a model can ask for exact
//          group-bys, joins and standard deviations (the deterministic `<COMPUTE_TRAP>` backend) instead of
//          estimating them in text. Arrow IPC artifacts go to DuckDB's Arrow scan as record batches without a
//          text round trip; CSV and JSON artifacts are written to a private 0700 temp directory (removed on drop)
//          and read by DuckDB's own readers before the engine is sealed.
// Inputs:  artifact ids (must exist and not be expired), `.nxdataset` path (under an allowed root), model SQL.
// Outputs: `QueryResult` with exact values.
// Security controls: CWE-377 / CWE-379 (private temp dir, create_new, owner-only mode on Unix), CWE-22 (roots),
//          CWE-400 (size caps), CWE-89 (AST gate), CWE-73 (sealed engine, no file access from SQL), NIST SI-10.
// =============================================================================

use crate::analytics::{AnalyticsBuilder, Limits, QueryResult};
use crate::{FedError, Result};
use nexus_store::NexusStore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A private temporary directory removed on drop.
struct PrivDir(PathBuf);

impl PrivDir {
    fn new() -> Result<Self> {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tag = hex::encode(&Sha256::digest(format!("{n}{t}{}", std::process::id()))[..8]);
        let p = std::env::temp_dir().join(format!("nxfed-{tag}"));
        // SECURITY: create_dir_all fails if the name exists, so a pre-planted symlink cannot redirect writes (CWE-379).
        // The owner-only mode is applied where the platform has POSIX permissions; Windows has no mode bits.
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&p)
            .map_err(|_| FedError::Backend("temp dir failed".into()))?;
        #[cfg(not(unix))]
        std::fs::DirBuilder::new()
            .create(&p)
            .map_err(|_| FedError::Backend("temp dir failed".into()))?;
        Ok(Self(p))
    }
    fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let p = self.0.join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(|_| FedError::Backend("temp file failed".into()))?;
        f.write_all(bytes)
            .map_err(|_| FedError::Backend("temp write failed".into()))?;
        Ok(p)
    }
}

impl Drop for PrivDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Table name for an artifact id: `art_` + first 12 hex digits of the id (with a leading `art_` stripped).
///
/// # Errors
/// `Invalid` when the id has no 12 hex digits.
pub fn table_name(artifact_id: &str) -> Result<String> {
    let h = artifact_id.trim().trim_start_matches("art_");
    let hex12: String = h
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase();
    if hex12.len() < 12 {
        return Err(FedError::Invalid("artifact id needs 12 hex digits".into()));
    }
    Ok(format!("art_{hex12}"))
}

/// Detected tabular format of a payload.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Format {
    /// Arrow IPC file (`ARROW1`) or stream.
    ArrowIpc,
    /// JSON array of objects, or newline-delimited JSON.
    Json,
    /// Delimited text with a header row.
    Csv,
}

/// Sniffs the format of `bytes`.
///
/// # Errors
/// `Invalid` for empty or non-text, non-Arrow payloads.
pub fn detect_format(bytes: &[u8]) -> Result<Format> {
    if bytes.starts_with(b"ARROW1") || bytes.starts_with(&[0xFF, 0xFF, 0xFF, 0xFF]) {
        return Ok(Format::ArrowIpc);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| FedError::Invalid("artifact is not text or Arrow".into()))?;
    match text.trim_start().chars().next() {
        None => Err(FedError::Invalid("artifact is empty".into())),
        Some('[') | Some('{') => Ok(Format::Json),
        _ => Ok(Format::Csv),
    }
}

/// Runs `sql` over the given artifacts (and optionally a `.nxdataset` file).
///
/// # Parameters
/// - `artifact_ids`: artifacts to expose, each as table `art_<hash12>`.
/// - `nxdataset`: optional `(table name, path)` of a `.nxdataset` JSONL file under `roots`.
/// - `now_ms`: current time for TTL checks. - `roots`: allowed roots for the `.nxdataset` path.
///
/// # Errors
/// `Invalid` (missing or non-tabular artifact), `Denied` (gate, path), `Limit`, `Backend`.
///
/// # Security
/// Artifact bytes are untrusted data; they never reach SQL text, only DuckDB's readers (CWE-89, CWE-1236 for
/// formula-like cells: values stay data and are not evaluated).
pub fn analyze(
    store: &NexusStore,
    artifact_ids: &[String],
    nxdataset: Option<(&str, &Path)>,
    sql: &str,
    now_ms: i64,
    limits: Limits,
    roots: &[PathBuf],
) -> Result<QueryResult> {
    if artifact_ids.len() > 16 {
        return Err(FedError::Limit("at most 16 artifacts per query".into()));
    }
    let dir = PrivDir::new()?;
    let mut b = AnalyticsBuilder::new(limits.clone(), roots)?;
    for id in artifact_ids {
        let name = table_name(id)?;
        let art = store
            .get_artifact(id.trim(), now_ms)
            .map_err(|e| FedError::Backend(format!("store: {e}")))?
            .ok_or_else(|| FedError::Invalid("artifact not found or expired".into()))?;
        if art.raw_payload.len() as u64 > limits.max_input_bytes {
            return Err(FedError::Limit("artifact too large".into()));
        }
        match detect_format(&art.raw_payload)? {
            Format::ArrowIpc => b.add_arrow_ipc(&name, &art.raw_payload)?,
            Format::Json => {
                let p = dir.write(&format!("{name}.json"), &art.raw_payload)?;
                b.add_private_file(&name, "json", &p)?
            }
            Format::Csv => {
                let p = dir.write(&format!("{name}.csv"), &art.raw_payload)?;
                b.add_private_file(&name, "csv", &p)?
            }
        }
    }
    if let Some((name, path)) = nxdataset {
        let flat = flatten_nxdataset(path, roots, &limits)?;
        let p = dir.write("dataset.jsonl", flat.as_bytes())?;
        b.add_private_file(name, "json", &p)?;
    }
    b.seal()?.query(sql)
}

/// Reads a `.nxdataset` JSONL file and flattens envelope records (`{schema, version, fields:{..}}`) into one flat
/// object per line (`fields` merged, plus `schema` and `version`). Flat records pass through unchanged.
///
/// # Security
/// Path under a root, size cap, every line must be a JSON object, at most 200,000 rows (CWE-400, CWE-20).
pub fn flatten_nxdataset(path: &Path, roots: &[PathBuf], limits: &Limits) -> Result<String> {
    let c = path
        .canonicalize()
        .map_err(|_| FedError::Invalid("dataset not found".into()))?;
    if !roots
        .iter()
        .filter_map(|r| r.canonicalize().ok())
        .any(|r| c.starts_with(r))
    {
        return Err(FedError::Denied(
            "dataset is outside the allowed roots".into(),
        ));
    }
    let md = std::fs::metadata(&c).map_err(|_| FedError::Invalid("dataset not readable".into()))?;
    if !md.is_file() || md.len() > limits.max_input_bytes {
        return Err(FedError::Limit(
            "dataset is not a regular file or is too large".into(),
        ));
    }
    let text = std::fs::read_to_string(&c)
        .map_err(|_| FedError::Invalid("dataset is not UTF-8".into()))?;
    let mut out = String::new();
    let mut n = 0usize;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        n += 1;
        if n > 200_000 {
            return Err(FedError::Limit("dataset has more than 200,000 rows".into()));
        }
        let v: Value = serde_json::from_str(line)
            .map_err(|_| FedError::Invalid(format!("dataset line {n} is not JSON")))?;
        let Value::Object(mut o) = v else {
            return Err(FedError::Invalid(format!(
                "dataset line {n} is not an object"
            )));
        };
        if let Some(Value::Object(f)) = o.remove("fields") {
            for (k, val) in f {
                o.entry(k).or_insert(val);
            }
        }
        out.push_str(&Value::Object(o).to_string());
        out.push('\n');
    }
    if out.is_empty() {
        return Err(FedError::Invalid("dataset has no rows".into()));
    }
    Ok(out)
}

/// Executes one SQL `<COMPUTE_TRAP>` emitted by a model and returns the `<COMPUTE_RESULT>` text that replaces it.
///
/// Trap format: `<COMPUTE_TRAP sql>{"artifacts":["art_..."],"sql":"SELECT ..."}</COMPUTE_TRAP>`. The body is
/// untrusted JSON; at most 16 artifacts; the SQL goes through the same gate and sealed engine as [`analyze`].
///
/// # Errors
/// `Invalid` for a malformed trap, otherwise the errors of [`analyze`].
///
/// # Security
/// Strict envelope and JSON schema (CWE-20); nothing from the trap reaches a shell or a file path.
/// The wiring from the runtime's token loop to this function is not part of this crate (Track 2 must not
/// depend on `nexus-store`); a host calls it when its trap detector fires.
pub fn run_sql_trap(
    store: &NexusStore,
    trap: &str,
    now_ms: i64,
    limits: Limits,
    roots: &[PathBuf],
) -> Result<String> {
    let body = trap
        .trim()
        .strip_prefix("<COMPUTE_TRAP sql>")
        .and_then(|t| t.strip_suffix("</COMPUTE_TRAP>"))
        .ok_or_else(|| FedError::Invalid("not a SQL compute trap".into()))?;
    let v: Value = serde_json::from_str(body)
        .map_err(|_| FedError::Invalid("trap body is not JSON".into()))?;
    let sql = v
        .get("sql")
        .and_then(Value::as_str)
        .ok_or_else(|| FedError::Invalid("trap has no sql".into()))?;
    let ids: Vec<String> = match v.get("artifacts") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| FedError::Invalid("artifact ids must be strings".into()))
            })
            .collect::<Result<_>>()?,
        _ => return Err(FedError::Invalid("trap has no artifacts array".into())),
    };
    let r = analyze(store, &ids, None, sql, now_ms, limits, roots)?;
    Ok(format!(
        "<COMPUTE_RESULT>{}</COMPUTE_RESULT>",
        serde_json::json!({ "columns": r.columns, "rows": r.rows, "truncated": r.truncated })
    ))
}
