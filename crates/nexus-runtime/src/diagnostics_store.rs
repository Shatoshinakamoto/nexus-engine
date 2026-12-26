// diagnostics_store.rs — DIAG-1 / DIAG-4: local, opt-in log of run facts and its management routes.
//
// Purpose
//   Benchmarks and drive-safety work keep needing the same facts about real runs (prompt and generated tokens, time to
//   first token, tokens per second, cache sizes, peak RAM). This keeps a small, bounded log of those facts on this
//   computer, ONLY while the Safeguards switch `diagnostics_local_log` is on (off by default). Nothing here sends
//   anything anywhere: the export route returns a redacted bundle to the caller, who decides what to do with it
//   (plan: docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md, DIAG-1 and DIAG-4; a remote endpoint, DIAG-6, does not exist).
//
// Inputs / outputs / trust boundaries
//   Input: the result of a finished non-streaming generation (numbers) and the validated model name, which is never
//   stored: only a salted-free SHA-256 pseudonym of it (first 16 hex digits). Output: JSON over three management routes
//   (GET /v1/nexus/diagnostics, POST /v1/nexus/diagnostics/export, POST /v1/nexus/diagnostics/delete) and, when the
//   runtime has a state file, a `diagnostics.jsonl` next to it.
//
// Security controls
//   - Privacy (NIST SP 800-53 PT-2 / PT-4, CWE-359, CWE-200): off by default; no prompts, outputs, file names, user
//     names, host names or addresses are recorded; the model is a hash pseudonym; turning the switch off stops
//     collection at once; one call deletes memory and file.
//   - CWE-400: at most MAX_RECORDS records in memory; the file is compacted back to MAX_RECORDS when it reaches twice
//     that; each line is a fixed-shape record; lines over MAX_LINE_BYTES are skipped when loading.
//   - CWE-20 / CWE-502: records are read back through a typed, `deny_unknown_fields` struct; non-finite numbers are
//     stored as 0; `finish` is allow-listed.
//   - CWE-732 / NIST AC-6: the file can be read by its owner only (0600 on Unix, one access entry on Windows); a file
//     that an older version left readable to others is tightened when the runtime starts (`key_file::append_private`).
//   - CWE-306 / CWE-346: the routes are management routes (token and local Origin/Host, see server.rs).
//   - CWE-532: nothing here logs record contents.
//
// Dependencies: serde, serde_json, sha2 (all already used by this crate); `key_file` for the rights of the file.

use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::GenerationResult;
use crate::server::RuntimeAppState;

/// Safeguards switch that turns the local log on (off by default).
pub const SWITCH_ID: &str = "diagnostics_local_log";
/// Records kept.
pub const MAX_RECORDS: usize = 2000;
/// Longest accepted line when loading the file.
const MAX_LINE_BYTES: usize = 4096;
/// Schema version of a record.
const SCHEMA: u32 = 1;

/// One finished generation. Numbers only, plus a model pseudonym and an allow-listed finish reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagRecord {
    pub schema: u32,
    /// Unix seconds.
    pub ts: u64,
    /// First 16 hex digits of SHA-256 of the model name (a pseudonym, not the file's content hash).
    pub model: String,
    pub prompt_tokens: u64,
    pub generated_tokens: u64,
    pub ttft_ms: f64,
    pub total_ms: f64,
    pub tokens_per_sec: f64,
    pub active_param_ratio: f64,
    pub kv_cache_bytes: u64,
    pub ssm_state_bytes: u64,
    /// Peak private memory of the runtime process so far, bytes (0 when unknown).
    pub peak_process_bytes: u64,
    /// `stop`, `length`, `cancelled` or `other`.
    pub finish: String,
}

fn finite(v: f64) -> f64 {
    if v.is_finite() && v >= 0.0 {
        v
    } else {
        0.0
    }
}

/// The model pseudonym: first 16 hex digits of SHA-256 of `name`.
pub fn model_pseudonym(name: &str) -> String {
    hex::encode(Sha256::digest(name.as_bytes()))[..16].to_string()
}

impl DiagRecord {
    /// Builds a record from a finished generation.
    pub fn from_result(
        model_name: &str,
        res: &GenerationResult,
        ts: u64,
        peak_process_bytes: u64,
    ) -> Self {
        let finish = match res.finish_reason.as_str() {
            "stop" | "length" | "cancelled" => res.finish_reason.clone(),
            _ => "other".into(),
        };
        Self {
            schema: SCHEMA,
            ts,
            model: model_pseudonym(model_name),
            prompt_tokens: res.prompt_tokens as u64,
            generated_tokens: res.generated_tokens as u64,
            ttft_ms: finite(res.ttft_ms),
            total_ms: finite(res.total_ms),
            tokens_per_sec: finite(res.tokens_per_sec),
            active_param_ratio: finite(res.active_param_ratio),
            kv_cache_bytes: res.kv_cache_bytes as u64,
            ssm_state_bytes: res.ssm_state_bytes as u64,
            peak_process_bytes,
            finish,
        }
    }

    /// True when a record read back from disk has the expected shape (CWE-20).
    fn plausible(&self) -> bool {
        self.schema == SCHEMA
            && self.model.len() == 16
            && self.model.bytes().all(|b| b.is_ascii_hexdigit())
            && matches!(
                self.finish.as_str(),
                "stop" | "length" | "cancelled" | "other"
            )
            && [
                self.ttft_ms,
                self.total_ms,
                self.tokens_per_sec,
                self.active_param_ratio,
            ]
            .iter()
            .all(|v| v.is_finite() && *v >= 0.0)
    }
}

struct Inner {
    records: VecDeque<DiagRecord>,
    /// Lines currently in the file (for compaction).
    file_lines: usize,
}

/// The bounded local log. Lives in `RuntimeAppState`.
pub struct DiagnosticsStore {
    path: Option<PathBuf>,
    inner: std::sync::Mutex<Inner>,
}

impl std::fmt::Debug for DiagnosticsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagnosticsStore")
            .field("persisted", &self.path.is_some())
            .finish_non_exhaustive()
    }
}

impl DiagnosticsStore {
    /// A store kept in memory only.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            inner: std::sync::Mutex::new(Inner {
                records: VecDeque::new(),
                file_lines: 0,
            }),
        }
    }

    /// A store persisted to `path` (JSON Lines); loads the last [`MAX_RECORDS`] valid records already there.
    /// Unreadable or malformed lines are skipped (fail safe).
    pub fn open(path: PathBuf) -> Self {
        let mut records = VecDeque::new();
        let mut file_lines = 0usize;
        // SECURITY: a file of an older version may be readable to every account of the computer. It is made private at
        // the start, also while the switch is off. A failure changes nothing here: `push` then writes no more (CWE-732).
        if path.exists() && crate::key_file::check_private(&path).is_err() {
            let _ = crate::key_file::make_private(&path);
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines() {
                file_lines += 1;
                if line.len() > MAX_LINE_BYTES {
                    continue;
                }
                if let Ok(r) = serde_json::from_str::<DiagRecord>(line) {
                    if r.plausible() {
                        records.push_back(r);
                        if records.len() > MAX_RECORDS {
                            records.pop_front();
                        }
                    }
                }
            }
        }
        Self {
            path: Some(path),
            inner: std::sync::Mutex::new(Inner {
                records,
                file_lines,
            }),
        }
    }

    /// Appends one record (memory, and the file when persisted). Write errors are ignored: diagnostics must never
    /// fail a generation.
    pub fn push(&self, r: DiagRecord) {
        let Ok(mut g) = self.inner.lock() else { return };
        g.records.push_back(r.clone());
        while g.records.len() > MAX_RECORDS {
            g.records.pop_front();
        }
        let Some(path) = &self.path else { return };
        if g.file_lines + 1 >= 2 * MAX_RECORDS {
            // Compact: rewrite the kept records through a temporary file and an atomic rename.
            let tmp = path.with_extension("jsonl.tmp");
            // A leftover of a compaction that stopped half way; the new file is always made fresh and private.
            let _ = std::fs::remove_file(&tmp);
            let ok = (|| -> std::io::Result<()> {
                // SECURITY: private before the first record is in it; the rename keeps its rights (CWE-732).
                let mut f = crate::key_file::create_private(&tmp).map_err(std::io::Error::other)?;
                for rec in &g.records {
                    serde_json::to_writer(&mut f, rec)?;
                    f.write_all(b"\n")?;
                }
                f.sync_all()?;
                std::fs::rename(&tmp, path)
            })();
            if ok.is_ok() {
                g.file_lines = g.records.len();
            } else {
                let _ = std::fs::remove_file(&tmp);
            }
            return;
        }
        if let Ok(line) = serde_json::to_string(&r) {
            // SECURITY: for its owner only, from the first record on (CWE-732).
            let res = crate::key_file::append_private(path)
                .map_err(std::io::Error::other)
                .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()));
            if res.is_ok() {
                g.file_lines += 1;
            }
        }
    }

    /// A copy of the records, oldest first.
    pub fn records(&self) -> Vec<DiagRecord> {
        self.inner
            .lock()
            .map(|g| g.records.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Deletes every record, in memory and on disk. Returns how many were removed.
    pub fn delete_all(&self) -> usize {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        let n = g.records.len();
        g.records.clear();
        g.file_lines = 0;
        if let Some(p) = &self.path {
            let _ = std::fs::remove_file(p);
        }
        n
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Records a finished generation when the switch is on; does nothing (and reads nothing) when it is off or while
/// ephemeral mode is on.
pub async fn record(state: &Arc<RuntimeAppState>, model_name: &str, res: &GenerationResult) {
    // SECURITY: ephemeral mode writes nothing about a request to disk, not even its numbers (NIST SC-28, MP-6).
    if crate::fourth_mode_assurance::ephemeral_mode_enabled() {
        return;
    }
    if !state.safeguards.read().await.is_enabled(SWITCH_ID) {
        return;
    }
    let peak = nexus_ollama::big_model::mem_sample().process_private_peak;
    state
        .diagnostics
        .push(DiagRecord::from_result(model_name, res, now_secs(), peak));
}

/// Summary numbers over the records, for the export bundle.
#[derive(Debug, Serialize)]
struct Summary {
    records: usize,
    median_ttft_ms: f64,
    median_tokens_per_sec: f64,
}

fn median(mut v: Vec<f64>) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

/// `GET /v1/nexus/diagnostics` (management): whether the log is on and its records.
pub async fn handle_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let enabled = state.safeguards.read().await.is_enabled(SWITCH_ID);
    let records = state.diagnostics.records();
    // DIAG-6: exactly what would be shared publicly now, so the person can read it before and while sharing.
    let preview = crate::diagnostics_public::preview(&state);
    Json(serde_json::json!({
        "enabled": enabled,
        "switch": SWITCH_ID,
        "max_records": MAX_RECORDS,
        "records": records,
        "public_share": {
            "status": crate::diagnostics_public::status(),
            "preview": preview,
            "min_runs": crate::diagnostics_public::MIN_RUNS,
        },
    }))
    .into_response()
}

/// `POST /v1/nexus/diagnostics/export` (management): a redacted bundle (records plus coarse hardware facts) for the
/// person to save or attach to a benchmark. Nothing is sent anywhere by this route.
pub async fn handle_export(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let records = state.diagnostics.records();
    let summary = Summary {
        records: records.len(),
        median_ttft_ms: median(records.iter().map(|r| r.ttft_ms).collect()),
        median_tokens_per_sec: median(records.iter().map(|r| r.tokens_per_sec).collect()),
    };
    // SECURITY: only coarse hardware numbers; no host name, user name, paths or addresses (CWE-200, CWE-359).
    let hw = &state.hardware;
    Json(serde_json::json!({
        "bundle": "nexus-diagnostics",
        "schema": SCHEMA,
        "created": now_secs(),
        "hardware": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "logical_cores": hw.cpu_logical_cores,
            "total_ram_gib": hw.total_ram_bytes >> 30,
            "simd": hw.active_simd,
        },
        "summary": summary,
        "records": records,
        // DIAG-1 (storage facts, 2026-12-07): the last desktop slice run's numbers (workers, sweeps, wrong reads,
        // one-off wrong reads, read speed, drive class). No paths or file names (CWE-200).
        "last_slice_run": crate::storage_reports::last_slice_run(),
    }))
    .into_response()
}

/// `POST /v1/nexus/diagnostics/delete` (management): deletes every record, in memory and on disk.
pub async fn handle_delete(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let n = state.diagnostics.delete_all();
    // DIAG-6: deleting the log also stops sharing its public summary at once.
    crate::swarm_node::with_manager(|m| m.withdraw_diagnostics());
    Json(serde_json::json!({ "deleted": n })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(i: u64) -> DiagRecord {
        DiagRecord {
            schema: SCHEMA,
            ts: i,
            model: model_pseudonym("m"),
            prompt_tokens: 3,
            generated_tokens: i,
            ttft_ms: 1.0,
            total_ms: 2.0,
            tokens_per_sec: 10.0,
            active_param_ratio: 1.0,
            kv_cache_bytes: 0,
            ssm_state_bytes: 0,
            peak_process_bytes: 0,
            finish: "stop".into(),
        }
    }

    #[test]
    fn pseudonym_hides_the_name() {
        let p = model_pseudonym("qwen2.5-0.5b-instruct-q8_0.nexus");
        assert_eq!(p.len(), 16);
        assert!(!p.contains("qwen"));
        assert_eq!(p, model_pseudonym("qwen2.5-0.5b-instruct-q8_0.nexus"));
    }

    #[test]
    fn memory_store_is_bounded_and_deletable() {
        let s = DiagnosticsStore::in_memory();
        for i in 0..(MAX_RECORDS as u64 + 50) {
            s.push(rec(i));
        }
        let r = s.records();
        assert_eq!(r.len(), MAX_RECORDS);
        assert_eq!(r[0].ts, 50, "oldest dropped first");
        assert_eq!(s.delete_all(), MAX_RECORDS);
        assert!(s.records().is_empty());
    }

    #[test]
    fn file_store_round_trips_skips_bad_lines_compacts_and_deletes() {
        let dir = std::env::temp_dir().join(format!("nexus_diag_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("diagnostics.jsonl");
        let s = DiagnosticsStore::open(path.clone());
        for i in 0..10 {
            s.push(rec(i));
        }
        // Other accounts of the computer cannot read it, and a file of an older version is tightened at the start.
        assert_eq!(crate::key_file::check_private(&path), Ok(()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(DiagnosticsStore::open(path.clone()).records().len(), 10);
            assert_eq!(crate::key_file::check_private(&path), Ok(()));
        }
        // Garbage, an unknown field, a bad pseudonym and an over-long line are all skipped on load.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(f, "not json").unwrap();
        let mut extra = serde_json::to_value(rec(99)).unwrap();
        extra["prompt"] = serde_json::json!("secret");
        writeln!(f, "{extra}").unwrap();
        let mut bad = rec(98);
        bad.model = "C:/Users/someone".into();
        writeln!(f, "{}", serde_json::to_string(&bad).unwrap()).unwrap();
        writeln!(f, "{}", "x".repeat(MAX_LINE_BYTES + 1)).unwrap();
        drop(f);
        let again = DiagnosticsStore::open(path.clone());
        assert_eq!(again.records().len(), 10);
        // Compaction keeps the file bounded.
        for i in 0..(2 * MAX_RECORDS as u64) {
            again.push(rec(i));
        }
        let lines = std::fs::read_to_string(&path).unwrap().lines().count();
        assert!(lines <= 2 * MAX_RECORDS, "{lines}");
        assert_eq!(crate::key_file::check_private(&path), Ok(()), "compacted");
        assert_eq!(
            DiagnosticsStore::open(path.clone()).records().len(),
            MAX_RECORDS
        );
        again.delete_all();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_from_results_are_clean() {
        let mut res: GenerationResult = serde_json::from_value(serde_json::json!({
            "text": "secret answer", "token_ids": [1, 2], "prompt_tokens": 5, "generated_tokens": 7,
            "ttft_ms": 1.0, "total_ms": 2.0, "tokens_per_sec": 3.0, "active_param_ratio": 1.0,
            "experts_evaluated": 0, "experts_skipped": 0, "kv_cache_bytes": 0, "ssm_state_bytes": 0,
            "finish_reason": "stop"
        }))
        .unwrap();
        res.ttft_ms = f64::NAN;
        res.tokens_per_sec = -1.0;
        res.finish_reason = "stop\nINJECT".into();
        let r = DiagRecord::from_result("model-a", &res, 1, 2);
        assert_eq!((r.prompt_tokens, r.generated_tokens), (5, 7));
        assert_eq!((r.ttft_ms, r.tokens_per_sec), (0.0, 0.0));
        assert_eq!(r.finish, "other");
        assert!(r.plausible());
    }
}
