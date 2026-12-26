// =============================================================================
// @security NIST SP 800-53 AU-10 / SI-7 / CP-10 / SC-13, CWE-20 / CWE-22 / CWE-89 / CWE-345 / CWE-400
// File: crates/nexus-runtime/src/fourth_mode_live.rs
// Purpose: Connects the basic (base) fourth-mode rows of Domain II (sweeps) to the routes a person can
//          really call. Before this file the sweep engine pieces below were exercised only by tests;
//          now `POST /v1/nexus/sweeps/step` records findings, saves a crash-safe cursor and stops a
//          saturated sweep, and the `/v1/nexus/sweeps/...` routes read the ledger back.
//          Rows connected here:
//            CAP-041  persistent SQLite sweep cursor        (saved on every step, `restore` action)
//            CAP-045  atomic per-step checkpoint file       (written on every step)
//            CAP-051  SQLite audit and evidence ledger      (`finding` of a step, `findings` action)
//            CAP-052  duplicate and contradiction pass      (`findings` action with consolidate)
//            CAP-062  saturation auto-stop                  (`stop_when_saturated` on a step)
//            CAP-068  longitudinal health drift             (`drift` action)
//            CAP-074  slice presets                         (`/v1/nexus/sweeps/presets`)
// Inputs / outputs: request values already parsed by the route handlers in server.rs and
//          fourth_mode_api.rs; files under `<models folder>/.sweeps/` (sweeps.sqlite, presets.json,
//          `<sweep id>.nxckpt`). Nothing here opens a socket.
// Trust boundaries: sweep ids, finding text, preset names and configs come from request bodies. Every id
//          passes `validate_sweep_id` (no path separators, CWE-22), finding text is length bounded and
//          confidence is range checked before anything is written (CWE-20), SQL is parameterised inside
//          the engine (CWE-89), the folder is created with owner-only rights on Unix (CWE-732).
// Security controls: NIST SP 800-53 AU-9/AU-10 (append-only ledger), SI-7 (checkpoint integrity tag),
//          CP-10 (atomic checkpoint), SC-5 (bounded registries), CWE-400 (bounded detector registry).
// Dependencies: fourth_mode_sweep_engine (the engine pieces), rusqlite (already in the workspace).
// =============================================================================

use crate::fourth_mode::{ProgressiveModelCycler, SliceSwarmConfig, SweepFinding};
use crate::fourth_mode_sweep_engine as eng;
use crate::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Largest number of sweeps whose saturation window is tracked at once.
const MAX_DETECTORS: usize = 128;
/// Longest saturation window a caller may ask for (steps without a new distinct finding).
pub const MAX_SATURATION_WINDOW: usize = 4096;
/// Largest number of findings returned by one `findings` call.
const MAX_FINDINGS_RETURNED: usize = 10_000;

/// The folder that holds the cursor database, the findings ledger, the presets and the checkpoint files.
///
/// Security: created with owner-only rights on Unix so other local accounts cannot read findings (CWE-732).
pub fn sweeps_dir(models_dir: &Path) -> Result<PathBuf> {
    let dir = models_dir.join(".sweeps");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

/// Checks a finding before the sweep state is changed, so a refused finding never leaves a half applied step.
///
/// Security: confidence must be finite and in 0..=1, every text field at most 8 KiB (CWE-20, CWE-770).
pub fn validate_finding(f: &SweepFinding) -> Result<()> {
    if !f.epistemic_confidence.is_finite() || !(0.0..=1.0).contains(&f.epistemic_confidence) {
        return Err(bad("finding confidence must be in 0..=1"));
    }
    for s in [
        &f.target_symbol,
        &f.cwe_or_category,
        &f.summary,
        &f.proof_artifact_id,
    ] {
        if s.len() > 8192 {
            return Err(bad("finding field too long"));
        }
    }
    Ok(())
}

/// One saturation detector per sweep id, kept in memory only (a restart starts a new quiet window).
fn detectors() -> &'static Mutex<BTreeMap<String, eng::SaturationDetector>> {
    static D: OnceLock<Mutex<BTreeMap<String, eng::SaturationDetector>>> = OnceLock::new();
    D.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// One writer at a time for the ledger file (the verdict table is joined to it by row number).
fn ledger_lock() -> &'static Mutex<()> {
    static L: OnceLock<Mutex<()>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(()))
}

/// What one step changed on disk and whether the sweep should stop.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StepLive {
    pub findings_recorded: usize,
    pub cursor_saved: bool,
    pub checkpoint_file: String,
    pub saturated: bool,
    pub saturation_window: Option<usize>,
}

fn open_ledger(dir: &Path) -> Result<eng::SweepAuditLedger> {
    let ledger = eng::SweepAuditLedger::open(&dir.join("sweeps.sqlite"))?;
    Ok(ledger)
}

/// Opens the verdict table that sits next to the ledger. The engine's ledger has no verdict column, so
/// the verdict (does this finding report a problem?) is kept per ledger row number.
fn verdict_conn(dir: &Path) -> Result<rusqlite::Connection> {
    let c = rusqlite::Connection::open(dir.join("sweeps.sqlite"))
        .map_err(|e| RuntimeError::Format(format!("sqlite: {e}")))?;
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS sweep_finding_verdicts (
             seq INTEGER PRIMARY KEY,
             vulnerable INTEGER NOT NULL);",
    )
    .map_err(|e| RuntimeError::Format(format!("sqlite: {e}")))?;
    Ok(c)
}

/// Applies one sweep step to the durable stores.
///
/// Records each finding (CAP-051), upserts the SQLite cursor (CAP-041), writes the atomic checkpoint file
/// (CAP-045) and feeds the per step findings to the saturation detector (CAP-062).
///
/// Parameters: `models_dir` the runtime models folder; `cycler` a snapshot of the sweep after the step;
/// `steps` the findings of each executed step in order (an empty list for a step without a finding);
/// `vulnerable` the verdict of every finding in this call; `saturation_window` the quiet window, or `None`
/// to leave saturation off. Errors: invalid sweep id, bad finding, disk or SQLite failure.
///
/// Security: the cursor and ledger writes are parameterised, the checkpoint is temp file + fsync + rename
/// with an integrity tag, so a crash leaves the old or the new file, never a torn one (CWE-367, SI-7, CP-10).
pub fn on_step(
    models_dir: &Path,
    cycler: &ProgressiveModelCycler,
    steps: &[Vec<SweepFinding>],
    vulnerable: bool,
    saturation_window: Option<usize>,
) -> Result<StepLive> {
    eng::validate_sweep_id(&cycler.sweep_id)?;
    for f in steps.iter().flatten() {
        validate_finding(f)?;
    }
    let dir = sweeps_dir(models_dir)?;
    let mut recorded = 0usize;
    {
        let _w = ledger_lock()
            .lock()
            .map_err(|_| bad("ledger lock poisoned"))?;
        let ledger = open_ledger(&dir)?;
        let verdicts = verdict_conn(&dir)?;
        for f in steps.iter().flatten() {
            ledger.record(&cycler.sweep_id, f)?;
            // SECURITY: parameterised statement; the row number comes from SQLite, not from the request (CWE-89).
            verdicts
                .execute(
                    "INSERT OR REPLACE INTO sweep_finding_verdicts (seq, vulnerable)
                     VALUES ((SELECT max(seq) FROM sweep_findings), ?1)",
                    rusqlite::params![i64::from(vulnerable)],
                )
                .map_err(|e| RuntimeError::Format(format!("sqlite: {e}")))?;
            recorded += 1;
        }
    }
    eng::SweepCursorStore::open(&dir.join("sweeps.sqlite"))?.save(cycler)?;
    let ckpt = eng::write_checkpoint_atomic(&dir, &cycler.export_checkpoint())?;
    let mut saturated = false;
    if let Some(w) = saturation_window {
        if w == 0 || w > MAX_SATURATION_WINDOW {
            return Err(bad("saturation window must be 1..=4096 steps"));
        }
        let mut d = detectors()
            .lock()
            .map_err(|_| bad("detector registry poisoned"))?;
        if !d.contains_key(&cycler.sweep_id) && d.len() >= MAX_DETECTORS {
            return Err(bad("too many sweeps with a saturation window"));
        }
        let det = d
            .entry(cycler.sweep_id.clone())
            .or_insert_with(|| eng::SaturationDetector::new(w));
        for step in steps {
            saturated |= det.observe_step(step);
        }
    }
    Ok(StepLive {
        findings_recorded: recorded,
        cursor_saved: true,
        checkpoint_file: ckpt
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string(),
        saturated,
        saturation_window,
    })
}

/// Forgets the saturation window of a sweep (called when a sweep is restored or restarted).
pub fn reset_saturation(sweep_id: &str) {
    if let Ok(mut d) = detectors().lock() {
        d.remove(sweep_id);
    }
}

/// Answer of the `findings` action.
#[derive(Debug, Clone, Serialize)]
pub struct FindingsReport {
    pub sweep_id: String,
    pub count: usize,
    pub merkle_root: String,
    pub findings: Vec<SweepFinding>,
    pub consolidated: Option<eng::Consolidation>,
}

/// Reads the ledger back (CAP-051) and, on request, runs the duplicate and contradiction pass (CAP-052).
///
/// Parameters: `slice` limits the answer to one slice. Nothing is deleted: consolidation is a read side view.
pub fn findings_report(
    models_dir: &Path,
    sweep_id: &str,
    slice: Option<usize>,
    consolidate: bool,
) -> Result<FindingsReport> {
    eng::validate_sweep_id(sweep_id)?;
    let dir = sweeps_dir(models_dir)?;
    let ledger = open_ledger(&dir)?;
    let mut findings = ledger.findings(sweep_id, slice)?;
    let merkle_root = ledger.findings_merkle_root(sweep_id)?;
    let consolidated = if consolidate {
        let verdicts = verdict_conn(&dir)?;
        let mut stmt = verdicts
            .prepare(
                "SELECT f.slice_id, f.target_symbol, f.cwe_or_category, f.summary, f.confidence,
                        f.proof_artifact_id, COALESCE(v.vulnerable, 1)
                 FROM sweep_findings f LEFT JOIN sweep_finding_verdicts v ON v.seq = f.seq
                 WHERE f.sweep_id = ?1 AND (?2 IS NULL OR f.slice_id = ?2) ORDER BY f.seq",
            )
            .map_err(|e| RuntimeError::Format(format!("sqlite: {e}")))?;
        let items = stmt
            .query_map(rusqlite::params![sweep_id, slice.map(|s| s as i64)], |r| {
                Ok(eng::VerdictFinding {
                    finding: SweepFinding {
                        slice_id: r.get::<_, i64>(0)? as usize,
                        target_symbol: r.get(1)?,
                        cwe_or_category: r.get(2)?,
                        summary: r.get(3)?,
                        epistemic_confidence: r.get::<_, f64>(4)? as f32,
                        proof_artifact_id: r.get(5)?,
                    },
                    vulnerable: r.get::<_, i64>(6)? != 0,
                })
            })
            .map_err(|e| RuntimeError::Format(format!("sqlite: {e}")))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| RuntimeError::Format(format!("sqlite: {e}")))?;
        Some(eng::consolidate_findings(&items))
    } else {
        None
    };
    let count = findings.len();
    findings.truncate(MAX_FINDINGS_RETURNED);
    Ok(FindingsReport {
        sweep_id: sweep_id.to_string(),
        count,
        merkle_root,
        findings,
        consolidated,
    })
}

/// Compares two sweeps of the same project (CAP-068): what is new, what was resolved, what persists.
pub fn drift_report(
    models_dir: &Path,
    previous_id: &str,
    current_id: &str,
) -> Result<eng::HealthDrift> {
    eng::validate_sweep_id(previous_id)?;
    eng::validate_sweep_id(current_id)?;
    let ledger = open_ledger(&sweeps_dir(models_dir)?)?;
    Ok(eng::health_drift(
        &ledger.findings(previous_id, None)?,
        &ledger.findings(current_id, None)?,
    ))
}

/// Loads a sweep back from the SQLite cursor after a restart or a crash (CAP-041).
///
/// `config` must be the slice configuration the sweep was started with; a mismatch is refused by the engine.
/// Returns `None` when no cursor was saved for that id.
pub fn restore_cursor(
    models_dir: &Path,
    sweep_id: &str,
    config: SliceSwarmConfig,
) -> Result<Option<ProgressiveModelCycler>> {
    eng::validate_sweep_id(sweep_id)?;
    let dir = sweeps_dir(models_dir)?;
    eng::SweepCursorStore::open(&dir.join("sweeps.sqlite"))?.load(sweep_id, config)
}

fn presets_path(models_dir: &Path) -> Result<PathBuf> {
    Ok(sweeps_dir(models_dir)?.join("presets.json"))
}

/// Reads the saved presets (CAP-074); an absent file is an empty book. Every preset is re-validated.
pub fn presets_load(models_dir: &Path) -> Result<eng::SlicePresetBook> {
    let p = presets_path(models_dir)?;
    if !p.exists() {
        return Ok(eng::SlicePresetBook::default());
    }
    eng::SlicePresetBook::load(&p)
}

/// Adds or replaces one preset and saves the book atomically (temp file + rename).
pub fn presets_add(
    models_dir: &Path,
    name: &str,
    cfg: SliceSwarmConfig,
) -> Result<eng::SlicePresetBook> {
    let mut book = presets_load(models_dir)?;
    book.add(name, cfg)?;
    book.save(&presets_path(models_dir)?)?;
    Ok(book)
}

/// Body of `POST /v1/nexus/sweeps/presets`.
#[derive(Debug, Deserialize)]
pub struct PresetRequest {
    pub name: String,
    pub config: SliceSwarmConfig,
}
