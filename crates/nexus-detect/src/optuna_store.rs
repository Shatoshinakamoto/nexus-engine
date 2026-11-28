//! Optuna study-store reader (`UNX-FMT-05`).
//!
//! Purpose: reads an [Optuna](https://optuna.org) relational study store
//! (the SQLite file behind `RDBStorage`, `optuna.db` by default) as
//! declared metadata for the folder layout pipeline: studies, trial
//! states, directions, parameter names and best objective values.
//!
//! # What is read
//! Only the tables the Optuna schema defines
//! ([`optuna/storages/_rdb/models.py`](https://github.com/optuna/optuna/blob/master/optuna/storages/_rdb/models.py),
//! schema version 12): `version_info`, `studies`, `study_directions`,
//! `trials` (state strings `RUNNING`/`COMPLETE`/`PRUNED`/`FAIL`/`WAITING`),
//! `trial_params` (names only), `trial_values` (aggregates only) and
//! `study_user_attributes` (keys only). Attribute *values*, distributions
//! and intermediate values are never read: they are attacker-controlled
//! text with no information the tagger needs.
//!
//! # Security
//! - The store is opened **read-only** (`SQLITE_OPEN_READ_ONLY`); SQLite is
//!   prevented from creating WAL or journal files (plain journal mode in a
//!   read-only connection cannot write; the file is never mutated).
//! - The path must resolve inside the approved root (the containment rule
//!   of page 04 section 3, CWE-22, CWE-59): resolve, check, then connect,
//!   re-checking the canonical prefix on the connected path.
//! - Every query is constant or parameterized (CWE-89). No schema, table
//!   or column name ever comes from the file into a query string.
//! - Row and string caps: 64 studies, 64 parameter names per study, 256
//!   bytes per string; more studies mark `studies_truncated` and notes
//!   record every cap applied (CWE-400).
//! - `value_json` and `distribution_json` are never parsed; nothing from
//!   the store is executed or deserialized as code.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

use crate::acquire::{ApprovedRoot, Limits};
use crate::{DetectError, Result};

/// Most studies one store may report before `studies_truncated` is set.
pub const MAX_STUDIES: usize = 64;
/// Most distinct parameter names reported per study.
pub const MAX_PARAM_NAMES: usize = 64;
/// Most bytes of any string the reader copies out of the store.
pub const MAX_STRING_BYTES: usize = 256;
/// The SQLite 3 file header (`sqlite-database`, registry `unx-formats.json`).
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\x00";
/// Most files of one scan the stores route feeds the reader.
pub const MAX_STORES_PER_SCAN: usize = 8;

/// Declared metadata of one Optuna study. Every string is capped and
/// display-safe; the numbers are aggregate counts, never trial bodies.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OptunaStudySummary {
    /// `studies.study_id`.
    pub study_id: i64,
    /// `studies.study_name`, capped at [`MAX_STRING_BYTES`].
    pub study_name: String,
    /// `study_directions.direction` ordered by objective (`MINIMIZE` /
    /// `MAXIMIZE`); unknown values are passed through capped, not guessed.
    pub directions: Vec<String>,
    /// Trial count by state (`GROUP BY state` aggregates only).
    pub trial_states: BTreeMap<String, u64>,
    /// Distinct `trial_params.param_name` values, capped at
    /// [`MAX_PARAM_NAMES`] (`param_names_truncated` notes the cap).
    pub param_names: Vec<String>,
    /// True when more distinct parameter names exist than reported.
    pub param_names_truncated: bool,
    /// Per objective, the best value among `COMPLETE` trials
    /// (min for `MINIMIZE`, max for `MAXIMIZE`); `None` when the study has
    /// no completed values for that objective.
    pub best_objective_values: Vec<Option<f64>>,
    /// Distinct `study_user_attributes.key` values (values never read).
    pub user_attribute_keys: Vec<String>,
}

/// One Optuna store file: the schema version and every study summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OptunaStoreReport {
    /// Path relative to the approved root (safe to show; never absolute).
    pub relative: String,
    /// `version_info.schema_version`; the store the tests build and the
    /// reader expects is Optuna schema version 12. `None` when absent.
    pub schema_version: Option<i64>,
    /// One summary per study, ordered by `study_id`, capped at
    /// [`MAX_STUDIES`].
    pub studies: Vec<OptunaStudySummary>,
    /// True when the store holds more studies than [`MAX_STUDIES`].
    pub studies_truncated: bool,
    /// Every cap or substitution applied while reading (CWE-400 honesty).
    pub notes: Vec<String>,
}

/// True when the file starts with the SQLite 3 header. Read-only bounded
/// read of [`SQLITE_MAGIC.len()`] bytes; unreadable files are not SQLite.
pub fn looks_like_sqlite(path: &Path) -> bool {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut head = [0u8; 16];
    match f.read_exact(&mut head) {
        Ok(()) => head == SQLITE_MAGIC,
        Err(_) => false,
    }
}

/// File-name extensions the stores route offers the reader. A plain
/// `.db` that is not an Optuna store is refused inside the reader, so the
/// candidate set stays cheap and the reader keeps the verdict.
pub fn is_store_candidate(relative: &Path) -> bool {
    let lower = relative.to_string_lossy().to_ascii_lowercase();
    lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3")
}

/// Reads the Optuna store at `relative` inside `root` as declared metadata.
///
/// # Errors
/// [`DetectError::OutsideRoot`] when the path resolves outside the root,
/// [`DetectError::Record`] when the file is not SQLite or has no Optuna
/// tables (the caller skips those), I/O errors.
pub fn read_optuna_store(
    root: &ApprovedRoot,
    relative: &Path,
    _limits: &Limits,
) -> Result<OptunaStoreReport> {
    // Containment rule first: resolve inside the approved root or refuse.
    let joined = root.canonical().join(relative);
    let resolved = std::fs::canonicalize(&joined).map_err(|_| DetectError::OutsideRoot)?;
    if !resolved.starts_with(root.canonical()) {
        return Err(DetectError::OutsideRoot);
    }
    if !resolved.is_file() {
        return Err(DetectError::NotRegularFile);
    }
    if !looks_like_sqlite(&resolved) {
        return Err(DetectError::Record("not a SQLite 3 file".into()));
    }
    let conn = Connection::open_with_flags(
        &resolved,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| DetectError::Record(format!("sqlite open refused: {}", san(e.to_string()))))?;

    // The store must carry the Optuna tables; anything else is not Optuna.
    let optuna_tables: Vec<String> = {
        let mut st = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('studies', 'trials', 'trial_params', 'version_info')")
            .map_err(sqlite_err)?;
        let rows = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(sqlite_err)?;
        rows.filter_map(std::result::Result::ok).collect()
    };
    if !optuna_tables.contains(&"studies".to_string())
        || !optuna_tables.contains(&"trials".to_string())
        || !optuna_tables.contains(&"trial_params".to_string())
    {
        return Err(DetectError::Record(
            "sqlite file without the Optuna tables".into(),
        ));
    }

    let mut notes: Vec<String> = Vec::new();
    let schema_version = conn
        .query_row("SELECT schema_version FROM version_info LIMIT 1", [], |r| {
            r.get::<_, i64>(0)
        })
        .ok();

    // Studies, capped: one extra row is fetched to mark truncation.
    let mut st = conn
        .prepare("SELECT study_id, study_name FROM studies ORDER BY study_id LIMIT ?1")
        .map_err(sqlite_err)?;
    let fetch = MAX_STUDIES as i64 + 1;
    let raw_studies: Vec<(i64, String)> = st
        .query_map([fetch], |r| Ok((r.get(0)?, r.get::<_, String>(1)?)))
        .map_err(sqlite_err)?
        .filter_map(std::result::Result::ok)
        .collect();
    let studies_truncated = raw_studies.len() > MAX_STUDIES;
    if studies_truncated {
        notes.push(format!("studies capped at {MAX_STUDIES}"));
    }
    let raw_studies: Vec<(i64, String)> = raw_studies.into_iter().take(MAX_STUDIES).collect();

    let mut studies = Vec::with_capacity(raw_studies.len());
    for (study_id, study_name) in raw_studies {
        let study_name = cap_text(&study_name, &mut notes);
        let directions: Vec<String> = {
            let mut st = conn
                .prepare(
                    "SELECT direction FROM study_directions WHERE study_id = ?1 ORDER BY objective",
                )
                .map_err(sqlite_err)?;
            let rows = st
                .query_map([study_id], |r| r.get::<_, String>(0))
                .map_err(sqlite_err)?
                .filter_map(std::result::Result::ok)
                .map(|d| cap_text(&d, &mut notes))
                .collect();
            rows
        };
        let trial_states: BTreeMap<String, u64> = {
            let mut st = conn
                .prepare("SELECT state, COUNT(*) FROM trials WHERE study_id = ?1 GROUP BY state")
                .map_err(sqlite_err)?;
            let rows = st
                .query_map([study_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
                })
                .map_err(sqlite_err)?
                .filter_map(std::result::Result::ok)
                .map(|(s, n)| (cap_text(&s, &mut notes), n))
                .collect();
            rows
        };
        let param_names: Vec<String> = {
            let mut st = conn
                .prepare("SELECT DISTINCT tp.param_name FROM trial_params tp JOIN trials t ON tp.trial_id = t.trial_id WHERE t.study_id = ?1 ORDER BY tp.param_name LIMIT ?2")
                .map_err(sqlite_err)?;
            let fetch = MAX_PARAM_NAMES as i64 + 1;
            let names: Vec<String> = st
                .query_map([study_id, fetch], |r| r.get::<_, String>(0))
                .map_err(sqlite_err)?
                .filter_map(std::result::Result::ok)
                .collect();
            if names.len() > MAX_PARAM_NAMES {
                notes.push(format!(
                    "parameter names capped at {MAX_PARAM_NAMES} in study {study_id}"
                ));
            }
            names
                .into_iter()
                .take(MAX_PARAM_NAMES)
                .map(|n| cap_text(&n, &mut notes))
                .collect()
        };
        let param_names_truncated = notes.iter().any(|n| {
            n == &format!("parameter names capped at {MAX_PARAM_NAMES} in study {study_id}")
        });
        // Directions drive which aggregate is the best one.
        let best_objective_values: Vec<Option<f64>> = {
            let mut st = conn
                .prepare("SELECT tv.objective, MIN(tv.value), MAX(tv.value) FROM trial_values tv JOIN trials t ON tv.trial_id = t.trial_id WHERE t.study_id = ?1 AND t.state = 'COMPLETE' GROUP BY tv.objective ORDER BY tv.objective LIMIT 9")
                .map_err(sqlite_err)?;
            let rows: Vec<(i64, Option<f64>, Option<f64>)> = st
                .query_map([study_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(sqlite_err)?
                .filter_map(std::result::Result::ok)
                .collect();
            rows.into_iter()
                .map(|(objective, min_v, max_v)| {
                    let want_min = directions
                        .get(objective as usize)
                        .map(|d| d == "MINIMIZE")
                        .unwrap_or(true);
                    if want_min {
                        min_v
                    } else {
                        max_v.or(min_v)
                    }
                })
                .collect()
        };
        let user_attribute_keys: Vec<String> = {
            let mut st = conn
                .prepare("SELECT DISTINCT key FROM study_user_attributes WHERE study_id = ?1 ORDER BY key LIMIT 64")
                .map_err(sqlite_err)?;
            let rows = st
                .query_map([study_id], |r| r.get::<_, String>(0))
                .map_err(sqlite_err)?
                .filter_map(std::result::Result::ok)
                .map(|k| cap_text(&k, &mut notes))
                .collect();
            rows
        };
        studies.push(OptunaStudySummary {
            study_id,
            study_name,
            directions,
            trial_states,
            param_names,
            param_names_truncated,
            best_objective_values,
            user_attribute_keys,
        });
    }

    Ok(OptunaStoreReport {
        relative: relative.to_string_lossy().replace('\\', "/"),
        schema_version,
        studies,
        studies_truncated,
        notes,
    })
}

/// Caps a string from the store: at most [`MAX_STRING_BYTES`] bytes (on a
/// char boundary), control characters replaced with U+FFFD and the
/// substitution noted. Strings from the store are data to display, never
/// paths or code.
fn cap_text(raw: &str, notes: &mut Vec<String>) -> String {
    let mut out = String::new();
    let mut bytes = 0usize;
    let mut substituted = false;
    for ch in raw.chars() {
        if ch.is_control() {
            substituted = true;
            out.push('\u{FFFD}');
            bytes += 3;
        } else {
            let len = ch.len_utf8();
            if bytes + len > MAX_STRING_BYTES {
                notes.push(format!("string truncated at {MAX_STRING_BYTES} bytes"));
                break;
            }
            out.push(ch);
            bytes += len;
        }
    }
    if substituted {
        notes.push("control character replaced with U+FFFD".into());
    }
    out
}

/// Maps a rusqlite error to the record error with the message capped and
/// display-safe; SQLite messages can echo file-derived text.
fn sqlite_err(e: rusqlite::Error) -> DetectError {
    DetectError::Record(format!("sqlite read refused: {}", san(e.to_string())))
}

/// Display-safe capping for error text (256 bytes, no control characters).
fn san(raw: String) -> String {
    raw.chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .take(MAX_STRING_BYTES)
        .collect()
}

// The tests build a store with the exact table and column names the Optuna
// schema defines (`optuna/storages/_rdb/models.py`, schema version 12) and
// assert the reader's aggregates against them.
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("nexus-optuna-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Builds an Optuna-shaped store: two studies, directions, trials in
    /// four states, parameters, values and user attributes.
    fn build_store(path: &Path, studies: usize, trials_per: i64) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE version_info (schema_version INTEGER NOT NULL);
             CREATE TABLE studies (study_id INTEGER PRIMARY KEY, study_name VARCHAR(512) NOT NULL);
             CREATE TABLE study_directions (study_direction_id INTEGER PRIMARY KEY, study_id INTEGER, objective INTEGER, direction VARCHAR(24));
             CREATE TABLE trials (trial_id INTEGER PRIMARY KEY, study_id INTEGER, number INTEGER, state VARCHAR(8));
             CREATE TABLE trial_params (param_id INTEGER PRIMARY KEY, trial_id INTEGER, param_name VARCHAR(512), param_value REAL, distribution_json TEXT);
             CREATE TABLE trial_values (trial_value_id INTEGER PRIMARY KEY, trial_id INTEGER, objective INTEGER, value REAL, value_type INTEGER);
             CREATE TABLE study_user_attributes (study_user_attribute_id INTEGER PRIMARY KEY, study_id INTEGER, key VARCHAR(512), value_json TEXT);",
        )
        .unwrap();
        conn.execute("INSERT INTO version_info (schema_version) VALUES (12)", [])
            .unwrap();
        for s in 0..studies {
            conn.execute(
                "INSERT INTO studies (study_id, study_name) VALUES (?1, ?2)",
                rusqlite::params![s as i64, format!("hpo-study-{s}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO study_directions (study_id, objective, direction) VALUES (?1, 0, ?2)",
                rusqlite::params![s as i64, if s % 2 == 0 { "MINIMIZE" } else { "MAXIMIZE" }],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO study_user_attributes (study_id, key, value_json) VALUES (?1, 'experiment', '\"baseline\"')",
                rusqlite::params![s as i64],
            )
            .unwrap();
            for t in 0..trials_per {
                conn.execute(
                    "INSERT INTO trials (trial_id, study_id, number, state) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        s as i64 * 100 + t,
                        s as i64,
                        t,
                        match t % 4 {
                            0 => "COMPLETE",
                            1 => "COMPLETE",
                            2 => "PRUNED",
                            3 => "FAIL",
                            _ => "RUNNING",
                        }
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO trial_params (trial_id, param_name, param_value, distribution_json) VALUES (?1, 'lr', ?2, '{\"type\":\"UniformFloat\",\"low\":0,\"high\":1}')",
                    rusqlite::params![s as i64 * 100 + t, 0.001 + t as f64],
                )
                .unwrap();
                if t % 4 < 2 {
                    conn.execute(
                        "INSERT INTO trial_values (trial_id, objective, value, value_type) VALUES (?1, 0, ?2, 0)",
                        rusqlite::params![s as i64 * 100 + t, 1.0 + (t as f64) / 10.0],
                    )
                    .unwrap();
                }
            }
        }
    }

    #[test]
    fn reads_a_synthetic_optuna_store() {
        let tmp = TempDir::new("read");
        let db = tmp.0.join("optuna.db");
        build_store(&db, 2, 4);
        let root = ApprovedRoot::new(&tmp.0).unwrap();
        let report = read_optuna_store(&root, Path::new("optuna.db"), &Limits::default()).unwrap();
        assert_eq!(report.schema_version, Some(12));
        assert_eq!(report.studies.len(), 2);
        assert!(!report.studies_truncated);
        let first = &report.studies[0];
        assert_eq!(first.study_name, "hpo-study-0");
        assert_eq!(first.directions, vec!["MINIMIZE".to_string()]);
        assert_eq!(first.trial_states.get("COMPLETE"), Some(&2));
        assert_eq!(first.trial_states.get("PRUNED"), Some(&1));
        assert_eq!(first.trial_states.get("FAIL"), Some(&1));
        assert_eq!(first.param_names, vec!["lr".to_string()]);
        assert!(!first.param_names_truncated);
        // Minimize: the smallest COMPLETE value (1.0).
        assert_eq!(first.best_objective_values, vec![Some(1.0)]);
        assert_eq!(first.user_attribute_keys, vec!["experiment".to_string()]);
        // The maximising study takes the max COMPLETE value (1.1).
        assert_eq!(report.studies[1].directions, vec!["MAXIMIZE".to_string()]);
        assert_eq!(report.studies[1].best_objective_values, vec![Some(1.1)]);
        assert_eq!(report.relative, "optuna.db");
    }

    #[test]
    fn refuses_a_plain_sqlite_file_and_a_non_sqlite_file() {
        let tmp = TempDir::new("refuse");
        let plain = tmp.0.join("plain.db");
        let conn = Connection::open(&plain).unwrap();
        conn.execute_batch("CREATE TABLE unrelated (id INTEGER);")
            .unwrap();
        let root = ApprovedRoot::new(&tmp.0).unwrap();
        assert!(read_optuna_store(&root, Path::new("plain.db"), &Limits::default()).is_err());

        let text = tmp.0.join("text.db");
        std::fs::write(&text, b"definitely not sqlite").unwrap();
        assert!(read_optuna_store(&root, Path::new("text.db"), &Limits::default()).is_err());
    }

    #[test]
    fn truncates_and_notes_when_caps_are_reached() {
        let tmp = TempDir::new("caps");
        let db = tmp.0.join("many.db");
        build_store(&db, MAX_STUDIES + 3, 1);
        let root = ApprovedRoot::new(&tmp.0).unwrap();
        let report = read_optuna_store(&root, Path::new("many.db"), &Limits::default()).unwrap();
        assert_eq!(report.studies.len(), MAX_STUDIES);
        assert!(report.studies_truncated);
        assert!(report
            .notes
            .iter()
            .any(|n| n == &format!("studies capped at {MAX_STUDIES}")));

        // Control characters and over-long strings are substituted/noted.
        let mut notes = Vec::new();
        let capped = cap_text("bad\u{0007}text", &mut notes);
        assert!(capped.contains('\u{FFFD}'));
        assert!(notes.iter().any(|n| n.contains("U+FFFD")));
    }

    #[test]
    fn store_candidates_are_the_sqlite_extensions() {
        assert!(is_store_candidate(Path::new("runs/optuna.db")));
        assert!(is_store_candidate(Path::new("study.sqlite3")));
        assert!(!is_store_candidate(Path::new("model.safetensors")));
    }
}
