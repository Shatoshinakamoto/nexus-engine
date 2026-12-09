//! File: crates/nexus-embodb/src/done_criteria.rs
//!
//! Purpose: EMB-32 done-criteria library required by `task_finish` (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! Maintains explicit verification criteria per `task_type` (`file_sha256`, `command_exit_zero`, `setting_readback`,
//! `receipt_present`, `required_fields`) and gates [`Ledger::finish`] through [`DoneCriteria::finish_checked`] so an
//! agent cannot report `done = true` without verifiable proof matching the task type.
//!
//! Inputs: criteria definitions per `task_type`, task id + lease token + structured proof JSON on completion.
//! Outputs: [`DoneCheckReport`] listing satisfied vs unmet checks; `Err(EmbError("criteria_unmet"))` when proof fails.
//!
//! Security controls:
//! - Ends unverified "I did it" false-done reports (OWASP LLM06 / integrity): `finish_checked` validates every
//!   registered criterion BEFORE marking a ledger task done, keeping the task open when proof fails.
//! - Parameterised SQL (CWE-89) inside 0600 symlink-refusing SQLite files (`open_db`).
//! - Bounded rules & proof fields (CWE-20, CWE-400).
//!
//! Dependencies: rusqlite, serde, serde_json, crate::{store, ledger, receipts}.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ledger::Ledger;
use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a done-criteria library file.
pub const KIND: &str = "nexus-embodb-donecriteria-v1";
const MAX_TYPES: i64 = 1_000;

const SCHEMA: &str = "
CREATE TABLE task_criteria(
  task_type TEXT PRIMARY KEY,
  spec_json TEXT NOT NULL,
  updated_ms INTEGER NOT NULL
);
";

/// Individual proof rule evaluated before a task can mark itself done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CriterionRule {
    /// Requires `proof.file_sha256` to match a 64-hex digest (and optional expected value).
    FileHashPresent { expected_sha256: Option<String> },
    /// Requires `proof.exit_code == 0`.
    CommandExitZero,
    /// Requires `proof.readback_key == key` and optional expected value match.
    SettingReadback {
        key: String,
        expected_value: Option<String>,
    },
    /// Requires `proof.receipt_seq` positive integer (recorded in ReceiptLog).
    ReceiptPresent,
    /// Requires `proof.checks[field] == true`.
    CustomBool { field: String },
}

/// Set of required checks for one `task_type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoneSpec {
    pub task_type: String,
    pub rules: Vec<CriterionRule>,
}

/// Verification result returned by [`DoneCriteria::evaluate`] or [`DoneCriteria::finish_checked`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoneCheckReport {
    pub task_type: String,
    pub passed: bool,
    pub satisfied: Vec<String>,
    pub missing: Vec<String>,
}

fn check_type(t: &str) -> Result<(), EmbError> {
    let ok = !t.is_empty()
        && t.len() <= 64
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_task_type"))
    }
}

fn rule_label(r: &CriterionRule) -> String {
    match r {
        CriterionRule::FileHashPresent { .. } => "file_hash".into(),
        CriterionRule::CommandExitZero => "command_exit_zero".into(),
        CriterionRule::SettingReadback { key, .. } => format!("setting_readback:{key}"),
        CriterionRule::ReceiptPresent => "receipt_present".into(),
        CriterionRule::CustomBool { field } => format!("custom:{field}"),
    }
}

fn check_rule(rule: &CriterionRule, proof: &Value) -> bool {
    match rule {
        CriterionRule::FileHashPresent { expected_sha256 } => {
            let Some(got) = proof.get("file_sha256").and_then(|v| v.as_str()) else {
                return false;
            };
            let is_hex = got.len() == 64 && got.bytes().all(|b| b.is_ascii_hexdigit());
            if !is_hex {
                return false;
            }
            expected_sha256
                .as_deref()
                .is_none_or(|exp| exp.eq_ignore_ascii_case(got))
        }
        CriterionRule::CommandExitZero => {
            proof.get("exit_code").and_then(|v| v.as_i64()) == Some(0)
        }
        CriterionRule::SettingReadback {
            key,
            expected_value,
        } => {
            let key_ok = proof
                .get("readback_key")
                .and_then(|v| v.as_str())
                .is_some_and(|k| k == key);
            if !key_ok {
                return false;
            }
            expected_value.as_deref().is_none_or(|exp| {
                proof
                    .get("readback_value")
                    .and_then(|v| v.as_str())
                    .is_some_and(|val| val == exp)
            })
        }
        CriterionRule::ReceiptPresent => proof
            .get("receipt_seq")
            .and_then(|v| v.as_i64())
            .is_some_and(|n| n > 0),
        CriterionRule::CustomBool { field } => {
            proof
                .get("checks")
                .and_then(|c| c.get(field))
                .and_then(|v| v.as_bool())
                == Some(true)
        }
    }
}

/// Persistent done-criteria registry enforcing proof before closing tasks.
pub struct DoneCriteria {
    con: Connection,
}

impl DoneCriteria {
    /// Opens or creates a done-criteria database (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// Creates an in-memory done-criteria library.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Registers or replaces done criteria for `spec.task_type`.
    pub fn register(&self, spec: &DoneSpec) -> Result<(), EmbError> {
        check_type(&spec.task_type)?;
        if spec.rules.is_empty() || spec.rules.len() > 32 {
            return Err(EmbError("bad_criteria"));
        }
        for r in &spec.rules {
            if let CriterionRule::SettingReadback { key, .. } = r {
                if !printable(key, 128) {
                    return Err(EmbError("bad_criteria"));
                }
            }
            if let CriterionRule::CustomBool { field } = r {
                if !printable(field, 64) {
                    return Err(EmbError("bad_criteria"));
                }
            }
        }
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM task_criteria", [], |r| r.get(0))
            .map_err(sq)?;
        let exists: bool = self
            .con
            .query_row(
                "SELECT COUNT(*) FROM task_criteria WHERE task_type=?1",
                [&spec.task_type],
                |r| r.get::<_, i64>(0),
            )
            .map_err(sq)?
            > 0;
        if !exists && n >= MAX_TYPES {
            return Err(EmbError("too_many_criteria"));
        }
        let json = serde_json::to_string(spec).map_err(|_| EmbError("store"))?;
        self.con
            .execute(
                "INSERT OR REPLACE INTO task_criteria(task_type, spec_json, updated_ms) VALUES(?1,?2,?3)",
                params![spec.task_type, json, now_ms()],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Evaluates `proof` against the registered rules for `task_type` without mutating `Ledger`.
    pub fn evaluate(&self, task_type: &str, proof: &Value) -> Result<DoneCheckReport, EmbError> {
        check_type(task_type)?;
        let raw: Option<String> = self
            .con
            .query_row(
                "SELECT spec_json FROM task_criteria WHERE task_type=?1",
                [task_type],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        let spec: DoneSpec = serde_json::from_str(&raw.ok_or(EmbError("unknown_task_type"))?)
            .map_err(|_| EmbError("store"))?;
        let mut satisfied = Vec::new();
        let mut missing = Vec::new();
        for rule in &spec.rules {
            let lbl = rule_label(rule);
            if check_rule(rule, proof) {
                satisfied.push(lbl);
            } else {
                missing.push(lbl);
            }
        }
        Ok(DoneCheckReport {
            task_type: task_type.into(),
            passed: missing.is_empty(),
            satisfied,
            missing,
        })
    }

    /// Requires every criterion for `task_type` to pass `proof` BEFORE calling `ledger.finish(..., true, note)`.
    /// When any check is missing/invalid, the task is NOT finished (`Err(EmbError("criteria_unmet"))`).
    pub fn finish_checked(
        &self,
        ledger: &Ledger,
        task_id: i64,
        lease_token: &str,
        task_type: &str,
        proof: &Value,
    ) -> Result<DoneCheckReport, EmbError> {
        let rep = self.evaluate(task_type, proof)?;
        if !rep.passed {
            return Err(EmbError("criteria_unmet"));
        }
        let note = format!("verified {}", rep.satisfied.join(", "));
        ledger.finish(task_id, lease_token, true, &note)?;
        Ok(rep)
    }

    /// Lists all registered task types.
    pub fn list_types(&self) -> Result<Vec<String>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT task_type FROM task_criteria ORDER BY task_type")
            .map_err(sq)?;
        let v = st
            .query_map([], |r| r.get(0))
            .map_err(sq)?
            .collect::<Result<_, _>>()
            .map_err(sq)?;
        Ok(v)
    }
}
