// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/dp.rs
// Purpose: Differential-privacy query budget tracker on sensitive tables (fourth mode CAP-270).
//          The operator marks a table as restricted with a per-session epsilon budget. Callers
//          (models, tools) may then ask only for noisy aggregates (COUNT, clamped SUM) over it;
//          each answer adds Laplace noise with scale sensitivity/epsilon and charges epsilon to
//          the session's ledger row. When a session's spent epsilon would pass the ceiling, the
//          query is refused. Raw row reads of a restricted table are never offered here, and
//          the sandbox (sandbox.rs) cannot reach restricted tables at all.
//          Spent epsilon is persisted (nx_dp_spend), so a reconnect does not reset the budget —
//          this is what stops the intersection / averaging attack (repeat a query many times
//          and average the noise away).
// Inputs:  tenant, session id, table + column names (validated against the live schema),
//          one optional equality filter value, epsilon.
// Outputs: noisy numbers + remaining budget.
// Security controls:
//   - Privacy loss accounting under sequential composition (sum of epsilons), Dwork & Roth 2014.
//   - CSPRNG noise (ring::rand::SystemRandom), never a seeded PRNG (CWE-338).
//   - CWE-89: identifiers come only from PRAGMA table_info of a registered table and are
//     re-checked against [A-Za-z0-9_]{1,64}; values are bound parameters.
//   - CWE-20: epsilon in (0, 10], clamp bounds finite with lo < hi.
//   - Limit: floating-point Laplace sampling is not hardened against the Mironov 2012
//     least-significant-bit attack; noisy results are rounded to 1e-6 to blunt it. Documented
//     in docs/features/sqlite-nx.md.
// Dependencies: rusqlite, ring (CSPRNG).
// =============================================================================

use super::{validate_tenant, SqliteNx};
use crate::StoreError;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_dp_tables (
    tenant TEXT NOT NULL,
    table_name TEXT NOT NULL,
    budget REAL NOT NULL CHECK (budget > 0),
    PRIMARY KEY (tenant, table_name)
);
CREATE TABLE IF NOT EXISTS nx_dp_spend (
    tenant TEXT NOT NULL,
    session TEXT NOT NULL,
    table_name TEXT NOT NULL,
    spent REAL NOT NULL,
    queries INTEGER NOT NULL,
    PRIMARY KEY (tenant, session, table_name)
);
"#;

/// Largest epsilon one query may spend.
pub const MAX_QUERY_EPSILON: f64 = 10.0;

/// A noisy aggregate request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DpAggregate {
    /// Row count (sensitivity 1).
    Count,
    /// Sum of `column` with every value clamped to `[lo, hi]` (sensitivity max(|lo|, |hi|)).
    Sum { column: String, lo: f64, hi: f64 },
}

/// A noisy answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DpAnswer {
    pub value: f64,
    pub epsilon: f64,
    /// Laplace scale b = sensitivity / epsilon.
    pub scale: f64,
    pub spent: f64,
    pub remaining: f64,
}

fn ident_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// One Laplace(0, b) draw from the OS CSPRNG (inverse CDF).
pub fn laplace_noise(rng: &SystemRandom, b: f64) -> Result<f64, StoreError> {
    let mut buf = [0u8; 8];
    rng.fill(&mut buf)
        .map_err(|_| StoreError::Validation("CSPRNG unavailable".into()))?;
    // 53 random bits -> u in (0, 1), never exactly 0 or 1.
    let bits = u64::from_le_bytes(buf) >> 11;
    let u = (bits as f64 + 0.5) / (1u64 << 53) as f64 - 0.5; // (-0.5, 0.5)
    Ok(-b * u.signum() * (1.0 - 2.0 * u.abs()).ln())
}

impl SqliteNx {
    /// Marks `table` (an existing table with a `tenant` column) as restricted with a per-session
    /// epsilon `budget`. Operator API: not exposed to models.
    pub fn dp_register_table(
        &self,
        tenant: &str,
        table: &str,
        budget: f64,
    ) -> Result<(), StoreError> {
        validate_tenant(tenant)?;
        if !ident_ok(table) || !(budget.is_finite() && budget > 0.0) {
            return Err(StoreError::Validation("bad table name or budget".into()));
        }
        let conn = self.lock();
        let cols = table_columns(&conn, table)?;
        if !cols.iter().any(|c| c == "tenant") {
            return Err(StoreError::Validation(
                "restricted table needs a tenant column".into(),
            ));
        }
        conn.execute(
            "INSERT INTO nx_dp_tables(tenant, table_name, budget) VALUES (?1, ?2, ?3)
             ON CONFLICT(tenant, table_name) DO UPDATE SET budget = excluded.budget",
            params![tenant, table, budget],
        )?;
        Ok(())
    }

    /// True when `table` is restricted for `tenant`.
    pub fn dp_is_restricted(&self, tenant: &str, table: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT 1 FROM nx_dp_tables WHERE tenant = ?1 AND table_name = ?2",
                params![tenant, table],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Spent epsilon and query count of a session on a table.
    pub fn dp_spent(
        &self,
        tenant: &str,
        session: &str,
        table: &str,
    ) -> Result<(f64, i64), StoreError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT spent, queries FROM nx_dp_spend WHERE tenant = ?1 AND session = ?2 AND table_name = ?3",
                params![tenant, session, table],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0.0, 0)))
    }

    /// Noisy aggregate over a restricted table, optionally filtered by `column = value`.
    ///
    /// # Errors
    /// `Validation` when the table is not restricted, a name is not a real column, epsilon is
    /// out of range, or the session budget would be exceeded (nothing is charged then).
    ///
    /// # Security
    /// Budget check, charge and the aggregate read happen in one IMMEDIATE transaction, so two
    /// concurrent queries cannot both pass the last bit of budget (CWE-362).
    pub fn dp_query(
        &self,
        tenant: &str,
        session: &str,
        table: &str,
        agg: &DpAggregate,
        filter: Option<(&str, serde_json::Value)>,
        epsilon: f64,
    ) -> Result<DpAnswer, StoreError> {
        validate_tenant(tenant)?;
        super::validate_text("session", session, 128)?;
        if !(epsilon.is_finite() && epsilon > 0.0 && epsilon <= MAX_QUERY_EPSILON) {
            return Err(StoreError::Validation("epsilon must be in (0, 10]".into()));
        }
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, rusqlite::TransactionBehavior::Immediate)?;
        let budget: f64 = tx
            .query_row(
                "SELECT budget FROM nx_dp_tables WHERE tenant = ?1 AND table_name = ?2",
                params![tenant, table],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::Validation("table is not a registered restricted table".into())
            })?;
        let cols = table_columns(&tx, table)?;
        let check_col = |c: &str| -> Result<(), StoreError> {
            if ident_ok(c) && cols.iter().any(|x| x == c) {
                Ok(())
            } else {
                Err(StoreError::Validation("unknown column".into()))
            }
        };
        let (spent, queries): (f64, i64) = tx
            .query_row(
                "SELECT spent, queries FROM nx_dp_spend WHERE tenant = ?1 AND session = ?2 AND table_name = ?3",
                params![tenant, session, table],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0.0, 0));
        if spent + epsilon > budget + 1e-12 {
            return Err(StoreError::Validation(format!(
                "privacy budget exhausted: spent {spent:.3} of {budget:.3}, query needs {epsilon:.3}"
            )));
        }
        let (select, sensitivity) = match agg {
            DpAggregate::Count => ("COUNT(*)".to_string(), 1.0),
            DpAggregate::Sum { column, lo, hi } => {
                check_col(column)?;
                if !(lo.is_finite() && hi.is_finite() && lo < hi) {
                    return Err(StoreError::Validation(
                        "clamp bounds must be finite with lo < hi".into(),
                    ));
                }
                // SECURITY: column checked against PRAGMA table_info + ident allow-list (CWE-89);
                // the clamp bounds are bound parameters ?3 / ?4.
                (
                    format!("COALESCE(SUM(MIN(MAX(CAST(\"{column}\" AS REAL), ?3), ?4)), 0)"),
                    lo.abs().max(hi.abs()),
                )
            }
        };
        let (lo, hi) = match agg {
            DpAggregate::Sum { lo, hi, .. } => (*lo, *hi),
            DpAggregate::Count => (0.0, 0.0),
        };
        let fval = match &filter {
            Some((c, v)) => {
                check_col(c)?;
                Some(super::sandbox::to_sql(v)?)
            }
            None => None,
        };
        let where_extra = match &filter {
            Some((c, _)) => format!(" AND \"{c}\" = ?2"),
            None => " AND ?2 IS NULL".to_string(),
        };
        // SECURITY: table + columns validated above; values bound (CWE-89).
        let sql = format!("SELECT {select} FROM \"{table}\" WHERE tenant = ?1{where_extra}");
        let mut st = tx.prepare(&sql)?;
        let truth: f64 = match agg {
            DpAggregate::Count => {
                st.query_row(params![tenant, fval], |r| r.get::<_, i64>(0))? as f64
            }
            DpAggregate::Sum { .. } => st.query_row(params![tenant, fval, lo, hi], |r| r.get(0))?,
        };
        drop(st);
        let scale = sensitivity / epsilon;
        let noise = laplace_noise(&SystemRandom::new(), scale)?;
        let value = ((truth + noise) * 1e6).round() / 1e6;
        let new_spent = spent + epsilon;
        tx.execute(
            "INSERT INTO nx_dp_spend(tenant, session, table_name, spent, queries) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tenant, session, table_name) DO UPDATE SET spent = excluded.spent, queries = excluded.queries",
            params![tenant, session, table, new_spent, queries + 1],
        )?;
        tx.commit()?;
        Ok(DpAnswer {
            value,
            epsilon,
            scale,
            spent: new_spent,
            remaining: (budget - new_spent).max(0.0),
        })
    }
}

/// Column names of `table` from PRAGMA table_info (empty table name -> error).
fn table_columns(conn: &rusqlite::Connection, table: &str) -> Result<Vec<String>, StoreError> {
    if !ident_ok(table) {
        return Err(StoreError::Validation("bad table name".into()));
    }
    let mut st = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
    let cols: Vec<String> = st
        .query_map(params![table], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if cols.is_empty() {
        return Err(StoreError::Validation("no such table".into()));
    }
    Ok(cols)
}
