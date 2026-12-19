// =============================================================================
// File: crates/nexus-federation/src/federation.rs
// Purpose: CAP-255 orchestration. A `Federation` holds named, operator-defined `Mount`s (Postgres, MySQL,
//          DuckDB file, Parquet file, git log). A model queries a mount by name with SQL; the answer is JSON that
//          is passed through the Airlock interceptor (large answers are archived and replaced by a concept map).
// Inputs:  mount definitions (trusted), mount name + SQL (untrusted).
// Outputs: `FederatedOutcome`, plus an audit trail of every call.
// Security controls: deny by default (disabled until enabled, unknown mounts refused; NIST AC-3), least
//          privilege (read-only everywhere; AC-6), audit (who/what/when, SQL hash only, never the SQL or rows;
//          AU-2, CWE-532), untrusted-data labelling of results (OWASP LLM01), bounded results (CWE-400).
// =============================================================================

use crate::analytics::{Analytics, AnalyticsBuilder, Limits, QueryResult};
use crate::sources::{mysql_query, pg_query, MyMount, PgMount};
use crate::{valid_ident, FedError, Result};
use nexus_airlock::{Airlock, AirlockOutcome};
use nexus_store::NexusStore;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

/// What a mount points at.
#[derive(Debug, Clone)]
pub enum Mount {
    /// Postgres server (loopback or unix socket only).
    Postgres(PgMount),
    /// MySQL / MariaDB server (loopback or unix socket only).
    Mysql(MyMount),
    /// An existing DuckDB database file, opened read-only.
    DuckDbFile(PathBuf),
    /// A Parquet file exposed as one table named like the mount.
    Parquet(PathBuf),
    /// A git repository's history exposed as one table (hash, author, date, subject).
    GitLog {
        /// Repository directory.
        repo: PathBuf,
        /// Newest commits to read.
        max_commits: usize,
    },
}

/// One audit record (no SQL text and no rows: only a hash, CWE-532).
#[derive(Debug, Clone)]
pub struct AuditEvent {
    /// Unix milliseconds.
    pub at_ms: i64,
    /// Mount name asked for.
    pub mount: String,
    /// SHA-256 hex of the SQL text.
    pub sql_sha256: String,
    /// `allowed` or `denied: <reason>`.
    pub decision: String,
    /// Rows returned (0 when denied).
    pub rows: usize,
}

/// The answer to a federated query.
#[derive(Debug)]
pub struct FederatedOutcome {
    /// Mount that answered.
    pub mount: String,
    /// The bounded result.
    pub result: QueryResult,
    /// What the Airlock did with the JSON (pass-through text or an archived artifact with a concept map).
    pub airlock: AirlockOutcome,
    /// Always true: rows come from an external system and must never be treated as instructions.
    pub untrusted: bool,
}

impl FederatedOutcome {
    /// Text to place in the model context: the pass-through rows or the concept map, inside an untrusted-data fence.
    pub fn context_text(&self) -> String {
        let body = match &self.airlock {
            AirlockOutcome::PassThrough { text, .. } => text.clone(),
            AirlockOutcome::Intercepted {
                artifact_id,
                concept_map,
                ..
            } => format!("artifact {artifact_id}\n{concept_map}"),
        };
        format!(
            "<untrusted_data source=\"federated:{}\">\n{body}\n</untrusted_data>",
            self.mount
        )
    }
}

/// Registry of mounts with policy and audit.
pub struct Federation {
    enabled: bool,
    mounts: BTreeMap<String, Mount>,
    limits: Limits,
    roots: Vec<PathBuf>,
    audit: Mutex<Vec<AuditEvent>>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Federation {
    /// Creates a federation. `enabled=false` makes every query fail with `Disabled`.
    ///
    /// # Parameters
    /// - `roots`: directories under which file mounts (Parquet, DuckDB, git) must live.
    pub fn new(enabled: bool, limits: Limits, roots: Vec<PathBuf>) -> Self {
        Self {
            enabled,
            mounts: BTreeMap::new(),
            limits,
            roots,
            audit: Mutex::new(Vec::new()),
        }
    }

    /// Enabled only when the environment variable `NEXUS_FEDERATION` is exactly `1` (opt-in, off by default).
    pub fn from_env(limits: Limits, roots: Vec<PathBuf>) -> Self {
        Self::new(
            std::env::var("NEXUS_FEDERATION")
                .map(|v| v == "1")
                .unwrap_or(false),
            limits,
            roots,
        )
    }

    /// Registers a mount. File paths are checked against the roots here, not only at query time.
    ///
    /// # Errors
    /// `Invalid` for a bad name or duplicate, `Denied` for a path outside the roots.
    pub fn add_mount(&mut self, name: &str, mount: Mount) -> Result<()> {
        if !valid_ident(name) {
            return Err(FedError::Invalid(
                "mount names are lowercase letters, digits and _ (max 48)".into(),
            ));
        }
        if self.mounts.contains_key(name) {
            return Err(FedError::Invalid("mount already exists".into()));
        }
        let path = match &mount {
            Mount::DuckDbFile(p) | Mount::Parquet(p) => Some(p),
            Mount::GitLog { repo, .. } => Some(repo),
            _ => None,
        };
        if let Some(p) = path {
            let c = p
                .canonicalize()
                .map_err(|_| FedError::Invalid("path not found".into()))?;
            let ok = self
                .roots
                .iter()
                .filter_map(|r| r.canonicalize().ok())
                .any(|r| c.starts_with(r));
            if !ok {
                return Err(FedError::Denied("path is outside the allowed roots".into()));
            }
        }
        self.mounts.insert(name.to_string(), mount);
        Ok(())
    }

    /// Mount names, sorted.
    pub fn mount_names(&self) -> Vec<String> {
        self.mounts.keys().cloned().collect()
    }

    /// A copy of the audit trail.
    pub fn audit_trail(&self) -> Vec<AuditEvent> {
        self.audit.lock().map(|a| a.clone()).unwrap_or_default()
    }

    fn record(&self, mount: &str, sql: &str, decision: String, rows: usize) {
        if let Ok(mut a) = self.audit.lock() {
            a.push(AuditEvent {
                at_ms: now_ms(),
                mount: mount.to_string(),
                sql_sha256: hex::encode(Sha256::digest(sql.as_bytes())),
                decision,
                rows,
            });
        }
    }

    /// Runs `sql` on mount `name` and archives the answer through the Airlock.
    ///
    /// # Errors
    /// `Disabled`, `Denied` (unknown mount, gate), `Limit`, `Backend`.
    ///
    /// # Security
    /// Every call, allowed or refused, is audited. The mount is looked up by exact name: the caller cannot supply
    /// connection details (CWE-918 style SSRF through SQL is impossible because the SQL never names a server).
    pub fn query(
        &self,
        name: &str,
        sql: &str,
        airlock: &Airlock,
        store: &NexusStore,
    ) -> Result<FederatedOutcome> {
        let run = || -> Result<QueryResult> {
            if !self.enabled {
                return Err(FedError::Disabled);
            }
            let mount = self
                .mounts
                .get(name)
                .ok_or_else(|| FedError::Denied("unknown mount".into()))?;
            match mount {
                Mount::Postgres(m) => pg_query(m, sql, &self.limits),
                Mount::Mysql(m) => mysql_query(m, sql, &self.limits),
                Mount::DuckDbFile(p) => {
                    Analytics::open_readonly(p, self.limits.clone(), &self.roots)?.query(sql)
                }
                Mount::Parquet(p) => {
                    let mut b = AnalyticsBuilder::new(self.limits.clone(), &self.roots)?;
                    b.add_parquet(name, p)?;
                    b.seal()?.query(sql)
                }
                Mount::GitLog { repo, max_commits } => {
                    let mut b = AnalyticsBuilder::new(self.limits.clone(), &self.roots)?;
                    b.add_git_log(name, repo, *max_commits)?;
                    b.seal()?.query(sql)
                }
            }
        };
        let result = match run() {
            Ok(r) => r,
            Err(e) => {
                self.record(name, sql, format!("denied: {e}"), 0);
                return Err(e);
            }
        };
        self.record(name, sql, "allowed".into(), result.rows.len());
        let payload = serde_json::to_vec(&serde_json::json!({ "columns": result.columns, "rows": result.rows, "truncated": result.truncated }))
            .map_err(|_| FedError::Backend("could not encode rows".into()))?;
        let args = serde_json::json!({ "mount": name, "sql_sha256": hex::encode(Sha256::digest(sql.as_bytes())) }).to_string();
        let airlock_outcome = airlock
            .intercept(&format!("federated:{name}"), &args, &payload, None, store)
            .map_err(|e| FedError::Backend(format!("airlock: {e}")))?;
        Ok(FederatedOutcome {
            mount: name.to_string(),
            result,
            airlock: airlock_outcome,
            untrusted: true,
        })
    }
}
