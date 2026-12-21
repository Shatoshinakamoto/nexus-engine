// =============================================================================
// File: crates/nexus-federation/src/analytics.rs
// Purpose: The embedded DuckDB analytics engine behind CAP-263 and the file-based mounts of CAP-255. Data is
//          loaded in a BUILD phase (Parquet, CSV, JSONL, Arrow record batches, git log rows), then the
//          engine is SEALED (external access off, configuration locked) and only gated SELECTs can run.
// Inputs:  file paths (operator-trusted, canonicalised under allowed roots), Arrow batches, model SQL.
// Outputs: `QueryResult` (column names, JSON objects per row, truncation flag).
// Security controls: CWE-22 (path roots), CWE-400 (rows, bytes, memory, threads, timeout), CWE-89 (AST gate in
//          `gate.rs`), CWE-73 (no file access after sealing: `enable_external_access=false`), NIST SC-5, SI-10.
// Dependencies: duckdb (bundled), arrow (IPC reader), serde_json.
// =============================================================================

use crate::gate;
use crate::{valid_ident, FedError, Result};
use arrow::array::{ArrayRef, RecordBatch, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use duckdb::vtab::arrow::{ArrowBatchRegistration, ArrowVTab};
use duckdb::{AccessMode, Config, Connection};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Resource limits applied to every engine and query.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Most rows a query may return (one more is fetched to detect truncation).
    pub max_rows: usize,
    /// Largest input file or artifact accepted, in bytes.
    pub max_input_bytes: u64,
    /// DuckDB memory limit, e.g. `"256MB"`.
    pub memory_limit: String,
    /// DuckDB worker threads.
    pub threads: u32,
    /// Wall-clock limit per query; the query is interrupted after it.
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_rows: 1000,
            max_input_bytes: 64 * 1024 * 1024,
            memory_limit: "256MB".into(),
            threads: 2,
            timeout: Duration::from_secs(10),
        }
    }
}

/// A bounded query answer.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryResult {
    /// Column names in SELECT order.
    pub columns: Vec<String>,
    /// One JSON object per row (exact integer / decimal values, no float rounding by us).
    pub rows: Vec<Value>,
    /// True when more rows existed than `Limits::max_rows`.
    pub truncated: bool,
}

fn be(e: duckdb::Error) -> FedError {
    // SECURITY: the DuckDB message can echo query text; it is shortened, never a connection secret (CWE-209).
    let s = e.to_string();
    FedError::Backend(s.chars().take(300).collect())
}

fn quote_ident(name: &str) -> String {
    format!("\"{name}\"")
}

/// Build phase of the engine: tables may be added; nothing can be queried yet.
pub struct AnalyticsBuilder {
    conn: Connection,
    tables: BTreeSet<String>,
    limits: Limits,
    roots: Vec<PathBuf>,
}

impl AnalyticsBuilder {
    /// Creates an in-memory engine.
    ///
    /// # Parameters
    /// - `limits`: resource caps. - `roots`: directories file mounts may live under (canonicalised here).
    ///
    /// # Security
    /// Extension autoload is off (CWE-829); memory and thread caps are applied at open (CWE-400).
    pub fn new(limits: Limits, roots: &[PathBuf]) -> Result<Self> {
        let cfg = Config::default()
            .enable_autoload_extension(false)
            .and_then(|c| c.max_memory(&limits.memory_limit))
            .and_then(|c| c.threads(i64::from(limits.threads)))
            .and_then(|c| c.with("autoinstall_known_extensions", "false"))
            .map_err(be)?;
        let conn = Connection::open_in_memory_with_flags(cfg).map_err(be)?;
        conn.register_table_function::<ArrowVTab>("arrow")
            .map_err(be)?;
        let roots = roots.iter().filter_map(|r| r.canonicalize().ok()).collect();
        Ok(Self {
            conn,
            tables: BTreeSet::new(),
            limits,
            roots,
        })
    }

    /// Resolves `p` and requires a regular file below an allowed root and within the size cap.
    fn vet_file(&self, p: &Path) -> Result<PathBuf> {
        // SECURITY: canonicalize resolves symlinks and `..` before the prefix test (CWE-22, CWE-59).
        let c = p
            .canonicalize()
            .map_err(|_| FedError::Invalid("file not found".into()))?;
        if !self.roots.iter().any(|r| c.starts_with(r)) {
            return Err(FedError::Denied("file is outside the allowed roots".into()));
        }
        let md =
            std::fs::metadata(&c).map_err(|_| FedError::Invalid("file not readable".into()))?;
        if !md.is_file() {
            return Err(FedError::Invalid("not a regular file".into()));
        }
        if md.len() > self.limits.max_input_bytes {
            return Err(FedError::Limit(format!(
                "input is larger than {} bytes",
                self.limits.max_input_bytes
            )));
        }
        Ok(c)
    }

    fn claim(&mut self, name: &str) -> Result<()> {
        if !valid_ident(name) {
            return Err(FedError::Invalid(
                "table names are lowercase letters, digits and _ (max 48)".into(),
            ));
        }
        if !self.tables.insert(name.to_string()) {
            return Err(FedError::Invalid("table name already used".into()));
        }
        Ok(())
    }

    fn load_with(&mut self, name: &str, reader_fn: &str, extra: &str, file: &Path) -> Result<()> {
        self.claim(name)?;
        // SECURITY: table name passes quote_ident; reader_fn/extra are constants from the load_* callers; the file path is bound as ?1 (CWE-89).
        let sql = format!(
            "CREATE TABLE {} AS SELECT * FROM {reader_fn}(?{extra})",
            quote_ident(name)
        );
        let path = file
            .to_str()
            .ok_or_else(|| FedError::Invalid("path is not UTF-8".into()))?;
        // SECURITY: the file name is a bound parameter, never spliced into SQL (CWE-89).
        self.conn.execute(&sql, [path]).map_err(be)?;
        Ok(())
    }

    /// Adds a Parquet file as table `name`. The path must sit under an allowed root.
    pub fn add_parquet(&mut self, name: &str, path: &Path) -> Result<()> {
        let f = self.vet_file(path)?;
        self.load_with(name, "read_parquet", "", &f)
    }

    /// Adds a CSV file (header and types sniffed) as table `name`.
    pub fn add_csv(&mut self, name: &str, path: &Path) -> Result<()> {
        let f = self.vet_file(path)?;
        self.load_with(name, "read_csv", ", auto_detect=true, header=true", &f)
    }

    /// Adds a JSON array or newline-delimited JSON file as table `name`.
    pub fn add_json(&mut self, name: &str, path: &Path) -> Result<()> {
        let f = self.vet_file(path)?;
        self.load_with(name, "read_json", ", auto_detect=true", &f)
    }

    /// Adds a file the caller itself just wrote into a private temporary directory (not subject to the roots).
    pub(crate) fn add_private_file(&mut self, name: &str, kind: &str, path: &Path) -> Result<()> {
        let md =
            std::fs::metadata(path).map_err(|_| FedError::Invalid("file not readable".into()))?;
        if md.len() > self.limits.max_input_bytes {
            return Err(FedError::Limit("input too large".into()));
        }
        match kind {
            "csv" => self.load_with(name, "read_csv", ", auto_detect=true, header=true", path),
            _ => self.load_with(name, "read_json", ", auto_detect=true", path),
        }
    }

    /// Adds Arrow record batches (no serialisation: the batches are handed to DuckDB's Arrow scan as they are).
    ///
    /// # Errors
    /// `Invalid` when `batches` is empty or has differing schemas.
    pub fn add_batches(&mut self, name: &str, batches: Vec<RecordBatch>) -> Result<()> {
        let first = batches
            .first()
            .ok_or_else(|| FedError::Invalid("no record batches".into()))?;
        let schema = first.schema();
        if batches.iter().any(|b| b.schema() != schema) {
            return Err(FedError::Invalid(
                "record batches have different schemas".into(),
            ));
        }
        self.claim(name)?;
        let t = quote_ident(name);
        for (i, b) in batches.into_iter().enumerate() {
            let reg = ArrowBatchRegistration::new(b);
            let sql = if i == 0 {
                format!("CREATE TABLE {t} AS SELECT * FROM arrow(?)")
            } else {
                // SECURITY: `t` is quote_ident(name); the Arrow batch is bound as a parameter (CWE-89).
                format!("INSERT INTO {t} SELECT * FROM arrow(?)")
            };
            self.conn.execute(&sql, [&reg]).map_err(be)?;
        }
        Ok(())
    }

    /// Adds an Arrow IPC file or stream held in memory (for example an Airlock artifact) as table `name`.
    ///
    /// # Security
    /// Size-capped before parsing (CWE-400); the Arrow reader validates the framing (CWE-20).
    pub fn add_arrow_ipc(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 > self.limits.max_input_bytes {
            return Err(FedError::Limit("arrow input too large".into()));
        }
        let mut batches = Vec::new();
        if bytes.starts_with(b"ARROW1") {
            let r = arrow::ipc::reader::FileReader::try_new(Cursor::new(bytes), None)
                .map_err(|e| FedError::Invalid(format!("arrow file: {e}")))?;
            for b in r {
                batches.push(b.map_err(|e| FedError::Invalid(format!("arrow batch: {e}")))?);
            }
        } else {
            let r = arrow::ipc::reader::StreamReader::try_new(Cursor::new(bytes), None)
                .map_err(|e| FedError::Invalid(format!("arrow stream: {e}")))?;
            for b in r {
                batches.push(b.map_err(|e| FedError::Invalid(format!("arrow batch: {e}")))?);
            }
        }
        self.add_batches(name, batches)
    }

    /// Adds the output of `git log` for `repo` as table `name` (columns: hash, author, date, subject).
    ///
    /// # Security
    /// `git` is run without a shell, with a fixed argument list, with global/system config disabled and a commit
    /// cap; author e-mail addresses are not read (data minimisation, GDPR Art. 5). The repo must be under a root.
    pub fn add_git_log(&mut self, name: &str, repo: &Path, max_commits: usize) -> Result<()> {
        let dir = repo
            .canonicalize()
            .map_err(|_| FedError::Invalid("repository not found".into()))?;
        if !self.roots.iter().any(|r| dir.starts_with(r)) {
            return Err(FedError::Denied(
                "repository is outside the allowed roots".into(),
            ));
        }
        let n = max_commits.clamp(1, 100_000);
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args([
                "log",
                &format!("--max-count={n}"),
                "--no-color",
                "--format=%H%x1f%an%x1f%aI%x1f%s%x1e",
            ])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|_| FedError::Backend("git could not be started".into()))?;
        if !out.status.success() {
            return Err(FedError::Backend("git log failed".into()));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let (mut h, mut a, mut d, mut s) = (vec![], vec![], vec![], vec![]);
        for rec in text.split('\x1e').map(str::trim).filter(|r| !r.is_empty()) {
            let f: Vec<&str> = rec.splitn(4, '\x1f').collect();
            if f.len() == 4 {
                h.push(f[0].to_string());
                a.push(f[1].to_string());
                d.push(f[2].to_string());
                s.push(f[3].to_string());
            }
        }
        let schema = Arc::new(Schema::new(
            ["hash", "author", "date", "subject"]
                .iter()
                .map(|n| Field::new(*n, DataType::Utf8, false))
                .collect::<Vec<_>>(),
        ));
        let cols: Vec<ArrayRef> = [h, a, d, s]
            .into_iter()
            .map(|v| Arc::new(StringArray::from(v)) as ArrayRef)
            .collect();
        let batch =
            RecordBatch::try_new(schema, cols).map_err(|e| FedError::Backend(e.to_string()))?;
        self.add_batches(name, vec![batch])
    }

    /// Ends the build phase. After this call the engine cannot read files or change its configuration.
    ///
    /// # Security
    /// `enable_external_access=false` and `lock_configuration=true` are one-way for the connection (CWE-73).
    pub fn seal(self) -> Result<Analytics> {
        self.conn
            .execute_batch("SET enable_external_access=false; SET lock_configuration=true;")
            .map_err(be)?;
        Ok(Analytics {
            conn: self.conn,
            tables: self.tables,
            limits: self.limits,
        })
    }
}

/// A sealed engine that answers gated read-only SELECTs.
pub struct Analytics {
    conn: Connection,
    tables: BTreeSet<String>,
    limits: Limits,
}

impl Analytics {
    /// Opens an existing DuckDB database file read-only (CAP-255 DuckDB mount) and seals it.
    ///
    /// # Security
    /// Read-only access mode, external access off, path under an allowed root (CWE-22, CWE-73).
    pub fn open_readonly(path: &Path, limits: Limits, roots: &[PathBuf]) -> Result<Self> {
        let c = path
            .canonicalize()
            .map_err(|_| FedError::Invalid("database file not found".into()))?;
        let rs: Vec<PathBuf> = roots.iter().filter_map(|r| r.canonicalize().ok()).collect();
        if !rs.iter().any(|r| c.starts_with(r)) {
            return Err(FedError::Denied(
                "database file is outside the allowed roots".into(),
            ));
        }
        let cfg = Config::default()
            .access_mode(AccessMode::ReadOnly)
            .and_then(|c| c.enable_autoload_extension(false))
            .and_then(|c| c.max_memory(&limits.memory_limit))
            .and_then(|c| c.threads(i64::from(limits.threads)))
            .and_then(|c| c.enable_external_access(false))
            .map_err(be)?;
        let conn = Connection::open_with_flags(&c, cfg).map_err(be)?;
        let mut stmt = conn
            .prepare("SELECT table_name FROM information_schema.tables WHERE table_schema='main' AND table_type='BASE TABLE'")
            .map_err(be)?;
        let names: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(be)?
            .filter_map(|x| x.ok())
            .collect();
        drop(stmt);
        conn.execute_batch("SET lock_configuration=true;")
            .map_err(be)?;
        Ok(Self {
            conn,
            tables: names.into_iter().map(|n| n.to_ascii_lowercase()).collect(),
            limits,
        })
    }

    /// Tables this engine exposes.
    pub fn tables(&self) -> Vec<String> {
        self.tables.iter().cloned().collect()
    }

    /// Runs one gated SELECT.
    ///
    /// # Errors
    /// `Denied` (gate), `Limit` (timeout), `Backend` (DuckDB error).
    ///
    /// # Security
    /// AST gate, then the query is wrapped so the row cap is enforced by the engine, and a watchdog interrupts it
    /// after `Limits::timeout` (CWE-400).
    pub fn query(&self, sql: &str) -> Result<QueryResult> {
        gate::check_duckdb(&self.conn, sql, &self.tables)?;
        let inner = sql.trim().trim_end_matches(';').to_string();
        // Column order: DESCRIBE plans the query without running it.
        let cols: Vec<String> = {
            let mut st = self
                .conn
                .prepare(&format!("DESCRIBE {inner}"))
                .map_err(be)?;
            let v: Vec<String> = st
                .query_map([], |r| r.get(0))
                .map_err(be)?
                .filter_map(|x| x.ok())
                .collect();
            v
        };
        let handle = self.conn.interrupt_handle();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let timeout = self.limits.timeout;
        let dog = std::thread::spawn(move || {
            if rx.recv_timeout(timeout).is_err() {
                handle.interrupt();
                return true;
            }
            false
        });
        let al = crate::fresh_alias();
        // SECURITY: generated alias, the caller's own query inside the sandboxed DuckDB, and an integer limit (CWE-89).
        let wrapped = format!(
            "SELECT to_json({al}) FROM ({inner}) {al} LIMIT {}",
            self.limits.max_rows + 1
        );
        let res = (|| -> std::result::Result<Vec<String>, duckdb::Error> {
            let mut st = self.conn.prepare(&wrapped)?;
            let it = st.query_map([], |r| r.get::<_, String>(0))?;
            it.collect()
        })();
        let _ = tx.send(());
        let timed_out = dog.join().unwrap_or(false);
        let raw = match res {
            Ok(r) => r,
            Err(_) if timed_out => return Err(FedError::Limit("query timed out".into())),
            Err(e) => return Err(be(e)),
        };
        let truncated = raw.len() > self.limits.max_rows;
        let rows = raw
            .into_iter()
            .take(self.limits.max_rows)
            .map(|s| {
                serde_json::from_str::<Value>(&s)
                    .map_err(|_| FedError::Backend("unreadable row".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(QueryResult {
            columns: cols,
            rows,
            truncated,
        })
    }
}
