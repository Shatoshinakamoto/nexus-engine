// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/validator_store.rs
// Purpose: CAP-1358, the transactional savepoint hook of the depth-16 schema +
//          linear-time regex argument validator. The validator's state is the set of
//          tool input schemas it enforces. Every change to that set is one SQLite
//          SAVEPOINT in a WAL-mode database:
//            - each schema in a batch is admitted only if it is an object, nests at
//              most 16 levels, and every `pattern` compiles in the linear-time `regex`
//              engine within a size limit (no backreferences / look-around, CWE-1333);
//            - one bad schema rolls the whole batch back (ROLLBACK TO), so the
//              validator never enforces a half-updated tool set;
//            - after a crash the database reopens at the last committed batch (WAL).
//          `validate` checks arguments with the existing depth-16 `Verifier`.
// Inputs:  tool ids and schemas from MCP servers (untrusted); tool arguments.
// Outputs: schema versions, validation verdicts.
// Security controls: CWE-20 / NIST SI-10 (validation), CWE-1333 (ReDoS-free patterns),
//   CWE-674 (depth cap), CWE-89 (bound parameters), NIST SI-7 / CP-10 (consistent
//   recovery), CWE-400 (batch, schema size and pattern caps).
// Dependencies: rusqlite (workspace), regex (workspace), crate::verifier::Verifier.
// =============================================================================

use super::{sha256_hex, valid_ident, McpNxError, Result};
use crate::cache::canonicalize_json_value;
use crate::verifier::Verifier;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;

/// Deepest schema nesting admitted (matches the Verifier).
pub const MAX_SCHEMA_DEPTH: usize = 16;
/// Largest schema (canonical JSON bytes).
pub const MAX_SCHEMA_BYTES: usize = 256 * 1024;
/// Most schemas per batch.
pub const MAX_BATCH: usize = 4096;
/// Most `pattern` keywords per schema.
pub const MAX_PATTERNS: usize = 256;

fn sql(_: rusqlite::Error) -> McpNxError {
    McpNxError::Io("validator store".into())
}

/// Checks one schema: depth, size and linear-time patterns.
///
/// # Errors
/// `Invalid` naming the problem.
pub fn admit_schema(schema: &Value) -> Result<String> {
    if !schema.is_object() {
        return Err(McpNxError::Invalid("schema must be an object".into()));
    }
    // Raw JSON nesting guard (each schema level is about two JSON levels).
    const MAX_JSON_DEPTH: usize = 4 * MAX_SCHEMA_DEPTH;
    fn patterns_ok(v: &Value, depth: usize, count: &mut usize) -> Result<()> {
        if depth > MAX_JSON_DEPTH {
            return Err(McpNxError::Invalid(format!(
                "schema nests deeper than {MAX_SCHEMA_DEPTH}"
            )));
        }
        match v {
            Value::Object(m) => {
                if let Some(p) = m.get("pattern") {
                    let p = p
                        .as_str()
                        .ok_or_else(|| McpNxError::Invalid("pattern must be a string".into()))?;
                    *count += 1;
                    if *count > MAX_PATTERNS {
                        return Err(McpNxError::Limit("patterns per schema".into()));
                    }
                    // SECURITY: linear-time engine with a compiled-size cap (CWE-1333, CWE-400).
                    regex::RegexBuilder::new(p)
                        .size_limit(1 << 20)
                        .dfa_size_limit(1 << 20)
                        .build()
                        .map_err(|_| {
                            McpNxError::Invalid("pattern is not a linear-time regex".into())
                        })?;
                }
                m.values()
                    .try_for_each(|x| patterns_ok(x, depth + 1, count))
            }
            Value::Array(a) => a.iter().try_for_each(|x| patterns_ok(x, depth + 1, count)),
            _ => Ok(()),
        }
    }
    walk_levels(schema, 0)?;
    patterns_ok(schema, 0, &mut 0)?;
    let canon = canonicalize_json_value(schema).to_string();
    if canon.len() > MAX_SCHEMA_BYTES {
        return Err(McpNxError::Limit("schema bytes".into()));
    }
    Ok(canon)
}

/// Schema levels: a level is one subschema step (properties/items/oneOf/anyOf/allOf/not/
/// additionalProperties/$defs entries).
fn walk_levels(v: &Value, level: usize) -> Result<()> {
    if level > MAX_SCHEMA_DEPTH {
        return Err(McpNxError::Invalid(format!(
            "schema nests deeper than {MAX_SCHEMA_DEPTH}"
        )));
    }
    let Some(m) = v.as_object() else {
        return Ok(());
    };
    for key in ["properties", "$defs", "definitions", "patternProperties"] {
        if let Some(props) = m.get(key).and_then(Value::as_object) {
            for sub in props.values() {
                walk_levels(sub, level + 1)?;
            }
        }
    }
    for key in ["items", "not", "additionalProperties", "contains"] {
        if let Some(sub) = m.get(key) {
            walk_levels(sub, level + 1)?;
        }
    }
    for key in ["oneOf", "anyOf", "allOf", "prefixItems"] {
        if let Some(arr) = m.get(key).and_then(Value::as_array) {
            for sub in arr {
                walk_levels(sub, level + 1)?;
            }
        }
    }
    Ok(())
}

/// The validator's transactional schema set.
pub struct ValidatorStore {
    conn: Connection,
}

impl ValidatorStore {
    /// Opens (or creates) the store in WAL mode.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).map_err(sql)?;
        // SECURITY: WAL + synchronous=FULL: a committed batch survives a crash (NIST CP-10).
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS mcp_nx_validators(tool_id TEXT PRIMARY KEY, schema TEXT NOT NULL,
                 fingerprint TEXT NOT NULL, version INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS mcp_nx_validator_meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL);
             INSERT OR IGNORE INTO mcp_nx_validator_meta(k, v) VALUES('version', 0);",
        )
        .map_err(sql)?;
        Ok(Self { conn })
    }

    /// Current committed version (one per successful batch).
    pub fn version(&self) -> Result<i64> {
        self.conn
            .query_row(
                "SELECT v FROM mcp_nx_validator_meta WHERE k='version'",
                [],
                |r| r.get(0),
            )
            .map_err(sql)
    }

    /// Applies a batch of schema updates atomically.
    ///
    /// # Errors
    /// The first refused schema's error (with its tool id); nothing is changed.
    pub fn apply_batch(&mut self, updates: &[(String, Value)]) -> Result<i64> {
        if updates.len() > MAX_BATCH {
            return Err(McpNxError::Limit("validator batch".into()));
        }
        self.conn
            .execute_batch("SAVEPOINT validator_batch")
            .map_err(sql)?;
        let r = (|| -> Result<i64> {
            let v: i64 = self.version()? + 1;
            for (tool, schema) in updates {
                if !valid_tool(tool) {
                    return Err(McpNxError::Invalid(format!("tool id {tool:?}")));
                }
                let canon = admit_schema(schema)
                    .map_err(|e| McpNxError::Invalid(format!("{tool}: {e}")))?;
                self.conn
                    .execute(
                        "INSERT INTO mcp_nx_validators(tool_id, schema, fingerprint, version) VALUES(?1, ?2, ?3, ?4)
                         ON CONFLICT(tool_id) DO UPDATE SET schema=excluded.schema, fingerprint=excluded.fingerprint, version=excluded.version",
                        params![tool, canon, sha256_hex(canon.as_bytes()), v],
                    )
                    .map_err(sql)?;
            }
            self.conn
                .execute(
                    "UPDATE mcp_nx_validator_meta SET v=?1 WHERE k='version'",
                    params![v],
                )
                .map_err(sql)?;
            Ok(v)
        })();
        match r {
            Ok(v) => {
                self.conn
                    .execute_batch("RELEASE validator_batch")
                    .map_err(sql)?;
                Ok(v)
            }
            Err(e) => {
                // SECURITY: all-or-nothing: the validator keeps enforcing the previous set.
                self.conn
                    .execute_batch("ROLLBACK TO validator_batch; RELEASE validator_batch")
                    .map_err(sql)?;
                Err(e)
            }
        }
    }

    /// Starts a batch and leaves it open (used to model a crash mid-update).
    pub fn begin_uncommitted(&mut self, tool: &str, schema: &Value) -> Result<()> {
        let canon = admit_schema(schema)?;
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(sql)?;
        self.conn
            .execute("INSERT OR REPLACE INTO mcp_nx_validators(tool_id, schema, fingerprint, version) VALUES(?1, ?2, ?3, -1)", params![tool, canon, sha256_hex(canon.as_bytes())])
            .map_err(sql)?;
        Ok(())
    }

    /// Schema enforced for a tool.
    pub fn schema(&self, tool: &str) -> Result<Option<Value>> {
        let s: Option<String> = self
            .conn
            .query_row(
                "SELECT schema FROM mcp_nx_validators WHERE tool_id=?1",
                params![tool],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        Ok(s.and_then(|s| serde_json::from_str(&s).ok()))
    }

    /// Validates arguments against the stored schema (unknown tools are refused).
    pub fn validate(&self, tool: &str, args: &Value) -> Result<()> {
        let schema = self
            .schema(tool)?
            .ok_or_else(|| McpNxError::NotFound(tool.into()))?;
        let r = Verifier::new()
            .validate_args_against_schema(args, &json!({"inputSchema": schema}).to_string())
            .map_err(|e| McpNxError::Refused(e.to_string()));
        // CAP-1366: validator telemetry (1 = valid, 0 = refused) per tool.
        super::telemetry::emit(
            "mcp_nx.validator",
            tool,
            super::telemetry::MetricKind::Coverage,
            if r.is_ok() { 1.0 } else { 0.0 },
            Some(1.0),
            true,
        );
        r
    }
}

fn valid_tool(id: &str) -> bool {
    matches!(id.split_once(':'), Some((s, t)) if valid_ident(s) && valid_ident(t))
}
