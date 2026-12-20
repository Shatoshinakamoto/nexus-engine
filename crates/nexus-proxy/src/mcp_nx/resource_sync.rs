// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/resource_sync.rs
// Purpose: CAP-313 bi-directional MCP resource and prompt-template subscription sync.
//          Outbound: when an active task starts depending on a server resource,
//          `depend` records the dependency in SQLite and returns the MCP
//          `resources/subscribe` request to send (once per server+uri); when the last
//          dependent task ends, `end_task` returns the matching `resources/unsubscribe`.
//          Inbound: `handle_notification` takes the server's JSON-RPC notifications
//            notifications/resources/updated      {uri}  -> drop that cached resource
//            notifications/resources/list_changed        -> drop the server's resources
//            notifications/prompts/list_changed          -> drop the server's prompt templates
//          inside one SQLite transaction, and when an active task depends on a changed
//          resource it calls the sentinel wake hook (the reactive Sentinel slice,
//          CAP-031) with the server, uri and the dependent task ids.
// Inputs:  untrusted JSON-RPC notifications from MCP servers; local task ids.
// Outputs: JSON-RPC requests to send, `SyncEvent`s, `Wake` calls.
// Security controls:
//   - CWE-20 / NIST SI-10: notifications are validated (jsonrpc 2.0, no id, known
//     method, uri <= 2048 bytes with no control characters) before anything changes.
//   - CWE-89: every SQL statement uses bound parameters.
//   - CWE-400 / CWE-770: dependency and cache row caps.
//   - Stale-data defence (CWE-524): a changed resource is never served from cache.
// Dependencies: rusqlite (workspace pin, bundled SQLite), serde_json.
// =============================================================================

use super::{valid_ident, McpNxError, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;

/// Longest accepted resource uri.
pub const MAX_URI: usize = 2048;
/// Most dependency rows.
pub const MAX_DEPS: i64 = 100_000;
/// Most cached rows (resources + prompts).
pub const MAX_CACHE_ROWS: i64 = 100_000;

/// A wake for the sentinel slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wake {
    /// Server id.
    pub server: String,
    /// Changed uri (`*` for a list change).
    pub uri: String,
    /// Active tasks that depend on it.
    pub tasks: Vec<String>,
}

/// What a notification did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    /// Resource cache rows dropped and tasks woken.
    ResourceChanged {
        /// Rows dropped.
        invalidated: usize,
        /// Tasks woken.
        woken: Vec<String>,
    },
    /// Prompt templates dropped.
    PromptsChanged {
        /// Rows dropped.
        invalidated: usize,
    },
    /// Not a sync notification (ignored).
    Ignored,
}

/// SQLite-backed sync state.
pub struct ResourceSync {
    conn: Connection,
}

fn sql(_: rusqlite::Error) -> McpNxError {
    McpNxError::Io("resource sync store".into())
}

fn valid_uri(uri: &str) -> bool {
    !uri.is_empty() && uri.len() <= MAX_URI && !uri.chars().any(char::is_control)
}

impl ResourceSync {
    /// Opens (or creates) the store at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path).map_err(sql)?)
    }

    /// In-memory store (tests, ephemeral sessions).
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(sql)?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mcp_nx_resource_cache(server TEXT NOT NULL, uri TEXT NOT NULL,
                 body BLOB NOT NULL, PRIMARY KEY(server, uri));
             CREATE TABLE IF NOT EXISTS mcp_nx_prompt_cache(server TEXT NOT NULL, name TEXT NOT NULL,
                 body TEXT NOT NULL, PRIMARY KEY(server, name));
             CREATE TABLE IF NOT EXISTS mcp_nx_resource_deps(server TEXT NOT NULL, uri TEXT NOT NULL,
                 task_id TEXT NOT NULL, PRIMARY KEY(server, uri, task_id));",
        )
        .map_err(sql)?;
        Ok(Self { conn })
    }

    fn count(&self, table: &'static str) -> Result<i64> {
        // `table` is one of our constant names, never caller input.
        self.conn
            // SECURITY: `table` is a &'static str constant table name (CWE-89).
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .map_err(sql)
    }

    /// Task `task` now depends on `server`'s `uri`. Returns the `resources/subscribe`
    /// request to send when this is the first dependency on that resource.
    pub fn depend(&mut self, server: &str, uri: &str, task: &str) -> Result<Option<Value>> {
        if !valid_ident(server) || !valid_ident(task) || !valid_uri(uri) {
            return Err(McpNxError::Invalid("server, task or uri".into()));
        }
        if self.count("mcp_nx_resource_deps")? >= MAX_DEPS {
            return Err(McpNxError::Limit("resource dependencies".into()));
        }
        let before: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM mcp_nx_resource_deps WHERE server=?1 AND uri=?2",
                params![server, uri],
                |r| r.get(0),
            )
            .map_err(sql)?;
        self.conn
            .execute("INSERT OR IGNORE INTO mcp_nx_resource_deps(server, uri, task_id) VALUES(?1, ?2, ?3)", params![server, uri, task])
            .map_err(sql)?;
        Ok((before == 0).then(
            || json!({"jsonrpc": "2.0", "method": "resources/subscribe", "params": {"uri": uri}}),
        ))
    }

    /// The task ended: drops its dependencies and returns `(server, resources/unsubscribe)`
    /// requests for resources nobody depends on any more.
    pub fn end_task(&mut self, task: &str) -> Result<Vec<(String, Value)>> {
        let tx = self.conn.transaction().map_err(sql)?;
        let mut rows: Vec<(String, String)> = {
            let mut st = tx
                .prepare("SELECT server, uri FROM mcp_nx_resource_deps WHERE task_id=?1")
                .map_err(sql)?;
            let it = st
                .query_map(params![task], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sql)?;
            it.collect::<std::result::Result<_, _>>().map_err(sql)?
        };
        tx.execute(
            "DELETE FROM mcp_nx_resource_deps WHERE task_id=?1",
            params![task],
        )
        .map_err(sql)?;
        let mut out = Vec::new();
        rows.sort();
        for (s, u) in rows {
            let left: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM mcp_nx_resource_deps WHERE server=?1 AND uri=?2",
                    params![s, u],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            if left == 0 {
                out.push((s, json!({"jsonrpc": "2.0", "method": "resources/unsubscribe", "params": {"uri": u}})));
            }
        }
        tx.commit().map_err(sql)?;
        Ok(out)
    }

    /// Caches a resource body read from a server.
    pub fn cache_resource(&mut self, server: &str, uri: &str, body: &[u8]) -> Result<()> {
        if !valid_ident(server) || !valid_uri(uri) {
            return Err(McpNxError::Invalid("server or uri".into()));
        }
        if self.count("mcp_nx_resource_cache")? >= MAX_CACHE_ROWS {
            return Err(McpNxError::Limit("resource cache".into()));
        }
        self.conn
            .execute("INSERT OR REPLACE INTO mcp_nx_resource_cache(server, uri, body) VALUES(?1, ?2, ?3)", params![server, uri, body])
            .map_err(sql)?;
        Ok(())
    }

    /// Cached resource body, if still valid.
    pub fn cached_resource(&self, server: &str, uri: &str) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT body FROM mcp_nx_resource_cache WHERE server=?1 AND uri=?2",
                params![server, uri],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)
    }

    /// Caches a prompt template.
    pub fn cache_prompt(&mut self, server: &str, name: &str, body: &str) -> Result<()> {
        if !valid_ident(server) || !valid_ident(name) {
            return Err(McpNxError::Invalid("server or prompt name".into()));
        }
        if self.count("mcp_nx_prompt_cache")? >= MAX_CACHE_ROWS {
            return Err(McpNxError::Limit("prompt cache".into()));
        }
        self.conn
            .execute(
                "INSERT OR REPLACE INTO mcp_nx_prompt_cache(server, name, body) VALUES(?1, ?2, ?3)",
                params![server, name, body],
            )
            .map_err(sql)?;
        Ok(())
    }

    /// Cached prompt template.
    pub fn cached_prompt(&self, server: &str, name: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT body FROM mcp_nx_prompt_cache WHERE server=?1 AND name=?2",
                params![server, name],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)
    }

    /// Applies one server notification; calls `wake` when active tasks depend on it.
    ///
    /// # Errors
    /// `Invalid` for a malformed notification (nothing is changed).
    pub fn handle_notification(
        &mut self,
        server: &str,
        msg: &Value,
        wake: &mut dyn FnMut(&Wake),
    ) -> Result<SyncEvent> {
        if !valid_ident(server) {
            return Err(McpNxError::Invalid("server".into()));
        }
        // SECURITY: strict shape check before any state change (NIST SI-10).
        if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || msg.get("id").is_some() {
            return Err(McpNxError::Invalid(
                "not a JSON-RPC 2.0 notification".into(),
            ));
        }
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let tx = self.conn.transaction().map_err(sql)?;
        let (event, w) = match method {
            "notifications/resources/updated" => {
                let uri = msg
                    .pointer("/params/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !valid_uri(uri) {
                    return Err(McpNxError::Invalid("uri".into()));
                }
                let n = tx
                    .execute(
                        "DELETE FROM mcp_nx_resource_cache WHERE server=?1 AND uri=?2",
                        params![server, uri],
                    )
                    .map_err(sql)?;
                let tasks = Self::tasks(&tx, "SELECT task_id FROM mcp_nx_resource_deps WHERE server=?1 AND uri=?2 ORDER BY task_id", params![server, uri])?;
                (
                    SyncEvent::ResourceChanged {
                        invalidated: n,
                        woken: tasks.clone(),
                    },
                    Wake {
                        server: server.into(),
                        uri: uri.into(),
                        tasks,
                    },
                )
            }
            "notifications/resources/list_changed" => {
                let n = tx
                    .execute(
                        "DELETE FROM mcp_nx_resource_cache WHERE server=?1",
                        params![server],
                    )
                    .map_err(sql)?;
                let tasks = Self::tasks(&tx, "SELECT DISTINCT task_id FROM mcp_nx_resource_deps WHERE server=?1 ORDER BY task_id", params![server])?;
                (
                    SyncEvent::ResourceChanged {
                        invalidated: n,
                        woken: tasks.clone(),
                    },
                    Wake {
                        server: server.into(),
                        uri: "*".into(),
                        tasks,
                    },
                )
            }
            "notifications/prompts/list_changed" => {
                let n = tx
                    .execute(
                        "DELETE FROM mcp_nx_prompt_cache WHERE server=?1",
                        params![server],
                    )
                    .map_err(sql)?;
                (
                    SyncEvent::PromptsChanged { invalidated: n },
                    Wake {
                        server: server.into(),
                        uri: String::new(),
                        tasks: vec![],
                    },
                )
            }
            _ => return Ok(SyncEvent::Ignored),
        };
        tx.commit().map_err(sql)?;
        if !w.tasks.is_empty() {
            wake(&w);
        }
        Ok(event)
    }

    fn tasks(
        tx: &rusqlite::Transaction<'_>,
        q: &str,
        p: impl rusqlite::Params,
    ) -> Result<Vec<String>> {
        let mut st = tx.prepare(q).map_err(sql)?;
        let it = st.query_map(p, |r| r.get::<_, String>(0)).map_err(sql)?;
        it.collect::<std::result::Result<_, _>>().map_err(sql)
    }
}
