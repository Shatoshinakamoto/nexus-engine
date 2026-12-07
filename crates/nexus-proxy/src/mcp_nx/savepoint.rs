// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/savepoint.rs
// Purpose: Checksummed savepoints of MCP-NX session state for rollback and crash
//          recovery (profile rows "Transactional Rollback & Crash-Recovery Savepoint
//          Hook", CAP-1355..1357 and CAP-1359). A savepoint holds:
//            - every artifact (handle, bytes, taint, producer)      transport / pipes
//            - every registered ToolSpec                             router / lazy cards
//            - every schema pin                                      pinning
//          `take` serialises it with a SHA-256 seal; `write_atomic` stores it with a
//          temp file + fsync + rename, so a crash leaves either the old or the new
//          savepoint, never a torn one; `restore` checks the seal and rebuilds the
//          state (artifact handles are re-derived from their bytes).
// Inputs:  in-memory MCP-NX state; savepoint bytes from disk (untrusted after a crash).
// Outputs: savepoint bytes; restored state.
// Security controls:
//   - CWE-345 / NIST SI-7: SHA-256 seal; restored artifacts are re-hashed.
//   - CWE-367 / torn writes: write to temp in the same directory, fsync, rename.
//   - CWE-400: restore refuses inputs over 1 GiB before parsing.
//   - Taint survives restore (an untrusted artifact stays untrusted).
// Dependencies: serde_json, hex, std::fs.
// =============================================================================

use super::catalog::{ToolRegistry, ToolSource, ToolSpec};
use super::pinning::PinStore;
use super::pipe::PipeBroker;
use super::{sha256_hex, McpNxError, Result};
use crate::cache::canonicalize_json_value;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

/// Largest savepoint accepted by `restore`.
pub const MAX_SAVEPOINT_BYTES: usize = 1 << 30;

/// State restored from a savepoint.
#[derive(Debug)]
pub struct Restored {
    /// Artifacts.
    pub broker: PipeBroker,
    /// Tools.
    pub registry: ToolRegistry,
    /// Pins.
    pub pins: PinStore,
}

fn source_name(s: ToolSource) -> &'static str {
    match s {
        ToolSource::Mcp => "mcp",
        ToolSource::OpenAi => "openai",
        ToolSource::Ollama => "ollama",
        ToolSource::Native => "native",
    }
}

/// Serialises state with a SHA-256 seal.
pub fn take(broker: &PipeBroker, registry: &ToolRegistry, pins: &PinStore) -> Vec<u8> {
    let arts: Vec<Value> = broker
        .export()
        .into_iter()
        .map(|(h, b, u, p)| json!({"handle": h, "hex": hex::encode(b), "untrusted": u, "producer": p}))
        .collect();
    let tools: Vec<Value> = registry
        .all()
        .map(|s| {
            json!({"server": s.server, "name": s.name, "description": s.description, "input_schema": s.input_schema,
                   "side_effect": s.side_effect, "source": source_name(s.source)})
        })
        .collect();
    let body = canonicalize_json_value(
        &json!({"version": 1, "artifacts": arts, "tools": tools, "pins": pins.all()}),
    );
    let seal = sha256_hex(body.to_string().as_bytes());
    json!({"savepoint": body, "sha256": seal})
        .to_string()
        .into_bytes()
}

/// Writes a savepoint so a crash leaves the old or the new file, never a torn one.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("nxsave.tmp");
    let mut f =
        std::fs::File::create(&tmp).map_err(|_| McpNxError::Io("savepoint create".into()))?;
    f.write_all(bytes)
        .map_err(|_| McpNxError::Io("savepoint write".into()))?;
    f.sync_all()
        .map_err(|_| McpNxError::Io("savepoint fsync".into()))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|_| McpNxError::Io("savepoint rename".into()))
}

/// Verifies and rebuilds state from savepoint bytes.
pub fn restore(bytes: &[u8]) -> Result<Restored> {
    if bytes.len() > MAX_SAVEPOINT_BYTES {
        return Err(McpNxError::Limit("savepoint size".into()));
    }
    let v: Value = serde_json::from_slice(bytes)
        .map_err(|_| McpNxError::Integrity("savepoint is not JSON (torn?)".into()))?;
    let body = v
        .get("savepoint")
        .ok_or_else(|| McpNxError::Invalid("savepoint".into()))?;
    let seal = v.get("sha256").and_then(Value::as_str).unwrap_or("");
    if sha256_hex(canonicalize_json_value(body).to_string().as_bytes()) != seal {
        return Err(McpNxError::Integrity("savepoint seal mismatch".into()));
    }
    let bad = || McpNxError::Invalid("savepoint entry".into());
    let mut arts = Vec::new();
    for a in body
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or_else(bad)?
    {
        arts.push((
            a.get("handle")
                .and_then(Value::as_str)
                .ok_or_else(bad)?
                .to_string(),
            hex::decode(a.get("hex").and_then(Value::as_str).ok_or_else(bad)?)
                .map_err(|_| bad())?,
            a.get("untrusted")
                .and_then(Value::as_bool)
                .ok_or_else(bad)?,
            a.get("producer")
                .and_then(Value::as_str)
                .ok_or_else(bad)?
                .to_string(),
        ));
    }
    let broker = PipeBroker::import(arts)?;
    let mut registry = ToolRegistry::new();
    for t in body
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(bad)?
    {
        let s = |k: &str| {
            t.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(bad)
        };
        let schema = t.get("input_schema").cloned().ok_or_else(bad)?;
        let spec = match s("source")?.as_str() {
            "native" => {
                ToolSpec::native(&s("name")?, &s("description")?, schema, &s("side_effect")?)?
            }
            src => {
                let mut spec = ToolSpec::from_mcp(
                    &s("server")?,
                    &json!({"name": s("name")?, "description": s("description")?, "inputSchema": schema}),
                )?;
                spec.side_effect = s("side_effect")?;
                spec.source = match src {
                    "openai" => ToolSource::OpenAi,
                    "ollama" => ToolSource::Ollama,
                    "mcp" => ToolSource::Mcp,
                    _ => return Err(bad()),
                };
                if !["readonly", "write", "destructive"].contains(&spec.side_effect.as_str()) {
                    return Err(bad());
                }
                spec
            }
        };
        registry.register(spec)?;
    }
    let mut pins = PinStore::new();
    let map: BTreeMap<String, String> = body
        .get("pins")
        .and_then(Value::as_object)
        .ok_or_else(bad)?
        .iter()
        .map(|(k, v)| {
            v.as_str()
                .map(|s| (k.clone(), s.to_string()))
                .ok_or_else(bad)
        })
        .collect::<Result<_>>()?;
    pins.replace_all(map);
    Ok(Restored {
        broker,
        registry,
        pins,
    })
}
