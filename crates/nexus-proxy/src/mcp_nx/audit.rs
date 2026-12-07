// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/audit.rs
// Purpose: Observability helpers for MCP-NX tools:
//          - `line_diff` + `OutputDiffer`: diff each tool output against the previous
//            output of the same call and show only what changed, with a test-aware
//            summary ("142 unchanged passing; +1 new failure in test_x") (CAP-305).
//          - `redact_for_audit` / `scrub_output`: secrets at JSON pointers (and under
//            well-known secret key names) are passed intact to the tool but replaced
//            in audit copies and in tool output echoes (CAP-309).
//          - `ToolLedger`: SQLite ledger per ToolCard of calls, cache hits, p50/p95
//            latency, raw vs sent bytes and compression ratio (CAP-308).
//          - `Recorder` / `Replayer`: record tool request/response pairs into a
//            digest-sealed fixture bundle and replay them offline bit for bit
//            (CAP-307).
// Inputs:  tool ids, arguments, outputs, latencies.
// Outputs: diffs, redacted JSON, ledger rows, bundles.
// Security controls:
//   - CWE-532 / NIST AU-9: secrets never reach audit copies; ledger stores no args.
//   - CWE-89: all SQL uses bound parameters (rusqlite).
//   - CWE-345: bundles carry a SHA-256 over their canonical content; a changed bundle
//     is refused; replay never falls through to a live server.
//   - CWE-400: caps on stored outputs, latency samples (1,024 per tool), diff work.
// Dependencies: rusqlite (workspace pin, bundled SQLite), serde_json, sha2, hex.
// =============================================================================

use super::{sha256_hex, McpNxError, Result};
use crate::cache::{canonicalize_json_value, compute_canonical_args_hash};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};

/// One line-diff operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOp<'a> {
    /// Line in both.
    Same(&'a str),
    /// Line only in the old text.
    Del(&'a str),
    /// Line only in the new text.
    Add(&'a str),
}

/// Largest LCS table (cells) before falling back to delete-all/add-all.
pub const MAX_DIFF_CELLS: usize = 4_000_000;

/// Longest-common-subsequence line diff with common prefix/suffix trimming.
pub fn line_diff<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf]
    {
        suf += 1;
    }
    let (ma, mb) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let mut out: Vec<DiffOp<'a>> = a[..pre].iter().map(|l| DiffOp::Same(l)).collect();
    let (n, m) = (ma.len(), mb.len());
    if (n + 1).saturating_mul(m + 1) > MAX_DIFF_CELLS {
        out.extend(ma.iter().map(|l| DiffOp::Del(l)));
        out.extend(mb.iter().map(|l| DiffOp::Add(l)));
    } else {
        // dp[i][j] = LCS length of ma[i..] and mb[j..].
        let w = m + 1;
        let mut dp = vec![0u32; (n + 1) * w];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * w + j] = if ma[i] == mb[j] {
                    dp[(i + 1) * w + j + 1] + 1
                } else {
                    dp[(i + 1) * w + j].max(dp[i * w + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            if ma[i] == mb[j] {
                out.push(DiffOp::Same(ma[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * w + j] >= dp[i * w + j + 1] {
                out.push(DiffOp::Del(ma[i]));
                i += 1;
            } else {
                out.push(DiffOp::Add(mb[j]));
                j += 1;
            }
        }
        out.extend(ma[i..].iter().map(|l| DiffOp::Del(l)));
        out.extend(mb[j..].iter().map(|l| DiffOp::Add(l)));
    }
    out.extend(a[a.len() - suf..].iter().map(|l| DiffOp::Same(l)));
    out
}

/// Result of diffing one output against the previous one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputDelta {
    /// True when there was no previous output (the full output should be shown).
    pub first_call: bool,
    /// Lines unchanged.
    pub unchanged: usize,
    /// Lines added.
    pub added: Vec<String>,
    /// Lines removed.
    pub removed: Vec<String>,
    /// Short human summary, test-aware when the output has `test X ... ok|FAILED` lines.
    pub summary: String,
}

/// Most remembered outputs, and largest remembered output.
pub const MAX_DIFF_KEYS: usize = 1_024;
/// Largest remembered output in bytes.
pub const MAX_DIFF_OUTPUT: usize = 16 * 1024 * 1024;

/// Remembers the last output per (tool, canonical args) and diffs new ones (CAP-305).
#[derive(Debug, Default)]
pub struct OutputDiffer {
    last: BTreeMap<String, String>,
    order: VecDeque<String>,
}

fn test_results(text: &str) -> BTreeMap<String, bool> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("test ") {
            if let Some((name, st)) = rest.rsplit_once(" ... ") {
                match st.trim() {
                    "ok" => {
                        m.insert(name.to_string(), true);
                    }
                    "FAILED" => {
                        m.insert(name.to_string(), false);
                    }
                    _ => {}
                }
            }
        }
    }
    m
}

impl OutputDiffer {
    /// New, empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Diffs `output` against the previous output of the same call and remembers it.
    pub fn diff(&mut self, tool: &str, args: &Value, output: &str) -> OutputDelta {
        let key = format!("{tool}\u{0}{}", compute_canonical_args_hash(args));
        let prev = self.last.get(&key).cloned();
        if output.len() <= MAX_DIFF_OUTPUT {
            if !self.last.contains_key(&key) {
                self.order.push_back(key.clone());
                while self.order.len() > MAX_DIFF_KEYS {
                    if let Some(old) = self.order.pop_front() {
                        self.last.remove(&old);
                    }
                }
            }
            self.last.insert(key, output.to_string());
        }
        let Some(prev) = prev else {
            return OutputDelta {
                first_call: true,
                unchanged: 0,
                added: output.lines().map(str::to_string).collect(),
                removed: vec![],
                summary: "first call; full output".into(),
            };
        };
        let a: Vec<&str> = prev.lines().collect();
        let b: Vec<&str> = output.lines().collect();
        let ops = line_diff(&a, &b);
        let unchanged = ops.iter().filter(|o| matches!(o, DiffOp::Same(_))).count();
        let added: Vec<String> = ops
            .iter()
            .filter_map(|o| {
                if let DiffOp::Add(l) = o {
                    Some(l.to_string())
                } else {
                    None
                }
            })
            .collect();
        let removed: Vec<String> = ops
            .iter()
            .filter_map(|o| {
                if let DiffOp::Del(l) = o {
                    Some(l.to_string())
                } else {
                    None
                }
            })
            .collect();
        let (ta, tb) = (test_results(&prev), test_results(output));
        let summary = if tb.is_empty() {
            format!(
                "{unchanged} unchanged lines; +{} added; -{} removed",
                added.len(),
                removed.len()
            )
        } else {
            let same_pass = tb
                .iter()
                .filter(|(k, v)| **v && ta.get(*k) == Some(&true))
                .count();
            let new_fail: Vec<&String> = tb
                .iter()
                .filter(|(k, v)| !**v && ta.get(*k) != Some(&false))
                .map(|(k, _)| k)
                .collect();
            let fixed: Vec<&String> = tb
                .iter()
                .filter(|(k, v)| **v && ta.get(*k) == Some(&false))
                .map(|(k, _)| k)
                .collect();
            let mut s = format!("{same_pass} unchanged passing");
            if !new_fail.is_empty() {
                s.push_str(&format!(
                    "; +{} new failure{} in {}",
                    new_fail.len(),
                    if new_fail.len() == 1 { "" } else { "s" },
                    new_fail
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !fixed.is_empty() {
                s.push_str(&format!("; {} fixed", fixed.len()));
            }
            s
        };
        OutputDelta {
            first_call: false,
            unchanged,
            added,
            removed,
            summary,
        }
    }
}

/// Key names treated as secret wherever they appear (case-insensitive substring).
pub const SECRET_KEY_HINTS: [&str; 9] = [
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
];

/// Replacement text for redacted values.
pub const REDACTED: &str = "[REDACTED]";

fn is_secret_key(k: &str) -> bool {
    let l = k.to_ascii_lowercase();
    SECRET_KEY_HINTS.iter().any(|h| l.contains(h))
}

fn collect_and_redact(
    v: &mut Value,
    ptr: &str,
    pointers: &[&str],
    found: &mut Vec<String>,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    if pointers.contains(&ptr) {
        if let Some(s) = v.as_str() {
            found.push(s.to_string());
        } else {
            found.push(v.to_string());
        }
        *v = Value::String(REDACTED.into());
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                let p = format!("{ptr}/{}", k.replace('~', "~0").replace('/', "~1"));
                if is_secret_key(k) && !x.is_object() && !x.is_array() {
                    if let Some(s) = x.as_str() {
                        found.push(s.to_string());
                    }
                    *x = Value::String(REDACTED.into());
                } else {
                    collect_and_redact(x, &p, pointers, found, depth + 1);
                }
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter_mut().enumerate() {
                collect_and_redact(x, &format!("{ptr}/{i}"), pointers, found, depth + 1);
            }
        }
        _ => {}
    }
}

/// Audit copy of `args` with values at `pointers` (RFC 6901) and under secret-looking
/// keys replaced by `[REDACTED]`. The original `args` are not changed, so the tool still
/// gets the real credential (CAP-309).
pub fn redact_for_audit(args: &Value, pointers: &[&str]) -> Value {
    let mut c = args.clone();
    let mut found = Vec::new();
    collect_and_redact(&mut c, "", pointers, &mut found, 0);
    c
}

/// Removes every secret value found in `args` (at `pointers` or under secret keys, at
/// least 6 bytes long) from a tool's output text before it is stored or shown.
pub fn scrub_output(output: &str, args: &Value, pointers: &[&str]) -> String {
    let mut c = args.clone();
    let mut found = Vec::new();
    collect_and_redact(&mut c, "", pointers, &mut found, 0);
    found.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut out = output.to_string();
    for s in found.iter().filter(|s| s.len() >= 6) {
        out = out.replace(s.as_str(), REDACTED);
    }
    out
}

/// Ledger numbers for one ToolCard.
#[derive(Debug, Clone, PartialEq)]
pub struct LedgerStats {
    /// Calls recorded.
    pub calls: u64,
    /// Calls answered from cache.
    pub cache_hits: u64,
    /// cache_hits / calls.
    pub cache_hit_ratio: f64,
    /// Median latency (nearest rank) over the kept samples.
    pub p50_ms: u64,
    /// 95th percentile latency (nearest rank) over the kept samples.
    pub p95_ms: u64,
    /// Raw tool output bytes.
    pub raw_bytes: u64,
    /// Bytes that reached the model after Airlock interception.
    pub sent_bytes: u64,
    /// raw_bytes / sent_bytes (1.0 when nothing was sent).
    pub compression_ratio: f64,
}

/// Latency samples kept per tool.
pub const LEDGER_SAMPLES: i64 = 1_024;

/// SQLite cost/latency ledger per ToolCard (CAP-308).
pub struct ToolLedger {
    conn: Connection,
}

impl ToolLedger {
    /// Opens (or creates) the ledger at `path`, or in memory when `None`.
    pub fn open(path: Option<&std::path::Path>) -> Result<Self> {
        let conn = match path {
            Some(p) => Connection::open(p),
            None => Connection::open_in_memory(),
        }
        .map_err(|_| McpNxError::Io("ledger open".into()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mcp_nx_ledger(
                 tool_id TEXT PRIMARY KEY, calls INTEGER NOT NULL, cache_hits INTEGER NOT NULL,
                 raw_bytes INTEGER NOT NULL, sent_bytes INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS mcp_nx_latency(
                 id INTEGER PRIMARY KEY AUTOINCREMENT, tool_id TEXT NOT NULL, ms INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS mcp_nx_latency_tool ON mcp_nx_latency(tool_id, id);",
        )
        .map_err(|_| McpNxError::Io("ledger schema".into()))?;
        Ok(Self { conn })
    }

    /// Records one call.
    pub fn record(
        &self,
        tool_id: &str,
        latency_ms: u64,
        cache_hit: bool,
        raw_bytes: u64,
        sent_bytes: u64,
    ) -> Result<()> {
        if !super::catalog::valid_tool_id(tool_id) {
            return Err(McpNxError::Invalid("tool id".into()));
        }
        let to_i = |x: u64| i64::try_from(x).unwrap_or(i64::MAX);
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|_| McpNxError::Io("ledger tx".into()))?;
        // SECURITY: bound parameters only (CWE-89).
        tx.execute(
            "INSERT INTO mcp_nx_ledger(tool_id, calls, cache_hits, raw_bytes, sent_bytes) VALUES (?1, 1, ?2, ?3, ?4)
             ON CONFLICT(tool_id) DO UPDATE SET calls = calls + 1, cache_hits = cache_hits + ?2,
             raw_bytes = raw_bytes + ?3, sent_bytes = sent_bytes + ?4",
            params![tool_id, cache_hit as i64, to_i(raw_bytes), to_i(sent_bytes)],
        )
        .map_err(|_| McpNxError::Io("ledger write".into()))?;
        tx.execute(
            "INSERT INTO mcp_nx_latency(tool_id, ms) VALUES (?1, ?2)",
            params![tool_id, to_i(latency_ms)],
        )
        .map_err(|_| McpNxError::Io("ledger write".into()))?;
        // Keep the newest LEDGER_SAMPLES samples per tool (CWE-400).
        tx.execute(
            "DELETE FROM mcp_nx_latency WHERE tool_id = ?1 AND id NOT IN
             (SELECT id FROM mcp_nx_latency WHERE tool_id = ?1 ORDER BY id DESC LIMIT ?2)",
            params![tool_id, LEDGER_SAMPLES],
        )
        .map_err(|_| McpNxError::Io("ledger trim".into()))?;
        tx.commit()
            .map_err(|_| McpNxError::Io("ledger commit".into()))
    }

    /// Stats for one tool.
    pub fn stats(&self, tool_id: &str) -> Result<Option<LedgerStats>> {
        let row: Option<(i64, i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT calls, cache_hits, raw_bytes, sent_bytes FROM mcp_nx_ledger WHERE tool_id = ?1",
                params![tool_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|_| McpNxError::Io("ledger read".into()))?;
        let Some((calls, hits, raw, sent)) = row else {
            return Ok(None);
        };
        let mut st = self
            .conn
            .prepare("SELECT ms FROM mcp_nx_latency WHERE tool_id = ?1 ORDER BY ms")
            .map_err(|_| McpNxError::Io("ledger read".into()))?;
        let lat: Vec<i64> = st
            .query_map(params![tool_id], |r| r.get(0))
            .map_err(|_| McpNxError::Io("ledger read".into()))?
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| McpNxError::Io("ledger read".into()))?;
        let pct = |q: f64| -> u64 {
            if lat.is_empty() {
                return 0;
            }
            let rank = ((q * lat.len() as f64).ceil() as usize).clamp(1, lat.len());
            lat[rank - 1].max(0) as u64
        };
        Ok(Some(LedgerStats {
            calls: calls as u64,
            cache_hits: hits as u64,
            cache_hit_ratio: if calls > 0 {
                hits as f64 / calls as f64
            } else {
                0.0
            },
            p50_ms: pct(0.5),
            p95_ms: pct(0.95),
            raw_bytes: raw as u64,
            sent_bytes: sent as u64,
            compression_ratio: if sent > 0 {
                raw as f64 / sent as f64
            } else {
                1.0
            },
        }))
    }
}

/// Records tool calls into a fixture bundle (CAP-307).
#[derive(Debug, Default)]
pub struct Recorder {
    entries: Vec<Value>,
}

/// Most entries in one bundle.
pub const MAX_BUNDLE_ENTRIES: usize = 100_000;

impl Recorder {
    /// New, empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one call and its exact response bytes.
    pub fn record(&mut self, tool: &str, args: &Value, response: &[u8]) -> Result<()> {
        if self.entries.len() >= MAX_BUNDLE_ENTRIES {
            return Err(McpNxError::Limit("bundle entries".into()));
        }
        self.entries.push(json!({
            "tool": tool,
            "args_sha256": compute_canonical_args_hash(args),
            "response_hex": hex::encode(response),
        }));
        Ok(())
    }

    /// Serialises the bundle with its SHA-256 seal.
    pub fn finish(self) -> Vec<u8> {
        let body = canonicalize_json_value(&json!({"version": 1, "entries": self.entries}));
        let digest = sha256_hex(body.to_string().as_bytes());
        json!({"bundle": body, "sha256": digest})
            .to_string()
            .into_bytes()
    }
}

/// Replays a recorded bundle offline.
#[derive(Debug)]
pub struct Replayer {
    queues: BTreeMap<(String, String), VecDeque<Vec<u8>>>,
}

impl Replayer {
    /// Loads and verifies a bundle.
    ///
    /// # Errors
    /// `Integrity` when the seal does not match; `Invalid` for a malformed bundle.
    pub fn load(bytes: &[u8]) -> Result<Self> {
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|_| McpNxError::Invalid("bundle is not JSON".into()))?;
        let body = v
            .get("bundle")
            .ok_or_else(|| McpNxError::Invalid("bundle".into()))?;
        let seal = v
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| McpNxError::Invalid("bundle seal".into()))?;
        let canon = canonicalize_json_value(body);
        if !super::ct_eq(
            sha256_hex(canon.to_string().as_bytes()).as_bytes(),
            seal.as_bytes(),
        ) {
            return Err(McpNxError::Integrity("bundle seal mismatch".into()));
        }
        if body.get("version").and_then(Value::as_u64) != Some(1) {
            return Err(McpNxError::Invalid("bundle version".into()));
        }
        let mut queues: BTreeMap<(String, String), VecDeque<Vec<u8>>> = BTreeMap::new();
        for e in body
            .get("entries")
            .and_then(Value::as_array)
            .ok_or_else(|| McpNxError::Invalid("entries".into()))?
        {
            let t = e
                .get("tool")
                .and_then(Value::as_str)
                .ok_or_else(|| McpNxError::Invalid("entry".into()))?;
            let a = e
                .get("args_sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| McpNxError::Invalid("entry".into()))?;
            let r = e
                .get("response_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| McpNxError::Invalid("entry".into()))?;
            let r = hex::decode(r).map_err(|_| McpNxError::Invalid("entry".into()))?;
            queues.entry((t.into(), a.into())).or_default().push_back(r);
        }
        Ok(Self { queues })
    }

    /// Returns the next recorded response for this exact call.
    ///
    /// # Errors
    /// `NotFound` when the call was never recorded or its recordings are used up; the
    /// replayer never contacts a live server.
    pub fn call(&mut self, tool: &str, args: &Value) -> Result<Vec<u8>> {
        self.queues
            .get_mut(&(tool.to_string(), compute_canonical_args_hash(args)))
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| {
                McpNxError::NotFound("no recording for this call (replay is offline)".into())
            })
    }
}
