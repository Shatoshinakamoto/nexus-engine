// =============================================================================
// File: crates/nexus-store/src/capsule.rs
// Purpose: Exportable portable project context capsule (`.nxproject`, fourth mode CAP-279).
//          `export_capsule(session)` writes ONE SQLite file holding a session's task graph
//          (nodes + edges), its episodic memories, and every Airlock artifact they reference
//          (memory source artifacts and node provenance ids), after a secret scrubber has
//          replaced credentials in all text (summaries, memory text, UTF-8 payloads) with
//          `[REDACTED:<kind>]`. A manifest table records the format version, counts, the
//          scrubbed-secret count and a SHA-256 over the canonical content, so
//          `import_capsule` can refuse a modified or truncated capsule before writing anything
//          into the receiving store. One file = instant hand-off to a colleague.
// Inputs:  session id (export); capsule file chosen by the user (import: untrusted bytes).
// Outputs: capsule file; `CapsuleReport`.
// Security controls:
//   - CWE-200 / CWE-532: secret scrubbing (private keys, AWS/GitHub/Slack/OpenAI-style
//     tokens, bearer tokens, JWTs, password/secret/token key-values) before anything leaves.
//   - NIST SI-7: content hash verified on import (fail closed); format version checked.
//   - CWE-89: bound parameters only; the capsule is opened read-only on import.
//   - CWE-400: capsule size cap (512 MiB) and row caps.
//   - Scrubbed artifacts keep their ids; the manifest lists them because their bytes no longer
//     match the content address (the Airlock L1 cache will not cache them).
// Dependencies: rusqlite, sha2, serde_json.
// =============================================================================

use crate::{Artifact, EpisodicMemory, NexusStore, StoreError, TaskEdge, TaskNode};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

pub const CAPSULE_FORMAT: &str = "nxproject-1";
const MAX_CAPSULE_BYTES: u64 = 512 << 20;

/// What an export or import did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleReport {
    pub session_id: String,
    pub nodes: usize,
    pub edges: usize,
    pub memories: usize,
    pub artifacts: usize,
    pub secrets_redacted: usize,
    pub scrubbed_artifacts: Vec<String>,
    pub content_sha256: String,
}

fn take_while_from(s: &str, start: usize, ok: impl Fn(char) -> bool) -> usize {
    s[start..]
        .char_indices()
        .find(|(_, c)| !ok(*c))
        .map(|(i, _)| start + i)
        .unwrap_or(s.len())
}

/// Replaces credentials in `text`; returns the new text and how many were replaced.
pub fn scrub_secrets(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut n = 0;
    let mut i = 0;
    let tok = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    while i < text.len() {
        let rest = &text[i..];
        // PEM private keys.
        if rest.starts_with("-----BEGIN ")
            && rest[..rest.find('\n').unwrap_or(rest.len())].contains("PRIVATE KEY-----")
        {
            let end = rest
                .find("-----END ")
                .and_then(|e| rest[e + 9..].find("-----").map(|x| e + 9 + x + 5))
                .unwrap_or(rest.len());
            out.push_str("[REDACTED:private-key]");
            n += 1;
            i += end;
            continue;
        }
        let at_word_start = i == 0 || !text[..i].chars().next_back().is_some_and(tok);
        if at_word_start {
            let prefixes: &[(&str, &str, usize)] = &[
                ("AKIA", "aws-key", 16),
                ("ASIA", "aws-key", 16),
                ("github_pat_", "github-token", 20),
                ("ghp_", "github-token", 20),
                ("gho_", "github-token", 20),
                ("ghs_", "github-token", 20),
                ("ghu_", "github-token", 20),
                ("ghr_", "github-token", 20),
                ("xoxb-", "slack-token", 10),
                ("xoxp-", "slack-token", 10),
                ("xoxa-", "slack-token", 10),
                ("sk-", "api-key", 20),
                ("eyJ", "jwt", 20),
            ];
            let mut hit = None;
            for (p, kind, min) in prefixes {
                if rest.starts_with(p) {
                    let end = take_while_from(text, i + p.len(), |c| {
                        tok(c) || (*kind == "jwt" && c == '.')
                    });
                    if end - i - p.len() >= *min
                        && (*kind != "jwt" || text[i..end].matches('.').count() == 2)
                    {
                        hit = Some((end, *kind));
                        break;
                    }
                }
            }
            if let Some((end, kind)) = hit {
                out.push_str(&format!("[REDACTED:{kind}]"));
                n += 1;
                i = end;
                continue;
            }
            if rest.len() > 7 && rest[..7].eq_ignore_ascii_case("bearer ") {
                let end = take_while_from(text, i + 7, |c| {
                    c.is_ascii_alphanumeric() || "._~+/=-".contains(c)
                });
                if end - i - 7 >= 16 {
                    out.push_str("Bearer [REDACTED:bearer-token]");
                    n += 1;
                    i = end;
                    continue;
                }
            }
            // key = value / "key": "value"
            for key in [
                "password",
                "passwd",
                "secret",
                "api_key",
                "apikey",
                "access_token",
                "auth_token",
                "token",
                "private_key",
            ] {
                if rest.len() >= key.len() && rest[..key.len()].eq_ignore_ascii_case(key) {
                    let mut j = i + key.len();
                    let b = text.as_bytes();
                    if j < b.len() && b[j] == b'"' {
                        j += 1;
                    }
                    while j < b.len() && b[j] == b' ' {
                        j += 1;
                    }
                    if j < b.len() && (b[j] == b':' || b[j] == b'=') {
                        j += 1;
                        while j < b.len() && b[j] == b' ' {
                            j += 1;
                        }
                        let quoted = j < b.len() && (b[j] == b'"' || b[j] == b'\'');
                        if quoted {
                            j += 1;
                        }
                        let end = take_while_from(text, j, |c| {
                            !(c.is_whitespace()
                                || c == '"'
                                || c == '\''
                                || c == ','
                                || c == '}'
                                || c == ';'
                                || c == '&')
                        });
                        if end > j {
                            out.push_str(&text[i..j]);
                            out.push_str("[REDACTED:credential]");
                            n += 1;
                            i = end;
                            hit = Some((end, "kv"));
                        }
                    }
                    break;
                }
            }
            if hit.is_some() {
                continue;
            }
        }
        let c = rest.chars().next().unwrap_or('\0');
        out.push(c);
        i += c.len_utf8().max(1);
    }
    (out, n)
}

const CAPSULE_SCHEMA: &str = r#"
CREATE TABLE manifest (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE task_nodes (id TEXT PRIMARY KEY, session_id TEXT, node_type TEXT, status TEXT, summary TEXT, provenance_id TEXT);
CREATE TABLE task_edges (source_id TEXT, target_id TEXT, relation TEXT);
CREATE TABLE episodic_memories (id TEXT PRIMARY KEY, session_id TEXT, entry_type TEXT, content TEXT, source_artifact_id TEXT, confidence REAL, created_at INTEGER);
CREATE TABLE artifacts (id TEXT PRIMARY KEY, tool_name TEXT, args_hash TEXT, raw_payload BLOB, structure_map TEXT, created_at INTEGER, ttl INTEGER);
"#;

/// Canonical content hash of an open capsule (manifest excluded).
fn content_hash(c: &Connection) -> Result<String, StoreError> {
    let mut h = Sha256::new();
    for (t, order) in [
        ("task_nodes", "id"),
        ("task_edges", "source_id, target_id, relation"),
        ("episodic_memories", "id"),
        ("artifacts", "id"),
    ] {
        h.update(t.as_bytes());
        // SECURITY: table/order are constants (CWE-89).
        let mut st = c.prepare(&format!("SELECT * FROM {t} ORDER BY {order}"))?;
        let n = st.column_count();
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            for i in 0..n {
                let v: rusqlite::types::Value = r.get(i)?;
                let enc = match v {
                    rusqlite::types::Value::Null => "N".to_string(),
                    rusqlite::types::Value::Integer(x) => format!("I{x}"),
                    rusqlite::types::Value::Real(x) => format!("R{}", x.to_bits()),
                    rusqlite::types::Value::Text(s) => format!("T{}:{s}", s.len()),
                    rusqlite::types::Value::Blob(b) => {
                        format!("B{}:{}", b.len(), hex::encode(Sha256::digest(&b)))
                    }
                };
                h.update(enc.as_bytes());
                h.update([0x1f]);
            }
            h.update([0x1e]);
        }
    }
    Ok(hex::encode(h.finalize()))
}

impl NexusStore {
    /// Writes `.nxproject` capsule `out` for `session_id` (the file must not exist).
    pub fn export_capsule(
        &self,
        session_id: &str,
        out: &Path,
    ) -> Result<CapsuleReport, StoreError> {
        if session_id.trim().is_empty() || session_id.len() > 256 {
            return Err(StoreError::Validation("bad session id".into()));
        }
        if out.exists() {
            return Err(StoreError::Validation("capsule file already exists".into()));
        }
        let (nodes, edges) = self.get_session_task_graph(session_id)?;
        let mut rep = CapsuleReport {
            session_id: session_id.into(),
            ..Default::default()
        };
        let memories: Vec<EpisodicMemory> = {
            let conn = self.lock_conn();
            let mut st = conn.prepare(
                "SELECT id, session_id, entry_type, content, source_artifact_id, confidence, created_at FROM episodic_memories WHERE session_id = ?1 ORDER BY id LIMIT 100000",
            )?;
            let v = st
                .query_map(params![session_id], |r| {
                    Ok(EpisodicMemory {
                        id: r.get(0)?,
                        session_id: r.get(1)?,
                        entry_type: r.get(2)?,
                        content: r.get(3)?,
                        source_artifact_id: r.get(4)?,
                        confidence: r.get(5)?,
                        embedding: None,
                        created_at: r.get(6)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
            v
        };
        let mut art_ids: BTreeSet<String> = memories
            .iter()
            .filter_map(|m| m.source_artifact_id.clone())
            .collect();
        art_ids.extend(nodes.iter().filter_map(|n| n.provenance_id.clone()));
        let c = Connection::open(out)?;
        c.execute_batch(CAPSULE_SCHEMA)?;
        let tx = c.unchecked_transaction()?;
        for n in &nodes {
            let (summary, k) = scrub_secrets(&n.summary);
            rep.secrets_redacted += k;
            tx.execute(
                "INSERT INTO task_nodes VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    n.id,
                    n.session_id,
                    n.node_type,
                    n.status,
                    summary,
                    n.provenance_id
                ],
            )?;
        }
        for e in &edges {
            tx.execute(
                "INSERT INTO task_edges VALUES (?1,?2,?3)",
                params![e.source_id, e.target_id, e.relation],
            )?;
        }
        for m in &memories {
            let (content, k) = scrub_secrets(&m.content);
            rep.secrets_redacted += k;
            tx.execute(
                "INSERT INTO episodic_memories VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![
                    m.id,
                    m.session_id,
                    m.entry_type,
                    content,
                    m.source_artifact_id,
                    m.confidence,
                    m.created_at
                ],
            )?;
        }
        for id in &art_ids {
            if let Some(a) = self.get_artifact(id, 0)? {
                let mut payload = a.raw_payload.clone();
                if let Ok(t) = std::str::from_utf8(&a.raw_payload) {
                    let (s, k) = scrub_secrets(t);
                    if k > 0 {
                        rep.secrets_redacted += k;
                        rep.scrubbed_artifacts.push(a.id.clone());
                        payload = s.into_bytes();
                    }
                }
                tx.execute(
                    "INSERT INTO artifacts VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        a.id,
                        a.tool_name,
                        a.args_hash,
                        payload,
                        a.structure_map,
                        a.created_at,
                        a.ttl
                    ],
                )?;
                rep.artifacts += 1;
            }
        }
        tx.commit()?;
        rep.nodes = nodes.len();
        rep.edges = edges.len();
        rep.memories = memories.len();
        rep.content_sha256 = content_hash(&c)?;
        let manifest = [
            ("format", CAPSULE_FORMAT.to_string()),
            ("session_id", session_id.to_string()),
            ("content_sha256", rep.content_sha256.clone()),
            ("secrets_redacted", rep.secrets_redacted.to_string()),
            (
                "scrubbed_artifacts",
                serde_json::to_string(&rep.scrubbed_artifacts)?,
            ),
        ];
        for (k, v) in manifest {
            c.execute("INSERT INTO manifest VALUES (?1, ?2)", params![k, v])?;
        }
        Ok(rep)
    }

    /// Verifies and imports a capsule into this store. Nothing is written if verification fails.
    pub fn import_capsule(&self, file: &Path) -> Result<CapsuleReport, StoreError> {
        let size = std::fs::metadata(file)
            .map_err(|_| StoreError::Validation("capsule not found".into()))?
            .len();
        if size > MAX_CAPSULE_BYTES {
            return Err(StoreError::Validation("capsule too large".into()));
        }
        let c = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let get = |k: &str| -> Result<String, StoreError> {
            c.query_row(
                "SELECT value FROM manifest WHERE key = ?1",
                params![k],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::Validation(format!("capsule manifest lacks {k}")))
        };
        if get("format")? != CAPSULE_FORMAT {
            return Err(StoreError::Validation("unsupported capsule format".into()));
        }
        let want = get("content_sha256")?;
        // SECURITY: integrity check before any write (NIST SI-7, fail closed).
        if content_hash(&c)? != want {
            return Err(StoreError::Validation(
                "capsule content does not match its manifest hash".into(),
            ));
        }
        let mut rep = CapsuleReport {
            session_id: get("session_id")?,
            content_sha256: want,
            ..Default::default()
        };
        rep.secrets_redacted = get("secrets_redacted")?.parse().unwrap_or(0);
        rep.scrubbed_artifacts = serde_json::from_str(&get("scrubbed_artifacts")?)?;
        let mut st = c.prepare("SELECT id, tool_name, args_hash, raw_payload, structure_map, created_at, ttl FROM artifacts")?;
        for a in st.query_map([], |r| {
            let raw: Vec<u8> = r.get(3)?;
            Ok(Artifact {
                id: r.get(0)?,
                tool_name: r.get(1)?,
                args_hash: r.get(2)?,
                byte_size: raw.len(),
                raw_payload: raw,
                structure_map: r.get(4)?,
                created_at: r.get(5)?,
                ttl: r.get(6)?,
            })
        })? {
            self.insert_artifact(&a?)?;
            rep.artifacts += 1;
        }
        let mut st = c.prepare(
            "SELECT id, session_id, node_type, status, summary, provenance_id FROM task_nodes",
        )?;
        for n in st.query_map([], |r| {
            Ok(TaskNode {
                id: r.get(0)?,
                session_id: r.get(1)?,
                node_type: r.get(2)?,
                status: r.get(3)?,
                summary: r.get(4)?,
                provenance_id: r.get(5)?,
            })
        })? {
            self.upsert_task_node(&n?)?;
            rep.nodes += 1;
        }
        let mut st = c.prepare("SELECT source_id, target_id, relation FROM task_edges")?;
        for e in st.query_map([], |r| {
            Ok(TaskEdge {
                source_id: r.get(0)?,
                target_id: r.get(1)?,
                relation: r.get(2)?,
            })
        })? {
            self.insert_task_edge(&e?)?;
            rep.edges += 1;
        }
        let mut st = c.prepare("SELECT id, session_id, entry_type, content, source_artifact_id, confidence, created_at FROM episodic_memories")?;
        for m in st.query_map([], |r| {
            Ok(EpisodicMemory {
                id: r.get(0)?,
                session_id: r.get(1)?,
                entry_type: r.get(2)?,
                content: r.get(3)?,
                source_artifact_id: r.get(4)?,
                confidence: r.get(5)?,
                embedding: None,
                created_at: r.get(6)?,
            })
        })? {
            self.insert_memory(&m?)?;
            rep.memories += 1;
        }
        Ok(rep)
    }
}
