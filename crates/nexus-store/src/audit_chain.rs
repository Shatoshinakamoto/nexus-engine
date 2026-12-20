// =============================================================================
// File: crates/nexus-store/src/audit_chain.rs
// Purpose: Append-only, hash-chained audit log stored inside `NexusStore`
//          (fourth mode Domain XIV quality 24: "Audit-Log Hash-Chain Recording
//          in NexusStore"). The dev-API layer records one row per audited call.
// Inputs:  `AuditEntry` fields (length-bounded by `validate`) and a keyed MAC
//          closure supplied by the caller (the layer uses HMAC-SHA256).
// Outputs: sequence number + MAC of the appended row; `AuditReport` from a chain check.
// Trust boundary: the database file is untrusted at rest. Each row's MAC covers its
//          fields and the previous row's MAC, so editing, deleting or reordering rows
//          is detected by `verify_audit_chain` (NIST AU-9, AU-10, SI-7; CWE-345).
//          The key never enters this crate or the database.
// Dependencies: rusqlite only (already a dependency); no new crates.
// =============================================================================
use crate::{NexusStore, StoreError};

/// One audited call. Every field is bounded by [`AuditEntry::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Wall clock, unix milliseconds.
    pub ts_ms: i64,
    /// Tenant namespace tag (may be empty).
    pub tenant: String,
    /// HTTP method.
    pub method: String,
    /// Request path (no query string).
    pub path: String,
    /// Response status code.
    pub status: u16,
    /// Hex SHA-256 of the request body.
    pub req_sha: String,
    /// Hex SHA-256 of the response body.
    pub resp_sha: String,
}

/// Result of [`NexusStore::verify_audit_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    /// Rows examined.
    pub rows: u64,
    /// Sequence numbers whose MAC or chain link does not verify (plus gaps).
    pub broken: Vec<i64>,
}

impl AuditReport {
    /// True when every row verified.
    pub fn ok(&self) -> bool {
        self.broken.is_empty()
    }
}

impl AuditEntry {
    /// Rejects oversize or control-character fields (CWE-20, CWE-117).
    pub fn validate(&self) -> Result<(), StoreError> {
        let bad = |s: &str, max: usize| s.len() > max || s.bytes().any(|b| b < 0x20 || b == 0x7f);
        if bad(&self.tenant, 64)
            || bad(&self.method, 16)
            || bad(&self.path, 512)
            || bad(&self.req_sha, 64)
            || bad(&self.resp_sha, 64)
        {
            return Err(StoreError::Validation(
                "audit entry field too long or contains control characters".into(),
            ));
        }
        Ok(())
    }

    /// Canonical, length-prefixed bytes a MAC covers (so ("a|b","c") and ("a","b|c") differ).
    fn canon(&self, seq: i64, prev_mac: &str) -> Vec<u8> {
        let mut out = b"nxa1".to_vec();
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&self.ts_ms.to_be_bytes());
        out.extend_from_slice(&self.status.to_be_bytes());
        for f in [
            self.tenant.as_str(),
            self.method.as_str(),
            self.path.as_str(),
            self.req_sha.as_str(),
            self.resp_sha.as_str(),
            prev_mac,
        ] {
            out.extend_from_slice(&(f.len() as u32).to_be_bytes());
            out.extend_from_slice(f.as_bytes());
        }
        out
    }
}

const DDL: &str = "CREATE TABLE IF NOT EXISTS nx_audit_chain (
    seq INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    req_sha TEXT NOT NULL,
    resp_sha TEXT NOT NULL,
    prev_mac TEXT NOT NULL,
    mac TEXT NOT NULL
);";

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

impl NexusStore {
    /// Appends one entry to the audit chain and returns `(seq, mac_hex)`.
    ///
    /// `mac` is a keyed MAC over the canonical bytes (HMAC-SHA256 from the caller). Reading the
    /// previous MAC and inserting happen in one `BEGIN IMMEDIATE` transaction, so concurrent
    /// appenders cannot fork the chain. Security: parameterized SQL (CWE-89); fields validated (CWE-20).
    pub fn append_audit(
        &self,
        entry: &AuditEntry,
        mac: &dyn Fn(&[u8]) -> [u8; 32],
    ) -> Result<(i64, String), StoreError> {
        entry.validate()?;
        let conn = self.lock_conn();
        conn.execute_batch(DDL)?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(i64, String), StoreError> {
            let last: Option<(i64, String)> = match conn.query_row(
                "SELECT seq, mac FROM nx_audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            let (seq, prev) = match last {
                Some((s, m)) => (s + 1, m),
                None => (1, "0".repeat(64)),
            };
            let mac_hex = hex::encode(mac(&entry.canon(seq, &prev)));
            conn.execute(
                "INSERT INTO nx_audit_chain (seq, ts_ms, tenant, method, path, status, req_sha, resp_sha, prev_mac, mac) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                rusqlite::params![seq, entry.ts_ms, entry.tenant, entry.method, entry.path, entry.status as i64, entry.req_sha, entry.resp_sha, prev, mac_hex],
            )?;
            Ok((seq, mac_hex))
        })();
        match res {
            Ok(v) => {
                conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Re-verifies the whole chain: every MAC, every `prev_mac` link, and sequence numbers 1..n without
    /// gaps. Tail truncation is detected by comparing with an externally kept head (`audit_head`).
    pub fn verify_audit_chain(
        &self,
        mac: &dyn Fn(&[u8]) -> [u8; 32],
    ) -> Result<AuditReport, StoreError> {
        let conn = self.lock_conn();
        conn.execute_batch(DDL)?;
        let mut st = conn.prepare("SELECT seq, ts_ms, tenant, method, path, status, req_sha, resp_sha, prev_mac, mac FROM nx_audit_chain ORDER BY seq")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                AuditEntry {
                    ts_ms: r.get(1)?,
                    tenant: r.get(2)?,
                    method: r.get(3)?,
                    path: r.get(4)?,
                    status: r.get::<_, i64>(5)? as u16,
                    req_sha: r.get(6)?,
                    resp_sha: r.get(7)?,
                },
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
            ))
        })?;
        let (mut n, mut broken) = (0u64, Vec::new());
        let (mut expect_seq, mut prev) = (1i64, "0".repeat(64));
        for row in rows {
            let (seq, e, prev_mac, mac_hex) = row?;
            n += 1;
            let want = hex::encode(mac(&e.canon(seq, &prev_mac)));
            if seq != expect_seq || !ct_eq(&prev_mac, &prev) || !ct_eq(&want, &mac_hex) {
                broken.push(seq);
            }
            expect_seq = seq + 1;
            prev = mac_hex;
        }
        Ok(AuditReport { rows: n, broken })
    }

    /// Returns `(rows, head_mac)`; keep the head outside the database to detect tail truncation.
    pub fn audit_head(&self) -> Result<(u64, String), StoreError> {
        let conn = self.lock_conn();
        conn.execute_batch(DDL)?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM nx_audit_chain", [], |r| r.get(0))?;
        let head: String = conn
            .query_row(
                "SELECT mac FROM nx_audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "0".repeat(64));
        Ok((n as u64, head))
    }
}
