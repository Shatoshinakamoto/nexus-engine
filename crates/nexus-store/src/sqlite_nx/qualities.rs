// =============================================================================
// Security references in this file: CWE-20, CWE-125, CWE-190, NIST SC-13, CWE-330, CWE-276, CWE-732, CWE-532 (cited in the comments below).
//
// File: crates/nexus-store/src/sqlite_nx/qualities.rs
// Purpose: Fourth mode Domain VII "profile qualities" for the SQLite-NX database topics
//          (extended rows CAP-1246..1322, 2026-12-08). Each quality is one reusable mechanism
//          that every database topic (latent cursors, hybrid retrieval, bitemporal ledger, code
//          twin, incremental twin sync, artifact existence check, savepoint sub-goals, authorizer
//          sandbox) runs through:
//            q0 frame      - zero-copy binary result frames with 64-byte aligned descriptors
//            q1 gate       - (the topics' own fail-closed validators; checked by digest here)
//            q2 provenance - SHA-256 lineage digests signed with Ed25519, stored per tenant
//            q3 SLA        - wall-clock deadline enforced inside SQLite (progress handler) plus
//                            an output-size ceiling
//            q4 rollback   - atomic transitions (outer SAVEPOINT) with measured rollback time
//            q6 tenant     - (tenant, workspace) scoped names, database tenant ids and sealed
//                            values (HMAC-SHA256 derivation, AES-256-GCM)
//            q7 canary     - held-out canary probes guard a change; a regression auto-reverts
//            q8 power      - RAM / thermal / battery headroom -> width factor and concurrency
//            q9 divergence - aleatoric / epistemic split and multi-hop propagation
//          (q5 telemetry lives in telemetry.rs.)
//
//          Why a DB-side copy of the power / tenant / divergence code: nexus-store is a Track 1
//          crate and must not depend on nexus-runtime (Track 2, docs/track2/README.md). The
//          policies and maths below mirror crates/nexus-runtime/src/{power_budget,tenancy,
//          uncertainty}.rs exactly (same constants, same formulas); change both together.
//
// Inputs:  topic results (rows), caller ids (tenant / workspace), frames received from a peer
//          (UNTRUSTED: fully bounds-checked), sysfs/procfs text, slice estimates.
// Outputs: frames, receipts, sealed blobs, scales, uncertainty splits.
// Security controls:
//   - CWE-20 / CWE-125 / CWE-190: frame parsing checks magic, every offset and length with
//     checked arithmetic, UTF-8 of every text cell, and caps sizes (MAX_FRAME_BYTES ...)
//     before any cell is handed out; a malformed frame is an error, never a panic.
//   - NIST SC-13 / SC-12 (FIPS 140-3 algorithms via `ring`): SHA-256, Ed25519 (RFC 8032),
//     HMAC-SHA256 key derivation with length-prefixed labels, AES-256-GCM with a fresh random
//     96-bit nonce per seal and the scope as associated data.
//   - CWE-330: keys and nonces from the OS CSPRNG (`ring::rand::SystemRandom`).
//   - CWE-276 / CWE-732: key files created new with mode 0600 on Unix; wrong-size files refused.
//   - CWE-532: no key material in Debug output or errors.
//   - CWE-400: SLA deadline interrupts SQLite VM work; output-size ceiling; power-budget caps.
//   - CWE-639 / NIST AC-4: per-scope database tenant ids and sealed values make cross-tenant
//     reads return nothing and cross-tenant blobs fail to open.
//   - NIST SI-7: transitions and canary-guarded changes leave the database exactly at its
//     pre-change state when they fail (checked by a whole-database digest in the tests).
//   - CWE-89: table names in the digest are read from sqlite_master and must match
//     `[A-Za-z0-9_]+` before being quoted into SQL; no caller text reaches SQL here.
// Dependencies: ring (already a dependency of this feature), sha2, hex, serde (all in use).
// =============================================================================

use std::path::Path;
use std::time::{Duration, Instant};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::conncell::TransitionOutcome;
use crate::sqlite_nx::{validate_tenant, SqliteNx};
use crate::{NexusStore, StoreError};

fn bad(m: impl Into<String>) -> StoreError {
    StoreError::Validation(m.into())
}

/// Extra schema: signed provenance receipts per tenant (q2).
pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_provenance (
    tenant TEXT NOT NULL,
    lineage_digest TEXT NOT NULL CHECK (length(lineage_digest) = 64),
    topic TEXT NOT NULL,
    receipt TEXT NOT NULL,
    PRIMARY KEY (tenant, lineage_digest)
);
"#;

// ----------------------------------------------------------------------------------------------
// Whole-database digest, transitions, SLA (shared by SqliteNx and NexusStore)
// ----------------------------------------------------------------------------------------------

/// SHA-256 over every ordinary table (name, then all rows in a total order), hex.
///
/// Used to prove "nothing changed" (gate refusals, rollbacks, canary reverts).
///
/// # Security
/// Table names come from sqlite_master and must match `[A-Za-z0-9_]+` (CWE-89).
pub fn digest_conn(conn: &Connection) -> Result<String, StoreError> {
    let mut names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND sql NOT LIKE 'CREATE VIRTUAL%' ORDER BY name")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    names.sort();
    let mut h = Sha256::new();
    for t in names {
        if !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(bad("unexpected table name in schema"));
        }
        // SECURITY: t matched [A-Za-z0-9_]+ above (CWE-89).
        let mut st = conn.prepare(&format!("SELECT * FROM \"{t}\""))?;
        let n = st.column_count();
        h.update((t.len() as u64).to_le_bytes());
        h.update(t.as_bytes());
        // Order-independent row set: hash each row, sort the row hashes, then fold them in.
        let mut rows = st.query([])?;
        let mut row_hashes: Vec<[u8; 32]> = Vec::new();
        while let Some(r) = rows.next()? {
            let mut rh = Sha256::new();
            for i in 0..n {
                match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => rh.update(b"N"),
                    rusqlite::types::ValueRef::Integer(x) => {
                        rh.update(b"I");
                        rh.update(x.to_le_bytes());
                    }
                    rusqlite::types::ValueRef::Real(x) => {
                        rh.update(b"R");
                        rh.update(x.to_bits().to_le_bytes());
                    }
                    rusqlite::types::ValueRef::Text(x) | rusqlite::types::ValueRef::Blob(x) => {
                        rh.update(b"T");
                        rh.update((x.len() as u64).to_le_bytes());
                        rh.update(x);
                    }
                }
            }
            row_hashes.push(rh.finalize().into());
        }
        row_hashes.sort_unstable();
        h.update((row_hashes.len() as u64).to_le_bytes());
        for rh in row_hashes {
            h.update(rh);
        }
    }
    Ok(hex::encode(h.finalize()))
}

/// Service-level envelope for one operation (q3).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sla {
    /// Wall-clock ceiling; SQLite work past it is interrupted.
    pub max_ms: u64,
    /// Ceiling on the result size as measured by the caller's `size` function.
    pub max_output_bytes: usize,
}

/// A store whose operations can be grouped into atomic transitions and SLA envelopes.
///
/// Implemented by [`SqliteNx`] and [`NexusStore`]; generic quality helpers (canary) use it.
pub trait AtomicStore {
    /// Runs `body` (any number of this store's own operations, on this thread) as ONE atomic
    /// unit: committed only if it succeeds and `verify` accepts; otherwise the database goes
    /// back to its pre-call state (also on panic). Other threads wait while it is open.
    fn transition<T>(
        &self,
        body: impl FnOnce() -> Result<T, StoreError>,
        verify: impl FnOnce(&T) -> bool,
    ) -> Result<TransitionOutcome<T>, StoreError>;

    /// Runs `op` under `sla`: SQLite work past the deadline is interrupted and the call fails;
    /// a finished result larger than `max_output_bytes` (per `size`) or late is refused.
    fn with_sla<T>(
        &self,
        sla: &Sla,
        op: impl FnOnce() -> Result<T, StoreError>,
        size: impl Fn(&T) -> usize,
    ) -> Result<T, StoreError>;

    /// Whole-database digest (see [`digest_conn`]).
    fn db_digest(&self) -> Result<String, StoreError>;
}

fn sla_run<T>(
    cell: &crate::conncell::ConnCell,
    sla: &Sla,
    op: impl FnOnce() -> Result<T, StoreError>,
    size: impl Fn(&T) -> usize,
) -> Result<T, StoreError> {
    if sla.max_ms == 0 || sla.max_ms > 3_600_000 {
        return Err(bad("SLA max_ms must be 1..=3600000"));
    }
    let limit = Duration::from_millis(sla.max_ms);
    cell.exclusive(|| {
        let start = Instant::now();
        let deadline = start + limit;
        cell.set_deadline(Some(deadline));
        // SECURITY: the composed progress handler interrupts runaway statements (recursive CTEs,
        // huge scans) once the deadline passes (CWE-400). Exclusive mode means it only applies
        // to this caller's statements; fail closed if it cannot be installed.
        let installed = crate::conncell::install_progress(&mut cell.lock(), Some(deadline), None);
        let r = match installed {
            Ok(()) => op(),
            Err(e) => Err(e.into()),
        };
        cell.set_deadline(None);
        let cleared = crate::conncell::install_progress(&mut cell.lock(), None, None);
        cleared?;
        let late = start.elapsed() > limit;
        match r {
            Err(_) if late => Err(bad(format!("SLA: deadline of {} ms exceeded", sla.max_ms))),
            Err(StoreError::Sqlite(e))
                if e.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) =>
            {
                Err(bad(format!("SLA: deadline of {} ms exceeded", sla.max_ms)))
            }
            Err(e) => Err(e),
            Ok(_) if late => Err(bad(format!("SLA: deadline of {} ms exceeded", sla.max_ms))),
            Ok(v) if size(&v) > sla.max_output_bytes => Err(bad(format!(
                "SLA: result exceeds {} bytes",
                sla.max_output_bytes
            ))),
            Ok(v) => Ok(v),
        }
    })?
}

macro_rules! atomic_store {
    ($ty:ty) => {
        impl AtomicStore for $ty {
            fn transition<T>(
                &self,
                body: impl FnOnce() -> Result<T, StoreError>,
                verify: impl FnOnce(&T) -> bool,
            ) -> Result<TransitionOutcome<T>, StoreError> {
                self.conn.transition(body, verify)
            }
            fn with_sla<T>(
                &self,
                sla: &Sla,
                op: impl FnOnce() -> Result<T, StoreError>,
                size: impl Fn(&T) -> usize,
            ) -> Result<T, StoreError> {
                sla_run(&self.conn, sla, op, size)
            }
            fn db_digest(&self) -> Result<String, StoreError> {
                digest_conn(&self.conn.lock())
            }
        }
    };
}
atomic_store!(SqliteNx);
atomic_store!(NexusStore);

// ----------------------------------------------------------------------------------------------
// q0: zero-copy binary result frames
// ----------------------------------------------------------------------------------------------

/// Frame magic (8 bytes).
pub const FRAME_MAGIC: &[u8; 8] = b"NXFRAME1";
/// Alignment of the header, column descriptors and every section start.
pub const FRAME_ALIGN: usize = 64;
/// Largest frame accepted or produced (CWE-400).
pub const MAX_FRAME_BYTES: usize = 256 << 20;
/// Most columns per frame.
pub const MAX_FRAME_COLS: usize = 1024;
/// Longest column name (fits one 64-byte descriptor with its length byte).
pub const MAX_COL_NAME: usize = 63;
const CELL_BYTES: usize = 16;

/// One cell; text and blob borrow from the frame buffer (no copy).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cell<'a> {
    Null,
    Int(i64),
    Real(f64),
    Text(&'a str),
    Blob(&'a [u8]),
}

fn align_up(n: usize) -> Option<usize> {
    n.checked_add(FRAME_ALIGN - 1)
        .map(|x| x / FRAME_ALIGN * FRAME_ALIGN)
}

/// Encodes a result table as a frame.
///
/// Layout (little endian):
/// - header, 64 bytes: magic(8) topic u16 flags u16 n_cols u32 n_rows u64 cells_off u64
///   heap_off u64 heap_len u64 total_len u64, 8 reserved zero bytes
/// - n_cols column descriptors of 64 bytes each: name_len u8, name bytes, zero padding
/// - cell table at a 64-aligned offset: n_rows * n_cols cells of 16 bytes:
///   tag u8 (0 null, 1 int, 2 real, 3 text, 4 blob), 7 zero bytes, then i64 / f64 bits /
///   (heap offset u32, length u32)
/// - heap at a 64-aligned offset: text and blob bytes
///
/// # Errors
/// `Validation` for too many columns, a long column name, ragged rows or an oversized frame.
pub fn encode_frame(
    topic: u16,
    columns: &[&str],
    rows: &[Vec<Cell<'_>>],
) -> Result<Vec<u8>, StoreError> {
    if columns.is_empty() || columns.len() > MAX_FRAME_COLS {
        return Err(bad("frame needs 1..=1024 columns"));
    }
    if columns
        .iter()
        .any(|c| c.is_empty() || c.len() > MAX_COL_NAME)
    {
        return Err(bad("column names must be 1..=63 bytes"));
    }
    if rows.iter().any(|r| r.len() != columns.len()) {
        return Err(bad("every row must have one cell per column"));
    }
    let n_cols = columns.len();
    let cells_off = FRAME_ALIGN + n_cols * FRAME_ALIGN;
    let cell_bytes = rows
        .len()
        .checked_mul(n_cols)
        .and_then(|x| x.checked_mul(CELL_BYTES))
        .ok_or_else(|| bad("frame too large"))?;
    let heap_off = align_up(cells_off + cell_bytes).ok_or_else(|| bad("frame too large"))?;
    let heap_len: usize = rows
        .iter()
        .flatten()
        .map(|c| match c {
            Cell::Text(s) => s.len(),
            Cell::Blob(b) => b.len(),
            _ => 0,
        })
        .sum();
    let total = align_up(heap_off + heap_len).ok_or_else(|| bad("frame too large"))?;
    if total > MAX_FRAME_BYTES || heap_len > u32::MAX as usize {
        return Err(bad("frame exceeds 256 MiB"));
    }
    let mut out = vec![0u8; total];
    out[0..8].copy_from_slice(FRAME_MAGIC);
    out[8..10].copy_from_slice(&topic.to_le_bytes());
    out[12..16].copy_from_slice(&(n_cols as u32).to_le_bytes());
    out[16..24].copy_from_slice(&(rows.len() as u64).to_le_bytes());
    out[24..32].copy_from_slice(&(cells_off as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(heap_off as u64).to_le_bytes());
    out[40..48].copy_from_slice(&(heap_len as u64).to_le_bytes());
    out[48..56].copy_from_slice(&(total as u64).to_le_bytes());
    for (i, c) in columns.iter().enumerate() {
        let d = FRAME_ALIGN + i * FRAME_ALIGN;
        out[d] = c.len() as u8;
        out[d + 1..d + 1 + c.len()].copy_from_slice(c.as_bytes());
    }
    let mut heap_pos = 0usize;
    for (ri, row) in rows.iter().enumerate() {
        for (ci, cell) in row.iter().enumerate() {
            let p = cells_off + (ri * n_cols + ci) * CELL_BYTES;
            let (tag, payload): (u8, [u8; 8]) = match cell {
                Cell::Null => (0, [0; 8]),
                Cell::Int(x) => (1, x.to_le_bytes()),
                Cell::Real(x) => (2, x.to_bits().to_le_bytes()),
                Cell::Text(s) => (3, heap_ref(heap_pos, s.len())),
                Cell::Blob(b) => (4, heap_ref(heap_pos, b.len())),
            };
            if let Cell::Text(s) = cell {
                out[heap_off + heap_pos..heap_off + heap_pos + s.len()]
                    .copy_from_slice(s.as_bytes());
                heap_pos += s.len();
            } else if let Cell::Blob(b) = cell {
                out[heap_off + heap_pos..heap_off + heap_pos + b.len()].copy_from_slice(b);
                heap_pos += b.len();
            }
            out[p] = tag;
            out[p + 8..p + 16].copy_from_slice(&payload);
        }
    }
    Ok(out)
}

fn heap_ref(off: usize, len: usize) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&(off as u32).to_le_bytes());
    b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    b
}

fn rd_u64(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}
fn rd_u32(b: &[u8], at: usize) -> u32 {
    let mut x = [0u8; 4];
    x.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(x)
}

/// A validated, borrowed view of a frame. Cells are read in place.
#[derive(Debug, Clone, Copy)]
pub struct FrameView<'a> {
    buf: &'a [u8],
    topic: u16,
    n_cols: usize,
    n_rows: usize,
    cells_off: usize,
    heap_off: usize,
}

impl<'a> FrameView<'a> {
    /// Validates every header field, descriptor and cell, then returns a view.
    ///
    /// # Errors
    /// `Validation` for any malformed, truncated or oversized frame.
    ///
    /// # Security
    /// All offsets use checked arithmetic and are compared with the buffer length; every text
    /// cell is UTF-8 checked here so `cell()` cannot fail later (CWE-125, CWE-190, CWE-20).
    pub fn parse(buf: &'a [u8]) -> Result<Self, StoreError> {
        if buf.len() < FRAME_ALIGN || buf.len() > MAX_FRAME_BYTES || &buf[0..8] != FRAME_MAGIC {
            return Err(bad("not a frame"));
        }
        let topic = u16::from_le_bytes([buf[8], buf[9]]);
        let n_cols = rd_u32(buf, 12) as usize;
        let n_rows = usize::try_from(rd_u64(buf, 16)).map_err(|_| bad("bad row count"))?;
        let cells_off = usize::try_from(rd_u64(buf, 24)).map_err(|_| bad("bad offset"))?;
        let heap_off = usize::try_from(rd_u64(buf, 32)).map_err(|_| bad("bad offset"))?;
        let heap_len = usize::try_from(rd_u64(buf, 40)).map_err(|_| bad("bad length"))?;
        let total = usize::try_from(rd_u64(buf, 48)).map_err(|_| bad("bad length"))?;
        if total != buf.len()
            || n_cols == 0
            || n_cols > MAX_FRAME_COLS
            || buf[56..64].iter().any(|b| *b != 0)
        {
            return Err(bad("frame header inconsistent"));
        }
        if cells_off != FRAME_ALIGN + n_cols * FRAME_ALIGN
            || cells_off % FRAME_ALIGN != 0
            || heap_off % FRAME_ALIGN != 0
        {
            return Err(bad("frame sections misaligned"));
        }
        let cells_end = n_rows
            .checked_mul(n_cols)
            .and_then(|x| x.checked_mul(CELL_BYTES))
            .and_then(|x| x.checked_add(cells_off))
            .ok_or_else(|| bad("frame too large"))?;
        let heap_end = heap_off
            .checked_add(heap_len)
            .ok_or_else(|| bad("frame too large"))?;
        if cells_end > heap_off || heap_end > total {
            return Err(bad("frame sections overlap or overflow"));
        }
        for i in 0..n_cols {
            let d = FRAME_ALIGN + i * FRAME_ALIGN;
            let l = buf[d] as usize;
            if l == 0 || l > MAX_COL_NAME || std::str::from_utf8(&buf[d + 1..d + 1 + l]).is_err() {
                return Err(bad("bad column descriptor"));
            }
        }
        let v = Self {
            buf,
            topic,
            n_cols,
            n_rows,
            cells_off,
            heap_off,
        };
        for i in 0..n_rows * n_cols {
            let p = cells_off + i * CELL_BYTES;
            if buf[p + 1..p + 8].iter().any(|b| *b != 0) {
                return Err(bad("bad cell padding"));
            }
            match buf[p] {
                0..=2 => {}
                3 | 4 => {
                    let (o, l) = (rd_u32(buf, p + 8) as usize, rd_u32(buf, p + 12) as usize);
                    let end = o.checked_add(l).ok_or_else(|| bad("bad cell"))?;
                    if end > heap_len {
                        return Err(bad("cell points outside the heap"));
                    }
                    if buf[p] == 3
                        && std::str::from_utf8(&buf[heap_off + o..heap_off + end]).is_err()
                    {
                        return Err(bad("text cell is not UTF-8"));
                    }
                }
                _ => return Err(bad("unknown cell tag")),
            }
        }
        Ok(v)
    }

    pub fn topic(&self) -> u16 {
        self.topic
    }
    pub fn n_rows(&self) -> usize {
        self.n_rows
    }
    pub fn n_cols(&self) -> usize {
        self.n_cols
    }
    /// Column name `i` (panics if out of range, like slice indexing).
    pub fn column(&self, i: usize) -> &'a str {
        assert!(i < self.n_cols);
        let d = FRAME_ALIGN + i * FRAME_ALIGN;
        let l = self.buf[d] as usize;
        // Validated in parse().
        std::str::from_utf8(&self.buf[d + 1..d + 1 + l]).unwrap_or("")
    }
    /// Cell at (row, col), borrowed from the frame (panics if out of range).
    pub fn cell(&self, row: usize, col: usize) -> Cell<'a> {
        assert!(row < self.n_rows && col < self.n_cols);
        let p = self.cells_off + (row * self.n_cols + col) * CELL_BYTES;
        let b = self.buf;
        let mut x = [0u8; 8];
        x.copy_from_slice(&b[p + 8..p + 16]);
        match b[p] {
            1 => Cell::Int(i64::from_le_bytes(x)),
            2 => Cell::Real(f64::from_bits(u64::from_le_bytes(x))),
            3 | 4 => {
                let (o, l) = (rd_u32(b, p + 8) as usize, rd_u32(b, p + 12) as usize);
                let s = &b[self.heap_off + o..self.heap_off + o + l];
                if b[p] == 3 {
                    Cell::Text(std::str::from_utf8(s).unwrap_or(""))
                } else {
                    Cell::Blob(s)
                }
            }
            _ => Cell::Null,
        }
    }
}

// ----------------------------------------------------------------------------------------------
// Key files (shared by q2 and q6)
// ----------------------------------------------------------------------------------------------

/// Reads a secret file of exactly `len` bytes, or creates it new with fresh CSPRNG bytes
/// (mode 0600 on Unix).
///
/// # Security
/// create_new (no clobbering, no symlink following into an existing file), 0600 (CWE-276),
/// exact-size check on read (CWE-20). Contents never logged.
fn load_or_create_secret(
    path: &Path,
    make: impl FnOnce() -> Result<Vec<u8>, StoreError>,
    valid: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>, StoreError> {
    if path.exists() {
        let b = std::fs::read(path).map_err(|_| bad("key file unreadable"))?;
        if !valid(&b) {
            return Err(bad("key file has the wrong size or format"));
        }
        return Ok(b);
    }
    let b = make()?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts
        .open(path)
        .map_err(|_| bad("key file cannot be created"))?;
    f.write_all(&b)
        .map_err(|_| bad("key file cannot be written"))?;
    f.sync_all().map_err(|_| bad("key file cannot be synced"))?;
    Ok(b)
}

// ----------------------------------------------------------------------------------------------
// q2: SHA-256 / Ed25519 provenance receipts
// ----------------------------------------------------------------------------------------------

/// Ed25519 signer for provenance receipts.
pub struct ProvenanceSigner {
    kp: Ed25519KeyPair,
}

impl std::fmt::Debug for ProvenanceSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ProvenanceSigner(public={})",
            hex::encode(self.kp.public_key().as_ref())
        )
    }
}

/// A signed lineage receipt binding inputs, slice ids and the output of one topic operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceReceipt {
    pub topic: String,
    pub tenant: String,
    pub input_sha256: String,
    pub slice_ids: Vec<String>,
    pub output_sha256: String,
    /// SHA-256 over the length-prefixed fields above (domain label `nexus-db-provenance-v1`).
    pub lineage_digest: String,
    pub public_key: String,
    pub signature: String,
}

fn lineage_digest(
    topic: &str,
    tenant: &str,
    input_sha: &str,
    slices: &[String],
    output_sha: &str,
) -> String {
    let mut h = Sha256::new();
    let mut put = |b: &[u8]| {
        h.update((b.len() as u64).to_le_bytes());
        h.update(b);
    };
    put(b"nexus-db-provenance-v1");
    put(topic.as_bytes());
    put(tenant.as_bytes());
    put(input_sha.as_bytes());
    put(&(slices.len() as u64).to_le_bytes());
    for s in slices {
        put(s.as_bytes());
    }
    put(output_sha.as_bytes());
    hex::encode(h.finalize())
}

/// Most slice ids per receipt (CWE-400).
pub const MAX_SLICE_IDS: usize = 4096;

impl ProvenanceSigner {
    /// New random key (OS CSPRNG). Returns the signer and its PKCS#8 bytes for safe storage.
    pub fn generate() -> Result<(Self, Vec<u8>), StoreError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| bad("key generation failed"))?;
        let kp =
            Ed25519KeyPair::from_pkcs8(doc.as_ref()).map_err(|_| bad("key generation failed"))?;
        Ok((Self { kp }, doc.as_ref().to_vec()))
    }

    /// Loads the PKCS#8 key at `path`, or creates one (0600).
    pub fn load_or_create(path: &Path) -> Result<Self, StoreError> {
        let b = load_or_create_secret(
            path,
            || Ok(Self::generate()?.1),
            |b| Ed25519KeyPair::from_pkcs8(b).is_ok(),
        )?;
        let kp = Ed25519KeyPair::from_pkcs8(&b).map_err(|_| bad("bad key file"))?;
        Ok(Self { kp })
    }

    /// Public key bytes (32).
    pub fn public_key(&self) -> Vec<u8> {
        self.kp.public_key().as_ref().to_vec()
    }

    /// Signs the lineage of one operation: `input` (canonical request bytes), the ids of the
    /// rows / documents / symbols it touched, and `output` (canonical result bytes).
    pub fn sign(
        &self,
        topic: &str,
        tenant: &str,
        input: &[u8],
        slice_ids: &[String],
        output: &[u8],
    ) -> Result<ProvenanceReceipt, StoreError> {
        validate_tenant(tenant)?;
        if topic.is_empty()
            || topic.len() > 64
            || slice_ids.len() > MAX_SLICE_IDS
            || slice_ids.iter().any(|s| s.len() > 512)
        {
            return Err(bad("receipt fields out of range"));
        }
        let input_sha256 = hex::encode(Sha256::digest(input));
        let output_sha256 = hex::encode(Sha256::digest(output));
        let lineage_digest =
            lineage_digest(topic, tenant, &input_sha256, slice_ids, &output_sha256);
        let sig = self.kp.sign(lineage_digest.as_bytes());
        Ok(ProvenanceReceipt {
            topic: topic.into(),
            tenant: tenant.into(),
            input_sha256,
            slice_ids: slice_ids.to_vec(),
            output_sha256,
            lineage_digest,
            public_key: hex::encode(self.public_key()),
            signature: hex::encode(sig.as_ref()),
        })
    }
}

/// Verifies a receipt against the bytes it claims and a TRUSTED public key (pinned by the
/// caller; the key inside the receipt is only compared, never trusted).
///
/// # Errors
/// `Validation` naming the first mismatch: key, input, output, digest or signature.
pub fn verify_receipt(
    r: &ProvenanceReceipt,
    input: &[u8],
    output: &[u8],
    trusted_public_key: &[u8],
) -> Result<(), StoreError> {
    if r.public_key != hex::encode(trusted_public_key) {
        return Err(bad("receipt was not signed by the trusted key"));
    }
    if r.input_sha256 != hex::encode(Sha256::digest(input)) {
        return Err(bad("receipt input does not match"));
    }
    if r.output_sha256 != hex::encode(Sha256::digest(output)) {
        return Err(bad("receipt output does not match"));
    }
    if r.lineage_digest
        != lineage_digest(
            &r.topic,
            &r.tenant,
            &r.input_sha256,
            &r.slice_ids,
            &r.output_sha256,
        )
    {
        return Err(bad("receipt lineage digest does not match its fields"));
    }
    let sig = hex::decode(&r.signature).map_err(|_| bad("bad signature encoding"))?;
    UnparsedPublicKey::new(&ED25519, trusted_public_key)
        .verify(r.lineage_digest.as_bytes(), &sig)
        .map_err(|_| bad("receipt signature does not verify"))
}

impl SqliteNx {
    /// Stores a receipt under its tenant (idempotent on the lineage digest).
    pub fn record_provenance(&self, r: &ProvenanceReceipt) -> Result<(), StoreError> {
        validate_tenant(&r.tenant)?;
        let conn = self.lock();
        // SECURITY: parameterized (CWE-89).
        conn.execute(
            "INSERT OR IGNORE INTO nx_provenance (tenant, lineage_digest, topic, receipt) VALUES (?1, ?2, ?3, ?4)",
            params![r.tenant, r.lineage_digest, r.topic, serde_json::to_string(r)?],
        )?;
        Ok(())
    }

    /// Reads a receipt of `tenant` by lineage digest (another tenant's receipt is not found).
    pub fn provenance(
        &self,
        tenant: &str,
        lineage_digest: &str,
    ) -> Result<Option<ProvenanceReceipt>, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        let s: Option<String> = conn
            .query_row(
                "SELECT receipt FROM nx_provenance WHERE tenant = ?1 AND lineage_digest = ?2",
                params![tenant, lineage_digest],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match s {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }
}

// ----------------------------------------------------------------------------------------------
// q6: tenant scopes (mirror of nexus-runtime tenancy.rs, ring-based)
// ----------------------------------------------------------------------------------------------

/// Largest sealed value (CWE-400).
pub const MAX_SEALED_VALUE: usize = 16 * 1024 * 1024;

/// 32-byte machine root key. Debug is redacted.
pub struct RootKey([u8; 32]);

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey(<redacted>)")
    }
}

impl RootKey {
    /// Loads the key file at `path` (exactly 32 bytes) or creates it (0600, CSPRNG).
    ///
    /// The "hardware key" part (sealing this file's key in a TPM / OS key store) is a PC-pass
    /// item (FM-PC-6); until then the root key is a protected file.
    pub fn load_or_create(path: &Path) -> Result<Self, StoreError> {
        let b = load_or_create_secret(
            path,
            || {
                let mut k = vec![0u8; 32];
                SystemRandom::new()
                    .fill(&mut k)
                    .map_err(|_| bad("OS random source unavailable"))?;
                Ok(k)
            },
            |b| b.len() == 32,
        )?;
        let mut k = [0u8; 32];
        k.copy_from_slice(&b);
        Ok(Self(k))
    }
}

/// A `(tenant, workspace)` pair, each `[a-z0-9_-]{1,64}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TenantScope {
    tenant: String,
    workspace: String,
}

fn scope_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl TenantScope {
    pub fn new(tenant: &str, workspace: &str) -> Result<Self, StoreError> {
        // SECURITY: strict allow-list, lower case only, so two spellings never alias (CWE-20).
        if !scope_id_ok(tenant) || !scope_id_ok(workspace) {
            return Err(bad("tenant and workspace must match [a-z0-9_-]{1,64}"));
        }
        Ok(Self {
            tenant: tenant.into(),
            workspace: workspace.into(),
        })
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn workspace(&self) -> &str {
        &self.workspace
    }
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for p in [&self.tenant, &self.workspace] {
            v.extend_from_slice(&(p.len() as u32).to_be_bytes());
            v.extend_from_slice(p.as_bytes());
        }
        v
    }
}

fn hmac_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&k);
    for p in parts {
        ctx.update(&(p.len() as u32).to_be_bytes());
        ctx.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// Per-scope keys. Debug is redacted.
#[derive(Clone)]
pub struct ScopeKeys {
    scope: TenantScope,
    name_key: [u8; 32],
    seal_key: [u8; 32],
}

impl std::fmt::Debug for ScopeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ScopeKeys({:?}, <redacted>)", self.scope)
    }
}

impl ScopeKeys {
    /// HMAC-SHA256 derivation with distinct labels for naming and sealing (NIST SC-12); same
    /// labels as nexus-runtime tenancy.rs, so both crates derive identical names for a scope.
    pub fn derive(root: &RootKey, scope: &TenantScope) -> Self {
        let enc = scope.encode();
        Self {
            scope: scope.clone(),
            name_key: hmac_parts(&root.0, &[b"nexus-tenant-v1/name", &enc]),
            seal_key: hmac_parts(&root.0, &[b"nexus-tenant-v1/seal", &enc]),
        }
    }
    pub fn scope(&self) -> &TenantScope {
        &self.scope
    }
    /// Namespaced key `t:` + 64 hex (cache keys, cursor names, fast-weight blobs).
    pub fn namespaced(&self, key: &str) -> Result<String, StoreError> {
        if key.len() > 4096 {
            return Err(bad("key too long"));
        }
        Ok(format!(
            "t:{}",
            hex::encode(hmac_parts(&self.name_key, &[key.as_bytes()]))
        ))
    }
    /// The SQLite-NX `tenant` column value for this scope: `s` + 40 hex (passes
    /// `validate_tenant`). Different scopes never share rows; the plain tenant name never
    /// appears in the database.
    pub fn db_tenant(&self) -> String {
        format!(
            "s{}",
            &hex::encode(hmac_parts(&self.name_key, &[b"sqlite-nx/db-tenant"]))[..40]
        )
    }
    /// 64-hex object id of `id` inside this scope (content-addressed artifact ids, cache keys):
    /// the same content stored by two scopes gets two unrelated ids.
    pub fn scoped_id(&self, id: &str) -> String {
        hex::encode(hmac_parts(
            &self.name_key,
            &[b"sqlite-nx/object", id.as_bytes()],
        ))
    }
    /// AES-256-GCM seal: nonce(12) || ciphertext+tag; the scope is associated data.
    pub fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, StoreError> {
        if plain.len() > MAX_SEALED_VALUE {
            return Err(bad("value too large"));
        }
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.seal_key).map_err(|_| bad("bad key"))?,
        );
        let mut nonce = [0u8; NONCE_LEN];
        // SECURITY: fresh random nonce per seal (CWE-323).
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| bad("OS random source unavailable"))?;
        let mut buf = plain.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.scope.encode()),
            &mut buf,
        )
        .map_err(|_| bad("seal failed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(out)
    }
    /// Opens a blob sealed for THIS scope; another scope or a changed byte fails.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
        if sealed.len() < NONCE_LEN + 16 || sealed.len() > MAX_SEALED_VALUE + NONCE_LEN + 16 {
            return Err(bad("sealed value has a bad size"));
        }
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.seal_key).map_err(|_| bad("bad key"))?,
        );
        let nonce =
            Nonce::try_assume_unique_for_key(&sealed[..NONCE_LEN]).map_err(|_| bad("bad nonce"))?;
        let mut buf = sealed[NONCE_LEN..].to_vec();
        let plain = key
            .open_in_place(nonce, Aad::from(self.scope.encode()), &mut buf)
            .map_err(|_| bad("sealed value does not belong to this tenant scope or was changed"))?;
        Ok(plain.to_vec())
    }
}

// ----------------------------------------------------------------------------------------------
// q7: canary probes with automatic revert
// ----------------------------------------------------------------------------------------------

type ProbeFn<'a, D> = Box<dyn Fn(&D) -> Result<Vec<u8>, StoreError> + 'a>;

/// Held-out canary probes over a store `D`; each remembers the digest of its baseline output.
pub struct CanarySuite<'a, D> {
    probes: Vec<(String, ProbeFn<'a, D>, [u8; 32])>,
}

impl<D> std::fmt::Debug for CanarySuite<'_, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.probes.iter().map(|p| &p.0))
            .finish()
    }
}

/// Outcome of a canary-guarded change.
#[derive(Debug, Clone, PartialEq)]
pub enum CanaryOutcome<T> {
    /// Every probe still matched its baseline: the change is committed.
    Accepted(T),
    /// Probes regressed (or the change failed): the change was rolled back. `healed` says the
    /// probes match their baselines again after the revert.
    Reverted {
        failed: Vec<String>,
        healed: bool,
        rollback: Duration,
        error: Option<String>,
    },
}

/// Most probes per suite (CWE-400).
pub const MAX_PROBES: usize = 256;

impl<'a, D: AtomicStore> CanarySuite<'a, D> {
    pub fn new() -> Self {
        Self { probes: Vec::new() }
    }

    /// Adds a probe and records its baseline output digest on `db` now.
    pub fn add(
        &mut self,
        db: &D,
        name: &str,
        run: impl Fn(&D) -> Result<Vec<u8>, StoreError> + 'a,
    ) -> Result<(), StoreError> {
        if self.probes.len() >= MAX_PROBES || name.is_empty() || name.len() > 128 {
            return Err(bad("probe limit or name length exceeded"));
        }
        let base: [u8; 32] = Sha256::digest(run(db)?).into();
        self.probes.push((name.into(), Box::new(run), base));
        Ok(())
    }

    /// Names of probes whose output no longer matches (an erroring probe counts as failed).
    pub fn check(&self, db: &D) -> Vec<String> {
        self.probes
            .iter()
            .filter(|(_, f, base)| {
                f(db)
                    .map(|o| <[u8; 32]>::from(Sha256::digest(o)) != *base)
                    .unwrap_or(true)
            })
            .map(|(n, _, _)| n.clone())
            .collect()
    }

    /// Applies `change` inside a transition, re-runs every probe inside it, and commits only if
    /// all match; otherwise rolls back and re-checks (self-healing fallback).
    pub fn guarded<T>(
        &self,
        db: &D,
        change: impl FnOnce(&D) -> Result<T, StoreError>,
    ) -> Result<CanaryOutcome<T>, StoreError> {
        let failed = std::cell::RefCell::new(Vec::new());
        let out = db.transition(
            || {
                let v = change(db)?;
                *failed.borrow_mut() = self.check(db);
                Ok(v)
            },
            |_| failed.borrow().is_empty(),
        )?;
        Ok(match out {
            TransitionOutcome::Committed(v) => CanaryOutcome::Accepted(v),
            TransitionOutcome::RolledBack { rollback, error } => {
                let healed = self.check(db).is_empty();
                CanaryOutcome::Reverted {
                    failed: failed.into_inner(),
                    healed,
                    rollback,
                    error,
                }
            }
        })
    }
}

impl<D: AtomicStore> Default for CanarySuite<'_, D> {
    fn default() -> Self {
        Self::new()
    }
}

// ----------------------------------------------------------------------------------------------
// q8: power budget (mirror of nexus-runtime power_budget.rs: same readings, same policy)
// ----------------------------------------------------------------------------------------------

const MAX_FILE: u64 = 4096;
const MAX_ZONES: usize = 64;
const MAX_SUPPLIES: usize = 16;
/// Thermal limit used when a zone reports no usable trip point.
pub const DEFAULT_LIMIT_C: f32 = 90.0;

/// Live headroom snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Headroom {
    pub measured: bool,
    pub ram_available_mb: Option<u64>,
    pub ram_total_mb: Option<u64>,
    pub hottest_c: Option<f32>,
    pub limit_c: Option<f32>,
    pub on_battery: Option<bool>,
    pub battery_pct: Option<u8>,
}

/// What to run under the current headroom.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerScale {
    /// 0.25 ..= 1.0.
    pub width_factor: f32,
    /// 1 ..= cores.
    pub max_concurrency: usize,
    pub reasons: Vec<String>,
}

impl PowerScale {
    /// Scales a requested amount down by the width factor, at least 1.
    pub fn allowed(&self, requested: usize) -> usize {
        if requested == 0 {
            return 0;
        }
        ((requested as f64 * self.width_factor as f64).floor() as usize).clamp(1, requested)
    }
}

fn read_capped(p: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(p).ok()?;
    let mut s = String::new();
    // SECURITY: bounded read (CWE-400).
    f.take(MAX_FILE).read_to_string(&mut s).ok()?;
    Some(s)
}

fn meminfo_kb(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.starts_with(key) && l[key.len()..].starts_with(':'))
        .and_then(|l| {
            l[key.len() + 1..]
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .ok()
        })
}

fn milli_c(s: &str) -> Option<f32> {
    let v: i64 = s.trim().parse().ok()?;
    let c = v as f32 / 1000.0;
    // SECURITY: ignore absurd readings (CWE-20).
    (-40.0..=150.0).contains(&c).then_some(c)
}

/// Reads headroom from the live OS (Linux); elsewhere an unmeasured snapshot.
pub fn read_headroom() -> Headroom {
    if cfg!(target_os = "linux") {
        read_headroom_from(Path::new("/"))
    } else {
        Headroom {
            measured: false,
            ram_available_mb: None,
            ram_total_mb: None,
            hottest_c: None,
            limit_c: None,
            on_battery: None,
            battery_pct: None,
        }
    }
}

/// Reads headroom from `root` laid out like `/` (tests use fake trees).
pub fn read_headroom_from(root: &Path) -> Headroom {
    let mem = read_capped(&root.join("proc/meminfo"));
    let avail = mem
        .as_deref()
        .and_then(|m| meminfo_kb(m, "MemAvailable"))
        .map(|k| k / 1024);
    let total = mem
        .as_deref()
        .and_then(|m| meminfo_kb(m, "MemTotal"))
        .map(|k| k / 1024);
    let mut hottest: Option<(f32, f32)> = None;
    if let Ok(rd) = std::fs::read_dir(root.join("sys/class/thermal")) {
        let mut zones: Vec<_> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("thermal_zone"))
            .collect();
        zones.sort_by_key(|e| e.file_name());
        for z in zones.into_iter().take(MAX_ZONES) {
            let p = z.path();
            let Some(t) = read_capped(&p.join("temp")).and_then(|s| milli_c(&s)) else {
                continue;
            };
            let mut limit: Option<f32> = None;
            let mut critical: Option<f32> = None;
            for i in 0..16 {
                let Some(kind) = read_capped(&p.join(format!("trip_point_{i}_type"))) else {
                    break;
                };
                let Some(tc) =
                    read_capped(&p.join(format!("trip_point_{i}_temp"))).and_then(|s| milli_c(&s))
                else {
                    continue;
                };
                match kind.trim() {
                    "passive" | "hot" => limit = Some(limit.map_or(tc, |l: f32| l.min(tc))),
                    "critical" => critical = Some(tc),
                    _ => {}
                }
            }
            let lim = limit
                .or(critical.map(|c| c - 15.0))
                .unwrap_or(DEFAULT_LIMIT_C);
            if hottest.is_none_or(|(ht, hl)| t - lim > ht - hl) {
                hottest = Some((t, lim));
            }
        }
    }
    let mut on_battery = None;
    let mut pct = None;
    if let Ok(rd) = std::fs::read_dir(root.join("sys/class/power_supply")) {
        let mut sups: Vec<_> = rd.flatten().collect();
        sups.sort_by_key(|e| e.file_name());
        for s in sups.into_iter().take(MAX_SUPPLIES) {
            let p = s.path();
            if read_capped(&p.join("type")).as_deref().map(str::trim) != Some("Battery") {
                continue;
            }
            let status = read_capped(&p.join("status")).unwrap_or_default();
            on_battery = Some(status.trim() == "Discharging");
            pct = read_capped(&p.join("capacity"))
                .and_then(|c| c.trim().parse::<u8>().ok())
                .filter(|c| *c <= 100);
            break;
        }
    }
    Headroom {
        measured: avail.is_some() && total.is_some(),
        ram_available_mb: avail,
        ram_total_mb: total,
        hottest_c: hottest.map(|h| h.0),
        limit_c: hottest.map(|h| h.1),
        on_battery,
        battery_pct: pct,
    }
}

/// Turns headroom into a width factor and concurrency cap (policy in nexus-runtime
/// power_budget.rs header: RAM < 10/20/35 % free -> 0.25/0.5/0.75; at/within 5 C of the thermal
/// limit -> 0.25/0.5; discharging at <= 10/20 % -> 0.25/0.5; factor = min).
pub fn scale(h: &Headroom, cores: usize) -> PowerScale {
    let cores = cores.max(1);
    let mut f = 1.0f32;
    let mut reasons = Vec::new();
    if let (Some(a), Some(t)) = (h.ram_available_mb, h.ram_total_mb) {
        if t > 0 {
            let frac = a as f32 / t as f32;
            let r = if frac < 0.10 {
                0.25
            } else if frac < 0.20 {
                0.5
            } else if frac < 0.35 {
                0.75
            } else {
                1.0
            };
            if r < 1.0 {
                reasons.push(format!("RAM: {:.0}% free -> x{r}", frac * 100.0));
            }
            f = f.min(r);
        }
    }
    if let (Some(c), Some(l)) = (h.hottest_c, h.limit_c) {
        let r = if c >= l {
            0.25
        } else if c >= l - 5.0 {
            0.5
        } else {
            1.0
        };
        if r < 1.0 {
            reasons.push(format!("thermal: {c:.0} C vs limit {l:.0} C -> x{r}"));
        }
        f = f.min(r);
    }
    if h.on_battery == Some(true) {
        if let Some(p) = h.battery_pct {
            let r = if p <= 10 {
                0.25
            } else if p <= 20 {
                0.5
            } else {
                1.0
            };
            if r < 1.0 {
                reasons.push(format!("battery: {p}% discharging -> x{r}"));
            }
            f = f.min(r);
        }
    }
    let conc = ((cores as f32 * f).floor() as usize).clamp(1, cores);
    PowerScale {
        width_factor: f,
        max_concurrency: conc,
        reasons,
    }
}

/// Live scale for this machine.
pub fn current_scale() -> PowerScale {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    scale(&read_headroom(), cores)
}

/// Runs `f` over `items` with at most `scale.max_concurrency` threads at once and returns the
/// results in input order plus the peak number of workers that actually ran concurrently.
pub fn run_scaled<T: Send, R: Send>(
    scale: &PowerScale,
    items: Vec<T>,
    f: impl Fn(T) -> R + Sync,
) -> (Vec<R>, usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let workers = scale.max_concurrency.max(1).min(items.len().max(1));
    let (active, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let queue = std::sync::Mutex::new(items.into_iter().enumerate().collect::<Vec<_>>());
    let results = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let Some((i, it)) = queue.lock().unwrap_or_else(|e| e.into_inner()).pop() else {
                    break;
                };
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                let r = f(it);
                active.fetch_sub(1, Ordering::SeqCst);
                results
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((i, r));
            });
        }
    });
    let mut v = results.into_inner().unwrap_or_else(|e| e.into_inner());
    v.sort_by_key(|(i, _)| *i);
    (v.into_iter().map(|(_, r)| r).collect(), peak.into_inner())
}

// ----------------------------------------------------------------------------------------------
// q9: divergence (mirror of nexus-runtime uncertainty.rs: same formulas)
// ----------------------------------------------------------------------------------------------

/// Most slices per call (CWE-400).
pub const MAX_SLICES: usize = 4096;
/// Most dimensions per vector (CWE-400).
pub const MAX_DIM: usize = 1 << 20;

/// One slice's answer: mean and its own (aleatoric) variance.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Estimate {
    pub mean: f64,
    pub var: f64,
}

/// Split uncertainty of a scalar answer.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Uncertainty {
    pub mean: f64,
    pub aleatoric: f64,
    pub epistemic: f64,
}

impl Uncertainty {
    pub fn total(&self) -> f64 {
        self.aleatoric + self.epistemic
    }
}

/// Law-of-total-variance split of k slice estimates.
pub fn decompose(slices: &[Estimate]) -> Result<Uncertainty, StoreError> {
    if slices.is_empty() || slices.len() > MAX_SLICES {
        return Err(bad("need 1..=4096 slice estimates"));
    }
    if slices
        .iter()
        .any(|e| !e.mean.is_finite() || !e.var.is_finite() || e.var < 0.0)
    {
        return Err(bad("estimate must be finite with var >= 0"));
    }
    let k = slices.len() as f64;
    let mean = slices.iter().map(|e| e.mean).sum::<f64>() / k;
    let aleatoric = slices.iter().map(|e| e.var).sum::<f64>() / k;
    let epistemic = (slices.iter().map(|e| (e.mean - mean).powi(2)).sum::<f64>() / k).max(0.0);
    Ok(Uncertainty {
        mean,
        aleatoric,
        epistemic,
    })
}

/// Mean over dimensions of the population variance across states (epistemic); per-state noise
/// variances averaged as aleatoric (0 if None).
pub fn vector_divergence(
    states: &[Vec<f32>],
    noise_var: Option<&[f64]>,
) -> Result<Uncertainty, StoreError> {
    if states.is_empty() || states.len() > MAX_SLICES {
        return Err(bad("need 1..=4096 states"));
    }
    let d = states[0].len();
    if d == 0 || d > MAX_DIM || states.iter().any(|s| s.len() != d) {
        return Err(bad("states must share one non-empty dimension"));
    }
    if states.iter().flatten().any(|x| !x.is_finite()) {
        return Err(bad("state values must be finite"));
    }
    if let Some(nv) = noise_var {
        if nv.len() != states.len() || nv.iter().any(|v| !v.is_finite() || *v < 0.0) {
            return Err(bad("noise_var must give one finite var >= 0 per state"));
        }
    }
    let k = states.len() as f64;
    let (mut epi, mut grand) = (0f64, 0f64);
    for j in 0..d {
        let m = states.iter().map(|s| s[j] as f64).sum::<f64>() / k;
        grand += m;
        epi += states
            .iter()
            .map(|s| (s[j] as f64 - m).powi(2))
            .sum::<f64>()
            / k;
    }
    let ale = noise_var
        .map(|nv| nv.iter().sum::<f64>() / k)
        .unwrap_or(0.0);
    Ok(Uncertainty {
        mean: grand / d as f64,
        aleatoric: ale,
        epistemic: (epi / d as f64).max(0.0),
    })
}

/// Carries `input` through y = gain * x + hop (independent terms).
pub fn propagate_affine(
    input: Uncertainty,
    gain: f64,
    hop: Uncertainty,
) -> Result<Uncertainty, StoreError> {
    if !gain.is_finite() {
        return Err(bad("gain must be finite"));
    }
    let g2 = gain * gain;
    Ok(Uncertainty {
        mean: gain * input.mean + hop.mean,
        aleatoric: g2 * input.aleatoric + hop.aleatoric,
        epistemic: g2 * input.epistemic + hop.epistemic,
    })
}

/// Carries uncertainty through (gain, hop) stages in order.
pub fn propagate_pipeline(
    input: Uncertainty,
    stages: &[(f64, Uncertainty)],
) -> Result<Uncertainty, StoreError> {
    if stages.len() > MAX_SLICES {
        return Err(bad("too many stages"));
    }
    stages
        .iter()
        .try_fold(input, |u, (g, h)| propagate_affine(u, *g, *h))
}

/// Fraction of outcomes inside mean +/- z * sqrt(total).
pub fn coverage(bounds: &[Uncertainty], outcomes: &[f64], z: f64) -> Result<f64, StoreError> {
    if bounds.is_empty()
        || bounds.len() != outcomes.len()
        || !z.is_finite()
        || z <= 0.0
        || outcomes.iter().any(|x| !x.is_finite())
    {
        return Err(bad("bounds and outcomes must pair up; z > 0"));
    }
    let inside = bounds
        .iter()
        .zip(outcomes)
        .filter(|(b, y)| (**y - b.mean).abs() <= z * b.total().sqrt())
        .count();
    Ok(inside as f64 / bounds.len() as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_rejects_garbage_without_panicking() {
        let f = encode_frame(1, &["a", "b"], &[vec![Cell::Int(1), Cell::Text("x")]]).unwrap();
        assert!(FrameView::parse(&f).is_ok());
        for cut in 0..f.len() {
            assert!(FrameView::parse(&f[..cut]).is_err());
        }
        for i in 0..f.len() {
            let mut g = f.clone();
            g[i] ^= 0xff;
            let _ = FrameView::parse(&g); // must not panic
        }
    }

    #[test]
    fn power_policy_matches_runtime_constants() {
        let h = Headroom {
            measured: true,
            ram_available_mb: Some(1),
            ram_total_mb: Some(100),
            hottest_c: None,
            limit_c: None,
            on_battery: None,
            battery_pct: None,
        };
        assert_eq!(scale(&h, 8).width_factor, 0.25);
    }
}
