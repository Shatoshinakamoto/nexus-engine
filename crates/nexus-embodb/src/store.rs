//! File: crates/nexus-embodb/src/store.rs
//!
//! Purpose: shared helpers for the embodied databases: the error type, opening a SQLite file
//! safely, the clock, SHA-256 hex and a CSPRNG token.
//!
//! Security controls: files are created owner-only (0600 on Unix, owner-only DACL on Windows) before SQLite opens
//! them (CWE-732);
//! symlinks and non-regular files are refused (CWE-59); `trusted_schema=OFF` stops a crafted file's
//! schema from calling functions; `secure_delete=ON` overwrites deleted rows; errors are fixed codes
//! with no paths or SQL text (CWE-209). A database of another kind is refused by its `meta.kind` row.
//!
//! Dependencies: rusqlite, sha2, hex, getrandom.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

/// A fixed error code. The text is safe to show to a user or a model (no paths, no SQL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbError(pub &'static str);

impl std::fmt::Display for EmbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for EmbError {}

/// Maps any SQLite error to the fixed code `store` (CWE-209: no SQL text leaves the crate).
pub fn sq(_: rusqlite::Error) -> EmbError {
    EmbError("store")
}

/// Opens or creates the database file `path` of kind `kind` and applies `schema` when it is new.
///
/// * `path` - file path chosen by the owner (CLI flag), not by a model.
/// * `kind` - the value stored in `meta.kind` (e.g. `nexus-embodb-atlas-v1`).
/// * `schema` - SQL run once for a new file (constant text from this crate).
///
/// Errors: `not_a_file` (symlink or not a regular file), `wrong_kind` (another database), `io`, `store`.
///
/// Security: 0600 creation (CWE-732), symlink refusal (CWE-59), `trusted_schema=OFF`.
pub fn open_db(path: &Path, kind: &str, schema: &str) -> Result<Connection, EmbError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => return Err(EmbError("not_a_file")),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // SECURITY: owner-only from the first byte (CWE-732, NIST AC-3).
                o.mode(0o600);
            }
            o.open(path).map_err(|_| EmbError("io"))?;
            // SECURITY: on Windows a new file inherits the folder's ACL (on a data drive often "Users: modify"),
            // so other local accounts could read or damage it. Give it an owner-only, non-inherited DACL before
            // SQLite writes a byte; fail closed and remove the empty file if that fails (CWE-732, NIST AC-3).
            #[cfg(windows)]
            if crate::winacl::restrict_to_owner(path).is_err() {
                let _ = std::fs::remove_file(path);
                return Err(EmbError("io"));
            }
        }
        Err(_) => return Err(EmbError("io")),
    }
    // Existing files made before the owner-only rule: tighten them when they are ours (best effort; a file owned
    // by another account is left alone rather than taken over).
    #[cfg(windows)]
    if crate::winacl::owned_by_current_user(path).unwrap_or(false) {
        let _ = crate::winacl::restrict_to_owner(path);
    }
    let con = Connection::open(path).map_err(sq)?;
    init(con, kind, schema)
}

/// Opens an in-memory database of `kind` (tests and short-lived servers).
pub fn open_memory(kind: &str, schema: &str) -> Result<Connection, EmbError> {
    init(Connection::open_in_memory().map_err(sq)?, kind, schema)
}

fn init(con: Connection, kind: &str, schema: &str) -> Result<Connection, EmbError> {
    // SECURITY: a crafted file's schema cannot call SQL functions; deleted rows are overwritten.
    con.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA busy_timeout=5000;",
    )
    .map_err(sq)?;
    let tables: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='table'",
            [],
            |r| r.get(0),
        )
        .map_err(|_| EmbError("wrong_kind"))?;
    if tables == 0 {
        con.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);")
            .map_err(sq)?;
        con.execute_batch(schema).map_err(sq)?;
        con.execute("INSERT INTO meta(key, value) VALUES('kind', ?1)", [kind])
            .map_err(sq)?;
        return Ok(con);
    }
    let have: Option<String> = con
        .query_row("SELECT value FROM meta WHERE key='kind'", [], |r| r.get(0))
        .optional()
        .unwrap_or(None);
    // SECURITY: never reinterpret another database (fail closed).
    if have.as_deref() != Some(kind) {
        return Err(EmbError("wrong_kind"));
    }
    Ok(con)
}

/// Milliseconds since the Unix epoch (0 if the clock is before 1970).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Lower-case hex SHA-256 of `data` (FIPS 180-4).
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// A 128-bit random token from the OS CSPRNG, as 32 hex characters.
///
/// Errors: `entropy` if the OS refuses (fail closed rather than fall back to a weak source).
pub fn random_token() -> Result<String, EmbError> {
    let mut b = [0u8; 16];
    // SECURITY: OS CSPRNG, never a time- or counter-based token (CWE-330, CWE-338).
    getrandom::getrandom(&mut b).map_err(|_| EmbError("entropy"))?;
    Ok(hex::encode(b))
}

/// True when `s` is 1..=`max` bytes of printable characters with no control characters.
pub fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(|c| c.is_control())
}
