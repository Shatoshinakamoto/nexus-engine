//! SQLite-NX savepoint image for the Domain XIV quality column 8 (`x-nexus-savepoint`) on nexus-proxy.
//!
//! # Purpose
//! The proxy's quality layer captures the whole SQLite-NX database before a handler and restores it when the call fails
//! downstream (`cognitive_revert`). Capture uses the SQLite online-backup API into a private in-memory copy; restore copies
//! that image back into the live connection with the same API, so file-backed and in-memory databases both work and the
//! live connection (and anything holding it) stays valid.
//!
//! # Security
//! - The image never leaves the process and is never written to disk (CWE-312).
//! - Size bounded by [`MAX_SAVEPOINT_IMAGE`] (CWE-400): a larger database refuses the savepoint (fail closed).
//! - The connection lock is held for the whole copy, so no writer interleaves with a capture or restore (CWE-362).
//!
//! # Dependencies
//! `rusqlite` with the `backup` and `serialize` features (already enabled by the `sqlite-nx` feature).

use super::SqliteNx;
use crate::StoreError;
use rusqlite::Connection;
use sha2::{Digest, Sha256};

/// Largest database captured by one savepoint (bytes of the SQLite image).
pub const MAX_SAVEPOINT_IMAGE: usize = 256 * 1024 * 1024;

/// A captured database: a private in-memory copy.
pub struct SavepointImage {
    conn: Connection,
    digest: String,
}

impl SavepointImage {
    /// SHA-256 (hex) of the captured image.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

fn image_digest(conn: &mut Connection) -> Result<String, StoreError> {
    let data = conn.serialize("main")?;
    if data.len() > MAX_SAVEPOINT_IMAGE {
        return Err(StoreError::Validation(
            "database too large for a savepoint".into(),
        ));
    }
    let mut img = data.to_vec();
    // The file-change counter (bytes 24..28) and version-valid-for / library version (92..100) change on every commit
    // without any content change; they are zeroed so the digest names the content only.
    if img.len() >= 100 {
        img[24..28].fill(0);
        img[92..100].fill(0);
    }
    Ok(hex::encode(Sha256::digest(&img)))
}

fn copy(src: &Connection, dst: &mut Connection) -> Result<(), StoreError> {
    let b = rusqlite::backup::Backup::new(src, dst)?;
    b.run_to_completion(256, std::time::Duration::from_millis(0), None)?;
    Ok(())
}

fn capture(live: &Connection) -> Result<SavepointImage, StoreError> {
    let mut mem = Connection::open_in_memory()?;
    copy(live, &mut mem)?;
    let digest = image_digest(&mut mem)?;
    Ok(SavepointImage { conn: mem, digest })
}

fn live_digest(live: &Connection) -> Result<String, StoreError> {
    let mut mem = Connection::open_in_memory()?;
    copy(live, &mut mem)?;
    image_digest(&mut mem)
}

impl SqliteNx {
    /// Captures the whole database into a private in-memory copy.
    ///
    /// # Errors
    /// SQLite errors, or a database above [`MAX_SAVEPOINT_IMAGE`].
    pub fn savepoint_capture(&self) -> Result<SavepointImage, StoreError> {
        capture(&self.lock())
    }

    /// Restores a capture into the live database (every table, row and schema object as captured).
    pub fn savepoint_restore(&self, img: &SavepointImage) -> Result<(), StoreError> {
        copy(&img.conn, &mut self.lock())
    }

    /// SHA-256 (hex) of the live database content, comparable with [`SavepointImage::digest`].
    pub fn savepoint_digest(&self) -> Result<String, StoreError> {
        live_digest(&self.lock())
    }
}

impl crate::NexusStore {
    /// Captures the whole store (memories, archives, audit chain ...) into a private in-memory copy.
    pub fn savepoint_capture(&self) -> Result<SavepointImage, StoreError> {
        capture(&self.lock_conn())
    }

    /// Restores a capture into the live store.
    pub fn savepoint_restore(&self, img: &SavepointImage) -> Result<(), StoreError> {
        copy(&img.conn, &mut self.lock_conn())
    }

    /// SHA-256 (hex) of the live store content.
    pub fn savepoint_digest(&self) -> Result<String, StoreError> {
        live_digest(&self.lock_conn())
    }
}
