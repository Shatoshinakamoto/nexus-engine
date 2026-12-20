// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/archive.rs
// Purpose: Compressed Zstd dictionary archival for cold historical artifacts (fourth mode
//          CAP-277). Tool outputs of one workspace repeat the same JSON keys and code tokens, so
//          a per-workspace dictionary (default 64 KiB, trained with zstd's COVER builder on
//          sample payloads) lets small cold payloads compress far better than plain zstd.
//          `archive_put` stores the compressed bytes with the dictionary id, the raw length and
//          the SHA-256 of the raw bytes; `archive_get` transparently returns the original bytes
//          and verifies the hash. Old dictionaries stay stored, so archives written with them
//          remain readable after re-training.
// Inputs:  sample payloads (training), payload bytes, keys, tenant.
// Outputs: original bytes, compression statistics.
// Security controls:
//   - CWE-409 (decompression bomb): decompression capacity = the stored raw length, capped
//     at 64 MiB; output must match the stored SHA-256 (NIST SI-7) or it is refused.
//   - CWE-400: sample count/size caps for training; dictionary size 1 KiB..=1 MiB.
//   - CWE-89: bound parameters only; tenant scoping.
// Dependencies: zstd 0.13.6 (libzstd 1.6.0 via zstd-sys 2.2.0); OSV checked 2026-12-08: no
//          advisories (docs/SECURITY-LOG.md).
// =============================================================================

use super::{validate_tenant, SqliteNx};
use crate::StoreError;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_zdicts (
    tenant TEXT NOT NULL,
    dict_id TEXT NOT NULL,
    dict BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (tenant, dict_id)
);
CREATE TABLE IF NOT EXISTS nx_archive (
    tenant TEXT NOT NULL,
    key TEXT NOT NULL,
    dict_id TEXT,
    raw_len INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (tenant, key)
);
"#;

pub const MAX_RAW: usize = 64 << 20;
const LEVEL: i32 = 19;

/// Archive statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ArchiveStats {
    pub entries: i64,
    pub raw_bytes: i64,
    pub stored_bytes: i64,
}

impl ArchiveStats {
    /// raw / stored.
    pub fn ratio(&self) -> f64 {
        if self.stored_bytes == 0 {
            0.0
        } else {
            self.raw_bytes as f64 / self.stored_bytes as f64
        }
    }
}

fn zerr<E>(_: E) -> StoreError {
    StoreError::Validation("zstd operation failed".into())
}

impl SqliteNx {
    /// Trains and stores a dictionary of at most `dict_bytes` from `samples`; it becomes the
    /// tenant's current dictionary. Returns its id (first 16 hex of its SHA-256).
    pub fn archive_train(
        &self,
        tenant: &str,
        samples: &[Vec<u8>],
        dict_bytes: usize,
        now: i64,
    ) -> Result<String, StoreError> {
        validate_tenant(tenant)?;
        if samples.len() < 8
            || samples.len() > 100_000
            || samples.iter().map(Vec::len).sum::<usize>() > 256 << 20
        {
            return Err(StoreError::Validation(
                "need 8..=100000 samples, <= 256 MiB total".into(),
            ));
        }
        let size = dict_bytes.clamp(1 << 10, 1 << 20);
        let dict = zstd::dict::from_samples(samples, size).map_err(zerr)?;
        let id = hex::encode(&Sha256::digest(&dict)[..8]);
        self.lock().execute(
            "INSERT OR IGNORE INTO nx_zdicts(tenant, dict_id, dict, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![tenant, id, dict, now],
        )?;
        Ok(id)
    }

    /// Newest dictionary of a tenant.
    pub fn archive_current_dict(
        &self,
        tenant: &str,
    ) -> Result<Option<(String, Vec<u8>)>, StoreError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT dict_id, dict FROM nx_zdicts WHERE tenant = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![tenant],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Archives `bytes` under `key` with the current dictionary (plain zstd when none).
    /// Returns the stored (compressed) size.
    pub fn archive_put(&self, tenant: &str, key: &str, bytes: &[u8]) -> Result<usize, StoreError> {
        validate_tenant(tenant)?;
        super::validate_text("key", key, 256)?;
        if bytes.len() > MAX_RAW {
            return Err(StoreError::Validation("payload over 64 MiB".into()));
        }
        let dict = self.archive_current_dict(tenant)?;
        let data = match &dict {
            Some((_, d)) => {
                let mut c = zstd::bulk::Compressor::with_dictionary(LEVEL, d).map_err(zerr)?;
                c.compress(bytes).map_err(zerr)?
            }
            None => zstd::bulk::compress(bytes, LEVEL).map_err(zerr)?,
        };
        let sha = hex::encode(Sha256::digest(bytes));
        self.lock().execute(
            "INSERT INTO nx_archive(tenant, key, dict_id, raw_len, sha256, data) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(tenant, key) DO UPDATE SET dict_id=excluded.dict_id, raw_len=excluded.raw_len,
                 sha256=excluded.sha256, data=excluded.data",
            params![tenant, key, dict.as_ref().map(|d| d.0.clone()), bytes.len() as i64, sha, data],
        )?;
        Ok(data.len())
    }

    /// Returns the original bytes of an archived key (hash-verified).
    pub fn archive_get(&self, tenant: &str, key: &str) -> Result<Vec<u8>, StoreError> {
        validate_tenant(tenant)?;
        let (dict_id, raw_len, sha, data): (Option<String>, i64, String, Vec<u8>) = {
            let conn = self.lock();
            conn.query_row(
                "SELECT dict_id, raw_len, sha256, data FROM nx_archive WHERE tenant = ?1 AND key = ?2",
                params![tenant, key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("archive key {key}")))?
        };
        let cap = usize::try_from(raw_len)
            .ok()
            .filter(|n| *n <= MAX_RAW)
            .ok_or_else(|| StoreError::Validation("bad raw length".into()))?;
        let out = match dict_id {
            Some(id) => {
                let dict: Vec<u8> = self.lock().query_row(
                    "SELECT dict FROM nx_zdicts WHERE tenant = ?1 AND dict_id = ?2",
                    params![tenant, id],
                    |r| r.get(0),
                )?;
                let mut d = zstd::bulk::Decompressor::with_dictionary(&dict).map_err(zerr)?;
                d.decompress(&data, cap).map_err(zerr)?
            }
            None => zstd::bulk::decompress(&data, cap).map_err(zerr)?,
        };
        // SECURITY: integrity check of the restored bytes (NIST SI-7).
        if out.len() != cap || hex::encode(Sha256::digest(&out)) != sha {
            return Err(StoreError::Validation(
                "archived payload failed its integrity check".into(),
            ));
        }
        Ok(out)
    }

    /// Totals over the tenant's archive.
    pub fn archive_stats(&self, tenant: &str) -> Result<ArchiveStats, StoreError> {
        let conn = self.lock();
        Ok(conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(raw_len),0), COALESCE(SUM(length(data)),0) FROM nx_archive WHERE tenant = ?1",
            params![tenant],
            |r| Ok(ArchiveStats { entries: r.get(0)?, raw_bytes: r.get(1)?, stored_bytes: r.get(2)? }),
        )?)
    }
}
