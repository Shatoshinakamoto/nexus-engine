// =============================================================================
// File: crates/nexus-proxy/src/xiv_proxy_host.rs
// Purpose: nexus-proxy savepoint participant for the Domain XIV quality column 8 (`x-nexus-savepoint`, shared layer code in
//   nexus-runtime/src/xiv_engine.rs). A snapshot is a private in-memory copy of the SQLite-NX database (when it is on)
//   and of the proxy store (memories, airlock archive, audit chain), taken with the SQLite online-backup API, plus the
//   MCP grid's in-memory pins and pipe artifacts; restore copies all of them back.
// Inputs: the live databases (in process). Outputs: snapshots and content digests.
// Trust boundaries: none crossed by callers; the layer decides when to capture and restore.
// Security controls: NIST SI-7 / SC-24 (exact restore, digest-checked by the layer), CWE-400 (image size cap in
//   nexus-store), CWE-312 (images stay in memory).
// Dependencies: nexus-store (sqlite-nx feature, already a dependency), sha2, hex.
// =============================================================================

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::xiv_engine::{BoxFut, SavepointHost, Snapshot};

/// Captures and restores the proxy's databases.
pub struct ProxySavepointHost {
    db: Option<Arc<nexus_store::sqlite_nx::SqliteNx>>,
    store: Arc<nexus_store::NexusStore>,
}

impl ProxySavepointHost {
    /// `db` is the SQLite-NX engine when `NEXUS_SQLITE_NX=1`, `store` the proxy store.
    pub fn new(
        db: Option<Arc<nexus_store::sqlite_nx::SqliteNx>>,
        store: Arc<nexus_store::NexusStore>,
    ) -> Self {
        Self { db, store }
    }

    fn digest_now(&self) -> Result<String, String> {
        let mut h = Sha256::new();
        if let Some(db) = &self.db {
            h.update(
                db.savepoint_digest()
                    .map_err(|_| "database digest failed")?
                    .as_bytes(),
            );
        }
        h.update(b"|");
        h.update(
            self.store
                .savepoint_digest()
                .map_err(|_| "store digest failed")?
                .as_bytes(),
        );
        h.update(b"|");
        h.update(crate::routes::mcp_nx_grid::grid_digest().as_bytes());
        Ok(hex::encode(h.finalize()))
    }
}

struct ProxySnap {
    db: Option<nexus_store::sqlite_nx::xiv_savepoint::SavepointImage>,
    store: nexus_store::sqlite_nx::xiv_savepoint::SavepointImage,
    /// MCP grid pins + pipe artifacts (in memory).
    grid: crate::routes::mcp_nx_grid::GridState,
}

impl SavepointHost for ProxySavepointHost {
    fn snapshot(&self) -> BoxFut<'_, Result<(Snapshot, String), String>> {
        Box::pin(async move {
            let db = match &self.db {
                Some(d) => Some(
                    d.savepoint_capture()
                        .map_err(|_| "database capture failed")?,
                ),
                None => None,
            };
            let store = self
                .store
                .savepoint_capture()
                .map_err(|_| "store capture failed")?;
            let mut h = Sha256::new();
            if let Some(i) = &db {
                h.update(i.digest().as_bytes());
            }
            h.update(b"|");
            h.update(store.digest().as_bytes());
            let grid = crate::routes::mcp_nx_grid::grid_capture();
            h.update(b"|");
            h.update(crate::routes::mcp_nx_grid::grid_digest_of(&grid).as_bytes());
            Ok((
                Box::new(ProxySnap { db, store, grid }) as Snapshot,
                hex::encode(h.finalize()),
            ))
        })
    }

    fn restore(&self, snap: Snapshot) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let s = *snap
                .downcast::<ProxySnap>()
                .map_err(|_| "foreign snapshot")?;
            if let (Some(d), Some(i)) = (&self.db, &s.db) {
                d.savepoint_restore(i)
                    .map_err(|_| "database restore failed")?;
            }
            self.store
                .savepoint_restore(&s.store)
                .map_err(|_| "store restore failed")?;
            crate::routes::mcp_nx_grid::grid_restore(s.grid);
            Ok(())
        })
    }

    fn digest(&self) -> BoxFut<'_, String> {
        Box::pin(async move { self.digest_now().unwrap_or_default() })
    }
}
