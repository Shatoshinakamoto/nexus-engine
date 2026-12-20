// =============================================================================
// Security references in this file: CWE-22, CWE-59, NIST AC-6, CWE-639, CWE-367, NIST AC-4, CWE-400 (cited in the comments below).
//
// File: crates/nexus-runtime/src/xiv_tenant_models.rs
// Purpose: Domain XIV profile row CAP-1837 (2026-12-12): per-tenant isolation for the convert / harvest / chimera group
//   (`POST /v1/nexus/convert/stream`, `GET /v1/nexus/convert/{job_id}/scorecard`, `POST /v1/nexus/harvest/teacher`,
//   `POST /v1/nexus/chimera/graft`). When the quality layer resolved a `(tenant, workspace)` namespace (headers
//   `x-nexus-tenant` / `x-nexus-workspace`, HMAC namespace in xiv_layer.rs) it hands the handler a `TenantScope`; these
//   handlers then:
//     - read and write model files only in `<models>/.tenants/t-<16 hex>/` (sources, outputs, teachers, bases, donors,
//       chimera staging, provenance sidecars),
//     - keep the harvested `.nxdataset` rows in that folder's own ledger file (`dataset_ledger.json`), never in the shared
//       ledger, and train the student cells into that folder's own growth plane (planes are keyed by folder),
//     - load the teacher engine straight from the tenant folder (no shared engine-cache entry, so no cross-tenant cache hit),
//     - register convert job ids under the tenant prefix (another tenant or an unscoped caller gets 404 for them).
// Inputs: the layer's TenantScope (derived from an operator HMAC key, never caller-chosen) and model file names.
// Outputs: folder paths; ledger reads/writes.
// Trust boundaries: tenant folder names come from the layer only (validated shape); file names still go through the
//   handlers' own `inside` checks ([A-Za-z0-9._-], no leading dot, canonical path inside the folder; CWE-22 / CWE-59).
//   Unscoped callers cannot name `.tenants` (leading dot refused). Folders are created 0700 on Unix (NIST AC-6).
// Security controls: CWE-639 (no cross-tenant object access), CWE-22, CWE-367 (ledger written temp + rename under a lock),
//   NIST AC-4 information-flow separation, SC-4 (no shared residual state through caches).
// Dependencies: none new.
// =============================================================================

use std::path::{Path, PathBuf};

/// Folder (under the models folder) that holds every tenant's private model folder.
pub const TENANTS_DIR: &str = ".tenants";

/// File name of a tenant's own dataset ledger inside its folder.
pub const LEDGER_FILE: &str = "dataset_ledger.json";

/// `t-<16 lowercase hex>-` (the layer's tenant prefix) -> `t-<16 hex>`; `None` for any other shape.
pub fn tenant_folder_name(prefix: &str) -> Option<&str> {
    let b = prefix.as_bytes();
    let ok = b.len() == 19
        && prefix.starts_with("t-")
        && b[18] == b'-'
        && b[2..18]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c));
    ok.then(|| &prefix[..18])
}

/// The models folder a handler must use: the shared folder without a scope, the tenant's private folder with one.
///
/// # Errors
/// A malformed scope (never produced by the layer) or a folder that cannot be created.
pub fn models_dir_for(
    models_dir: &Path,
    scope: Option<&crate::xiv_layer::TenantScope>,
) -> Result<PathBuf, &'static str> {
    let Some(t) = scope else {
        return Ok(models_dir.to_path_buf());
    };
    // SECURITY: only the layer's fixed shape becomes a path segment (CWE-22).
    let name = tenant_folder_name(&t.0).ok_or("bad tenant scope")?;
    let dir = models_dir.join(TENANTS_DIR).join(name);
    std::fs::create_dir_all(&dir).map_err(|_| "cannot create the tenant folder")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: tenant model files are private to the service account (NIST AC-6).
        let _ = std::fs::set_permissions(
            models_dir.join(TENANTS_DIR),
            std::fs::Permissions::from_mode(0o700),
        );
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn ledger_lock() -> &'static tokio::sync::Mutex<()> {
    static L: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    L.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Largest tenant ledger file read back (CWE-400).
const MAX_LEDGER_BYTES: u64 = 64 << 20;

/// Reads a tenant's ledger (empty when the file does not exist yet).
pub fn read_ledger(dir: &Path) -> Result<crate::fourth_mode::NxDatasetLedger, &'static str> {
    let p = dir.join(LEDGER_FILE);
    match std::fs::metadata(&p) {
        Err(_) => Ok(crate::fourth_mode::NxDatasetLedger::new()),
        Ok(m) if m.len() > MAX_LEDGER_BYTES => Err("tenant ledger too large"),
        Ok(_) => {
            serde_json::from_slice(&std::fs::read(&p).map_err(|_| "tenant ledger unreadable")?)
                .map_err(|_| "tenant ledger corrupt")
        }
    }
}

/// Appends verified rows to a tenant's own ledger under one lock and writes it back atomically (temp + rename).
/// Returns the new row ids in order.
pub async fn append_rows(
    dir: &Path,
    rows: Vec<crate::fourth_mode::NxDatasetRow>,
) -> crate::Result<Vec<String>> {
    let bad = |m: &str| crate::RuntimeError::InvalidInput(m.to_string());
    let _g = ledger_lock().lock().await;
    let mut ledger = read_ledger(dir).map_err(bad)?;
    let mut ids = Vec::with_capacity(rows.len());
    for r in rows {
        ids.push(ledger.append_verified_row(r, true)?);
    }
    let bytes = serde_json::to_vec_pretty(&ledger)
        .map_err(|_| bad("cannot serialize the tenant ledger"))?;
    let tmp = dir.join(format!("{LEDGER_FILE}.tmp"));
    std::fs::write(&tmp, bytes).map_err(|_| bad("cannot write the tenant ledger"))?;
    std::fs::rename(&tmp, dir.join(LEDGER_FILE))
        .map_err(|_| bad("cannot write the tenant ledger"))?;
    Ok(ids)
}
