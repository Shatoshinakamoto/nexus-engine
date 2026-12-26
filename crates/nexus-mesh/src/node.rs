//! File: crates/nexus-mesh/src/node.rs
//!
//! Purpose: opens a node's mesh folder in one call for the CLI and the runtime routes
//! (`CAP-537`). Folder layout (all files 0600 on Unix; on Windows the two keys and the store are
//! owner-only, the other files keep the permissions of the folder):
//! `nexus-mesh.toml` (config), `identity.pk8` (node key), `master.key` (namespace master key
//! unless `NEXUS_MESH_MASTER_KEY` is set), `mesh.db` (store), `cert.json` (this node's CA-signed
//! certificate, optional), `pages/` (4 KiB page store).
//!
//! Trust boundary: the folder is owner-controlled local state.
//!
//! Security controls: the mesh is refused unless `enabled = true` (`mesh_disabled`, NIST CM-7);
//! key files are created owner-only and never replaced; config is strictly validated.
//!
//! Dependencies: config, identity, namespace, store.

use std::path::{Path, PathBuf};

use crate::config::MeshConfig;
use crate::identity::MeshIdentity;
use crate::namespace::Keyring;
use crate::store::Store;
use crate::{MeshError, Result};

/// Config file name.
pub const CONFIG_FILE: &str = "nexus-mesh.toml";

/// An opened mesh folder.
#[derive(Debug)]
pub struct MeshNode {
    /// Folder.
    pub dir: PathBuf,
    /// The store (owns config, keys, identity).
    pub store: Store,
}

impl MeshNode {
    /// Opens `dir`. Errors: `config_missing`, config validation codes, `mesh_disabled`, key and
    /// store errors.
    pub fn open(dir: &Path) -> Result<Self> {
        let cfg = MeshConfig::load(&dir.join(CONFIG_FILE))?;
        if !cfg.enabled {
            return Err(MeshError("mesh_disabled"));
        }
        let id = MeshIdentity::load_or_create(&dir.join("identity.pk8"))?;
        let keys = if cfg.node.key_protection == "tpm" {
            // SECURITY: fail closed when the hardware sealer is missing (CAP-236, hwkey.rs).
            let label: String = cfg
                .node
                .label
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .take(64)
                .collect();
            let sealer = crate::hwkey::open_tpm(if label.is_empty() { "node" } else { &label })?;
            Keyring::new(crate::hwkey::load_master(
                &dir.join("master.key.tpm"),
                sealer.as_ref(),
            )?)
        } else {
            Keyring::load(&dir.join("master.key"))?
        };
        let store = Store::open(&dir.join("mesh.db"), keys, cfg, id)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            store,
        })
    }

    /// The raw config text (for backups).
    pub fn config_text(&self) -> Result<String> {
        std::fs::read_to_string(self.dir.join(CONFIG_FILE))
            .map_err(|_| MeshError("config_unreadable"))
    }
}
