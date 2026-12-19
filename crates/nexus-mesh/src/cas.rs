//! File: crates/nexus-mesh/src/cas.rs
//!
//! Purpose: content-addressed 4 KiB page storage (`CAP-230`) and a static-folder `.nxskill`
//! registry built on it (`CAP-216`). A blob is cut into 4096-byte pages named by their SHA-256;
//! a transfer sends only the pages the receiver lacks, so a capsule release that changes 2 % of
//! its pages moves about 2 % of its bytes. The registry is a plain folder (`index.json` +
//! `pages/aa/<sha256>`), so it can be served from any static host, a Git repository or an
//! object bucket; every fetch re-verifies page hashes and the capsule signature.
//!
//! Trust boundary: pages and index files from another store or registry are untrusted.
//!
//! Security controls: page ids are validated as 64 lower-case hex before they touch a path
//! (no traversal, CWE-22); every page read is re-hashed (CWE-345, SI-7); atomic writes; bounded
//! blob size (1 GiB) and index size (10 000 entries) (CWE-400); fetched capsules are parsed and
//! signature-checked before use.
//!
//! Dependencies: sha2, serde_json; skill (capsule verification).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{MeshError, Result};

/// Page size.
pub const PAGE: usize = 4096;
/// Largest blob assembled (1 GiB).
pub const MAX_BLOB: usize = 1 << 30;

fn page_id(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

fn check_id(id: &str) -> Result<()> {
    // SECURITY: strict allow-list before building a path (CWE-22).
    if id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        Ok(())
    } else {
        Err(MeshError("bad_page_id"))
    }
}

/// A folder of pages.
#[derive(Debug, Clone)]
pub struct PageStore {
    dir: PathBuf,
}

impl PageStore {
    /// Opens (creates) a page folder.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|_| MeshError("io"))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn path(&self, id: &str) -> Result<PathBuf> {
        check_id(id)?;
        Ok(self.dir.join(&id[..2]).join(id))
    }

    /// Splits `blob` into pages, stores the missing ones, returns the page list.
    pub fn put(&self, blob: &[u8]) -> Result<Vec<String>> {
        if blob.len() > MAX_BLOB {
            return Err(MeshError("blob_too_large"));
        }
        let mut ids = Vec::with_capacity(blob.len() / PAGE + 1);
        for chunk in blob.chunks(PAGE) {
            let id = page_id(chunk);
            let p = self.path(&id)?;
            if !p.exists() {
                crate::write_atomic(&p, chunk)?;
            }
            ids.push(id);
        }
        Ok(ids)
    }

    /// True when the page is present.
    pub fn has(&self, id: &str) -> Result<bool> {
        Ok(self.path(id)?.exists())
    }

    /// Reads and re-verifies one page.
    pub fn get(&self, id: &str) -> Result<Vec<u8>> {
        let b = std::fs::read(self.path(id)?).map_err(|_| MeshError("page_missing"))?;
        if b.len() > PAGE || page_id(&b) != id {
            return Err(MeshError("page_corrupt"));
        }
        Ok(b)
    }

    /// Page ids from `ids` that this store lacks (deduplicated, order kept).
    pub fn missing(&self, ids: &[String]) -> Result<Vec<String>> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for id in ids {
            if seen.insert(id.clone()) && !self.has(id)? {
                out.push(id.clone());
            }
        }
        Ok(out)
    }

    /// Copies the pages of `ids` that `self` lacks from `src`; returns (pages sent, bytes sent).
    pub fn pull_from(&self, src: &PageStore, ids: &[String]) -> Result<(usize, usize)> {
        let need = self.missing(ids)?;
        let mut bytes = 0;
        for id in &need {
            let b = src.get(id)?;
            bytes += b.len();
            crate::write_atomic(&self.path(id)?, &b)?;
        }
        Ok((need.len(), bytes))
    }

    /// Reassembles a blob from its page list.
    pub fn assemble(&self, ids: &[String]) -> Result<Vec<u8>> {
        if ids.len() > MAX_BLOB / PAGE + 1 {
            return Err(MeshError("blob_too_large"));
        }
        let mut out = Vec::with_capacity(ids.len() * PAGE);
        for (i, id) in ids.iter().enumerate() {
            let b = self.get(id)?;
            // Only the last page may be short.
            if b.len() != PAGE && i + 1 != ids.len() {
                return Err(MeshError("page_corrupt"));
            }
            out.extend_from_slice(&b);
        }
        Ok(out)
    }
}

/// One registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryEntry {
    /// Capsule id (signed body hash).
    pub capsule_id: String,
    /// Skill name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Publisher key (hex).
    pub publisher: String,
    /// Page list.
    pub pages: Vec<String>,
    /// Total length.
    pub len: u64,
}

/// A static-folder registry: `<root>/index.json` + `<root>/pages/`.
#[derive(Debug, Clone)]
pub struct Registry {
    root: PathBuf,
    pages: PageStore,
}

impl Registry {
    /// Opens (creates) a registry folder.
    pub fn open(root: &Path) -> Result<Self> {
        Ok(Self {
            root: root.to_path_buf(),
            pages: PageStore::open(&root.join("pages"))?,
        })
    }

    /// The page store.
    pub fn pages(&self) -> &PageStore {
        &self.pages
    }

    /// Reads the index.
    pub fn index(&self) -> Result<Vec<RegistryEntry>> {
        match std::fs::read(self.root.join("index.json")) {
            Ok(b) => {
                if b.len() > 64 * 1024 * 1024 {
                    return Err(MeshError("index_too_large"));
                }
                let v: Vec<RegistryEntry> =
                    serde_json::from_slice(&b).map_err(|_| MeshError("bad_index"))?;
                if v.len() > 10_000 {
                    return Err(MeshError("index_too_large"));
                }
                Ok(v)
            }
            Err(_) => Ok(Vec::new()),
        }
    }

    /// Publishes a verified capsule (parsed first, so a broken capsule never enters the index).
    pub fn publish(&self, capsule: &[u8]) -> Result<RegistryEntry> {
        let c = crate::skill::Capsule::parse(capsule)?;
        let pages = self.pages.put(capsule)?;
        let e = RegistryEntry {
            capsule_id: c.capsule_id.clone(),
            name: c.manifest.name.clone(),
            version: c.manifest.version.clone(),
            publisher: c.manifest.publisher_pubkey.clone(),
            pages,
            len: capsule.len() as u64,
        };
        let mut idx = self.index()?;
        idx.retain(|x| x.capsule_id != e.capsule_id);
        idx.push(e.clone());
        if idx.len() > 10_000 {
            return Err(MeshError("index_too_large"));
        }
        crate::write_atomic(
            &self.root.join("index.json"),
            &serde_json::to_vec_pretty(&idx).map_err(|_| MeshError("encode"))?,
        )?;
        Ok(e)
    }

    /// Fetches a capsule into `local` (pulling only missing pages), verifies it and returns the
    /// bytes plus (pages pulled, bytes pulled).
    pub fn fetch(&self, capsule_id: &str, local: &PageStore) -> Result<(Vec<u8>, usize, usize)> {
        check_id(capsule_id)?;
        let e = self
            .index()?
            .into_iter()
            .find(|e| e.capsule_id == capsule_id)
            .ok_or(MeshError("not_in_registry"))?;
        let (n, b) = local.pull_from(&self.pages, &e.pages)?;
        let bytes = local.assemble(&e.pages)?;
        let c = crate::skill::Capsule::parse(&bytes)?;
        if c.capsule_id != e.capsule_id || bytes.len() as u64 != e.len {
            return Err(MeshError("registry_mismatch"));
        }
        Ok((bytes, n, b))
    }
}
