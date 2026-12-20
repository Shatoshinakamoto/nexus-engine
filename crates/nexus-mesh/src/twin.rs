// =============================================================================
// File: crates/nexus-mesh/src/twin.rs
// Purpose: Team sharing of a pre-computed project twin and prefill anchor (encyclopedia
//          CAP-226): the CI node (or the first developer) indexes the repository at commit HEAD
//          once (per-file content hash, size and a symbol table of top-level definitions) and
//          attaches the prefill-anchor blob for a named model; both are stored as
//          content-addressed 4 KiB pages (one entry per file, so a new commit shares every
//          unchanged file's pages) and announced by a signed manifest. Teammates pull only the
//          pages they lack, verify the builder's signature, use the twin only for the commit
//          they have checked out, and use the anchor only with the exact same model.
// Inputs:  a repository folder (read only, bounded walk); manifests and pages from peers
//          (untrusted).
// Outputs: [`TwinManifest`]; verified [`Twin`] on the receiving side.
// Security controls: Ed25519 manifest signature (Purpose::Twin, NIST SC-13 / SI-7); builder
//          allow-list (AC-3); commit and model binding (a stale or foreign cache is never used,
//          CWE-345); bounded walk: 20 000 files, 1 MiB per file, no symlinks, `.git` skipped
//          (CWE-59 / CWE-400); pages re-hashed on read (cas.rs).
// Dependencies: regex (symbol scan, linear time), cas.rs PageStore.
// =============================================================================

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cas::PageStore;
use crate::identity::{verify, MeshIdentity, Purpose};
use crate::{MeshError, Result};

/// Files indexed at most.
pub const MAX_FILES: usize = 20_000;
/// Bytes read per file at most.
pub const MAX_FILE: u64 = 1024 * 1024;

/// One file of the twin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Repository-relative path (forward slashes).
    pub path: String,
    /// SHA-256 of the content.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// Top-level definitions (`fn`, `struct`, `enum`, `trait`, `class`, `def`, `function`).
    pub symbols: Vec<String>,
}

/// The signed announcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinManifest {
    /// Repository name.
    pub repo: String,
    /// Commit id (40 or 64 hex).
    pub commit: String,
    /// Model the prefill anchor belongs to (hex SHA-256 of the model file).
    pub model_hash: String,
    /// Page ids of each file entry, in path order.
    pub entries: Vec<Vec<String>>,
    /// Page ids of the prefill anchor blob.
    pub anchor_pages: Vec<String>,
    /// Anchor length.
    pub anchor_len: u64,
    /// Builder key (hex).
    pub builder: String,
    /// Signature (hex).
    pub sig: String,
}

fn body(m: &TwinManifest) -> Result<Vec<u8>> {
    let mut c = m.clone();
    c.sig = String::new();
    serde_json::to_vec(&c).map_err(|_| MeshError("encode"))
}

/// Scans a repository into file entries (sorted by path).
pub fn index(repo: &Path) -> Result<Vec<FileEntry>> {
    let re = regex::Regex::new(r"(?m)^(?:pub(?:\([a-z]+\))? )?(?:async )?(?:fn|struct|enum|trait|class|def|function|interface) +([A-Za-z_][A-Za-z0-9_]{0,63})").map_err(|_| MeshError("regex"))?;
    let mut out = Vec::new();
    fn walk(root: &Path, dir: &Path, re: &regex::Regex, out: &mut Vec<FileEntry>) -> Result<()> {
        let mut es: Vec<_> = std::fs::read_dir(dir)
            .map_err(|_| MeshError("repo_read"))?
            .filter_map(|e| e.ok())
            .collect();
        es.sort_by_key(|e| e.file_name());
        for e in es {
            if out.len() >= MAX_FILES {
                return Err(MeshError("repo_too_large"));
            }
            if e.file_name() == ".git" {
                continue;
            }
            let Ok(md) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            if md.is_dir() {
                walk(root, &e.path(), re, out)?;
            } else if md.is_file() && md.len() <= MAX_FILE {
                let b = std::fs::read(e.path()).map_err(|_| MeshError("repo_read"))?;
                let text = String::from_utf8_lossy(&b);
                let symbols: Vec<String> = re
                    .captures_iter(&text)
                    .filter_map(|c| c.get(1))
                    .map(|m| m.as_str().to_string())
                    .take(4096)
                    .collect();
                let path = e
                    .path()
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                out.push(FileEntry {
                    path,
                    sha256: hex::encode(crate::sha256(&[&b])),
                    size: b.len() as u64,
                    symbols,
                });
            }
        }
        Ok(())
    }
    walk(repo, repo, &re, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn check_commit(c: &str) -> Result<()> {
    if !(c.len() == 40 || c.len() == 64) || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MeshError("bad_commit"));
    }
    Ok(())
}

/// Builds and publishes the twin of `repo` at `commit` plus the prefill `anchor` for the model
/// `model_hash` into `pages`; returns the signed manifest.
pub fn publish(
    builder: &MeshIdentity,
    pages: &PageStore,
    repo_name: &str,
    repo: &Path,
    commit: &str,
    model_hash: &str,
    anchor: &[u8],
) -> Result<TwinManifest> {
    check_commit(commit)?;
    let _: [u8; 32] = crate::parse_hex(model_hash).map_err(|_| MeshError("bad_model_hash"))?;
    let files = index(repo)?;
    let mut entries = Vec::with_capacity(files.len());
    for f in &files {
        entries.push(pages.put(&serde_json::to_vec(f).map_err(|_| MeshError("encode"))?)?);
    }
    let anchor_pages = pages.put(anchor)?;
    let mut m = TwinManifest {
        repo: repo_name.into(),
        commit: commit.into(),
        model_hash: model_hash.into(),
        entries,
        anchor_pages,
        anchor_len: anchor.len() as u64,
        builder: builder.public_hex(),
        sig: String::new(),
    };
    m.sig = hex::encode(builder.sign(Purpose::Twin, &body(&m)?));
    Ok(m)
}

/// A verified twin.
#[derive(Debug, Clone, PartialEq)]
pub struct Twin {
    /// File entries.
    pub files: Vec<FileEntry>,
    /// Prefill anchor, when the local model matches.
    pub anchor: Option<Vec<u8>>,
    /// Pages pulled from the remote (others were already local).
    pub pages_pulled: usize,
}

/// Receives a twin: checks the builder and signature, the commit against the local checkout,
/// pulls only missing pages from `remote`, and returns the anchor only for the same model.
///
/// Errors: `twin_sig`, `builder_not_trusted`, `commit_mismatch`, page errors.
pub fn receive(
    m: &TwinManifest,
    trusted: &[[u8; 32]],
    local_head: &str,
    local_model: &str,
    local: &PageStore,
    remote: &PageStore,
) -> Result<Twin> {
    let pk: [u8; 32] = crate::parse_hex(&m.builder).map_err(|_| MeshError("twin_sig"))?;
    let sig = hex::decode(&m.sig).map_err(|_| MeshError("twin_sig"))?;
    if !verify(&pk, Purpose::Twin, &body(m)?, &sig) {
        return Err(MeshError("twin_sig"));
    }
    if !trusted.contains(&pk) {
        return Err(MeshError("builder_not_trusted"));
    }
    // SECURITY: a twin for another commit would mislead every answer about the code (CWE-345).
    if !m.commit.eq_ignore_ascii_case(local_head) {
        return Err(MeshError("commit_mismatch"));
    }
    let mut pulled = 0;
    let mut files = Vec::with_capacity(m.entries.len());
    for e in &m.entries {
        pulled += local.pull_from(remote, e)?.0;
        let f: FileEntry =
            serde_json::from_slice(&local.assemble(e)?).map_err(|_| MeshError("decode"))?;
        files.push(f);
    }
    let anchor = if m.model_hash == local_model {
        pulled += local.pull_from(remote, &m.anchor_pages)?.0;
        let a = local.assemble(&m.anchor_pages)?;
        if a.len() as u64 != m.anchor_len {
            return Err(MeshError("anchor_len"));
        }
        Some(a)
    } else {
        None
    };
    Ok(Twin {
        files,
        anchor,
        pages_pulled: pulled,
    })
}
