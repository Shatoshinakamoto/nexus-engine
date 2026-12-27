//! File: crates/nexus-library/src/store.rs
//!
//! Purpose: the on-disk library (KNOW-17). Downloaded files are content-addressed by SHA-256; every item keeps
//! an `item.json` with its provenance (where it came from, when, the licence as recorded, what it allows, the
//! source's terms page and checked date, and the file hashes); every action is appended to `ledger.jsonl`.
//!
//! Layout (root defaults to `<models>/.nexus-library`, chosen by the caller):
//! ```text
//! <root>/files/<sha256>.<format>        file bytes (written once, shared by items)
//! <root>/items/<source>/<key>/item.json one record per item (<key> = first 32 hex of SHA-256(source:id))
//! <root>/catalogs/<name>                cached official catalogues (Gutenberg)
//! <root>/ledger.jsonl                   append-only action log
//! ```
//!
//! Security: no remote name ever becomes a path: files are named by their hash and a format label from a fixed
//! set, item folders by a hash of the id (CWE-22). Writes go to a temp file and are renamed into place (no torn
//! records). On Unix folders are 0700 and files 0600 (owner only, CWE-732). Ledger lines are JSON (no log
//! injection, CWE-117).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::licence::Uses;
use crate::{Item, LibraryError, Result};

/// A stored file of an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFile {
    /// Name as the source showed it (display only).
    pub name: String,
    /// The link it was fetched from (after redirects).
    pub url: String,
    pub format: String,
    pub bytes: u64,
    pub sha256: String,
    /// The checksum the source published, if any, and whether the bytes matched it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_checksum: Option<String>,
    pub checksum_verified: bool,
    /// Path relative to the library root.
    pub path: String,
    pub fetched_at: u64,
}

/// The provenance record of one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRecord {
    pub item: Item,
    pub uses: Uses,
    pub terms_url: String,
    pub terms_checked: String,
    pub added_at: u64,
    /// `hand-picked` or `auto:<rule name>`.
    pub picked_by: String,
    #[serde(default)]
    pub files: Vec<StoredFile>,
    /// catdb categories this item was taught into.
    #[serde(default)]
    pub taught: Vec<String>,
    /// Files of the item that the last "download all" left out, with the reason (robots.txt, HTTP 403/404, size,
    /// type). Empty when every listed file was fetched or the person named the files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedFile>,
}

/// One file a "download all" left out.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkippedFile {
    pub name: String,
    /// Stable error code, e.g. `robots_disallow`, `access_denied`, `too_large`.
    pub reason: String,
}

/// The library folder.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

const FORMATS: &[&str] = &[
    "pdf", "epub", "txt", "md", "html", "xml", "json", "jsonl", "csv", "tsv", "parquet", "arrow",
    "gz", "csv.gz", "jsonl.gz", "sql", "other",
];

fn hex256(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn mkdir(p: &Path) -> Result<()> {
    fs::create_dir_all(p).map_err(|_| LibraryError("store_io"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or(LibraryError("store_io"))?;
    mkdir(dir)?;
    let tmp = dir.join(format!(".tmp-{}-{}", std::process::id(), crate::now_secs()));
    {
        let mut f = fs::File::create(&tmp).map_err(|_| LibraryError("store_io"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(bytes).map_err(|_| LibraryError("store_io"))?;
        f.sync_all().map_err(|_| LibraryError("store_io"))?;
    }
    fs::rename(&tmp, path).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        LibraryError("store_io")
    })
}

impl Store {
    /// Opens (creating) a library at `root`.
    ///
    /// # Errors
    /// `store_io`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        mkdir(&root)?;
        Ok(Self { root })
    }

    /// The root folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The folder key of an item.
    pub fn key(source: &str, id: &str) -> String {
        hex256(format!("{source}:{id}").as_bytes())[..32].to_string()
    }

    fn safe_source(source: &str) -> Result<&str> {
        let ok = !source.is_empty()
            && source.len() <= 64
            && source
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        ok.then_some(source).ok_or(LibraryError("bad_source"))
    }

    fn item_path(&self, source: &str, id: &str) -> Result<PathBuf> {
        Ok(self
            .root
            .join("items")
            .join(Self::safe_source(source)?)
            .join(Self::key(source, id))
            .join("item.json"))
    }

    /// Stores file bytes; returns `(relative path, sha256)`. The same bytes are written once.
    ///
    /// # Errors
    /// `store_io`.
    pub fn put_file(&self, bytes: &[u8], format: &str) -> Result<(String, String)> {
        let sha = hex256(bytes);
        let fmt = if FORMATS.contains(&format) {
            format
        } else {
            "other"
        };
        let rel = format!("files/{sha}.{fmt}");
        let path = self.root.join(&rel);
        if !path.is_file() {
            write_atomic(&path, bytes)?;
        }
        Ok((rel, sha))
    }

    /// Reads a stored file by its record.
    ///
    /// # Errors
    /// `store_io`, `store_corrupt` (hash mismatch).
    pub fn read_file(&self, f: &StoredFile) -> Result<Vec<u8>> {
        // SECURITY: only paths this store wrote (files/<64 hex>.<fixed format>), re-checked on read (CWE-22).
        let ok = f
            .path
            .strip_prefix("files/")
            .and_then(|r| r.split_once('.'))
            .is_some_and(|(h, fmt)| {
                h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) && FORMATS.contains(&fmt)
            });
        if !ok {
            return Err(LibraryError("store_corrupt"));
        }
        let b = fs::read(self.root.join(&f.path)).map_err(|_| LibraryError("store_io"))?;
        if hex256(&b) != f.sha256 {
            return Err(LibraryError("store_corrupt"));
        }
        Ok(b)
    }

    /// Saves an item record.
    ///
    /// # Errors
    /// `store_io`, `bad_source`.
    pub fn save(&self, rec: &ItemRecord) -> Result<()> {
        let p = self.item_path(&rec.item.source, &rec.item.id)?;
        let json = serde_json::to_vec_pretty(rec).map_err(|_| LibraryError("store_io"))?;
        write_atomic(&p, &json)
    }

    /// Loads an item record.
    ///
    /// # Errors
    /// `not_found`, `store_corrupt`, `bad_source`.
    pub fn load(&self, source: &str, id: &str) -> Result<ItemRecord> {
        let p = self.item_path(source, id)?;
        let b = fs::read(&p).map_err(|_| LibraryError("not_found"))?;
        serde_json::from_slice(&b).map_err(|_| LibraryError("store_corrupt"))
    }

    /// Lists every item record (unreadable ones are skipped).
    pub fn list(&self) -> Vec<ItemRecord> {
        let mut out = Vec::new();
        let Ok(sources) = fs::read_dir(self.root.join("items")) else {
            return out;
        };
        for s in sources.flatten() {
            let Ok(keys) = fs::read_dir(s.path()) else {
                continue;
            };
            for k in keys.flatten() {
                if let Ok(b) = fs::read(k.path().join("item.json")) {
                    if let Ok(r) = serde_json::from_slice::<ItemRecord>(&b) {
                        out.push(r);
                    }
                }
            }
        }
        out.sort_by(|a, b| b.added_at.cmp(&a.added_at).then(a.item.id.cmp(&b.item.id)));
        out
    }

    /// Removes an item record (files shared with other items stay; [`Self::sweep`] removes orphans).
    ///
    /// # Errors
    /// `not_found`, `store_io`, `bad_source`.
    pub fn forget(&self, source: &str, id: &str) -> Result<()> {
        let p = self.item_path(source, id)?;
        let dir = p.parent().ok_or(LibraryError("store_io"))?;
        if !p.is_file() {
            return Err(LibraryError("not_found"));
        }
        fs::remove_dir_all(dir).map_err(|_| LibraryError("store_io"))?;
        self.log(&serde_json::json!({"action": "forget", "source": source, "id": id}))
    }

    /// Deletes stored files no item refers to; returns how many were removed.
    pub fn sweep(&self) -> usize {
        let used: std::collections::BTreeSet<String> = self
            .list()
            .into_iter()
            .flat_map(|r| r.files.into_iter().map(|f| f.path))
            .collect();
        let mut n = 0;
        if let Ok(rd) = fs::read_dir(self.root.join("files")) {
            for e in rd.flatten() {
                let rel = format!("files/{}", e.file_name().to_string_lossy());
                if !used.contains(&rel)
                    && !rel.contains("/.tmp-")
                    && fs::remove_file(e.path()).is_ok()
                {
                    n += 1;
                }
            }
        }
        n
    }

    /// Path of a cached catalogue file (`name` from a fixed set).
    ///
    /// # Errors
    /// `bad_catalog_name`.
    pub fn catalog_path(&self, name: &str) -> Result<PathBuf> {
        match name {
            "pg_catalog.csv.gz" => Ok(self.root.join("catalogs").join(name)),
            _ => Err(LibraryError("bad_catalog_name")),
        }
    }

    /// Writes a cached catalogue.
    ///
    /// # Errors
    /// `store_io`, `bad_catalog_name`.
    pub fn put_catalog(&self, name: &str, bytes: &[u8]) -> Result<()> {
        write_atomic(&self.catalog_path(name)?, bytes)
    }

    /// Appends one JSON event (with a timestamp) to the ledger.
    ///
    /// # Errors
    /// `store_io`.
    pub fn log(&self, event: &serde_json::Value) -> Result<()> {
        let mut e = event.clone();
        if let Some(o) = e.as_object_mut() {
            o.insert("ts".into(), serde_json::json!(crate::now_secs()));
        }
        let mut line = serde_json::to_string(&e).map_err(|_| LibraryError("store_io"))?;
        line.push('\n');
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("ledger.jsonl"))
            .map_err(|_| LibraryError("store_io"))?;
        f.write_all(line.as_bytes())
            .map_err(|_| LibraryError("store_io"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A fresh scratch folder per call (pid + counter: parallel tests never collide).
    pub(crate) fn scratch(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "nexus-library-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    pub(crate) fn sample_item() -> Item {
        Item {
            source: "zenodo".into(),
            id: "123".into(),
            title: "T".into(),
            authors: vec![],
            year: None,
            kind: "dataset".into(),
            landing_url: "https://zenodo.org/records/123".into(),
            summary: String::new(),
            licence_raw: "cc-by-4.0".into(),
            files: vec![],
            flags: vec![],
        }
    }

    #[test]
    fn put_save_load_list_forget_sweep() {
        let root = scratch("store");
        let s = Store::open(&root).unwrap();
        let (rel, sha) = s.put_file(b"hello", "txt").unwrap();
        assert_eq!(rel, format!("files/{sha}.txt"));
        let (rel2, _) = s.put_file(b"hello", "../../evil").unwrap();
        assert!(rel2.ends_with(".other"));
        let terms = crate::terms::TermsRegistry::bundled().unwrap();
        let item = sample_item();
        let uses =
            crate::licence::decide(&item, terms.source("zenodo").unwrap(), &Default::default());
        let mut rec = ItemRecord {
            item,
            uses,
            terms_url: "https://zenodo.org".into(),
            terms_checked: "2026-12-26".into(),
            added_at: 1,
            picked_by: "hand-picked".into(),
            files: vec![],
            taught: vec![],
            skipped: Vec::new(),
        };
        rec.files.push(StoredFile {
            name: "a.txt".into(),
            url: "https://zenodo.org/a".into(),
            format: "txt".into(),
            bytes: 5,
            sha256: sha.clone(),
            source_checksum: None,
            checksum_verified: false,
            path: rel.clone(),
            fetched_at: 1,
        });
        s.save(&rec).unwrap();
        assert_eq!(s.load("zenodo", "123").unwrap(), rec);
        assert_eq!(s.read_file(&rec.files[0]).unwrap(), b"hello");
        assert_eq!(s.list().len(), 1);
        let mut bad = rec.files[0].clone();
        bad.path = "../../etc/passwd".into();
        assert_eq!(s.read_file(&bad).unwrap_err().0, "store_corrupt");
        assert_eq!(s.sweep(), 1, "the .other copy is not referenced");
        s.forget("zenodo", "123").unwrap();
        assert_eq!(s.load("zenodo", "123").unwrap_err().0, "not_found");
        assert_eq!(s.sweep(), 1);
        assert_eq!(s.item_path("../x", "1").unwrap_err().0, "bad_source");
        let _ = fs::remove_dir_all(&root);
    }
}
