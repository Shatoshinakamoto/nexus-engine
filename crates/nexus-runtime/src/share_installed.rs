//! File: crates/nexus-runtime/src/share_installed.rs
//!
//! Security summary: CWE-20, CWE-22, CWE-59, CWE-345, CWE-367, CWE-377, CWE-400, CWE-732, NIST SI-7, SI-10 (details
//! below).
//!
//! Purpose: the files behind "My community items" (community sharing hub plan rows CSH-46 and CSH-48): which items
//! are installed, the signed manifest of each, checked reads and copies of their files, and the record of what was
//! made from which item. `share_use` holds the routes and decides what is done with them.
//!
//! Files in `<swarm folder>/share/`:
//! - `installed/<manifest CID>/`: the content of an item, written by the fetch routes. Read only here.
//! - `manifests/<manifest CID>.json`: the signed manifest of an installed item, byte for byte as it was published. An
//!   item stays usable, and can still be checked, when it is no longer in the local list (owner-only file).
//! - `used.json`: which quorums, skills and models were made from which item ([`Uses`], owner-only file). Adapters are
//!   not in it: the store of adapter generations knows them (`adapter_generations::HubOrigin`).
//! - `skills/<name>/`: the copy of a skill that is in use; `skills-kept/<name>-<time>/`: a copy that the person had
//!   changed when the skill was stopped or replaced.
//! - `.use-<random>/`: a private working folder, deleted when its job ends.
//!
//! Inputs/outputs and trust boundaries: item content and manifests come from strangers (UNTRUSTED until they match the
//! publisher's signature and the signed hashes); the folders belong to the person, who may change files in them.
//!
//! Security controls:
//! - Integrity (CWE-345, NIST SI-7): a manifest is verified on every read and must have the CID it is filed under; a
//!   file counts only with the signed size and SHA-256. The hash is taken from the same bytes that are used (one open
//!   file, one pass), so a file cannot be swapped between the check and the use (CWE-367).
//! - Paths (CWE-22, CWE-59): folders are named by a parsed CID or a checked name; file paths come from the verified
//!   manifest, whose segments are allow-listed; links are never followed.
//! - Files (CWE-732, CWE-377): everything written here is owner-only from the first byte; copies are not executable.
//! - Input validation (CWE-20, NIST SI-10): every record of `used.json` is checked again when it is read.
//! - Resource limits (CWE-400): bounded lists, file sizes and record counts; hashing with a fixed buffer.
//!
//! Dependencies: nexus-share (manifest, CID, package kinds), nexus-pq-sign (signature policy, private files), sha2,
//! hex, ring (random folder names), serde. No new third-party package.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use nexus_share::cid::{Cid, CODEC_RAW};
use nexus_share::kinds::Kind;
use nexus_share::manifest::{slug_ok, FileEntry, Verified, MAX_MANIFEST};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::share_hub::{read_small, write_private};
use crate::share_routes::{index_path, share_root};

/// Most installed items listed in one answer (the newest ones).
pub(crate) const MAX_ITEMS: usize = 200;
/// Most folders looked at in `installed/`.
const MAX_FOLDERS: usize = 2_000;
/// Most records in `used.json`.
const MAX_RECORDS: usize = 600;
/// Largest `used.json` read.
const MAX_USED_FILE: usize = 1 << 20;
/// `format` of `used.json`.
const USED_FORMAT: &str = "nexus-share-used-v1";
/// Start of the name that a model from the community is served under.
pub(crate) const MODEL_PREFIX: &str = "hub--";

/// The canonical text of a manifest CID, or `None` when `s` is not one (CWE-20).
pub(crate) fn item_cid(s: &str) -> Option<String> {
    let c = Cid::parse(s).ok()?;
    (c.codec == CODEC_RAW && c.to_string() == s).then(|| s.to_string())
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The folder of the item `cid` (a checked CID).
pub(crate) fn installed_dir(share: &Path, cid: &str) -> PathBuf {
    share.join("installed").join(cid)
}

/// True for a real folder; a link to one is not (CWE-59).
pub(crate) fn real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

fn manifest_file(share: &Path, cid: &str) -> PathBuf {
    share.join("manifests").join(format!("{cid}.json"))
}

/// Milliseconds since 1970 of the last change.
pub(crate) fn changed_ms(m: &std::fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A signed manifest and the exact bytes that were signed.
pub(crate) struct Signed {
    pub(crate) v: Verified,
    pub(crate) bytes: Vec<u8>,
}

/// Checks `bytes` as the manifest with the CID `cid`.
fn check_manifest(bytes: Vec<u8>, cid: &str) -> Result<Signed, String> {
    let v = nexus_share::manifest::verify_bytes(&bytes, nexus_pq_sign::hybrid::Policy::from_env())?;
    // SECURITY: a file or a row filed under this item must be this item's manifest, not another valid one (CWE-345).
    if v.manifest_cid.to_string() != cid {
        return Err("wrong_manifest".into());
    }
    Ok(Signed { v, bytes })
}

/// The signed manifest of `cid`: the copy kept with an installed item, else the one in the local list.
///
/// # Errors
/// `bad_cid`; codes of the reader, the list and the signature check when one is there but cannot be used.
///
/// # Security
/// Verified on every read, and it must have the CID that was asked for (CWE-345).
pub(crate) fn signed_manifest(swarm_dir: &Path, cid: &str) -> Result<Option<Signed>, String> {
    let cid = item_cid(cid).ok_or("bad_cid")?;
    let kept = read_small(&manifest_file(&share_root(swarm_dir), &cid), MAX_MANIFEST);
    if let Ok(Some(b)) = kept {
        // A damaged copy is not the end: the list may still hold the item.
        if let Ok(s) = check_manifest(b, &cid) {
            return Ok(Some(s));
        }
    }
    let index = index_path(swarm_dir);
    if !index.exists() {
        return Ok(None);
    }
    nexus_share::index::Index::open(&index)?
        .manifest(&cid)?
        .map(|b| check_manifest(b, &cid))
        .transpose()
}

/// Keeps the signed manifest of an installed item; does nothing when the item is not installed or the copy is there.
///
/// # Errors
/// Signature codes, `write_failed`.
///
/// # Security
/// Verified before it is written, and filed under its own CID (CWE-345, CWE-22).
pub(crate) fn keep_manifest(swarm_dir: &Path, bytes: &[u8]) -> Result<(), String> {
    let v = nexus_share::manifest::verify_bytes(bytes, nexus_pq_sign::hybrid::Policy::from_env())?;
    let share = share_root(swarm_dir);
    let cid = v.manifest_cid.to_string();
    let to = manifest_file(&share, &cid);
    if !real_dir(&installed_dir(&share, &cid))
        || read_small(&to, MAX_MANIFEST).is_ok_and(|b| b.as_deref() == Some(bytes))
    {
        return Ok(());
    }
    write_private(&to, bytes)
}

/// Deletes the kept manifest of an item that was removed.
pub(crate) fn forget_manifest(share: &Path, cid: &str) {
    let _ = std::fs::remove_file(manifest_file(share, cid));
}

/// One installed item.
pub(crate) struct Item {
    pub(crate) cid: String,
    pub(crate) signed: Signed,
    /// Sum of the signed file sizes.
    pub(crate) bytes: u64,
    /// Unix seconds: when its folder was last changed.
    pub(crate) installed_at: u64,
    pub(crate) dir: PathBuf,
}

/// The installed items, the newest first, and whether there are more than [`MAX_ITEMS`].
///
/// A folder without a readable signed manifest is left out: nothing is known about it that could be shown as true. It
/// can still be removed by its CID.
pub(crate) fn installed_items(swarm_dir: &Path) -> (Vec<Item>, bool) {
    let root = share_root(swarm_dir).join("installed");
    let mut found: Vec<(u64, String, PathBuf)> = std::fs::read_dir(&root)
        .into_iter()
        .flatten()
        .flatten()
        .take(MAX_FOLDERS)
        .filter_map(|e| {
            let cid = item_cid(e.file_name().to_str()?)?;
            // SECURITY: the entry's own facts, so a link is not an item (CWE-59).
            let m = std::fs::symlink_metadata(e.path()).ok()?;
            m.is_dir().then(|| (changed_ms(&m) / 1000, cid, e.path()))
        })
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let more = found.len() > MAX_ITEMS;
    let items = found
        .into_iter()
        .take(MAX_ITEMS)
        .filter_map(|(installed_at, cid, dir)| {
            let signed = signed_manifest(swarm_dir, &cid).ok().flatten()?;
            Some(Item {
                bytes: signed.v.manifest.files.iter().map(|f| f.bytes).sum(),
                cid,
                signed,
                installed_at,
                dir,
            })
        })
        .collect();
    (items, more)
}

/// Where the signed file `f` of an item lies below `dir`.
pub(crate) fn content_path(dir: &Path, f: &FileEntry) -> PathBuf {
    // SECURITY: `Manifest::check` has allow-listed every segment of the path (no `..`, no separators, CWE-22).
    f.path.split('/').fold(dir.to_path_buf(), |p, s| p.join(s))
}

/// Reads the signed file `f` below `dir` once and hands every piece to `sink`; fails unless the whole file has the
/// signed size and hash.
///
/// # Errors
/// `files_changed`, or the error of `sink`.
///
/// # Security
/// The bytes that are hashed are the bytes that `sink` gets (CWE-367). What `sink` made must be thrown away when this
/// fails. A link or a special file is never opened (CWE-59); at most the signed size is read (CWE-400).
fn stream_checked(
    dir: &Path,
    f: &FileEntry,
    mut sink: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let changed = |_| "files_changed".to_string();
    let path = content_path(dir, f);
    let listed = std::fs::symlink_metadata(&path).map_err(changed)?;
    if !listed.is_file() || listed.len() != f.bytes {
        return Err("files_changed".into());
    }
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: refuse a link that replaced the file since the look above (CWE-59, CWE-367).
        open.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = open.open(&path).map_err(changed)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(changed)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > f.bytes {
            return Err("files_changed".into());
        }
        hash.update(&buf[..n]);
        sink(&buf[..n])?;
    }
    if total != f.bytes || hex::encode(hash.finalize()) != f.sha256 {
        return Err("files_changed".into());
    }
    Ok(())
}

/// The bytes of the signed file `f`, checked. The caller has checked `f.bytes` against its own limit.
///
/// # Errors
/// `files_changed`.
pub(crate) fn read_checked(dir: &Path, f: &FileEntry) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    stream_checked(dir, f, |b| {
        out.extend_from_slice(b);
        Ok(())
    })?;
    Ok(out)
}

/// Where the files of an item can be read on this computer.
pub(crate) enum ItemFiles {
    /// The installed copy.
    Installed(PathBuf),
    /// The blocks that this computer passes on to others.
    Blocks(std::sync::Arc<nexus_share::blocks::DiskBlocks>),
    Nowhere,
}

impl ItemFiles {
    /// Looks for the item `cid` (a checked CID).
    ///
    /// The block store is opened only when its folder exists: looking at a listing never creates it.
    pub(crate) fn of(swarm_dir: &Path, cid: &str) -> Self {
        let dir = installed_dir(&share_root(swarm_dir), cid);
        if real_dir(&dir) {
            return Self::Installed(dir);
        }
        if !crate::share_node::store_dir(swarm_dir).is_dir() {
            return Self::Nowhere;
        }
        crate::share_node::open_store(swarm_dir, crate::share_node::DEFAULT_STORE_BYTES)
            .map_or(Self::Nowhere, Self::Blocks)
    }

    /// The bytes of the signed file `f`, checked; `None` when they are not on this computer or are more than `max`.
    ///
    /// # Errors
    /// `files_changed`: the installed copy is not the signed file any more.
    ///
    /// # Security
    /// Size and hash are the signed ones, whichever place the bytes come from (CWE-345), and nothing larger than `max`
    /// is read (CWE-400).
    pub(crate) fn read(&self, f: &FileEntry, max: u64) -> Result<Option<Vec<u8>>, String> {
        match self {
            _ if f.bytes > max => Ok(None),
            Self::Installed(dir) => read_checked(dir, f).map(Some),
            Self::Blocks(s) => Ok(nexus_share::blocks::read_listed(s.as_ref(), f, max)),
            Self::Nowhere => Ok(None),
        }
    }
}

/// Checks the signed file `f` without keeping it.
///
/// # Errors
/// `files_changed`.
pub(crate) fn check_file(dir: &Path, f: &FileEntry) -> Result<(), String> {
    stream_checked(dir, f, |_| Ok(()))
}

/// Copies the signed file `f` to the new file `to`, checked. A failed copy is deleted.
///
/// # Errors
/// `files_changed`, `write_failed`.
///
/// # Security
/// Owner-only and not executable, whatever the source file allowed (CWE-732); `to` must not exist (CWE-59).
pub(crate) fn copy_checked(dir: &Path, f: &FileEntry, to: &Path) -> Result<(), String> {
    let mut out =
        nexus_pq_sign::key_file::create_private(to).map_err(|_| "write_failed".to_string())?;
    let r = stream_checked(dir, f, |b| {
        out.write_all(b).map_err(|_| "write_failed".to_string())
    })
    .and_then(|()| out.sync_all().map_err(|_| "write_failed".to_string()));
    drop(out);
    if r.is_err() {
        let _ = std::fs::remove_file(to);
    }
    r
}

/// A new owner-only folder in the share folder, deleted with everything in it when this value is dropped.
pub(crate) struct WorkDir(PathBuf);

impl WorkDir {
    /// # Errors
    /// `write_failed`.
    ///
    /// # Security
    /// 128 random bits in the name, and never an existing folder (CWE-377, CWE-379). It is on the same drive as the
    /// installed items, so a finished folder can be renamed into place.
    pub(crate) fn new(share: &Path) -> Result<Self, String> {
        use ring::rand::SecureRandom;
        let mut r = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut r)
            .map_err(|_| "write_failed")?;
        std::fs::create_dir_all(share).map_err(|_| "write_failed")?;
        let p = share.join(format!(".use-{}", hex::encode(r)));
        new_private_dir(&p)?;
        Ok(Self(p))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Makes the new folder `p`, readable by its owner only.
///
/// # Errors
/// `write_failed` (also when it exists).
pub(crate) fn new_private_dir(p: &Path) -> Result<(), String> {
    std::fs::create_dir(p).map_err(|_| "write_failed")?;
    // SECURITY: private before anything is in it (CWE-732).
    nexus_pq_sign::key_file::lock_new_dir(p, false).map_err(|_| {
        let _ = std::fs::remove_dir(p);
        "write_failed".to_string()
    })
}

/// A file that one use of a model put into the models folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Placed {
    /// Its name in the models folder.
    pub(crate) file: String,
    /// Size and change time when it was put there. With other values it is not the same file any more.
    pub(crate) bytes: u64,
    pub(crate) changed_ms: u64,
}

/// What was made from one item: a quorum, a skill folder or served models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UseRecord {
    /// The item.
    pub(crate) cid: String,
    /// `quorum`, `skill` or `model`.
    pub(crate) kind: Kind,
    /// The publisher's key. Only the same publisher's package of the same name may take the place of this one.
    pub(crate) publisher: String,
    pub(crate) package: String,
    /// The id of the quorum, the name of the skill folder, or the name (or start of the names) of the models.
    pub(crate) name: String,
    /// SHA-256 of the quorum as it was saved, to notice later changes by the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sha256: Option<String>,
    /// Model files put into the models folder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) files: Vec<Placed>,
}

impl UseRecord {
    /// True when every field has the form that this module writes (CWE-20). The names become a folder, a quorum id or
    /// a file in the models folder, so an edited record must not name anything else (CWE-22).
    fn valid(&self) -> bool {
        let name_ok = match self.kind {
            Kind::Quorum | Kind::Skill => slug_ok(&self.name, 64),
            Kind::Model => self
                .name
                .strip_prefix(MODEL_PREFIX)
                .is_some_and(|n| slug_ok(n, 64)),
            _ => false,
        };
        name_ok
            && item_cid(&self.cid).is_some()
            && hex64(&self.publisher)
            && slug_ok(&self.package, 64)
            && self.sha256.as_deref().is_none_or(hex64)
            && self.files.len() <= nexus_share::manifest::MAX_FILES
            && self
                .files
                .iter()
                .all(|p| p.file.starts_with(MODEL_PREFIX) && nexus_share::unixfs::name_ok(&p.file))
    }

    /// True for another version (or the same one) of the package that `v` is.
    pub(crate) fn same_package(&self, v: &Verified) -> bool {
        self.kind == v.manifest.kind
            && self.publisher == v.publisher_key
            && self.package == v.manifest.name
    }
}

/// The content of `used.json`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UsedFile {
    format: String,
    uses: Vec<UseRecord>,
}

/// The record of what was made from which item.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Uses(pub(crate) Vec<UseRecord>);

impl Uses {
    fn path(share: &Path) -> PathBuf {
        share.join("used.json")
    }

    /// Reads the record; a missing file is an empty one.
    ///
    /// # Errors
    /// `used_unreadable`: damaged, or with a record that this module did not write. Nothing is used or stopped until
    /// the person has looked at the file, because the record says which files may be replaced and deleted (fail closed,
    /// CWE-636).
    pub(crate) fn load(share: &Path) -> Result<Self, String> {
        let bad = || "used_unreadable".to_string();
        let Some(b) = read_small(&Self::path(share), MAX_USED_FILE).map_err(|_| bad())? else {
            return Ok(Self::default());
        };
        let f: UsedFile = serde_json::from_slice(&b).map_err(|_| bad())?;
        if f.format != USED_FORMAT
            || f.uses.len() > MAX_RECORDS
            || !f.uses.iter().all(UseRecord::valid)
        {
            return Err(bad());
        }
        Ok(Self(f.uses))
    }

    /// # Errors
    /// `no_room` for more than [`MAX_RECORDS`] records, `write_failed`.
    pub(crate) fn save(&self, share: &Path) -> Result<(), String> {
        if self.0.len() > MAX_RECORDS {
            return Err("no_room".into());
        }
        let f = UsedFile {
            format: USED_FORMAT.into(),
            uses: self.0.clone(),
        };
        let b = serde_json::to_vec_pretty(&f).map_err(|_| "write_failed")?;
        write_private(&Self::path(share), &b)
    }

    /// What was made from the item `cid`.
    pub(crate) fn of(&self, cid: &str) -> Option<&UseRecord> {
        self.0.iter().find(|u| u.cid == cid)
    }

    /// The record that holds `name` for this kind.
    pub(crate) fn holder(&self, kind: Kind, name: &str) -> Option<&UseRecord> {
        self.0.iter().find(|u| u.kind == kind && u.name == name)
    }

    /// Adds `rec` in place of any record of the same item or the same name.
    pub(crate) fn put(&mut self, rec: UseRecord) {
        self.0
            .retain(|u| u.cid != rec.cid && !(u.kind == rec.kind && u.name == rec.name));
        self.0.push(rec);
    }

    pub(crate) fn drop_item(&mut self, cid: &str) {
        self.0.retain(|u| u.cid != cid);
    }
}

/// Signed, installed items for the tests of this module and of `share_use`.
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use nexus_share::publish::{pack, InstallLimits, PackOptions};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    /// A scratch folder that stands for the swarm folder of a person; deleted on drop.
    pub(crate) struct Scratch(pub(crate) PathBuf);

    impl Scratch {
        pub(crate) fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("nexus-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Packs `files`, signs them with the key kept in `<scratch>/<key>` and installs the package the way a fetch does.
    pub(crate) fn install(
        d: &Scratch,
        key: &str,
        kind: Kind,
        name: &str,
        version: &str,
        files: &[(&str, &[u8])],
    ) -> Signed {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let (src, out) = (d.0.join(format!("src{n}")), d.0.join(format!("package{n}")));
        for (path, data) in files {
            let to = src.join(path);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(to, data).unwrap();
        }
        let o = PackOptions {
            kind,
            name: name.into(),
            version: version.into(),
            title: "A test item".into(),
            summary: "Made by a test.".into(),
            licence: "MIT".into(),
            categories: vec![],
            tags: vec![],
            readme: None,
            publisher: None,
            parent: None,
            pointer_only: false,
            source_urls: vec![],
            mature: false,
            apply_redaction: false,
            created_at: String::new(),
        };
        let p = pack(&src, &out, &o, &d.0.join(key), false, false).unwrap();
        let bytes = std::fs::read(out.join("manifest.json")).unwrap();
        let to = installed_dir(&share_root(&d.0), &p.manifest_cid);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        let car = std::fs::File::open(out.join("content.car")).unwrap();
        let v = nexus_share::publish::install(
            &bytes,
            car,
            &to,
            nexus_pq_sign::hybrid::Policy::default(),
            InstallLimits::default(),
        )
        .unwrap();
        Signed { v, bytes }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::{install, Scratch};
    use super::*;

    fn prompt(d: &Scratch, key: &str, name: &str, version: &str) -> Signed {
        install(
            d,
            key,
            Kind::Prompt,
            name,
            version,
            &[("prompt.md", b"Say hello.")],
        )
    }

    fn cid(s: &Signed) -> String {
        s.v.manifest_cid.to_string()
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn only_the_address_of_a_manifest_names_an_item() {
        let good = Cid::of(CODEC_RAW, b"x").to_string();
        assert_eq!(item_cid(&good), Some(good.clone()));
        let folder = Cid::of(nexus_share::cid::CODEC_DAG_PB, b"x").to_string();
        for bad in [
            "",
            ".",
            "..",
            "../x",
            &folder,
            &good.to_uppercase(),
            &format!("{good} "),
            &good[..58],
        ] {
            assert_eq!(item_cid(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_manifest_of_an_installed_item_is_kept_and_checked_on_every_read() {
        let d = Scratch::new("installed-manifest");
        let share = share_root(&d.0);
        let a = prompt(&d, "key-a", "hello", "1.0.0");
        assert!(signed_manifest(&d.0, &cid(&a)).unwrap().is_none());
        keep_manifest(&d.0, &a.bytes).unwrap();
        let got = signed_manifest(&d.0, &cid(&a)).unwrap().unwrap();
        assert_eq!(got.bytes, a.bytes);
        assert_eq!(got.v.publisher_key, a.v.publisher_key);
        #[cfg(unix)]
        assert_eq!(mode(&manifest_file(&share, &cid(&a))), 0o600);

        // SECURITY: another valid manifest filed under this address is not this item (CWE-345).
        let b = prompt(&d, "key-b", "hello", "1.0.0");
        std::fs::write(manifest_file(&share, &cid(&a)), &b.bytes).unwrap();
        assert!(signed_manifest(&d.0, &cid(&a)).unwrap().is_none());
        // The next install or use puts it right.
        keep_manifest(&d.0, &a.bytes).unwrap();
        assert!(signed_manifest(&d.0, &cid(&a)).unwrap().is_some());
        // SECURITY: one changed byte in a signed text (CWE-345).
        let text = String::from_utf8(a.bytes.clone()).unwrap();
        assert!(keep_manifest(&d.0, text.replace("1.0.0", "1.0.1").as_bytes()).is_err());

        // Nothing is kept for an item that is not installed.
        std::fs::remove_dir_all(installed_dir(&share, &cid(&b))).unwrap();
        keep_manifest(&d.0, &b.bytes).unwrap();
        assert!(!manifest_file(&share, &cid(&b)).exists());
        forget_manifest(&share, &cid(&a));
        assert!(!manifest_file(&share, &cid(&a)).exists());
        assert_eq!(
            signed_manifest(&d.0, "../x").err().as_deref(),
            Some("bad_cid")
        );
    }

    #[test]
    fn only_real_installed_items_are_listed() {
        let d = Scratch::new("installed-list");
        let share = share_root(&d.0);
        let (a, b) = (
            prompt(&d, "key-a", "first", "1.0.0"),
            prompt(&d, "key-a", "second", "1.0.0"),
        );
        for s in [&a, &b] {
            keep_manifest(&d.0, &s.bytes).unwrap();
        }
        // A folder with another name, and one that nothing is known about.
        std::fs::create_dir_all(share.join("installed/notes")).unwrap();
        let unknown = Cid::of(CODEC_RAW, b"unknown").to_string();
        std::fs::create_dir_all(installed_dir(&share, &unknown)).unwrap();
        #[cfg(unix)]
        {
            // SECURITY: a link is no item, whatever it points to (CWE-59).
            let link = Cid::of(CODEC_RAW, b"link").to_string();
            let c = prompt(&d, "key-a", "third", "1.0.0");
            keep_manifest(&d.0, &c.bytes).unwrap();
            let real = d.0.join("elsewhere");
            std::fs::rename(installed_dir(&share, &cid(&c)), &real).unwrap();
            std::os::unix::fs::symlink(&real, installed_dir(&share, &cid(&c))).unwrap();
            std::os::unix::fs::symlink(&real, installed_dir(&share, &link)).unwrap();
            // The newest first.
            let hour = std::time::Duration::from_secs(3600);
            let t = std::fs::FileTimes::new().set_modified(SystemTime::now() - hour);
            std::fs::File::open(installed_dir(&share, &cid(&b)))
                .unwrap()
                .set_times(t)
                .unwrap();
        }
        let (items, more) = installed_items(&d.0);
        assert!(!more);
        let mut names: Vec<&str> = items
            .iter()
            .map(|i| i.signed.v.manifest.name.as_str())
            .collect();
        #[cfg(unix)]
        assert_eq!(names, ["first", "second"]);
        names.sort_unstable();
        assert_eq!(names, ["first", "second"]);
        assert_eq!(items[0].bytes, 10);
        assert!(items[0].installed_at > 1_700_000_000);
    }

    #[test]
    fn a_file_counts_only_as_it_was_signed() {
        let d = Scratch::new("installed-files");
        let a = prompt(&d, "key-a", "hello", "1.0.0");
        let dir = installed_dir(&share_root(&d.0), &cid(&a));
        let f = &a.v.manifest.files[0];
        let file = content_path(&dir, f);
        assert_eq!(read_checked(&dir, f).unwrap(), b"Say hello.");
        let copy = d.0.join("copy");
        copy_checked(&dir, f, &copy).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"Say hello.");
        #[cfg(unix)]
        assert_eq!(mode(&copy), 0o600);
        // SECURITY: never over something that exists (CWE-59).
        std::fs::write(&copy, "mine").unwrap();
        assert_eq!(copy_checked(&dir, f, &copy).unwrap_err(), "write_failed");
        assert_eq!(std::fs::read(&copy).unwrap(), b"mine");
        std::fs::remove_file(&copy).unwrap();

        // SECURITY: another text of the same length, a longer one, a shorter one, none at all (CWE-494).
        for changed in ["Say Hello.", "Say hello. And more.", "Say", ""] {
            std::fs::write(&file, changed).unwrap();
            assert_eq!(read_checked(&dir, f).unwrap_err(), "files_changed");
            assert_eq!(copy_checked(&dir, f, &copy).unwrap_err(), "files_changed");
            assert!(!copy.exists(), "no half copy stays");
        }
        std::fs::remove_file(&file).unwrap();
        assert_eq!(check_file(&dir, f).unwrap_err(), "files_changed");
        #[cfg(unix)]
        {
            // SECURITY: a link to a file with the right bytes is not the installed file (CWE-59).
            std::fs::write(d.0.join("same"), "Say hello.").unwrap();
            std::os::unix::fs::symlink(d.0.join("same"), &file).unwrap();
            assert_eq!(check_file(&dir, f).unwrap_err(), "files_changed");
        }
    }

    #[test]
    fn a_working_folder_is_private_and_goes_away() {
        let d = Scratch::new("installed-work");
        let (one, two) = (WorkDir::new(&d.0).unwrap(), WorkDir::new(&d.0).unwrap());
        assert_ne!(one.path(), two.path());
        std::fs::create_dir(one.path().join("sub")).unwrap();
        std::fs::write(one.path().join("sub/file"), "x").unwrap();
        #[cfg(unix)]
        assert_eq!(mode(one.path()), 0o700);
        let p = one.path().to_path_buf();
        drop(one);
        assert!(!p.exists() && two.path().exists());
        assert!(
            new_private_dir(two.path()).is_err(),
            "never an existing folder"
        );
    }

    fn rec(cid: &str, kind: Kind, name: &str) -> UseRecord {
        UseRecord {
            cid: cid.into(),
            kind,
            publisher: "a".repeat(64),
            package: "pack".into(),
            name: name.into(),
            sha256: None,
            files: vec![],
        }
    }

    #[test]
    fn the_record_of_uses_is_checked_on_every_read() {
        let d = Scratch::new("installed-uses");
        let c = |n: u32| Cid::of(CODEC_RAW, &n.to_le_bytes()).to_string();
        assert_eq!(
            Uses::load(&d.0).unwrap(),
            Uses::default(),
            "no file, no uses"
        );
        let mut u = Uses::default();
        u.put(rec(&c(1), Kind::Skill, "tidy-names"));
        u.put(rec(&c(2), Kind::Quorum, "hub-pack-0a0b0c0d"));
        let mut m = rec(&c(3), Kind::Model, "hub--pack");
        m.files.push(Placed {
            file: "hub--pack.nexus".into(),
            bytes: 5,
            changed_ms: 6,
        });
        u.put(m);
        u.save(&d.0).unwrap();
        assert_eq!(Uses::load(&d.0).unwrap(), u);
        #[cfg(unix)]
        assert_eq!(mode(&d.0.join("used.json")), 0o600);
        // One record for an item, and one for a name.
        u.put(rec(&c(1), Kind::Skill, "other-name"));
        u.put(rec(&c(4), Kind::Quorum, "hub-pack-0a0b0c0d"));
        assert_eq!(u.0.len(), 3);
        assert_eq!(u.of(&c(1)).unwrap().name, "other-name");
        assert!(u.of(&c(2)).is_none());
        assert_eq!(
            u.holder(Kind::Quorum, "hub-pack-0a0b0c0d").unwrap().cid,
            c(4)
        );
        assert!(u.holder(Kind::Skill, "hub-pack-0a0b0c0d").is_none());
        u.drop_item(&c(4));
        assert_eq!(u.0.len(), 2);

        // SECURITY: the record names files that may be replaced and deleted, so one odd entry is enough to refuse all
        // of it (CWE-20, CWE-22, CWE-636).
        let good = serde_json::to_value(rec(&c(3), Kind::Model, "hub--pack")).unwrap();
        let placed = |file: &str| serde_json::json!([{"file": file, "bytes": 1, "changed_ms": 1}]);
        let write = |v: &serde_json::Value| {
            let f = serde_json::json!({"format": USED_FORMAT, "uses": [v]});
            std::fs::write(d.0.join("used.json"), f.to_string()).unwrap();
            Uses::load(&d.0)
        };
        assert!(write(&good).is_ok());
        for (field, value) in [
            ("name", serde_json::json!("pack")),
            ("name", serde_json::json!("hub--../x")),
            ("name", serde_json::json!("hub--")),
            ("kind", serde_json::json!("lora")),
            ("kind", serde_json::json!("skill")),
            ("cid", serde_json::json!("../x")),
            ("publisher", serde_json::json!("A".repeat(64))),
            ("package", serde_json::json!("Not A Slug")),
            ("sha256", serde_json::json!("12")),
            ("files", placed("mine.nexus")),
            ("files", placed("hub--a/../../x")),
            ("files", placed("hub--a\\x")),
            ("more", serde_json::json!(1)),
        ] {
            let mut v = good.clone();
            v[field] = value.clone();
            assert_eq!(write(&v).unwrap_err(), "used_unreadable", "{field} {value}");
        }
        for text in ["", "[]", "{\"format\":\"nexus-share-used-v2\",\"uses\":[]}"] {
            std::fs::write(d.0.join("used.json"), text).unwrap();
            assert_eq!(Uses::load(&d.0).unwrap_err(), "used_unreadable", "{text}");
        }
        let many = Uses(
            (0..=MAX_RECORDS as u32)
                .map(|n| rec(&c(n), Kind::Skill, &format!("s{n}")))
                .collect(),
        );
        assert_eq!(many.save(&d.0).unwrap_err(), "no_room");
    }

    #[test]
    fn only_the_same_key_and_name_is_the_same_package() {
        let d = Scratch::new("installed-same");
        let (one, two, other) = (
            prompt(&d, "key-a", "hello", "1.0.0"),
            prompt(&d, "key-a", "hello", "2.0.0"),
            prompt(&d, "key-b", "hello", "1.0.0"),
        );
        let mut r = rec(&cid(&one), Kind::Prompt, "x");
        r.publisher.clone_from(&one.v.publisher_key);
        r.package = "hello".into();
        assert!(r.same_package(&one.v) && r.same_package(&two.v));
        assert!(!r.same_package(&other.v), "another key");
        r.package = "hullo".into();
        assert!(!r.same_package(&one.v));
    }
}
