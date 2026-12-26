// =============================================================================
// File: crates/nexus-share/src/blocks.rs
// Purpose: block stores for peer fetch and seeding (plan row CSH-12): the `Blocks` trait that the fetch engine
//          and the block server use, an in-memory store, and an on-disk store that keeps verified IPFS blocks by
//          CID so a download can resume after a restart and a finished package can be seeded to other peers.
// Inputs / trust boundaries: blocks from peers (UNTRUSTED until re-hashed against their CID); the store folder
//          (local, owner-only).
// Outputs: verified blocks.
// Security controls:
//   - CWE-345 / NIST SI-7: every block is hashed against its CID before it is written, and again when it is read
//     back from disk (a changed file on disk is treated as missing and removed).
//   - CWE-22: file names are the CID's base32 text (`[a-z2-7]`, fixed prefix `b`), never a name from a peer.
//   - CWE-367 / CWE-377: writes go to a unique temp file in the same folder, then rename; the folder is created
//     owner-only (0700 on Unix) and must not be a symlink (CWE-59).
//   - CWE-400 / CWE-770: per-block cap (`MAX_BLOCK`) and a total byte cap set by the caller (the seeding cap of
//     plan decision CSH-D3, 20 GB by default in the app). When it is reached, whole items that nobody asked for
//     lately make room; pledged items stay (CSH-52).
// Dependencies: crate::cid, crate::car (MemStore), crate::unixfs (BlockSource), sha2, hex.
// =============================================================================

//! Verified block stores (memory and disk) for fetch, resume and seeding.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cid::Cid;

/// Largest block accepted (UnixFS leaves are 256 KiB; dag-pb nodes stay far below 1 MiB).
pub const MAX_BLOCK: usize = 1 << 20;

/// Something that holds verified blocks.
pub trait Blocks: Send + Sync {
    /// True when the block is held.
    fn has(&self, cid: &Cid) -> bool;
    /// The block, verified against its CID, or `None`.
    fn read(&self, cid: &Cid) -> Option<Vec<u8>>;
    /// Stores a block after checking it against its CID.
    ///
    /// # Errors
    /// `bad_block`, `block_too_big`, `store_full`, `write_failed`.
    fn write(&self, cid: &Cid, block: &[u8]) -> Result<(), String>;
}

fn check(cid: &Cid, block: &[u8]) -> Result<(), String> {
    if block.len() > MAX_BLOCK {
        return Err("block_too_big".into());
    }
    // SECURITY: content addressing; the CID is the only trusted part (CWE-345).
    if !cid.verify_block(block) {
        return Err("bad_block".into());
    }
    Ok(())
}

/// Copies every block of the CAR file read from `car` into `store` (seeding a packed or installed package,
/// CSH-12). Each block is checked against its CID twice: by the CAR reader and by `store.write`.
///
/// Returns the root CID and the number of blocks written.
///
/// # Errors
/// CAR reader codes (`bad_car`, `too_big`, `too_many_blocks`, ...), `missing_block`, and the `write` codes
/// (`store_full` when the seeding cap is reached).
pub fn seed_car<R: std::io::Read>(
    store: &dyn Blocks,
    car: R,
    lim: crate::car::ReadLimits,
) -> Result<(Cid, usize), String> {
    let (root, mem) = crate::car::read_car(car, lim)?;
    for c in mem.order() {
        let b = crate::unixfs::BlockSource::get(&mem, c).ok_or("missing_block")?;
        store.write(c, b)?;
    }
    Ok((root, mem.len()))
}

/// Blocks in memory (tests, small items).
#[derive(Debug, Default)]
pub struct MemBlocks {
    map: std::sync::RwLock<HashMap<Cid, Vec<u8>>>,
    max_bytes: u64,
    used: AtomicU64,
}

impl MemBlocks {
    /// A store that holds at most `max_bytes`.
    pub fn new(max_bytes: u64) -> Self {
        Self {
            map: std::sync::RwLock::default(),
            max_bytes,
            used: AtomicU64::new(0),
        }
    }

    /// Copies every block into a [`crate::car::MemStore`] (for `unpack` / CAR export).
    pub fn to_mem_store(&self) -> crate::car::MemStore {
        use crate::unixfs::BlockSink;
        let mut m = crate::car::MemStore::default();
        for (c, b) in self.map.read().unwrap_or_else(|p| p.into_inner()).iter() {
            let _ = m.put(c, b);
        }
        m
    }
}

impl Blocks for MemBlocks {
    fn has(&self, cid: &Cid) -> bool {
        self.map
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(cid)
    }
    fn read(&self, cid: &Cid) -> Option<Vec<u8>> {
        self.map
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(cid)
            .cloned()
    }
    fn write(&self, cid: &Cid, block: &[u8]) -> Result<(), String> {
        check(cid, block)?;
        let mut m = self.map.write().unwrap_or_else(|p| p.into_inner());
        if m.contains_key(cid) {
            return Ok(());
        }
        let used = self.used.load(Ordering::Relaxed);
        if used + block.len() as u64 > self.max_bytes {
            return Err("store_full".into());
        }
        self.used.fetch_add(block.len() as u64, Ordering::Relaxed);
        m.insert(*cid, block.to_vec());
        Ok(())
    }
}

/// Blocks on disk, one file per block named by its CID.
#[derive(Debug)]
pub struct DiskBlocks {
    dir: PathBuf,
    max_bytes: AtomicU64,
    used: AtomicU64,
    seq: AtomicU64,
}

impl DiskBlocks {
    /// Opens (or creates, owner-only) the store folder and counts what it holds.
    ///
    /// # Errors
    /// `store_open_failed`, `store_is_link`.
    pub fn open(dir: &Path, max_bytes: u64) -> Result<Self, String> {
        if let Ok(m) = std::fs::symlink_metadata(dir) {
            // SECURITY: never follow a planted link to another folder (CWE-59).
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("store_is_link".into());
            }
        } else {
            std::fs::create_dir_all(dir).map_err(|_| "store_open_failed")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // SECURITY: what a person downloads stays private to the account (CWE-276).
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|_| "store_open_failed")?;
            }
        }
        let mut used = 0u64;
        for e in std::fs::read_dir(dir)
            .map_err(|_| "store_open_failed")?
            .flatten()
        {
            if let Ok(m) = e.metadata() {
                if m.is_file() {
                    used += m.len();
                }
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            max_bytes: AtomicU64::new(max_bytes),
            used: AtomicU64::new(used),
            seq: AtomicU64::new(0),
        })
    }

    fn path(&self, cid: &Cid) -> PathBuf {
        // SECURITY: the name is the CID's own base32 text, never peer text (CWE-22).
        self.dir.join(cid.to_string())
    }

    /// Bytes held.
    pub fn used_bytes(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// The byte cap.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes.load(Ordering::Relaxed)
    }

    /// Changes the byte cap. Nothing is removed by this alone; [`DiskBlocks::make_room`] does that.
    pub fn set_max_bytes(&self, max: u64) {
        self.max_bytes.store(max, Ordering::Relaxed);
    }

    /// Notes that the item under `root` was asked for now (CSH-52). The time is the change time of the block's file, so
    /// it survives a restart. Best effort: without it the item only counts as older than it is.
    pub fn touch(&self, root: &Cid) {
        if let Ok(f) = std::fs::OpenOptions::new()
            .append(true)
            .open(self.path(root))
        {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
    }

    /// Makes room for `need` more bytes below the cap by removing whole items (CSH-52): first what was asked for least
    /// recently, never a block that an item in `keep` needs. Returns how many items went.
    ///
    /// An item is a held block that no other held block links to, with everything below it. So leftovers of a broken
    /// download count as items too.
    ///
    /// # Errors
    /// `store_full` when removing everything that may go would not be enough; then nothing is removed.
    ///
    /// # Security
    /// Decides first and removes then, so a request that cannot be met costs nobody an item (CWE-400). The root goes
    /// first, so a half removed item is not offered any more.
    pub fn make_room(&self, need: u64, keep: &[Cid]) -> Result<usize, String> {
        use std::collections::HashSet;
        let max = self.max_bytes();
        let fits = |used: u64| used.saturating_add(need) <= max;
        if fits(self.used_bytes()) {
            return Ok(0);
        }
        // SECURITY: only names that are CIDs count; anything else in the folder is not touched.
        let mut held: HashMap<Cid, (u64, std::time::SystemTime)> = HashMap::new();
        for e in std::fs::read_dir(&self.dir)
            .map_err(|_| "store_open_failed")?
            .flatten()
        {
            let name = e.file_name();
            let Some(c) = name.to_str().and_then(|n| Cid::parse(n).ok()) else {
                continue;
            };
            if let Ok(m) = std::fs::symlink_metadata(e.path()) {
                if m.is_file() {
                    let at = m.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    held.insert(c, (m.len(), at));
                }
            }
        }
        let mut links: HashMap<Cid, Vec<Cid>> = HashMap::new();
        for c in held.keys().filter(|c| c.codec == crate::cid::CODEC_DAG_PB) {
            let below = self
                .read(c)
                .and_then(|b| crate::unixfs::decode_node(&b).ok())
                .map(|n| n.links.iter().map(|(c, _, _)| *c).collect())
                .unwrap_or_default();
            links.insert(*c, below);
        }
        let below = |root: &Cid| {
            let (mut seen, mut order, mut stack) = (HashSet::new(), Vec::new(), vec![*root]);
            while let Some(c) = stack.pop() {
                if held.contains_key(&c) && seen.insert(c) {
                    order.push(c);
                    stack.extend(links.get(&c).into_iter().flatten().copied());
                }
            }
            order
        };
        let linked: HashSet<Cid> = links.values().flatten().copied().collect();
        let kept: HashSet<Cid> = keep.iter().flat_map(&below).collect();
        let mut items: Vec<(std::time::SystemTime, Cid, Vec<Cid>)> = held
            .iter()
            .filter(|(c, _)| !linked.contains(c) && !kept.contains(c))
            .map(|(c, (_, at))| (*at, *c, below(c)))
            .collect();
        items.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.to_string().cmp(&b.1.to_string()))
        });
        // How many items still need a block: blocks can be shared.
        let mut users: HashMap<Cid, usize> = HashMap::new();
        for c in items.iter().flat_map(|(_, _, blocks)| blocks) {
            *users.entry(*c).or_default() += 1;
        }
        let (mut used, mut gone, mut n) = (self.used_bytes(), Vec::new(), 0);
        for (_, _, blocks) in &items {
            if fits(used) {
                break;
            }
            n += 1;
            for c in blocks {
                let left = users.entry(*c).or_default();
                *left = left.saturating_sub(1);
                if *left == 0 && !kept.contains(c) {
                    used = used.saturating_sub(held[c].0);
                    gone.push(*c);
                }
            }
        }
        if !fits(used) {
            return Err("store_full".into());
        }
        for c in &gone {
            self.remove(c);
        }
        Ok(n)
    }

    /// Removes one block. True when it was held.
    pub fn remove(&self, cid: &Cid) -> bool {
        let p = self.path(cid);
        match std::fs::metadata(&p) {
            Ok(m) => {
                if std::fs::remove_file(&p).is_ok() {
                    self.used
                        .fetch_sub(m.len().min(self.used_bytes()), Ordering::Relaxed);
                    return true;
                }
                false
            }
            Err(_) => false,
        }
    }
}

impl Blocks for DiskBlocks {
    fn has(&self, cid: &Cid) -> bool {
        std::fs::symlink_metadata(self.path(cid)).is_ok_and(|m| m.is_file())
    }

    fn read(&self, cid: &Cid) -> Option<Vec<u8>> {
        let p = self.path(cid);
        let m = std::fs::symlink_metadata(&p).ok()?;
        if !m.is_file() || m.len() > MAX_BLOCK as u64 {
            return None;
        }
        let b = std::fs::read(&p).ok()?;
        // SECURITY: re-hash on read; a file changed on disk is dropped, never served or used (CWE-345).
        if !cid.verify_block(&b) {
            self.remove(cid);
            return None;
        }
        Some(b)
    }

    fn write(&self, cid: &Cid, block: &[u8]) -> Result<(), String> {
        check(cid, block)?;
        if self.has(cid) {
            return Ok(());
        }
        let n = block.len() as u64;
        // SECURITY: storage cap (CSH-D3) checked before writing (CWE-770).
        if self.used.load(Ordering::Relaxed).saturating_add(n)
            > self.max_bytes.load(Ordering::Relaxed)
        {
            return Err("store_full".into());
        }
        let tmp = self.dir.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            self.seq.fetch_add(1, Ordering::Relaxed)
        ));
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|_| "write_failed")?;
            f.write_all(block).map_err(|_| "write_failed")?;
        }
        // SECURITY: atomic publish; readers never see a half block (CWE-367).
        if std::fs::rename(&tmp, self.path(cid)).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("write_failed".into());
        }
        self.used.fetch_add(n, Ordering::Relaxed);
        Ok(())
    }
}

/// Every block of the DAG under `root` that `store` is missing (walks only the held part).
///
/// # Errors
/// `bad_node`, `too_many_blocks`.
pub fn missing(store: &dyn Blocks, root: &Cid, max_blocks: usize) -> Result<Vec<Cid>, String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![*root];
    while let Some(c) = stack.pop() {
        if !seen.insert(c) {
            continue;
        }
        if seen.len() > max_blocks {
            return Err("too_many_blocks".into());
        }
        match store.read(&c) {
            None => out.push(c),
            Some(b) if c.codec == crate::cid::CODEC_DAG_PB => {
                let n = crate::unixfs::decode_node(&b)?;
                for (child, _, _) in n.links.iter().rev() {
                    stack.push(*child);
                }
            }
            Some(_) => {}
        }
    }
    Ok(out)
}

/// Copies the whole DAG under `root` into memory (for `unpack` and CAR export).
///
/// # Errors
/// `missing_block`, `bad_node`, `too_big`, `too_many_blocks`.
pub fn load_dag(
    store: &dyn Blocks,
    root: &Cid,
    max_bytes: u64,
    max_blocks: usize,
) -> Result<crate::car::MemStore, String> {
    use crate::unixfs::BlockSink;
    let mut m = crate::car::MemStore::default();
    let mut stack = vec![*root];
    while let Some(c) = stack.pop() {
        if crate::unixfs::BlockSource::get(&m, &c).is_some() {
            continue;
        }
        let b = store.read(&c).ok_or("missing_block")?;
        if c.codec == crate::cid::CODEC_DAG_PB {
            let n = crate::unixfs::decode_node(&b)?;
            for (child, _, _) in n.links.iter().rev() {
                stack.push(*child);
            }
        }
        m.put(&c, &b)?;
        if m.total_bytes() > max_bytes {
            return Err("too_big".into());
        }
        if m.len() > max_blocks {
            return Err("too_many_blocks".into());
        }
    }
    Ok(m)
}

/// The bytes of one file of a signed file list, read from the blocks held here; `None` when a block is missing, the
/// file is larger than `max`, or the bytes are not the signed ones.
///
/// # Security
/// The file is found by the CID in the signed manifest, every block is hashed again by the store, the size is checked
/// before anything is read (CWE-400), and the SHA-256 in the manifest must match (CWE-345).
pub fn read_listed(
    store: &dyn Blocks,
    f: &crate::manifest::FileEntry,
    max: u64,
) -> Option<Vec<u8>> {
    use sha2::Digest;
    if f.bytes > max {
        return None;
    }
    let cid = Cid::parse(&f.cid).ok()?;
    // Room for leaves of 128 KiB (packages are built with 256 KiB) and for the tree nodes above them.
    let nodes = usize::try_from(f.bytes >> 17).ok()?.saturating_add(64);
    let dag = load_dag(store, &cid, f.bytes + (64 << 10), nodes).ok()?;
    let buf = crate::unixfs::read_file(&dag, &cid, f.bytes).ok()?;
    (hex::encode(sha2::Sha256::digest(&buf)) == f.sha256).then_some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cid::CODEC_RAW;

    #[test]
    fn disk_store_verifies_caps_and_drops_tampered() {
        let d = std::env::temp_dir().join(format!("nxshare-blk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let s = DiskBlocks::open(&d, 20).unwrap();
        let c = Cid::of(CODEC_RAW, b"hello");
        assert_eq!(s.write(&c, b"hellp").unwrap_err(), "bad_block");
        s.write(&c, b"hello").unwrap();
        assert!(s.has(&c));
        assert_eq!(s.read(&c).unwrap(), b"hello");
        let big = vec![7u8; 30];
        assert_eq!(
            s.write(&Cid::of(CODEC_RAW, &big), &big).unwrap_err(),
            "store_full"
        );
        // Tamper on disk: dropped on read.
        std::fs::write(d.join(c.to_string()), b"HELLO").unwrap();
        assert!(s.read(&c).is_none());
        assert!(!s.has(&c));
        // Reopen counts bytes.
        s.write(&c, b"hello").unwrap();
        assert_eq!(DiskBlocks::open(&d, 20).unwrap().used_bytes(), 5);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let l = d.with_extension("lnk");
            let _ = std::fs::remove_file(&l);
            std::os::unix::fs::symlink(&d, &l).unwrap();
            assert_eq!(DiskBlocks::open(&l, 20).unwrap_err(), "store_is_link");
            std::fs::remove_file(&l).unwrap();
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// CSH-52: whole items go, the least recently asked for first; kept and shared blocks stay; a request that cannot
    /// be met removes nothing.
    #[test]
    fn room_is_made_by_removing_the_items_nobody_asked_for() {
        let base = std::env::temp_dir().join(format!("nxshare-room-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let s = DiskBlocks::open(&base.join("store"), 1 << 20).unwrap();
        struct Into<'a>(&'a DiskBlocks);
        impl crate::unixfs::BlockSink for Into<'_> {
            fn put(&mut self, c: &Cid, b: &[u8]) -> Result<(), String> {
                self.0.write(c, b)
            }
        }
        let item = |name: &str, own: u8| {
            let d = base.join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("own.txt"), vec![own; 1000]).unwrap();
            std::fs::write(d.join("LICENSE"), vec![b'L'; 1000]).unwrap();
            crate::unixfs::add_dir(&d, &mut Into(&s)).unwrap().cid
        };
        let (a, b, c) = (item("a", b'a'), item("b", b'b'), item("c", b'c'));
        let old = |x: &Cid, secs| {
            let f = std::fs::File::options()
                .append(true)
                .open(s.path(x))
                .unwrap();
            f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
                .unwrap();
        };
        old(&a, 10);
        old(&b, 20);
        old(&c, 30);
        s.touch(&a);
        let whole = |x: &Cid| missing(&s, x, 100).unwrap().is_empty();
        s.set_max_bytes(s.used_bytes());
        assert_eq!(s.make_room(0, &[]).unwrap(), 0);
        // b is the oldest now, but it is kept: c goes. The licence text is shared and stays.
        assert_eq!(s.make_room(500, &[b]).unwrap(), 1);
        assert!(whole(&a) && whole(&b) && !s.has(&c));
        // Too much: nothing goes.
        let before = s.used_bytes();
        assert_eq!(s.make_room(1 << 30, &[b]).unwrap_err(), "store_full");
        assert_eq!(s.used_bytes(), before);
        assert!(whole(&a) && whole(&b));
        // Without a kept item everything may go.
        s.set_max_bytes(10);
        assert_eq!(s.make_room(0, &[]).unwrap(), 2);
        assert_eq!(s.used_bytes(), 0);
        assert_eq!(std::fs::read_dir(base.join("store")).unwrap().count(), 0);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
