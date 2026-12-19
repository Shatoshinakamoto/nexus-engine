// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_hw.rs
// @security NIST SP 800-53 SI-7 / SC-13 / SC-28 / SC-39 / SC-5 / AU-10, NIST SP 800-38E (XTS-AES),
//           NIST SSDF PW.5 / PW.8, OWASP ASVS L2 V6 / V8, CWE-20 / CWE-321 / CWE-345 / CWE-347 / CWE-400 /
//           CWE-416 / CWE-1240
// Purpose: Fourth mode Domain I hardware-facing capabilities built 2026-12-08 (opt-in; nothing in the default
//          runtime path calls this module). Each item names its CAP id:
//   - CAP-005  [`MerkleTree4k`]: per-4KB-page Merkle tree with SHA-256 AND BLAKE3 leaves (two independent
//              hash families), signed roots (Ed25519) stored as SEG 7 `nexus.integrity.merkle`, and
//              [`VerifiedPager`]: verify each page once, on first page-in, against the signed roots.
//   - CAP-010  [`double_buffered_pass`]: the nexus-fm-sys ring arena (io_uring on Linux, IoRing on Windows)
//              sized from a slice budget; loads slice k+1 while the caller computes on slice k.
//   - CAP-023  [`MomentumPinCache`]: EMA activation-velocity pinning for a clause; compared against LRU.
//   - CAP-026  [`write_nxwarm`] / [`NxWarm`]: page-aligned `.nxwarm` image of the hot trunk + router tables,
//              opened with mmap (no parse, no copy) and verified lazily per page via CAP-005.
//   - CAP-033  [`SharedTrunk`]: the hot trunk published once in read-only shared memory; other processes
//              attach to the same physical pages.
//   - CAP-035  [`DutyCycleGovernor`]: thermal + battery duty-cycle governor over real sysfs readings.
//   - CAP-036  [`WearGuard`]: preallocated swap reservation for the only writable state (SSM + .nxdelta)
//              and measured zero-write eviction of read-only base cells.
//   - Grid column 13 [`XtsSegmentCipher`]: selective per-segment AES-256-XTS (NIST SP 800-38E) with
//              AES-NI when present (aes crate runtime detection).
// Trust boundaries: model files, sysfs readings, shared-memory names and other processes are untrusted.
//          Integrity is checked before use (fail closed), keys come from the OS CSPRNG, and every size is
//          capped (CWE-400).
// Dependencies: nexus-fm-sys (this repo), blake3 1.8.9 + ring + sha2 (already pinned), memmap2 (already
//          pinned), aes 0.8.4 (already in Cargo.lock) and xts-mode 0.5.1 (RustCrypto cipher traits, MIT;
//          OSV query 2026-12-08: no advisories) for XTS.
// =============================================================================

use crate::error::{Result, RuntimeError};
use nexus_fm_sys::PAGE;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

fn sys(e: nexus_fm_sys::SysError) -> RuntimeError {
    RuntimeError::InvalidInput(format!("os primitive: {e}"))
}

// =============================================================================
// CAP-005: dual-hash 4 KB Merkle tree with signed roots
// =============================================================================

/// Domain-separation prefixes (RFC 6962 style) so a leaf can never be confused with an interior node
/// (second-preimage defence, CWE-345).
const LEAF: u8 = 0x00;
const NODE: u8 = 0x01;
/// Signing context for SEG 7 roots.
const MERKLE_SIG_DOMAIN: &[u8] = b"NEXUS-SEG7-MERKLE-V1\n";
/// Largest tree (pages): 64M pages = 256 GiB of weights.
pub const MAX_MERKLE_PAGES: usize = 64 << 20;

fn h_sha(prefix: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([prefix]);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn h_b3(prefix: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[prefix]);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// A Merkle tree over 4 KB pages, built twice (SHA-256 and BLAKE3). Both must agree for a page to verify,
/// so a break of one hash family alone is not enough to forge a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree4k {
    pub pages: usize,
    sha_levels: Vec<Vec<[u8; 32]>>,
    b3_levels: Vec<Vec<[u8; 32]>>,
}

/// Sibling path for one page: (sha sibling, blake3 sibling) per level, bottom up.
pub type MerkleProof = Vec<([u8; 32], [u8; 32])>;

fn build_levels(leaves: Vec<[u8; 32]>, node: fn(u8, &[&[u8]]) -> [u8; 32]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while levels.last().is_some_and(|l| l.len() > 1) {
        let prev = levels.last().cloned().unwrap_or_default();
        // An odd last node is paired with itself (Bitcoin-style duplication is safe here because leaf
        // count is fixed and committed in the signed root record).
        let next = prev
            .chunks(2)
            .map(|c| node(NODE, &[&c[0], c.get(1).unwrap_or(&c[0])]))
            .collect();
        levels.push(next);
    }
    levels
}

impl MerkleTree4k {
    /// Builds the tree over `data` split into 4 KB pages (last page zero padded).
    pub fn build(data: &[u8]) -> Result<Self> {
        let pages = data.len().div_ceil(PAGE);
        if pages == 0 || pages > MAX_MERKLE_PAGES {
            return Err(bad("merkle input must be 1..=64M pages"));
        }
        let page = |i: usize| -> Vec<u8> {
            let mut p = data[i * PAGE..data.len().min((i + 1) * PAGE)].to_vec();
            p.resize(PAGE, 0);
            p
        };
        let sha: Vec<[u8; 32]> = (0..pages).map(|i| h_sha(LEAF, &[&page(i)])).collect();
        let b3: Vec<[u8; 32]> = (0..pages).map(|i| h_b3(LEAF, &[&page(i)])).collect();
        Ok(Self {
            pages,
            sha_levels: build_levels(sha, h_sha),
            b3_levels: build_levels(b3, h_b3),
        })
    }
    pub fn sha_root(&self) -> [u8; 32] {
        self.sha_levels
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or([0; 32])
    }
    pub fn blake3_root(&self) -> [u8; 32] {
        self.b3_levels
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or([0; 32])
    }
    /// Sibling path for page `idx`.
    pub fn proof(&self, idx: usize) -> Result<MerkleProof> {
        if idx >= self.pages {
            return Err(bad("page index out of range"));
        }
        let mut out = Vec::new();
        let mut i = idx;
        for lvl in 0..self.sha_levels.len() - 1 {
            let sib = if i.is_multiple_of(2) {
                (i + 1).min(self.sha_levels[lvl].len() - 1)
            } else {
                i - 1
            };
            out.push((self.sha_levels[lvl][sib], self.b3_levels[lvl][sib]));
            i /= 2;
        }
        Ok(out)
    }
}

/// Verifies `page` (exactly 4 KB, zero padded) at `idx` against both roots. Constant work per level.
pub fn verify_page(
    idx: usize,
    page: &[u8],
    proof: &MerkleProof,
    sha_root: &[u8; 32],
    b3_root: &[u8; 32],
) -> bool {
    if page.len() != PAGE {
        return false;
    }
    let (mut s, mut b) = (h_sha(LEAF, &[page]), h_b3(LEAF, &[page]));
    let mut i = idx;
    for (ss, bs) in proof {
        if i.is_multiple_of(2) {
            s = h_sha(NODE, &[&s, ss]);
            b = h_b3(NODE, &[&b, bs]);
        } else {
            s = h_sha(NODE, &[ss, &s]);
            b = h_b3(NODE, &[bs, &b]);
        }
        i /= 2;
    }
    // SECURITY: both families must match; constant-time compare is unnecessary (roots are public).
    &s == sha_root && &b == b3_root
}

/// The SEG 7 `nexus.integrity.merkle` record: page count, both roots and an Ed25519 signature over them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedMerkleRoots {
    pub pages: u64,
    pub sha256_root: String,
    pub blake3_root: String,
    pub public_key: String,
    pub signature: String,
}

fn roots_message(pages: u64, s: &str, b: &str) -> Vec<u8> {
    let mut m = MERKLE_SIG_DOMAIN.to_vec();
    m.extend_from_slice(format!("pages={pages}\nsha256={s}\nblake3={b}\n").as_bytes());
    m
}

impl SignedMerkleRoots {
    /// Signs the tree's roots with an Ed25519 PKCS#8 key.
    pub fn sign(tree: &MerkleTree4k, pkcs8: &[u8]) -> Result<Self> {
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| bad("bad signing key"))?;
        let (s, b) = (
            hex::encode(tree.sha_root()),
            hex::encode(tree.blake3_root()),
        );
        let sig = kp.sign(&roots_message(tree.pages as u64, &s, &b));
        Ok(Self {
            pages: tree.pages as u64,
            sha256_root: s,
            blake3_root: b,
            public_key: hex::encode(kp.public_key().as_ref()),
            signature: hex::encode(sig.as_ref()),
        })
    }
    /// Verifies the signature against a pinned key and returns the decoded roots.
    pub fn verify(&self, trusted_key_hex: &str) -> Result<([u8; 32], [u8; 32])> {
        // SECURITY: the key is pinned by the caller; the record's own key field is only informative (CWE-347).
        let key = hex::decode(trusted_key_hex).map_err(|_| bad("trusted key hex"))?;
        let sig = hex::decode(&self.signature).map_err(|_| bad("signature hex"))?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(
                &roots_message(self.pages, &self.sha256_root, &self.blake3_root),
                &sig,
            )
            .map_err(|_| bad("merkle root signature invalid"))?;
        let dec = |h: &str| -> Result<[u8; 32]> {
            hex::decode(h)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| bad("root hex"))
        };
        Ok((dec(&self.sha256_root)?, dec(&self.blake3_root)?))
    }
    /// SEG 7 metadata bytes (JSON under the key `nexus.integrity.merkle`).
    pub fn to_seg7(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&serde_json::json!({ "nexus.integrity.merkle": self }))
            .map_err(|e| bad(e.to_string()))
    }
    pub fn from_seg7(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 64 * 1024 {
            return Err(bad("SEG 7 record too large"));
        }
        let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| bad("SEG 7 json"))?;
        serde_json::from_value(
            v.get("nexus.integrity.merkle")
                .cloned()
                .ok_or_else(|| bad("missing nexus.integrity.merkle"))?,
        )
        .map_err(|_| bad("SEG 7 record"))
    }
}

/// Reads pages of a weight file and verifies each one once, on its first page-in.
pub struct VerifiedPager {
    file: std::fs::File,
    len: u64,
    tree: MerkleTree4k,
    sha_root: [u8; 32],
    b3_root: [u8; 32],
    verified: Vec<bool>,
    /// Pages hashed so far (each at most once).
    pub verifications: u64,
}

impl VerifiedPager {
    /// Opens `path`; `roots` must already be signature-verified ([`SignedMerkleRoots::verify`]).
    pub fn open(path: &Path, tree: MerkleTree4k, roots: ([u8; 32], [u8; 32])) -> Result<Self> {
        // SECURITY: the tree must match the signed roots, otherwise proofs prove nothing.
        if tree.sha_root() != roots.0 || tree.blake3_root() != roots.1 {
            return Err(bad("tree does not match signed roots"));
        }
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if len.div_ceil(PAGE as u64) != tree.pages as u64 {
            return Err(bad("file size does not match tree"));
        }
        let pages = tree.pages;
        Ok(Self {
            file,
            len,
            tree,
            sha_root: roots.0,
            b3_root: roots.1,
            verified: vec![false; pages],
            verifications: 0,
        })
    }
    /// Returns page `idx` (4 KB, zero padded), verifying it on first access. Fails closed on mismatch.
    pub fn page(&mut self, idx: usize) -> Result<Vec<u8>> {
        if idx >= self.tree.pages {
            return Err(bad("page index out of range"));
        }
        let mut buf = vec![0u8; PAGE];
        let off = (idx * PAGE) as u64;
        let n = (self.len - off).min(PAGE as u64) as usize;
        read_exact_at(&self.file, &mut buf[..n], off)?;
        if !self.verified[idx] {
            self.verifications += 1;
            let proof = self.tree.proof(idx)?;
            if !verify_page(idx, &buf, &proof, &self.sha_root, &self.b3_root) {
                return Err(bad(format!("integrity check failed for page {idx}")));
            }
            self.verified[idx] = true;
        }
        Ok(buf)
    }
}

fn read_exact_at(f: &std::fs::File, buf: &mut [u8], off: u64) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.read_exact_at(buf, off)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            let n = f.seek_read(&mut buf[done..], off + done as u64)?;
            if n == 0 {
                return Err(bad("unexpected end of file"));
            }
            done += n;
        }
    }
    Ok(())
}

// =============================================================================
// CAP-010: double-buffered ring arena pass
// =============================================================================

/// Report of one double-buffered pass.
#[derive(Debug, Clone)]
pub struct RingPassReport {
    pub backend: nexus_fm_sys::arena::Backend,
    pub slices: usize,
    pub submissions: u64,
    pub cells_read: u64,
}

/// Runs `compute` over every slice of `schedule` (each slice = list of cell offsets), loading slice k+1
/// into the other buffer while slice k is being computed.
///
/// `slot_cells` bounds one slice (2 slots x slot_cells x cell_bytes = the arena budget, e.g. 2 x 140 MB
/// for a 1B slice).
pub fn double_buffered_pass(
    path: &Path,
    cell_bytes: usize,
    slot_cells: usize,
    schedule: &[Vec<u64>],
    prefer: nexus_fm_sys::arena::Backend,
    mut compute: impl FnMut(usize, &[u8]),
) -> Result<RingPassReport> {
    let mut arena =
        nexus_fm_sys::arena::RingArena::new(path, cell_bytes, slot_cells, prefer).map_err(sys)?;
    if let Some(first) = schedule.first() {
        arena.begin_load(0, first).map_err(sys)?;
    }
    for k in 0..schedule.len() {
        // Queue the next slice into the other slot before touching this one.
        if let Some(next) = schedule.get(k + 1) {
            arena.begin_load((k + 1) % 2, next).map_err(sys)?;
        }
        let bytes = arena.finish_load(k % 2).map_err(sys)?;
        compute(k, bytes);
    }
    Ok(RingPassReport {
        backend: arena.backend(),
        slices: schedule.len(),
        submissions: arena.stats.submissions,
        cells_read: arena.stats.cells_read,
    })
}

// =============================================================================
// CAP-023: activation-momentum pinning
// =============================================================================

/// Cache of resident cells that keeps cells with rising activation velocity pinned for the current
/// semantic clause; others are evicted by lowest EMA.
#[derive(Debug, Clone)]
pub struct MomentumPinCache {
    capacity: usize,
    alpha: f32,
    ema: HashMap<u32, f32>,
    velocity: HashMap<u32, f32>,
    resident: HashSet<u32>,
    pinned: HashSet<u32>,
    pub hits: u64,
    pub misses: u64,
}

impl MomentumPinCache {
    /// `capacity` resident cells; `alpha` EMA weight in (0, 1].
    pub fn new(capacity: usize, alpha: f32) -> Result<Self> {
        if capacity == 0 || !(alpha > 0.0 && alpha <= 1.0) {
            return Err(bad("capacity > 0 and alpha in (0, 1]"));
        }
        Ok(Self {
            capacity,
            alpha,
            ema: HashMap::new(),
            velocity: HashMap::new(),
            resident: HashSet::new(),
            pinned: HashSet::new(),
            hits: 0,
            misses: 0,
        })
    }
    /// Observes one token's activated cells with their activation magnitudes and makes them resident.
    pub fn observe(&mut self, active: &[(u32, f32)]) {
        let act: HashMap<u32, f32> = active.iter().copied().collect();
        // Update EMA and velocity for every cell we track (absent cells decay towards 0).
        let keys: Vec<u32> = self
            .ema
            .keys()
            .copied()
            .chain(act.keys().copied())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for c in keys {
            let a = act.get(&c).copied().unwrap_or(0.0).abs();
            let old = self.ema.get(&c).copied().unwrap_or(0.0);
            let new = self.alpha * a + (1.0 - self.alpha) * old;
            self.ema.insert(c, new);
            self.velocity.insert(c, new - old);
            // Rising velocity pins the cell for the rest of the clause.
            if new - old > 0.0 {
                self.pinned.insert(c);
            }
        }
        for &(c, _) in active {
            if self.resident.contains(&c) {
                self.hits += 1;
            } else {
                self.misses += 1;
                self.admit(c);
            }
        }
    }
    fn admit(&mut self, c: u32) {
        while self.resident.len() >= self.capacity {
            // Evict the unpinned resident cell with the lowest EMA; if all are pinned, the lowest overall.
            let victim = self
                .resident
                .iter()
                .copied()
                .filter(|x| !self.pinned.contains(x))
                .min_by(|a, b| self.ema[a].total_cmp(&self.ema[b]).then(a.cmp(b)))
                .or_else(|| {
                    self.resident
                        .iter()
                        .copied()
                        .min_by(|a, b| self.ema[a].total_cmp(&self.ema[b]).then(a.cmp(b)))
                });
            match victim {
                Some(v) => {
                    self.resident.remove(&v);
                }
                None => break,
            }
        }
        self.resident.insert(c);
    }
    /// Ends the clause: pins are released (cells stay resident until evicted).
    pub fn end_clause(&mut self) {
        self.pinned.clear();
    }
    pub fn is_pinned(&self, c: u32) -> bool {
        self.pinned.contains(&c)
    }
    pub fn is_resident(&self, c: u32) -> bool {
        self.resident.contains(&c)
    }
}

/// Plain LRU over the same trace (the baseline CAP-023 is measured against). Returns (hits, misses).
pub fn lru_hits(capacity: usize, trace: &[Vec<u32>]) -> (u64, u64) {
    let mut q: VecDeque<u32> = VecDeque::new();
    let (mut h, mut m) = (0, 0);
    for tok in trace {
        for &c in tok {
            if let Some(p) = q.iter().position(|x| *x == c) {
                h += 1;
                q.remove(p);
            } else {
                m += 1;
                if q.len() >= capacity {
                    q.pop_front();
                }
            }
            q.push_back(c);
        }
    }
    (h, m)
}

// =============================================================================
// CAP-026: .nxwarm pre-warmed arena image
// =============================================================================

const NXWARM_MAGIC: &[u8; 8] = b"NXWARM01";
/// Most sections in one image.
pub const NXWARM_MAX_SECTIONS: usize = 64;

/// Header of a `.nxwarm` image (first page). Sections start on page boundaries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NxWarmHeader {
    /// (name, byte offset, byte length) per section.
    pub sections: Vec<(String, u64, u64)>,
    /// Signed Merkle roots over the whole payload (pages after the header page).
    pub roots: SignedMerkleRoots,
}

/// Writes a `.nxwarm` image: one header page then each section page aligned, roots signed with `pkcs8`.
pub fn write_nxwarm(path: &Path, sections: &[(&str, &[u8])], pkcs8: &[u8]) -> Result<NxWarmHeader> {
    if sections.is_empty() || sections.len() > NXWARM_MAX_SECTIONS {
        return Err(bad("1..=64 sections"));
    }
    let mut payload = Vec::new();
    let mut table = Vec::new();
    for (name, bytes) in sections {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        {
            return Err(bad("section names: 1..=64 chars of [A-Za-z0-9_.]"));
        }
        let off = PAGE as u64 + payload.len() as u64;
        table.push((name.to_string(), off, bytes.len() as u64));
        payload.extend_from_slice(bytes);
        payload.resize(payload.len().div_ceil(PAGE) * PAGE, 0);
    }
    let tree = MerkleTree4k::build(&payload)?;
    let header = NxWarmHeader {
        sections: table,
        roots: SignedMerkleRoots::sign(&tree, pkcs8)?,
    };
    let hjson = serde_json::to_vec(&header).map_err(|e| bad(e.to_string()))?;
    if hjson.len() + 12 > PAGE {
        return Err(bad("nxwarm header exceeds one page"));
    }
    let mut first = vec![0u8; PAGE];
    first[..8].copy_from_slice(NXWARM_MAGIC);
    first[8..12].copy_from_slice(&(hjson.len() as u32).to_le_bytes());
    first[12..12 + hjson.len()].copy_from_slice(&hjson);
    let tmp = path.with_extension("nxwarm.tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&first)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(header)
}

/// An opened `.nxwarm` image: the file is mapped, not read; pages are verified on first use.
pub struct NxWarm {
    map: memmap2::Mmap,
    pub header: NxWarmHeader,
    sha_root: [u8; 32],
    b3_root: [u8; 32],
    verified: Vec<std::sync::atomic::AtomicBool>,
    tree: Option<MerkleTree4k>,
}

impl NxWarm {
    /// Maps `path` and checks the header signature against `trusted_key_hex`. Does not touch payload
    /// pages (that is what makes cold start fast).
    pub fn open(path: &Path, trusted_key_hex: &str) -> Result<Self> {
        let f = std::fs::File::open(path)?;
        // SAFETY: read-only mapping of a file this process does not modify; contents are treated as
        // untrusted and verified before use.
        let map = unsafe { memmap2::Mmap::map(&f)? };
        if map.len() < PAGE || &map[..8] != NXWARM_MAGIC {
            return Err(bad("not a .nxwarm image"));
        }
        let hl = u32::from_le_bytes([map[8], map[9], map[10], map[11]]) as usize;
        if hl + 12 > PAGE {
            return Err(bad("nxwarm header length"));
        }
        let header: NxWarmHeader =
            serde_json::from_slice(&map[12..12 + hl]).map_err(|_| bad("nxwarm header json"))?;
        let (sha_root, b3_root) = header.roots.verify(trusted_key_hex)?;
        let pages = (map.len() - PAGE) / PAGE;
        if header.roots.pages != pages as u64 || !(map.len() - PAGE).is_multiple_of(PAGE) {
            return Err(bad("nxwarm payload size does not match signed page count"));
        }
        for (_, off, len) in &header.sections {
            if *off < PAGE as u64
                || off % PAGE as u64 != 0
                || off.checked_add(*len).is_none_or(|e| e > map.len() as u64)
            {
                return Err(bad("nxwarm section out of range"));
            }
        }
        Ok(Self {
            map,
            header,
            sha_root,
            b3_root,
            verified: (0..pages)
                .map(|_| std::sync::atomic::AtomicBool::new(false))
                .collect(),
            tree: None,
        })
    }
    /// Returns a section's bytes, verifying every page of it that was not verified yet. The Merkle tree
    /// is rebuilt from the mapping on the first verification (one pass; later sections reuse it).
    pub fn section(&mut self, name: &str) -> Result<&[u8]> {
        let (_, off, len) = self
            .header
            .sections
            .iter()
            .find(|s| s.0 == name)
            .cloned()
            .ok_or_else(|| bad("no such section"))?;
        let first = (off as usize - PAGE) / PAGE;
        let last = (off as usize - PAGE + len as usize).div_ceil(PAGE);
        if self.tree.is_none() {
            let t = MerkleTree4k::build(&self.map[PAGE..])?;
            if t.sha_root() != self.sha_root || t.blake3_root() != self.b3_root {
                return Err(bad("nxwarm payload does not match signed roots"));
            }
            self.tree = Some(t);
        }
        let tree = self.tree.as_ref().ok_or_else(|| bad("tree"))?;
        for p in first..last {
            if !self.verified[p].load(std::sync::atomic::Ordering::Acquire) {
                let page = &self.map[PAGE + p * PAGE..PAGE + (p + 1) * PAGE];
                if !verify_page(p, page, &tree.proof(p)?, &self.sha_root, &self.b3_root) {
                    return Err(bad("nxwarm page failed verification"));
                }
                self.verified[p].store(true, std::sync::atomic::Ordering::Release);
            }
        }
        Ok(&self.map[off as usize..(off + len) as usize])
    }
    /// True when the payload is page aligned in the mapping (zero-copy use by SIMD kernels).
    pub fn section_is_page_aligned(&self, name: &str) -> bool {
        self.header
            .sections
            .iter()
            .find(|s| s.0 == name)
            .is_some_and(|s| (self.map.as_ptr() as usize + s.1 as usize).is_multiple_of(PAGE))
    }
}

// =============================================================================
// CAP-033: one read-only hot trunk shared across processes
// =============================================================================

/// The hot trunk published once into read-only shared memory, with its SHA-256 for attachers to check.
pub struct SharedTrunk {
    region: nexus_fm_sys::shm::SharedRegion,
    pub sha256: String,
}

impl SharedTrunk {
    /// Publishes `trunk` under `name` (`[a-z0-9-]`, owner-only, read-only).
    pub fn publish(name: &str, trunk: &[u8]) -> Result<Self> {
        let region = nexus_fm_sys::shm::SharedRegion::publish(name, trunk).map_err(sys)?;
        Ok(Self {
            sha256: hex::encode(Sha256::digest(trunk)),
            region,
        })
    }
    /// Attaches read-only and verifies the bytes against `expected_sha256` (fail closed, CWE-345).
    pub fn attach(name: &str, expected_sha256: &str) -> Result<Self> {
        let region = nexus_fm_sys::shm::SharedRegion::attach(name).map_err(sys)?;
        let got = hex::encode(Sha256::digest(region.as_slice()));
        if got != expected_sha256 {
            return Err(bad("shared trunk hash mismatch"));
        }
        Ok(Self {
            sha256: got,
            region,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        self.region.as_slice()
    }
    pub fn region(&self) -> &nexus_fm_sys::shm::SharedRegion {
        &self.region
    }
}

/// Private (copied) and shared resident bytes of the mapping that starts at `addr` in this process,
/// from /proc/self/smaps (Linux). Used to prove an attacher holds no private copy.
pub fn smaps_private_shared(addr: usize) -> Option<(u64, u64)> {
    let s = std::fs::read_to_string("/proc/self/smaps").ok()?;
    let mut in_map = false;
    let (mut private, mut shared) = (0u64, 0u64);
    for line in s.lines() {
        if let Some((range, _)) = line.split_once(' ') {
            if let Some((a, _)) = range.split_once('-') {
                if a.chars().all(|c| c.is_ascii_hexdigit()) && !a.is_empty() {
                    if in_map {
                        break;
                    }
                    in_map = usize::from_str_radix(a, 16).ok() == Some(addr);
                    continue;
                }
            }
        }
        if in_map {
            let kb = |k: &str| {
                line.strip_prefix(k)
                    .and_then(|r| r.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            };
            if let Some(v) = kb("Private_Clean:").or_else(|| kb("Private_Dirty:")) {
                private += v * 1024;
            }
            if let Some(v) = kb("Shared_Clean:").or_else(|| kb("Shared_Dirty:")) {
                shared += v * 1024;
            }
        }
    }
    in_map.then_some((private, shared))
}

// =============================================================================
// CAP-035: thermal and battery duty-cycle governor
// =============================================================================

/// Governor limits. Defaults: hold junction temperature under 78 C; on battery keep discharge under 25 W.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DutyCycleGovernor {
    pub temp_limit_c: f32,
    /// Start backing off this many degrees below the limit.
    pub margin_c: f32,
    pub battery_watts: f32,
    pub max_sleep_ms: u32,
    pub min_slice_b: f64,
}

impl Default for DutyCycleGovernor {
    fn default() -> Self {
        Self {
            temp_limit_c: 78.0,
            margin_c: 6.0,
            battery_watts: 25.0,
            max_sleep_ms: 200,
            min_slice_b: 0.25,
        }
    }
}

/// What the governor asks the sweep loop to do for the next slice.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DutyDecision {
    /// Micro-sleep inserted after the slice.
    pub sleep_ms: u32,
    /// Slice width to use (never above the requested width).
    pub slice_b: f64,
    /// Fraction of time computing (1.0 = no throttling).
    pub duty: f32,
}

impl DutyCycleGovernor {
    /// Smooth proportional response: inside the margin band the duty cycle falls linearly; at or above the
    /// limit the slice width halves too. On battery, discharge over budget scales the width down.
    pub fn decide(
        &self,
        s: &nexus_fm_sys::sensors::SensorSnapshot,
        requested_b: f64,
        slice_ms: u32,
    ) -> DutyDecision {
        let mut duty = 1.0f32;
        let mut slice = requested_b.max(self.min_slice_b);
        if let Some(t) = s.max_temp_c {
            let start = self.temp_limit_c - self.margin_c;
            if t > start {
                let over = ((t - start) / self.margin_c).clamp(0.0, 1.0);
                duty = (1.0 - 0.9 * over).max(0.1);
            }
            if t >= self.temp_limit_c {
                slice = (slice / 2.0).max(self.min_slice_b);
            }
        }
        if s.on_battery == Some(true) {
            duty = duty.min(0.7);
            if let Some(w) = s.discharge_w.filter(|w| *w > self.battery_watts) {
                slice = (slice * (self.battery_watts / w) as f64).max(self.min_slice_b);
            }
        }
        // Round width down to the 0.25B grid.
        slice = ((slice * 4.0).floor() / 4.0).max(self.min_slice_b);
        let sleep = if duty >= 1.0 {
            0
        } else {
            ((slice_ms as f32) * (1.0 - duty) / duty).round() as u32
        };
        DutyDecision {
            sleep_ms: sleep.min(self.max_sleep_ms),
            slice_b: slice,
            duty,
        }
    }
}

// =============================================================================
// CAP-036: wear guard (zero-write base eviction, reserved swap for mutable state)
// =============================================================================

/// A preallocated file for the only state that is ever written (SSM state + .nxdelta overlay). Writes
/// stay inside the reservation; the file never grows (no allocation-time fragmentation writes).
pub struct WearGuard {
    file: std::fs::File,
    capacity: u64,
    pub bytes_written: u64,
}

impl WearGuard {
    /// Reserves `capacity` bytes (default use: 16 MiB SSM + overlay) at `path`.
    pub fn reserve(path: &Path, capacity: u64) -> Result<Self> {
        if capacity == 0 || capacity > (1 << 34) {
            return Err(bad("reservation must be 1 B..=16 GiB"));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: fd is open for writing; allocates blocks without writing data.
            let rc = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, capacity as libc::off_t) };
            if rc != 0 {
                file.set_len(capacity)?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        file.set_len(capacity)?;
        Ok(Self {
            file,
            capacity,
            bytes_written: 0,
        })
    }
    /// Writes mutable state at `offset` inside the reservation (fails rather than growing the file).
    pub fn write_state(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        if offset
            .checked_add(bytes.len() as u64)
            .is_none_or(|e| e > self.capacity)
        {
            return Err(bad("state write outside reservation"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.write_all_at(bytes, offset)?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut done = 0;
            while done < bytes.len() {
                done += self.file.seek_write(&bytes[done..], offset + done as u64)?;
            }
        }
        self.bytes_written += bytes.len() as u64;
        Ok(())
    }
    pub fn file_len(&self) -> Result<u64> {
        Ok(self.file.metadata()?.len())
    }
}

/// Maps a read-only base weight file, touches `pages`, then evicts them (MADV_DONTNEED on Linux) and
/// returns the storage bytes this thread wrote meanwhile (from /proc/thread-self/io). Read-only pages are
/// clean, so the answer must be zero.
pub fn evict_base_pages_write_bytes(path: &Path, pages: &[usize]) -> Result<Option<u64>> {
    let f = std::fs::File::open(path)?;
    // SAFETY: read-only mapping of a file we do not modify.
    let map = unsafe { memmap2::Mmap::map(&f)? };
    // This thread's counters only: the touch and the madvise run here, while other threads of the process
    // (parallel tests, server workers) may be writing files at the same time.
    let before = nexus_fm_sys::sensors::thread_io();
    let mut sink = 0u64;
    for &p in pages {
        if (p + 1) * PAGE > map.len() {
            return Err(bad("page out of range"));
        }
        sink = sink.wrapping_add(map[p * PAGE] as u64);
    }
    std::hint::black_box(sink);
    #[cfg(target_os = "linux")]
    for &p in pages {
        // SAFETY: advises the kernel to drop clean pages of our own read-only mapping.
        unsafe {
            libc::madvise(
                map.as_ptr().add(p * PAGE) as *mut _,
                PAGE,
                libc::MADV_DONTNEED,
            )
        };
    }
    drop(map);
    let after = nexus_fm_sys::sensors::thread_io();
    Ok(match (before, after) {
        (Some(b), Some(a)) => Some(a.write_bytes - b.write_bytes),
        _ => None,
    })
}

// =============================================================================
// Grid column 13: selective per-segment AES-256-XTS
// =============================================================================

/// AES-256-XTS over 4 KB sectors (NIST SP 800-38E; tweak = sector number) for the segments the caller
/// marks proprietary. Unmarked segments are passed through untouched (zero overhead).
pub struct XtsSegmentCipher {
    xts: xts_mode::Xts128<aes::Aes256>,
}

impl XtsSegmentCipher {
    /// Generates a fresh 512-bit XTS key from the OS CSPRNG and returns it with the cipher so the caller
    /// can wrap/store it (never hard-coded, CWE-321).
    pub fn generate() -> Result<(Self, [u8; 64])> {
        use ring::rand::SecureRandom;
        let mut k = [0u8; 64];
        ring::rand::SystemRandom::new()
            .fill(&mut k)
            .map_err(|_| bad("csprng"))?;
        Ok((Self::from_key(&k)?, k))
    }
    /// Builds the cipher from a 64-byte key (two AES-256 keys).
    pub fn from_key(k: &[u8; 64]) -> Result<Self> {
        use aes::cipher::KeyInit;
        // SECURITY: IEEE 1619 / SP 800-38E: the two XTS keys must differ (CWE-1240).
        if k[..32] == k[32..] {
            return Err(bad("XTS key halves must differ"));
        }
        let c1 = aes::Aes256::new_from_slice(&k[..32]).map_err(|_| bad("key"))?;
        let c2 = aes::Aes256::new_from_slice(&k[32..]).map_err(|_| bad("key"))?;
        Ok(Self {
            xts: xts_mode::Xts128::new(c1, c2),
        })
    }
    /// Encrypts `seg` in place (length a multiple of 4096); `first_sector` is the segment's first page
    /// index in the container so identical pages at different positions encrypt differently.
    pub fn encrypt_segment(&self, seg: &mut [u8], first_sector: u128) -> Result<()> {
        if seg.is_empty() || !seg.len().is_multiple_of(PAGE) {
            return Err(bad("segment must be a non-empty multiple of 4096 bytes"));
        }
        self.xts
            .encrypt_area(seg, PAGE, first_sector, xts_mode::get_tweak_default);
        Ok(())
    }
    pub fn decrypt_segment(&self, seg: &mut [u8], first_sector: u128) -> Result<()> {
        if seg.is_empty() || !seg.len().is_multiple_of(PAGE) {
            return Err(bad("segment must be a non-empty multiple of 4096 bytes"));
        }
        self.xts
            .decrypt_area(seg, PAGE, first_sector, xts_mode::get_tweak_default);
        Ok(())
    }
}

/// Encrypts only the segments listed in `encrypt` (by index) of a segmented container; returns the
/// new container. Segment `i` starts at sector `sum(len of segments before i) / 4096`.
pub fn encrypt_selected_segments(
    cipher: &XtsSegmentCipher,
    segments: &[Vec<u8>],
    encrypt: &[usize],
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(segments.len());
    let mut sector = 0u128;
    for (i, s) in segments.iter().enumerate() {
        let mut s = s.clone();
        if encrypt.contains(&i) {
            cipher.encrypt_segment(&mut s, sector)?;
        }
        sector += (s.len() / PAGE) as u128;
        out.push(s);
    }
    Ok(out)
}

/// True when this CPU has AES-NI / ARMv8 AES (what "hardware accelerated" means for the cipher above).
pub fn aes_hardware_available() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Public key hex for a PKCS#8 Ed25519 key (helper for pinning in tests and callers).
pub fn ed25519_public_hex(pkcs8: &[u8]) -> Result<String> {
    Ok(hex::encode(
        Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| bad("bad key"))?
            .public_key()
            .as_ref(),
    ))
}

// =============================================================================
// Grid A (CAP-561..860): topic 4 shared trunk, and the OS-backed technique columns
// =============================================================================

/// Topic 4 "Shared-Trunk Zero-Duplication M x #B Memory Arena": one trunk allocation referenced by every
/// mounted slice. Each slice owns only its own cells; the trunk is never copied per slice.
#[derive(Debug, Clone)]
pub struct SharedTrunkArena {
    pub trunk: std::sync::Arc<[f32]>,
    pub slices: Vec<TrunkSlice>,
}

/// A mounted slice: a handle to the shared trunk plus its own cells.
#[derive(Debug, Clone)]
pub struct TrunkSlice {
    pub trunk: std::sync::Arc<[f32]>,
    pub own_cells: Vec<f32>,
}

impl SharedTrunkArena {
    /// Mounts `m` slices over `trunk`, each with `cells_per_slice` own values (seeded, distinct).
    pub fn mount(trunk: Vec<f32>, m: usize, cells_per_slice: usize) -> Result<Self> {
        if trunk.is_empty() || m == 0 || m > 1024 || cells_per_slice > (1 << 24) {
            return Err(bad(
                "trunk non-empty, 1..=1024 slices, <= 16M cells per slice",
            ));
        }
        let trunk: std::sync::Arc<[f32]> = trunk.into();
        let slices = (0..m)
            .map(|i| TrunkSlice {
                trunk: std::sync::Arc::clone(&trunk),
                own_cells: (0..cells_per_slice)
                    .map(|k| (i * 1000 + k) as f32)
                    .collect(),
            })
            .collect();
        Ok(Self { trunk, slices })
    }
    /// Resident bytes: one trunk plus every slice's own cells.
    pub fn resident_bytes(&self) -> usize {
        self.trunk.len() * 4
            + self
                .slices
                .iter()
                .map(|s| s.own_cells.len() * 4)
                .sum::<usize>()
    }
    /// Bytes the naive layout (trunk copied into each slice) would need.
    pub fn duplicated_bytes(&self) -> usize {
        self.slices
            .iter()
            .map(|s| (s.trunk.len() + s.own_cells.len()) * 4)
            .sum()
    }
    /// True when every slice points at the same trunk allocation.
    pub fn zero_duplication(&self) -> bool {
        self.slices
            .iter()
            .all(|s| std::sync::Arc::ptr_eq(&s.trunk, &self.trunk))
    }
}

/// Column 1 (O_DIRECT NVMe scatter-gather vectored read): writes `tile_bytes` into 4 KB cells (one cell
/// per 4 KB chunk, zero padded), reads them back with direct I/O in a scattered order via preadv2, and
/// returns the reassembled bytes, the read report and whether direct I/O was active.
pub fn grid_direct_vectored(
    tile_bytes: &[u8],
    dir: &Path,
) -> Result<(Vec<u8>, nexus_fm_sys::direct::VectoredReport, bool)> {
    let cells = tile_bytes.len().div_ceil(PAGE).max(1);
    if cells > nexus_fm_sys::direct::MAX_VECTORED_CELLS {
        return Err(bad("tile larger than one vectored read"));
    }
    // Interleave a filler cell between data cells so the read is genuinely non-contiguous.
    let mut file = vec![0u8; 2 * cells * PAGE];
    for c in 0..cells {
        let src = &tile_bytes[c * PAGE..tile_bytes.len().min((c + 1) * PAGE)];
        file[2 * c * PAGE..2 * c * PAGE + src.len()].copy_from_slice(src);
        file[(2 * c + 1) * PAGE..(2 * c + 2) * PAGE].fill(0xEE);
    }
    let path = dir.join("cells.nxcells");
    std::fs::write(&path, &file)?;
    let (f, direct) = nexus_fm_sys::direct::open_direct(&path).map_err(sys)?;
    let offs: Vec<u64> = (0..cells).rev().map(|c| (2 * c * PAGE) as u64).collect();
    let (bufs, rep) = nexus_fm_sys::direct::read_cells_vectored(&f, file.len() as u64, &offs, PAGE)
        .map_err(sys)?;
    let mut out = Vec::with_capacity(tile_bytes.len());
    for b in bufs.iter().rev() {
        out.extend_from_slice(b.as_slice());
    }
    out.truncate(tile_bytes.len());
    Ok((out, rep, direct))
}

/// Column 2 (userfaultfd placeholder paging, Linux): exposes `tile_bytes` through a cold region whose pages
/// are installed only when touched; returns (bytes read through the region, faults served, resident pages
/// before and after the read).
#[cfg(target_os = "linux")]
pub fn grid_cold_region(
    tile_bytes: &[u8],
    spare_pages: usize,
) -> Result<(Vec<u8>, u64, usize, usize)> {
    let src: std::sync::Arc<Vec<u8>> = std::sync::Arc::new(tile_bytes.to_vec());
    let s2 = std::sync::Arc::clone(&src);
    let resolver: nexus_fm_sys::fault::Resolver =
        std::sync::Arc::new(move |idx, page: &mut [u8]| {
            let start = idx * PAGE;
            if start < s2.len() {
                let n = (s2.len() - start).min(PAGE);
                page[..n].copy_from_slice(&s2[start..start + n]);
            }
            true
        });
    let pages = tile_bytes.len().div_ceil(PAGE) + spare_pages;
    let region = nexus_fm_sys::fault::ColdRegion::new(pages * PAGE, resolver).map_err(sys)?;
    let before = region.resident_pages().map_err(sys)?;
    let out = region.as_slice()[..tile_bytes.len()].to_vec();
    let after = region.resident_pages().map_err(sys)?;
    if region.resolve_failures() != 0 {
        return Err(bad("cold page resolution failed"));
    }
    Ok((out, region.faults_served(), before, after))
}

/// Column 13 (selective per-segment AES-256-XTS): splits a topic container into segments (header page,
/// the tile's payload pages, a metadata page), encrypts only the selected ones and returns the result.
pub fn grid_xts_container(
    cipher: &XtsSegmentCipher,
    tile_bytes: &[u8],
    encrypt: &[usize],
) -> Result<Vec<Vec<u8>>> {
    let mut payload = tile_bytes.to_vec();
    payload.resize(payload.len().div_ceil(PAGE).max(1) * PAGE, 0);
    let header = vec![0x11u8; PAGE];
    let meta = vec![0x22u8; PAGE];
    encrypt_selected_segments(cipher, &[header, payload, meta], encrypt)
}
