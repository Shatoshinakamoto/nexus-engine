//! File: crates/nexus-swarm/src/manifest.rs
//!
//! Purpose: slice manifests and swarm ids (task `SWM-4`, decision `SWM-D4`). A manifest describes one model as a
//! list of **slices**: each slice is a list of byte ranges in the model's files plus the SHA-256 of those bytes.
//! The slices cover every byte of every file exactly once (tensor slices from the runtime's slice plan, plus
//! `meta.<shard>.<n>` slices for headers and padding), so a node that has every slice can rebuild the files and check
//! them against the file hashes. The swarm id is derived from the model's identity and the manifest's digest, so
//! the same model sliced the same way gets the same swarm on every machine, and any changed byte gets another one.
//!
//! Inputs/outputs: [`build`] takes the file sizes and hashes, the tensor slice ranges (from `big_model::plan_slices`
//! for GGUF, or `.nxm` chunk ranges) and a reader for the file bytes; it returns a [`Manifest`]. [`Manifest::encode`]
//! and [`decode`] give the binary wire form used between peers (`SWM-8`). Trust boundary: a manifest received from a
//! peer is untrusted until its swarm id matches one the user's own model produced, or a signed publisher manifest
//! (later); [`decode`] parses untrusted bytes.
//!
//! Security controls:
//! - CWE-345 / CWE-494 (`SWM-SR-6`): content is addressed by SHA-256; [`Manifest::verify_slice`] checks a received
//!   slice before it leaves quarantine; whole files are checked against their hashes once complete.
//! - Domain separation (`SWM-D2`): digests start with `NEXUS-SWARM-V1\n` and a purpose word, so a manifest digest
//!   can never be confused with a file hash or another NEXUS digest.
//! - CWE-20 / CWE-400 / CWE-190: [`build`] refuses ranges outside a file, overlaps and arithmetic overflow; [`decode`]
//!   enforces caps on counts and lengths before allocating and requires the exact canonical layout (ranges sorted,
//!   covering every byte), so one manifest has one encoding.
//!
//! Dependencies: sha2 (SHA-256, already in the workspace), hex.

use sha2::{Digest, Sha256};

/// Most files in one model.
pub const MAX_SHARDS: usize = 1024;
/// Most slices in one manifest.
pub const MAX_SLICES: usize = 1 << 20;
/// Most byte ranges in one manifest (all slices together).
pub const MAX_RANGES: usize = 1 << 22;
/// Longest slice group name.
pub const MAX_GROUP_LEN: usize = 64;
/// Largest meta (header / padding) slice; longer gaps are split.
pub const META_SLICE_BYTES: u64 = 64 << 20;

/// Which loader the slices belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    /// GGUF (single or split), sliced by `big_model::plan_slices`.
    Gguf = 1,
    /// `.nxm` / `.nexus` container, sliced by chunk ranges.
    Nxm = 2,
    /// safetensors (single or sharded), sliced by tensor ranges.
    Safetensors = 3,
}

impl SourceFormat {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => SourceFormat::Gguf,
            2 => SourceFormat::Nxm,
            3 => SourceFormat::Safetensors,
            _ => return None,
        })
    }
}

/// One model file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shard {
    pub bytes: u64,
    pub sha256: [u8; 32],
}

/// One byte range of one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    pub shard: u32,
    pub offset: u64,
    pub len: u64,
}

/// One slice: its ranges in order and the SHA-256 of their bytes concatenated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slice {
    /// `head`, `blk.N.core`, `blk.N.experts[a..b)`, `tail`, `meta.<shard>.<n>`, ...
    pub group: String,
    pub ranges: Vec<Range>,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

/// A model's slice manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub format: SourceFormat,
    /// The model's identity (for example the Ollama blob digest, or a `.nxm` payload hash).
    pub base_sha256: [u8; 32],
    pub shards: Vec<Shard>,
    pub slices: Vec<Slice>,
}

/// Why a manifest was refused (fixed codes, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("manifest-too-large")]
    TooLarge,
    #[error("manifest-range-outside-file")]
    OutOfBounds,
    #[error("manifest-ranges-overlap")]
    Overlap,
    #[error("manifest-bad-group")]
    BadGroup,
    #[error("manifest-empty-slice")]
    EmptySlice,
    #[error("manifest-not-canonical")]
    NotCanonical,
    #[error("manifest-truncated")]
    Truncated,
    #[error("manifest-bad-format")]
    BadFormat,
    #[error("manifest-read-failed")]
    ReadFailed,
}

/// Group names: `[a-z0-9_.\[\])-]`, 1..=64 bytes (they are labels, never paths or code).
fn valid_group(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= MAX_GROUP_LEN
        && g.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.[])-".contains(&b))
}

/// Build a manifest.
///
/// # Parameters
/// - `format`, `base_sha256`: the model's loader and identity.
/// - `shards`: every file's size and SHA-256, in file order.
/// - `tensor_slices`: `(group, ranges)` in forward order; ranges may span files.
/// - `read`: reads `len` bytes at `offset` of file `shard` into the buffer (the caller opens the files).
///
/// # Returns
/// The manifest, with `meta.<shard>.<n>` slices appended for every byte no tensor slice covers.
///
/// # Errors
/// [`ManifestError`] for out-of-range or overlapping ranges, bad group names, too many items or a failed read.
///
/// # Security
/// Bounds and overlap checks with checked arithmetic (CWE-190, CWE-20); every byte is hashed from the file itself.
pub fn build(
    format: SourceFormat,
    base_sha256: [u8; 32],
    shards: Vec<Shard>,
    tensor_slices: Vec<(String, Vec<Range>)>,
    mut read: impl FnMut(u32, u64, &mut [u8]) -> std::io::Result<()>,
) -> Result<Manifest, ManifestError> {
    if shards.len() > MAX_SHARDS || tensor_slices.len() > MAX_SLICES {
        return Err(ManifestError::TooLarge);
    }
    // Collect every range with its slice index, check bounds, then overlaps.
    let mut all: Vec<Range> = Vec::new();
    for (group, ranges) in &tensor_slices {
        if !valid_group(group) || group.starts_with("meta.") {
            return Err(ManifestError::BadGroup);
        }
        if ranges.is_empty() {
            return Err(ManifestError::EmptySlice);
        }
        for r in ranges {
            let shard = shards
                .get(r.shard as usize)
                .ok_or(ManifestError::OutOfBounds)?;
            let end = r
                .offset
                .checked_add(r.len)
                .ok_or(ManifestError::OutOfBounds)?;
            if r.len == 0 || end > shard.bytes {
                return Err(ManifestError::OutOfBounds);
            }
            all.push(*r);
        }
    }
    if all.len() > MAX_RANGES {
        return Err(ManifestError::TooLarge);
    }
    all.sort();
    for w in all.windows(2) {
        if w[0].shard == w[1].shard && w[0].offset + w[0].len > w[1].offset {
            return Err(ManifestError::Overlap);
        }
    }
    // Gaps become meta slices, so the slices cover every byte exactly once.
    let mut slices_in: Vec<(String, Vec<Range>)> = tensor_slices;
    for (si, shard) in shards.iter().enumerate() {
        let si = si as u32;
        let mut cursor = 0u64;
        let mut n = 0usize;
        let mut push_gap = |from: u64, to: u64, slices_in: &mut Vec<(String, Vec<Range>)>| {
            let mut at = from;
            while at < to {
                let len = (to - at).min(META_SLICE_BYTES);
                slices_in.push((
                    format!("meta.{si}.{n}"),
                    vec![Range {
                        shard: si,
                        offset: at,
                        len,
                    }],
                ));
                n += 1;
                at += len;
            }
        };
        for r in all.iter().filter(|r| r.shard == si) {
            push_gap(cursor, r.offset, &mut slices_in);
            cursor = r.offset + r.len;
        }
        push_gap(cursor, shard.bytes, &mut slices_in);
    }
    if slices_in.len() > MAX_SLICES {
        return Err(ManifestError::TooLarge);
    }
    // Hash every slice from the files.
    let mut slices = Vec::with_capacity(slices_in.len());
    let mut buf = vec![0u8; 1 << 20];
    for (group, ranges) in slices_in {
        let mut h = Sha256::new();
        let mut bytes = 0u64;
        for r in &ranges {
            let mut done = 0u64;
            while done < r.len {
                let n = (r.len - done).min(buf.len() as u64) as usize;
                read(r.shard, r.offset + done, &mut buf[..n])
                    .map_err(|_| ManifestError::ReadFailed)?;
                h.update(&buf[..n]);
                done += n as u64;
            }
            bytes += r.len;
        }
        slices.push(Slice {
            group,
            ranges,
            bytes,
            sha256: h.finalize().into(),
        });
    }
    Ok(Manifest {
        format,
        base_sha256,
        shards,
        slices,
    })
}

/// Append a length-checked u32.
fn put_u32(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u32).to_be_bytes());
}

impl Manifest {
    /// The canonical binary form: `NEXUS-SWARM-V1\nmanifest\n`, format, base, shards, slices (each: group, ranges,
    /// hash). Big-endian integers.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"NEXUS-SWARM-V1\nmanifest\n");
        out.push(self.format as u8);
        out.extend_from_slice(&self.base_sha256);
        put_u32(&mut out, self.shards.len());
        for s in &self.shards {
            out.extend_from_slice(&s.bytes.to_be_bytes());
            out.extend_from_slice(&s.sha256);
        }
        put_u32(&mut out, self.slices.len());
        for s in &self.slices {
            out.push(s.group.len() as u8);
            out.extend_from_slice(s.group.as_bytes());
            put_u32(&mut out, s.ranges.len());
            for r in &s.ranges {
                out.extend_from_slice(&r.shard.to_be_bytes());
                out.extend_from_slice(&r.offset.to_be_bytes());
                out.extend_from_slice(&r.len.to_be_bytes());
            }
            out.extend_from_slice(&s.sha256);
        }
        out
    }

    /// SHA-256 of [`Manifest::encode`].
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// The swarm id: SHA-256 of `NEXUS-SWARM-V1\nswarm\n` + base identity + manifest digest (`SWM-D4`).
    pub fn swarm_id(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"NEXUS-SWARM-V1\nswarm\n");
        h.update(self.base_sha256);
        h.update(self.digest());
        h.finalize().into()
    }

    /// Check a received slice before it leaves quarantine (`SWM-SR-6`).
    pub fn verify_slice(&self, index: usize, bytes: &[u8]) -> bool {
        match self.slices.get(index) {
            Some(s) => {
                s.bytes == bytes.len() as u64 && <[u8; 32]>::from(Sha256::digest(bytes)) == s.sha256
            }
            None => false,
        }
    }

    /// Total bytes of all files.
    pub fn total_bytes(&self) -> u64 {
        self.shards.iter().map(|s| s.bytes).sum()
    }
}

/// A bounds-checked reader over untrusted bytes.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ManifestError> {
        if self.b.len() - self.at < n {
            return Err(ManifestError::Truncated);
        }
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ManifestError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, ManifestError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, ManifestError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn h32(&mut self) -> Result<[u8; 32], ManifestError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
}

/// Parse a manifest received from a peer.
///
/// # Security
/// Counts are checked against the caps and against the bytes actually left before any allocation (CWE-400,
/// CWE-789); every range is in bounds; ranges cover every byte of every file exactly once; the input must end
/// exactly where the manifest ends; the result re-encodes to the same bytes (one encoding per manifest).
pub fn decode(b: &[u8]) -> Result<Manifest, ManifestError> {
    const PREFIX: &[u8] = b"NEXUS-SWARM-V1\nmanifest\n";
    let mut r = Reader { b, at: 0 };
    if r.take(PREFIX.len())? != PREFIX {
        return Err(ManifestError::BadFormat);
    }
    let format = SourceFormat::from_u8(r.u8()?).ok_or(ManifestError::BadFormat)?;
    let base_sha256 = r.h32()?;
    let n_shards = r.u32()? as usize;
    if n_shards > MAX_SHARDS || n_shards.saturating_mul(40) > b.len() - r.at {
        return Err(ManifestError::TooLarge);
    }
    let mut shards = Vec::with_capacity(n_shards);
    for _ in 0..n_shards {
        shards.push(Shard {
            bytes: r.u64()?,
            sha256: r.h32()?,
        });
    }
    let n_slices = r.u32()? as usize;
    // Each slice needs at least 1 + 1 + 4 + 20 + 32 bytes.
    if n_slices > MAX_SLICES || n_slices.saturating_mul(58) > b.len() - r.at {
        return Err(ManifestError::TooLarge);
    }
    let mut slices = Vec::with_capacity(n_slices);
    let mut all: Vec<Range> = Vec::new();
    for _ in 0..n_slices {
        let gl = r.u8()? as usize;
        let group = std::str::from_utf8(r.take(gl)?)
            .map_err(|_| ManifestError::BadGroup)?
            .to_string();
        if !valid_group(&group) {
            return Err(ManifestError::BadGroup);
        }
        let n_ranges = r.u32()? as usize;
        if n_ranges == 0 {
            return Err(ManifestError::EmptySlice);
        }
        if all.len() + n_ranges > MAX_RANGES || n_ranges.saturating_mul(20) > b.len() - r.at {
            return Err(ManifestError::TooLarge);
        }
        let mut ranges = Vec::with_capacity(n_ranges);
        let mut bytes = 0u64;
        for _ in 0..n_ranges {
            let rg = Range {
                shard: r.u32()?,
                offset: r.u64()?,
                len: r.u64()?,
            };
            let shard = shards
                .get(rg.shard as usize)
                .ok_or(ManifestError::OutOfBounds)?;
            let end = rg
                .offset
                .checked_add(rg.len)
                .ok_or(ManifestError::OutOfBounds)?;
            if rg.len == 0 || end > shard.bytes {
                return Err(ManifestError::OutOfBounds);
            }
            bytes = bytes
                .checked_add(rg.len)
                .ok_or(ManifestError::OutOfBounds)?;
            ranges.push(rg);
            all.push(rg);
        }
        let sha256 = r.h32()?;
        slices.push(Slice {
            group,
            ranges,
            bytes,
            sha256,
        });
    }
    if r.at != b.len() {
        return Err(ManifestError::NotCanonical);
    }
    // SECURITY: ranges must tile every file exactly (no gap, no overlap), so a complete set of slices rebuilds the
    // files and nothing outside them is ever requested or written.
    all.sort();
    let mut expect = (0u32, 0u64);
    for rg in &all {
        while expect.0 < rg.shard {
            if expect.1 != shards[expect.0 as usize].bytes {
                return Err(ManifestError::NotCanonical);
            }
            expect = (expect.0 + 1, 0);
        }
        if rg.offset != expect.1 {
            return Err(if rg.offset < expect.1 {
                ManifestError::Overlap
            } else {
                ManifestError::NotCanonical
            });
        }
        expect.1 = rg.offset + rg.len;
    }
    while (expect.0 as usize) < shards.len() {
        if expect.1 != shards[expect.0 as usize].bytes {
            return Err(ManifestError::NotCanonical);
        }
        expect = (expect.0 + 1, 0);
    }
    Ok(Manifest {
        format,
        base_sha256,
        shards,
        slices,
    })
}

/// Which slices a node has: one bit per slice, sent in `have` messages (`SWM-8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaveMap {
    n: usize,
    bits: Vec<u64>,
}

impl HaveMap {
    /// An empty map for `n` slices.
    pub fn new(n: usize) -> Self {
        Self {
            n,
            bits: vec![0; n.div_ceil(64)],
        }
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn set(&mut self, i: usize) {
        if i < self.n {
            self.bits[i / 64] |= 1 << (i % 64);
        }
    }

    pub fn has(&self, i: usize) -> bool {
        i < self.n && self.bits[i / 64] & (1 << (i % 64)) != 0
    }

    pub fn count(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Wire form: the bits as little-endian bytes, exactly `ceil(n / 8)` bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self.bits.iter().flat_map(|w| w.to_le_bytes()).collect();
        out.truncate(self.n.div_ceil(8));
        out
    }

    /// Parse a peer's map for a manifest of `n` slices.
    ///
    /// # Security
    /// Exact length and zero padding bits required (CWE-20); size is bounded by the manifest the caller holds.
    pub fn from_bytes(n: usize, b: &[u8]) -> Option<Self> {
        if b.len() != n.div_ceil(8) {
            return None;
        }
        let mut m = Self::new(n);
        for (i, byte) in b.iter().enumerate() {
            m.bits[i / 8] |= (*byte as u64) << ((i % 8) * 8);
        }
        // Padding bits past n must be zero.
        if (n..m.bits.len() * 64).any(|i| m.bits[i / 64] & (1 << (i % 64)) != 0) {
            return None;
        }
        Some(m)
    }
}

/// Slices this node lacks, rarest among `peers` first (ties by index); slices no peer has are left out.
pub fn rarest_first(local: &HaveMap, peers: &[HaveMap]) -> Vec<usize> {
    let mut wanted: Vec<(usize, usize)> = (0..local.len())
        .filter(|&i| !local.has(i))
        .map(|i| {
            (
                peers
                    .iter()
                    .filter(|p| p.len() == local.len() && p.has(i))
                    .count(),
                i,
            )
        })
        .filter(|(c, _)| *c > 0)
        .collect();
    wanted.sort();
    wanted.into_iter().map(|(_, i)| i).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two in-memory "files" and a reader over them.
    fn files() -> Vec<Vec<u8>> {
        vec![
            (0..1000u32).map(|i| (i * 7) as u8).collect(),
            (0..300u32).map(|i| (i * 13) as u8).collect(),
        ]
    }

    fn make(files: &[Vec<u8>]) -> Manifest {
        let shards = files
            .iter()
            .map(|f| Shard {
                bytes: f.len() as u64,
                sha256: Sha256::digest(f).into(),
            })
            .collect();
        let tensors = vec![
            (
                "head".to_string(),
                vec![Range {
                    shard: 0,
                    offset: 100,
                    len: 200,
                }],
            ),
            (
                "blk.0.core".to_string(),
                vec![
                    Range {
                        shard: 0,
                        offset: 300,
                        len: 600,
                    },
                    Range {
                        shard: 1,
                        offset: 0,
                        len: 50,
                    },
                ],
            ),
            (
                "tail".to_string(),
                vec![Range {
                    shard: 1,
                    offset: 60,
                    len: 200,
                }],
            ),
        ];
        build(
            SourceFormat::Gguf,
            [9u8; 32],
            shards,
            tensors,
            |s, off, buf| {
                buf.copy_from_slice(&files[s as usize][off as usize..off as usize + buf.len()]);
                Ok(())
            },
        )
        .unwrap()
    }

    #[test]
    fn covers_every_byte_and_round_trips() {
        let f = files();
        let m = make(&f);
        // Tensor slices + gaps [0,100) [900,1000) in file 0 and [50,60) [260,300) in file 1.
        assert_eq!(m.slices.len(), 7);
        assert_eq!(
            m.slices.iter().map(|s| s.bytes).sum::<u64>(),
            m.total_bytes()
        );
        let enc = m.encode();
        let d = decode(&enc).unwrap();
        assert_eq!(d, m);
        assert_eq!(d.encode(), enc);
        // Rebuild the files from slices and check every slice.
        let mut out = vec![vec![0u8; 1000], vec![0u8; 300]];
        for (i, s) in m.slices.iter().enumerate() {
            let mut bytes = Vec::new();
            for r in &s.ranges {
                bytes.extend_from_slice(
                    &f[r.shard as usize][r.offset as usize..(r.offset + r.len) as usize],
                );
            }
            assert!(m.verify_slice(i, &bytes));
            let mut at = 0;
            for r in &s.ranges {
                out[r.shard as usize][r.offset as usize..(r.offset + r.len) as usize]
                    .copy_from_slice(&bytes[at..at + r.len as usize]);
                at += r.len as usize;
            }
        }
        assert_eq!(out, f);
        assert!(!m.verify_slice(0, b"wrong"));
        assert!(!m.verify_slice(99, b""));
    }

    #[test]
    fn swarm_id_is_stable_and_content_bound() {
        let f = files();
        let a = make(&f);
        let b = make(&f);
        assert_eq!(a.swarm_id(), b.swarm_id());
        let mut g = f.clone();
        g[1][299] ^= 1;
        assert_ne!(make(&g).swarm_id(), a.swarm_id());
        let mut c = a.clone();
        c.base_sha256 = [8u8; 32];
        assert_ne!(c.swarm_id(), a.swarm_id());
    }

    #[test]
    fn build_refuses_bad_ranges() {
        let f = files();
        let shards: Vec<Shard> = f
            .iter()
            .map(|x| Shard {
                bytes: x.len() as u64,
                sha256: [0; 32],
            })
            .collect();
        let rd = |_: u32, _: u64, _: &mut [u8]| Ok(());
        let one = |g: &str, r: Range| vec![(g.to_string(), vec![r])];
        assert_eq!(
            build(
                SourceFormat::Gguf,
                [0; 32],
                shards.clone(),
                one(
                    "x",
                    Range {
                        shard: 0,
                        offset: 900,
                        len: 101
                    }
                ),
                rd
            )
            .unwrap_err(),
            ManifestError::OutOfBounds
        );
        assert_eq!(
            build(
                SourceFormat::Gguf,
                [0; 32],
                shards.clone(),
                one(
                    "x",
                    Range {
                        shard: 2,
                        offset: 0,
                        len: 1
                    }
                ),
                rd
            )
            .unwrap_err(),
            ManifestError::OutOfBounds
        );
        assert_eq!(
            build(
                SourceFormat::Gguf,
                [0; 32],
                shards.clone(),
                one(
                    "x",
                    Range {
                        shard: 0,
                        offset: u64::MAX,
                        len: 2
                    }
                ),
                rd
            )
            .unwrap_err(),
            ManifestError::OutOfBounds
        );
        let two = vec![
            (
                "a".to_string(),
                vec![Range {
                    shard: 0,
                    offset: 0,
                    len: 10,
                }],
            ),
            (
                "b".to_string(),
                vec![Range {
                    shard: 0,
                    offset: 5,
                    len: 10,
                }],
            ),
        ];
        assert_eq!(
            build(SourceFormat::Gguf, [0; 32], shards.clone(), two, rd).unwrap_err(),
            ManifestError::Overlap
        );
        assert_eq!(
            build(
                SourceFormat::Gguf,
                [0; 32],
                shards.clone(),
                one(
                    "../etc",
                    Range {
                        shard: 0,
                        offset: 0,
                        len: 1
                    }
                ),
                rd
            )
            .unwrap_err(),
            ManifestError::BadGroup
        );
        assert_eq!(
            build(
                SourceFormat::Gguf,
                [0; 32],
                shards,
                one(
                    "meta.0.0",
                    Range {
                        shard: 0,
                        offset: 0,
                        len: 1
                    }
                ),
                rd
            )
            .unwrap_err(),
            ManifestError::BadGroup
        );
    }

    #[test]
    fn decode_refuses_malformed() {
        let m = make(&files());
        let enc = m.encode();
        assert_eq!(
            decode(&enc[..enc.len() - 1]).unwrap_err(),
            ManifestError::Truncated
        );
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(decode(&long).unwrap_err(), ManifestError::NotCanonical);
        assert_eq!(decode(b"garbage").unwrap_err(), ManifestError::Truncated);
        let mut bad = enc.clone();
        bad[24] = 9; // unknown format byte
        assert_eq!(decode(&bad).unwrap_err(), ManifestError::BadFormat);
        // Huge declared counts are refused before allocation.
        let mut huge = enc[..57].to_vec();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode(&huge).unwrap_err(), ManifestError::TooLarge);
        // Drop the last slice: a gap appears, refused.
        let mut gap = m.clone();
        gap.slices.pop();
        assert_eq!(
            decode(&gap.encode()).unwrap_err(),
            ManifestError::NotCanonical
        );
        // Duplicate a slice: overlap, refused.
        let mut dup = m.clone();
        let s = dup.slices[0].clone();
        dup.slices.push(s);
        assert_eq!(decode(&dup.encode()).unwrap_err(), ManifestError::Overlap);
    }

    #[test]
    fn have_maps_and_rarest_first() {
        let mut mine = HaveMap::new(70);
        mine.set(0);
        let mut p1 = HaveMap::new(70);
        let mut p2 = HaveMap::new(70);
        for i in 0..70 {
            p1.set(i);
        }
        p2.set(5);
        p2.set(69);
        let b = p2.to_bytes();
        assert_eq!(b.len(), 9);
        assert_eq!(HaveMap::from_bytes(70, &b), Some(p2.clone()));
        assert_eq!(HaveMap::from_bytes(70, &b[..8]), None);
        let mut pad = b.clone();
        pad[8] |= 0x80; // bit 71, past n
        assert_eq!(HaveMap::from_bytes(70, &pad), None);
        let order = rarest_first(&mine, &[p1, p2]);
        assert_eq!(order.len(), 69);
        assert!(!order.contains(&0));
        // Slices held only by p1 (count 1) come before 5 and 69 (count 2).
        assert_eq!(&order[order.len() - 2..], &[5, 69]);
    }
}
