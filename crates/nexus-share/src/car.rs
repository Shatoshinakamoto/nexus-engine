// =============================================================================
// File: crates/nexus-share/src/car.rs
// Purpose: CAR v1 (Content Addressable aRchive) write and read for share packages (plan row CSH-2). CAR is the
//          transport file IPFS trustless gateways return (`?format=car`) and `ipfs dag export` writes, so a package
//          can move between NEXUS peers, gateways and IPFS as one file whose every block is checked on arrival.
// Inputs / trust boundaries: CAR bytes from peers, gateways or files (UNTRUSTED). Outputs: a verified in-memory
//          block store, or CAR bytes written to a caller writer.
// Security controls:
//   - CWE-345 / NIST SI-7: every block is re-hashed against its CID while reading; one bad block refuses the file.
//   - CWE-20 / CWE-400 / CWE-409: header at most 1 KiB and exactly `{roots:[1 CID], version:1}` in canonical
//     DAG-CBOR; each section at most 2 MiB; total bytes and block count capped by the caller; duplicate blocks
//     are refused.
// Dependencies: crate::cid, crate::unixfs (BlockSink / BlockSource).
// =============================================================================

//! CAR v1 writer and verifying reader.

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::cid::{get_varint, put_varint, Cid};
use crate::unixfs::{BlockSink, BlockSource};

/// Largest CAR section (CID + block) accepted when reading.
pub const MAX_SECTION: usize = 2 << 20;

/// The canonical DAG-CBOR header `{"roots":[root],"version":1}`.
fn header(root: &Cid) -> Vec<u8> {
    let cid = root.to_bytes();
    let mut h = vec![0xa2]; // map(2)
    h.push(0x65); // text(5)
    h.extend_from_slice(b"roots");
    h.push(0x81); // array(1)
    h.extend_from_slice(&[0xd8, 0x2a]); // tag 42 (CID)
                                        // bytes(len+1): the 0x00 multibase-identity prefix, then the binary CID (36 bytes -> 37 fits one length byte).
    h.push(0x58);
    h.push((cid.len() + 1) as u8);
    h.push(0x00);
    h.extend_from_slice(&cid);
    h.push(0x67); // text(7)
    h.extend_from_slice(b"version");
    h.push(0x01);
    h
}

/// Writes a CAR v1 stream: header first, then each block as `varint(len) CID block`.
pub struct CarWriter<W: Write> {
    w: W,
}

impl<W: Write> CarWriter<W> {
    /// Starts a CAR whose single root is `root` (the root CID must be known first; build with a NullSink pass, or
    /// buffer blocks, then write).
    ///
    /// # Errors
    /// Write errors as text.
    pub fn new(mut w: W, root: &Cid) -> Result<Self, String> {
        let h = header(root);
        let mut v = Vec::new();
        put_varint(&mut v, h.len() as u64);
        w.write_all(&v).map_err(|_| "write_failed")?;
        w.write_all(&h).map_err(|_| "write_failed")?;
        Ok(Self { w })
    }

    /// Finishes and returns the writer.
    pub fn into_inner(self) -> W {
        self.w
    }
}

impl<W: Write> BlockSink for CarWriter<W> {
    fn put(&mut self, cid: &Cid, block: &[u8]) -> Result<(), String> {
        let c = cid.to_bytes();
        let mut v = Vec::new();
        put_varint(&mut v, (c.len() + block.len()) as u64);
        self.w.write_all(&v).map_err(|_| "write_failed")?;
        self.w.write_all(&c).map_err(|_| "write_failed")?;
        self.w.write_all(block).map_err(|_| "write_failed")?;
        Ok(())
    }
}

/// Collects blocks in memory in arrival order (used to build a package, then write it as a CAR in DFS order).
#[derive(Default, Debug)]
pub struct MemStore {
    order: Vec<Cid>,
    blocks: HashMap<Cid, Vec<u8>>,
    total: u64,
}

impl MemStore {
    /// Blocks in the order they were put, without duplicates.
    pub fn order(&self) -> &[Cid] {
        &self.order
    }
    /// Sum of block sizes.
    pub fn total_bytes(&self) -> u64 {
        self.total
    }
    /// Number of blocks.
    pub fn len(&self) -> usize {
        self.order.len()
    }
    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Writes all blocks as a CAR with `root`, root first then depth-first (the order `ipfs dag export` uses).
    ///
    /// # Errors
    /// `missing_block` when the DAG is incomplete; write errors.
    pub fn write_car<W: Write>(&self, root: &Cid, w: W) -> Result<W, String> {
        let mut cw = CarWriter::new(w, root)?;
        let mut seen = std::collections::HashSet::new();
        let mut stack = vec![*root];
        while let Some(c) = stack.pop() {
            if !seen.insert(c) {
                continue;
            }
            let b = self.blocks.get(&c).ok_or("missing_block")?;
            cw.put(&c, b)?;
            if c.codec == crate::cid::CODEC_DAG_PB {
                let n = crate::unixfs::decode_node(b)?;
                for (child, _, _) in n.links.iter().rev() {
                    stack.push(*child);
                }
            }
        }
        Ok(cw.into_inner())
    }
}

impl BlockSink for MemStore {
    fn put(&mut self, cid: &Cid, block: &[u8]) -> Result<(), String> {
        if !self.blocks.contains_key(cid) {
            self.order.push(*cid);
            self.total += block.len() as u64;
            self.blocks.insert(*cid, block.to_vec());
        }
        Ok(())
    }
}

impl BlockSource for MemStore {
    fn get(&self, cid: &Cid) -> Option<&[u8]> {
        self.blocks.get(cid).map(Vec::as_slice)
    }
}

/// Limits for [`read_car`].
#[derive(Debug, Clone, Copy)]
pub struct ReadLimits {
    pub max_total_bytes: u64,
    pub max_blocks: usize,
}

fn read_varint<R: Read>(r: &mut R) -> Result<Option<u64>, String> {
    let mut buf = Vec::with_capacity(9);
    for _ in 0..9 {
        let mut b = [0u8; 1];
        match r.read(&mut b) {
            Ok(0) if buf.is_empty() => return Ok(None),
            Ok(0) => return Err("truncated".into()),
            Ok(_) => {}
            Err(_) => return Err("read_failed".into()),
        }
        buf.push(b[0]);
        if b[0] & 0x80 == 0 {
            let mut p = 0;
            return get_varint(&buf, &mut p).map(Some).map_err(String::from);
        }
    }
    Err("bad_varint".into())
}

/// Reads a CAR v1, checking every block, and returns its root and the verified blocks.
///
/// # Errors
/// `bad_header`, `truncated`, `section_too_big`, `bad_cid`, `bad_block` (hash mismatch), `duplicate_block`,
/// `too_big`, `too_many_blocks`.
pub fn read_car<R: Read>(mut r: R, lim: ReadLimits) -> Result<(Cid, MemStore), String> {
    let hlen = read_varint(&mut r)?.ok_or("truncated")? as usize;
    // SECURITY: header length capped before allocation (CWE-400).
    if hlen == 0 || hlen > 1024 {
        return Err("bad_header".into());
    }
    let mut h = vec![0u8; hlen];
    r.read_exact(&mut h).map_err(|_| "truncated")?;
    // The header must be exactly the canonical single-root form we write; parse the root out of it.
    if h.len() < 12 || h[..10] != [0xa2, 0x65, b'r', b'o', b'o', b't', b's', 0x81, 0xd8, 0x2a] {
        return Err("bad_header".into());
    }
    if h[10] != 0x58 || h.get(12) != Some(&0x00) {
        return Err("bad_header".into());
    }
    let clen = h[11] as usize;
    let cend = 12 + clen;
    let root = Cid::from_bytes(h.get(13..cend).ok_or("bad_header")?).map_err(|_| "bad_header")?;
    if h.get(cend..) != Some(&[0x67, b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x01][..]) {
        return Err("bad_header".into());
    }
    let mut store = MemStore::default();
    while let Some(len) = read_varint(&mut r)? {
        let len = len as usize;
        if len > MAX_SECTION {
            return Err("section_too_big".into());
        }
        let mut sec = vec![0u8; len];
        r.read_exact(&mut sec).map_err(|_| "truncated")?;
        let mut p = 0;
        let cid = Cid::read(&sec, &mut p).map_err(String::from)?;
        let block = &sec[p..];
        // SECURITY: content is accepted only if it hashes to its CID (CWE-345).
        if !cid.verify_block(block) {
            return Err("bad_block".into());
        }
        if store.blocks.contains_key(&cid) {
            return Err("duplicate_block".into());
        }
        if store.total + block.len() as u64 > lim.max_total_bytes {
            return Err("too_big".into());
        }
        if store.len() >= lim.max_blocks {
            return Err("too_many_blocks".into());
        }
        store.put(&cid, block)?;
    }
    Ok((root, store))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unixfs::add_file;

    #[test]
    fn round_trip_and_tamper() {
        let data: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        let mut ms = MemStore::default();
        let b = add_file(&data[..], &mut ms).unwrap();
        let car = ms.write_car(&b.cid, Vec::new()).unwrap();
        let lim = ReadLimits {
            max_total_bytes: 10 << 20,
            max_blocks: 100,
        };
        let (root, store) = read_car(&car[..], lim).unwrap();
        assert_eq!(root, b.cid);
        assert_eq!(store.len(), ms.len());
        // Flip one byte of the last block's data: refused.
        let mut bad = car.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(read_car(&bad[..], lim).unwrap_err(), "bad_block");
        // Caps hold.
        let small = ReadLimits {
            max_total_bytes: 1000,
            max_blocks: 100,
        };
        assert_eq!(read_car(&car[..], small).unwrap_err(), "too_big");
        // Junk header.
        assert!(read_car(&[0x05, 1, 2, 3, 4, 5][..], lim).is_err());
    }
}
