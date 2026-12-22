// =============================================================================
// File: crates/nexus-share/src/unixfs.rs
// Purpose: build and read IPFS UnixFS DAGs for share packages (plan row CSH-2), byte-identical to what
//          `ipfs add --cid-version=1` (Kubo 0.39 defaults: 256 KiB chunks, raw leaves, balanced layout, 174 links
//          per node, basic directories) produces. The same bytes therefore have the same CID inside NEXUS and on
//          the public IPFS network, so any IPFS provider can serve a NEXUS package and NEXUS can verify it.
// Inputs / trust boundaries: files from the publisher's own disk when building (trusted caller, but paths are
//          still checked); dag-pb nodes and raw blocks from peers when reading (UNTRUSTED).
// Outputs: blocks handed to a caller sink (streamed, so a 70 GB model never sits in memory) and the root node;
//          when reading, the files written under a caller folder.
// Security controls:
//   - CWE-345 / NIST SI-7: every block read is looked up by CID and re-hashed by the store (`car::BlockStore`)
//     before it is decoded; nothing is trusted because a peer said so.
//   - CWE-22 / CWE-59: names are single path segments from an allow-list (no `..`, `/`, `\`, NUL, drive letters,
//     leading dot-dot or control characters); symbolic links are never followed when building; output files are
//     created new under the target folder only.
//   - CWE-400 / CWE-409 / CWE-674: limits on depth, entries, links per node, node size, total bytes and file
//     count; a DAG that reuses a node (a "zip bomb" by reference) is counted every time it is reached.
// Dependencies: crate::cid.
// =============================================================================

//! UnixFS (dag-pb) file and directory DAGs matching Kubo's `ipfs add --cid-version=1`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use crate::cid::{get_varint, put_varint, Cid, CODEC_DAG_PB, CODEC_RAW};

/// Chunk size of `ipfs add` (`size-262144`).
pub const CHUNK: usize = 262_144;
/// Links per node of Kubo's balanced layout.
pub const MAX_LINKS: usize = 174;
/// Most entries in one package folder (kept far below Kubo's HAMT sharding threshold, so folders stay "basic").
pub const MAX_DIR_ENTRIES: usize = 1_000;
/// Deepest folder nesting in a package.
pub const MAX_DEPTH: usize = 8;
/// Largest dag-pb node accepted when reading (Kubo's own nodes stay far below 1 MiB).
pub const MAX_NODE: usize = 1 << 20;

/// A built node: its CID, the cumulative serialized size of its subtree (dag-pb `Tsize`) and its file size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Built {
    pub cid: Cid,
    pub tsize: u64,
    pub filesize: u64,
}

/// Where built blocks go (a CAR writer, a block folder, or nothing for `--only-hash`).
pub trait BlockSink {
    /// Takes one block.
    ///
    /// # Errors
    /// Any text; building stops at the first error.
    fn put(&mut self, cid: &Cid, block: &[u8]) -> Result<(), String>;
}

/// A sink that keeps nothing (hash only).
pub struct NullSink;
impl BlockSink for NullSink {
    fn put(&mut self, _: &Cid, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

fn put_field_bytes(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn put_field_varint(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

/// Encodes a dag-pb node the way go-merkledag does: all links (field 2) first, then Data (field 1).
fn encode_node(links: &[(Cid, &str, u64)], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (cid, name, tsize) in links {
        let mut l = Vec::new();
        put_field_bytes(&mut l, 1, &cid.to_bytes());
        // Kubo writes the Name field even when it is empty.
        put_field_bytes(&mut l, 2, name.as_bytes());
        put_field_varint(&mut l, 3, *tsize);
        put_field_bytes(&mut out, 2, &l);
    }
    put_field_bytes(&mut out, 1, data);
    out
}

fn unixfs_file_data(filesize: u64, blocksizes: &[u64]) -> Vec<u8> {
    let mut d = Vec::new();
    put_field_varint(&mut d, 1, 2); // Type = File
    put_field_varint(&mut d, 3, filesize);
    for b in blocksizes {
        put_field_varint(&mut d, 4, *b);
    }
    d
}

/// Builds the UnixFS DAG of one file from `r`, streaming blocks to `sink`.
///
/// One chunk or less gives a single raw block (as Kubo does); more gives a balanced tree of dag-pb nodes.
///
/// # Errors
/// Read errors and sink errors, as text.
pub fn add_file<R: Read>(mut r: R, sink: &mut dyn BlockSink) -> Result<Built, String> {
    let mut leaves: Vec<Built> = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let mut filled = 0;
        while filled < CHUNK {
            let n = r.read(&mut buf[filled..]).map_err(|_| "read_failed")?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 && !leaves.is_empty() {
            break;
        }
        let block = &buf[..filled];
        let cid = Cid::of(CODEC_RAW, block);
        sink.put(&cid, block)?;
        leaves.push(Built {
            cid,
            tsize: filled as u64,
            filesize: filled as u64,
        });
        if filled < CHUNK {
            break;
        }
    }
    if leaves.len() == 1 {
        return Ok(leaves[0]);
    }
    // Balanced layout: group 174 at a time, level by level, until one root (same shape as go's balanced builder).
    let mut level = leaves;
    loop {
        let mut next = Vec::with_capacity(level.len().div_ceil(MAX_LINKS));
        for group in level.chunks(MAX_LINKS) {
            let filesize: u64 = group.iter().map(|b| b.filesize).sum();
            let sizes: Vec<u64> = group.iter().map(|b| b.filesize).collect();
            let links: Vec<(Cid, &str, u64)> = group.iter().map(|b| (b.cid, "", b.tsize)).collect();
            let node = encode_node(&links, &unixfs_file_data(filesize, &sizes));
            let cid = Cid::of(CODEC_DAG_PB, &node);
            sink.put(&cid, &node)?;
            next.push(Built {
                cid,
                tsize: node.len() as u64 + group.iter().map(|b| b.tsize).sum::<u64>(),
                filesize,
            });
        }
        if next.len() == 1 {
            return Ok(next[0]);
        }
        level = next;
    }
}

/// True when `name` may be one path segment of a share package.
///
/// # Security
/// Allow-list (CWE-22): 1..=128 bytes of `[A-Za-z0-9._-]`, not starting with `.` (no `..`, no hidden files), so
/// no name can climb out of the package folder or mean something special on Windows or Unix.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Builds the UnixFS DAG of a package folder (basic directories, entries sorted by name).
///
/// # Errors
/// `bad_name`, `symlink_refused`, `too_deep`, `too_many_entries`, `not_file_or_dir`, read and sink errors.
///
/// # Security
/// Uses `symlink_metadata` so a link is refused, never followed (CWE-59).
pub fn add_dir(dir: &Path, sink: &mut dyn BlockSink) -> Result<Built, String> {
    add_dir_at(dir, sink, 0)
}

fn add_dir_at(dir: &Path, sink: &mut dyn BlockSink, depth: usize) -> Result<Built, String> {
    if depth > MAX_DEPTH {
        return Err("too_deep".into());
    }
    let mut entries: BTreeMap<String, Built> = BTreeMap::new();
    for e in std::fs::read_dir(dir).map_err(|_| "read_failed")? {
        let e = e.map_err(|_| "read_failed")?;
        let name = e.file_name().into_string().map_err(|_| "bad_name")?;
        if !name_ok(&name) {
            return Err(format!("bad_name:{}", sanitize(&name)));
        }
        if entries.len() >= MAX_DIR_ENTRIES {
            return Err("too_many_entries".into());
        }
        let p = e.path();
        let m = std::fs::symlink_metadata(&p).map_err(|_| "read_failed")?;
        let b = if m.file_type().is_symlink() {
            return Err("symlink_refused".into());
        } else if m.is_dir() {
            add_dir_at(&p, sink, depth + 1)?
        } else if m.is_file() {
            add_file(std::fs::File::open(&p).map_err(|_| "read_failed")?, sink)?
        } else {
            return Err("not_file_or_dir".into());
        };
        entries.insert(name, b);
    }
    // BTreeMap<String> iterates in byte order, which is the order Kubo sorts directory links by.
    let links: Vec<(Cid, &str, u64)> = entries
        .iter()
        .map(|(n, b)| (b.cid, n.as_str(), b.tsize))
        .collect();
    let mut data = Vec::new();
    put_field_varint(&mut data, 1, 1); // Type = Directory
    let node = encode_node(&links, &data);
    let cid = Cid::of(CODEC_DAG_PB, &node);
    sink.put(&cid, &node)?;
    Ok(Built {
        cid,
        tsize: node.len() as u64 + entries.values().map(|b| b.tsize).sum::<u64>(),
        filesize: entries.values().map(|b| b.filesize).sum(),
    })
}

/// Text safe to put in an error or log line (CWE-117): printable ASCII only, at most 64 characters.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .take(64)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------------------------

/// A decoded dag-pb node.
#[derive(Debug, Default)]
pub struct PbNode {
    pub links: Vec<(Cid, String, u64)>,
    pub data: Vec<u8>,
}

fn get_bytes<'a>(b: &'a [u8], pos: &mut usize) -> Result<&'a [u8], &'static str> {
    let len = get_varint(b, pos)? as usize;
    let end = pos.checked_add(len).ok_or("bad_node")?;
    let s = b.get(*pos..end).ok_or("bad_node")?;
    *pos = end;
    Ok(s)
}

/// Decodes a dag-pb node (strict: only fields 1 and 2 at top level, 1..3 in links).
///
/// # Errors
/// `bad_node` on any malformed or oversized input.
pub fn decode_node(b: &[u8]) -> Result<PbNode, &'static str> {
    if b.len() > MAX_NODE {
        return Err("bad_node");
    }
    let mut n = PbNode::default();
    let mut pos = 0;
    while pos < b.len() {
        let key = get_varint(b, &mut pos)?;
        match key {
            0x12 => {
                if n.links.len() >= MAX_DIR_ENTRIES.max(MAX_LINKS) {
                    return Err("bad_node");
                }
                let l = get_bytes(b, &mut pos)?;
                let (mut cid, mut name, mut tsize) = (None, String::new(), 0u64);
                let mut p = 0;
                while p < l.len() {
                    match get_varint(l, &mut p)? {
                        0x0a => cid = Some(Cid::from_bytes(get_bytes(l, &mut p)?)?),
                        0x12 => {
                            name = std::str::from_utf8(get_bytes(l, &mut p)?)
                                .map_err(|_| "bad_node")?
                                .to_string()
                        }
                        0x18 => tsize = get_varint(l, &mut p)?,
                        _ => return Err("bad_node"),
                    }
                }
                n.links.push((cid.ok_or("bad_node")?, name, tsize));
            }
            0x0a => n.data = get_bytes(b, &mut pos)?.to_vec(),
            _ => return Err("bad_node"),
        }
    }
    Ok(n)
}

/// UnixFS Data: (type, filesize).
fn unixfs_type(data: &[u8]) -> Result<(u64, u64), &'static str> {
    let (mut ty, mut size, mut pos) = (None, 0u64, 0);
    while pos < data.len() {
        match get_varint(data, &mut pos)? {
            0x08 => ty = Some(get_varint(data, &mut pos)?),
            0x18 => size = get_varint(data, &mut pos)?,
            0x20 => {
                get_varint(data, &mut pos)?;
            }
            // Inline data (field 2) is not produced by `ipfs add` with raw leaves; refuse it (strict reader).
            _ => return Err("bad_unixfs"),
        }
    }
    Ok((ty.ok_or("bad_unixfs")?, size))
}

/// Where verified blocks are read from.
pub trait BlockSource {
    /// The block with this CID, already re-hashed against it, or `None`.
    fn get(&self, cid: &Cid) -> Option<&[u8]>;
}

/// Limits for [`unpack`].
#[derive(Debug, Clone, Copy)]
pub struct UnpackLimits {
    pub max_total_bytes: u64,
    pub max_files: usize,
}

/// Writes the package under `root` into the new folder `out` (which must not exist), checking every block.
///
/// # Errors
/// `missing_block`, `bad_node`, `bad_unixfs`, `bad_name`, `too_deep`, `too_big`, `too_many_files`, `exists`,
/// `size_mismatch`, `write_failed`.
pub fn unpack(
    src: &dyn BlockSource,
    root: &Cid,
    out: &Path,
    lim: UnpackLimits,
) -> Result<(u64, usize), String> {
    if out.exists() {
        return Err("exists".into());
    }
    let mut st = (0u64, 0usize);
    unpack_dir(src, root, out, 0, lim, &mut st)?;
    Ok(st)
}

fn unpack_dir(
    src: &dyn BlockSource,
    cid: &Cid,
    out: &Path,
    depth: usize,
    lim: UnpackLimits,
    st: &mut (u64, usize),
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("too_deep".into());
    }
    if cid.codec != CODEC_DAG_PB {
        return Err("bad_unixfs".into());
    }
    let node = decode_node(src.get(cid).ok_or("missing_block")?)?;
    if unixfs_type(&node.data)?.0 != 1 {
        return Err("bad_unixfs".into());
    }
    std::fs::create_dir(out).map_err(|_| "write_failed")?;
    let mut prev: Option<&str> = None;
    for (c, name, _) in &node.links {
        // SECURITY: path segment allow-list and strictly increasing names (no duplicates) (CWE-22, CWE-436).
        if !name_ok(name) || prev.is_some_and(|p| p >= name.as_str()) {
            return Err("bad_name".into());
        }
        prev = Some(name);
        let p = out.join(name);
        let is_dir = c.codec == CODEC_DAG_PB && {
            let n = decode_node(src.get(c).ok_or("missing_block")?)?;
            unixfs_type(&n.data)?.0 == 1
        };
        if is_dir {
            unpack_dir(src, c, &p, depth + 1, lim, st)?;
        } else {
            st.1 += 1;
            if st.1 > lim.max_files {
                return Err("too_many_files".into());
            }
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
                .map_err(|_| "write_failed")?;
            write_file(src, c, &mut f, lim, st, 0)?;
        }
    }
    Ok(())
}

fn write_file(
    src: &dyn BlockSource,
    cid: &Cid,
    f: &mut std::fs::File,
    lim: UnpackLimits,
    st: &mut (u64, usize),
    depth: usize,
) -> Result<u64, String> {
    use std::io::Write;
    if depth > 6 {
        return Err("too_deep".into());
    }
    let block = src.get(cid).ok_or("missing_block")?;
    if cid.codec == CODEC_RAW {
        st.0 += block.len() as u64;
        // SECURITY: total output cap checked before writing (CWE-409).
        if st.0 > lim.max_total_bytes {
            return Err("too_big".into());
        }
        f.write_all(block).map_err(|_| "write_failed")?;
        return Ok(block.len() as u64);
    }
    let node = decode_node(block)?;
    let (ty, size) = unixfs_type(&node.data)?;
    if ty != 2 {
        return Err("bad_unixfs".into());
    }
    let mut got = 0u64;
    for (c, _, _) in &node.links {
        got += write_file(src, c, f, lim, st, depth + 1)?;
    }
    if got != size {
        return Err("size_mismatch".into());
    }
    Ok(got)
}

/// Reads one UnixFS file (a raw leaf, or a file node over leaves) from `src` into memory.
///
/// Used for small files only, such as a README shown before a package is installed (CSH-PC-3).
///
/// # Errors
/// `missing_block`, `bad_node`, `bad_unixfs`, `too_deep`, `too_big`, `size_mismatch`.
///
/// Security: `max` bounds the bytes held (CWE-400, CWE-409); depth is bounded like `unpack`.
pub fn read_file(src: &dyn BlockSource, cid: &Cid, max: u64) -> Result<Vec<u8>, String> {
    fn walk(
        src: &dyn BlockSource,
        cid: &Cid,
        out: &mut Vec<u8>,
        max: u64,
        depth: usize,
    ) -> Result<u64, String> {
        if depth > 6 {
            return Err("too_deep".into());
        }
        let block = src.get(cid).ok_or("missing_block")?;
        if cid.codec == CODEC_RAW {
            // SECURITY: the cap is checked before the copy (CWE-409).
            if out.len() as u64 + block.len() as u64 > max {
                return Err("too_big".into());
            }
            out.extend_from_slice(block);
            return Ok(block.len() as u64);
        }
        let node = decode_node(block)?;
        let (ty, size) = unixfs_type(&node.data)?;
        if ty != 2 {
            return Err("bad_unixfs".into());
        }
        let mut got = 0u64;
        for (c, _, _) in &node.links {
            got += walk(src, c, out, max, depth + 1)?;
        }
        if got != size {
            return Err("size_mismatch".into());
        }
        Ok(got)
    }
    let mut out = Vec::new();
    walk(src, cid, &mut out, max, 0)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pattern the Kubo vectors were made from: byte i = (i*7+3) mod 251.
    pub(crate) fn pat(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 7 + 3) % 251) as u8).collect()
    }

    fn cid_of(n: usize) -> String {
        add_file(&pat(n)[..], &mut NullSink)
            .unwrap()
            .cid
            .to_string()
    }

    #[test]
    fn files_match_kubo() {
        // Kubo 0.39.0 `ipfs add --offline -Q --cid-version=1`, 2026-12-21 (see docs/files/share-package-format.md).
        let vectors = [
            (
                0,
                "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            ),
            (
                1,
                "bafkreiaij7wqrolyv5gx2glkordkq22yacpgg23bdwyweenwlknk37zjyu",
            ),
            (
                5,
                "bafkreigau4miwtuh2zfv75w35xdjmknudxwtrmepb543qxc3mpwuu22giy",
            ),
            (
                262_143,
                "bafkreibqltw5zu46ltfuhmc3ao5sxt6qzm35r7mnyhzrn7ou7mwkyh5inm",
            ),
            (
                262_144,
                "bafkreid3ofkvqtwnytdm4cxy3aidkhcqq6i2nv5w3nvyvfwmkuonkyqeai",
            ),
            (
                262_145,
                "bafybeigrosvbbw24eykfaduzjk4rkdmyo7khbhw2ybhqz3g23oa5nsc4cm",
            ),
            (
                1_048_593,
                "bafybeig7zbxz2os4fmbcwfwtnovqogrnrd4xouxe7eepg26klo343p6rvm",
            ),
        ];
        for (n, want) in vectors {
            assert_eq!(cid_of(n), want, "size {n}");
        }
    }

    #[test]
    fn two_level_tree_matches_kubo() {
        // 174 and 174+1 chunks: one full node, then a second level (balanced layout edge).
        assert_eq!(
            cid_of(174 * CHUNK),
            "bafybeianbozj5ck6khnl6h7uyn4aqb7jg7im4b2o5njwn3v27geb35gfaa"
        );
        assert_eq!(
            cid_of(174 * CHUNK + 1),
            "bafybeidvj3j26q7akdsouiav6qbnojd5jmzmcd7wkboreingl3guktmi7e"
        );
    }

    #[test]
    fn names() {
        for ok in ["README.md", "adapter.nxu", "a-b_c.json"] {
            assert!(name_ok(ok));
        }
        for bad in [
            "", ".", "..", ".git", "a/b", "a\\b", "c:", "a b", "x\0", "é",
        ] {
            assert!(!name_ok(bad), "{bad:?}");
        }
    }
}
