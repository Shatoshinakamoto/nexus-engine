// =============================================================================
// File: crates/nexus-detect/src/zip.rs
// Purpose: Header-only ZIP reader for the sniffer (page 04 section 3,
//          "Archives"): finds the end record from the end of the file, reads the
//          central directory with caps, and checks each local header against it.
//          No member payload is read or decompressed; nothing is extracted.
// Inputs:  An open, confined file handle (untrusted bytes).
// Outputs: Member names plus a list of consistency findings.
// Trust boundary: Every byte of the archive is attacker-controlled.
// Security controls:
//   - CWE-400 / CWE-409: entry count and name length caps; no decompression.
//   - CWE-22: member names with parent-folder parts, absolute paths or drive
//     prefixes are findings (`inconsistent-archive`), never paths to open.
//   - Scanner-confusion cases (OSV CVE-2025-1944 and CVE-2025-1945, cited on
//     page 04): central directory vs local header disagreement, more than one
//     end record, data before the first local header, encrypted or multi-disk
//     flags all make the archive inconsistent.
//   - CWE-190: checked arithmetic for every offset.
// Dependencies: standard library only.
// =============================================================================

use std::io::{Read, Seek, SeekFrom};

/// End-of-central-directory search window: 22-byte record plus the largest comment.
pub(crate) const EOCD_SEARCH_WINDOW: u64 = 22 + 65_535;
const EOCD_SIG: [u8; 4] = *b"PK\x05\x06";
const CDH_SIG: [u8; 4] = *b"PK\x01\x02";
const LFH_SIG: [u8; 4] = *b"PK\x03\x04";
const MAX_NAME_LEN: usize = 4096;

/// What the ZIP reader found.
#[derive(Debug, Default, Clone)]
pub(crate) struct ZipListing {
    /// Member names from the central directory (lossy UTF-8).
    pub names: Vec<String>,
    /// Problems that make the archive inconsistent. Empty when it is consistent.
    pub problems: Vec<String>,
    /// Offset of the first local header, when known.
    pub first_local_header: Option<u64>,
    /// Per-entry names with the central-directory compression method
    /// (0 = stored). Carries the archive's declared truth for format rules
    /// like DDUF's stored-only requirement.
    pub entries: Vec<(String, u16)>,
}

fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Positions of end records in `tail`, which ends at file offset `len`.
pub(crate) fn find_eocd(tail: &[u8], len: u64) -> Vec<u64> {
    let start = len - tail.len() as u64;
    let mut found = Vec::new();
    if tail.len() < 22 {
        return found;
    }
    for i in (0..=tail.len() - 22).rev() {
        if tail[i..i + 4] == EOCD_SIG {
            // The record's comment must end exactly at end of file to count.
            let comment_len = u16le(tail, i + 20) as usize;
            if i + 22 + comment_len == tail.len() {
                found.push(start + i as u64);
            }
        }
    }
    found
}

/// True when a member name could escape a folder if it were ever extracted.
fn unsafe_member_name(name: &str) -> bool {
    let n = name.replace('\\', "/");
    n.starts_with('/')
        || n.as_bytes().get(1) == Some(&b':')
        || n.split('/').any(|part| part == "..")
}

/// Reads the central directory at the end record found at `eocd_at`.
pub(crate) fn read_listing<R: Read + Seek>(
    r: &mut R,
    len: u64,
    eocd_positions: &[u64],
    max_entries: usize,
) -> std::io::Result<ZipListing> {
    let mut out = ZipListing::default();
    let Some(&eocd_at) = eocd_positions.first() else {
        out.problems.push("no end record".into());
        return Ok(out);
    };
    if eocd_positions.len() > 1 {
        out.problems.push("more than one end record".into());
    }
    let mut eocd = [0u8; 22];
    r.seek(SeekFrom::Start(eocd_at))?;
    r.read_exact(&mut eocd)?;
    let disk = u16le(&eocd, 4);
    let cd_disk = u16le(&eocd, 6);
    let entries_here = u16le(&eocd, 8);
    let entries_total = u16le(&eocd, 10);
    let cd_size = u64::from(u32le(&eocd, 12));
    let cd_offset = u64::from(u32le(&eocd, 16));
    if disk != 0 || cd_disk != 0 || entries_here != entries_total {
        out.problems.push("multi-disk archive".into());
        return Ok(out);
    }
    if cd_offset == 0xFFFF_FFFF || entries_total == 0xFFFF {
        // ZIP64: the 32-bit fields are placeholders. Not parsed in this version.
        out.problems
            .push("zip64 directory not read by this version".into());
        return Ok(out);
    }
    // SECURITY: the directory must sit inside the file, before the end record (CWE-125).
    match cd_offset.checked_add(cd_size) {
        Some(end) if end <= eocd_at && end <= len => {}
        _ => {
            out.problems.push("central directory out of bounds".into());
            return Ok(out);
        }
    }
    if usize::from(entries_total) > max_entries {
        out.problems.push("too many members".into());
        return Ok(out);
    }
    r.seek(SeekFrom::Start(cd_offset))?;
    let mut entries = Vec::new();
    let mut consumed: u64 = 0;
    for _ in 0..entries_total {
        let mut h = [0u8; 46];
        if consumed + 46 > cd_size || r.read_exact(&mut h).is_err() || h[0..4] != CDH_SIG {
            out.problems
                .push("central directory entry truncated".into());
            return Ok(out);
        }
        let flags = u16le(&h, 8);
        let method = u16le(&h, 10);
        let csize = u32le(&h, 20);
        let name_len = u16le(&h, 28) as usize;
        let extra_len = u16le(&h, 30) as u64;
        let comment_len = u16le(&h, 32) as u64;
        let lho = u64::from(u32le(&h, 42));
        if name_len > MAX_NAME_LEN {
            out.problems.push("member name too long".into());
            return Ok(out);
        }
        let mut name = vec![0u8; name_len];
        r.read_exact(&mut name)?;
        r.seek(SeekFrom::Current((extra_len + comment_len) as i64))?;
        consumed += 46 + name_len as u64 + extra_len + comment_len;
        if flags & 0x0001 != 0 {
            out.problems.push("encrypted member".into());
        }
        let name = String::from_utf8_lossy(&name).into_owned();
        if unsafe_member_name(&name) {
            out.problems
                .push("member name escapes the archive folder".into());
        }
        entries.push((name, flags, method, csize, lho));
    }
    // Check each local header against its central entry (headers only).
    let mut first_lho = u64::MAX;
    for (name, _flags, method, _csize, lho) in &entries {
        first_lho = first_lho.min(*lho);
        let mut l = [0u8; 30];
        if lho.checked_add(30).is_none_or(|e| e > len) {
            out.problems.push("local header out of bounds".into());
            continue;
        }
        r.seek(SeekFrom::Start(*lho))?;
        if r.read_exact(&mut l).is_err() || l[0..4] != LFH_SIG {
            out.problems.push("local header missing".into());
            continue;
        }
        let l_method = u16le(&l, 8);
        let l_name_len = u16le(&l, 26) as usize;
        if l_name_len > MAX_NAME_LEN {
            out.problems.push("local name too long".into());
            continue;
        }
        let mut l_name = vec![0u8; l_name_len];
        r.read_exact(&mut l_name)?;
        if l_method != *method || String::from_utf8_lossy(&l_name) != name.as_str() {
            out.problems
                .push("local header disagrees with central directory".into());
        }
    }
    if !entries.is_empty() {
        out.first_local_header = Some(first_lho);
        if first_lho != 0 {
            out.problems
                .push("data before the first local header".into());
        }
    }
    out.entries = entries.iter().map(|e| (e.0.clone(), e.2)).collect();
    out.names = entries.into_iter().map(|e| e.0).collect();
    Ok(out)
}

/// True when every marker names a member: equal to it, or ending in `/` + marker.
pub(crate) fn has_all_markers(names: &[String], markers: &[String]) -> bool {
    !markers.is_empty()
        && markers.iter().all(|m| {
            let suffix = format!("/{m}");
            names.iter().any(|n| {
                let n = n.trim_end_matches('/');
                n == m || n.ends_with(&suffix)
            })
        })
}

#[cfg(test)]
pub(crate) mod build {
    //! A minimal stored-ZIP writer for tests (no compression).

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// Builds a stored ZIP. `central_names` overrides the central directory names
    /// (to build a disagreeing archive); `None` uses the local names.
    pub(crate) fn zip(members: &[(&str, &[u8])], central_names: Option<&[&str]>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (i, (name, data)) in members.iter().enumerate() {
            let off = out.len() as u32;
            let crc = crc32(data);
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            let cname = central_names.map(|c| c[i]).unwrap_or(name);
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(cname.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(cname.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

/// Builds a stored ZIP for sibling-module tests. Test-only: never in a
/// production path. Writes real CRC-32 values so the archive is byte-honest.
#[cfg(test)]
pub(crate) fn test_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, data) in members {
        let off = out.len() as u32;
        let crc = crc32(data);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[allow(dead_code)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    struct Crc32(std::collections::hash_map::DefaultHasher);
    impl Crc32 {
        #[allow(dead_code)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
        fn new() -> Self {
            Self(std::collections::hash_map::DefaultHasher::new())
        }
        #[allow(dead_code)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
        fn finish(&mut self) -> u32 {
            use std::hash::Hasher;

            self.0.finish() as u32
        }
    }
    impl std::io::Write for Crc32 {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            use std::hash::Hasher;
            self.0.write(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn list(bytes: &[u8]) -> ZipListing {
        let len = bytes.len() as u64;
        let tail_start = len.saturating_sub(EOCD_SEARCH_WINDOW) as usize;
        let eocd = find_eocd(&bytes[tail_start..], len);
        read_listing(&mut Cursor::new(bytes), len, &eocd, 100).unwrap()
    }

    #[test]
    fn consistent_archive_lists_names() {
        let z = build::zip(
            &[
                ("archive/data.pkl", b"\x80\x02."),
                ("archive/version", b"3"),
            ],
            None,
        );
        let l = list(&z);
        assert!(l.problems.is_empty(), "{:?}", l.problems);
        assert!(has_all_markers(&l.names, &["data.pkl".into()]));
        assert!(!has_all_markers(&l.names, &["model_index.json".into()]));
    }

    #[test]
    fn hostile_archives_are_inconsistent() {
        // SECURITY: central directory says one name, local header another (CVE-2025-1944 class).
        let z = build::zip(&[("weights.bin", b"x")], Some(&["readme.txt"]));
        assert!(!list(&z).problems.is_empty());
        // SECURITY: traversal member name (CWE-22).
        let z = build::zip(&[("../../evil", b"x")], None);
        assert!(list(&z).problems.iter().any(|p| p.contains("escapes")));
        // Data before the first local header (prepended bytes).
        let mut z2 = b"MZ-not-a-zip-prefix".to_vec();
        z2.extend_from_slice(&build::zip(&[("a", b"x")], None));
        assert!(!list(&z2).problems.is_empty());
        // Truncated: end record pointing past the data.
        let mut z3 = build::zip(&[("a", b"x")], None);
        let n = z3.len();
        z3[n - 6..n - 2].copy_from_slice(&0x7FFF_FFF0u32.to_le_bytes());
        assert!(!list(&z3).problems.is_empty());
        // Not a zip at all.
        assert!(!list(b"just some bytes, nothing else here")
            .problems
            .is_empty());
    }
}
