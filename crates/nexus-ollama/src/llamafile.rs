// =============================================================================
// File: crates/nexus-ollama/src/llamafile.rs
// Purpose: NFL-5 / PRC-12b: load the GGUF weights inside a llamafile without running it. A llamafile is an
//          Actually Portable Executable (APE) with a ZIP archive appended; the weights are a STORED (uncompressed)
//          `.gguf` member, so they can be memory-mapped in place at the member's data offset. This module only finds
//          that member; `direct::open_llamafile_direct` maps and loads it with the normal GGUF reader.
// Inputs:  a path to an untrusted file chosen by the operator (or listed by the runtime when opted in).
// Outputs: `LlamafileMember { offset, len, name }` — the byte range of the GGUF member.
// Trust boundary: every byte of the file is untrusted. Nothing in the file is executed (the program part is never
//          touched); only the ZIP end records, the central directory and one local header are read.
// Security controls:
//   - CWE-125 / CWE-190: every offset and length from the archive is checked with checked arithmetic against the
//     real file length before it is used; ZIP64 values are used only where the 32-bit field says 0xFFFFFFFF.
//   - CWE-400: the tail search reads at most 64 KiB + 98 bytes; the central directory is capped at 16 MiB and
//     65,536 entries; the ZIP64 extra field walk is bounded by the entry's own extra length.
//   - CWE-20: only STORED members (method 0) with equal compressed and uncompressed sizes are accepted, and the
//     member must start with the GGUF magic; compressed, encrypted (flag bit 0) or mismatched members are refused.
//   - CWE-59: only regular files are opened.
//   - CWE-200: member names are returned as their base name only, cleaned to printable ASCII.
// Dependencies: standard library only.
// =============================================================================

use crate::error::{fmt_err, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Largest central directory read (bytes).
pub const MAX_CENTRAL_DIR_BYTES: u64 = 16 * 1024 * 1024;
/// Most central directory entries walked.
pub const MAX_ENTRIES: u64 = 65_536;
/// End-of-central-directory record size without its comment.
const EOCD_LEN: usize = 22;
/// ZIP64 end-of-central-directory locator size.
const ZIP64_LOCATOR_LEN: usize = 20;
/// Longest ZIP comment (the EOCD search window).
const MAX_COMMENT: usize = 65_535;

const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_LOCAL: u32 = 0x0403_4b50;

/// The stored GGUF member found inside a llamafile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlamafileMember {
    /// Absolute file offset of the member's first data byte (the GGUF magic).
    pub offset: u64,
    /// Member length in bytes.
    pub len: u64,
    /// Member base name, cleaned (for notes only).
    pub name: String,
}

/// True when `path` looks like a llamafile by name (`*.llamafile`, case-insensitive). The content check is
/// [`find_gguf_member`]; the name only decides whether that (more expensive) check is tried.
pub fn has_llamafile_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".llamafile"))
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    b.get(i..i + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    b.get(i..i + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("8 bytes")))
}

/// Reads exactly `len` bytes at `off`, refusing ranges outside the file (CWE-125).
fn read_at(f: &mut File, file_len: u64, off: u64, len: usize) -> Result<Vec<u8>> {
    let end = off.checked_add(len as u64);
    if end.is_none_or(|e| e > file_len) {
        return fmt_err("llamafile: archive range outside the file".to_string());
    }
    f.seek(SeekFrom::Start(off))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Keeps a member's base name, printable ASCII only, at most 128 characters (CWE-200, CWE-117).
fn clean_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let base = s.rsplit(['/', '\\']).next().unwrap_or("");
    base.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(128)
        .collect()
}

/// Finds the stored GGUF member of a llamafile (or of any ZIP, possibly with data in front of it).
///
/// When the archive holds several `.gguf` members, the largest one whose name does not start with `mmproj` is
/// chosen (the language model; vision projectors are not loaded from llamafiles yet).
///
/// # Errors
/// Not a regular file, no ZIP end record, a damaged or oversized central directory, no stored `.gguf` member, a
/// member that is compressed or encrypted, or a member range outside the file.
///
/// # Security
/// See the module header: bounded reads, checked offsets, stored members only, GGUF magic required.
pub fn find_gguf_member(path: &Path) -> Result<LlamafileMember> {
    let meta = std::fs::metadata(path)?;
    // SECURITY: regular files only (CWE-59).
    if !meta.is_file() {
        return fmt_err("llamafile: not a regular file".to_string());
    }
    let file_len = meta.len();
    let mut f = File::open(path)?;

    // 1. End of central directory: search the last 64 KiB + record (+ ZIP64 locator) backwards.
    let window = (EOCD_LEN + MAX_COMMENT + ZIP64_LOCATOR_LEN) as u64;
    let tail_start = file_len.saturating_sub(window);
    let tail = read_at(
        &mut f,
        file_len,
        tail_start,
        (file_len - tail_start) as usize,
    )?;
    if tail.len() < EOCD_LEN {
        return fmt_err("llamafile: file too small to hold a ZIP archive".to_string());
    }
    let eocd_rel = (0..=tail.len() - EOCD_LEN)
        .rev()
        .find(|&i| {
            u32_at(&tail, i) == Some(SIG_EOCD) && {
                // The comment length must reach exactly to the end of the file, which rules out stray signatures.
                let clen = u16_at(&tail, i + 20).unwrap_or(u16::MAX) as usize;
                i + EOCD_LEN + clen == tail.len()
            }
        })
        .ok_or_else(|| {
            crate::error::Error::Format("llamafile: no ZIP end record (not a llamafile)".into())
        })?;
    let eocd_pos = tail_start + eocd_rel as u64;
    let e = &tail[eocd_rel..];
    let mut entries = u16_at(e, 10).unwrap_or(0) as u64;
    let mut cd_size = u32_at(e, 12).unwrap_or(0) as u64;
    let mut cd_off = u32_at(e, 16).unwrap_or(0) as u64;
    let mut cd_end_pos = eocd_pos; // where the central directory is expected to end

    // 2. ZIP64: large llamafiles (> 4 GiB) need the ZIP64 records for the directory position.
    if entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        if eocd_rel < ZIP64_LOCATOR_LEN
            || u32_at(&tail, eocd_rel - ZIP64_LOCATOR_LEN) != Some(SIG_ZIP64_LOCATOR)
        {
            return fmt_err("llamafile: ZIP64 locator missing".to_string());
        }
        let loc = &tail[eocd_rel - ZIP64_LOCATOR_LEN..eocd_rel];
        // The locator's offset may be relative to the archive start (prepended program); the record normally sits
        // right before the locator, so that position is tried second.
        let stated = u64_at(loc, 8).unwrap_or(u64::MAX);
        let adjacent = eocd_pos.checked_sub((ZIP64_LOCATOR_LEN + 56) as u64);
        let mut found = None;
        for pos in std::iter::once(Some(stated))
            .chain(std::iter::once(adjacent))
            .flatten()
        {
            if let Ok(z) = read_at(&mut f, file_len, pos, 56) {
                if u32_at(&z, 0) == Some(SIG_ZIP64_EOCD) {
                    found = Some((pos, z));
                    break;
                }
            }
        }
        let Some((z64_pos, z)) = found else {
            return fmt_err("llamafile: ZIP64 end record damaged".to_string());
        };
        entries = u64_at(&z, 32).unwrap_or(0);
        cd_size = u64_at(&z, 40).unwrap_or(0);
        cd_off = u64_at(&z, 48).unwrap_or(0);
        cd_end_pos = z64_pos;
    }
    // SECURITY: bounded directory (CWE-400).
    if cd_size > MAX_CENTRAL_DIR_BYTES || entries > MAX_ENTRIES || cd_size > cd_end_pos {
        return fmt_err("llamafile: central directory too large or damaged".to_string());
    }
    // Offsets in a ZIP appended to a program may be absolute (llamafile, Cosmopolitan) or relative to the start
    // of the archive (classic self-extractors). `delta` is the size of whatever sits in front of the archive when
    // offsets are relative; it is 0 when they are absolute.
    let cd_pos = cd_end_pos - cd_size;
    let delta = cd_pos.checked_sub(cd_off).ok_or_else(|| {
        crate::error::Error::Format("llamafile: central directory offset damaged".into())
    })?;
    let cd = read_at(&mut f, file_len, cd_pos, cd_size as usize)?;

    // 3. Walk the central directory.
    let mut best: Option<(u64, u64, String)> = None; // (local header offset, size, name)
    let mut i = 0usize;
    for _ in 0..entries {
        if u32_at(&cd, i) != Some(SIG_CENTRAL) {
            return fmt_err("llamafile: central directory entry damaged".to_string());
        }
        let flags = u16_at(&cd, i + 8).unwrap_or(0);
        let method = u16_at(&cd, i + 10).unwrap_or(u16::MAX);
        let mut csize = u32_at(&cd, i + 20).unwrap_or(0) as u64;
        let mut usize_ = u32_at(&cd, i + 24).unwrap_or(0) as u64;
        let nlen = u16_at(&cd, i + 28).unwrap_or(0) as usize;
        let xlen = u16_at(&cd, i + 30).unwrap_or(0) as usize;
        let clen = u16_at(&cd, i + 32).unwrap_or(0) as usize;
        let mut lho = u32_at(&cd, i + 42).unwrap_or(0) as u64;
        let name_start = i + 46;
        let extra_start = name_start + nlen;
        let next = extra_start + xlen + clen;
        if next > cd.len() {
            return fmt_err("llamafile: central directory entry runs past its end".to_string());
        }
        let raw_name = &cd[name_start..extra_start];
        // ZIP64 extra field (id 1): 64-bit values, in order, for each 32-bit field that is 0xFFFFFFFF.
        let mut x = extra_start;
        while x + 4 <= extra_start + xlen {
            let id = u16_at(&cd, x).unwrap_or(0);
            let len = u16_at(&cd, x + 2).unwrap_or(0) as usize;
            let body = x + 4;
            if body + len > extra_start + xlen {
                break;
            }
            if id == 1 {
                let mut p = body;
                for field in [&mut usize_, &mut csize, &mut lho] {
                    if *field == 0xFFFF_FFFF {
                        if p + 8 > body + len {
                            return fmt_err("llamafile: ZIP64 extra field too short".to_string());
                        }
                        *field = u64_at(&cd, p).unwrap_or(0);
                        p += 8;
                    }
                }
            }
            x = body + len;
        }
        let lower = String::from_utf8_lossy(raw_name).to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or("").to_string();
        if base.ends_with(".gguf") && !base.starts_with("mmproj") {
            // SECURITY: stored, unencrypted, size-consistent members only (CWE-20).
            if method != 0 || flags & 1 != 0 || csize != usize_ {
                return fmt_err(format!(
                    "llamafile: member '{}' is compressed or encrypted; only stored GGUF members can be mapped",
                    clean_name(raw_name)
                ));
            }
            if best.as_ref().is_none_or(|b| usize_ > b.1) {
                best = Some((lho, usize_, clean_name(raw_name)));
            }
        }
        i = next;
    }
    let (lho, len, name) = best.ok_or_else(|| {
        crate::error::Error::Format("llamafile: no .gguf member in the archive".into())
    })?;

    // 4. Local header: the data starts after its own name and extra field (which may differ from the central one).
    let lh_pos = lho
        .checked_add(delta)
        .ok_or_else(|| crate::error::Error::Format("llamafile: member offset overflow".into()))?;
    let lh = read_at(&mut f, file_len, lh_pos, 30)?;
    if u32_at(&lh, 0) != Some(SIG_LOCAL) {
        return fmt_err("llamafile: member header damaged".to_string());
    }
    let lnlen = u16_at(&lh, 26).unwrap_or(0) as u64;
    let lxlen = u16_at(&lh, 28).unwrap_or(0) as u64;
    let offset = lh_pos
        .checked_add(30 + lnlen + lxlen)
        .ok_or_else(|| crate::error::Error::Format("llamafile: member offset overflow".into()))?;
    // SECURITY: the member must lie inside the file and before the central directory (CWE-125).
    if offset.checked_add(len).is_none_or(|end| end > cd_pos) || len < 24 {
        return fmt_err("llamafile: member range outside the archive".to_string());
    }
    let magic = read_at(&mut f, file_len, offset, 4)?;
    if magic != b"GGUF" {
        return fmt_err("llamafile: member does not start with the GGUF magic".to_string());
    }
    Ok(LlamafileMember { offset, len, name })
}

/// Test fixture builder (used by unit and integration tests, never by loaders): writes `prefix`, then each member
/// STORED with a 4-byte unknown extra field (like zipalign padding), then the central directory and end record.
/// `absolute` = offsets from the file start (llamafile style) or from the archive start; `zip64` = ZIP64 records.
/// `members` are `(name, bytes, method)`; the method is written as given so tests can build refused archives.
pub fn build_stored_zip(
    prefix: &[u8],
    members: &[(&str, &[u8], u16)],
    absolute: bool,
    zip64: bool,
) -> Vec<u8> {
    let mut out = prefix.to_vec();
    let base = if absolute { 0 } else { prefix.len() as u64 };
    let mut cd = Vec::new();
    for (name, data, method) in members {
        let lho = out.len() as u64 - base;
        out.extend_from_slice(&SIG_LOCAL.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0]);
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0; 8]); // time, date, crc (not checked by the finder)
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&[0xCA, 0xFE, 0, 0]); // unknown extra field, like zipalign padding
        out.extend_from_slice(data);
        cd.extend_from_slice(&SIG_CENTRAL.to_le_bytes());
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&[0; 8]);
        let (sz32, off32, x): (u32, u32, Vec<u8>) = if zip64 {
            let mut x = vec![1, 0, 24, 0];
            x.extend_from_slice(&(data.len() as u64).to_le_bytes());
            x.extend_from_slice(&(data.len() as u64).to_le_bytes());
            x.extend_from_slice(&lho.to_le_bytes());
            (u32::MAX, u32::MAX, x)
        } else {
            (data.len() as u32, lho as u32, Vec::new())
        };
        cd.extend_from_slice(&sz32.to_le_bytes());
        cd.extend_from_slice(&sz32.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(x.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0; 8]); // comment len, disk, attrs
        cd.extend_from_slice(&[0; 2]);
        cd.extend_from_slice(&off32.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
        cd.extend_from_slice(&x);
    }
    let cd_off = out.len() as u64 - base;
    out.extend_from_slice(&cd);
    if zip64 {
        let z64 = out.len() as u64 - base;
        out.extend_from_slice(&SIG_ZIP64_EOCD.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&(members.len() as u64).to_le_bytes());
        out.extend_from_slice(&(members.len() as u64).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u64).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&SIG_ZIP64_LOCATOR.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    out.extend_from_slice(&SIG_EOCD.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    let n = if zip64 { 0xFFFF } else { members.len() as u16 };
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&(if zip64 { u32::MAX } else { cd.len() as u32 }).to_le_bytes());
    out.extend_from_slice(&(if zip64 { u32::MAX } else { cd_off as u32 }).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-llamafile-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn gguf_like(n: usize) -> Vec<u8> {
        let mut v = b"GGUF".to_vec();
        v.resize(n, 7);
        v
    }

    #[test]
    fn finds_the_member_with_absolute_relative_and_zip64_offsets() {
        let d = tmp("ok");
        let prefix = b"MZqFpD='\n#!/bin/sh\nexit 1\n".repeat(10);
        let model = gguf_like(1000);
        let proj = gguf_like(2000);
        for (abs, z64) in [(true, false), (false, false), (true, true), (false, true)] {
            let bytes = build_stored_zip(
                &prefix,
                &[
                    (".args", b"-m\nmodel.gguf\n", 0),
                    ("mmproj-x.gguf", &proj, 0),
                    ("model.gguf", &model, 0),
                ],
                abs,
                z64,
            );
            let p = d.join("m.llamafile");
            std::fs::write(&p, &bytes).unwrap();
            let m = find_gguf_member(&p).unwrap();
            assert_eq!(m.len, 1000, "abs={abs} zip64={z64}");
            assert_eq!(
                &bytes[m.offset as usize..m.offset as usize + 1000],
                &model[..]
            );
            assert_eq!(m.name, "model.gguf");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn refuses_compressed_missing_and_damaged_archives() {
        let d = tmp("bad");
        let p = d.join("x.llamafile");
        // SECURITY: a deflated member cannot be mapped and is refused (CWE-20).
        std::fs::write(
            &p,
            build_stored_zip(b"MZ", &[("model.gguf", &gguf_like(100), 8)], true, false),
        )
        .unwrap();
        assert!(find_gguf_member(&p).is_err());
        // No .gguf member at all.
        std::fs::write(
            &p,
            build_stored_zip(b"MZ", &[(".args", b"x", 0)], true, false),
        )
        .unwrap();
        assert!(find_gguf_member(&p).is_err());
        // Not a ZIP.
        std::fs::write(&p, b"MZ not a zip at all").unwrap();
        assert!(find_gguf_member(&p).is_err());
        // Member not starting with GGUF.
        std::fs::write(
            &p,
            build_stored_zip(b"MZ", &[("model.gguf", &[0u8; 100], 0)], true, false),
        )
        .unwrap();
        assert!(find_gguf_member(&p).is_err());
        // SECURITY: central directory offset pointing past the file (CWE-125).
        let mut bytes = build_stored_zip(b"MZ", &[("model.gguf", &gguf_like(100), 0)], true, false);
        let n = bytes.len();
        bytes[n - 6..n - 2].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&p, &bytes).unwrap();
        assert!(find_gguf_member(&p).is_err());
        // Truncated file.
        let bytes = build_stored_zip(b"MZ", &[("model.gguf", &gguf_like(100), 0)], true, false);
        std::fs::write(&p, &bytes[..bytes.len() - 30]).unwrap();
        assert!(find_gguf_member(&p).is_err());
        // A directory is not a regular file (CWE-59).
        assert!(find_gguf_member(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
