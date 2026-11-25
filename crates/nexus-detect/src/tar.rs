// =============================================================================
// File: crates/nexus-detect/src/tar.rs
// Purpose: Header-only POSIX tar reader for the sniffer: lists member names by
//          walking 512-byte headers and seeking over member data. Used to tell
//          legacy PyTorch tar checkpoints and `.nemo` archives apart (both are
//          S2 formats that are refused, page 02).
// Inputs:  An open, confined file handle (untrusted bytes).
// Outputs: Member names and consistency problems.
// Trust boundary: All archive bytes are attacker-controlled.
// Security controls:
//   - CWE-400: member count cap; member data is skipped with a seek, never read.
//   - CWE-190: checked arithmetic on octal sizes and offsets.
//   - CWE-22: names with parent-folder parts or absolute paths are problems.
// Dependencies: standard library only.
// =============================================================================

use std::io::{Read, Seek, SeekFrom};

/// Offset and value of the POSIX `ustar` magic inside a tar header.
pub(crate) const USTAR_OFFSET: u64 = 257;
pub(crate) const USTAR_MAGIC: &[u8] = b"ustar";

/// What the tar reader found.
#[derive(Debug, Default, Clone)]
pub(crate) struct TarListing {
    /// Member names, without a leading `./`.
    pub names: Vec<String>,
    /// Problems found. Empty when consistent.
    pub problems: Vec<String>,
}

fn octal(field: &[u8]) -> Option<u64> {
    let s: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .filter(|&b| b != b' ')
        .collect();
    if s.is_empty() {
        return Some(0);
    }
    let mut v: u64 = 0;
    for b in s {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        v = v.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

/// Lists members of a tar archive of `len` bytes.
pub(crate) fn read_listing<R: Read + Seek>(
    r: &mut R,
    len: u64,
    max_entries: usize,
) -> std::io::Result<TarListing> {
    let mut out = TarListing::default();
    let mut pos: u64 = 0;
    loop {
        if out.names.len() >= max_entries {
            out.problems.push("too many members".into());
            break;
        }
        if pos.checked_add(512).is_none_or(|e| e > len) {
            break;
        }
        let mut h = [0u8; 512];
        r.seek(SeekFrom::Start(pos))?;
        r.read_exact(&mut h)?;
        if h.iter().all(|&b| b == 0) {
            break; // End-of-archive block.
        }
        let name_end = h[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let mut name = String::from_utf8_lossy(&h[..name_end]).into_owned();
        if &h[USTAR_OFFSET as usize..USTAR_OFFSET as usize + 5] == USTAR_MAGIC {
            let prefix_end = h[345..500].iter().position(|&b| b == 0).unwrap_or(155);
            if prefix_end > 0 {
                name = format!(
                    "{}/{}",
                    String::from_utf8_lossy(&h[345..345 + prefix_end]),
                    name
                );
            }
        }
        let Some(size) = octal(&h[124..136]) else {
            out.problems.push("bad member size".into());
            break;
        };
        let name = name.trim_start_matches("./").to_string();
        if name.starts_with('/') || name.split('/').any(|p| p == "..") {
            out.problems
                .push("member name escapes the archive folder".into());
        }
        if !name.is_empty() {
            out.names.push(name);
        }
        // SECURITY: skip member data by seeking; sizes are checked (CWE-190, CWE-400).
        let padded = size.checked_add(511).map(|s| s / 512 * 512);
        match padded.and_then(|p| pos.checked_add(512)?.checked_add(p)) {
            Some(next) if next <= len => pos = next,
            _ => {
                out.problems.push("member extends past end of file".into());
                break;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod build {
    //! A minimal ustar writer for tests.

    pub(crate) fn tar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in members {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..107].copy_from_slice(b"0000644");
            let size = format!("{:011o}", data.len());
            h[124..135].copy_from_slice(size.as_bytes());
            h[156] = b'0';
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn lists_members_and_flags_traversal_and_truncation() {
        let t = build::tar(&[
            ("./model_config.yaml", b"a: 1"),
            ("model_weights.ckpt", b"\x80\x02"),
        ]);
        let l = read_listing(&mut Cursor::new(&t), t.len() as u64, 100).unwrap();
        assert_eq!(l.names, vec!["model_config.yaml", "model_weights.ckpt"]);
        assert!(l.problems.is_empty());

        let t = build::tar(&[("../escape", b"x")]);
        let l = read_listing(&mut Cursor::new(&t), t.len() as u64, 100).unwrap();
        assert!(!l.problems.is_empty());

        let mut t = build::tar(&[("big", &[0u8; 2000])]);
        t.truncate(1024);
        let l = read_listing(&mut Cursor::new(&t), t.len() as u64, 100).unwrap();
        assert!(l.problems.iter().any(|p| p.contains("past end")));
    }
}
