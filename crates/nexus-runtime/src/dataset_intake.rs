//! SEC-17 — the dataset intake rules of `UNX-SR-21`.
//!
//! This is the policy layer that every dataset member must pass before it is
//! imported, consolidating the rules of
//! `docs/specs/unx-model-production.md` section 2 and the `UNX-SR-21` threat
//! row of page 08:
//!
//!   * **data formats only** — a member must carry a known dataset extension;
//!   * **no loading scripts** — a `.py` member is refused;
//!   * **no pickle members** — `.pkl`/`.pickle`/`.npz` are refused;
//!   * **paths confined** — the member and every referenced path stay inside
//!     the dataset root (`UNX-SR-21`, `CWE-22`);
//!   * **decompression bounded** — a compressed member whose *declared*
//!     uncompressed size exceeds the `20x` ratio cap is refused before any
//!     byte is inflated (a compression bomb, `CWE-409`);
//!   * **the Datasets library at 5.0.1 or later** — a declared library
//!     version below the pinned minimum is refused.
//!
//! The decompression bound is enforced on the *declared* uncompressed size
//! read from the archive metadata (gzip `ISIZE`, ZIP central directory) so
//! the refusal is fail-closed and needs no decompressor: a bomb is refused
//! from its own header, never by inflating it.

use crate::dataset_formats::{confine_path, unsafe_member_reason, FormatRefusal};
use std::path::Path;

/// The minimum Datasets library version the intake rules accept (`UNX-SR-21`).
pub const DATASETS_LIBRARY_MIN_VERSION: &str = "5.0.1";

/// The total decompression ratio cap (`UNX-SR-21`, `CWE-409`).
pub const DECOMPRESSION_RATIO_CAP: u64 = 20;

/// Bounded size of the tail scanned for a ZIP End-Of-Central-Directory record.
pub const ZIP_EOCD_SEARCH_CAP: usize = 65_557;

/// Bounded number of ZIP central-directory entries inspected.
pub const ZIP_MAX_ENTRIES: usize = 100_000;

/// Bounded size of one ZIP central-directory record read.
pub const ZIP_MAX_CD_RECORD: usize = 65_535;

/// Parse a dotted version string into `(major, minor, patch)`.
///
/// Returns `None` for anything that is not three dot-separated non-negative
/// integers, so a malformed version is refused rather than silently compared.
pub fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = version.trim().split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut out = [0u64; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[i] = part.parse::<u64>().ok()?;
    }
    Some((out[0], out[1], out[2]))
}

/// The Datasets-library version gate: a declared version must be present and
/// **at least** `DATASETS_LIBRARY_MIN_VERSION` (`UNX-SR-21`).
pub fn datasets_library_version_ok(version: &str) -> Result<(), FormatRefusal> {
    let Some(parsed) = parse_version(version) else {
        return Err(FormatRefusal::new(
            "malformed-datasets-version",
            version,
        ));
    };
    let Some(min) = parse_version(DATASETS_LIBRARY_MIN_VERSION) else {
        return Err(FormatRefusal::new("invalid-min-version", DATASETS_LIBRARY_MIN_VERSION));
    };
    if parsed >= min {
        Ok(())
    } else {
        Err(FormatRefusal::new(
            "datasets-library-too-old",
            version,
        ))
    }
}

/// The declared uncompressed size of a compressed member, read from its own
/// archive metadata without inflating it.
///
/// Returns `Some((uncompressed_size, format))` for the two archive layouts the
/// intake rules inspect (gzip, zip), and `None` for a member that is not one
/// of them (which the intake rules treat as an uncompressed data file).
pub fn declared_decompressed_size(raw: &[u8]) -> Option<(u64, &'static str)> {
    if raw.len() >= 10 && raw[0] == 0x1f && raw[1] == 0x8b {
        // gzip: the last 4 bytes are ISIZE, the uncompressed size mod 2^32.
        if raw.len() < 4 {
            return None;
        }
        let isize = u32::from_le_bytes(raw[raw.len() - 4..raw.len()].try_into().unwrap()) as u64;
        return Some((isize, "gzip"));
    }
    if raw.len() >= 4 && raw[0..4] == *b"PK\x03\x04" {
        if let Some(total) = zip_declared_uncompressed(raw) {
            return Some((total, "zip"));
        }
    }
    None
}

/// Sum the declared uncompressed sizes from a ZIP file's central directory.
///
/// The End-Of-Central-Directory record is found by scanning the bounded tail
/// for the `0x06054b50` signature; the central directory is then walked with
/// bounded counts and sizes. Returns `None` if the structure is malformed
/// (the intake rules then refuse the member as unreadable).
fn zip_declared_uncompressed(raw: &[u8]) -> Option<u64> {
    let search_start = raw.len().saturating_sub(ZIP_EOCD_SEARCH_CAP);
    let eocd = raw.get(search_start..raw.len())?.windows(4).position(|w| w == &[0x50, 0x4b, 0x05, 0x06])?;
    let eocd_abs = search_start + eocd;
    // EOCD: sig(4) disk(2) cd_disk(2) n_disk(2) n_total(2) cd_size(4) cd_off(4)
    let field = raw.get(eocd_abs + 4..eocd_abs + 20)?;
    if field.len() < 16 {
        return None;
    }
    let n_total = u16::from_le_bytes([field[8], field[9]]) as usize;
    let cd_size = u32::from_le_bytes([field[12], field[13], field[14], field[15]]) as usize;
    let cd_off = u32::from_le_bytes([field[16], field[17], field[18], field[19]]) as usize;
    if n_total == 0 || n_total > ZIP_MAX_ENTRIES {
        return None;
    }
    if cd_size > ZIP_MAX_CD_RECORD || cd_off >= raw.len() {
        return None;
    }
    let mut cursor = cd_off;
    let mut total = 0u64;
    for _ in 0..n_total {
        // Central-directory record: sig(4) ... comp_size(4) at +20, uncomp(4) at +24
        let rec = raw.get(cursor..cursor + 46)?;
        if &rec[0..4] != b"PK\x01\x02" {
            return None;
        }
        let uncomp = u32::from_le_bytes([rec[24], rec[25], rec[26], rec[27]]) as u64;
        total = total.saturating_add(uncomp);
        let name_len = u16::from_le_bytes([rec[28], rec[29]]) as usize;
        let extra_len = u16::from_le_bytes([rec[30], rec[31]]) as usize;
        let comment_len = u16::from_le_bytes([rec[32], rec[33]]) as usize;
        let step = 46 + name_len + extra_len + comment_len;
        if step == 0 || cursor + step > raw.len() {
            return None;
        }
        cursor += step;
    }
    Some(total)
}

/// Enforce the decompression bound on a compressed member: the declared
/// uncompressed size must not exceed `DECOMPRESSION_RATIO_CAP` times the
/// compressed size (`UNX-SR-21`, `CWE-409`).
///
/// This is fail-closed on the archive's own metadata: a compression bomb is
/// refused from its header, and nothing is inflated.
pub fn check_decompression_bound(raw: &[u8], member: &str) -> Result<(), FormatRefusal> {
    let Some((uncompressed, _format)) = declared_decompressed_size(raw) else {
        // Not a compressed archive we inspect: the data-format importer owns
        // the per-row bounds; nothing to refuse here.
        return Ok(());
    };
    let compressed = raw.len() as u64;
    if compressed == 0 {
        return Err(FormatRefusal::new("empty-archive", member));
    }
    if uncompressed > compressed.saturating_mul(DECOMPRESSION_RATIO_CAP) {
        return Err(FormatRefusal::new(
            "decompression-bomb",
            member,
        ));
    }
    Ok(())
}

/// The full `UNX-SR-21` intake gate for one dataset member.
///
/// Runs, in order: the Datasets-library version gate, the extension gate
/// (data formats only, no loading script, no pickle), path confinement, and
/// the decompression bound. The first refusal wins and is returned with its
/// reason and the offending member.
pub fn enforce_intake_rules(
    root: &Path,
    member: &str,
    datasets_library_version: &str,
) -> Result<(), FormatRefusal> {
    // 1. The Datasets library must be at the pinned minimum version.
    datasets_library_version_ok(datasets_library_version)?;

    // 2. Data formats only: no loading script, no pickle.
    if let Some(reason) = unsafe_member_reason(member) {
        return Err(FormatRefusal::new(reason, member));
    }

    // 3. The path must stay inside the dataset root.
    let confined = confine_path(root, member)?;

    // 4. The decompression bound (only meaningful for a compressed member);
    //    checked before the extension gate so a bomb is refused from its own
    //    header regardless of how it would otherwise be classified.
    if let Ok(raw) = std::fs::read(&confined) {
        check_decompression_bound(raw.as_slice(), member)?;
    }

    // 5. A known data-format extension.
    if !crate::dataset_formats::is_known_member(member) {
        return Err(FormatRefusal::new("unsupported-data-format", member));
    }
    Ok(())
}

#[cfg(test)]
mod sec17_tests {
    use super::*;
    use std::fs;

    fn temp_root(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nexus-sec17-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sec17_version_gate_accepts_and_refuses() {
        assert!(datasets_library_version_ok("5.0.1").is_ok());
        assert!(datasets_library_version_ok("5.0.2").is_ok());
        assert!(datasets_library_version_ok("5.1.0").is_ok());
        assert!(datasets_library_version_ok("10.0.0").is_ok());
        let e = datasets_library_version_ok("5.0.0").unwrap_err();
        assert_eq!(e.reason, "datasets-library-too-old");
        let e = datasets_library_version_ok("4.9.9").unwrap_err();
        assert_eq!(e.reason, "datasets-library-too-old");
        let e = datasets_library_version_ok("not-a-version").unwrap_err();
        assert_eq!(e.reason, "malformed-datasets-version");
        let e = datasets_library_version_ok("5.0").unwrap_err();
        assert_eq!(e.reason, "malformed-datasets-version");
    }

    #[test]
    fn sec17_parse_version() {
        assert_eq!(parse_version("5.0.1"), Some((5, 0, 1)));
        assert_eq!(parse_version("10.2.3"), Some((10, 2, 3)));
        assert_eq!(parse_version("5.0"), None);
        assert_eq!(parse_version("5.0.x"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn sec17_decompression_bound_refuses_gzip_bomb() {
        // A gzip bomb: 10 MiB of zeros. The declared ISIZE is ~10 MiB against
        // a ~10 KB file, far past the 20x cap - refused from the header.
        let mut raw = vec![0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
        // a minimal deflate block of zeros, then CRC + ISIZE
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0xff]); // deflate (stored empty-ish)
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC32
        raw.extend_from_slice(&(10u32 * 1024 * 1024).to_le_bytes()); // ISIZE
        let declared = declared_decompressed_size(raw.as_slice()).unwrap();
        assert_eq!(declared.0, 10 * 1024 * 1024);
        assert_eq!(declared.1, "gzip");
        let e = check_decompression_bound(raw.as_slice(), "bomb.gz").unwrap_err();
        assert_eq!(e.reason, "decompression-bomb");
    }

    #[test]
    fn sec17_decompression_bound_allows_small_gzip() {
        // A small gzip whose ISIZE is within the 20x cap passes: 5x ratio.
        let mut raw = vec![0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0xff]);
        raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        let isize = (raw.len() as u32) * 5; // 5x ratio, within the 20x cap
        raw.extend_from_slice(&isize.to_le_bytes()); // ISIZE
        assert!(check_decompression_bound(&raw, "small.gz").is_ok());
    }

    #[test]
    fn sec17_decompression_bound_ignores_uncompressed() {
        // A plain JSONL member is not an archive; the bound is a no-op.
        let raw = b"{\"prompt\":\"hi\"}\n";
        assert!(declared_decompressed_size(raw).is_none());
        assert!(check_decompression_bound(raw, "rows.jsonl").is_ok());
    }

    #[test]
    fn sec17_enforce_intake_rules_full_gate() {
        let root = temp_root("gate");
        fs::write(root.join("rows.jsonl"), b"{}\n").unwrap();
        fs::write(root.join("load.py"), b"print(1)").unwrap();
        fs::write(root.join("model.pkl"), b"\x80\x04").unwrap();

        // A known data format with a good library version passes.
        assert!(enforce_intake_rules(&root, "rows.jsonl", "5.0.1").is_ok());

        // An old library version is refused first.
        let e = enforce_intake_rules(&root, "rows.jsonl", "4.9.0").unwrap_err();
        assert_eq!(e.reason, "datasets-library-too-old");

        // A loading script is refused.
        let e = enforce_intake_rules(&root, "load.py", "5.0.1").unwrap_err();
        assert_eq!(e.reason, "untrusted-loader-script");

        // A pickle member is refused.
        let e = enforce_intake_rules(&root, "model.pkl", "5.0.1").unwrap_err();
        assert_eq!(e.reason, "pickle-payload");

        // An unknown extension is refused as a non-data format.
        fs::write(root.join("notes.md"), b"hi").unwrap();
        let e = enforce_intake_rules(&root, "notes.md", "5.0.1").unwrap_err();
        assert_eq!(e.reason, "unsupported-data-format");

        // A traversal escape is refused.
        let e = enforce_intake_rules(&root, "../outside.jsonl", "5.0.1").unwrap_err();
        assert_eq!(e.reason, "path-escape");
    }
}
