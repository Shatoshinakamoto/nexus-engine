//! Identity seed and trust files, and log sanitizing (same formats and checks as the C++ worker, so one set of
//! files serves both: `docs/files/stage-worker-files.md` in the P2P-AI repository).
//!
//! - Seed file: 64 hex characters (either case), optionally followed by one `\n` or `\r\n`; at most 256 bytes; a
//!   regular file not readable or writable by group or others (secret).
//! - Trust file: `<signer_id> <64 hex public key>` lines, `#` comments and blank lines skipped, at most 1 MiB, 4096
//!   entries, no duplicate ids, not writable by group or others (it decides who may sign plans).
//!
//! Security:
//! - CWE-367: one open handle is used for the type, size and permission checks and the read (no stat-then-open).
//! - CWE-732 / NIST AC-6: secrets readable by others, and trust files writable by others, are refused.
//! - CWE-226: the seed buffer is overwritten before it is dropped.
//! - CWE-770: bounded reads.
//! - CWE-117: [`sanitize_for_log`] turns peer text into printable ASCII.
//!
//! Platform: the permission checks use Unix mode bits. On other systems the loaders refuse to run (fail closed);
//! TODO(security): Windows DACL checks like the C++ `secure_file.cpp`, before the stage commands ship on Windows.

use std::io::Read;
use std::path::Path;

use crate::error::{err, ErrorCode, P2pgError, Result};
use crate::keys::{Identity, Verifier};
use crate::wire::{from_hex, nibble};

/// Largest seed file.
pub const MAX_SEED_FILE: u64 = 256;
/// Largest trust file.
pub const MAX_TRUST_FILE: u64 = 1 << 20;

#[derive(Clone, Copy)]
enum Rule {
    OwnerOnly,
    NotWritableByOthers,
}

// Off Unix the permission block below always returns its fail-closed error, so the read after it is unreachable
// there; silence only those two Windows-only lints instead of reshaping the Unix path.
#[cfg_attr(not(unix), allow(unreachable_code, unused_mut))]
fn read_checked(path: &Path, max: u64, rule: Rule, what: &'static str) -> Result<Vec<u8>> {
    let mut f =
        std::fs::File::open(path).map_err(|_| P2pgError::new(ErrorCode::InvalidArgument, what))?;
    let md = f
        .metadata()
        .map_err(|_| P2pgError::new(ErrorCode::InvalidArgument, what))?;
    if !md.is_file() {
        return err(ErrorCode::InvalidArgument, "not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode();
        let bad = match rule {
            Rule::OwnerOnly => mode & 0o077 != 0,
            Rule::NotWritableByOthers => mode & 0o022 != 0,
        };
        if bad {
            return err(
                ErrorCode::InvalidArgument,
                match rule {
                    Rule::OwnerOnly => {
                        "file must not be readable or writable by group or others (chmod 600)"
                    }
                    Rule::NotWritableByOthers => {
                        "file must not be writable by group or others (chmod go-w)"
                    }
                },
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (rule, max);
        // SECURITY: fail closed until DACL checks exist (TODO(security) in the module docs).
        return err(
            ErrorCode::InvalidArgument,
            "permission checks are not implemented on this platform yet",
        );
    }
    if md.len() > max {
        return err(ErrorCode::ResourceExhausted, "file too large");
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    // SECURITY: bounded read even if the file grows after the size check (CWE-770).
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| P2pgError::new(ErrorCode::InvalidArgument, what))?;
    if buf.len() as u64 > max {
        buf.fill(0);
        return err(ErrorCode::ResourceExhausted, "file too large");
    }
    Ok(buf)
}

/// Loads an Ed25519 identity from a seed file.
///
/// # Errors
/// `InvalidArgument` for a missing, non-regular, too-open or malformed file.
pub fn load_identity_seed(path: &Path) -> Result<Identity> {
    let mut buf = read_checked(
        path,
        MAX_SEED_FILE,
        Rule::OwnerOnly,
        "identity seed file not found or unreadable",
    )?;
    let mut n = buf.len();
    if n > 0 && buf[n - 1] == b'\n' {
        n -= 1;
    }
    if n > 0 && buf[n - 1] == b'\r' {
        n -= 1;
    }
    let seed = from_hex::<32>(&buf[..n]);
    // SECURITY: wipe the file bytes (CWE-226).
    buf.fill(0);
    let Some(mut seed) = seed else {
        return err(
            ErrorCode::InvalidArgument,
            "identity seed must be 64 hex characters",
        );
    };
    let id = Identity::from_seed(&seed);
    seed.fill(0);
    id
}

/// True for `[A-Za-z0-9._:-]{1,128}` (signer ids in trust files and `--trusted-gateway`).
pub fn valid_signer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// Loads trust-file keys into `v`; returns how many.
///
/// # Errors
/// `InvalidArgument` for a bad line, duplicate or empty file; `ResourceExhausted` for size or entry caps.
pub fn load_trust_file(path: &Path, v: &mut Verifier) -> Result<usize> {
    let content = read_checked(
        path,
        MAX_TRUST_FILE,
        Rule::NotWritableByOthers,
        "trust file not found or unreadable",
    )?;
    let text = std::str::from_utf8(&content)
        .map_err(|_| P2pgError::new(ErrorCode::InvalidArgument, "trust file is not text"))?;
    let mut n = 0usize;
    for line in text.split('\n') {
        if line.len() > 512 {
            return err(ErrorCode::InvalidArgument, "trust file line too long");
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        let t = line.trim_start_matches([' ', '\t']);
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.split_ascii_whitespace();
        let (Some(id), Some(key), None) = (parts.next(), parts.next(), parts.next()) else {
            return err(
                ErrorCode::InvalidArgument,
                "trust file line: expected '<signer_id> <64 hex public key>'",
            );
        };
        if !valid_signer_id(id) {
            return err(ErrorCode::InvalidArgument, "trust file line: bad signer id");
        }
        let Some(k) = from_hex::<32>(key.as_bytes()) else {
            return err(
                ErrorCode::InvalidArgument,
                "trust file line: bad public key",
            );
        };
        // SECURITY: duplicates refused inside add (ambiguous store fails closed).
        v.add(id, k)?;
        n += 1;
        if n > 4096 {
            return err(
                ErrorCode::ResourceExhausted,
                "trust file has more than 4096 entries",
            );
        }
    }
    if n == 0 {
        return err(ErrorCode::InvalidArgument, "trust file has no entries");
    }
    Ok(n)
}

/// Printable ASCII only (others become `?`), at most `max_len` bytes (CWE-117).
pub fn sanitize_for_log(s: &str, max_len: usize) -> String {
    s.bytes()
        .take(max_len)
        .map(|c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '?'
            }
        })
        .collect()
}

/// True for 64 hex characters (either case).
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| nibble(c).is_some())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn seed_and_trust_rules() {
        let dir = std::env::temp_dir().join(format!("p2pg-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let seed = dir.join("seed");
        std::fs::write(&seed, format!("{}\r\n", "ab".repeat(32))).unwrap();
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_identity_seed(&seed).is_err());
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();
        let id = load_identity_seed(&seed).unwrap();
        std::fs::write(&seed, "zz").unwrap();
        assert!(load_identity_seed(&seed).is_err());

        let trust = dir.join("trust");
        let key: String = id.public_key().iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(&trust, format!("# c\n\ngw-1 {key}\nnode-a {key}\n")).unwrap();
        std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(load_trust_file(&trust, &mut Verifier::new()).is_err());
        std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut v = Verifier::new();
        assert_eq!(load_trust_file(&trust, &mut v).unwrap(), 2);
        std::fs::write(&trust, format!("gw-1 {key}\ngw-1 {key}\n")).unwrap();
        assert!(load_trust_file(&trust, &mut Verifier::new()).is_err());
        std::fs::write(&trust, format!("gw 1 {key}\n")).unwrap();
        assert!(load_trust_file(&trust, &mut Verifier::new()).is_err());
        assert_eq!(sanitize_for_log("a\nb\u{1b}c", 4), "a?b?");
        let _ = std::fs::remove_dir_all(dir);
    }
}
