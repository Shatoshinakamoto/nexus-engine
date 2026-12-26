// =============================================================================
// File: crates/nexus-pq-sign/src/key_file.rs (moved from nexus-runtime for NTI-106; re-exported as
//       `nexus_runtime::key_file`)
// Purpose: One place for how private signing-key files are created and checked before use (NTI-91 follow-up after
//          PC run NTI-PC-91, 2026-12-13). Used by the Ed25519 key loader (`media_signing`, which also loads the
//          `.nxu` update key), the ML-DSA-65 key loader ([`crate::mldsa`], also for the catdb, sitelearn and embodb
//          post-quantum keys since NTI-106).
// Inputs: key paths chosen by the local user (the default lives in the user profile; `--key` / NEXUS_UPDATE_KEY may
//          point anywhere, including a shared drive). Outputs: an open new file, or a yes/no check with a fixed code.
// Security controls:
//   - CWE-732 / NIST AC-6, SC-12: a new key file is made owner-only BEFORE any key byte is written: mode 0600 on
//     Unix; on Windows a protected DACL with one ACE for the current user (`winacl`). A folder this code creates is
//     0700 / owner-only-inherited. Before this change the Windows path was a no-op and keys inherited the folder ACL.
//   - CWE-345 / CWE-732: a key is REFUSED (never silently re-locked) when anyone but its user can read or replace
//     it: Unix group/other mode bits or another owner uid; Windows owner other than the user/Administrators/SYSTEM, or
//     a DACL entry for anyone else (e.g. `Authenticated Users`). Someone with that access may already have copied or
//     swapped the key, so tightening it afterwards would hide the problem.
//   - CWE-59: new files are created with `create_new` (never follows or reuses an existing entry).
// Dependencies: std; libc (Unix, geteuid; already a Unix dependency); `crate::winacl` on Windows.
// =============================================================================

//! Private key files: owner-only creation and an owner-only check before loading.

use std::fs::File;
use std::path::Path;

/// Error code when a key file is readable or writable by others (or owned by another account).
pub const ACL_TOO_OPEN: &str = "key-file-not-private";

/// Makes `dir` owner-only if this call created it (`existed == false`). A folder the user already had keeps its own
/// permissions: the key file itself is still made private.
///
/// # Errors
/// `key-folder-permissions` when the OS refuses.
pub fn lock_new_dir(dir: &Path, existed: bool) -> Result<(), String> {
    if existed {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "key-folder-permissions".to_string())?;
    }
    #[cfg(windows)]
    {
        // SECURITY: one inherited ACE for the current user; nobody else can add, swap or read files in it.
        crate::winacl::restrict_dir_to_owner(dir)
            .map_err(|_| "key-folder-permissions".to_string())?;
    }
    Ok(())
}

/// Creates `path` (must not exist) and makes it owner-only before returning it for writing.
///
/// # Errors
/// `key-write-failed` (exists, cannot create) or `key-permissions` (cannot restrict; the file is removed).
pub fn create_private(path: &Path) -> Result<File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: owner-only from its first moment, so nobody can open the empty file before the mode is set below
        // and read the key through that handle later (CWE-732, CWE-362).
        options.mode(0o600);
    }
    let f = options
        .open(path)
        .map_err(|_| "key-write-failed".to_string())?;
    let locked: std::io::Result<()> = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        }
        #[cfg(windows)]
        {
            crate::winacl::restrict_to_owner(path)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(())
        }
    };
    if locked.is_err() {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err("key-permissions".into());
    }
    Ok(f)
}

/// Checks that only this user (plus SYSTEM / Administrators on Windows) can read or change the key at `path`.
///
/// # Errors
/// [`ACL_TOO_OPEN`] when the key is not private; `key-unreadable` when the check itself fails (fail closed).
pub fn check_private(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).map_err(|_| "key-unreadable".to_string())?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        // SECURITY: no group/other bits, and owned by this user (CWE-732, CWE-345).
        if m.mode() & 0o077 != 0 || m.uid() != me {
            return Err(ACL_TOO_OPEN.into());
        }
    }
    #[cfg(windows)]
    {
        let owned =
            crate::winacl::owned_by_current_user(path).map_err(|_| "key-unreadable".to_string())?;
        let only =
            crate::winacl::dacl_is_owner_only(path).map_err(|_| "key-unreadable".to_string())?;
        if !owned || !only {
            return Err(ACL_TOO_OPEN.into());
        }
    }
    let _ = path;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn new_files_are_private_and_wider_modes_are_refused() {
        let d = std::env::temp_dir().join(format!("nexus-keyfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        lock_new_dir(&d, false).unwrap();
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let p = d.join("k.pk8");
        create_private(&p).unwrap().write_all(b"x").unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(check_private(&p).is_ok());
        assert!(create_private(&p).is_err(), "never reuses an existing file");
        for mode in [0o640, 0o604, 0o660, 0o666] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                check_private(&p).unwrap_err(),
                ACL_TOO_OPEN,
                "mode {mode:o}"
            );
        }
        assert_eq!(
            check_private(&d.join("missing")).unwrap_err(),
            "key-unreadable"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
