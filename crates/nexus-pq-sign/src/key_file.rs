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
//   - CWE-59: new files are created with `create_new` (never follows or reuses an existing entry), and an existing
//     file is neither opened for writing nor given new rights through a link.
//   - CWE-732 for private files that are not keys (logs, a folder of saved data): `make_private`, `append_private` and
//     `private_dir` also tighten what an older version left open. A key is never treated that way, see above.
// Dependencies: std; libc (Unix, geteuid; already a Unix dependency); `crate::winacl` on Windows.
// =============================================================================

//! Private key files: owner-only creation and an owner-only check before loading.

use std::fs::File;
use std::path::Path;

/// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h): open a link itself and not what it points to.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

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

/// Makes an existing file readable and writable by its owner only: mode 0600 on Unix, one access entry for the
/// current user on Windows.
///
/// SECURITY: for files that hold no key (a log, saved data). A key file that others could read is refused with
/// [`check_private`] instead, because tightening it would hide that it may have been copied (CWE-732).
///
/// # Errors
/// The operating system's error, for example when another account owns the file; `InvalidInput` for a link.
pub fn make_private(path: &Path) -> std::io::Result<()> {
    // SECURITY: a link would pass the new rights on to a file somewhere else (CWE-59).
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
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
        let _ = path;
        Ok(())
    }
}

/// Opens a private file that holds no key for writing at its end, creating it when it is missing. An existing file
/// that other accounts can read is made private first (CWE-732). A link is refused (CWE-59).
///
/// # Errors
/// `file-permissions` when it cannot be made private (nothing is written then), `file-write-failed` otherwise.
pub fn append_private(path: &Path) -> Result<File, String> {
    match create_private(path) {
        Ok(f) => return Ok(f),
        Err(e) if e == "key-permissions" => return Err("file-permissions".into()),
        // The file exists, or cannot be made at all, which the open below then reports.
        Err(_) => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true);
    // SECURITY: never through a link that somebody put at this place (CWE-59).
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let failed = |_| "file-write-failed".to_string();
    let f = options.open(path).map_err(failed)?;
    let m = f.metadata().map_err(failed)?;
    if !m.is_file() {
        return Err("file-write-failed".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        // SECURITY: checked and changed through the open file, so it cannot be exchanged in between (CWE-367). A file
        // of another account is not used: its owner could open it again at any time (CWE-732).
        if m.uid() != me {
            return Err("file-permissions".into());
        }
        if m.mode() & 0o077 != 0 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| "file-permissions".to_string())?;
        }
    }
    #[cfg(windows)]
    {
        // SECURITY: the owner of a file can change its rights at any time, so a file of another account is not used
        // (CWE-732). The rights are read again after the change, so a change without effect is found.
        if !crate::winacl::owned_by_current_user(path).unwrap_or(false) {
            return Err("file-permissions".into());
        }
        if check_private(path).is_err() {
            make_private(path).map_err(|_| "file-permissions".to_string())?;
            check_private(path).map_err(|_| "file-permissions".to_string())?;
        }
    }
    Ok(f)
}

/// Makes sure that `dir` exists and that only its owner can look into it, also when an older version made it open to
/// others. Only for a folder that belongs to NEXUS alone; a folder the person chose keeps its rights
/// ([`lock_new_dir`]).
///
/// SECURITY: check a key inside the folder with [`check_private`] BEFORE this call. On Windows the new rights of the
/// folder also reach the files in it, so an open key would look private afterwards (CWE-732, NIST SC-12).
///
/// # Errors
/// `folder-unavailable` when it cannot be made, `folder-permissions` when it cannot be made private.
pub fn private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|_| "folder-unavailable".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(dir).map_err(|_| "folder-unavailable".to_string())?;
        // Already private: nothing to change (and nothing to fail on a file system that keeps no mode bits).
        if m.mode() & 0o077 == 0 {
            return Ok(());
        }
    }
    #[cfg(windows)]
    {
        // SECURITY: the owner of a folder can change its rights at any time, so a folder of another account is not used
        // (on Unix the change below fails for it). Entries for new files count too (CWE-732).
        if !crate::winacl::owned_by_current_user(dir).unwrap_or(false) {
            return Err("folder-permissions".into());
        }
        if crate::winacl::dir_dacl_is_owner_only(dir).unwrap_or(false) {
            return Ok(());
        }
    }
    // SECURITY: owner-only also for a folder that was already there (CWE-732).
    lock_new_dir(dir, false).map_err(|_| "folder-permissions".to_string())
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
    if make_private(path).is_err() {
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

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::io::Write;

    /// The same three helpers on Windows, where a new file and folder take the access entries of the folder above.
    #[test]
    fn logs_and_folders_that_were_open_are_made_private() {
        let d = std::env::temp_dir().join(format!("nexus-privlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        private_dir(&d).unwrap();
        assert!(crate::winacl::dacl_is_owner_only(&d).unwrap());
        assert!(crate::winacl::dir_dacl_is_owner_only(&d).unwrap());
        // An entry that counts only for new files leaves the folder itself closed, and still it is not private.
        let icacls = |args: &[&str]| {
            let ok = std::process::Command::new("icacls")
                .arg(&d)
                .args(args)
                .output()
                .unwrap();
            assert!(ok.status.success(), "{ok:?}");
        };
        // S-1-1-0 is Everyone in every language of Windows.
        icacls(&["/grant", "*S-1-1-0:(OI)(CI)(IO)(R)"]);
        assert!(crate::winacl::dacl_is_owner_only(&d).unwrap());
        assert!(!crate::winacl::dir_dacl_is_owner_only(&d).unwrap());
        private_dir(&d).unwrap();
        assert!(crate::winacl::dir_dacl_is_owner_only(&d).unwrap());
        let p = d.join("log.jsonl");
        append_private(&p).unwrap().write_all(b"a").unwrap();
        append_private(&p).unwrap().write_all(b"b").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"ab");
        assert!(check_private(&p).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    /// Files and folders without keys: new ones are private, and what an older version left open is tightened.
    #[test]
    fn logs_and_folders_that_were_open_are_made_private() {
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let d = std::env::temp_dir().join(format!("nexus-privlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let inner = d.join("a").join("b");
        private_dir(&inner).unwrap();
        assert_eq!(mode(&inner), 0o700);
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();
        private_dir(&inner).unwrap();
        assert_eq!(mode(&inner), 0o700);

        let p = inner.join("log.jsonl");
        append_private(&p).unwrap().write_all(b"one\n").unwrap();
        assert_eq!(mode(&p), 0o600);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        append_private(&p).unwrap().write_all(b"two\n").unwrap();
        assert_eq!(mode(&p), 0o600, "an open file is tightened");
        assert_eq!(
            std::fs::read(&p).unwrap(),
            b"one\ntwo\n",
            "added at the end"
        );

        // A link is not followed: neither the text nor the new rights reach the file behind it.
        let far = d.join("far.txt");
        std::fs::write(&far, b"mine").unwrap();
        std::fs::set_permissions(&far, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = inner.join("link.jsonl");
        std::os::unix::fs::symlink(&far, &link).unwrap();
        assert_eq!(append_private(&link).unwrap_err(), "file-write-failed");
        assert!(make_private(&link).is_err());
        assert_eq!(std::fs::read(&far).unwrap(), b"mine");
        assert_eq!(mode(&far), 0o644);
        // Nor is a folder taken for a file.
        assert_eq!(append_private(&inner).unwrap_err(), "file-write-failed");

        // A place where nothing can be made is an error, and nothing is made elsewhere.
        assert_eq!(
            append_private(&d.join("missing").join("log")).unwrap_err(),
            "file-write-failed"
        );
        std::fs::write(d.join("file"), b"").unwrap();
        assert_eq!(
            private_dir(&d.join("file")).unwrap_err(),
            "folder-unavailable"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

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
