// =============================================================================
// File: claude-rust/core/src/winacl.rs
// Purpose: Owner-only file ACLs on Windows for private NEXUS CLI state (NTI-PC-63 finding 1, PC run 2026-12-13):
//          with `--nexus-data-dir` on a shared drive (A:), `schedules.json` inherited
//          `Authenticated Users: Modify`, so any local account could read or rewrite the tasks the scheduler runs
//          as the person. Windows has no mode bits, so `fsutil::ensure_private_dir`'s 0700 does nothing there.
//          Same Win32 code as crates/nexus-pq-sign/src/winacl.rs (keep the copies in step; claude-rust is its own
//          workspace and does not depend on that crate).
// Inputs: paths of files this process writes or is about to read (local file system; nothing untrusted parsed).
// Outputs: `Ok(())` / `Ok(bool)` or an `io::Error`.
// Security controls:
//   - CWE-732 / NIST AC-3, AC-6: one ACE (current user, full control), protected from inheritance.
//   - CWE-706: the user SID comes from this process token (`TokenUser`), never from a name lookup.
//   - CWE-345: a file owned by another standard account is reported, so callers refuse it instead of using it.
//   - Memory safety: every OS buffer is freed exactly once.
// Dependencies: windows-sys =0.61.2 (already a Windows dependency of this workspace; raw Microsoft bindings).
// =============================================================================

//! Owner-only file ACLs on Windows for private CLI state files.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_ALL, HANDLE};
use windows_sys::Win32::Security::Authentication::Identity::{GetUserNameExW, NameSamCompatible};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS,
    SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    EqualSid, GetAce, GetTokenInformation, IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Closes a token handle on drop.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcessToken and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Returns the bytes of this process's `TOKEN_USER` (the SID lives inside the same buffer).
///
/// The buffer is a `Vec<u64>` so it is 8-byte aligned, as `TOKEN_USER` needs.
fn token_user() -> io::Result<Vec<u64>> {
    let mut h: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; the out pointer is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let tok = Token(h);
    let mut need: u32 = 0;
    // First call only asks for the size (it fails with ERROR_INSUFFICIENT_BUFFER by design).
    // SAFETY: null buffer with length 0 is the documented size query.
    unsafe { GetTokenInformation(tok.0, TokenUser, null_mut(), 0, &mut need) };
    // SECURITY: bound the size the OS asks for; a TOKEN_USER is well under 1 KiB (CWE-789).
    if need == 0 || need > 4096 {
        return Err(io::Error::other("token size"));
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `need` bytes and is aligned for TOKEN_USER.
    let ok = unsafe { GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr() as *mut c_void, need, &mut need) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// Replaces the DACL of `path` with one ACE: full control for the current user, nothing inherited.
///
/// Errors: any Win32 failure as `io::Error` (callers map it to their own `io` code).
///
/// Security: closes CWE-732 for private CLI state files on Windows (see module docs).
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    restrict(path, NO_INHERITANCE)
}

/// Same as [`restrict_to_owner`] for a folder this process just made: the one entry also goes to the files and folders
/// that are made inside, whatever the folder above would pass on.
///
/// Security: CWE-732. On a drive that all signed-in accounts may change, a new folder is open to them too.
pub fn restrict_dir_to_owner(dir: &Path) -> io::Result<()> {
    restrict(dir, SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

/// True when the owner of `path` is the current user, BUILTIN\Administrators (files made by an elevated
/// process) or LocalSystem. A file planted by another standard account is owned by that account, so it fails.
///
/// Security: stops a loader from re-locking and then trusting a file someone else wrote (CWE-345, CWE-732).
pub fn owned_by_current_user(path: &Path) -> io::Result<bool> {
    let buf = token_user()?;
    // SAFETY: as in `restrict`.
    let me = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated path, valid out pointers; `owner` points into `sd`, freed with LocalFree.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    // SAFETY: both SIDs are valid while `buf` and `sd` live.
    let ok = unsafe {
        !owner.is_null()
            && (EqualSid(owner, me) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(owner, WinLocalSystemSid) != 0)
    };
    // SAFETY: allocated by GetNamedSecurityInfoW with LocalAlloc; freed once.
    unsafe { LocalFree(sd) };
    Ok(ok)
}

fn restrict(path: &Path, inheritance: u32) -> io::Result<()> {
    let buf = token_user()?;
    // SAFETY: `buf` was filled by GetTokenInformation(TokenUser) and is aligned; the SID pointer it holds
    // points inside `buf`, which outlives every use below.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        // SECURITY: SET_ACCESS + a NULL old ACL = the new DACL holds this one entry only.
        grfAccessMode: SET_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid as *mut u16,
        },
    };
    let mut acl: *mut ACL = null_mut();
    // SAFETY: one valid entry, no old ACL; `acl` is freed with LocalFree below.
    let rc = unsafe { SetEntriesInAclW(1, &ea, null(), &mut acl) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SECURITY: PROTECTED_DACL stops the parent folder's inheritable ACEs from being merged back in.
    // SAFETY: NUL-terminated path and a valid ACL; owner/group/SACL are left unchanged (null).
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    // SAFETY: `acl` was allocated by SetEntriesInAclW with LocalAlloc and is freed once.
    unsafe { LocalFree(acl as *mut c_void) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

/// Checks a program file and every folder above it, up to and including the person's profile folder: each belongs to
/// the person, Administrators or SYSTEM, and no other account may write, add files, delete, change the permissions or
/// take ownership there. Used by crate::ide_program before NEXUS starts an IDE (plan FQK-3, launch rule 3).
///
/// `file` and `profile` are true paths (from `fs::canonicalize`), and `file` lies inside `profile`.
///
/// Security: CWE-732. It fails closed: a missing access list (everyone may do everything), an entry that cannot be
/// read, and an entry of a kind that is not known all count as "others can change it" (CWE-636).
pub fn only_person_can_change(file: &Path, profile: &Path) -> Result<(), crate::ide_program::Problem> {
    use crate::ide_program::Problem;
    let user = token_user().map_err(|_| Problem::Unreadable)?;
    // SAFETY: as in `restrict`: `user` is aligned, filled, and outlives every use of the SID inside it.
    let me = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
    // SAFETY (all three calls): both SIDs are valid while `user` and the security descriptor of the caller live.
    let trusted = |sid: PSID| unsafe {
        !sid.is_null()
            && (EqualSid(sid, me) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0)
    };
    for part in file.ancestors() {
        only_trusted_can_change(part, &trusted)?;
        if part == profile {
            return Ok(());
        }
    }
    // The profile folder was never reached, so the file is not inside it.
    Err(Problem::OutsideProfile)
}

/// Checks one file or folder: it belongs to an account of `trusted`, and no other account may change it.
/// Security: CWE-732; fails closed like its caller (CWE-636).
fn only_trusted_can_change(part: &Path, trusted: &dyn Fn(PSID) -> bool) -> Result<(), crate::ide_program::Problem> {
    use crate::ide_program::Problem;
    let wide: Vec<u16> = part.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let (mut owner, mut dacl): (PSID, *mut ACL) = (null_mut(), null_mut());
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated path, valid out pointers; `owner` and `dacl` point into `sd`, freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(Problem::Unreadable);
    }
    let answer = if !trusted(owner) {
        Err(Problem::OtherOwner)
    } else if dacl.is_null() || others_may_change(dacl, trusted) {
        Err(Problem::OthersCanChange)
    } else {
        Ok(())
    };
    // SAFETY: allocated by GetNamedSecurityInfoW with LocalAlloc; freed once.
    unsafe { LocalFree(sd) };
    answer
}

/// True when `path` belongs to Administrators or SYSTEM and nobody else may change it. The person who runs this
/// program does not count, also when they are a manager: the policy file of the computer must be out of reach of every
/// program that runs without administrator rights (crate::computer_policy, NIST AC-6).
pub fn only_administrators_can_change(path: &Path) -> bool {
    // SAFETY: the SID comes from a security descriptor that the caller keeps alive during the call.
    let trusted = |sid: PSID| unsafe {
        !sid.is_null()
            && (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(sid, WinLocalSystemSid) != 0)
    };
    only_trusted_can_change(path, &trusted).is_ok()
}

/// Who may change what is in the folder `path`: `(it belongs to this person, others may change it)`. `None` when Windows
/// does not say. Only for a note in Settings; nothing is decided with it.
pub fn folder_owner_and_others(path: &Path) -> Option<(bool, bool)> {
    use crate::ide_program::Problem;
    let user = token_user().ok()?;
    // SAFETY: as in `only_person_can_change`.
    let me = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
    let mine = |sid: PSID| unsafe {
        !sid.is_null()
            && (EqualSid(sid, me) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0)
    };
    match only_trusted_can_change(path, &mine) {
        Ok(()) => Some((true, false)),
        Err(Problem::OthersCanChange) => Some((true, true)),
        Err(Problem::OtherOwner) => Some((false, false)),
        Err(_) => None,
    }
}

/// The drive that Windows runs from, such as `C:`, asked from the system and not from the environment (CWE-15).
pub fn system_drive() -> Option<String> {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is writable for the given number of characters.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let text = String::from_utf16(buf.get(..n)?).ok()?;
    let drive = text.get(..2)?;
    drive.ends_with(':').then(|| drive.to_string())
}

/// The account that runs this program as `COMPUTER\\name` or `DOMAIN\\name`.
pub fn account_name() -> Option<String> {
    let mut buf = [0u16; 512];
    let mut n = buf.len() as u32;
    // SAFETY: `buf` is writable for `n` characters; the call sets `n` to the length without the final NUL.
    if !unsafe { GetUserNameExW(NameSamCompatible, buf.as_mut_ptr(), &mut n) } {
        return None;
    }
    String::from_utf16(buf.get(..n as usize)?).ok()
}

/// True when an entry of the access list `dacl` gives an account outside `trusted` a right that changes the object.
fn others_may_change(dacl: *const ACL, trusted: &dyn Fn(PSID) -> bool) -> bool {
    /// Write or add a file, append or add a folder, write extended attributes, delete a child, write attributes,
    /// delete, change permissions, take ownership, and the two general rights that contain them.
    const CHANGE: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
    /// The entry only applies to things that are made inside later, not to this object.
    const INHERIT_ONLY: u8 = 0x8;
    // Entry kinds from winnt.h: 0 allow, 1 deny, 2 audit, 3 alarm, 9 allow with a condition, 10 deny with one.
    const ALLOW: u8 = 0;
    const ALLOW_CALLBACK: u8 = 9;
    // SAFETY: a non-null access list that Windows returned; it stays allocated in the caller.
    let count = unsafe { (*dacl).AceCount };
    for i in 0..u32::from(count) {
        let mut ace: *mut c_void = null_mut();
        // SAFETY: `i` is below AceCount of a valid list; the out pointer is valid.
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            return true;
        }
        // SAFETY: every entry starts with an ACE_HEADER.
        let head = unsafe { *(ace as *const ACE_HEADER) };
        if head.AceFlags & INHERIT_ONLY != 0 || matches!(head.AceType, 1..=3 | 10) {
            continue;
        }
        if !matches!(head.AceType, ALLOW | ALLOW_CALLBACK) {
            return true;
        }
        // SAFETY: both allow kinds have the layout header, mask, SID.
        let allow = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
        let sid = std::ptr::addr_of!(allow.SidStart) as PSID;
        if allow.Mask & CHANGE != 0 && !trusted(sid) {
            return true;
        }
    }
    false
}
