// =============================================================================
// File: crates/nexus-pq-sign/src/winacl.rs (moved from nexus-runtime for NTI-106; re-exported as
//       `nexus_runtime::winacl` on Windows)
// Purpose: Owner-only ACLs for private key files on Windows (NTI-91 follow-up, PC run NTI-PC-91 2026-12-13): the
//          `.nxu` update keys (`ed25519.pk8`, `mldsa65.pk8`) and the media provenance key. Windows has no mode bits;
//          before this module the key files only inherited their folder's ACL, and with `--key` on a shared drive
//          (A:) `mldsa65.pk8` got `Authenticated Users: Modify`, so any local account could read or replace it.
//          Same Win32 code as crates/nexus-catdb/src/winacl.rs (keep the copies in step), plus
//          [`dacl_is_owner_only`], which the key loaders use to REFUSE a key whose ACL is wider than owner-only.
// Inputs: paths of key files this process creates or is about to read (local file system; nothing untrusted is
//          parsed here). Outputs: `Ok(())` / `Ok(bool)` or an `io::Error`.
// Security controls:
//   - CWE-732 / NIST AC-3, AC-6, SC-12: one ACE (current user, full control), protected from inheritance.
//   - CWE-706: the user SID comes from this process token (`TokenUser`), never from a name lookup.
//   - CWE-345: a key owned by another account, or readable/writable by anyone but the user, SYSTEM and
//     Administrators, is refused instead of used (an in-place overwrite keeps the owner, so the ACL is checked too).
//   - Memory safety: every OS buffer is freed exactly once; ACE walking is bounded by the ACL's own ace count.
// Dependencies: windows-sys =0.61.2 (already a Windows dependency of the workspace; raw Microsoft bindings).
// =============================================================================

//! Owner-only file ACLs on Windows for private keys.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_ALL, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetTokenInformation, IsWellKnownSid,
    TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY, TOKEN_USER,
};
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
    let ok = unsafe {
        GetTokenInformation(
            tok.0,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            need,
            &mut need,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// Replaces the DACL of `path` with one ACE: full control for the current user, nothing inherited.
///
/// Errors: any Win32 failure as `io::Error` (callers map it to their own `io` code).
///
/// Security: closes CWE-732 for private keys and signed bundles on Windows (see module docs).
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    restrict(path, NO_INHERITANCE)
}

/// Same as [`restrict_to_owner`] for a folder this process just created; the one ACE is inherited by files and
/// subfolders, so another local account can neither add, swap nor rename anything inside it (PC run 2026-12-09:
/// a key folder under a shared drive inherited `Authenticated Users: Modify`).
pub fn restrict_dir_to_owner(dir: &Path) -> io::Result<()> {
    restrict(dir, SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

/// True when the owner of `path` is the current user, BUILTIN\Administrators (files made by an elevated
/// process) or LocalSystem. A key planted by another standard account is owned by that account, so it fails.
///
/// Security: stops the loader from re-locking and then signing with a key someone else wrote (CWE-345, CWE-732).
pub fn owned_by_current_user(path: &Path) -> io::Result<bool> {
    let buf = token_user()?;
    // SAFETY: as in `restrict`.
    let me = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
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
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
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

/// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE` (winnt.h).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// `INHERIT_ONLY_ACE`: the ACE does not apply to this object itself.
const INHERIT_ONLY_ACE: u8 = 0x08;

/// True when the DACL of `path` lets nobody but the current user, LocalSystem and BUILTIN\Administrators in.
///
/// Rules: a NULL DACL (everyone full access) fails; deny ACEs are fine; inherit-only ACEs are ignored; an
/// access-allowed ACE must name one of those three SIDs; any other ACE type (object, callback, ...) fails,
/// because its SID layout differs and refusing is the safe answer. A key in a normal user profile
/// (user + SYSTEM + Administrators, inherited) passes; one with `Authenticated Users`, `Users` or `Everyone` fails.
///
/// Security: used by the key loaders to refuse keys another local account could read or replace (CWE-732).
pub fn dacl_is_owner_only(path: &Path) -> io::Result<bool> {
    owner_only(path, false)
}

/// The same for a folder: entries that count only for what is made inside it (inherit-only) are looked at too, because
/// a folder can be closed itself and still open every new file in it (CWE-732, CWE-276).
pub fn dir_dacl_is_owner_only(dir: &Path) -> io::Result<bool> {
    owner_only(dir, true)
}

/// The check behind [`dacl_is_owner_only`] and [`dir_dacl_is_owner_only`].
fn owner_only(path: &Path, count_inherit_only: bool) -> io::Result<bool> {
    let buf = token_user()?;
    // SAFETY: as in `restrict`.
    let me = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated path, valid out pointers; `dacl` points into `sd`, freed with LocalFree.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let result = (|| -> io::Result<bool> {
        // SECURITY: a NULL DACL grants everyone full access.
        if dacl.is_null() {
            return Ok(false);
        }
        let mut info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        // SAFETY: `dacl` is a valid ACL inside `sd`; `info` is the documented out struct.
        let ok = unsafe {
            GetAclInformation(
                dacl,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        for i in 0..info.AceCount {
            let mut ace: *mut c_void = null_mut();
            // SAFETY: index below AceCount; GetAce returns a pointer into the ACL.
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: every ACE starts with an ACE_HEADER.
            let hdr = unsafe { &*(ace as *const ACE_HEADER) };
            let inherit_only = hdr.AceFlags & INHERIT_ONLY_ACE != 0;
            if (inherit_only && !count_inherit_only) || hdr.AceType == ACCESS_DENIED_ACE_TYPE {
                continue;
            }
            if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE {
                return Ok(false);
            }
            // SAFETY: an ACCESS_ALLOWED_ACE's SID starts at `SidStart` inside the same ACE.
            let sid =
                unsafe { &(*(ace as *const ACCESS_ALLOWED_ACE)).SidStart as *const u32 as PSID };
            // SAFETY: both SIDs are valid while `buf` and `sd` live.
            let allowed = unsafe {
                EqualSid(sid, me) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                    || IsWellKnownSid(sid, WinLocalSystemSid) != 0
            };
            if !allowed {
                return Ok(false);
            }
        }
        Ok(true)
    })();
    // SAFETY: allocated by GetNamedSecurityInfoW with LocalAlloc; freed once.
    unsafe { LocalFree(sd) };
    result
}
