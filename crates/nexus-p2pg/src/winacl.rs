// =============================================================================
// File: crates/nexus-p2pg/src/winacl.rs
// Purpose: Windows permission checks for the stage worker's identity seed and trust files, and an owner-only ACL
//          for the plan ledger, so `nexus-runtime stage worker|head` runs on Windows (PC run NTI-PC-92,
//          2026-12-13: it exited 2 with "permission checks are not implemented on this platform yet").
//          The rules are a line-by-line port of the C++ reference `read_checked_file` / `dacl_ok` in
//          P2P-AI-Distributed/CPP/runtime/src/secure_file.cpp, so one set of files serves both workers.
// Inputs: an already-open file handle (checks) or a path this process just wrote (ledger lock). Nothing untrusted is
//          parsed here; the DACL comes from the OS. Outputs: `Ok(bool)` / `Ok(())` or an `io::Error`.
// Security controls:
//   - CWE-367: owner and DACL are read from the SAME handle that is then read (GetSecurityInfo, not a path lookup).
//   - CWE-732 / NIST AC-3, AC-6: deny by default. Every allow ACE must name this account, SYSTEM or Administrators
//     (OWNER RIGHTS counts only when the owner is one of those); for "not writable by others" another account may
//     hold read-type rights only. A NULL DACL and any ACE type other than plain allow/deny are refused.
//   - CWE-706: the user SID comes from this process token (`TokenUser`), never from a name lookup.
//   - CWE-789 / memory safety: the token buffer size is bounded; every OS buffer is freed exactly once; ACE walking
//     is bounded by the ACL's own ace count. This is the only module of the crate allowed to use `unsafe`.
// Dependencies: windows-sys =0.61.2 (already in Cargo.lock; raw Microsoft bindings, same pin as the other crates).
// =============================================================================

//! Owner-only and not-writable-by-others ACL checks on Windows (port of the C++ `secure_file.cpp`).

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_ALL, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetTokenInformation, IsValidSid,
    IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid,
    WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `ACCESS_ALLOWED_ACE_TYPE`, `ACCESS_DENIED_ACE_TYPE` and `INHERIT_ONLY_ACE` (winnt.h).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERIT_ONLY_ACE: u8 = 0x08;

/// Rights that let another account change the file or its protection (same set as `kWriteRights` in the C++):
/// FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER,
/// MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_WRITE (winnt.h values; spelled out to avoid another windows-sys feature).
const WRITE_RIGHTS: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0200_0000
    | 0x1000_0000
    | 0x4000_0000;

/// Share mode for reading a checked file: `FILE_SHARE_READ` only, so nobody can write it while it is read
/// (same as the C++ `CreateFileW` call).
pub(crate) const SHARE_READ_ONLY: u32 = 0x0000_0001;

/// Closes a token handle on drop.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcessToken and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Frees a security descriptor allocated by the OS on drop.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by GetSecurityInfo with LocalAlloc; freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// Returns this process's `TOKEN_USER` bytes (the SID lives inside the same buffer), 8-byte aligned.
fn token_user() -> io::Result<Vec<u64>> {
    let mut h: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; the out pointer is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let tok = Token(h);
    let mut need: u32 = 0;
    // Size query: fails with ERROR_INSUFFICIENT_BUFFER by design.
    // SAFETY: null buffer with length 0 is the documented size query.
    unsafe { GetTokenInformation(tok.0, TokenUser, null_mut(), 0, &mut need) };
    // SECURITY: bound the size the OS asks for (CWE-789).
    if need == 0 || need > 65536 {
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

/// True when `sid` is this account, LocalSystem or BUILTIN\Administrators.
///
/// # Safety
/// Both pointers must be valid SIDs for the duration of the call.
unsafe fn trusted_sid(sid: PSID, me: PSID) -> bool {
    // SAFETY: guaranteed by the caller.
    unsafe {
        EqualSid(sid, me) != 0
            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
    }
}

/// Checks the owner and DACL of the open file `f`.
///
/// `owner_only = true` (seed files): only this account, SYSTEM and Administrators may hold any allow ACE.
/// `owner_only = false` (trust files): other accounts may hold read-type rights, but none of [`WRITE_RIGHTS`].
/// OWNER RIGHTS (S-1-3-4) counts as trusted only when the file's owner is itself trusted (Python 3.13+
/// `mkdtemp()` gives exactly SYSTEM + Administrators + OWNER RIGHTS). Inherit-only and deny ACEs are skipped.
///
/// Returns `Ok(false)` for a too-open file, `Err` when the OS cannot report the security information (callers
/// treat both as a refusal: fail closed).
///
/// Security: CWE-367 (same handle), CWE-732 (deny by default), mirrors `dacl_ok` in secure_file.cpp.
pub(crate) fn file_acl_ok(f: &File, owner_only: bool) -> io::Result<bool> {
    let buf = token_user()?;
    // SAFETY: `buf` was filled by GetTokenInformation(TokenUser); the SID it holds points inside `buf`.
    let me = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SECURITY: owner and DACL come from the handle that is read afterwards (CWE-367). std opens files with
    // GENERIC_READ, which includes READ_CONTROL, so GetSecurityInfo is allowed on it.
    // SAFETY: a valid open handle and valid out pointers; `owner` and `dacl` point into `sd`.
    let rc = unsafe {
        GetSecurityInfo(
            f.as_raw_handle() as HANDLE,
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
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _sd = Descriptor(sd);
    // SAFETY: `owner` is null or a SID inside `sd`; `me` lives in `buf`.
    let owner_trusted =
        !owner.is_null() && unsafe { IsValidSid(owner) != 0 && trusted_sid(owner, me) };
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
        // Inherit-only ACEs apply to children only, not to this file; deny ACEs only take rights away.
        if hdr.AceFlags & INHERIT_ONLY_ACE != 0 || hdr.AceType == ACCESS_DENIED_ACE_TYPE {
            continue;
        }
        // SECURITY: object, callback and conditional ACEs have another layout; refusing is the safe answer.
        if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE {
            return Ok(false);
        }
        let allow = ace as *const ACCESS_ALLOWED_ACE;
        // SAFETY: an ACCESS_ALLOWED_ACE's SID starts at `SidStart` inside the same ACE.
        let sid = unsafe { &(*allow).SidStart as *const u32 as PSID };
        // SAFETY: both SIDs are valid while `buf` and `sd` live.
        if unsafe { trusted_sid(sid, me) } {
            continue;
        }
        // SAFETY: as above.
        if owner_trusted && unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid) } != 0 {
            continue;
        }
        if owner_only {
            return Ok(false);
        }
        // SAFETY: `allow` points at a full ACCESS_ALLOWED_ACE (type checked above).
        if unsafe { (*allow).Mask } & WRITE_RIGHTS != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Replaces the DACL of `path` with one ACE (full control for the current user), protected from inheritance.
/// Used for the plan ledger, which this process writes (Unix creates it with mode 0600).
///
/// Security: CWE-732 / NIST AC-6; same code as `restrict_to_owner` in crates/nexus-pq-sign/src/winacl.rs.
pub(crate) fn restrict_to_owner(path: &Path) -> io::Result<()> {
    let buf = token_user()?;
    // SAFETY: as in `file_acl_ok`.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        // SECURITY: SET_ACCESS + no old ACL = the new DACL holds this one entry only.
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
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
    // SAFETY: NUL-terminated path and a valid ACL; owner/group/SACL unchanged (null).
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
