// =============================================================================
// File: crates/nexus-runtime/src/sandbox_windows.rs
// Purpose: The Windows isolation profile of the S2 sandboxed converter
//          (`UNX-SEC-03`, mock audit MA-10). Before this file the runner
//          refused every PyTorch conversion on Windows with
//          `unsupported-platform`. It starts the pinned converter in an
//          AppContainer inside a Job Object, the two Windows mechanisms that
//          need no administrator rights and no UAC prompt.
// Inputs:  the converter path (pinned by the runner), the input file (stdin)
//          and fresh output file (stdout) already opened by the runner, a
//          per-run scratch folder inside the models folder.
// Outputs: a running child the runner waits on, kills, and reads stderr from.
// Trust boundary: the child parses attacker-controlled bytes. The runtime
//          (this process) only creates handles and waits.
// Security controls (each mirrors a Linux control in sandboxed_converter.rs):
//   - Network: an AppContainer token with NO capabilities. Without the
//     `internetClient` / `privateNetworkClientServer` capabilities Windows
//     refuses every socket connection and listen (the Linux seccomp
//     network-family block). NIST SC-7, SC-39.
//   - Filesystem: the AppContainer token can open only objects whose ACL
//     grants it (or "ALL APPLICATION PACKAGES"), so the models folder, the
//     user's profile and documents are closed to it. The only folder granted
//     is the per-run scratch folder, and the converter executable is copied
//     there. The data travels through the inherited stdin/stdout handles
//     (CWE-22, CWE-59, the fd-only data flow of the Linux profile).
//   - Handles: PROC_THREAD_ATTRIBUTE_HANDLE_LIST limits inheritance to
//     exactly stdin, stdout and the stderr pipe (CWE-403).
//   - Child processes: PROCESS_CREATION_CHILD_PROCESS_RESTRICTED plus the
//     job's ActiveProcessLimit = 1 (the Linux execveat / clone3 denial).
//   - Resources: job limits on process memory (RLIMIT_AS), user CPU time
//     (RLIMIT_CPU), kill-on-job-close (PDEATHSIG: the child dies with the
//     runtime), die-on-unhandled-exception, all UI restrictions. Windows has
//     no RLIMIT_FSIZE: the runner polls the output size and kills the job
//     past the same cap (CWE-400).
//   - Environment: a fixed allow-list block (SystemRoot; TEMP/TMP/TMPDIR,
//     USERPROFILE/LOCALAPPDATA/APPDATA = scratch; LANG; the protocol marker);
//     nothing inherited, the real profile path never reaches it (CWE-200).
//   - Identity: every run gets a profile of its own (`RunProfile`), which is deleted after it. A folder of the user
//     that a run may open (a store, a memory folder) loses that right again when the run ends, so two runs of the same
//     helper share nothing (NIST AC-6, SC-4, CWE-732).
//   - Command line: the quoted converter path and the fixed protocol flag;
//     lpApplicationName is set, so no search path is used (CWE-78, CWE-427).
//   - Fail closed: any API failure returns an error and no child runs.
// Residual risk (recorded): AppContainer is a Windows 8+ feature; on older
//   systems profile creation fails and the runner refuses. Reading system
//   files that "ALL APPLICATION PACKAGES" may read (System32 DLLs) remains
//   possible, as it is for every Store app.
// Attribution: the isolation design (one helper per platform, no-new-privs +
//          seccomp on Linux, deny-by-default policy) was informed by OpenAI
//          Codex's Rust sandbox (https://github.com/openai/codex, Apache-2.0)
//          and the OpenCode agent (https://github.com/anomalyco/opencode, MIT).
//          No code from either is copied here. See CREDITS.md section 2.
// Dependencies: windows-sys =0.61.2 (already in the lock through tokio /
//   mio; only extra API features are enabled), Microsoft's own bindings.
// =============================================================================

#![cfg(windows)]
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, Once};
use std::time::Duration;

use crate::sandbox_profile::{self, HelperKind};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, SetHandleInformation, ERROR_INVALID_PARAMETER,
    ERROR_SUCCESS, GENERIC_ALL, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    FreeSid, GetTokenInformation, TokenIsAppContainer, ACL, DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_PROCESS_TIME, JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken, ResumeThread,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` (winbase.h); not exported by windows-sys 0.61.
const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x01;

/// HRESULT E_UNEXPECTED (winerror.h).
const E_UNEXPECTED: i32 = 0x8000_FFFF_u32 as i32;
/// Wait before each try to make a profile, in milliseconds.
const PROFILE_WAITS_MS: [u64; 4] = [0, 50, 200, 500];
/// Held while Windows makes a profile, see [`RunProfile::create`].
static PROFILE_LOCK: Mutex<()> = Mutex::new(());
/// Held while an access list is read, changed and written back. SECURITY: without it two runs that start together on
/// one folder could each write the list without the other's entry (CWE-362).
static ACL_LOCK: Mutex<()> = Mutex::new(());
/// The folders that a live helper of this process may read, with the name of its profile; see
/// [`refresh_body_writer_read`].
static LIVE_READERS: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());

/// Limits applied to the job (mirrors the Linux rlimits).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Committed memory per process, bytes (RLIMIT_AS).
    pub memory_bytes: u64,
    /// User-mode CPU time, seconds (RLIMIT_CPU).
    pub cpu_seconds: u64,
}

/// A child running under the Windows profile. Dropping it closes the job,
/// which kills the child (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
pub struct WinChild {
    process: HANDLE,
    job: HANDLE,
    stderr: Option<File>,
}

// SAFETY: the handles are owned by this value and only used through &mut self.
unsafe impl Send for WinChild {}

impl WinChild {
    /// The read end of the child's stderr pipe (taken once).
    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    /// Returns the exit code once the child has exited.
    pub fn try_wait(&mut self) -> io::Result<Option<i32>> {
        // SAFETY: `process` is a valid process handle owned by self.
        match unsafe { WaitForSingleObject(self.process, 0) } {
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                // SAFETY: valid handle, valid out pointer.
                if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(code as i32))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Kills every process in the job.
    pub fn kill(&mut self) {
        // SAFETY: `job` is a valid job handle owned by self.
        unsafe {
            TerminateJobObject(self.job, 1);
            WaitForSingleObject(self.process, 5_000);
        }
    }
}

impl Drop for WinChild {
    fn drop(&mut self) {
        // SAFETY: both handles are owned by self and closed exactly once.
        unsafe {
            CloseHandle(self.process);
            CloseHandle(self.job); // kill-on-close ends anything still running
        }
    }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn check(ok: i32, what: &str) -> io::Result<()> {
    if ok == 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
    }
    Ok(())
}

/// Owned SID from the AppContainer APIs (freed with FreeSid).
struct Sid(PSID);

impl Drop for Sid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the SID came from Create/DeriveAppContainer... and is freed once.
            unsafe { FreeSid(self.0) };
        }
    }
}

/// Takes a lock whose holder may have panicked: nothing half done is left behind any of these locks.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The SID that belongs to the profile name `name`; the profile does not have to exist.
fn sid_of(name: &str) -> io::Result<Sid> {
    let name = wide(std::ffi::OsStr::new(name));
    let mut sid: PSID = null_mut();
    // SAFETY: valid NUL-terminated string; out pointer valid.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if hr < 0 {
        return Err(io::Error::other(format!(
            "DeriveAppContainerSidFromAppContainerName failed (0x{:08x})",
            hr as u32
        )));
    }
    Ok(Sid(sid))
}

/// Deletes the profile `name` (its registration and its folder). A helper that has just ended may hold a file for a
/// moment, so this tries again for up to 1.5 seconds. Best effort: the name of a run is never used again.
///
/// `name` is a name of [`sandbox_profile::new_name`]'s form or an old shared name, never text from outside.
fn remove_profile(name: &str) {
    let name_w = wide(std::ffi::OsStr::new(name));
    let folder =
        std::env::var_os("LOCALAPPDATA").map(|l| PathBuf::from(l).join("Packages").join(name));
    for wait_ms in [0, 50, 100, 200, 400, 800] {
        std::thread::sleep(Duration::from_millis(wait_ms));
        // SAFETY: a valid NUL-terminated UTF-16 string that lives across the call.
        let hr = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
        // Windows deletes the folder with the profile; this takes what it left. SECURITY: `remove_dir_all` does not
        // follow links, so a link that a helper planted there is removed and not its target (CWE-59).
        let gone = folder
            .as_ref()
            .is_none_or(|d| !d.exists() || std::fs::remove_dir_all(d).is_ok());
        if hr >= 0 && gone {
            return;
        }
    }
}

/// True only when Windows says that there is no process `pid`. Every other answer counts as "still there".
fn process_is_gone(pid: u32) -> bool {
    // SAFETY: plain calls; a handle that Windows gives is closed at once and used for nothing.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return GetLastError() == ERROR_INVALID_PARAMETER;
        }
        CloseHandle(h);
    }
    false
}

/// Removes, once per start of the runtime, the profiles that a killed runtime left behind and the shared profiles of
/// earlier versions. Best effort: a leftover is not a danger for the next run, only an old registration.
///
/// SECURITY: only names of exactly our form whose process is gone are deleted, never the profile of a run that is
/// still going and never one of another program (CWE-73).
fn remove_leftovers() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let Some(packages) =
            std::env::var_os("LOCALAPPDATA").map(|l| PathBuf::from(l).join("Packages"))
        else {
            return;
        };
        for kind in HelperKind::ALL {
            if packages.join(kind.old_shared_name()).exists() {
                remove_profile(kind.old_shared_name());
            }
        }
        for entry in std::fs::read_dir(packages).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(pid) = sandbox_profile::owner(name) else {
                continue;
            };
            if pid != std::process::id() && process_is_gone(pid) {
                remove_profile(name);
            }
        }
    });
}

/// The capability-free AppContainer profile of ONE helper run. Dropping it takes the rights it got off the user's
/// folders and deletes the profile. It must live longer than the helper.
///
/// # Security
/// Until 2026-12-27 every run of a helper used one shared profile and the rights stayed on the folders, so a helper
/// that was taken over while it wrote store B could also open store A. A run now has an identity that no other run has
/// and that ends with it (NIST AC-6, SC-4, CWE-732).
pub struct RunProfile {
    kind: HelperKind,
    name: String,
    sid: Sid,
    /// The user's folders on which this profile has a right.
    granted: Vec<PathBuf>,
}

// SAFETY: the SID is plain memory that is only read after creation and freed once, by the owner.
unsafe impl Send for RunProfile {}

impl RunProfile {
    /// Makes a new profile without capabilities for one run of `kind`.
    ///
    /// SECURITY: a name that exists already is an error and is never opened, so a run cannot start in a profile that
    /// something else prepared (CWE-377). Every failure means that no helper starts (fail closed, CWE-636).
    ///
    /// Windows answered E_UNEXPECTED once on a real PC while many tests made profiles at the same time (2026-12-26,
    /// the same code in NEXUS Desktop). So this process makes one profile after the other, and that one answer is
    /// tried again with a new name. Every other answer is an error at once.
    pub fn create(kind: HelperKind) -> io::Result<RunProfile> {
        remove_leftovers();
        let _one_at_a_time = lock(&PROFILE_LOCK);
        let mut last = E_UNEXPECTED;
        for wait_ms in PROFILE_WAITS_MS {
            std::thread::sleep(Duration::from_millis(wait_ms));
            let name = sandbox_profile::new_name(kind)
                .map_err(|e| io::Error::other(format!("random name: {e}")))?;
            let name_w = wide(std::ffi::OsStr::new(&name));
            let display = wide(std::ffi::OsStr::new(kind.display_name()));
            let mut sid: PSID = null_mut();
            // SECURITY: zero capabilities -> no network, no library or device access.
            // SAFETY: valid NUL-terminated strings; out pointer valid.
            last = unsafe {
                CreateAppContainerProfile(
                    name_w.as_ptr(),
                    display.as_ptr(),
                    display.as_ptr(),
                    null(),
                    0,
                    &mut sid,
                )
            };
            if last >= 0 {
                return Ok(RunProfile {
                    kind,
                    name,
                    sid: Sid(sid),
                    granted: Vec::new(),
                });
            }
            if last != E_UNEXPECTED {
                break;
            }
            // The failed try may have left a part; the name is random and only ours.
            // SAFETY: a valid NUL-terminated UTF-16 string that lives across the call.
            let _ = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
        }
        Err(io::Error::other(format!(
            "CreateAppContainerProfile failed (0x{:08x})",
            last as u32
        )))
    }

    /// Gives this run the right `mask` on the user's folder `dir` until the run ends, and takes the right of the old
    /// shared profile off it.
    fn grant_user_folder(&mut self, dir: &Path, mask: u32) -> io::Result<()> {
        // Noted first: also a grant that failed half way is taken back.
        self.granted.push(dir.to_path_buf());
        let old = sid_of(self.kind.old_shared_name())?;
        change_acl(dir, &[(&old, None), (&self.sid, Some(mask))])
    }
}

impl Drop for RunProfile {
    fn drop(&mut self) {
        lock(&LIVE_READERS).retain(|(_, name)| *name != self.name);
        for dir in &self.granted {
            // Best effort: when it fails (the folder is gone), the entry names an identity that never comes back.
            let _ = change_acl(dir, &[(&self.sid, None)]);
        }
        remove_profile(&self.name);
    }
}

/// Grants the AppContainer full access to the run's own folder `dir` and everything created in it (inheritable ACE).
/// Only per-run folders are passed here: they are deleted after the run, so the right needs no taking back.
fn grant_folder(dir: &Path, sid: &Sid) -> io::Result<()> {
    change_acl(dir, &[(sid, Some(GENERIC_ALL))])
}

/// Changes the access list of the folder `dir` and of everything in it: `Some(mask)` gives the SID that right,
/// `None` takes every right of the SID away. Read-only grants use `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`
/// (NXDB-58.13 Windows), so the container can read a folder's files but not change them.
fn change_acl(dir: &Path, changes: &[(&Sid, Option<u32>)]) -> io::Result<()> {
    let _one_at_a_time = lock(&ACL_LOCK);
    let path = wide(dir.as_os_str());
    let mut old: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: valid path; out pointers valid; `sd` is freed with LocalFree.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old,
            null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let entries: Vec<EXPLICIT_ACCESS_W> = changes
        .iter()
        .map(|(sid, mask)| EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask.unwrap_or(0),
            grfAccessMode: if mask.is_some() {
                GRANT_ACCESS
            } else {
                REVOKE_ACCESS
            },
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid.0 as *mut u16,
            },
        })
        .collect();
    let mut new: *mut ACL = null_mut();
    // SAFETY: `entries` holds valid entries whose SIDs live across the call; `old` belongs to `sd`; `new` is freed
    // with LocalFree.
    let rc = unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), old, &mut new) };
    let result = if rc != ERROR_SUCCESS {
        Err(io::Error::from_raw_os_error(rc as i32))
    } else {
        // SAFETY: valid path and ACL.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new,
                null(),
            )
        };
        if rc != ERROR_SUCCESS {
            Err(io::Error::from_raw_os_error(rc as i32))
        } else {
            Ok(())
        }
    };
    // SAFETY: both were allocated by the system with LocalAlloc.
    unsafe {
        if !new.is_null() {
            LocalFree(new as *mut c_void);
        }
        LocalFree(sd);
    }
    result
}

fn make_inheritable(h: HANDLE) -> io::Result<()> {
    // SAFETY: `h` is a valid handle owned by the caller.
    check(
        unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) },
        "SetHandleInformation",
    )
}

/// Builds the job with the resource limits and UI restrictions.
fn make_job(limits: Limits) -> io::Result<HANDLE> {
    // SAFETY: anonymous job, default security.
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zeroed POD struct, then filled.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    // `cpu_seconds == 0`: no CPU-time cap (a long-lived helper whose every call the caller times out and kills,
    // NXDB-58.13 Windows); every other value caps user CPU time like RLIMIT_CPU.
    if limits.cpu_seconds > 0 {
        info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
    }
    info.BasicLimitInformation.ActiveProcessLimit = 1;
    info.BasicLimitInformation.PerProcessUserTimeLimit = (limits.cpu_seconds as i64) * 10_000_000; // 100 ns units
    info.ProcessMemoryLimit = usize::try_from(limits.memory_bytes).unwrap_or(usize::MAX);
    let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    // SAFETY: valid job handle and correctly sized structs.
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) != 0
            && SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                &mut ui as *mut _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            ) != 0
    };
    if !ok {
        let e = io::Error::last_os_error();
        // SAFETY: closing the job we just created.
        unsafe { CloseHandle(job) };
        return Err(e);
    }
    Ok(job)
}

/// The fixed environment block (UTF-16, `K=V\0...\0\0`).
fn env_block(scratch: &Path) -> Vec<u16> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = vec![
        ("SystemRoot".into(), root),
        ("TEMP".into(), scratch.as_os_str().to_owned()),
        ("TMP".into(), scratch.as_os_str().to_owned()),
        ("TMPDIR".into(), scratch.as_os_str().to_owned()),
        // AppContainer process creation fails with ERROR_ENVVAR_NOT_FOUND (203) unless the
        // profile variables exist; they point at the scratch folder, never at the real profile.
        ("USERPROFILE".into(), scratch.as_os_str().to_owned()),
        ("LOCALAPPDATA".into(), scratch.as_os_str().to_owned()),
        ("APPDATA".into(), scratch.as_os_str().to_owned()),
        ("LANG".into(), "C".into()),
        ("NEXUS_SANDBOXED_CONVERTER".into(), "1".into()),
    ];
    // Windows expects the block sorted by name (case-insensitive).
    vars.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut out = Vec::new();
    for (k, v) in vars {
        out.extend(k.encode_wide());
        out.push(b'=' as u16);
        out.extend(v.encode_wide());
        out.push(0);
    }
    out.push(0);
    out
}

/// Copies the pinned converter into the run's scratch folder (the only place
/// the AppContainer may read) and returns the copy's path.
pub fn stage_converter(converter: &Path, run_dir: &Path) -> io::Result<PathBuf> {
    let name = converter
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("converter.exe"));
    let dest = run_dir.join(name);
    std::fs::copy(converter, &dest)?;
    Ok(dest)
}

/// Makes the profile of one converter run and gives it access to `run_dir`, and to nothing else.
/// Keep the returned value until the converter has ended.
pub fn prepare_run_dir(run_dir: &Path) -> io::Result<RunProfile> {
    let profile = RunProfile::create(HelperKind::Converter)?;
    grant_folder(run_dir, &profile.sid)?;
    Ok(profile)
}

/// Starts `converter` (already staged in `run_dir`) in `profile`, with `stdin` / `stdout` as its only data channel.
///
/// # Security
/// See the file header. The process is created suspended, put in the job,
/// and only then resumed, so it never runs a single instruction outside it.
pub fn spawn(
    profile: &RunProfile,
    converter: &Path,
    flag: &str,
    stdin: &File,
    stdout: &File,
    run_dir: &Path,
    limits: Limits,
) -> io::Result<WinChild> {
    spawn_in(
        &profile.sid,
        converter,
        &[std::ffi::OsStr::new(flag)],
        stdin,
        stdout,
        run_dir,
        limits,
    )
}

/// Quotes one command-line argument for `CommandLineToArgvW`. A plain word (`[A-Za-z0-9._-]`) is kept as it is;
/// anything else is wrapped in quotes. An argument holding a quote, a NUL or ending in a backslash (which would
/// escape the closing quote) is refused, so an argument can never split into two (CWE-88).
fn quote_arg(a: &std::ffi::OsStr) -> io::Result<String> {
    let s = a.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "argument is not valid Unicode")
    })?;
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Ok(s.to_string());
    }
    if s.contains('"') || s.contains('\0') || s.ends_with('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "argument cannot be quoted safely",
        ));
    }
    Ok(format!("\"{s}\""))
}

/// [`spawn`] for any program: `exe` (already staged in `run_dir`) runs in the AppContainer `sid` inside a job,
/// with `args` and `stdin` / `stdout` as its only data channel.
fn spawn_in(
    sid: &Sid,
    converter: &Path,
    args: &[&std::ffi::OsStr],
    stdin: &File,
    stdout: &File,
    run_dir: &Path,
    limits: Limits,
) -> io::Result<WinChild> {
    // SECURITY: the command line is built before any handle is created; a bad argument fails closed (CWE-88).
    let mut line = format!("\"{}\"", converter.display());
    for a in args {
        line.push(' ');
        line.push_str(&quote_arg(a)?);
    }

    // stderr pipe: the write end is inherited, the read end stays here.
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    let (mut err_r, mut err_w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: out pointers valid.
    check(
        unsafe { CreatePipe(&mut err_r, &mut err_w, &sa, 0) },
        "CreatePipe",
    )?;
    // SAFETY: we own the read end from here on.
    let err_read = unsafe { File::from_raw_handle(err_r as _) };
    // SAFETY: we own the write end; closed after the spawn.
    let err_write = unsafe { File::from_raw_handle(err_w as _) };

    let h_in = stdin.as_raw_handle() as HANDLE;
    let h_out = stdout.as_raw_handle() as HANDLE;
    let h_err = err_write.as_raw_handle() as HANDLE;
    for h in [h_in, h_out, h_err] {
        make_inheritable(h)?;
    }
    let mut inherit = [h_in, h_out, h_err];

    // Attribute list: security capabilities (AppContainer), handle list, child policy.
    let mut size = 0usize;
    // SAFETY: size query call (fails with ERROR_INSUFFICIENT_BUFFER by design).
    unsafe { InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut size) };
    let mut attr_buf = vec![0u8; size];
    let attrs = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: buffer of the size the system asked for.
    check(
        unsafe { InitializeProcThreadAttributeList(attrs, 3, 0, &mut size) },
        "InitializeProcThreadAttributeList",
    )?;
    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut child_policy: u32 = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    // SAFETY: each value outlives the CreateProcessW call below.
    let set = unsafe {
        UpdateProcThreadAttribute(
            attrs,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &mut caps as *mut _ as *const c_void,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            null_mut(),
            null(),
        ) != 0
            && UpdateProcThreadAttribute(
                attrs,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                inherit.as_mut_ptr() as *const c_void,
                std::mem::size_of_val(&inherit),
                null_mut(),
                null(),
            ) != 0
            && UpdateProcThreadAttribute(
                attrs,
                0,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                &mut child_policy as *mut _ as *const c_void,
                std::mem::size_of::<u32>(),
                null_mut(),
                null(),
            ) != 0
    };
    if !set {
        let e = io::Error::last_os_error();
        // SAFETY: initialised above.
        unsafe { DeleteProcThreadAttributeList(attrs) };
        return Err(io::Error::new(
            e.kind(),
            format!("UpdateProcThreadAttribute: {e}"),
        ));
    }

    // SAFETY: zeroed POD struct, then filled.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = h_in;
    si.StartupInfo.hStdOutput = h_out;
    si.StartupInfo.hStdError = h_err;
    si.lpAttributeList = attrs;

    let app = wide(converter.as_os_str());
    // SECURITY: fixed command line: the quoted converter path and the protocol flag only.
    // A Windows path cannot contain '"', so the quoting cannot be broken (CWE-78, CWE-88).
    let mut cmdline: Vec<u16> = wide(std::ffi::OsStr::new(&line));
    let mut env = env_block(run_dir);
    let cwd = wide(run_dir.as_os_str());
    // SAFETY: zeroed POD out struct.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: all pointers are valid for the duration of the call.
    let created = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            1, // inherit only the handles in the HANDLE_LIST attribute
            // DETACHED_PROCESS, not CREATE_NO_WINDOW: a hidden console makes kernel32 start a
            // conhost.exe child, which the 1-process job and the child-process policy block, so
            // the converter died with STATUS_DLL_INIT_FAILED (0xC0000142) before main (owner's PC).
            // Without a console, stdio is only the three inherited handles.
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | DETACHED_PROCESS,
            env.as_mut_ptr() as *const c_void,
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    let spawn_err = io::Error::last_os_error();
    // SAFETY: initialised above; not used after this point.
    unsafe { DeleteProcThreadAttributeList(attrs) };
    drop(err_write); // the child holds its own copy
    if created == 0 {
        return Err(io::Error::new(
            spawn_err.kind(),
            format!("CreateProcessW: {spawn_err}"),
        ));
    }

    // SECURITY: into the job BEFORE the first instruction runs.
    let job = match make_job(limits) {
        Ok(j) => j,
        Err(e) => {
            // SAFETY: valid handles from CreateProcessW.
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            return Err(e);
        }
    };
    // SAFETY: valid handles.
    if unsafe { AssignProcessToJobObject(job, pi.hProcess) } == 0 {
        let e = io::Error::last_os_error();
        // SAFETY: valid handles; closing the job kills the suspended process.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(io::Error::new(
            e.kind(),
            format!("AssignProcessToJobObject: {e}"),
        ));
    }
    // SAFETY: valid thread handle; closed right after.
    unsafe {
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
    }
    Ok(WinChild {
        process: pi.hProcess,
        job,
        stderr: Some(err_read),
    })
}

/// NXDB-52b: runs one NXDB store write (`<helper> store op <store> --write`, `request` on stdin) in the Windows
/// store-writer jail and returns the exit code and stdout (at most `max_answer` bytes).
///
/// The jail mirrors the Linux store writer (Landlock + seccomp): an AppContainer with no capabilities (no network,
/// NIST SC-7) that may open only objects granted to it: the store folder (full access, inherited by every file in
/// it) and a fresh per-run folder holding the staged helper copy, the request and the answer. Everything else of
/// the user's (models, profile, documents, other stores) stays closed (NIST AC-6, CWE-732). The job allows one
/// process, caps memory and CPU time and is killed on timeout or close (CWE-400).
///
/// # Errors
/// Any API failure, an argument that cannot be quoted, a timeout (`TimedOut`) or an answer past `max_answer`
/// (`InvalidData`). No child runs unconfined: every failure happens before the process is resumed or kills it.
pub fn run_store_writer(
    helper: &Path,
    store: &Path,
    request: &[u8],
    max_answer: u64,
    timeout: std::time::Duration,
) -> io::Result<(i32, Vec<u8>)> {
    run_store_writer_inner(helper, store, request, max_answer, timeout, true)
}

/// [`run_store_writer`]; `grant_store: false` is for the test that proves an ungranted folder is closed.
fn run_store_writer_inner(
    helper: &Path,
    store: &Path,
    request: &[u8],
    max_answer: u64,
    timeout: std::time::Duration,
    grant_store: bool,
) -> io::Result<(i32, Vec<u8>)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static RUN: AtomicU64 = AtomicU64::new(0);
    // Dropped at the end of this function, after the helper has ended on every path.
    let mut profile = RunProfile::create(HelperKind::StoreWriter)?;
    // SECURITY: a fresh per-run folder under the user's temp folder; create_dir refuses an existing one, so a
    // planted folder or link is never reused (CWE-59, CWE-377).
    let run_dir = std::env::temp_dir().join(format!(
        "{}-{}-{}",
        HelperKind::StoreWriter.folder_prefix(),
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&run_dir)?;
    let result = (|| {
        grant_folder(&run_dir, &profile.sid)?;
        if grant_store {
            // SECURITY: the store folder is the only user folder the writer may change, and only during this run
            // (NIST AC-6).
            profile.grant_user_folder(store, GENERIC_ALL)?;
        }
        let exe = stage_converter(helper, &run_dir)?;
        let req_path = run_dir.join("request.json");
        std::fs::write(&req_path, request)?;
        let stdin = File::open(&req_path)?;
        let out_path = run_dir.join("answer.json");
        let stdout = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)?;
        let limits = Limits {
            memory_bytes: 4 << 30,
            cpu_seconds: timeout.as_secs().max(1),
        };
        let args = [
            std::ffi::OsStr::new("store"),
            std::ffi::OsStr::new("op"),
            store.as_os_str(),
            std::ffi::OsStr::new("--write"),
        ];
        let mut child = spawn_in(&profile.sid, &exe, &args, &stdin, &stdout, &run_dir, limits)?;
        drop((stdin, stdout));
        let start = std::time::Instant::now();
        let code = loop {
            if let Some(code) = child.try_wait()? {
                break code;
            }
            // SECURITY: answer size and wall time are capped; the job is killed past either (CWE-400).
            let size = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
            if size > max_answer {
                child.kill();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "answer too large",
                ));
            }
            if start.elapsed() > timeout {
                child.kill();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "store writer timed out",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        drop(child);
        let out = std::fs::read(&out_path)?;
        if out.len() as u64 > max_answer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "answer too large",
            ));
        }
        Ok((code, out))
    })();
    // SECURITY: the per-run folder (helper copy, request, answer) is removed on every path (CWE-459).
    let _ = std::fs::remove_dir_all(&run_dir);
    result
}

/// Returns `true` only when the current process runs inside a Windows AppContainer token (NTI-70).
/// Any Win32 query error returns `false` (fail closed, CWE-636).
pub fn is_in_app_container() -> bool {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; `token` is valid for the call and closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut is_ac: u32 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: output buffer matches `size_of::<u32>()` required by `TokenIsAppContainer`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&mut is_ac as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: `token` was successfully opened above and is closed once.
    unsafe {
        CloseHandle(token);
    }
    ok != 0 && ret_len == std::mem::size_of::<u32>() as u32 && is_ac != 0
}

/// A program running in the body-writer jail with piped stdin / stdout (the long-lived `nxdb mcp --body` helper of
/// `embodb_nxdb.rs`, or a one-shot `nxdb body init`). Dropping it kills the job and removes its per-run folder.
pub struct JailedPipeChild {
    child: Option<WinChild>,
    /// Write end of the child's stdin (taken by the caller).
    pub stdin: Option<File>,
    /// Read end of the child's stdout (taken by the caller).
    pub stdout: Option<File>,
    run_dir: PathBuf,
    /// The identity of this run. As a field it is dropped after [`Drop::drop`] below, so after the helper has ended.
    profile: RunProfile,
}

impl JailedPipeChild {
    /// The exit code once the child has exited.
    pub fn try_wait(&mut self) -> io::Result<Option<i32>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(Some(1)),
        }
    }

    /// Kills the job (every process in it).
    pub fn kill(&mut self) {
        if let Some(c) = self.child.as_mut() {
            c.kill();
        }
    }
}

impl Drop for JailedPipeChild {
    fn drop(&mut self) {
        // SECURITY: never leave a helper behind (CWE-404); the job closes with the child value (kill on close).
        self.kill();
        self.stdin.take();
        self.stdout.take();
        self.child.take();
        // SECURITY: the per-run folder (helper copy) is removed when the helper ends (CWE-459).
        let _ = std::fs::remove_dir_all(&self.run_dir);
    }
}

/// Gives the live body writers of this process that were started with `dir` as a read folder their READ right on it
/// again (the pack inbox: the helper reads received packs there and never writes). Call it after anything resets
/// `dir`'s access list. A writer that starts later gets the right when it starts.
///
/// SECURITY: only a helper that had this folder before gets it back, never the writer of another memory (NIST AC-6).
pub fn refresh_body_writer_read(dir: &Path) -> io::Result<()> {
    let names: Vec<String> = lock(&LIVE_READERS)
        .iter()
        .filter(|(d, _)| d == dir)
        .map(|(_, name)| name.clone())
        .collect();
    for name in names {
        change_acl(dir, &[(&sid_of(&name)?, Some(READ_MASK))])?;
    }
    Ok(())
}

/// The right on a folder that a helper may read and not change.
const READ_MASK: u32 = {
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
};

/// Shared AppContainer + Job Object + anonymous stdio pipe launcher used by both `spawn_body_writer`
/// (NXDB-58.13) and `spawn_docconv` (NTI-70).
///
/// # Security
/// Creates a profile for this run only ([`RunProfile`]) and a fresh per-run folder with `create_dir` (refusing an
/// existing path or symlink, CWE-59/CWE-377),
/// grants the AppContainer access only to `run_dir`, `rw_dirs` (full) and `read_dirs` (read+execute), attaches
/// a zero-capability AppContainer SID (no network, NIST SC-7) and a Job Object with active-process, memory, CPU
/// and kill-on-close limits (NIST AC-6, SC-39, CWE-400), and discards stderr (CWE-209).
fn spawn_jailed_stdio(
    kind: HelperKind,
    helper: &Path,
    rw_dirs: &[&Path],
    read_dirs: &[&Path],
    args: &[&std::ffi::OsStr],
    memory_bytes: u64,
    cpu_seconds: u64,
) -> io::Result<JailedPipeChild> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static RUN: AtomicU64 = AtomicU64::new(0);
    let profile = RunProfile::create(kind)?;
    let run_dir = std::env::temp_dir().join(format!(
        "{}-{}-{}",
        kind.folder_prefix(),
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&run_dir)?;
    // From here on the value's Drop removes `run_dir` on every path.
    let mut out = JailedPipeChild {
        child: None,
        stdin: None,
        stdout: None,
        run_dir: run_dir.clone(),
        profile,
    };
    grant_folder(&run_dir, &out.profile.sid)?;
    for d in rw_dirs {
        out.profile.grant_user_folder(d, GENERIC_ALL)?;
    }
    for d in read_dirs {
        out.profile.grant_user_folder(d, READ_MASK)?;
        lock(&LIVE_READERS).push((d.to_path_buf(), out.profile.name.clone()));
    }
    let exe = stage_converter(helper, &run_dir)?;
    // Two anonymous pipes; neither end is inheritable until spawn_in marks the child's ends (handle list, CWE-403).
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    let pipe = || -> io::Result<(File, File)> {
        let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
        // SAFETY: out pointers valid.
        check(unsafe { CreatePipe(&mut r, &mut w, &sa, 0) }, "CreatePipe")?;
        // SAFETY: both handles were just created and are owned by the Files from here on.
        Ok(unsafe { (File::from_raw_handle(r as _), File::from_raw_handle(w as _)) })
    };
    let (in_read, in_write) = pipe()?;
    let (out_read, out_write) = pipe()?;
    let limits = Limits {
        memory_bytes,
        cpu_seconds,
    };
    let mut child = spawn_in(
        &out.profile.sid,
        &exe,
        args,
        &in_read,
        &out_write,
        &run_dir,
        limits,
    )?;
    // The child holds its own copies of its ends.
    drop((in_read, out_write));
    if let Some(mut err) = child.take_stderr() {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut err, &mut std::io::sink());
        });
    }
    out.child = Some(child);
    out.stdin = Some(in_write);
    out.stdout = Some(out_read);
    Ok(out)
}

/// NTI-70 (Windows): starts `nexus-docconv args...` in the dedicated zero-capability AppContainer with stdin and
/// stdout pipes only and no access to any user folder.
pub fn spawn_docconv(
    helper: &Path,
    args: &[&std::ffi::OsStr],
    memory_bytes: u64,
    cpu_seconds: u64,
) -> io::Result<JailedPipeChild> {
    spawn_jailed_stdio(
        HelperKind::DocParser,
        helper,
        &[],
        &[],
        args,
        memory_bytes,
        cpu_seconds,
    )
}

/// NXDB-58.13 (Windows): starts `helper args...` in the body-writer jail with stdin / stdout as anonymous pipes.
///
/// The jail mirrors the Linux store-writer jail used for the body (Landlock + seccomp): an AppContainer with no
/// capabilities (no network, NIST SC-7) that may open only what is granted to it: `body` (full access, inherited by
/// every file in it), each of `read_dirs` (read only) and a fresh per-run folder holding the staged helper copy.
/// The job allows one process, caps memory at `memory_bytes`, caps CPU time at `cpu_seconds` (0: none, the caller
/// times out and kills each call) and kills the child when the value is dropped (NIST AC-6, SC-39, CWE-400).
/// stderr is drained and discarded (CWE-209: helper messages are never relayed; a full pipe would stall the child).
///
/// # Errors
/// Any API failure or an argument that cannot be quoted; no child runs unconfined (fail closed, CWE-636).
pub fn spawn_body_writer(
    helper: &Path,
    body: &Path,
    read_dirs: &[&Path],
    args: &[&std::ffi::OsStr],
    memory_bytes: u64,
    cpu_seconds: u64,
) -> io::Result<JailedPipeChild> {
    spawn_jailed_stdio(
        HelperKind::BodyWriter,
        helper,
        &[body],
        read_dirs,
        args,
        memory_bytes,
        cpu_seconds,
    )
}

#[cfg(test)]
mod store_writer_tests {
    use super::*;

    #[test]
    fn arguments_are_quoted_or_refused() {
        let q = |s: &str| quote_arg(std::ffi::OsStr::new(s));
        assert_eq!(q("--write").unwrap(), "--write");
        assert_eq!(q("C:\\data\\my store").unwrap(), "\"C:\\data\\my store\"");
        assert!(q("a\"b").is_err(), "a quote would end the argument");
        assert!(
            q("C:\\store\\").is_err(),
            "a trailing backslash would escape the quote"
        );
        assert!(q("").unwrap() == "\"\"");
    }

    /// NXDB-52b on the PC: with `NXDB_BIN` set to an absolute `nxdb.exe`, a teach runs in the jail and changes the
    /// store; the same write against a folder that was NOT granted fails (the container cannot open it).
    #[test]
    fn store_writer_jail_with_the_real_helper() {
        let Some(bin) = std::env::var_os("NXDB_BIN")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.is_file())
        else {
            eprintln!("skipped: NXDB_BIN not set");
            return;
        };
        let d = std::env::temp_dir().join(format!("nxdb52b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let corpus = d.join("c.jsonl");
        std::fs::write(
            &corpus,
            "{\"id\":0,\"topic\":\"A/B\",\"shard\":\"A/B/s0\",\"text\":\"the lunar crater has a basalt rim\"}\n\
             {\"id\":1,\"topic\":\"A/C\",\"shard\":\"A/C/s0\",\"text\":\"rivers carry silt to the delta\"}\n",
        )
        .unwrap();
        for name in ["granted", "closed"] {
            let st = std::process::Command::new(&bin)
                .args(["store", "build"])
                .arg(&corpus)
                .arg(d.join(name))
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(st.success());
        }
        let req = br#"{"op":"teach","topic":"A/B","text":"a new note about craters"}"#;
        let t = std::time::Duration::from_secs(60);
        let (code, out) = run_store_writer(&bin, &d.join("granted"), req, 1 << 20, t).unwrap();
        let text = String::from_utf8_lossy(&out);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("\"id\""), "{text}");
        // Two runs share nothing: the right of the first run on its store is gone when it has ended, so a second run
        // that is given no store cannot open the first one's either.
        let again = run_store_writer_inner(&bin, &d.join("granted"), req, 1 << 20, t, false);
        assert!(
            !matches!(&again, Ok((0, _))),
            "the right of an earlier run must be gone: {again:?}"
        );
        let closed = run_store_writer_inner(&bin, &d.join("closed"), req, 1 << 20, t, false);
        assert!(
            !matches!(&closed, Ok((0, _))),
            "an ungranted store must not be writable: {closed:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Without any helper program: two runs get two identities, a right ends with its run, and nothing is left in the
    /// user's list of profiles.
    #[test]
    fn a_right_ends_with_its_run() {
        let d = std::env::temp_dir().join(format!("nexus-run-profile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("before.txt"), "x").unwrap();
        // `icacls` is Windows' own tool; it prints one entry per line and an unknown SID as `S-1-15-2-...`.
        let entries = |path: &Path| -> usize {
            let out = std::process::Command::new("icacls")
                .arg(path)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            text.matches("S-1-15-2-").count() + text.matches("nexus.").count()
        };
        let before = (entries(&d), entries(&d.join("before.txt")));
        let mut a = RunProfile::create(HelperKind::StoreWriter).unwrap();
        let mut b = RunProfile::create(HelperKind::StoreWriter).unwrap();
        assert_ne!(a.name, b.name);
        a.grant_user_folder(&d, GENERIC_ALL).unwrap();
        b.grant_user_folder(&d, READ_MASK).unwrap();
        assert!(entries(&d) > before.0);
        assert!(entries(&d.join("before.txt")) > before.1);
        let names = [a.name.clone(), b.name.clone()];
        drop(a);
        assert!(entries(&d) > before.0, "the second run keeps its right");
        drop(b);
        assert_eq!((entries(&d), entries(&d.join("before.txt"))), before);
        let packages = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("Packages");
        for name in names {
            assert!(!packages.join(name).exists());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Embodied-memory writer (NXDB-58.13) on the PC: with `NXDB_BIN` set to an absolute `nxdb.exe`, `nxdb body
    /// init` in the body-writer jail creates a body in the granted folder, and cannot create one in a folder that
    /// was not granted (the container cannot open it).
    #[test]
    fn body_writer_jail_with_the_real_helper() {
        let Some(bin) = std::env::var_os("NXDB_BIN")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.is_file())
        else {
            eprintln!("skipped: NXDB_BIN not set");
            return;
        };
        let d = std::env::temp_dir().join(format!("nxdb-body-jail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (granted, closed) = (d.join("granted"), d.join("closed"));
        std::fs::create_dir_all(&granted).unwrap();
        std::fs::create_dir_all(&closed).unwrap();
        let run = |target: &Path| -> i32 {
            let args = [
                std::ffi::OsStr::new("body"),
                std::ffi::OsStr::new("init"),
                target.as_os_str(),
            ];
            let mut c = spawn_body_writer(&bin, &granted, &[], &args, 4 << 30, 20).unwrap();
            c.stdin.take();
            let start = std::time::Instant::now();
            loop {
                if let Some(code) = c.try_wait().unwrap() {
                    return code;
                }
                assert!(start.elapsed().as_secs() < 30, "body init timed out");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        assert_eq!(
            run(&granted),
            0,
            "a body in the granted folder must be created"
        );
        assert!(granted.join("body.nxdbp").is_file());
        assert_ne!(run(&closed), 0, "an ungranted folder must stay closed");
        assert!(!closed.join("body.nxdbp").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
