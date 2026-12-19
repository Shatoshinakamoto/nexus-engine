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

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GENERIC_ALL,
    HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    FreeSid, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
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
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` (winbase.h); not exported by windows-sys 0.61.
const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x01;

/// The AppContainer profile name (per user; created once, reused).
pub const APP_CONTAINER_NAME: &str = "nexus.s2.converter";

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

/// Creates (or reuses) the capability-free AppContainer profile and returns its SID.
fn app_container_sid() -> io::Result<Sid> {
    let name = wide(std::ffi::OsStr::new(APP_CONTAINER_NAME));
    let display = wide(std::ffi::OsStr::new("NEXUS sandboxed converter"));
    let mut sid: PSID = null_mut();
    // SECURITY: zero capabilities -> no network, no library or device access.
    // SAFETY: valid NUL-terminated strings; out pointer valid.
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            display.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };
    if hr >= 0 {
        return Ok(Sid(sid));
    }
    // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS): the profile is there; derive its SID.
    let exists = (0x8007_0000u32 | ERROR_ALREADY_EXISTS) as i32;
    if hr != exists {
        return Err(io::Error::other(format!(
            "CreateAppContainerProfile failed (0x{:08x})",
            hr as u32
        )));
    }
    // SAFETY: as above.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if hr < 0 {
        return Err(io::Error::other(format!(
            "DeriveAppContainerSidFromAppContainerName failed (0x{:08x})",
            hr as u32
        )));
    }
    Ok(Sid(sid))
}

/// Grants the AppContainer full access to `dir` and everything created in it
/// (inheritable ACE). Only the per-run scratch folder is ever passed here.
fn grant_folder(dir: &Path, sid: &Sid) -> io::Result<()> {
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
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.0 as *mut u16,
        },
    };
    let mut new: *mut ACL = null_mut();
    // SAFETY: one valid entry; `old` belongs to `sd`; `new` is freed with LocalFree.
    let rc = unsafe { SetEntriesInAclW(1, &ea, old, &mut new) };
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
        | JOB_OBJECT_LIMIT_PROCESS_TIME
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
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

/// Prepares `run_dir` for one run: the AppContainer gets access to it only.
pub fn prepare_run_dir(run_dir: &Path) -> io::Result<()> {
    let sid = app_container_sid()?;
    grant_folder(run_dir, &sid)
}

/// Starts `converter` (already staged in `run_dir`) under the profile, with
/// `stdin` / `stdout` as its only data channel.
///
/// # Security
/// See the file header. The process is created suspended, put in the job,
/// and only then resumed, so it never runs a single instruction outside it.
pub fn spawn(
    converter: &Path,
    flag: &str,
    stdin: &File,
    stdout: &File,
    run_dir: &Path,
    limits: Limits,
) -> io::Result<WinChild> {
    let sid = app_container_sid()?;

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
    let mut cmdline: Vec<u16> = wide(std::ffi::OsStr::new(&format!(
        "\"{}\" {flag}",
        converter.display()
    )));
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
