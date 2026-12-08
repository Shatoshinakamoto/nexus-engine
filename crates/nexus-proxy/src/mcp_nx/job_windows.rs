// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/job_windows.rs
// Purpose: Windows half of CAP-314 (process-tree kill on runaway tool children).
//          Windows has no process groups, so every MCP-NX tool child is started
//          suspended, placed in its own anonymous Job Object with
//          JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, and only then resumed. Every process
//          the tool starts afterwards is born inside the job (nested jobs are
//          inherited), so `TerminateJobObject` on timeout ends the whole tree,
//          including grandchildren that were re-parented when their parent died.
//          Dropping the handle (even on a panic) also kills the tree.
// Inputs:  a `std::process::Child` that was spawned with CREATE_SUSPENDED.
// Outputs: `ToolJob` handle; `terminate()`; Drop closes (and so kills) the job.
// Security controls:
//   - CWE-400 / NIST SC-5: no orphaned grandchildren survive a timeout.
//   - CWE-362: the child is suspended until it is inside the job, so it cannot
//     start a grandchild outside the job in the gap between spawn and assignment.
//   - Fail closed: if the job cannot be created or assigned, the suspended child
//     is terminated and the spawn is reported as failed.
// Dependencies: std and windows-sys 0.61.2 (already in Cargo.lock through tokio,
//   mio, nexus-runtime and nexus-ollama; no new crate). This file uses only std and
//   windows-sys so it can be compile-checked on its own for the Windows target.
// =============================================================================

#![allow(unsafe_code)]

use std::os::windows::io::AsRawHandle;
use std::process::Child;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenThread, ResumeThread, TerminateProcess, THREAD_SUSPEND_RESUME,
};

/// `CREATE_SUSPENDED` creation flag (winbase.h), passed to `CommandExt::creation_flags`.
pub const CREATE_SUSPENDED_FLAG: u32 = 0x0000_0004;

/// An anonymous Job Object that owns one tool's process tree.
pub struct ToolJob {
    job: HANDLE,
}

// SAFETY: a job HANDLE is a kernel object reference; Win32 job functions are thread-safe.
unsafe impl Send for ToolJob {}

impl ToolJob {
    /// Puts a child that was started with `CREATE_SUSPENDED` into a new kill-on-close
    /// job and then resumes its threads.
    ///
    /// # Errors
    /// Returns an error string when the job cannot be created or assigned; the
    /// suspended child is terminated before returning (fail closed).
    pub fn adopt_suspended(child: &Child) -> Result<Self, &'static str> {
        let process = child.as_raw_handle() as HANDLE;
        // SAFETY: anonymous job with default security; no pointers outlive the call.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            kill_process(process);
            return Err("CreateJobObjectW failed");
        }
        let me = Self { job };
        // SAFETY: zeroed plain-old-data struct, then one flag set.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        // SECURITY: closing the last job handle kills every process in the job (CWE-400).
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: valid job handle and a correctly sized struct.
        let ok = unsafe {
            SetInformationJobObject(
                me.job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            kill_process(process);
            return Err("SetInformationJobObject failed");
        }
        // SAFETY: both handles are valid; the child is still suspended (CWE-362).
        if unsafe { AssignProcessToJobObject(me.job, process) } == 0 {
            kill_process(process);
            return Err("AssignProcessToJobObject failed");
        }
        if !resume_threads(child.id()) {
            // Dropping `me` kills the job (and the child in it).
            return Err("could not resume the tool process");
        }
        Ok(me)
    }

    /// Ends every process in the job (the tool and all of its descendants).
    pub fn terminate(&self) {
        // SAFETY: valid job handle; exit code 1 marks a forced stop.
        unsafe {
            TerminateJobObject(self.job, 1);
        }
    }
}

impl Drop for ToolJob {
    fn drop(&mut self) {
        // SAFETY: we own this handle; closing it fires KILL_ON_JOB_CLOSE.
        unsafe {
            CloseHandle(self.job);
        }
    }
}

fn kill_process(process: HANDLE) {
    // SAFETY: valid process handle borrowed from std::process::Child.
    unsafe {
        TerminateProcess(process, 1);
    }
}

/// Resumes every thread of `pid` (std gives no main-thread handle, so the threads
/// are found with a Toolhelp snapshot). Returns false when no thread was resumed.
fn resume_threads(pid: u32) -> bool {
    // SAFETY: snapshot of all threads; the handle is closed below.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return false;
    }
    // SAFETY: zeroed POD; dwSize is set as the API requires.
    let mut te: THREADENTRY32 = unsafe { std::mem::zeroed() };
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut resumed = 0usize;
    // SAFETY: valid snapshot handle and a correctly sized entry.
    let mut more = unsafe { Thread32First(snap, &mut te) } != 0;
    while more {
        if te.th32OwnerProcessID == pid {
            // SAFETY: OpenThread returns null on failure, which we skip.
            let th = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID) };
            if !th.is_null() {
                // SAFETY: valid thread handle opened with THREAD_SUSPEND_RESUME.
                if unsafe { ResumeThread(th) } != u32::MAX {
                    resumed += 1;
                }
                // SAFETY: closing the handle we opened.
                unsafe { CloseHandle(th) };
            }
        }
        // SAFETY: as above.
        more = unsafe { Thread32Next(snap, &mut te) } != 0;
    }
    // SAFETY: closing the snapshot we created.
    unsafe { CloseHandle(snap) };
    resumed > 0
}
