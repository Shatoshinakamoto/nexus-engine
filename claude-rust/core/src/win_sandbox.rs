//! File: claude-rust/core/src/win_sandbox.rs
//!
//! Purpose: Windows isolation for local connectors (plan DEV-36c), used by crate::mcp_stdio.
//! - `job`: the per-connector Job Object (kill on close, process and memory caps). Always used on Windows.
//! - `spawn` (opt-in, `NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1`): starts the program with a restricted, LOW-integrity
//!   token. Windows' mandatory integrity control then refuses every write to files and registry keys labelled
//!   medium (all of the person's files by default); only the connector's own folder, which this module labels low,
//!   stays writable. The process starts suspended and joins its Job Object before its first instruction runs.
//! - `plan`: the platform-neutral parts (argument quoting, environment block, program lookup), compiled on every
//!   platform so they are unit tested in the cloud.
//!
//! Inputs: an argv and environment the person approved (crate::mcp_stdio::spawn_argv/spawn_env), the connector's
//! own folder. Outputs: a suspended-then-resumed child with three pipe handles.
//!
//! Security controls:
//! - Low integrity + restricted token (DISABLE_MAX_PRIVILEGE drops admin rights): no write-up into the person's
//!   files (CWE-732, NIST AC-6, AC-3). It does NOT stop reads, and it does NOT stop network use; the dialogs say so.
//! - Only the three pipe handles are inherited (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, CWE-403).
//! - Arguments are quoted by the MSVC rules so no argument can split into two (CWE-88). Batch files (.cmd/.bat)
//!   are never started, because cmd.exe re-parses their arguments (the "BatBadBut" class, CVE-2024-24576);
//!   `npx.cmd`/`npm.cmd` are replaced by `node.exe` and npm's own script next to them.
//! - CREATE_SUSPENDED until the job holds the process: nothing can escape the job's kill-on-close (CWE-404).
//!
//! Dependencies: windows-sys (workspace pin =0.61.2, already used by this crate).

/// Windows Job Object caps for one local connector (CWE-400).
pub const JOB_MAX_PROCESSES: u32 = 64;
pub const JOB_MAX_MEMORY: usize = 4 << 30;

/// The environment switch for low-integrity starts (opt-in until checked on a real Windows PC, DEV-11).
pub const LOW_INTEGRITY_ENV: &str = "NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY";

/// Platform-neutral planning of a Windows start: quoting, environment block and program lookup.
pub mod plan {
    /// Longest command line CreateProcess accepts, in UTF-16 units including the terminator.
    pub const MAX_COMMAND_LINE: usize = 32_767;

    /// Quotes one argument so `CommandLineToArgvW` and the MSVC runtime read it back unchanged.
    /// Backslashes are literal unless they precede a quote; then they are doubled, and the quote is escaped.
    pub fn quote_arg(a: &str) -> String {
        if !a.is_empty() && !a.contains([' ', '\t', '\n', '\u{b}', '"']) {
            return a.to_string();
        }
        let mut out = String::with_capacity(a.len() + 2);
        out.push('"');
        let mut slashes = 0usize;
        for c in a.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    // SECURITY: 2n+1 backslashes then the quote: the quote stays inside this argument (CWE-88).
                    out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                    out.push('"');
                    slashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', slashes));
                    out.push(c);
                    slashes = 0;
                }
            }
        }
        // Backslashes before the closing quote are doubled so they do not escape it.
        out.extend(std::iter::repeat_n('\\', slashes * 2));
        out.push('"');
        out
    }

    /// The whole command line. Refuses NUL characters and lines longer than CreateProcess takes.
    pub fn command_line(args: &[String]) -> Result<String, String> {
        if args.is_empty() || args.iter().any(|a| a.contains('\0')) {
            return Err("The command line is not valid.".into());
        }
        let line = args
            .iter()
            .map(|a| quote_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        if line.encode_utf16().count() >= MAX_COMMAND_LINE {
            return Err("The command line is too long for Windows.".into());
        }
        Ok(line)
    }

    /// A CREATE_UNICODE_ENVIRONMENT block: `NAME=value\0` entries sorted by name (case-insensitive, as Windows
    /// expects), the last value winning for a repeated name, ended by an extra `\0`.
    /// Refuses names that are empty or hold `=` or NUL, and values holding NUL (CWE-20).
    pub fn env_block(env: &[(String, String)]) -> Result<Vec<u16>, String> {
        let mut map: std::collections::BTreeMap<String, (String, String)> =
            std::collections::BTreeMap::new();
        for (k, v) in env {
            if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
                return Err("An environment variable is not valid.".into());
            }
            map.insert(k.to_uppercase(), (k.clone(), v.clone()));
        }
        let mut out: Vec<u16> = Vec::new();
        for (k, v) in map.values() {
            out.extend(format!("{k}={v}").encode_utf16());
            out.push(0);
        }
        if out.is_empty() {
            out.push(0);
        }
        out.push(0);
        Ok(out)
    }

    /// What CreateProcess runs: an `.exe`/`.com` path and the full argv (argv[0] = that path).
    #[derive(Debug, PartialEq, Eq)]
    pub struct Program {
        pub exe: String,
        pub args: Vec<String>,
    }

    fn join(dir: &str, name: &str) -> String {
        if dir.ends_with(['\\', '/']) {
            format!("{dir}{name}")
        } else {
            format!("{dir}\\{name}")
        }
    }

    fn dir_of(path: &str) -> &str {
        path.rfind(['\\', '/']).map(|i| &path[..i]).unwrap_or("")
    }

    fn lower_ext(path: &str) -> String {
        let name = &path[path.rfind(['\\', '/']).map(|i| i + 1).unwrap_or(0)..];
        name.rfind('.')
            .map(|i| name[i..].to_ascii_lowercase())
            .unwrap_or_default()
    }

    /// Finds the program: a path is used as given; a bare name is looked up in `path_var` (`;`-separated, absolute
    /// entries only, CWE-427) with `.exe`, `.com`, `.cmd`, `.bat`. A batch file is refused, except npm's `npx.cmd`
    /// and `npm.cmd`, which become `node.exe <npm>\bin\<npx|npm>-cli.js` from the same folder.
    /// @param exists tells whether a file exists (injected for tests).
    pub fn resolve(
        argv: &[String],
        path_var: &str,
        exists: &dyn Fn(&str) -> bool,
    ) -> Result<Program, String> {
        let first = argv.first().ok_or("No program was given.")?;
        let found = if first.contains(['\\', '/']) {
            exists(first).then(|| first.clone())
        } else {
            let has_ext = !lower_ext(first).is_empty();
            let mut hit = None;
            'dirs: for dir in path_var
                .split(';')
                .map(str::trim)
                .filter(|d| is_absolute(d))
            {
                if has_ext && exists(&join(dir, first)) {
                    hit = Some(join(dir, first));
                    break;
                }
                for ext in [".exe", ".com", ".cmd", ".bat"] {
                    let p = join(dir, &format!("{first}{ext}"));
                    if exists(&p) {
                        hit = Some(p);
                        break 'dirs;
                    }
                }
            }
            hit
        };
        let path = found.ok_or("The program could not be found. Check that it is installed.")?;
        match lower_ext(&path).as_str() {
            ".exe" | ".com" => Ok(Program {
                exe: path.clone(),
                args: std::iter::once(path)
                    .chain(argv[1..].iter().cloned())
                    .collect(),
            }),
            ".cmd" | ".bat" => {
                let name = path[path.rfind(['\\', '/']).map(|i| i + 1).unwrap_or(0)..]
                    .to_ascii_lowercase();
                let tool = name
                    .strip_suffix(".cmd")
                    .filter(|t| *t == "npx" || *t == "npm");
                let dir = dir_of(&path);
                let node = join(dir, "node.exe");
                match tool {
                    Some(t) => {
                        let script = join(dir, &format!("node_modules\\npm\\bin\\{t}-cli.js"));
                        if exists(&node) && exists(&script) {
                            Ok(Program { exe: node.clone(), args: [node, script].into_iter().chain(argv[1..].iter().cloned()).collect() })
                        } else {
                            Err("npx was found, but not node.exe and npm next to it. Reinstall Node.js, or turn off low-integrity isolation.".into())
                        }
                    }
                    // SECURITY: cmd.exe re-parses batch arguments; such programs are not started here (CWE-78, CWE-88).
                    None => Err("This program is a batch file, which low-integrity isolation does not start. Point the connector at the .exe instead.".into()),
                }
            }
            _ => Err("Only .exe programs can be started with low-integrity isolation.".into()),
        }
    }

    /// `C:\…` or `\\server\…` (relative PATH entries are skipped, CWE-427).
    pub fn is_absolute(p: &str) -> bool {
        let b = p.as_bytes();
        (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
            || p.starts_with("\\\\")
    }
}

/// The per-connector Job Object.
#[cfg(windows)]
pub mod job {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    /// Owns the job handle; dropping it closes the handle and KILL_ON_JOB_CLOSE ends every process in it.
    pub struct Job(usize);

    impl Job {
        /// A new job with the caps (kill on close, JOB_MAX_PROCESSES, JOB_MAX_MEMORY, die on unhandled exception).
        pub fn create() -> Option<Job> {
            // SAFETY: plain Win32 calls; the limit structure is zeroed, filled and passed with its size; the handle
            // is owned by the returned Job and closed by Drop on every path.
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    return None;
                }
                let job = Job(h as usize);
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
                info.BasicLimitInformation.ActiveProcessLimit = super::JOB_MAX_PROCESSES;
                info.JobMemoryLimit = super::JOB_MAX_MEMORY;
                if SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ) == 0
                {
                    return None;
                }
                Some(job)
            }
        }

        /// Puts a process (by handle, e.g. one started suspended) in the job.
        pub fn assign(&self, process: HANDLE) -> bool {
            // SAFETY: both handles are valid and owned by the caller and this Job.
            unsafe { AssignProcessToJobObject(self.0 as HANDLE, process) != 0 }
        }

        /// Creates a capped job and puts process `pid` (just started by this app) in it.
        pub fn for_pid(pid: u32) -> Option<Job> {
            let job = Job::create()?;
            // SAFETY: OpenProcess result is checked and closed on every path.
            unsafe {
                let p = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
                if p.is_null() {
                    return None;
                }
                let ok = job.assign(p);
                CloseHandle(p);
                ok.then_some(job)
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle was created by CreateJobObjectW and is closed exactly once.
            unsafe {
                CloseHandle(self.0 as HANDLE);
            }
        }
    }
}

/// Low-integrity starts (opt-in).
#[cfg(windows)]
pub mod spawn {
    use super::job::Job;
    use super::plan::Program;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, SetHandleInformation, ERROR_INSUFFICIENT_BUFFER, HANDLE,
        HANDLE_FLAG_INHERIT, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        AddMandatoryAce, CreateRestrictedToken, CreateWellKnownSid, GetLengthSid, InitializeAcl,
        SetTokenInformation, TokenIntegrityLevel, WinLowLabelSid, ACL, ACL_REVISION,
        CONTAINER_INHERIT_ACE, DISABLE_MAX_PRIVILEGE, LABEL_SECURITY_INFORMATION,
        OBJECT_INHERIT_ACE, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::SystemServices::{
        SE_GROUP_INTEGRITY, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess,
        InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES,
        STARTUPINFOEXW,
    };

    /// SECURITY_MAX_SID_SIZE.
    const MAX_SID: usize = 68;

    /// A started program: its process handle and id. Dropping it does not end it (the job does).
    pub struct RawChild {
        process: OwnedHandle,
        pub pid: u32,
    }

    impl RawChild {
        /// True while the process has not ended.
        pub fn alive(&self) -> bool {
            // SAFETY: the handle is owned and valid; a zero timeout only polls.
            unsafe {
                WaitForSingleObject(self.process.as_raw_handle() as HANDLE, 0) == WAIT_TIMEOUT
            }
        }
        /// Ends the process (its tree ends when the job closes).
        pub fn kill(&self) {
            // SAFETY: the handle is owned and valid; failure (already ended) is harmless.
            unsafe {
                TerminateProcess(self.process.as_raw_handle() as HANDLE, 1);
            }
        }
    }

    /// The child, the parent's ends of its three pipes, and its job.
    pub struct Spawned {
        pub child: RawChild,
        pub stdin: std::fs::File,
        pub stdout: std::fs::File,
        pub stderr: std::fs::File,
        pub job: Job,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn low_sid() -> Result<[u8; MAX_SID], String> {
        let mut sid = [0u8; MAX_SID];
        let mut size = MAX_SID as u32;
        // SAFETY: the buffer is SECURITY_MAX_SID_SIZE bytes and its size is passed.
        let ok = unsafe {
            CreateWellKnownSid(
                WinLowLabelSid,
                std::ptr::null_mut(),
                sid.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if ok == 0 {
            return Err("Windows could not make the low-integrity label.".into());
        }
        Ok(sid)
    }

    /// Labels the connector's own folder low integrity (inherited by what is created inside), so the low-integrity
    /// program can write there and nowhere else. Only this app's per-connector folder is ever labelled.
    pub fn label_low(dir: &Path) -> Result<(), String> {
        let mut sid = low_sid()?;
        let mut acl = [0u64; 32]; // 256 bytes, 8-byte aligned: room for one mandatory ACE
                                  // SAFETY: the ACL buffer is large enough for one ACE with a well-known SID; sizes are passed; the path is
                                  // NUL-terminated UTF-16 that lives across the call.
        unsafe {
            let p: *mut ACL = acl.as_mut_ptr().cast();
            if InitializeAcl(p, std::mem::size_of_val(&acl) as u32, ACL_REVISION) == 0
                || AddMandatoryAce(
                    p,
                    ACL_REVISION,
                    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                    SYSTEM_MANDATORY_LABEL_NO_WRITE_UP as u32,
                    sid.as_mut_ptr().cast(),
                ) == 0
            {
                return Err("Windows could not prepare the folder label.".into());
            }
            let path = wide(&dir.to_string_lossy());
            let rc = SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                p,
            );
            if rc != 0 {
                // SECURITY: fail closed (the program never starts unlabelled); the Win32 code (5 = access denied)
                // tells the person why without exposing the path (CWE-209). Labelling needs WRITE_OWNER on the
                // folder, which a drive whose ACL grants users only Modify does not give.
                return Err(format!(
                    "Windows could not label the connector's folder (error {rc}). Low-integrity mode needs a data \
                     folder you fully own, such as one under your user profile; error 5 means the drive's \
                     permissions do not allow changing the folder's integrity label."
                ));
            }
        }
        Ok(())
    }

    /// A primary token like the app's, minus admin rights, at low integrity.
    fn low_token() -> Result<OwnedHandle, String> {
        let fail = |m: &str| Err::<OwnedHandle, String>(m.into());
        // SAFETY: every handle is wrapped in OwnedHandle right after it is created and closed on every path; the
        // label structure points at a SID buffer that lives across SetTokenInformation.
        unsafe {
            let mut own: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                &mut own,
            ) == 0
            {
                return fail("Windows did not give the app its own token.");
            }
            let own = OwnedHandle::from_raw_handle(own);
            let mut restricted: HANDLE = std::ptr::null_mut();
            // SECURITY: DISABLE_MAX_PRIVILEGE removes every privilege except SeChangeNotify (NIST AC-6).
            if CreateRestrictedToken(
                own.as_raw_handle() as HANDLE,
                DISABLE_MAX_PRIVILEGE,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut restricted,
            ) == 0
            {
                return fail("Windows could not make a restricted token.");
            }
            let restricted = OwnedHandle::from_raw_handle(restricted);
            let mut sid = low_sid()?;
            let label = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: sid.as_mut_ptr().cast(),
                    Attributes: SE_GROUP_INTEGRITY as u32,
                },
            };
            let size = std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32
                + GetLengthSid(sid.as_mut_ptr().cast());
            // SECURITY: low integrity: no write-up into medium-labelled files and keys (CWE-732).
            if SetTokenInformation(
                restricted.as_raw_handle() as HANDLE,
                TokenIntegrityLevel,
                (&label as *const TOKEN_MANDATORY_LABEL).cast(),
                size,
            ) == 0
            {
                return fail("Windows could not lower the token's integrity.");
            }
            Ok(restricted)
        }
    }

    /// One pipe: (parent end, child end). The child end is made inheritable; the parent end is not.
    fn pipe(child_reads: bool) -> Result<(std::fs::File, OwnedHandle), String> {
        let (r, w) = std::io::pipe().map_err(|_| "Windows could not make a pipe.".to_string())?;
        let (parent, child): (OwnedHandle, OwnedHandle) = if child_reads {
            (w.into(), r.into())
        } else {
            (r.into(), w.into())
        };
        // SAFETY: the handle is owned and valid.
        if unsafe {
            SetHandleInformation(
                child.as_raw_handle() as HANDLE,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        } == 0
        {
            return Err("Windows could not prepare a pipe.".into());
        }
        Ok((std::fs::File::from(parent), child))
    }

    /// Starts `prog` at low integrity in `workdir` with exactly `env`, suspended; puts it in a new job; resumes it.
    pub fn start(
        prog: &Program,
        env: &[(String, String)],
        workdir: &Path,
    ) -> Result<Spawned, String> {
        let line = super::plan::command_line(&prog.args)?;
        let block = super::plan::env_block(env)?;
        label_low(workdir)?;
        let token = low_token()?;
        let job = Job::create().ok_or("Windows could not make the connector's job.")?;
        let (stdin, child_in) = pipe(true)?;
        let (stdout, child_out) = pipe(false)?;
        let (stderr, child_err) = pipe(false)?;
        let handles: [HANDLE; 3] = [
            child_in.as_raw_handle() as HANDLE,
            child_out.as_raw_handle() as HANDLE,
            child_err.as_raw_handle() as HANDLE,
        ];
        let exe = wide(&prog.exe);
        let mut cmd = wide(&line);
        let cwd = wide(&workdir.to_string_lossy());
        // SAFETY: the attribute list buffer is sized by the first InitializeProcThreadAttributeList call and
        // 8-byte aligned; `handles` outlives CreateProcessAsUserW; the list is deleted on every path; the process
        // and thread handles from PROCESS_INFORMATION are wrapped or closed on every path.
        unsafe {
            let mut size = 0usize;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return Err("Windows could not prepare the start.".into());
            }
            let mut buf = vec![0u64; size.div_ceil(8)];
            let list: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0 {
                return Err("Windows could not prepare the start.".into());
            }
            // SECURITY: only these three handles reach the child (CWE-403).
            let ok = UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                std::mem::size_of_val(&handles),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if ok == 0 {
                DeleteProcThreadAttributeList(list);
                return Err("Windows could not prepare the start.".into());
            }
            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = handles[0];
            si.StartupInfo.hStdOutput = handles[1];
            si.StartupInfo.hStdError = handles[2];
            si.lpAttributeList = list;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let created = CreateProcessAsUserW(
                token.as_raw_handle() as HANDLE,
                exe.as_ptr(),
                cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                CREATE_SUSPENDED
                    | CREATE_NO_WINDOW
                    | EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT,
                block.as_ptr().cast(),
                cwd.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            );
            DeleteProcThreadAttributeList(list);
            // The child's pipe ends belong to the child now (or to nobody on failure).
            drop((child_in, child_out, child_err));
            if created == 0 {
                return Err("The program could not be started at low integrity. Check that it is installed.".into());
            }
            let process = OwnedHandle::from_raw_handle(pi.hProcess);
            // SECURITY: into the job before its first instruction runs (CWE-404).
            if !job.assign(pi.hProcess) {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                return Err("The program could not be put in its job (Windows).".into());
            }
            ResumeThread(pi.hThread);
            CloseHandle(pi.hThread);
            Ok(Spawned {
                child: RawChild {
                    process,
                    pid: pi.dwProcessId,
                },
                stdin,
                stdout,
                stderr,
                job,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::plan::*;

    #[test]
    fn arguments_are_quoted_so_none_splits_or_merges() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("two words"), "\"two words\"");
        assert_eq!(
            quote_arg("C:\\Program Files\\x\\"),
            "\"C:\\Program Files\\x\\\\\""
        );
        assert_eq!(quote_arg("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote_arg("a\\\"b"), "\"a\\\\\\\"b\"");
        assert_eq!(quote_arg("no\\slash"), "no\\slash");
        // An injection attempt stays one argument.
        assert_eq!(quote_arg("x\" --evil \""), "\"x\\\" --evil \\\"\"");
        assert_eq!(
            command_line(&["C:\\n\\node.exe".into(), "a b".into(), "c".into()]).unwrap(),
            "C:\\n\\node.exe \"a b\" c"
        );
        assert!(command_line(&["a\0b".into()]).is_err());
        assert!(command_line(&["x".repeat(MAX_COMMAND_LINE)]).is_err());
        assert!(command_line(&[]).is_err());
    }

    #[test]
    fn environment_blocks_are_sorted_deduplicated_and_checked() {
        let b = env_block(&[
            ("Path".into(), "C:\\x".into()),
            ("APPDATA".into(), "a".into()),
            ("PATH".into(), "C:\\y".into()),
        ])
        .unwrap();
        let s = String::from_utf16(&b).unwrap();
        assert_eq!(s, "APPDATA=a\0PATH=C:\\y\0\0");
        assert_eq!(env_block(&[]).unwrap(), vec![0, 0]);
        for bad in [
            ("".to_string(), "v".to_string()),
            ("A=B".into(), "v".into()),
            ("A".into(), "v\0".into()),
        ] {
            assert!(env_block(&[bad]).is_err());
        }
    }

    #[test]
    fn programs_are_found_on_absolute_path_entries_and_batch_files_are_never_run() {
        let files = [
            "C:\\nodejs\\npx.cmd",
            "C:\\nodejs\\node.exe",
            "C:\\nodejs\\node_modules\\npm\\bin\\npx-cli.js",
            "C:\\uv\\uvx.exe",
            "C:\\tools\\run.bat",
            "C:\\evil\\uvx.exe",
        ];
        let exists = |p: &str| files.contains(&p);
        let path = "relative;C:\\uv;C:\\nodejs;C:\\tools;C:\\evil";
        let argv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            resolve(&argv(&["uvx", "mcp-server-time"]), path, &exists).unwrap(),
            Program {
                exe: "C:\\uv\\uvx.exe".into(),
                args: argv(&["C:\\uv\\uvx.exe", "mcp-server-time"])
            }
        );
        assert_eq!(
            resolve(
                &argv(&["npx", "-y", "@modelcontextprotocol/server-memory"]),
                path,
                &exists
            )
            .unwrap(),
            Program {
                exe: "C:\\nodejs\\node.exe".into(),
                args: argv(&[
                    "C:\\nodejs\\node.exe",
                    "C:\\nodejs\\node_modules\\npm\\bin\\npx-cli.js",
                    "-y",
                    "@modelcontextprotocol/server-memory"
                ])
            }
        );
        assert!(resolve(&argv(&["run"]), path, &exists)
            .unwrap_err()
            .contains("batch file"));
        assert!(resolve(&argv(&["C:\\tools\\run.bat"]), path, &exists)
            .unwrap_err()
            .contains("batch file"));
        assert!(resolve(&argv(&["missing"]), path, &exists)
            .unwrap_err()
            .contains("could not be found"));
        // npx without node.exe beside it is refused, not run through cmd.exe.
        let no_node = |p: &str| p == "C:\\nodejs\\npx.cmd";
        assert!(resolve(&argv(&["npx"]), "C:\\nodejs", &no_node)
            .unwrap_err()
            .contains("node.exe"));
        // Relative PATH entries are never searched.
        let only_rel = |p: &str| p == "relative\\uvx.exe";
        assert!(resolve(&argv(&["uvx"]), "relative", &only_rel).is_err());
        assert!(
            is_absolute("C:\\x")
                && is_absolute("\\\\srv\\share")
                && !is_absolute("x\\y")
                && !is_absolute("C:x")
        );
    }
}

/// NTI-109: Real Windows AppContainer + Job Object isolation for untrusted code (`code_runner`).
///
/// Security controls:
/// - Network: zero capabilities when `allow_net == false` (Windows kernel refuses all outbound, LAN and loopback
///   sockets). When `allow_net == true`, only `WinCapabilityInternetClientSid` (`S-1-15-3-1`) is granted.
/// - Filesystem: the AppContainer SID receives `GENERIC_ALL` only on the per-run scratch folder, and read+execute
///   only on NEXUS-owned staged interpreter directories (`sandbox-bin\node`, `sandbox-bin\py-<dll>`); the user's
///   installed Python/Node folders and profile ACLs are never modified.
/// - Python stdlib isolation: staged without `site-packages`, `test`, `idlelib`, `tkinter`, or `__pycache__`, with a
///   `pythonXY._pth` file pointing strictly to `.`, `DLLs`, `Lib` (registry and user site-packages ignored).
/// - Handles: `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` passes only stdin (closed pipe), stdout pipe and stderr pipe.
/// - Child processes: `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` plus `ActiveProcessLimit = 1`.
/// - Resources: 1 GiB process memory cap, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, UI restrictions, wall-clock timeout
///   killing the entire job; bounded reader threads prevent pipe deadlocks and unbounded output allocation (CWE-400).
/// - Environment: fixed allow-list pointing `TEMP`/`TMP`/`USERPROFILE`/`LOCALAPPDATA`/`APPDATA` at the scratch folder.
#[cfg(windows)]
pub mod app_container {
    use std::ffi::c_void;
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;
    use std::time::{Duration, Instant, SystemTime};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, SetHandleInformation, ERROR_ALREADY_EXISTS,
        ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_ALL, HANDLE, HANDLE_FLAG_INHERIT,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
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
        CreateWellKnownSid, FreeSid, WinCapabilityInternetClientSid, ACL,
        DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES,
        SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
        JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
        LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    /// Dedicated AppContainer profile for untrusted chat code blocks (separate from converter/docconv profiles).
    pub const APP_CONTAINER_NAME: &str = "nexus.untrusted.code";
    /// `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` (winnt.h).
    const FILE_GENERIC_RX: u32 = 0x0012_00A9;
    /// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` (winbase.h).
    const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x01;
    /// Per-run committed memory cap (1 GiB, CWE-400).
    const MEMORY_CAP_BYTES: usize = 1 << 30;
    /// SECURITY_MAX_SID_SIZE.
    const MAX_SID: usize = 68;
    /// Hard cap on bytes kept from each stream before taking the tail (CWE-400).
    const STREAM_CAP_BYTES: usize = 4 << 20;

    static STAGE_LOCK: Mutex<()> = Mutex::new(());

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    struct Sid(PSID);
    impl Drop for Sid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: SID came from Create/DeriveAppContainer... and is freed once.
                unsafe { FreeSid(self.0) };
            }
        }
    }

    fn profile_sid() -> Result<Sid, String> {
        let name = wide(std::ffi::OsStr::new(APP_CONTAINER_NAME));
        let display = wide(std::ffi::OsStr::new("NEXUS untrusted code sandbox"));
        let mut sid: PSID = null_mut();
        // SAFETY: valid NUL-terminated UTF-16 strings and out pointer.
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
        let exists = (0x8007_0000u32 | ERROR_ALREADY_EXISTS) as i32;
        if hr != exists {
            return Err(format!(
                "AppContainer profile creation failed (0x{:08x})",
                hr as u32
            ));
        }
        // SAFETY: same profile name, valid out pointer.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if hr < 0 {
            return Err(format!(
                "AppContainer SID derivation failed (0x{:08x})",
                hr as u32
            ));
        }
        Ok(Sid(sid))
    }

    /// Probes whether this Windows session can create/derive the AppContainer profile.
    pub fn available() -> Result<(), String> {
        profile_sid().map(|_| ())
    }

    fn grant_folder_mask(dir: &Path, sid: &Sid, mask: u32) -> Result<(), String> {
        let path = wide(dir.as_os_str());
        let mut old: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: valid path and out pointers; `sd` freed with LocalFree.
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
            return Err(format!("could not read sandbox folder ACL (error {rc})"));
        }
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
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
        // SAFETY: valid entry and existing ACL; both allocated buffers freed via LocalFree.
        let rc = unsafe { SetEntriesInAclW(1, &ea, old, &mut new) };
        let res = if rc != ERROR_SUCCESS {
            Err(format!("could not build sandbox folder ACL (error {rc})"))
        } else {
            // SAFETY: valid path and new ACL.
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
                Err(format!("could not set sandbox folder ACL (error {rc})"))
            } else {
                Ok(())
            }
        };
        // SAFETY: allocated by LocalAlloc.
        unsafe {
            if !new.is_null() {
                LocalFree(new as *mut c_void);
            }
            LocalFree(sd);
        }
        res
    }

    fn cache_root() -> PathBuf {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join("NEXUS Desktop")
                .join("sandbox-bin");
        }
        std::env::temp_dir().join("nexus-sandbox-bin")
    }

    fn file_stamp(p: &Path) -> Result<String, String> {
        let meta = fs::metadata(p)
            .map_err(|_| "interpreter file metadata could not be read".to_string())?;
        let secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(format!("{}\n{}\n{}", p.display(), meta.len(), secs))
    }

    /// Stages `node.exe` once into a NEXUS-owned directory and grants the AppContainer RX on that directory only.
    pub fn stage_node(src_exe: &Path) -> Result<PathBuf, String> {
        let _guard = STAGE_LOCK
            .lock()
            .map_err(|_| "staging lock poisoned".to_string())?;
        let sid = profile_sid()?;
        let dir = cache_root().join("node");
        let dest = dir.join("node.exe");
        let ready = dir.join(".ready");
        let stamp = file_stamp(src_exe)?;
        if dest.is_file() && fs::read_to_string(&ready).ok().as_deref() == Some(stamp.as_str()) {
            return Ok(dest);
        }
        fs::create_dir_all(&dir)
            .map_err(|_| "could not create sandbox node cache directory".to_string())?;
        grant_folder_mask(&dir, &sid, FILE_GENERIC_RX)?;
        fs::copy(src_exe, &dest)
            .map_err(|_| "could not copy node.exe into sandbox cache".to_string())?;
        fs::write(&ready, stamp)
            .map_err(|_| "could not write sandbox node cache stamp".to_string())?;
        Ok(dest)
    }

    fn copy_tree_filtered(
        src: &Path,
        dst: &Path,
        skip_dirs: &[&str],
        skip_ext: &[&str],
    ) -> io::Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let lower = name.to_string_lossy().to_ascii_lowercase();
            let sp = entry.path();
            let dp = dst.join(&name);
            if ft.is_dir() {
                if skip_dirs.iter().any(|s| lower == *s) {
                    continue;
                }
                copy_tree_filtered(&sp, &dp, skip_dirs, skip_ext)?;
            } else if ft.is_file() {
                if skip_ext.iter().any(|ext| lower.ends_with(ext)) {
                    continue;
                }
                fs::copy(&sp, &dp)?;
            }
        }
        Ok(())
    }

    /// Stages a stdlib-only copy of Python (no `site-packages`, isolated via `pythonXY._pth`) into a NEXUS-owned
    /// directory and grants the AppContainer RX there. Never modifies ACLs on the user's Python installation.
    pub fn stage_python(src_exe: &Path) -> Result<PathBuf, String> {
        let _guard = STAGE_LOCK
            .lock()
            .map_err(|_| "staging lock poisoned".to_string())?;
        let sid = profile_sid()?;
        let src_dir = src_exe
            .parent()
            .ok_or("python executable has no parent directory")?;
        let stamp = file_stamp(src_exe)?;
        // Locate python3XX.dll to derive the isolated ._pth file name.
        let mut dll_stem = String::new();
        for entry in
            fs::read_dir(src_dir).map_err(|_| "python directory could not be read".to_string())?
        {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("python3") && name.ends_with(".dll") && name != "python3.dll" {
                dll_stem = name.trim_end_matches(".dll").to_string();
                break;
            }
        }
        if dll_stem.is_empty() {
            return Err("could not locate python3*.dll next to the Python interpreter".into());
        }
        let dir = cache_root().join(format!("py-{dll_stem}"));
        let dest = dir.join("python.exe");
        let ready = dir.join(".ready");
        if dest.is_file() && fs::read_to_string(&ready).ok().as_deref() == Some(stamp.as_str()) {
            return Ok(dest);
        }
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)
            .map_err(|_| "could not create sandbox python cache directory".to_string())?;
        grant_folder_mask(&dir, &sid, FILE_GENERIC_RX)?;
        // Copy root executable and runtime DLLs only.
        for entry in
            fs::read_dir(src_dir).map_err(|_| "python directory could not be read".to_string())?
        {
            let Ok(entry) = entry else { continue };
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name == "python.exe" || name.ends_with(".dll") {
                fs::copy(entry.path(), dir.join(entry.file_name())).map_err(|_| {
                    "could not copy Python runtime DLL into sandbox cache".to_string()
                })?;
            }
        }
        let dlls_src = src_dir.join("DLLs");
        if dlls_src.is_dir() {
            copy_tree_filtered(
                &dlls_src,
                &dir.join("DLLs"),
                &["__pycache__"],
                &[".pyc", ".pyo"],
            )
            .map_err(|_| "could not copy Python DLLs into sandbox cache".to_string())?;
        }
        let lib_src = src_dir.join("Lib");
        if !lib_src.is_dir() {
            return Err("Python stdlib Lib folder was not found".into());
        }
        const SKIP_DIRS: &[&str] = &[
            "site-packages",
            "test",
            "tests",
            "idlelib",
            "turtledemo",
            "ensurepip",
            "tkinter",
            "lib2to3",
            "__pycache__",
        ];
        copy_tree_filtered(&lib_src, &dir.join("Lib"), SKIP_DIRS, &[".pyc", ".pyo"])
            .map_err(|_| "could not copy Python stdlib into sandbox cache".to_string())?;
        // Isolate module search strictly to the staged folder (no registry, no user site-packages).
        fs::write(dir.join(format!("{dll_stem}._pth")), ".\nDLLs\nLib\n")
            .map_err(|_| "could not write Python path isolation file".to_string())?;
        fs::write(&ready, stamp)
            .map_err(|_| "could not write sandbox python cache stamp".to_string())?;
        Ok(dest)
    }

    fn make_job() -> Result<OwnedHandle, String> {
        // SAFETY: anonymous job, default security.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err("could not create sandbox Job Object".into());
        }
        // SAFETY: wrapped immediately and closed on every path.
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        // SAFETY: zeroed POD struct filled below.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
        info.ProcessMemoryLimit = MEMORY_CAP_BYTES;
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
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
                job.as_raw_handle() as HANDLE,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) != 0
                && SetInformationJobObject(
                    job.as_raw_handle() as HANDLE,
                    JobObjectBasicUIRestrictions,
                    (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                ) != 0
        };
        if !ok {
            return Err("could not configure sandbox Job Object limits".into());
        }
        Ok(job)
    }

    fn pipe(child_reads: bool) -> Result<(File, OwnedHandle), String> {
        let (r, w) = std::io::pipe().map_err(|_| "could not create sandbox pipe".to_string())?;
        let (parent, child): (OwnedHandle, OwnedHandle) = if child_reads {
            (w.into(), r.into())
        } else {
            (r.into(), w.into())
        };
        // SAFETY: valid owned handle.
        if unsafe {
            SetHandleInformation(
                child.as_raw_handle() as HANDLE,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        } == 0
        {
            return Err("could not mark sandbox pipe inheritable".into());
        }
        Ok((File::from(parent), child))
    }

    fn read_capped(mut f: File) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match f.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let take = n.min(STREAM_CAP_BYTES.saturating_sub(buf.len()));
                    if take > 0 {
                        buf.extend_from_slice(&chunk[..take]);
                    }
                    // Continue draining past the cap so the child never blocks on a full pipe.
                }
            }
        }
        buf
    }

    /// Runs `exe` with `args` inside the `nexus.untrusted.code` AppContainer and a capped Job Object.
    /// Returns `(passed, exit_code, combined_sanitized_output)`.
    pub fn run_confined(
        exe: &Path,
        args: &[String],
        run_dir: &Path,
        allow_net: bool,
        timeout_secs: u64,
        tail_cap: usize,
    ) -> Result<(bool, Option<i32>, String), String> {
        let sid = profile_sid()?;
        grant_folder_mask(run_dir, &sid, GENERIC_ALL)?;
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let scratch = run_dir.to_string_lossy().into_owned();
        let env = vec![
            ("SystemRoot".into(), sys_root.clone()),
            ("WINDIR".into(), sys_root.clone()),
            ("PATH".into(), format!("{sys_root}\\System32;{sys_root}")),
            ("TEMP".into(), scratch.clone()),
            ("TMP".into(), scratch.clone()),
            ("TMPDIR".into(), scratch.clone()),
            ("USERPROFILE".into(), scratch.clone()),
            ("LOCALAPPDATA".into(), scratch.clone()),
            ("APPDATA".into(), scratch),
            ("LANG".into(), "C".into()),
            ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
        ];
        let block = super::plan::env_block(&env)?;
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push(exe.to_string_lossy().into_owned());
        argv.extend(args.iter().cloned());
        let line = super::plan::command_line(&argv)?;

        let job = make_job()?;
        let (stdin_p, child_in) = pipe(true)?;
        drop(stdin_p); // immediate EOF on stdin
        let (stdout_p, child_out) = pipe(false)?;
        let (stderr_p, child_err) = pipe(false)?;
        let handles: [HANDLE; 3] = [
            child_in.as_raw_handle() as HANDLE,
            child_out.as_raw_handle() as HANDLE,
            child_err.as_raw_handle() as HANDLE,
        ];

        let mut net_sid_buf = [0u8; MAX_SID];
        let mut cap_attr: Option<SID_AND_ATTRIBUTES> = None;
        if allow_net {
            let mut sz = MAX_SID as u32;
            // SAFETY: buffer is SECURITY_MAX_SID_SIZE bytes.
            if unsafe {
                CreateWellKnownSid(
                    WinCapabilityInternetClientSid,
                    null_mut(),
                    net_sid_buf.as_mut_ptr().cast(),
                    &mut sz,
                )
            } == 0
            {
                return Err("could not construct internetClient capability SID".into());
            }
            cap_attr = Some(SID_AND_ATTRIBUTES {
                Sid: net_sid_buf.as_mut_ptr().cast(),
                Attributes: SE_GROUP_ENABLED as u32,
            });
        }
        let mut caps = SECURITY_CAPABILITIES {
            AppContainerSid: sid.0,
            Capabilities: cap_attr
                .as_mut()
                .map_or(null_mut(), |c| c as *mut SID_AND_ATTRIBUTES),
            CapabilityCount: if cap_attr.is_some() { 1 } else { 0 },
            Reserved: 0,
        };
        let mut child_policy: u32 = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let exe_w = wide(exe.as_os_str());
        let mut cmd_w = wide(std::ffi::OsStr::new(&line));
        let cwd_w = wide(run_dir.as_os_str());

        let process = unsafe {
            let mut size = 0usize;
            InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut size);
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return Err("could not size AppContainer attribute list".into());
            }
            let mut attr_buf = vec![0u64; size.div_ceil(8)];
            let list: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(list, 3, 0, &mut size) == 0 {
                return Err("could not initialize AppContainer attribute list".into());
            }
            let ok = UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&mut caps as *mut SECURITY_CAPABILITIES).cast(),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            ) != 0
                && UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast(),
                    std::mem::size_of_val(&handles),
                    null_mut(),
                    null(),
                ) != 0
                && UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                    (&mut child_policy as *mut u32).cast(),
                    std::mem::size_of::<u32>(),
                    null_mut(),
                    null(),
                ) != 0;
            if !ok {
                DeleteProcThreadAttributeList(list);
                return Err("could not populate AppContainer attribute list".into());
            }
            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = handles[0];
            si.StartupInfo.hStdOutput = handles[1];
            si.StartupInfo.hStdError = handles[2];
            si.lpAttributeList = list;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let created = CreateProcessW(
                exe_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_SUSPENDED
                    | DETACHED_PROCESS
                    | EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT,
                block.as_ptr().cast(),
                cwd_w.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            );
            DeleteProcThreadAttributeList(list);
            drop((child_in, child_out, child_err));
            if created == 0 {
                let err = GetLastError();
                return Err(format!(
                    "could not start program in AppContainer (error {err})"
                ));
            }
            let proc_handle = OwnedHandle::from_raw_handle(pi.hProcess);
            if !unsafe_assign_job(job.as_raw_handle() as HANDLE, pi.hProcess) {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                return Err("could not assign AppContainer child to Job Object".into());
            }
            ResumeThread(pi.hThread);
            CloseHandle(pi.hThread);
            proc_handle
        };

        let out_thr = std::thread::spawn(move || read_capped(stdout_p));
        let err_thr = std::thread::spawn(move || read_capped(stderr_p));

        let deadline = Instant::now() + Duration::from_secs(timeout_secs.clamp(1, 3600));
        let mut timed_out = false;
        let exit_code = loop {
            // SAFETY: valid owned process handle.
            match unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, 50) } {
                WAIT_OBJECT_0 => {
                    let mut code = 0u32;
                    // SAFETY: valid handle and out pointer.
                    if unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &mut code) }
                        == 0
                    {
                        break None;
                    }
                    break Some(code as i32);
                }
                WAIT_TIMEOUT if Instant::now() < deadline => continue,
                WAIT_TIMEOUT => {
                    timed_out = true;
                    // SAFETY: valid job handle.
                    unsafe {
                        TerminateJobObject(job.as_raw_handle() as HANDLE, 1);
                        WaitForSingleObject(process.as_raw_handle() as HANDLE, 5_000);
                    }
                    break None;
                }
                _ => break None,
            }
        };
        drop(process);
        drop(job);
        let mut combined = out_thr.join().unwrap_or_default();
        let err_bytes = err_thr.join().unwrap_or_default();
        if !err_bytes.is_empty() {
            if !combined.is_empty() && !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            combined.extend_from_slice(&err_bytes);
        }
        let mut text = crate::develop::tail_text(&combined, tail_cap);
        if timed_out {
            text.push_str(&format!("\n[timed out after {timeout_secs}s and killed]"));
        }
        let passed = !timed_out && exit_code == Some(0);
        Ok((passed, exit_code, text))
    }

    unsafe fn unsafe_assign_job(job: HANDLE, process: HANDLE) -> bool {
        // SAFETY: caller holds valid job and suspended process handles.
        unsafe { AssignProcessToJobObject(job, process) != 0 }
    }
}
