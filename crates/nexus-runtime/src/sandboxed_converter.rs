// =============================================================================
// File: crates/nexus-runtime/src/sandboxed_converter.rs
// Security: NIST SP 800-53 AC-3, SC-7, CWE-22, CWE-78, CWE-502 (seccomp/rlimit/env_clear isolation, fixed argv, fd-only S2 flow).
// Purpose: The sandboxed S2 converter runner (`UNX-SEC-03`, `UNX-D5`): the
//          process that turns files written by PyTorch's `torch.save` (pickle
//          inside, so unsafe to load) into a safe format while the trusted
//          runtime never parses a byte of the S2 input. TorchScript and Keras
//          files are refused by name. The runner spawns the pinned converter
//          binary under the isolation profile of
//          `docs/specs/unx-backend-protocol-and-isolation.md`, with the data
//          flowing through inherited file descriptors only.
//
// Design (matches the escape review's contract):
//   - The trusted runtime hashes the input (digestion, never parsing) and
//     hands the converter ONE input fd (inherited as stdin) and ONE output
//     fd (the child's stdout); diagnostics come back on captured stderr.
//     No file paths cross the boundary in argv or env.
//   - The child is spawned with `env_clear` + a minimal allow-list
//     environment, a fixed argv (`<converter> --sandboxed-converter-v1` —
//     caller arguments are refused), `kill_on_drop`, and the Linux
//     hardening applied before exec:
//       * `PR_SET_NO_NEW_PRIVS` and `PR_SET_PDEATHSIG(SIGKILL)` (`prctl`),
//       * `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`
//         (`setrlimit` — FSIZE bounds every file write the child can make),
//       * a seccomp-bpf filter (installed pre-exec, `SECCOMP_SET_MODE_FILTER`)
//         that denies the network family, io_uring (whose queued work no
//         filter sees), reaching into other processes, namespaces, mounts and
//         other kernel controls, `execveat` and `clone3` with `EPERM`, and
//         allows the rest, so the dynamic loader of the target can start. The
//         lists are in `syscall_policy.rs`, shared by all sandboxes,
//       * a best-effort `unshare(CLONE_NEWUSER | CLONE_NEWNET)` — applied
//         when the platform permits it, ignored otherwise (the seccomp
//         network block is the guarantee that holds everywhere).
//   - Fail closed: on any platform where the profile cannot be applied the
//     runner refuses with `unsupported-platform` instead of running
//     unhardened. On non-x86_64 Linux the seccomp filter's architecture
//     check kills the child immediately rather than allowing foreign syscalls.
//
// Residual risks (recorded, not claimed away — see the escape review):
//   - A runtime-side pre-exec filter cannot block `openat`/`execve` without
//     breaking the target's dynamic loading and its own transition. The
//     converter therefore adds a second filter itself before it parses
//     (`apply_child_hardening`), an allow-list: its memory, clocks and open
//     descriptors, and opening files for reading. It can still read files of
//     the same person; confining that needs Landlock and stays open (tracked
//     in the row).
//   - A converter that execs another binary gains nothing: no network, no
//     privilege (`NO_NEW_PRIVS`), bounded memory/CPU/file size, and it dies
//     with the parent (`PDEATHSIG`).
//
// Security controls: CWE-78 (argv vector only, fixed argv, no shell),
// CWE-20/CWE-22 (paths re-confined under models_dir, output is fresh
// create_new), CWE-400 (bounded stderr tail, bounded sizes), CWE-200/CWE-117
// (no paths in argv/env; the stderr tail is sanitised and path-stripped),
// CWE-693 (profile fail-closed on unsupported platforms).
// Dependencies: `sha2`, `hex`, `serde`; raw libc symbols via `extern "C"`
// (no new crate dependencies).
// Attribution: the isolation design (one helper per platform, no-new-privs +
//          seccomp on Linux, deny-by-default policy) was informed by OpenAI
//          Codex's Rust sandbox (https://github.com/openai/codex, Apache-2.0)
//          and the OpenCode agent (https://github.com/anomalyco/opencode, MIT).
//          No code from either is copied here. See CREDITS.md section 2.
// =============================================================================

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};

/// The format labels the sandboxed converter accepts (`UNX-SEC-06`). Both name a file that PyTorch's `torch.save`
/// wrote, because that is all the converter (`torch_convert.rs`) can read.
pub const S2_FORMATS: &[&str] = &["pickle", "pytorch-bin"];

/// Unsafe formats that no converter here can read. Until 2026-12-26 these labels were accepted, although such a file
/// cannot be converted: a Keras file failed inside the sandbox after it had been hashed completely, and of a
/// TorchScript file candle's reader takes at most the tensors of the outermost module. Now the label is refused before
/// the file is opened, with a reason that names what the converter reads.
pub const S2_FORMATS_NOT_READ: &[&str] = &["torchscript", "keras-h5"];

/// Hard cap on the input file (`CWE-400`): 8 GiB.
pub const MAX_INPUT_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Hard cap on the output file via `RLIMIT_FSIZE` (`CWE-400`): 8 GiB.
pub const RLIMIT_FSIZE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Address-space limit (`CWE-400`): 8 GiB.
pub const RLIMIT_AS_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// CPU-seconds limit (`CWE-400`).
pub const RLIMIT_CPU_SECONDS: u64 = 600;

/// Open-fd limit (`CWE-400`).
pub const RLIMIT_NOFILE_COUNT: u64 = 64;

/// Captured stderr tail kept for diagnostics (`CWE-400`), sanitised.
pub const STDERR_TAIL_BYTES: usize = 2048;
/// Wall-clock limit of one sandboxed conversion (`RRB-W2-10`, CWE-400). `RLIMIT_CPU`
/// does not bound an idle or blocked converter, so without this a converter that
/// sleeps (or stops reading its own stderr pipe) hangs the runtime forever.
pub const WALL_CLOCK_LIMIT_SECS: u64 = 1800;

/// The fixed protocol flag appended to the converter's argv. Callers cannot
/// add or change arguments (`CWE-78`).
pub const CONVERTER_PROTOCOL_FLAG: &str = "--sandboxed-converter-v1";

// --- Linux syscall constants (x86_64; no libc crate dependency) ------------

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    // The limit values live in the parent module so that tests and docs can
    // name them on every platform; only the syscall plumbing is Linux-only.
    use super::{RLIMIT_AS_BYTES, RLIMIT_CPU_SECONDS, RLIMIT_FSIZE_BYTES, RLIMIT_NOFILE_COUNT};

    use crate::isolation::linux::load_filter;
    use crate::syscall_policy::{filter, Sandbox, SockFilter};

    /// `SYS_unshare` on x86_64.
    pub const SYS_UNSHARE: i64 = 272;
    /// `CLONE_NEWUSER | CLONE_NEWNET`.
    pub const CLONE_NEWUSER_NET: u64 = 0x1000_0000 | 0x4000_0000;
    /// `PR_SET_PDEATHSIG`, `PR_SET_NO_NEW_PRIVS`.
    pub const PR_SET_PDEATHSIG: i32 = 1;
    pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
    /// `SIGKILL`.
    pub const SIGKILL: i32 = 9;
    /// rlimit resources: `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_AS`.
    pub const RLIMIT_CPU: i32 = 0;
    pub const RLIMIT_FSIZE: i32 = 1;
    pub const RLIMIT_NOFILE: i32 = 7;
    pub const RLIMIT_AS: i32 = 9;

    extern "C" {
        fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
        fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
        fn syscall(number: i64, ...) -> i64;
    }

    #[repr(C)]
    pub struct RLimit {
        pub cur: u64,
        pub max: u64,
    }

    /// Applies the pre-exec hardening: no new privs, pdeathsig, rlimits,
    /// best-effort namespaces and the seccomp filter.
    ///
    /// `program` must be built by [`build_seccomp_program`] in the parent,
    /// before the fork: this function runs in the forked child, where only
    /// async-signal-safe work is allowed, so it must not allocate (a malloc
    /// lock held by another runtime thread at fork time would deadlock the
    /// child, CWE-364/CWE-667).
    ///
    /// # Errors
    /// The OS error of the first hardening step that failed. Returning it
    /// makes `Command::spawn` fail, so the converter never runs without the
    /// full profile (fail closed, NIST SC-39, CWE-250).
    pub fn apply_pre_exec_hardening(program: &[SockFilter]) -> std::io::Result<()> {
        // SAFETY: the calls below are plain syscalls on this (forked,
        // single-threaded) child with valid pointers to stack or
        // parent-built data that outlives the call.
        unsafe {
            // Namespace isolation first (best effort; the seccomp network
            // block below is the guarantee that holds everywhere).
            let _ = syscall(SYS_UNSHARE, CLONE_NEWUSER_NET);
            // No privilege transitions for the child or its exec chain.
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Die with the parent: the sandbox never outlives the runtime.
            if prctl(PR_SET_PDEATHSIG, SIGKILL as u64, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SECURITY: until it installs its own filter the converter could signal other programs; this keeps its signals
            // inside from the start (PRC-75, CWE-284). A kernel before Linux 6.12 does not know the rule.
            crate::isolation::keep_signals_inside()?;
            let limits = [
                (RLIMIT_CPU, RLIMIT_CPU_SECONDS, RLIMIT_CPU_SECONDS),
                (RLIMIT_FSIZE, RLIMIT_FSIZE_BYTES, RLIMIT_FSIZE_BYTES),
                (RLIMIT_NOFILE, RLIMIT_NOFILE_COUNT, RLIMIT_NOFILE_COUNT),
                (RLIMIT_AS, RLIMIT_AS_BYTES, RLIMIT_AS_BYTES),
            ];
            for (res, cur, max) in limits {
                let rl = RLimit { cur, max };
                if setrlimit(res, &rl) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // The filter comes last, because the steps above need calls that it refuses.
            // SECURITY: the program was built before the fork; no allocation here.
            load_filter(program, false)?;
        }
        Ok(())
    }

    /// The filter that is installed before the converter's own `execve` ([`Sandbox::ConverterStart`]).
    /// Deterministic: the same instructions every time.
    pub fn build_seccomp_program() -> Vec<SockFilter> {
        filter(Sandbox::ConverterStart)
    }

    /// The **converter-side** filter (`UNX-SEC-03`, [`Sandbox::ConverterChild`]), installed by the converter itself
    /// (`--sandboxed-converter-v1`) immediately before it parses untrusted checkpoint bytes.
    ///
    /// Unlike [`build_seccomp_program`], which must permit dynamic linking, it runs after the binary has started and
    /// closes the residual `execve` and file-change gap. It is an allow-list: memory, clocks, the open descriptors,
    /// file sizes, and `open` / `openat` without a flag that writes, creates, empties or appends (so
    /// `/proc/self/fd/0` keeps working). No programs, processes, threads, network, io_uring, file changes, or signals
    /// to another process.
    pub fn build_child_seccomp_program() -> Vec<SockFilter> {
        filter(Sandbox::ConverterChild)
    }

    /// Installs the post-exec child-side seccomp-BPF filter (`UNX-SEC-03`).
    pub fn apply_child_hardening_linux() -> std::io::Result<()> {
        let program = build_child_seccomp_program();
        // SAFETY: a plain call without pointers. `PR_SET_NO_NEW_PRIVS` is required before an unprivileged
        // `SECCOMP_SET_MODE_FILTER`.
        if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        load_filter(&program, true)
    }
}

/// Which platform profile the runner can apply. Fail closed: anything but
/// `LinuxX86_64` refuses to spawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum PlatformProfile {
    /// The full profile: no-new-privs, pdeathsig, rlimits, seccomp, namespaces.
    LinuxX86_64,
    /// AppContainer (no capabilities) inside a Job Object (`sandbox_windows.rs`).
    WindowsAppContainer,
    /// The runner refuses on this platform.
    Unsupported { platform: String },
}

/// The platform profile this build can apply.
pub fn platform_profile() -> PlatformProfile {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        PlatformProfile::LinuxX86_64
    }
    #[cfg(windows)]
    {
        PlatformProfile::WindowsAppContainer
    }
    #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64"), windows)))]
    {
        PlatformProfile::Unsupported {
            platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        }
    }
}

/// A refusal before anything is spawned. Every variant names its reason;
/// nothing here contains raw paths except the allow-list ones the operator
/// configured.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SandboxRefusal {
    /// `unsupported-platform` | `converter-not-allow-listed` | `format-not-s2`
    /// | `format-not-readable` | `source-outside-models-dir`
    /// | `output-outside-models-dir` | `input-unreadable` | `output-exists`
    /// | `input-too-large` | `converter-failed` | `converter-timeout`
    /// | `output-not-a-safe-format`.
    pub outcome: &'static str,
    /// Fixed reason, display-safe.
    pub reason: String,
}

/// The successful outcome of a sandboxed conversion: digests, exit status,
/// the sanitised stderr tail and the profile that was applied.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SandboxOutcome {
    pub input_sha256: String,
    pub input_len: u64,
    pub output_sha256: String,
    pub output_len: u64,
    pub exit_code: i32,
    /// Sanitised stderr tail (printable, path-stripped, bounded).
    pub stderr_tail: String,
    /// The profile that was applied, as a display-safe string.
    pub profile: String,
}

/// The pinned converter allow-list and the entry point of the S2 pipeline.
pub struct SandboxedConverter {
    /// Absolute converter binary paths the runner may ever spawn. Anything
    /// else is refused before spawn (`CWE-78`).
    allowed: BTreeSet<PathBuf>,
    /// Wall-clock limit for one conversion (default [`WALL_CLOCK_LIMIT_SECS`]).
    wall_limit: std::time::Duration,
}

impl SandboxedConverter {
    /// Builds the runner from the pinned converter paths. Every path must be
    /// absolute, existing, and free of whitespace (an argv vector, never a
    /// shell string).
    pub fn new(allowed: Vec<PathBuf>) -> Result<Self, String> {
        if allowed.is_empty() {
            return Err("the sandboxed converter allow-list is empty".to_string());
        }
        let mut set = BTreeSet::new();
        for path in allowed {
            if !path.is_absolute() {
                return Err(format!(
                    "converter '{}' is not an absolute path (argv vectors only, no PATH search)",
                    path.display()
                ));
            }
            // The path goes into an argv vector (`Command::new`), never a
            // shell, so a plain space is harmless; it was refused before,
            // which blocked `C:\Program Files\...` installs (mock audit
            // MA-10). Control characters and other whitespace stay refused.
            if path
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
            {
                return Err(
                    "converter paths must not contain control characters or tabs/newlines"
                        .to_string(),
                );
            }
            if !path.exists() {
                return Err(format!("converter '{}' does not exist", path.display()));
            }
            set.insert(path);
        }
        Ok(Self {
            allowed: set,
            wall_limit: std::time::Duration::from_secs(WALL_CLOCK_LIMIT_SECS),
        })
    }

    /// Replaces the wall-clock limit (tests use a few seconds).
    pub fn with_wall_limit(mut self, limit: std::time::Duration) -> Self {
        self.wall_limit = limit;
        self
    }

    /// The fixed argv the runner passes: the converter plus the protocol
    /// flag. No caller input reaches argv (`CWE-78`, no paths, no shell).
    pub fn argv_for(converter: &Path) -> Vec<String> {
        vec![
            converter.to_string_lossy().into_owned(),
            CONVERTER_PROTOCOL_FLAG.to_string(),
        ]
    }

    /// The minimal allow-list environment passed to the child (`env_clear`
    /// first): no inherited secrets, no paths that leak the host layout.
    pub fn child_env(scratch_dir: &Path) -> Vec<(String, String)> {
        vec![
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            ("LANG".to_string(), "C".to_string()),
            ("TMPDIR".to_string(), scratch_dir.display().to_string()),
            ("NEXUS_SANDBOXED_CONVERTER".to_string(), "1".to_string()),
        ]
    }

    fn confine(path: &Path, models_dir: &Path) -> bool {
        let Ok(models_canon) = models_dir.canonicalize() else {
            return false;
        };
        match path.canonicalize() {
            Ok(canon) => canon.starts_with(&models_canon),
            // The output path may not exist yet: confine its parent.
            Err(_) => match path.parent().and_then(|p| p.canonicalize().ok()) {
                Some(parent) => parent.starts_with(&models_canon),
                None => false,
            },
        }
    }

    /// Runs one sandboxed conversion (`UNX-SEC-03`). The source is an S2
    /// file inside `models_dir`; the output is a fresh file inside
    /// `models_dir`. The child gets the input as stdin and owns stdout as
    /// the output; the runtime verifies the output is a safe format before
    /// reporting success. All refusals happen before any spawn except the
    /// exit-status and post-verification ones.
    pub fn run(
        &self,
        source: &Path,
        output: &Path,
        format: &str,
        models_dir: &Path,
        scratch_dir: &Path,
    ) -> Result<SandboxOutcome, SandboxRefusal> {
        self.run_between(source, models_dir, output, models_dir, format, scratch_dir)
    }

    /// [`Self::run`] with one approved folder for the source and another for the output. A conversion job reads a
    /// checkpoint that the person chose anywhere on the disk and writes into its own staging folder
    /// (torch_source.rs). Every other check is the same.
    pub fn run_between(
        &self,
        source: &Path,
        source_root: &Path,
        output: &Path,
        output_root: &Path,
        format: &str,
        scratch_dir: &Path,
    ) -> Result<SandboxOutcome, SandboxRefusal> {
        // Platform: fail closed where the profile cannot be applied.
        if let PlatformProfile::Unsupported { platform } = platform_profile() {
            return Err(SandboxRefusal {
                outcome: "unsupported-platform",
                reason: format!(
                    "the sandboxed converter runs only where the isolation profile is \
                     implemented (linux-x86_64, windows); this host is '{platform}'"
                ),
            });
        }
        // These two are unsafe formats as well, so "not an S2 format" would be
        // wrong for them: the reason is that nothing here can read them.
        if S2_FORMATS_NOT_READ.contains(&format) {
            return Err(SandboxRefusal {
                outcome: "format-not-readable",
                reason: format!(
                    "'{format}' files cannot be converted here: the converter reads only PyTorch \
                     files written by torch.save (formats: {}). Save the weights as safetensors \
                     in the program that made the file",
                    S2_FORMATS.join(", ")
                ),
            });
        }
        // Format must be one of the S2 labels; safe formats belong to the
        // in-process converter, never to the sandbox.
        if !S2_FORMATS.contains(&format) {
            return Err(SandboxRefusal {
                outcome: "format-not-s2",
                reason: format!(
                    "format '{format}' is not one this converter takes: it reads only PyTorch \
                     files written by torch.save (formats: {}); safe formats convert in-process \
                     at /nexus/models/convert",
                    S2_FORMATS.join(", ")
                ),
            });
        }
        // Paths stay inside their approved folder (defence in depth; the route already
        // confines them with `UNX-SR-04`).
        if !Self::confine(source, source_root) {
            return Err(SandboxRefusal {
                outcome: "source-outside-models-dir",
                reason: "the source is not inside the approved models folder".to_string(),
            });
        }
        if !Self::confine(output, output_root) {
            return Err(SandboxRefusal {
                outcome: "output-outside-models-dir",
                reason: "the output is not inside the approved models folder".to_string(),
            });
        }
        // Exactly one pinned converter, matched as an absolute path.
        let converter = match self.allowed.iter().next() {
            Some(c) if self.allowed.len() == 1 => c.clone(),
            _ => {
                return Err(SandboxRefusal {
                    outcome: "converter-not-allow-listed",
                    reason: "exactly one pinned converter must be configured".to_string(),
                })
            }
        };
        // The input must exist, be a regular file, and be within the cap.
        let input_meta = match std::fs::metadata(source) {
            Ok(m) if m.is_file() => m,
            _ => {
                return Err(SandboxRefusal {
                    outcome: "input-unreadable",
                    reason: "the S2 source is not a readable regular file".to_string(),
                })
            }
        };
        if input_meta.len() > MAX_INPUT_BYTES {
            return Err(SandboxRefusal {
                outcome: "input-too-large",
                reason: format!(
                    "the S2 source is {} bytes; the cap is {MAX_INPUT_BYTES}",
                    input_meta.len()
                ),
            });
        }
        // The output must be fresh: never overwrite (`create_new`).
        if output.exists() {
            return Err(SandboxRefusal {
                outcome: "output-exists",
                reason: "the output file already exists; the sandboxed converter never overwrites"
                    .to_string(),
            });
        }
        let output_dir = output
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| output_root.to_path_buf());
        if let Err(e) = std::fs::create_dir_all(&output_dir) {
            return Err(SandboxRefusal {
                outcome: "output-outside-models-dir",
                reason: format!("the output folder could not be created: {e}"),
            });
        }
        let scratch = scratch_dir.to_path_buf();
        if let Err(e) = std::fs::create_dir_all(&scratch) {
            return Err(SandboxRefusal {
                outcome: "source-outside-models-dir",
                reason: format!("the scratch folder could not be created: {e}"),
            });
        }

        // Digest the input (hashing only — never parsed in this process).
        let (input_sha, input_len) = hash_file(source).map_err(|_| SandboxRefusal {
            outcome: "input-unreadable",
            reason: "the S2 source could not be read for digesting".to_string(),
        })?;

        // Open the data channel: input as the child's stdin, output as its
        // stdout, diagnostics on captured stderr. No paths cross the
        // boundary in argv or env.
        let input_file = std::fs::File::open(source).map_err(|_| SandboxRefusal {
            outcome: "input-unreadable",
            reason: "the S2 source could not be opened".to_string(),
        })?;
        let output_file = open_output_fresh(output).map_err(|e| SandboxRefusal {
            outcome: "output-exists",
            reason: format!("the output could not be created fresh: {e}"),
        })?;

        // Per-platform spawn under the profile. Both return a `Spawned` the
        // shared wait loop below drives.
        #[cfg(not(windows))]
        let mut child = {
            let mut cmd = Command::new(&converter);
            // `argv_for` lists argv[0] (the converter) first; `Command::new` already
            // sets argv[0], so only the rest is passed. Passing all of it made the
            // child see `[bin, bin, flag]` and miss the protocol flag (MA-10 real run).
            cmd.args(Self::argv_for(&converter).into_iter().skip(1))
                .env_clear()
                .envs(Self::child_env(&scratch))
                .stdin(Stdio::from(input_file))
                .stdout(Stdio::from(output_file))
                .stderr(Stdio::piped());

            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                use std::os::unix::process::CommandExt;
                // SECURITY: build the filter before the fork, so the child only
                // makes syscalls and never allocates (see apply_pre_exec_hardening).
                let program = linux::build_seccomp_program();
                // SAFETY: the closure only calls async-signal-safe syscalls on
                // data owned by the closure.
                unsafe {
                    cmd.pre_exec(move || linux::apply_pre_exec_hardening(&program));
                }
            }

            Spawned::Std(cmd.spawn().map_err(|e| SandboxRefusal {
                outcome: "converter-failed",
                reason: format!(
                    "the converter could not be spawned under the sandbox profile: {e}"
                ),
            })?)
        };
        // Windows: a per-run folder is the only place the AppContainer may
        // touch; the pinned converter is copied into it and the folder is
        // removed after the run whatever the outcome (`RunDir` drop).
        #[cfg(windows)]
        let _run_dir;
        // The identity of this run: declared before the child, so it is deleted after the child has ended.
        #[cfg(windows)]
        let profile;
        #[cfg(windows)]
        let mut child = {
            let fail = |what: &str, e: std::io::Error| SandboxRefusal {
                outcome: "converter-failed",
                reason: format!(
                    "the converter could not be spawned under the sandbox profile ({what}: {e})"
                ),
            };
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = scratch.join(format!("run-{}-{nanos}", std::process::id()));
            std::fs::create_dir(&dir).map_err(|e| fail("run folder", e))?;
            _run_dir = RunDir(dir.clone());
            profile = crate::sandbox_windows::prepare_run_dir(&dir)
                .map_err(|e| fail("appcontainer", e))?;
            let staged = crate::sandbox_windows::stage_converter(&converter, &dir)
                .map_err(|e| fail("stage", e))?;
            let limits = crate::sandbox_windows::Limits {
                memory_bytes: RLIMIT_AS_BYTES,
                cpu_seconds: RLIMIT_CPU_SECONDS,
            };
            Spawned::Win(
                crate::sandbox_windows::spawn(
                    &profile,
                    &staged,
                    CONVERTER_PROTOCOL_FLAG,
                    &input_file,
                    &output_file,
                    &dir,
                    limits,
                )
                .map_err(|e| fail("spawn", e))?,
            )
        };
        // Collect bounded, sanitised stderr while the child runs.
        // SECURITY (CWE-400, RRB-W2-10): a reader thread keeps DRAINING the pipe after the
        // tail is full (a converter blocked on a full pipe would never exit) and the wait
        // below has a wall-clock deadline (an idle converter is not stopped by RLIMIT_CPU).
        let reader = child.take_stderr().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut keep = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if keep.len() < STDERR_TAIL_BYTES {
                                let room = STDERR_TAIL_BYTES - keep.len();
                                keep.extend_from_slice(&chunk[..n.min(room)]);
                            }
                        }
                    }
                }
                keep
            })
        });
        let deadline = std::time::Instant::now() + self.wall_limit;
        let exit_code = loop {
            // SECURITY (CWE-400): Windows has no RLIMIT_FSIZE; the output size is
            // watched instead and the converter is killed past the same cap.
            if cfg!(windows)
                && std::fs::metadata(output)
                    .map(|m| m.len() > RLIMIT_FSIZE_BYTES)
                    .unwrap_or(false)
            {
                child.kill();
                let _ = std::fs::remove_file(output);
                return Err(SandboxRefusal {
                    outcome: "converter-failed",
                    reason: format!("the converter's output passed the {RLIMIT_FSIZE_BYTES}-byte cap and it was killed"),
                });
            }
            match child.try_wait() {
                Ok(Some(code)) => break code,
                Ok(None) if std::time::Instant::now() >= deadline => {
                    child.kill();
                    let _ = std::fs::remove_file(output);
                    return Err(SandboxRefusal {
                        outcome: "converter-timeout",
                        reason: format!(
                            "the converter did not finish within {} seconds and was killed",
                            self.wall_limit.as_secs()
                        ),
                    });
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
                Err(e) => {
                    child.kill();
                    return Err(SandboxRefusal {
                        outcome: "converter-failed",
                        reason: format!("the converter's exit status could not be collected: {e}"),
                    });
                }
            }
        };
        let stderr_tail = reader
            .and_then(|h| h.join().ok())
            .map(|b| sanitize_stderr(&b))
            .unwrap_or_default();
        if exit_code != 0 {
            let _ = std::fs::remove_file(output);
            return Err(SandboxRefusal {
                outcome: "converter-failed",
                reason: format!(
                    "the converter exited with {exit_code}; the output was not accepted{}",
                    if stderr_tail.is_empty() {
                        String::new()
                    } else {
                        format!(" (diagnostics: {stderr_tail})")
                    }
                ),
            });
        }

        // Post-verification: the runtime only accepts what the sandbox
        // wrote if it is a safe format (safetensors or GGUF), verified by
        // magic/shape — never by trusting the converter.
        let (out_sha, out_len) = hash_file(output).map_err(|_| SandboxRefusal {
            outcome: "output-not-a-safe-format",
            reason: "the sandbox's output could not be read for digesting".to_string(),
        })?;
        if let Err(reason) = verify_safe_format(output) {
            let _ = std::fs::remove_file(output);
            return Err(SandboxRefusal {
                outcome: "output-not-a-safe-format",
                reason,
            });
        }

        Ok(SandboxOutcome {
            input_sha256: input_sha,
            input_len,
            output_sha256: out_sha,
            output_len: out_len,
            exit_code,
            stderr_tail,
            profile: profile_label(),
        })
    }
}

/// A converter child started under the platform profile.
enum Spawned {
    #[cfg_attr(windows, allow(dead_code))]
    Std(std::process::Child),
    #[cfg(windows)]
    Win(crate::sandbox_windows::WinChild),
}

impl Spawned {
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        match self {
            Spawned::Std(c) => c.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>),
            #[cfg(windows)]
            Spawned::Win(c) => c.take_stderr().map(|p| Box::new(p) as Box<dyn Read + Send>),
        }
    }

    /// The exit code once the child has exited (-1 when killed by a signal).
    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        match self {
            Spawned::Std(c) => Ok(c.try_wait()?.map(|st| st.code().unwrap_or(-1))),
            #[cfg(windows)]
            Spawned::Win(c) => c.try_wait(),
        }
    }

    /// Kills the child (and, on Windows, its whole job) and reaps it.
    fn kill(&mut self) {
        match self {
            Spawned::Std(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            #[cfg(windows)]
            Spawned::Win(c) => c.kill(),
        }
    }
}

/// Removes a per-run scratch folder when dropped (Windows profile).
#[cfg(windows)]
struct RunDir(PathBuf);

#[cfg(windows)]
impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The display-safe label of the applied profile.
pub fn profile_label() -> String {
    match platform_profile() {
        PlatformProfile::LinuxX86_64 => (
            "linux-x86_64: no-new-privs + pdeathsig(sigkill) + rlimits(as/cpu/fsize/nofile) \
             + seccomp(network-family/ptrace/execveat/clone3/unshare denied) + namespaces(best effort)"
        )
        .to_string(),
        PlatformProfile::WindowsAppContainer => (
            "windows: appcontainer(no capabilities: no network, scratch-only files) + job(kill-on-close, \
             1 process, memory/cpu limits, ui restrictions) + handle-list(stdin/stdout/stderr) \
             + child-process-restricted + output-size watch"
        )
        .to_string(),
        PlatformProfile::Unsupported { platform } => format!("unsupported: {platform}"),
    }
}

/// Opens the output fresh with owner-only permissions (0600 on unix;
/// `create_new` never overwrites, `UNX-SR-14` discipline).
fn open_output_fresh(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

/// sha256 + length over a file. Hashing is not parsing: this is safe on S2
/// bytes and is the only thing the trusted process does with the input.
fn hash_file(path: &Path) -> Result<(String, u64), String> {
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut len = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), len))
}

/// Verifies the sandbox's output is a safe format the bounded readers can
/// open: safetensors (framed-JSON header) or GGUF (magic). Shape-checked
/// with bounded reads, never fully parsed here.
pub fn verify_safe_format(path: &Path) -> Result<(), String> {
    let mut f = std::fs::File::open(path).map_err(|_| "the output is unreadable".to_string())?;
    let mut magic = [0u8; 8];
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(0))
        .map_err(|_| "the output is unreadable".to_string())?;
    f.read_exact(&mut magic)
        .map_err(|_| "the output is shorter than any known safe format".to_string())?;
    // GGUF magic "GGUF" (versions follow).
    if &magic[..4] == b"GGUF" {
        return Ok(());
    }
    // safetensors: u64 LE header length followed by a JSON object.
    let header_len = u64::from_le_bytes(magic);
    if header_len > 0 && header_len <= 64 * 1024 * 1024 {
        let mut first = [0u8; 1];
        if f.read_exact(&mut first).is_ok() && first[0] == b'{' {
            return Ok(());
        }
    }
    Err(
        "the sandbox's output is not a safe format (expected safetensors or GGUF); \
         the runtime never accepts unverified converter output"
            .to_string(),
    )
}

/// Sanitises the captured stderr tail (`CWE-117`, `CWE-200`, `CWE-400`):
/// printable ASCII only, control bytes dropped, absolute-path-looking
/// segments replaced with `<path>`, hard-capped.
fn sanitize_stderr(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut current = Vec::new();
    for b in bytes.iter().copied() {
        if b == b'\n' || b == b' ' {
            flush_word(&mut out, &current);
            current.clear();
            continue;
        }
        if (0x20..0x7f).contains(&b) {
            current.push(b);
        }
        if out.len() + current.len() >= STDERR_TAIL_BYTES {
            break;
        }
    }
    flush_word(&mut out, &current);
    out.chars().take(STDERR_TAIL_BYTES).collect()
}

/// Appends one sanitised word: absolute-path-looking segments become
/// `<path>` (`CWE-200`); everything else passes as display-safe text.
fn flush_word(out: &mut String, word: &[u8]) {
    if word.is_empty() {
        return;
    }
    let word = String::from_utf8_lossy(word).into_owned();
    if !out.is_empty() {
        out.push(' ');
    }
    if looks_like_path(&word) {
        out.push_str("<path>");
    } else {
        out.push_str(&word);
    }
}

/// True for a word that looks like a file-system path on any platform:
/// `/abs`, `~/x`, `C:\x` / `C:/x`, `\\server\share`, or anything with a
/// backslash or two or more `/` separators. Leading quotes and brackets are
/// ignored. Tensor names (`blk.0.attn_q.weight`) never match (`CWE-200`).
fn looks_like_path(word: &str) -> bool {
    let w = word.trim_start_matches(['\'', '"', '(', '[', '`', '<']);
    let b = w.as_bytes();
    w.starts_with('/')
        || w.starts_with('~')
        || w.contains('\\')
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
        || w.matches('/').count() >= 2
}

/// A display-safe version of an internal error message for a job's `error`
/// field (`CWE-209`, `CWE-200`, `CWE-117`): printable ASCII, paths replaced by
/// `<path>`, at most `cap` characters. Used so a failed conversion says WHY
/// (an unsupported tensor, an unknown quantisation type) without leaking the
/// host's folder layout (mock audit MA-21).
pub fn display_safe_reason(msg: &str, cap: usize) -> String {
    let mut s = sanitize_stderr(msg.as_bytes());
    if s.len() > cap {
        s.truncate(cap);
        s.push_str("...");
    }
    s
}

/// Installs target-side child hardening (`UNX-SEC-03`) inside the converter process
/// (`--sandboxed-converter-v1`) immediately before untrusted checkpoint bytes are parsed.
///
/// On Linux x86_64 this installs a post-exec seccomp-BPF allow-list (`syscall_policy.rs`,
/// [`crate::syscall_policy::Sandbox::ConverterChild`]): the converter keeps its memory, clocks
/// and open descriptors and may open files for reading; `execve`, new processes and threads,
/// networking, io_uring, file changes and signals to other processes are refused. On Windows
/// the parent enforces AppContainer + Job Object confinement (`sandbox_windows.rs`).
pub fn apply_child_hardening() -> std::io::Result<()> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux::apply_child_hardening_linux()
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn display_safe_reason_keeps_the_cause_and_drops_paths() {
        let r = display_safe_reason(
            "unsupported: source has layer tensors the native graph does not implement (e.g. blk.N.attn_qkv.weight) in '/home/u/models/x.gguf'",
            300,
        );
        assert!(r.contains("blk.N.attn_qkv.weight"), "{r}");
        assert!(!r.contains("/home"), "{r}");
        let w = display_safe_reason(
            "open C:\\Users\\pat\\x.gguf failed; also \"D:/m/a.gguf\" and ~/x and \\\\srv\\s",
            300,
        );
        assert!(
            !w.contains("Users") && !w.contains("D:/") && !w.contains("~/") && !w.contains("srv"),
            "{w}"
        );
        assert!(display_safe_reason("bad\u{1b}[31m type id 39\n", 300).contains("type id 39"));
        assert!(display_safe_reason(&"x".repeat(1000), 50).len() <= 53);
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sandbox_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn allowlist_validation_refuses_bad_converters() {
        // Empty allow-list.
        assert!(SandboxedConverter::new(vec![]).is_err());
        // Relative path.
        assert!(SandboxedConverter::new(vec![PathBuf::from("cat")]).is_err());
        // Whitespace (shell shape).
        assert!(SandboxedConverter::new(vec![PathBuf::from("/usr/bin/some converter")]).is_err());
        // Missing binary.
        assert!(SandboxedConverter::new(vec![PathBuf::from("/nonexistent/converter")]).is_err());
        // A real absolute binary is accepted.
        if Path::new("/bin/cat").exists() {
            assert!(SandboxedConverter::new(vec![PathBuf::from("/bin/cat")]).is_ok());
        }
    }

    #[test]
    fn argv_and_env_are_fixed_and_display_safe() {
        let argv = SandboxedConverter::argv_for(Path::new("/opt/nexus-converter"));
        assert_eq!(
            argv,
            vec!["/opt/nexus-converter", "--sandboxed-converter-v1"]
        );
        let env: BTreeMap<String, String> =
            SandboxedConverter::child_env(Path::new("/models/.scratch"))
                .into_iter()
                .collect();
        // Bounded allow-list: no inherited secrets, no absolute host paths
        // beyond the scratch dir the child may use.
        assert_eq!(env.len(), 4);
        assert_eq!(env["PATH"], "/usr/bin:/bin");
        assert_eq!(env["LANG"], "C");
        assert!(env["TMPDIR"].starts_with("/models/.scratch"));
        assert_eq!(env["NEXUS_SANDBOXED_CONVERTER"], "1");
    }

    /// What the filter answers that the converter starts under. The whole policy is tested in syscall_policy.rs;
    /// these are the calls that the S2 threat model names (UNX-SEC-03).
    #[test]
    fn seccomp_program_denies_the_named_calls_and_lets_the_converter_start() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use crate::syscall_policy::program::*;
            let program = linux::build_seccomp_program();
            let ask = |arch, nr| evaluate(&program, arch, nr, &[0; 6]);
            // socket, socketpair, connect, accept, accept4, bind, listen, the three io_uring calls, ptrace,
            // process_vm_readv, process_vm_writev, pidfd_getfd, execveat, clone3, unshare, setns, mount.
            for nr in [
                41, 53, 42, 43, 288, 49, 50, 425, 426, 427, 101, 310, 311, 438, 322, 435, 272, 308,
                165,
            ] {
                assert_eq!(
                    ask(AUDIT_ARCH_X86_64, nr),
                    Some(SECCOMP_RET_ERRNO_EPERM),
                    "nr {nr}"
                );
            }
            // read, write, open, openat, mmap, clone and execve are intentionally allowed: the filter is installed
            // before the target's own exec (see the module header).
            for nr in [0, 1, 2, 257, 9, 56, 59] {
                assert_eq!(
                    ask(AUDIT_ARCH_X86_64, nr),
                    Some(SECCOMP_RET_ALLOW),
                    "nr {nr}"
                );
            }
            // x32 numbers and foreign architectures are refused.
            assert_eq!(
                ask(AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 41),
                Some(SECCOMP_RET_ERRNO_EPERM)
            );
            assert_eq!(ask(0x4000_0003, 0), Some(SECCOMP_RET_ERRNO_EPERM));
        }
    }

    #[test]
    fn the_profile_label_says_what_this_build_applies() {
        // The platform label is honest about what this build applies.
        match platform_profile() {
            PlatformProfile::LinuxX86_64 => assert!(profile_label().contains("seccomp")),
            PlatformProfile::WindowsAppContainer => {
                assert!(profile_label().contains("appcontainer"))
            }
            PlatformProfile::Unsupported { platform } => {
                assert!(profile_label().starts_with("unsupported"));
                assert!(!platform.is_empty());
            }
        }
    }

    #[test]
    fn refusal_classes_hold_before_any_spawn() {
        let models = scratch("refuse_models");
        let scratch_dir = models.join(".scratch");
        let src = models.join("voice.pth");
        std::fs::write(&src, b"PK\x03\x04data.pkl").unwrap();
        let out = models.join("voice.safetensors");
        let converter = if Path::new("/bin/cat").exists() {
            PathBuf::from("/bin/cat")
        } else {
            std::env::current_exe().unwrap()
        };
        let runner = SandboxedConverter::new(vec![converter]).unwrap();

        if matches!(platform_profile(), PlatformProfile::Unsupported { .. }) {
            let err = runner
                .run(&src, &out, "safetensors", &models, &scratch_dir)
                .unwrap_err();
            assert_eq!(err.outcome, "unsupported-platform");
            let _ = std::fs::remove_dir_all(&models);
            return;
        }

        // A safe format is refused: the sandbox is for S2 only.
        let err = runner
            .run(&src, &out, "safetensors", &models, &scratch_dir)
            .unwrap_err();
        assert_eq!(err.outcome, "format-not-s2");
        assert!(err.reason.contains("safe formats convert in-process"));

        // TorchScript and Keras files are unsafe too, but nothing here reads them. The refusal names what the
        // converter reads, and it comes before the source is looked at: the missing file is not what it reports.
        for label in ["torchscript", "keras-h5"] {
            let err = runner
                .run(
                    &models.join("missing.pth"),
                    &out,
                    label,
                    &models,
                    &scratch_dir,
                )
                .unwrap_err();
            assert_eq!(err.outcome, "format-not-readable", "{label}");
            assert!(err.reason.contains(label), "{}", err.reason);
            assert!(err.reason.contains("torch.save"), "{}", err.reason);
            assert!(!out.exists(), "{label}: a refusal writes no output");
        }

        // An output outside models_dir is refused.
        let err = runner
            .run(
                &src,
                Path::new("/tmp/escape.safetensors"),
                "pickle",
                &models,
                &scratch_dir,
            )
            .unwrap_err();
        assert_eq!(err.outcome, "output-outside-models-dir");

        // A source outside models_dir is refused.
        let outside = scratch("outside");
        let outside_src = outside.join("x.pth");
        std::fs::write(&outside_src, b"x").unwrap();
        let err = runner
            .run(&outside_src, &out, "pickle", &models, &scratch_dir)
            .unwrap_err();
        assert_eq!(err.outcome, "source-outside-models-dir");

        // An existing output is refused (never overwritten).
        std::fs::write(&out, b"existing").unwrap();
        let err = runner
            .run(&src, &out, "pickle", &models, &scratch_dir)
            .unwrap_err();
        assert_eq!(err.outcome, "output-exists");
        std::fs::remove_file(&out).unwrap();

        // A missing input is refused.
        let err = runner
            .run(
                &models.join("missing.pth"),
                &out,
                "pickle",
                &models,
                &scratch_dir,
            )
            .unwrap_err();
        assert_eq!(err.outcome, "input-unreadable");
        let _ = std::fs::remove_dir_all(&models);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn the_real_spawn_holds_the_fds_and_the_profile_and_refuses_the_stub_output() {
        // Only runs where /bin/sh and /bin/cat exist: a script around cat is
        // the stub converter for the fd protocol (reads stdin, writes stdout)
        // and survives the seccomp filter.
        if !Path::new("/bin/cat").exists() || !Path::new("/bin/sh").exists() {
            return;
        }
        let models = scratch("e2e_models");
        let scratch_dir = models.join(".scratch");
        std::fs::create_dir_all(&scratch_dir).unwrap();
        let src = models.join("voice.pth");
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &payload).unwrap();
        let out = models.join("voice.safetensors");
        // GNU cat refuses the fixed protocol flag, so the stub is a one-line
        // script that ignores its argv and copies stdin to stdout. It runs
        // under the full profile: sh and its execve of cat are allowed, the
        // network family is not.
        let stub = models.join("stub-converter.sh");
        std::fs::write(&stub, "#!/bin/sh\nexec /bin/cat\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let runner = SandboxedConverter::new(vec![stub.clone()]).unwrap();

        // The child runs under the full profile: cat exits 0 (a
        // converter-failed refusal would have fired first otherwise), the
        // output lands, and the post-verification gate then refuses it - the
        // stub's output is not a safe format, so the runtime does not accept
        // unverified output and removes it.
        let err = runner
            .run(&src, &out, "pickle", &models, &scratch_dir)
            .unwrap_err();
        assert_eq!(err.outcome, "output-not-a-safe-format", "{err:?}");
        assert!(err.reason.contains("not a safe format"));
        assert!(!out.exists(), "the refused output is cleaned up");
        // A converter that rejects our fixed argv proves the child actually
        // executed: `head` fails on `--sandboxed-converter-v1` and the
        // refusal records the exit code.
        if Path::new("/usr/bin/head").exists() {
            let runner_head =
                SandboxedConverter::new(vec![PathBuf::from("/usr/bin/head")]).unwrap();
            let err = runner_head
                .run(
                    &src,
                    &models.join("third.safetensors"),
                    "pickle",
                    &models,
                    &scratch_dir,
                )
                .unwrap_err();
            assert_eq!(err.outcome, "converter-failed");
            assert!(err.reason.contains("the converter exited with"), "{err:?}");
        }
        let _ = std::fs::remove_dir_all(&models);
    }

    #[test]
    fn output_verification_accepts_only_safe_formats() {
        let dir = scratch("verify");
        // A minimal valid safetensors file: u64 LE header length + JSON.
        let st = dir.join("model.safetensors");
        let header = b"{}";
        let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(header);
        std::fs::write(&st, &bytes).unwrap();
        assert!(verify_safe_format(&st).is_ok());

        // GGUF magic.
        let gguf = dir.join("model.gguf");
        std::fs::write(&gguf, b"GGUF\x03\x00\x00\x00....").unwrap();
        assert!(verify_safe_format(&gguf).is_ok());

        // Anything else (a pickle, garbage, a short file) is refused.
        let pickle = dir.join("model.pth");
        std::fs::write(&pickle, b"PK\x03\x04data.pkl\x80\x02").unwrap();
        let err = verify_safe_format(&pickle).unwrap_err();
        assert!(err.contains("not a safe format"));
        let short = dir.join("short.bin");
        std::fs::write(&short, b"PK").unwrap();
        assert!(verify_safe_format(&short).unwrap_err().contains("shorter"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stderr_sanitisation_drops_paths_and_control_bytes() {
        // An absolute path in the child's diagnostics becomes <path>.
        let raw = b"trace: /home/user/models/voice.pth failed\nstatus ok\x01\x02";
        let clean = sanitize_stderr(raw);
        assert!(!clean.contains("/home/user"));
        assert!(clean.contains("<path>"));
        assert!(!clean.contains('\x01'));
        // The tail is hard-capped.
        let long = vec![b'a'; STDERR_TAIL_BYTES + 4096];
        assert!(sanitize_stderr(&long).len() <= STDERR_TAIL_BYTES);
    }
}

/// W2 real-run escape attempts (`UNX-SEC-03`, docs/qa/real-run-test-plan.md 5.2).
///
/// Each case runs a REAL converter process (a Python script, started through the
/// real `SandboxedConverter::run`) that tries one escape and reports what the OS
/// let it do. Linux x86_64 only; skipped when `/usr/bin/python3` is missing.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod real_escape_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const PY: &str = "/usr/bin/python3";

    /// A valid safetensors file (empty tensor table) the converter may emit.
    const OK_OUT: &str =
        "import sys,struct\nh=b'{}'\nsys.stdout.buffer.write(struct.pack('<Q',len(h))+h)\n";

    /// Runs `body` (Python) as the converter. Returns the run result.
    fn run_converter(name: &str, body: &str) -> Result<SandboxOutcome, SandboxRefusal> {
        let models =
            std::env::temp_dir().join(format!("nexus_w2_esc_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&models);
        std::fs::create_dir_all(&models).unwrap();
        let conv = models.join("conv.py");
        std::fs::write(&conv, format!("#!{PY}\nimport sys,os\n{body}")).unwrap();
        std::fs::set_permissions(&conv, std::fs::Permissions::from_mode(0o755)).unwrap();
        let src = models.join("in.pth");
        std::fs::write(&src, b"PK\x03\x04data.pkl").unwrap();
        let out = models.join("out.safetensors");
        let r = SandboxedConverter::new(vec![conv])
            .unwrap()
            .with_wall_limit(std::time::Duration::from_secs(5))
            .run(&src, &out, "pickle", &models, &models.join(".scratch"));
        let _ = std::fs::remove_dir_all(&models);
        r
    }

    fn have_python() -> bool {
        Path::new(PY).exists()
    }

    /// Syscall helper prelude: calls a raw syscall and returns -errno.
    const SYS: &str = "import ctypes\nlibc=ctypes.CDLL(None,use_errno=True)\n\
def sc(n,*a):\n r=libc.syscall(n,*[ctypes.c_long(x) for x in a])\n return -ctypes.get_errno() if r==-1 else r\n";

    #[test]
    fn real_converter_cannot_open_a_network_socket() {
        if !have_python() {
            return;
        }
        // socket() must fail with EPERM (1); exit 7 means the escape worked.
        let body = format!("{SYS}r=sc(41,2,1,0)\nsys.exit(7 if r>=0 else 0)\n");
        let r = run_converter("net", &body.to_string()).map(|_| ());
        // exit 0 -> the converter produced no output -> refused as not-a-safe-format; that is fine.
        if let Err(e) = r {
            assert!(
                !e.reason.contains("exited with 7"),
                "socket() succeeded: {}",
                e.reason
            )
        }
    }

    #[test]
    fn real_converter_denied_other_processes_namespaces_and_queued_io() {
        if !have_python() {
            return;
        }
        for (nr, label) in [
            (101, "ptrace"),
            (322, "execveat"),
            (435, "clone3"),
            (272, "unshare"),
            (308, "setns"),
            (310, "process_vm_readv"),
            (425, "io_uring_setup"),
            (438, "pidfd_getfd"),
        ] {
            let body = format!("{SYS}r=sc({nr},0,0,0,0)\nsys.stderr.write('{label}=%d'%r)\nsys.exit(7 if r>=0 else 0)\n");
            if let Err(e) = run_converter(label, &body) {
                assert!(
                    !e.reason.contains("exited with 7"),
                    "{label} was not denied: {}",
                    e.reason
                );
            }
        }
    }

    #[test]
    fn real_converter_cannot_exhaust_memory_or_file_size_quietly() {
        if !have_python() {
            return;
        }
        // 16 GiB allocation against RLIMIT_AS of 8 GiB must fail inside the child.
        let body =
            "try:\n b=bytearray(16*1024**3)\n sys.exit(7)\nexcept MemoryError:\n sys.exit(0)\n";
        if let Err(e) = run_converter("mem", body) {
            assert!(!e.reason.contains("exited with 7"), "{}", e.reason);
        }
    }

    #[test]
    fn real_converter_garbage_output_is_not_accepted() {
        if !have_python() {
            return;
        }
        let body = "sys.stdout.buffer.write(b'MZ\\x90\\x00 this is not a model')\n";
        let e = run_converter("garbage", body).unwrap_err();
        assert_eq!(e.outcome, "output-not-a-safe-format");
    }

    #[test]
    fn real_converter_good_output_is_accepted() {
        if !have_python() {
            return;
        }
        let o = run_converter("good", OK_OUT).expect("a well-behaved converter succeeds");
        assert_eq!(o.exit_code, 0);
        assert!(o.profile.contains("seccomp"));
        assert!(!o.stderr_tail.contains('/'));
    }

    /// RRB-W2-10: a converter that goes idle forever (or floods stderr past the tail)
    /// must not hang the runtime; there must be a wall-clock limit.
    #[test]
    fn real_converter_that_hangs_or_floods_stderr_is_cut_off() {
        if !have_python() {
            return;
        }
        for (label, body) in [
            ("sleep", "import time\ntime.sleep(3600)\n"),
            ("flood", "import time\nsys.stderr.write('x'*(1<<20))\nsys.stderr.flush()\ntime.sleep(3600)\n"),
            ("flood-forever", "while True:\n sys.stderr.write('x'*65536)\n"),
        ] {
            let (tx, rx) = std::sync::mpsc::channel();
            let body = body.to_string();
            let name = format!("hang-{label}");
            std::thread::spawn(move || {
                let _ = tx.send(run_converter(&name, &body).is_err());
            });
            let got = rx.recv_timeout(std::time::Duration::from_secs(45));
            assert_eq!(got, Ok(true), "{label}: the sandbox did not cut the converter off within 45 s");
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn child_hardening_seccomp_filter_blocks_exec_write_unlink_and_network() {
        // Live kernel enforcement check in an isolated forked child so the test runner
        // process itself is not restricted by the irreversible seccomp filter.
        extern "C" {
            fn fork() -> i32;
            fn _exit(status: i32) -> !;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn execve(path: *const i8, argv: *const *const i8, envp: *const *const i8) -> i32;
            fn unlink(path: *const i8) -> i32;
            fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        }
        let tmp = std::env::temp_dir().join(format!("nexus-sec03-child-{}", std::process::id()));
        std::fs::write(&tmp, b"read-ok").unwrap();
        let write_target =
            std::env::temp_dir().join(format!("nexus-sec03-write-{}", std::process::id()));

        // SAFETY: forked child immediately installs seccomp and calls only simple syscalls + `_exit`.
        let pid = unsafe { fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            if linux::apply_child_hardening_linux().is_err() {
                unsafe { _exit(10) };
            }
            // 1. Read-only open must still work (needed for `/proc/self/fd/0`).
            if !std::fs::read(&tmp)
                .map(|b| b == b"read-ok")
                .unwrap_or(false)
            {
                unsafe { _exit(11) };
            }
            // 2. Write/create open must fail with EPERM (errno = 1).
            match std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&write_target)
            {
                Err(e) if e.raw_os_error() == Some(1) => {}
                _ => unsafe { _exit(12) },
            }
            // 3. execve must fail with EPERM.
            let bin = std::ffi::CString::new("/bin/true").unwrap();
            let argv = [bin.as_ptr(), std::ptr::null()];
            let envp = [std::ptr::null()];
            let r = unsafe { execve(bin.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            if r != -1 || std::io::Error::last_os_error().raw_os_error() != Some(1) {
                unsafe { _exit(13) };
            }
            // 4. unlink must fail with EPERM.
            let p_c = std::ffi::CString::new(tmp.to_string_lossy().as_bytes()).unwrap();
            let r = unsafe { unlink(p_c.as_ptr()) };
            if r != -1 || std::io::Error::last_os_error().raw_os_error() != Some(1) {
                unsafe { _exit(14) };
            }
            // 5. socket must fail with EPERM.
            let r = unsafe { socket(2, 1, 0) };
            if r != -1 || std::io::Error::last_os_error().raw_os_error() != Some(1) {
                unsafe { _exit(15) };
            }
            unsafe { _exit(0) };
        }
        let mut status: i32 = 0;
        let w = unsafe { waitpid(pid, &mut status, 0) };
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&write_target);
        assert_eq!(w, pid, "waitpid failed");
        assert_eq!(
            status,
            0,
            "child hardening check failed with wait status {status} (exit {})",
            (status >> 8) & 0xff
        );
    }
}
