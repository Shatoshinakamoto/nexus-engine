//! `UNX-RUN-03`: isolation profiles for Windows, Linux and macOS.
//!
//! Security: NIST SP 800-53 AC-3, SC-7, CWE-250, CWE-200 (seccomp/rlimit/no-new-privs hardening, fail-closed on enforce errors).
//!
//! The spec (`docs/specs/unx-backend-protocol-and-isolation.md` §3.2, measured
//! by the `UNX-RUN-21` spike) fixes two profile targets - the **CPU parser**
//! (read-only, single inherited handle, no network, no file access, no
//! exec) and the **GPU helper** (network denied before any code runs, read-only
//! model handles, a scratch dir, GPU adapter access) - and names the kernel
//! mechanism per platform. This module is the runtime-side implementation:
//!
//! - the **declared profiles** for all three platforms are pure data, compiled
//!   into every build and answerable on `GET /v1/nexus/isolation`, so the
//!   desktop and the Windows/macOS shells consume the same declarations;
//! - on Linux `x86_64` the layers are **enforced**, not declared:
//!   `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)`, `setrlimit`, a
//!   best-effort `unshare(CLONE_NEWUSER | CLONE_NEWNET)` and a seccomp-cBPF
//!   filter. Which calls a filter refuses is decided in one place for every
//!   sandbox, [`crate::syscall_policy`]. Each helper has a filter **before**
//!   `execve`: the GPU helper's refuses the network, the CPU parser's lets it
//!   read files and change none (its loader has to open libraries). The
//!   parser's full filter would block its own `execve`, so the child installs
//!   it itself at startup via [`self_imprison`] - the self-imprisonment
//!   pattern from the spike. From then on only its memory, its threads, the
//!   clocks and the descriptors that it already has are left to it. Refusals
//!   are `SECCOMP_RET_ERRNO | EPERM`; a filter is installed only after
//!   `PR_SET_NO_NEW_PRIVS`, which cannot be unset.
//! - the supervisor (`UNX-RUN-02`) carries an optional
//!   [`IsolationTarget`] on its spec and applies [`pre_exec_hardening`] at
//!   spawn; the parser's child calls [`self_imprison`] before touching input.
//!
//! Every enforcement failure **aborts the child** (fail closed): a helper that
//! cannot be isolated does not run. The honest split is in the report: layers
//! this build does not enforce carry `enforced: false` and say that they are a
//! design that is not applied. On Windows and macOS no helper runs under these
//! two profiles. What really happens to each helper is in [`helper_isolation`],
//! which the route shows as `helpers`: on Windows some helpers run in an
//! AppContainer of their own (`sandbox_windows.rs`), some are refused, and
//! `nxdb` reads stores without a sandbox.
//!
//! Attribution: the layered design (per-platform helper, no-new-privs plus a
//! seccomp filter, deny by default) was informed by OpenAI Codex's Rust sandbox
//! (<https://github.com/openai/codex>, Apache-2.0) and OpenCode
//! (<https://github.com/anomalyco/opencode>, MIT). No code from either is
//! copied here; see `CREDITS.md` section 2.
//!
//! No absolute path is emitted; layer names and notes are display-safe
//! (`CWE-200`).

use crate::syscall_policy::Sandbox;
use serde::{Deserialize, Serialize};

/// Which profile a helper runs under (spec §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationTarget {
    /// Read-only parser / sandbox converter: no network, no file changes and,
    /// once it has imprisoned itself, no file access and no exec; one
    /// inherited input handle.
    CpuParser,
    /// GPU inference / production helper: network denied before exec,
    /// read-only model handles, scratch dir, GPU adapter access.
    GpuHelper,
}

impl IsolationTarget {
    /// Display-safe name used in reports and layer notes.
    pub fn as_str(self) -> &'static str {
        match self {
            IsolationTarget::CpuParser => "cpu-parser",
            IsolationTarget::GpuHelper => "gpu-helper",
        }
    }

    /// The strictest filter of this profile: what a helper of the profile is
    /// left with while it works on its input.
    pub fn sandbox(self) -> Sandbox {
        match self {
            IsolationTarget::CpuParser => Sandbox::Parser,
            IsolationTarget::GpuHelper => Sandbox::GpuHelper,
        }
    }

    /// The filter that is installed before the helper's own `execve`, so it has
    /// to leave `execve` and the opens of the loader allowed.
    fn sandbox_before_exec(self) -> Sandbox {
        match self {
            IsolationTarget::CpuParser => Sandbox::ReadOnly,
            IsolationTarget::GpuHelper => Sandbox::GpuHelper,
        }
    }
}

/// The three platforms the spec declares profiles for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlatformId {
    Linux,
    Windows,
    Macos,
}

impl PlatformId {
    /// The platform this build runs on (compile-time).
    pub fn current() -> Self {
        if cfg!(target_os = "linux") {
            PlatformId::Linux
        } else if cfg!(target_os = "windows") {
            PlatformId::Windows
        } else {
            PlatformId::Macos
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PlatformId::Linux => "linux",
            PlatformId::Windows => "windows",
            PlatformId::Macos => "macos",
        }
    }
}

/// True when this build enforces the Linux layers (kernel constants are
/// the x86_64 ones; other architectures compile the enforcement out and
/// report it honestly).
pub fn linux_enforced() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

/// Fail-closed gate for spawning a child with an isolation profile: `Err` when this build cannot enforce one.
/// SECURITY: a `SupervisedSpec` with `isolation = Some(..)` used to spawn unhardened and silently on Windows and
/// other non-Linux-x86_64 builds (CWE-636 failing open; NIST SC-39). Callers must refuse the spawn on `Err`.
pub fn require_spawn_hardening(target: Option<IsolationTarget>) -> Result<(), String> {
    match target {
        Some(t) if !linux_enforced() => Err(format!(
            "isolation profile {t:?} requested but this platform cannot enforce it; refusing to spawn unhardened"
        )),
        _ => Ok(()),
    }
}

/// One declared isolation layer with its honest enforcement status.
#[derive(Clone, Debug, Serialize)]
pub struct IsolationLayer {
    /// Display-safe layer name (`no-network`, `no-new-privs`, ...).
    pub name: &'static str,
    /// What the layer does, naming the mechanism (`CWE-200`: no paths).
    pub detail: String,
    /// `true` only when *this build* applies the layer at spawn.
    pub enforced: bool,
    /// The fixed note when the layer is declared but not enforced here.
    pub note: &'static str,
}

/// Note of the layers that the spec designed for Windows and macOS and no code applies.
const NOT_APPLIED: &str =
    "part of the design, not applied: no helper runs under this profile on this system; `helpers` lists what each helper gets";

/// How one helper program runs on this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HelperState {
    /// It starts only inside the operating-system sandbox that `mechanism` names.
    Confined,
    /// It starts like any program of the person: no operating-system sandbox limits it.
    NotConfined,
    /// It is not started, because the sandbox it needs does not exist here (fail closed).
    Refused,
}

/// One row of [`helper_isolation`]. Fixed texts without paths (CWE-200).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct HelperIsolation {
    /// Which helper, in a fixed short name.
    pub helper: &'static str,
    pub state: HelperState,
    /// What confines it, or why it is refused or not confined.
    pub mechanism: &'static str,
}

/// What each helper of the runtime gets on `platform`. `linux_x86_64` is [`linux_enforced`]; `landlock` says whether
/// the kernel has Landlock ([`landlock_abi`] above 0) and counts only there.
///
/// This is a description, not the control: each spawn path checks for itself and refuses on its own. When one of
/// them changes, change its row here.
///
/// SECURITY: a report that calls a helper isolated when it is not would make people trust a protection that is not
/// there (CWE-693, CWE-1059). So the helper that reads stores is listed as not confined wherever that is true.
pub fn helper_isolation(
    platform: PlatformId,
    linux_x86_64: bool,
    landlock: bool,
) -> Vec<HelperIsolation> {
    use HelperState::{Confined, NotConfined, Refused};
    type Row = (HelperState, &'static str);
    const NOT_HERE: Row = (
        Refused,
        "not started here: its sandbox exists only for Linux on x86_64",
    );
    let linux = platform == PlatformId::Linux && linux_x86_64;
    let windows = platform == PlatformId::Windows;
    // Helpers with a sandbox on Linux x86_64 only.
    let linux_only = |text: &'static str| -> Row {
        if linux {
            (Confined, text)
        } else {
            NOT_HERE
        }
    };
    // Helpers that also have an AppContainer of their own on Windows.
    let both = |text: &'static str| -> Row {
        if linux {
            (Confined, text)
        } else if windows {
            (
                Confined,
                "AppContainer without network or other capabilities, in a Job Object (one process, a memory limit, ends with the runtime)",
            )
        } else {
            (
                Refused,
                "not started here: its sandbox exists only for Linux on x86_64 and for Windows",
            )
        }
    };
    let writer: Row = if linux && !landlock {
        (
            Refused,
            "not started here: this kernel has no Landlock, which keeps the changes inside the store",
        )
    } else {
        both("Landlock (changes only inside its store), seccomp filter without network, no-new-privs, resource limits")
    };
    // Reading a store works on every system; the sandbox is an extra that only Linux x86_64 has.
    let reader: Row = if linux {
        (
            Confined,
            "seccomp filter (reads files, changes none, no network), no-new-privs, resource limits",
        )
    } else {
        (
            NotConfined,
            "no operating-system sandbox: it runs with the rights of the person who started the runtime",
        )
    };
    let profile = "seccomp filter without network, no-new-privs, resource limits; it can read and write the person's files";
    let rows: [(&'static str, Row); 11] = [
        (
            "model-converter",
            both("seccomp allow-list while it reads the model file, no-new-privs, resource limits"),
        ),
        (
            "document-converter",
            both("seccomp allow-list while it reads the document, no-new-privs, resource limits"),
        ),
        (
            "page-ocr",
            linux_only("seccomp filter (reads files, changes none, no network), no-new-privs, resource limits"),
        ),
        (
            "dream-verifier",
            linux_only("seccomp allow-list while it reads its request, no-new-privs, resource limits"),
        ),
        ("store-reader", reader),
        ("store-writer", writer),
        ("embodied-memory-reader", reader),
        ("embodied-memory-writer", writer),
        ("external-voice", linux_only(profile)),
        ("voice-clone", linux_only(profile)),
        (
            "service-with-profile",
            linux_only("the profile named in its declaration: seccomp filter, no-new-privs, resource limits"),
        ),
    ];
    rows.into_iter()
        .map(|(helper, (state, mechanism))| HelperIsolation {
            helper,
            state,
            mechanism,
        })
        .collect()
}

/// The declared profile for `platform` and `target` (spec §3.2). Pure
/// data; `enforce_linux` is the compile-time enforcement flag (pass
/// [`linux_enforced`]).
pub fn declared_layers(
    platform: PlatformId,
    target: IsolationTarget,
    enforce_linux: bool,
) -> Vec<IsolationLayer> {
    let linux = platform == PlatformId::Linux;
    let e = enforce_linux && linux;
    match (platform, target) {
        (PlatformId::Linux, IsolationTarget::CpuParser) => vec![
            layer(
                "single-handle-input",
                "the runtime opens the input once O_RDONLY and passes the handle; the child reads it via pread (TOCTOU-free)",
                e,
                "declared for linux; the spawn path passes the handle",
            ),
            layer(
                "no-new-privs",
                "PR_SET_NO_NEW_PRIVS before exec; privilege transitions are impossible for the child and its exec chain",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "die-with-parent",
                "PR_SET_PDEATHSIG(SIGKILL) so the sandbox never outlives the runtime",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "rlimits",
                "RLIMIT_AS 2 GiB, RLIMIT_CPU 600 s, RLIMIT_FSIZE 0 (read-only), RLIMIT_NOFILE 64",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-network",
                "seccomp-cBPF installed BEFORE execve denies socket/socketpair/connect/accept/accept4/bind/listen and io_uring with EPERM",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-file-changes",
                "seccomp-cBPF installed BEFORE execve denies every call that creates, empties, renames, links, removes or re-dates a file, and opens files for reading only",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-other-processes",
                "seccomp-cBPF installed BEFORE execve denies ptrace, process_vm_readv/writev, process_madvise and pidfd_getfd with EPERM",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-kernel-controls",
                "seccomp-cBPF installed BEFORE execve denies namespaces, mounts, kernel keys, bpf, performance events and kernel modules, and typing into the terminal that the runtime was started from (TIOCSTI, TIOCLINUX)",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-extra-file-access",
                "after self-imprisonment an allow-list leaves the child its memory, threads, clocks and the descriptors it already has; opening, naming or looking at any other file answers EPERM",
                e,
                "declared for linux; a helper that imprisons itself has it on the x86_64 build",
            ),
            layer(
                "no-exec",
                "the same allow-list refuses execve/execveat and new processes; it is installed by the child itself after exec (self-imprisonment), because a pre-exec install would block its own execve",
                e,
                "declared for linux; a helper that imprisons itself has it on the x86_64 build",
            ),
            layer(
                "namespace-isolation",
                "best-effort unshare(CLONE_NEWUSER | CLONE_NEWNET); refused harmlessly where unprivileged userns is restricted (Ubuntu 24.04 apparmor) - the seccomp layer holds regardless",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "path-confinement",
                "mount namespace (CLONE_NEWNS) or Landlock where the kernel has it",
                false,
                "kernel-config dependent (ENOSYS without CONFIG_SECURITY_LANDLOCK); never the sole barrier",
            ),
        ],
        (PlatformId::Linux, IsolationTarget::GpuHelper) => vec![
            layer(
                "single-handle-input",
                "model files are opened read-only by the runtime and passed as handles; which other files the helper opens is limited only by path-confinement below",
                e,
                "declared for linux; the spawn path passes the handles",
            ),
            layer(
                "no-new-privs",
                "PR_SET_NO_NEW_PRIVS before exec",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "die-with-parent",
                "PR_SET_PDEATHSIG(SIGKILL) so the sandbox never outlives the runtime",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "rlimits",
                "RLIMIT_CPU 600 s and RLIMIT_NOFILE 256; the profile has no RLIMIT_AS because GPU mappings exceed it, so helpers that compute on the processor add their own (Piper 8 GiB, voice cloning 16 GiB, Tesseract 2 GiB, store writers 4 GiB); a service started with this profile has none",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-network",
                "seccomp-cBPF installed BEFORE execve denies socket/socketpair/connect/accept/accept4/bind/listen and io_uring with EPERM (execve stays allowed so the filter can be applied pre-exec)",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-other-processes",
                "seccomp-cBPF installed BEFORE execve denies ptrace, process_vm_readv/writev, process_madvise and pidfd_getfd with EPERM",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-kernel-controls",
                "seccomp-cBPF installed BEFORE execve denies namespaces, mounts, kernel keys, bpf, performance events and kernel modules, and typing into the terminal that the runtime was started from (TIOCSTI, TIOCLINUX)",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "namespace-isolation",
                "best-effort unshare(CLONE_NEWUSER | CLONE_NEWNET); the seccomp layer holds where it is refused",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "path-confinement",
                "mount namespace (CLONE_NEWNS) or Landlock where the kernel has it, confining the helper to /usr, /lib*, /dev/dri and the read-only model FDs",
                false,
                "kernel-config dependent; opportunistic, never the sole barrier",
            ),
            layer(
                "memory-watchdog",
                "the declared NEXUS_BACKEND_MEMORY_LIMIT_MB and the supervisor's crash book; cgroup v2 where the host provides it",
                false,
                "enforcement is the platform sandbox's job",
            ),
        ],
        (PlatformId::Windows, target) => {
            let mut layers = vec![
                layer(
                    "job-object",
                    "the child runs inside a Job Object: KILL_ON_JOB_CLOSE (it ends with the parent), JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1, JOB_OBJECT_LIMIT_PROCESS_MEMORY and UI restrictions",
                    false,
                    NOT_APPLIED,
                ),
                layer(
                    "handle-allow-list",
                    "only the explicitly inherited handles reach the child (bInheritHandles allow-list); no ambient filesystem rights",
                    false,
                    NOT_APPLIED,
                ),
            ];
            if target == IsolationTarget::CpuParser {
                layers.push(layer(
                    "restricted-token",
                    "Restricted Token / low-integrity AppContainer SID with zero network capabilities (internetClient omitted)",
                    false,
                    NOT_APPLIED,
                ));
                layers.push(layer(
                    "no-network",
                    "AppContainer SID omits internetClient/privateNetworkClientServer capabilities",
                    false,
                    NOT_APPLIED,
                ));
            } else {
                layers.push(layer(
                    "no-network-token",
                    "Windows Filtering Platform / AppContainer no-network token; GPU DXGI/Vulkan adapter access verified compatible with the Restricted Token",
                    false,
                    NOT_APPLIED,
                ));
                layers.push(layer(
                    "no-network",
                    "Windows Filtering Platform / AppContainer no-network token blocks outbound sockets",
                    false,
                    NOT_APPLIED,
                ));
                layers.push(layer(
                    "dacl-scratch",
                    "the job scratch directory is DACL-confined to the helper's token",
                    false,
                    NOT_APPLIED,
                ));
            }
            layers
        }
        (PlatformId::Macos, IsolationTarget::CpuParser) => vec![
            layer(
                "single-handle-input",
                "inherited file descriptors only; the child reads the input handle and nothing else",
                false,
                NOT_APPLIED,
            ),
            layer(
                "rlimits",
                "setrlimit CPU/AS/FSIZE as on Linux (BSD rlimits)",
                false,
                NOT_APPLIED,
            ),
            layer(
                "sandbox-exec",
                "sandbox-exec with the deny-default profile this module declares (allow process execution and inherited-FD I/O only); Apple's deprecation warning is tracked per release",
                false,
                NOT_APPLIED,
            ),
        ],
        (PlatformId::Macos, IsolationTarget::GpuHelper) => vec![
            layer(
                "unprivileged-helper",
                "a separate unprivileged helper process; no ambient rights beyond the declared handles",
                false,
                NOT_APPLIED,
            ),
            layer(
                "no-network",
                "network denied for the helper (sandbox-exec profile or the process type)",
                false,
                NOT_APPLIED,
            ),
            layer(
                "metal-access",
                "Metal device access retained for GPU inference; store handles are read-only",
                false,
                NOT_APPLIED,
            ),
        ],
    }
}

fn layer(name: &'static str, detail: &str, enforced: bool, note: &'static str) -> IsolationLayer {
    IsolationLayer {
        name,
        detail: detail.to_string(),
        enforced,
        note,
    }
}

/// The profile this build actually runs `target` under.
pub fn profile(target: IsolationTarget) -> Vec<IsolationLayer> {
    declared_layers(PlatformId::current(), target, linux_enforced())
}

/// The x86_64 syscall numbers that a helper of this profile is refused while it
/// works on its input, whatever their arguments are (ascending). The groups
/// behind the numbers are in [`crate::syscall_policy`]; for the CPU parser this
/// is every call that is not on its short allow-list.
pub fn denied_syscalls(target: IsolationTarget) -> &'static [u32] {
    target.sandbox().denied()
}

/// The rlimit set the target is spawned with
/// (`resource, current, max` triplets; empty where not declared).
pub fn rlimits(target: IsolationTarget) -> &'static [(i32, u64, u64)] {
    // RLIMIT_CPU=0, RLIMIT_FSIZE=1, RLIMIT_NOFILE=7, RLIMIT_AS=9.
    const PARSER: &[(i32, u64, u64)] =
        &[(9, 2 * GB, 2 * GB), (0, 600, 600), (1, 0, 0), (7, 64, 64)];
    const HELPER: &[(i32, u64, u64)] = &[(0, 600, 600), (7, 256, 256)];
    match target {
        IsolationTarget::CpuParser => PARSER,
        IsolationTarget::GpuHelper => HELPER,
    }
}

const GB: u64 = 1024 * 1024 * 1024;

/// The macOS `sandbox-exec` profile the spec declares (§3.2): deny by
/// default, allow process execution and inherited-FD I/O only. Pure
/// data, available on every platform so the macos shell consumes the
/// same text.
pub fn sandbox_exec_profile() -> &'static str {
    "(version 1)(deny default)(allow process-exec)(allow file-read* (subpath \"/usr/lib\"))(allow file-read* file-write* (subpath \"/dev/fd\"))"
}

/// The Windows Job Object limits the spec declares (§3.2), as
/// display-safe name/detail pairs. Pure data, available on every
/// platform.
pub fn job_object_limits() -> &'static [(&'static str, &'static str)] {
    &[
        (
            "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
            "the job's processes end when the runtime's handle closes",
        ),
        (
            "JOB_OBJECT_LIMIT_ACTIVE_PROCESS",
            "exactly one process per job - no grandchildren",
        ),
        (
            "JOB_OBJECT_LIMIT_PROCESS_MEMORY",
            "the declared memory ceiling, enforced by the kernel",
        ),
        (
            "JOB_OBJECT_LIMIT_UI_RESTRICTIONS",
            "no user-interface privileges for the helper",
        ),
    ]
}

// --- Linux enforcement (x86_64; no libc crate dependency) -------------------

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod linux {
    use crate::syscall_policy::{SockFProg, SockFilter};

    pub const SECCOMP_SET_MODE_FILTER: u64 = 1;
    /// `SECCOMP_FILTER_FLAG_TSYNC`: the filter goes to every thread of the process.
    pub const SECCOMP_FILTER_FLAG_TSYNC: u64 = 1;
    pub const SYS_SECCOMP: i64 = 317;
    pub const SYS_UNSHARE: i64 = 272;
    pub const CLONE_NEWUSER_NET: u64 = 0x1000_0000 | 0x4000_0000;
    pub const PR_SET_PDEATHSIG: i32 = 1;
    pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
    pub const SIGKILL: i32 = 9;

    extern "C" {
        pub fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
        pub fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
        pub fn syscall(number: i64, ...) -> i64;
    }

    #[repr(C)]
    pub struct RLimit {
        pub cur: u64,
        pub max: u64,
    }

    /// Installs `program` as a seccomp filter of this thread, or of every thread
    /// of the process when `all_threads` is set.
    ///
    /// One system call and no allocation, so it may run between `fork` and
    /// `execve` (CWE-364). The caller has set `PR_SET_NO_NEW_PRIVS`, which the
    /// kernel asks for.
    ///
    /// # Errors
    /// The kernel's error. SECURITY: the caller must not go on then (fail
    /// closed, CWE-636).
    pub fn load_filter(program: &[SockFilter], all_threads: bool) -> std::io::Result<()> {
        let prog = SockFProg {
            len: program.len() as u16,
            filter: program.as_ptr(),
        };
        let flags = if all_threads {
            SECCOMP_FILTER_FLAG_TSYNC
        } else {
            0
        };
        // SAFETY: `prog` and the instructions it points to live until the call
        // returns; the kernel copies them.
        match unsafe {
            syscall(
                SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                flags,
                &prog as *const SockFProg,
            )
        } {
            0 => Ok(()),
            // With the flag, a positive answer is the id of a thread that could
            // not take the filter over; no thread has it then.
            1.. => Err(std::io::ErrorKind::ResourceBusy.into()),
            _ => Err(std::io::Error::last_os_error()),
        }
    }

    // --- NXDB-52: Landlock (Linux 5.13+), the store writer's file-system jail -------------------------------------

    pub const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
    pub const SYS_LANDLOCK_ADD_RULE: i64 = 445;
    pub const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;
    /// `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` answers the ABI version.
    pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    /// `LANDLOCK_ACCESS_FS_EXECUTE | READ_FILE | READ_DIR`: what a read-only root allows.
    pub const LANDLOCK_READ: u64 = 1 | 4 | 8;
    /// `O_PATH` (x86_64): a handle that names a folder for a rule, without read or write access to it.
    pub const O_PATH: i32 = 0o10_000_000;
    pub const O_DIRECTORY: i32 = 0o200_000;

    /// `struct landlock_ruleset_attr` (ABI 6 size; smaller ABIs are passed a shorter size).
    #[repr(C)]
    pub struct RulesetAttr {
        pub handled_access_fs: u64,
        pub handled_access_net: u64,
        pub scoped: u64,
    }

    /// `struct landlock_path_beneath_attr` (packed in the kernel ABI).
    #[repr(C, packed)]
    pub struct PathBeneathAttr {
        pub allowed_access: u64,
        pub parent_fd: i32,
    }

    /// Every file-system right a Landlock ABI version knows (handled = denied unless a rule allows it):
    /// v1 EXECUTE..MAKE_SYM (bits 0-12), v2 + REFER (13), v3 + TRUNCATE (14), v5 + IOCTL_DEV (15).
    pub fn landlock_fs_rights(abi: i64) -> u64 {
        match abi {
            ..=0 => 0,
            1 => (1 << 13) - 1,
            2 => (1 << 14) - 1,
            3 | 4 => (1 << 15) - 1,
            _ => (1 << 16) - 1,
        }
    }

    /// The kernel's Landlock ABI version, or 0 when Landlock is missing or disabled.
    pub fn landlock_abi() -> i64 {
        // SAFETY: the documented version query (NULL attr, size 0); no memory is written.
        let v = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        v.max(0)
    }

    /// Builds, in the PARENT, a Landlock ruleset that handles every file-system right of this kernel's ABI (plus TCP
    /// bind / connect from ABI 4 and abstract-socket / signal scoping from ABI 6) and allows reading and executing
    /// under each of `read_roots` and every right under `store`. The returned descriptor is close-on-exec (the
    /// kernel creates it so), so the helper never holds it after `execve`.
    ///
    /// # Errors
    /// `landlock_unavailable` (no Landlock in this kernel), `jail_setup` (a rule could not be added: the jail would
    /// not be the one asked for, so nothing runs). A read root that does not exist is skipped; a missing store is an
    /// error.
    pub fn store_writer_ruleset(
        store: &std::path::Path,
        read_roots: &[std::path::PathBuf],
    ) -> Result<std::os::fd::OwnedFd, &'static str> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::fs::OpenOptionsExt;
        let abi = landlock_abi();
        let fs = landlock_fs_rights(abi);
        if fs == 0 {
            return Err("landlock_unavailable");
        }
        let attr = RulesetAttr {
            handled_access_fs: fs,
            // ABI 4: LANDLOCK_ACCESS_NET_BIND_TCP | CONNECT_TCP (the seccomp filter also denies sockets).
            handled_access_net: if abi >= 4 { 1 | 2 } else { 0 },
            // ABI 6: LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | SIGNAL (no signals to processes outside the jail).
            scoped: if abi >= 6 { 1 | 2 } else { 0 },
        };
        let size: usize = if abi >= 6 {
            24
        } else if abi >= 4 {
            16
        } else {
            8
        };
        // SAFETY: attr is a live, correctly laid out struct of at least `size` bytes.
        let fd = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                size,
                0u32,
            )
        };
        if fd < 0 {
            return Err("landlock_unavailable");
        }
        // SAFETY: the kernel just returned this descriptor to us; nothing else owns it.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let add =
            |dir: &std::path::Path, rights: u64, required: bool| -> Result<(), &'static str> {
                let f = match std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(O_PATH | O_DIRECTORY)
                    .open(dir)
                {
                    Ok(f) => f,
                    Err(_) if !required => return Ok(()),
                    Err(_) => return Err("jail_setup"),
                };
                let rule = PathBeneathAttr {
                    allowed_access: rights & fs,
                    parent_fd: f.as_raw_fd(),
                };
                // SAFETY: rule is a live packed struct; both descriptors are open for the call.
                let r = unsafe {
                    syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset.as_raw_fd(),
                        LANDLOCK_RULE_PATH_BENEATH,
                        &rule as *const PathBeneathAttr,
                        0u32,
                    )
                };
                if r != 0 {
                    return Err("jail_setup");
                }
                Ok(())
            };
        for root in read_roots {
            add(root, LANDLOCK_READ, false)?;
        }
        add(store, fs, true)?;
        Ok(ruleset)
    }

    /// The Landlock ABI from which a ruleset can keep signals inside (Linux 6.12).
    pub const LANDLOCK_ABI_WITH_SIGNAL_SCOPE: i64 = 6;
    /// `LANDLOCK_SCOPE_SIGNAL`: signals reach only processes of the same Landlock domain or of one nested in it.
    const LANDLOCK_SCOPE_SIGNAL: u64 = 2;

    /// Keeps the signals of THIS process, and of every program that it starts, inside its own group of processes. It can
    /// still end its own children. Files, network and abstract sockets are not touched: a voice program may need them.
    /// Returns whether the kernel can do it; without Landlock ABI 6 nothing happens and the answer is `false`.
    ///
    /// Runs between `fork` and `execve`: system calls only, no allocation (CWE-364). `PR_SET_NO_NEW_PRIVS` must be set.
    /// Call it before the limit on open files, because it opens a descriptor for a moment.
    ///
    /// # Errors
    /// The kernel's error when it knows the rule but did not take it. SECURITY: the caller must not go on then (fail
    /// closed, CWE-636).
    pub fn keep_signals_inside() -> std::io::Result<bool> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        if landlock_abi() < LANDLOCK_ABI_WITH_SIGNAL_SCOPE {
            return Ok(false);
        }
        let attr = RulesetAttr {
            handled_access_fs: 0,
            handled_access_net: 0,
            scoped: LANDLOCK_SCOPE_SIGNAL,
        };
        // SAFETY: attr is a live struct of exactly the size passed.
        let fd = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the kernel just returned this descriptor to us; it is closed when `ruleset` is dropped.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        // SECURITY: a helper that was taken over cannot stop the person's other programs (CWE-284, NIST SC-39, AC-6).
        // SAFETY: a plain call with an open descriptor.
        if unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(true)
    }

    /// Installs the target's full filter in THIS process, all threads included.
    /// Aborts on failure (fail closed). Requires `PR_SET_NO_NEW_PRIVS` (set here).
    pub fn install_seccomp(target: crate::isolation::IsolationTarget) {
        // SAFETY: a plain call without pointers.
        if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            std::process::abort();
        }
        let program = crate::syscall_policy::filter(target.sandbox());
        if load_filter(&program, true).is_err() {
            std::process::abort();
        }
    }
}

/// Everything the forked child needs for [`pre_exec_hardening`], built in
/// the parent **before** the fork.
///
/// SECURITY: the code between `fork` and `execve` may only make
/// async-signal-safe calls. Building the seccomp program there allocates,
/// and a malloc lock held by another runtime thread at fork time would
/// hang the child forever (CWE-364, CWE-667). So the program is built here.
pub struct PreExecPlan {
    target: IsolationTarget,
    /// Extra rlimits applied after the target's own (NTI-104: the jailed OCR tool lowers AS/CPU/FSIZE/NOFILE).
    /// Lowering only: a value above the target's hard limit fails the spawn (fail closed).
    extra_rlimits: &'static [(i32, u64, u64)],
    /// The seccomp filter that is installed right before `execve`; every plan has one.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    program: Vec<crate::syscall_policy::SockFilter>,
    /// NXDB-52: a Landlock ruleset built in the parent; the child restricts itself with it before the seccomp
    /// filter (None: no file-system jail).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    landlock: Option<std::os::fd::OwnedFd>,
}

/// Builds the [`PreExecPlan`] for `target`. Call it in the parent, then
/// move the plan into the `pre_exec` closure.
///
/// SECURITY: the CPU parser's plan carries the read-only filter, so a program
/// with that profile reaches no network and changes no file from its first
/// instruction on, also when it never calls [`self_imprison`]. (Until
/// 2026-12-22 such a program had no filter at all, CWE-693.)
pub fn pre_exec_plan(target: IsolationTarget) -> PreExecPlan {
    plan_with(target, target.sandbox_before_exec())
}

/// A [`PreExecPlan`] for a helper that may only READ files (NXDB-39, NTI-104): the target's rlimits, and the
/// [`Sandbox::ReadOnly`] filter. It lets `open` / `openat` through only without a flag that writes, creates or
/// empties a file (CWE-732, NIST SC-39).
pub fn pre_exec_plan_read_only(target: IsolationTarget) -> PreExecPlan {
    plan_with(target, Sandbox::ReadOnly)
}

/// The plan with the target's rlimits and the filter of `sandbox`, which must leave `execve` allowed.
fn plan_with(target: IsolationTarget, sandbox: Sandbox) -> PreExecPlan {
    debug_assert!(
        !sandbox.denied().contains(&59),
        "a filter that comes before execve must allow it"
    );
    PreExecPlan {
        target,
        extra_rlimits: &[],
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        program: crate::syscall_policy::filter(sandbox),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        landlock: None,
    }
}

/// Rlimits the store writer gets on top of its target's (`resource, cur, max`; Linux numbers): 4 GiB of address
/// space (RLIMIT_AS 9), files of at most 1 GiB (RLIMIT_FSIZE 1: the largest file an edit writes is a 64 MiB research
/// checkpoint), 128 open files (RLIMIT_NOFILE 7). CPU stays at the target's 600 s.
pub const STORE_WRITER_RLIMITS: &[(i32, u64, u64)] =
    &[(9, 4 * GB, 4 * GB), (1, GB, GB), (7, 128, 128)];

/// The kernel's Landlock ABI version (0: none, or not Linux x86_64). Reported by the NXDB routes.
pub fn landlock_abi() -> u32 {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux::landlock_abi() as u32
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        0
    }
}

/// Whether every helper's signals stay inside its sandbox on this computer (PRC-75): Linux x86_64 with Landlock ABI 6
/// (Linux 6.12) or later. `false` means that a helper which was taken over could still stop other programs of the person,
/// except for the document parser and the converter, whose own filters refuse every signal to others.
pub fn signals_stay_inside() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux::landlock_abi() >= linux::LANDLOCK_ABI_WITH_SIGNAL_SCOPE
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        false
    }
}

/// The converter's own start path uses the same signal rule; see `keep_signals_inside` in this file.
///
/// # Errors
/// The kernel's error; the spawn must fail then.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn keep_signals_inside() -> std::io::Result<bool> {
    linux::keep_signals_inside()
}

/// NXDB-52: the jail of the `nxdb` helper when it WRITES a store: it may read and execute only under `read_roots`
/// (system library folders and the helper's own folder) and the store, and may create, change, rename or remove
/// files only inside `store` (Landlock path-beneath rules, built here in the parent); plus no-new-privs,
/// die-with-parent, the store-writer rlimits and the [`Sandbox::StoreWriter`] seccomp filter, which leaves the file
/// changes that a writer needs to the Landlock rules.
///
/// # Errors
/// `landlock_unavailable` (the kernel has no Landlock), `jail_setup` (a rule could not be added),
/// `jail_unavailable` (not Linux x86_64). The caller must then refuse the write (fail closed, NIST SC-39, CWE-636).
///
/// # Security
/// Landlock is an unprivileged LSM stacked on DAC: the helper keeps no right it did not have, and loses every file
/// right outside its store (CWE-732, CWE-22 defence in depth, NIST AC-6, SC-39). The ruleset handles every right of
/// the running kernel's ABI, so a right this code does not name is denied, not allowed (deny by default).
pub fn pre_exec_plan_store_writer(
    store: &std::path::Path,
    read_roots: &[std::path::PathBuf],
) -> Result<PreExecPlan, &'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let ruleset = linux::store_writer_ruleset(store, read_roots)?;
        Ok(PreExecPlan {
            // The GPU-helper target only contributes its CPU-time and open-file limits (no RLIMIT_FSIZE 0, which a
            // writer cannot use); the writer's own lower limits follow (STORE_WRITER_RLIMITS).
            target: IsolationTarget::GpuHelper,
            extra_rlimits: STORE_WRITER_RLIMITS,
            landlock: Some(ruleset),
            ..plan_with(IsolationTarget::GpuHelper, Sandbox::StoreWriter)
        })
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (store, read_roots);
        Err("jail_unavailable")
    }
}

impl PreExecPlan {
    /// Adds rlimits (`resource, cur, max`, Linux numbers) applied after the target's own set, e.g. the OCR
    /// tool's `RLIMIT_FSIZE 0` (doc_ocr.rs, NTI-104). Built in the parent, so no allocation happens after fork.
    pub fn with_extra_rlimits(mut self, limits: &'static [(i32, u64, u64)]) -> Self {
        self.extra_rlimits = limits;
        self
    }
}

/// The hardening applied in the parent's `pre_exec` (before `execve`):
/// no-new-privs, die-with-parent, signals kept inside (from Linux 6.12 on), the
/// target's rlimits, the best-effort namespace isolation and the plan's seccomp filter (it allows `execve`).
/// The CPU parser installs its full filter itself via [`self_imprison`]
/// after exec.
///
/// # Errors
/// The OS error of the first hard step that failed. `Command::spawn` then
/// fails, so a helper that cannot be isolated never runs (fail closed,
/// NIST SC-39, CWE-250).
pub fn pre_exec_hardening(plan: &PreExecPlan) -> std::io::Result<()> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use linux::*;
        // SAFETY: plain syscalls in the single-threaded forked child, with
        // pointers to stack data or to the parent-built plan.
        unsafe {
            // Namespace isolation first (best effort; the seccomp layer
            // holds where the kernel refuses).
            let _ = syscall(SYS_UNSHARE, CLONE_NEWUSER_NET);
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if prctl(PR_SET_PDEATHSIG, SIGKILL as u64, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SECURITY: signals stay inside from here on (PRC-75). The store writer's own ruleset below says the same.
            // Older kernels do not know the rule; `GET /v1/nexus/isolation` says so there (`signals_stay_inside`).
            keep_signals_inside()?;
            // SECURITY: target limits first, then the caller's extra (lower) limits (CWE-400, CWE-770).
            for (res, cur, max) in crate::isolation::rlimits(plan.target)
                .iter()
                .chain(plan.extra_rlimits)
            {
                let rl = RLimit {
                    cur: *cur,
                    max: *max,
                };
                if setrlimit(*res, &rl) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // NXDB-52: the file-system jail first (no-new-privs is set above, as Landlock requires); a failure stops
            // the spawn (fail closed).
            if let Some(ruleset) = &plan.landlock {
                use std::os::fd::AsRawFd;
                if syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // SECURITY: the filter comes last, because the steps above need calls that it refuses. No allocation
            // here; the program came from the parent.
            load_filter(&plan.program, false)?;
        }
        Ok(())
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        // SECURITY: fail closed (CWE-636, NIST SC-39): this build cannot apply the hardening, so a spawn that asked
        // for it must not proceed unhardened. (The Windows AppContainer helpers do not come through here; they have
        // their own spawn path in `sandbox_windows.rs`.)
        let _ = (plan.target, plan.extra_rlimits);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process hardening is not enforced on this platform",
        ))
    }
}

/// The CPU parser's self-imprisonment: called by the child at startup,
/// before touching any input. Installs the target's **full** filter on every
/// thread. For the parser that is an allow-list: its own memory, threads and
/// clocks, and reading and writing the descriptors it already has; no other
/// file, no network, no exec, no other process. Every failure aborts - a
/// parser that cannot imprison itself must not read a byte.
///
/// On platforms this build cannot enforce, this **aborts** as well:
/// the caller asked for a guarantee this process cannot give.
pub fn self_imprison(target: IsolationTarget) {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux::install_seccomp(target);
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = target;
        std::process::abort();
    }
}

/// Runs an untrusted binary under OS confinement (`IsolationTarget::CpuParser` rlimits/seccomp/no-new-privs
/// via [`pre_exec_hardening`], its own process group killed on timeout, `env_clear`, private temp cwd,
/// null stdin, and capped stdout/stderr) and returns a [`nexus_sitelearn::code_learn::RunOutcome`]
/// compatible with `nexus_sitelearn::code_learn::really_ran`.
///
/// # Security
/// - CWE-426: requires an absolute path to an existing regular file before clearing `PATH`.
/// - CWE-250 / CWE-400 / CWE-770: Unix `setpgid(0, 0)` + `-pid` `SIGKILL` ensures grandchildren are
///   also terminated when `timeout` expires; `pre_exec_hardening(CpuParser)` caps memory/fds/fsize/cpu.
/// - NIST SC-39 / SC-7: on Linux x86_64 the binary may read files but changes none and reaches no network
///   ([`pre_exec_plan`]); it can still start other programs, which stay under the same filter.
/// - CWE-636: everywhere else the binary is not started ([`require_spawn_hardening`]).
pub fn run_jailed_isolated(
    program: &std::path::Path,
    args: &[&std::ffi::OsStr],
    timeout: std::time::Duration,
) -> std::io::Result<nexus_sitelearn::code_learn::RunOutcome> {
    use std::io::Read;
    use std::process::{Command, Stdio};

    if !program.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "program must be an absolute path (PATH is not consulted under env_clear)",
        ));
    }
    let meta = std::fs::metadata(program)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "program is not a regular file",
        ));
    }
    // SECURITY: without the sandbox the binary does not run (fail closed, CWE-636); before 2026-12-26 Windows would
    // have started it unconfined.
    require_spawn_hardening(Some(IsolationTarget::CpuParser)).map_err(std::io::Error::other)?;

    let cwd = nexus_sitelearn::code_learn::make_temp_dir("isolated-run")
        .map_err(std::io::Error::other)?;
    struct CwdGuard(std::path::PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cwd_guard = CwdGuard(cwd.clone());

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(&cwd)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let plan = pre_exec_plan(IsolationTarget::CpuParser);
        // SAFETY: `pre_exec` runs async-signal-safe `setpgid` + `pre_exec_hardening` before `exec`.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                pre_exec_hardening(&plan)
            });
        }
    }

    let mut child = cmd.spawn()?;
    #[cfg_attr(not(unix), allow(unused_variables))]
    let child_pid = child.id();
    let out = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing stdout pipe"))?;
    let err = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("missing stderr pipe"))?;

    const MAX_OUT: usize = 256 * 1024;
    fn read_cap<R: Read>(mut r: R, cap: usize) -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut capped = false;
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > cap {
                        buf.extend_from_slice(&chunk[..cap - buf.len()]);
                        capped = true;
                        while matches!(r.read(&mut chunk), Ok(k) if k > 0) {}
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (buf, capped)
    }

    let out_handle = std::thread::spawn(move || read_cap(out, MAX_OUT));
    let err_handle = std::thread::spawn(move || read_cap(err, MAX_OUT));

    let start = std::time::Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() > timeout => {
                timed_out = true;
                #[cfg(unix)]
                unsafe {
                    libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
                }
                let _ = child.kill();
                break child.wait().ok();
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(_) => break None,
        }
    };

    let (stdout, stdout_capped) = out_handle.join().unwrap_or_default();
    let (stderr, stderr_capped) = err_handle.join().unwrap_or_default();
    let elapsed_ms = start.elapsed().as_millis() as u64;

    match status {
        Some(s) => Ok(nexus_sitelearn::code_learn::RunOutcome {
            status_code: s.code().unwrap_or(-1),
            success: s.success(),
            stdout,
            stderr,
            stdout_capped,
            stderr_capped,
            elapsed_ms,
            timed_out,
            signaled: !timed_out && s.code().is_none(),
        }),
        None => Err(std::io::Error::other("child did not report a status")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sets that the spec names for the two profiles (§3.2). The whole policy is tested in syscall_policy.rs.
    #[test]
    fn denied_sets_match_the_spec() {
        // Both targets deny the whole network family, and the queues that would get around it.
        for nr in [41u32, 53, 42, 43, 288, 49, 50, 425, 426, 427] {
            assert!(denied_syscalls(IsolationTarget::GpuHelper).contains(&nr));
            assert!(denied_syscalls(IsolationTarget::CpuParser).contains(&nr));
        }
        // The parser additionally denies every way to a file (open, openat, openat2, creat, unlink, unlinkat,
        // truncate, rename, stat) and exec...
        for nr in [2u32, 257, 437, 85, 87, 263, 76, 82, 4, 59, 322] {
            assert!(denied_syscalls(IsolationTarget::CpuParser).contains(&nr));
        }
        // ...while the GPU helper keeps exec (its filter installs
        // pre-exec) and file access (loader, GPU stack).
        assert!(!denied_syscalls(IsolationTarget::GpuHelper).contains(&59));
        assert!(!denied_syscalls(IsolationTarget::GpuHelper).contains(&257));
        // Ascending, deduplicated, deterministic.
        let p = denied_syscalls(IsolationTarget::CpuParser);
        assert!(p.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(p, denied_syscalls(IsolationTarget::CpuParser));
    }

    /// Every plan carries a filter that refuses the network and lets the helper start.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn every_plan_has_a_filter_that_lets_the_helper_start() {
        use crate::syscall_policy::program::*;
        for target in [IsolationTarget::CpuParser, IsolationTarget::GpuHelper] {
            for plan in [pre_exec_plan(target), pre_exec_plan_read_only(target)] {
                let ask = |nr| evaluate(&plan.program, AUDIT_ARCH_X86_64, nr, &[0; 6]);
                assert_eq!(ask(41), Some(SECCOMP_RET_ERRNO_EPERM), "socket");
                assert_eq!(ask(425), Some(SECCOMP_RET_ERRNO_EPERM), "io_uring_setup");
                assert_eq!(ask(59), Some(SECCOMP_RET_ALLOW), "execve");
                assert_eq!(ask(257), Some(SECCOMP_RET_ALLOW), "openat for reading");
            }
        }
    }

    #[test]
    fn spawn_hardening_gate_fails_closed_where_it_cannot_enforce() {
        // No profile asked: always fine. Profile asked: fine only where the Linux layers are enforced.
        assert!(require_spawn_hardening(None).is_ok());
        assert_eq!(
            require_spawn_hardening(Some(IsolationTarget::CpuParser)).is_ok(),
            linux_enforced()
        );
        assert_eq!(
            require_spawn_hardening(Some(IsolationTarget::GpuHelper)).is_ok(),
            linux_enforced()
        );
    }

    #[test]
    fn all_six_profiles_are_declared_with_the_spec_layers() {
        let platforms = [PlatformId::Linux, PlatformId::Windows, PlatformId::Macos];
        for platform in platforms {
            for target in [IsolationTarget::CpuParser, IsolationTarget::GpuHelper] {
                let layers = declared_layers(platform, target, false);
                assert!(
                    !layers.is_empty(),
                    "{platform:?}/{target:?} declares layers"
                );
                // Every layer names itself and carries a detail; every
                // non-enforced layer carries the honest note.
                for l in &layers {
                    assert!(!l.name.is_empty());
                    assert!(l.detail.len() > 10, "{} has a detail", l.name);
                    if !l.enforced {
                        assert!(!l.note.is_empty(), "{} says who owns it", l.name);
                    }
                }
            }
        }
        // The linux parser profile names the three guarantees the row
        // is met by.
        let parser = declared_layers(PlatformId::Linux, IsolationTarget::CpuParser, true);
        let names: Vec<&str> = parser.iter().map(|l| l.name).collect();
        for expected in [
            "no-network",
            "no-file-changes",
            "no-other-processes",
            "no-kernel-controls",
            "no-extra-file-access",
            "no-exec",
            "single-handle-input",
        ] {
            assert!(names.contains(&expected), "{expected} declared");
        }
        // The helper keeps its files and may start programs, and the report
        // does not claim otherwise.
        let helper = declared_layers(PlatformId::Linux, IsolationTarget::GpuHelper, true);
        let names: Vec<&str> = helper.iter().map(|l| l.name).collect();
        for expected in ["no-network", "no-other-processes", "no-kernel-controls"] {
            assert!(names.contains(&expected), "{expected} declared");
        }
        for not_claimed in ["no-file-changes", "no-extra-file-access", "no-exec"] {
            assert!(!names.contains(&not_claimed), "{not_claimed} is not true");
        }
        // When enforced (the x86_64 linux build), everything except the
        // opportunistic confinement is enforced.
        assert!(parser
            .iter()
            .all(|l| l.enforced || l.name == "path-confinement"));
        // The opportunistic confinement stays honestly false everywhere.
        assert!(parser
            .iter()
            .any(|l| l.name == "path-confinement" && !l.enforced));
    }

    #[test]
    fn profile_report_reflects_this_build() {
        let current = PlatformId::current();
        for target in [IsolationTarget::CpuParser, IsolationTarget::GpuHelper] {
            let layers = profile(target);
            assert!(!layers.is_empty());
            let enforced_any = layers.iter().any(|l| l.enforced);
            match current {
                PlatformId::Linux => {
                    // x86_64 linux enforces; other architectures report
                    // honestly.
                    if linux_enforced() {
                        assert!(enforced_any);
                        assert!(layers.iter().all(|l| l.enforced || !l.note.is_empty()));
                    }
                }
                _ => assert!(!enforced_any, "non-linux builds enforce nothing here"),
            }
        }
    }

    /// The report names each helper once and says plainly where a helper is refused or runs without a sandbox.
    #[test]
    fn the_helper_report_never_calls_an_unconfined_helper_confined() {
        use HelperState::*;
        let state = |rows: &[HelperIsolation], name: &str| {
            rows.iter()
                .find(|r| r.helper == name)
                .unwrap_or_else(|| panic!("{name} is listed"))
                .state
        };
        let linux = helper_isolation(PlatformId::Linux, true, true);
        assert!(linux.iter().all(|r| r.state == Confined));
        let mut names: Vec<&str> = linux.iter().map(|r| r.helper).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), linux.len());

        // Without Landlock only the helpers that change a store are refused.
        for r in helper_isolation(PlatformId::Linux, true, false) {
            let expected = if r.helper.ends_with("-writer") {
                Refused
            } else {
                Confined
            };
            assert_eq!(r.state, expected, "{}", r.helper);
        }

        let windows = helper_isolation(PlatformId::Windows, false, false);
        for name in [
            "model-converter",
            "document-converter",
            "store-writer",
            "embodied-memory-writer",
        ] {
            assert_eq!(state(&windows, name), Confined, "{name}");
        }
        for name in [
            "page-ocr",
            "dream-verifier",
            "external-voice",
            "voice-clone",
            "service-with-profile",
        ] {
            assert_eq!(state(&windows, name), Refused, "{name}");
        }

        // Other processors and macOS: nothing is confined, and only reading a store still works.
        for platform in [PlatformId::Linux, PlatformId::Macos] {
            for r in helper_isolation(platform, false, false) {
                let expected = if r.helper.ends_with("-reader") {
                    NotConfined
                } else {
                    Refused
                };
                assert_eq!(r.state, expected, "{platform:?} {}", r.helper);
            }
        }
        for name in ["store-reader", "embodied-memory-reader"] {
            assert_eq!(state(&windows, name), NotConfined, "{name}");
        }
        assert_eq!(
            serde_json::to_value(NotConfined).unwrap(),
            serde_json::json!("not-confined")
        );
    }

    #[test]
    fn windows_and_macos_declarations_carry_their_mechanisms() {
        // Windows: Job Object limits named per the spec, plus the token
        // layers with zero network capabilities.
        let win_parser = declared_layers(PlatformId::Windows, IsolationTarget::CpuParser, false);
        assert!(win_parser.iter().any(|l| l.name == "job-object"));
        assert!(win_parser.iter().any(|l| l.name == "restricted-token"));
        assert!(win_parser.iter().any(|l| l.name == "handle-allow-list"));
        let win_gpu = declared_layers(PlatformId::Windows, IsolationTarget::GpuHelper, false);
        assert!(win_gpu.iter().any(|l| l.name == "no-network-token"));
        assert!(win_gpu.iter().any(|l| l.name == "dacl-scratch"));
        for (name, detail) in job_object_limits() {
            assert!(name.starts_with("JOB_OBJECT_LIMIT"));
            assert!(detail.len() > 10);
        }
        // macOS: the deny-default sandbox profile is pure data, available
        // on every platform.
        let profile_text = sandbox_exec_profile();
        assert!(profile_text.starts_with("(version 1)(deny default)"));
        assert!(profile_text.contains("allow process-exec"));
        let mac_parser = declared_layers(PlatformId::Macos, IsolationTarget::CpuParser, false);
        assert!(mac_parser.iter().any(|l| l.name == "sandbox-exec"));
        let mac_gpu = declared_layers(PlatformId::Macos, IsolationTarget::GpuHelper, false);
        assert!(mac_gpu.iter().any(|l| l.name == "metal-access"));
        assert!(mac_gpu.iter().any(|l| l.name == "no-network"));
    }

    #[test]
    fn rlimits_match_the_profiles() {
        // The parser is read-only: FSIZE 0, small handle budget, AS cap.
        let parser = rlimits(IsolationTarget::CpuParser);
        assert!(parser.iter().any(|&(r, c, _)| r == 1 && c == 0)); // FSIZE
        assert!(parser.iter().any(|&(r, c, _)| r == 9 && c == 2 * GB)); // AS
        assert!(parser.iter().any(|&(r, c, _)| r == 7 && c == 64)); // NOFILE
                                                                    // The GPU helper has no AS cap (GPU mappings) and a larger
                                                                    // handle budget.
        let helper = rlimits(IsolationTarget::GpuHelper);
        assert!(!helper.iter().any(|&(r, _, _)| r == 9));
        assert!(helper.iter().any(|&(r, c, _)| r == 7 && c == 256));
        // Both cap CPU time.
        assert!(rlimits(IsolationTarget::CpuParser)
            .iter()
            .any(|&(r, c, _)| r == 0 && c == 600));
        assert!(rlimits(IsolationTarget::GpuHelper)
            .iter()
            .any(|&(r, c, _)| r == 0 && c == 600));
    }

    #[test]
    fn isolated_runner_rejects_relative_and_kills_timed_out_group() {
        let err = run_jailed_isolated(
            std::path::Path::new("sh"),
            &[],
            std::time::Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        #[cfg(unix)]
        {
            let sh = std::path::Path::new("/bin/sh");
            if sh.is_file() {
                let out = run_jailed_isolated(
                    sh,
                    &[std::ffi::OsStr::new("-c"), std::ffi::OsStr::new("sleep 5")],
                    std::time::Duration::from_millis(80),
                )
                .unwrap();
                assert!(out.timed_out);
                assert!(!out.signaled);
                assert!(!out.success);
            }
        }
    }

    #[test]
    fn store_writer_limits_only_lower() {
        assert!(STORE_WRITER_RLIMITS
            .iter()
            .all(|&(_, c, m)| c == m && c > 0));
    }

    /// NXDB-52 jail check with a real kernel: a shell under the store-writer plan may create, rename and remove files
    /// inside its store, and cannot create, change or remove a file outside it. Skipped (with a note) where the kernel
    /// has no Landlock; there `pre_exec_plan_store_writer` must refuse (fail closed).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn the_store_writer_jail_changes_only_its_store() {
        use std::os::unix::process::CommandExt;
        let base = std::env::temp_dir().join(format!("nxdb52-jail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (store, other) = (base.join("store"), base.join("other"));
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("keep.txt"), "untouched").unwrap();
        let roots: Vec<std::path::PathBuf> = ["/usr", "/bin", "/lib", "/lib64", "/etc"]
            .iter()
            .map(std::path::PathBuf::from)
            .collect();
        if landlock_abi() == 0 {
            assert_eq!(
                pre_exec_plan_store_writer(&store, &roots).err(),
                Some("landlock_unavailable")
            );
            eprintln!("skipped: this kernel has no Landlock (the plan refused, as it must)");
            return;
        }
        let run = |script: &str| {
            let plan = pre_exec_plan_store_writer(&store, &roots).unwrap();
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.arg("-c").arg(script).arg("sh").arg(&store).arg(&other);
            cmd.env_clear()
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            // SAFETY: the closure only makes async-signal-safe syscalls on data built before fork.
            unsafe {
                cmd.pre_exec(move || pre_exec_hardening(&plan));
            }
            cmd.status().unwrap().success()
        };
        // Inside: create, append, rename, hard link, remove: all allowed.
        assert!(run(
            r#"echo a > "$1/a.tmp" && echo b >> "$1/a.tmp" && mv "$1/a.tmp" "$1/a" && ln "$1/a" "$1/b" && rm "$1/b""#
        ));
        assert_eq!(std::fs::read_to_string(store.join("a")).unwrap(), "a\nb\n");
        // Outside: every change refused, the file kept as it was.
        assert!(!run(r#"echo x > "$2/new.txt""#));
        assert!(!run(r#"echo x >> "$2/keep.txt""#));
        assert!(!run(r#": > "$2/keep.txt""#));
        assert!(!run(r#"rm "$2/keep.txt""#));
        assert!(!run(r#"mv "$1/a" "$2/moved""#));
        assert!(!run(r#"ln "$1/a" "$2/linked""#));
        assert!(!run(r#"mkdir "$2/d""#));
        // Reading outside the read roots and the store is refused too (the jail is not only about writes).
        assert!(!run(r#"cat "$2/keep.txt""#));
        assert!(
            !other.join("new.txt").exists()
                && !other.join("moved").exists()
                && !other.join("d").exists()
        );
        assert_eq!(
            std::fs::read_to_string(other.join("keep.txt")).unwrap(),
            "untouched"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
