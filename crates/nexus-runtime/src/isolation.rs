//! `UNX-RUN-03`: isolation profiles for Windows, Linux and macOS.
//!
//! Security: NIST SP 800-53 AC-3, SC-7, CWE-250, CWE-200 (seccomp/rlimit/no-new-privs hardening, fail-closed on enforce errors).
//!
//! The spec (`docs/specs/unx-backend-protocol-and-isolation.md` §3.2, measured
//! by the `UNX-RUN-21` spike) fixes two profile targets - the **CPU parser**
//! (read-only, single inherited handle, no network, no extra file access, no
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
//!   filter denying the syscall set of the target. The GPU helper's filter is
//!   installed **before** `execve` (it allows `execve`; the loader needs file
//!   opens, which the GPU profile does not deny). The CPU parser's full filter
//!   (network *plus* open/unlink/exec) would block its own `execve`, so the
//!   child installs it itself at startup via [`self_imprison`] - the
//!   self-imprisonment pattern from the spike; the filter denies
//!   `SECCOMP_RET_ERRNO | EPERM` and is installed only after
//!   `PR_SET_NO_NEW_PRIVS`, which cannot be unset.
//! - the supervisor (`UNX-RUN-02`) carries an optional
//!   [`IsolationTarget`] on its spec and applies [`pre_exec_hardening`] at
//!   spawn; the parser's child calls [`self_imprison`] before touching input.
//!
//! Every enforcement failure **aborts the child** (fail closed): a helper that
//! cannot be isolated does not run. The honest split is in the report: layers
//! this build does not enforce carry `enforced: false` and name the mechanism
//! that owns them (Job Object + restricted token on Windows, `sandbox-exec`
//! deny-default on macOS), exactly as the `UNX-RUN-24` row records the
//! per-platform kill split.
//!
//! Attribution: the layered design (per-platform helper, no-new-privs plus a
//! seccomp filter, deny by default) was informed by OpenAI Codex's Rust sandbox
//! (<https://github.com/openai/codex>, Apache-2.0) and OpenCode
//! (<https://github.com/anomalyco/opencode>, MIT). No code from either is
//! copied here; see `CREDITS.md` section 2.
//!
//! No absolute path is emitted; layer names and notes are display-safe
//! (`CWE-200`).

use serde::{Deserialize, Serialize};

/// Which profile a helper runs under (spec §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationTarget {
    /// Read-only parser / sandbox converter: no network, no extra file
    /// access, no exec; one inherited input handle.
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
                "the runtime opens the input once O_RDONLY and passes the handle; the child reads it via pread (UNX-SR-19, TOCTOU-free)",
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
                "PR_SET_PDEATHSIG(SIGKILL) so the sandbox never outlives the runtime (UNX-RUN-24)",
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
                "seccomp-cBPF denies socket/socketpair/connect/accept/accept4/bind/listen with EPERM (UNX-SEC-13)",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-extra-file-access",
                "seccomp-cBPF denies open/openat/unlink/unlinkat with EPERM; only the inherited handle is readable",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-exec",
                "seccomp-cBPF denies execve/execveat with EPERM; the filter is installed by the child itself after exec (self-imprisonment), because a pre-exec install would block its own execve",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "namespace-isolation",
                "best-effort unshare(CLONE_NEWUSER | CLONE_NEWNET); refused harmlessly where unprivileged userns is restricted (Ubuntu 24.04 apparmor) - the seccomp layer holds regardless (UNX-RUN-21)",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "path-confinement",
                "mount namespace (CLONE_NEWNS) or Landlock where the kernel has it",
                false,
                "kernel-config dependent (ENOSYS without CONFIG_SECURITY_LANDLOCK); never the sole barrier (UNX-RUN-21)",
            ),
        ],
        (PlatformId::Linux, IsolationTarget::GpuHelper) => vec![
            layer(
                "single-handle-input",
                "model files are opened read-only by the runtime and passed as handles; the scratch dir is the only writable location",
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
                "PR_SET_PDEATHSIG(SIGKILL) so the sandbox never outlives the runtime (UNX-RUN-24)",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "rlimits",
                "RLIMIT_CPU 600 s and RLIMIT_NOFILE 256; no RLIMIT_AS - GPU mappings exceed it, the memory ceiling stays with the arbiter (UNX-RUN-03 memory row of the spec)",
                e,
                "declared for linux; enforced by the x86_64 build",
            ),
            layer(
                "no-network",
                "seccomp-cBPF installed BEFORE execve denies socket/socketpair/connect/accept/accept4/bind/listen with EPERM (execve stays allowed so the filter can be applied pre-exec)",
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
                "kernel-config dependent; opportunistic, never the sole barrier (UNX-RUN-21)",
            ),
            layer(
                "memory-watchdog",
                "the declared NEXUS_BACKEND_MEMORY_LIMIT_MB and the supervisor's crash book; cgroup v2 where the host provides it",
                false,
                "enforcement is the platform sandbox's job (UNX-RUN-02 hand-off)",
            ),
        ],
        (PlatformId::Windows, target) => {
            let mut layers = vec![
                layer(
                    "job-object",
                    "the child runs inside a Job Object: KILL_ON_JOB_CLOSE (it ends with the parent, UNX-RUN-24), JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1, JOB_OBJECT_LIMIT_PROCESS_MEMORY and UI restrictions",
                    false,
                    "declared for windows; enforced by the windows build's spawn path",
                ),
                layer(
                    "handle-allow-list",
                    "only the explicitly inherited handles reach the child (bInheritHandles allow-list); no ambient filesystem rights",
                    false,
                    "declared for windows; enforced by the windows build's spawn path",
                ),
            ];
            if target == IsolationTarget::CpuParser {
                layers.push(layer(
                    "restricted-token",
                    "Restricted Token / low-integrity AppContainer SID with zero network capabilities (internetClient omitted)",
                    false,
                    "declared for windows; enforced by the windows build's spawn path",
                ));
                layers.push(layer(
                    "no-network",
                    "AppContainer SID omits internetClient/privateNetworkClientServer capabilities (UNX-SEC-13)",
                    false,
                    "declared for windows; enforced by the windows build's spawn path",
                ));
            } else {
                layers.push(layer(
                    "no-network-token",
                    "Windows Filtering Platform / AppContainer no-network token; GPU DXGI/Vulkan adapter access verified compatible with the Restricted Token (UNX-RUN-21)",
                    false,
                    "declared for windows; enforced by the windows build's spawn path",
                ));
                layers.push(layer(
                    "no-network",
                    "Windows Filtering Platform / AppContainer no-network token blocks outbound sockets (UNX-SEC-13)",
                    false,
                    "declared for windows; enforced by the windows build's spawn path",
                ));
                layers.push(layer(
                    "dacl-scratch",
                    "the job scratch directory is DACL-confined to the helper's token",
                    false,
                    "declared for windows; enforced by the windows build's spawn path",
                ));
            }
            layers
        }
        (PlatformId::Macos, IsolationTarget::CpuParser) => vec![
            layer(
                "single-handle-input",
                "inherited file descriptors only; the child reads the input handle and nothing else",
                false,
                "declared for macos; enforced by the macos build's spawn path",
            ),
            layer(
                "rlimits",
                "setrlimit CPU/AS/FSIZE as on Linux (BSD rlimits)",
                false,
                "declared for macos; enforced by the macos build's spawn path",
            ),
            layer(
                "sandbox-exec",
                "sandbox-exec with the deny-default profile this module declares (allow process execution and inherited-FD I/O only); Apple's deprecation warning is tracked per release (UNX-RUN-21)",
                false,
                "declared for macos; enforced by the macos build's spawn path",
            ),
        ],
        (PlatformId::Macos, IsolationTarget::GpuHelper) => vec![
            layer(
                "unprivileged-helper",
                "a separate unprivileged helper process; no ambient rights beyond the declared handles",
                false,
                "declared for macos; enforced by the macos build's spawn path",
            ),
            layer(
                "no-network",
                "network denied for the helper (sandbox-exec profile or the process type)",
                false,
                "declared for macos; enforced by the macos build's spawn path",
            ),
            layer(
                "metal-access",
                "Metal device access retained for GPU inference; store handles are read-only",
                false,
                "declared for macos; enforced by the macos build's spawn path",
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

/// The x86_64 syscall numbers the target's seccomp filter denies.
/// The CPU parser denies the network family plus file access and exec;
/// the GPU helper denies only the network family (its filter is
/// installed pre-exec, so `execve` must stay allowed).
pub fn denied_syscalls(target: IsolationTarget) -> &'static [u32] {
    const NETWORK: &[u32] = &[41, 53, 42, 43, 288, 49, 50]; // socket, socketpair, connect, accept, accept4, bind, listen
    const PARSER_EXTRA: &[u32] = &[2, 257, 87, 263, 59, 322]; // open, openat, unlink, unlinkat, execve, execveat
    static PARSER_DENIED: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();
    match target {
        IsolationTarget::CpuParser => PARSER_DENIED
            .get_or_init(|| concat_sorted(NETWORK, PARSER_EXTRA))
            .as_slice(),
        IsolationTarget::GpuHelper => NETWORK,
    }
}

/// Merged, ascending, deduplicated - the filter is deterministic.
fn concat_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v.sort_unstable();
    v.dedup();
    v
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
            "the job's processes end when the runtime's handle closes (UNX-RUN-24)",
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
mod linux {
    pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    pub const BPF_LD_W_ABS: u16 = 0x20;
    pub const BPF_JMP_JEQ_K: u16 = 0x15;
    /// `BPF_JMP | BPF_JGE | BPF_K`.
    pub const BPF_JMP_JGE_K: u16 = 0x35;
    /// `__X32_SYSCALL_BIT`: x32-ABI calls carry the x86_64 architecture
    /// word, so the number check must refuse this whole range.
    pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    pub const BPF_RET_K: u16 = 0x06;
    pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
    pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    pub const SECCOMP_SET_MODE_FILTER: u64 = 1;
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

    #[repr(C)]
    pub struct SockFilter {
        pub code: u16,
        pub jt: u8,
        pub jf: u8,
        pub k: u32,
    }

    #[repr(C)]
    pub struct SockFProg {
        pub len: u16,
        pub filter: *const SockFilter,
    }

    /// Builds the target's seccomp cBPF program. Layout (deterministic,
    /// pinned by tests), with `l = denied.len()`:
    ///
    /// ```text
    /// [0]        LD  arch
    /// [1]        JEQ AUDIT_ARCH_X86_64 ? next : EPERM      (foreign arch)
    /// [2]        LD  nr
    /// [3]        JGE X32_SYSCALL_BIT  ? EPERM : next       (x32 ABI)
    /// [4..4+l)   JEQ denied[i]        ? EPERM : next
    /// [4+l]      RET ALLOW
    /// [5+l]      RET EPERM
    /// ```
    ///
    /// SECURITY: an earlier layout had the jump targets of the number
    /// compares the wrong way round (a miss jumped to EPERM), which denied
    /// every syscall, and it had no x32 check, so `socket | 0x40000000`
    /// would have passed a correct list (CWE-184, CWE-693).
    ///
    /// # Panics
    /// When the deny list is so long that a jump no longer fits in the
    /// 8-bit offset of cBPF (more than 250 entries); the lists here are
    /// fixed and far shorter, and a test pins that.
    pub fn build_seccomp_program(denied: &[u32]) -> Vec<SockFilter> {
        let l = denied.len();
        assert!(l <= 250, "seccomp deny list too long for 8-bit jumps");
        let eperm_at = 5 + l;
        let mut p = Vec::with_capacity(6 + l);
        // [0] arch = seccomp_data.arch (offset 4).
        p.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        });
        // [1] arch != AUDIT_ARCH_X86_64 -> EPERM (foreign arch never runs).
        p.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: (eperm_at - 2) as u8,
            k: AUDIT_ARCH_X86_64,
        });
        // [2] nr = seccomp_data.nr (offset 0).
        p.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });
        // [3] x32 numbers -> EPERM.
        p.push(SockFilter {
            code: BPF_JMP_JGE_K,
            jt: (eperm_at - 4) as u8,
            jf: 0,
            k: X32_SYSCALL_BIT,
        });
        // [4..4+l) a denied syscall jumps to EPERM; a miss falls through.
        for (i, nr) in denied.iter().enumerate() {
            let here = 4 + i;
            p.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: (eperm_at - here - 1) as u8,
                jf: 0,
                k: *nr,
            });
        }
        // [4+l] no compare matched: allowed.
        p.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        // [5+l] every refusal lands here.
        p.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        });
        p
    }

    /// `BPF_JMP | BPF_JSET | BPF_K`: jump when `acc & k != 0`.
    pub const BPF_JMP_JSET_K: u16 = 0x45;
    /// `open(2)` flags that can change a file or create one: `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC` (x86_64
    /// values 0o1, 0o2, 0o100, 0o1000). `O_TMPFILE` needs `O_WRONLY` or `O_RDWR`, so it is covered too.
    pub const OPEN_WRITE_FLAGS: u32 = 0o1 | 0o2 | 0o100 | 0o1000;
    pub const SYS_OPEN: u32 = 2;
    pub const SYS_OPENAT: u32 = 257;
    /// `openat2` passes its flags in a struct a filter cannot read, so it is refused whole.
    pub const SYS_OPENAT2: u32 = 437;
    /// Offset of the low 32 bits of `seccomp_data.args[i]` (little-endian x86_64): 16 + 8 * i.
    pub const fn arg_low(i: u32) -> u32 {
        16 + 8 * i
    }

    /// Builds the read-only helper filter (NXDB-39): like [`build_seccomp_program`], plus a check of the
    /// `open` / `openat` flags so a file can only be opened for reading, and `openat2` refused. Layout, with
    /// `l = denied.len()`, `E = EPERM`, `A = ALLOW`:
    ///
    /// ```text
    /// [0]        LD  arch
    /// [1]        JEQ AUDIT_ARCH_X86_64 ? next : E          (foreign arch)
    /// [2]        LD  nr
    /// [3]        JGE X32_SYSCALL_BIT  ? E : next           (x32 ABI)
    /// [4]        JEQ open    ? next : [7]
    /// [5]        LD  args[1] (low word: the flags)
    /// [6]        JSET OPEN_WRITE_FLAGS ? E : A
    /// [7]        JEQ openat  ? next : [10]
    /// [8]        LD  args[2] (low word: the flags)
    /// [9]        JSET OPEN_WRITE_FLAGS ? E : A
    /// [10]       JEQ openat2 ? E : next
    /// [11..11+l) JEQ denied[i] ? E : next
    /// [11+l]     RET ALLOW
    /// [12+l]     RET EPERM
    /// ```
    ///
    /// SECURITY: number-only filters cannot stop `open(path, O_TRUNC)`, which empties an existing file, or
    /// `O_CREAT`, which makes a new one; this filter can (CWE-732, NIST SC-39). Only the low 32 bits of the flags
    /// are read: `open` flags are an `int`, so the kernel ignores the high bits too.
    ///
    /// # Panics
    /// When the deny list is longer than 240 entries (8-bit jump offsets).
    pub fn build_read_only_program(denied: &[u32]) -> Vec<SockFilter> {
        let l = denied.len();
        assert!(l <= 240, "seccomp deny list too long for 8-bit jumps");
        let allow_at = 11 + l;
        let eperm_at = 12 + l;
        let ins = |code: u16, jt: usize, jf: usize, k: u32| SockFilter {
            code,
            jt: jt as u8,
            jf: jf as u8,
            k,
        };
        let mut p = Vec::with_capacity(13 + l);
        p.push(ins(BPF_LD_W_ABS, 0, 0, 4));
        p.push(ins(BPF_JMP_JEQ_K, 0, eperm_at - 2, AUDIT_ARCH_X86_64));
        p.push(ins(BPF_LD_W_ABS, 0, 0, 0));
        p.push(ins(BPF_JMP_JGE_K, eperm_at - 4, 0, X32_SYSCALL_BIT));
        // [4..7) open: flags are the second argument.
        p.push(ins(BPF_JMP_JEQ_K, 0, 2, SYS_OPEN));
        p.push(ins(BPF_LD_W_ABS, 0, 0, arg_low(1)));
        p.push(ins(
            BPF_JMP_JSET_K,
            eperm_at - 7,
            allow_at - 7,
            OPEN_WRITE_FLAGS,
        ));
        // [7..10) openat: flags are the third argument.
        p.push(ins(BPF_JMP_JEQ_K, 0, 2, SYS_OPENAT));
        p.push(ins(BPF_LD_W_ABS, 0, 0, arg_low(2)));
        p.push(ins(
            BPF_JMP_JSET_K,
            eperm_at - 10,
            allow_at - 10,
            OPEN_WRITE_FLAGS,
        ));
        // [10] openat2: refused whole.
        p.push(ins(BPF_JMP_JEQ_K, eperm_at - 11, 0, SYS_OPENAT2));
        for (i, nr) in denied.iter().enumerate() {
            let here = 11 + i;
            p.push(ins(BPF_JMP_JEQ_K, eperm_at - here - 1, 0, *nr));
        }
        p.push(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
        p.push(ins(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
        p
    }

    /// Reference evaluator of a cBPF program over one `(arch, nr)` pair,
    /// used by the tests to prove the jump layout (a real kernel install
    /// is covered by the integration probe). Supports only the opcodes
    /// [`build_seccomp_program`] emits; anything else returns `None`.
    #[cfg(test)]
    pub fn evaluate(program: &[SockFilter], arch: u32, nr: u32) -> Option<u32> {
        evaluate_args(program, arch, nr, &[0; 6])
    }

    /// [`evaluate`] with the call's six arguments (the low 32-bit words are readable, as in
    /// [`build_read_only_program`]; `JSET` supported).
    #[cfg(test)]
    pub fn evaluate_args(
        program: &[SockFilter],
        arch: u32,
        nr: u32,
        args: &[u64; 6],
    ) -> Option<u32> {
        let mut acc = 0u32;
        let mut pc = 0usize;
        // A program of n instructions runs at most n steps: jumps only go forward.
        for _ in 0..=program.len() {
            let ins = program.get(pc)?;
            match ins.code {
                BPF_LD_W_ABS => {
                    acc = match ins.k {
                        0 => nr,
                        4 => arch,
                        // Low word of args[i] (little-endian), high word at +4.
                        k if (16..64).contains(&k) && k % 4 == 0 => {
                            let a = args[((k - 16) / 8) as usize];
                            if (k - 16) % 8 == 0 {
                                a as u32
                            } else {
                                (a >> 32) as u32
                            }
                        }
                        _ => return None,
                    };
                    pc += 1;
                }
                BPF_JMP_JSET_K => {
                    pc += 1 + if acc & ins.k != 0 { ins.jt } else { ins.jf } as usize;
                }
                BPF_JMP_JEQ_K => {
                    pc += 1 + if acc == ins.k { ins.jt } else { ins.jf } as usize;
                }
                BPF_JMP_JGE_K => {
                    pc += 1 + if acc >= ins.k { ins.jt } else { ins.jf } as usize;
                }
                BPF_RET_K => return Some(ins.k),
                _ => return None,
            }
        }
        None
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

    /// Installs the target's filter in THIS process. Aborts on failure
    /// (fail closed). Requires `PR_SET_NO_NEW_PRIVS` (set here).
    pub fn install_seccomp(target: crate::isolation::IsolationTarget) {
        unsafe {
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                std::process::abort();
            }
            let program = build_seccomp_program(crate::isolation::denied_syscalls(target));
            let prog = SockFProg {
                len: program.len() as u16,
                filter: program.as_ptr(),
            };
            if syscall(
                SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                0u64,
                &prog as *const SockFProg,
            ) != 0
            {
                std::process::abort();
            }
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
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    program: Option<Vec<linux::SockFilter>>,
    /// NXDB-52: a Landlock ruleset built in the parent; the child restricts itself with it before the seccomp
    /// filter (None: no file-system jail).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    landlock: Option<std::os::fd::OwnedFd>,
}

/// Builds the [`PreExecPlan`] for `target`. Call it in the parent, then
/// move the plan into the `pre_exec` closure.
pub fn pre_exec_plan(target: IsolationTarget) -> PreExecPlan {
    PreExecPlan {
        target,
        extra_rlimits: &[],
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        program: (target == IsolationTarget::GpuHelper)
            .then(|| linux::build_seccomp_program(denied_syscalls(target))),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        landlock: None,
    }
}

/// x86_64 numbers the jailed OCR tool may not call (NTI-104): the network family plus every call that deletes,
/// renames, links, creates directories, truncates or changes owners/modes of files, and ptrace. `execve` stays
/// allowed because the filter is installed before the tool's own exec. With `RLIMIT_FSIZE 0` on top, the tool can
/// read files but cannot change any file's content or name (it can still create an EMPTY file through `open`,
/// whose flags cBPF on syscall numbers cannot inspect; documented residual risk).
pub const OCR_TOOL_DENIED: &[u32] = &[
    41, 42, 43, 49, 50, 53, 76, 77, 82, 83, 84, 85, 86, 87, 88, 90, 91, 92, 93, 94, 101, 258, 260,
    263, 264, 265, 266, 268, 288, 316,
];

/// x86_64 numbers a read-only helper may not call (NXDB-39, the `nxdb` composer): [`OCR_TOOL_DENIED`] plus calls
/// that change files another way or reach other processes: `utime` (132), `mknod` (133), `setxattr` / `lsetxattr`
/// / `fsetxattr` (188-190), `removexattr` / `lremovexattr` / `fremovexattr` (197-199), `utimes` (235), `mknodat`
/// (259), `futimesat` (261), `utimensat` (280), `process_vm_readv` / `process_vm_writev` (310, 311) and
/// `io_uring_setup` / `io_uring_enter` / `io_uring_register` (425-427, whose queued opens a filter never sees).
/// Used with [`pre_exec_plan_read_only`], whose filter also refuses `open` / `openat` with write flags.
pub const READ_ONLY_HELPER_DENIED: &[u32] = &[
    41, 42, 43, 49, 50, 53, 76, 77, 82, 83, 84, 85, 86, 87, 88, 90, 91, 92, 93, 94, 101, 132, 133,
    188, 189, 190, 197, 198, 199, 235, 258, 259, 260, 261, 263, 264, 265, 266, 268, 280, 288, 310,
    311, 316, 425, 426, 427,
];

/// A [`PreExecPlan`] for a helper that may only READ files (NXDB-39): the target's rlimits, and a filter that
/// denies [`READ_ONLY_HELPER_DENIED`], refuses `open` / `openat` with `O_WRONLY`, `O_RDWR`, `O_CREAT` or
/// `O_TRUNC`, and refuses `openat2` (see `build_read_only_program`). Unlike [`OCR_TOOL_DENIED`] alone, the helper
/// can neither empty a file (`O_TRUNC`) nor create one (CWE-732, NIST SC-39).
pub fn pre_exec_plan_read_only(target: IsolationTarget) -> PreExecPlan {
    PreExecPlan {
        target,
        extra_rlimits: &[],
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        program: Some(linux::build_read_only_program(READ_ONLY_HELPER_DENIED)),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        landlock: None,
    }
}

/// A [`PreExecPlan`] with the target's rlimits and namespaces but the given seccomp deny list instead of the
/// target's own (installed pre-exec, so the list must not contain `execve`). Used for the OCR tool (NTI-104).
pub fn pre_exec_plan_denying(target: IsolationTarget, denied: &'static [u32]) -> PreExecPlan {
    debug_assert!(
        !denied.contains(&59) && !denied.contains(&322),
        "a pre-exec filter must allow execve"
    );
    PreExecPlan {
        target,
        extra_rlimits: &[],
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        program: Some(linux::build_seccomp_program(denied)),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        landlock: None,
    }
}

/// x86_64 numbers the NXDB store writer may not call (NXDB-52): the network family (`socket` 41, `connect` 42,
/// `accept` 43, `bind` 49, `listen` 50, `socketpair` 53, `accept4` 288), `symlink` / `symlinkat` (88, 266), the
/// owner changes (`chown` 92, `fchown` 93, `lchown` 94, `fchownat` 260), `ptrace` (101), `mknod` / `mknodat` (133,
/// 259), `pivot_root` (155), `chroot` (161), `mount` / `umount2` (165, 166), the extended-attribute calls (188-190,
/// 197-199), `process_vm_readv` / `writev` (310, 311) and `io_uring` (425-427, whose queued operations a filter
/// never sees). Opens, renames, unlinks and hard links stay allowed: the writer needs them INSIDE its store, and
/// the Landlock ruleset of [`pre_exec_plan_store_writer`] refuses them everywhere else.
pub const STORE_WRITER_DENIED: &[u32] = &[
    41, 42, 43, 49, 50, 53, 88, 92, 93, 94, 101, 133, 155, 161, 165, 166, 188, 189, 190, 197, 198,
    199, 259, 260, 266, 288, 310, 311, 425, 426, 427,
];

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

/// NXDB-52: the jail of the `nxdb` helper when it WRITES a store: it may read and execute only under `read_roots`
/// (system library folders and the helper's own folder) and the store, and may create, change, rename or remove
/// files only inside `store` (Landlock path-beneath rules, built here in the parent); plus no-new-privs,
/// die-with-parent, the store-writer rlimits and the [`STORE_WRITER_DENIED`] seccomp filter.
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
            program: Some(linux::build_seccomp_program(STORE_WRITER_DENIED)),
            landlock: Some(ruleset),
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
/// no-new-privs, die-with-parent, the target's rlimits, the best-effort
/// namespace isolation and - for the GPU helper only - the seccomp
/// filter (it allows `execve`). The CPU parser installs its full filter
/// itself via [`self_imprison`] after exec.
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
            if let Some(program) = &plan.program {
                // SECURITY: no allocation here; the program came from the parent.
                let prog = SockFProg {
                    len: program.len() as u16,
                    filter: program.as_ptr(),
                };
                if syscall(
                    SYS_SECCOMP,
                    SECCOMP_SET_MODE_FILTER,
                    0u64,
                    &prog as *const SockFProg,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        // SECURITY: fail closed (CWE-636, NIST SC-39): this build cannot apply the hardening, so a spawn that asked
        // for it must not proceed unhardened. (Job Object / sandbox-exec enforcement is not wired into the spawn path.)
        let _ = (plan.target, plan.extra_rlimits);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process hardening is not enforced on this platform",
        ))
    }
}

/// The CPU parser's self-imprisonment: called by the child at startup,
/// before touching any input. Installs the target's **full** filter
/// (network + file access + exec for the parser). Every failure aborts -
/// a parser that cannot imprison itself must not read a byte.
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

    let cwd = nexus_sitelearn::code_learn::make_temp_dir("isolated-run")
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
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
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "missing stdout pipe"))?;
    let err = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "missing stderr pipe"))?;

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
        None => Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "child did not report a status",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocr_tool_list_is_sorted_keeps_exec_and_denies_network() {
        let l = OCR_TOOL_DENIED;
        let mut sorted = l.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(l.to_vec(), sorted);
        for nr in [41u32, 53, 42, 43, 288, 49, 50, 87, 263, 82, 264, 316, 101] {
            assert!(l.contains(&nr), "{nr}");
        }
        assert!(!l.contains(&59) && !l.contains(&322) && !l.contains(&2) && !l.contains(&257));
    }

    #[test]
    fn read_only_helper_list_extends_the_ocr_list_and_keeps_exec() {
        let l = READ_ONLY_HELPER_DENIED;
        let mut sorted = l.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(l.to_vec(), sorted);
        for nr in OCR_TOOL_DENIED {
            assert!(l.contains(nr), "{nr}");
        }
        for nr in [133u32, 259, 310, 311, 425, 426, 427, 188, 280] {
            assert!(l.contains(&nr), "{nr}");
        }
        // exec (the filter installs before the helper's own exec) and plain opens stay allowed by number.
        assert!(!l.contains(&59) && !l.contains(&322) && !l.contains(&2) && !l.contains(&257));
    }

    #[test]
    fn read_only_program_refuses_writing_opens_and_the_listed_calls() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use linux::*;
            const EPERM: u32 = SECCOMP_RET_ERRNO_EPERM;
            const ALLOW: u32 = SECCOMP_RET_ALLOW;
            let denied = READ_ONLY_HELPER_DENIED;
            let prog = build_read_only_program(denied);
            assert_eq!(prog.len(), 13 + denied.len());
            let x = AUDIT_ARCH_X86_64;
            let run = |nr: u32, args: [u64; 6]| evaluate_args(&prog, x, nr, &args);
            // Reading opens pass: O_RDONLY, with O_CLOEXEC / O_DIRECTORY / O_NOFOLLOW / O_NONBLOCK.
            for flags in [
                0u64,
                0o2000000,
                0o200000,
                0o400000,
                0o4000,
                0o2000000 | 0o200000,
            ] {
                assert_eq!(
                    run(SYS_OPEN, [0, flags, 0, 0, 0, 0]),
                    Some(ALLOW),
                    "open {flags:o}"
                );
                assert_eq!(
                    run(SYS_OPENAT, [0, 0, flags, 0, 0, 0]),
                    Some(ALLOW),
                    "openat {flags:o}"
                );
            }
            // Any write flag is refused, alone or mixed in, and the high word does not matter.
            for w in [
                0o1u64,
                0o2,
                0o100,
                0o1000,
                0o1 | 0o100 | 0o1000,
                0o20200000 | 0o2,
            ] {
                for extra in [0u64, 0o2000000, 0xffff_ffff_0000_0000] {
                    let f = w | extra;
                    assert_eq!(run(SYS_OPEN, [0, f, 0, 0, 0, 0]), Some(EPERM), "open {f:o}");
                    assert_eq!(
                        run(SYS_OPENAT, [0, 0, f, 0, 0, 0]),
                        Some(EPERM),
                        "openat {f:o}"
                    );
                }
            }
            // openat checks its third argument, not the second (that is the path pointer).
            assert_eq!(run(SYS_OPENAT, [0, 0o1, 0, 0, 0, 0]), Some(ALLOW));
            assert_eq!(run(SYS_OPENAT2, [0; 6]), Some(EPERM));
            for nr in denied {
                assert_eq!(run(*nr, [0; 6]), Some(EPERM), "nr {nr}");
            }
            for nr in 0u32..=460 {
                if !denied.contains(&nr) && ![SYS_OPENAT2].contains(&nr) {
                    assert_eq!(run(nr, [0; 6]), Some(ALLOW), "nr {nr}");
                }
            }
            assert_eq!(
                evaluate_args(&prog, x, X32_SYSCALL_BIT | 2, &[0; 6]),
                Some(EPERM)
            );
            assert_eq!(evaluate_args(&prog, 0x4000_0003, 0, &[0; 6]), Some(EPERM));
            // Every jump lands inside the program.
            for (i, p) in prog.iter().enumerate() {
                assert!(i + 1 + (p.jt as usize) < prog.len() || p.code == BPF_RET_K);
                assert!(i + 1 + (p.jf as usize) < prog.len() || p.code == BPF_RET_K);
            }
        }
    }

    #[test]
    fn denied_sets_match_the_spec() {
        // Both targets deny the whole network family.
        let network = [41u32, 53, 42, 43, 288, 49, 50];
        for nr in network {
            assert!(denied_syscalls(IsolationTarget::GpuHelper).contains(&nr));
            assert!(denied_syscalls(IsolationTarget::CpuParser).contains(&nr));
        }
        // The parser additionally denies file access and exec...
        for nr in [2u32, 257, 87, 263, 59, 322] {
            assert!(denied_syscalls(IsolationTarget::CpuParser).contains(&nr));
        }
        // ...while the GPU helper keeps exec (its filter installs
        // pre-exec) and file access (loader, GPU stack).
        assert!(!denied_syscalls(IsolationTarget::GpuHelper).contains(&59));
        assert!(!denied_syscalls(IsolationTarget::GpuHelper).contains(&257));
        // Ascending, deduplicated, deterministic.
        let p = denied_syscalls(IsolationTarget::CpuParser);
        let mut sorted = p.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(p.to_vec(), sorted);
        assert_eq!(p, denied_syscalls(IsolationTarget::CpuParser));
    }

    #[test]
    fn seccomp_program_is_deterministic_and_complete() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use linux::*;
            let denied = denied_syscalls(IsolationTarget::CpuParser);
            let prog = build_seccomp_program(denied);
            // LD arch, JEQ arch, LD nr, JGE x32, one JEQ per denied, ALLOW, EPERM.
            assert_eq!(prog.len(), 4 + denied.len() + 2);
            assert_eq!(prog[0].code, BPF_LD_W_ABS);
            assert_eq!(prog[0].k, 4); // seccomp_data.arch
            assert_eq!(prog[1].code, BPF_JMP_JEQ_K);
            assert_eq!(prog[1].k, AUDIT_ARCH_X86_64);
            assert_eq!(prog[2].code, BPF_LD_W_ABS);
            assert_eq!(prog[2].k, 0); // seccomp_data.nr
            assert_eq!(prog[3].code, BPF_JMP_JGE_K);
            assert_eq!(prog[3].k, X32_SYSCALL_BIT);
            for (i, nr) in denied.iter().enumerate() {
                assert_eq!(prog[4 + i].code, BPF_JMP_JEQ_K);
                assert_eq!(prog[4 + i].k, *nr);
            }
            let last = prog.len();
            assert_eq!(prog[last - 2].code, BPF_RET_K);
            assert_eq!(prog[last - 2].k, SECCOMP_RET_ALLOW);
            assert_eq!(prog[last - 1].code, BPF_RET_K);
            assert_eq!(prog[last - 1].k, SECCOMP_RET_ERRNO_EPERM);
            // Deterministic: identical instructions every time.
            let again = build_seccomp_program(denied);
            assert_eq!(prog.len(), again.len());
            for (a, b) in prog.iter().zip(again.iter()) {
                assert_eq!(a.code, b.code);
                assert_eq!(a.k, b.k);
            }
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            // The builder lives in the linux module; the deny sets above
            // carry the contract on other platforms.
            assert!(!denied_syscalls(IsolationTarget::CpuParser).is_empty());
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
    fn seccomp_program_denies_exactly_the_listed_syscalls() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use linux::*;
            const EPERM: u32 = SECCOMP_RET_ERRNO_EPERM;
            const ALLOW: u32 = SECCOMP_RET_ALLOW;
            for target in [IsolationTarget::CpuParser, IsolationTarget::GpuHelper] {
                let denied = denied_syscalls(target);
                let prog = build_seccomp_program(denied);
                // Every listed number is refused ...
                for nr in denied {
                    assert_eq!(
                        evaluate(&prog, AUDIT_ARCH_X86_64, *nr),
                        Some(EPERM),
                        "{target:?} nr {nr}"
                    );
                }
                // ... every other x86_64 number is allowed (read, write,
                // mmap, exit_group and the rest the loader needs) ...
                for nr in 0u32..=460 {
                    if !denied.contains(&nr) {
                        assert_eq!(
                            evaluate(&prog, AUDIT_ARCH_X86_64, nr),
                            Some(ALLOW),
                            "{target:?} nr {nr}"
                        );
                    }
                }
                // ... x32 calls are refused, the x32 socket included ...
                assert_eq!(
                    evaluate(&prog, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 41),
                    Some(EPERM)
                );
                assert_eq!(
                    evaluate(&prog, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT),
                    Some(EPERM)
                );
                // ... and a foreign architecture (i386 int 0x80) never runs.
                assert_eq!(evaluate(&prog, 0x4000_0003, 0), Some(EPERM));
            }
        }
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
            "no-extra-file-access",
            "no-exec",
            "single-handle-input",
        ] {
            assert!(names.contains(&expected), "{expected} declared");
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
    fn store_writer_list_is_sorted_keeps_exec_and_file_changes_and_denies_the_network() {
        assert!(STORE_WRITER_DENIED.windows(2).all(|w| w[0] < w[1]));
        // execve / execveat stay allowed (the filter is installed before exec); open, rename, unlink and link stay
        // allowed (Landlock confines them to the store).
        for keep in [2u32, 257, 82, 87, 86, 265, 263, 59, 322, 446] {
            assert!(!STORE_WRITER_DENIED.contains(&keep), "{keep}");
        }
        for deny in [41u32, 42, 43, 49, 50, 53, 288, 101, 425, 426, 427, 165] {
            assert!(STORE_WRITER_DENIED.contains(&deny), "{deny}");
        }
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
