// =============================================================================
// File: crates/nexus-runtime/src/syscall_policy.rs
// Purpose: Says which Linux x86_64 system calls each helper sandbox of the runtime refuses, and builds the seccomp
//          filters from that. `isolation.rs` and `sandboxed_converter.rs` install the filters;
//          `GET /v1/nexus/isolation` reports the lists.
// Security controls: CWE-184 (incomplete list of disallowed inputs), CWE-693, NIST SP 800-53 AC-6, SC-39, CM-7:
//   - One place for all sandboxes. Each used to carry its own hand-written list, and each list missed a way around
//     its own rule: the document parser refused `open` and `openat` but not `openat2`, `creat` or `io_uring`, which
//     open the same file (found and fixed 2026-12-22, docs/SECURITY-LOG.md).
//   - Every call that Linux 6.10 knows is in exactly one group, and a unit test proves it against the C library's
//     numbers. A sandbox names groups, so a call cannot be forgotten in one of them.
//   - A call that nobody has put into a group yet is refused everywhere (deny by default).
//   - The document parser and the model converter read files from strangers. Once they have started they get the
//     opposite of a refusal list: only the calls that they need work.
// Inputs:  the sandbox that is asked for. Outputs: call numbers and filter programs. No files, no network.
// Limits:  a filter sees numbers and plain arguments, not what a pointer points to. Which file a path names is the
//          business of the second layer where there is one (Landlock, see isolation.rs).
// Dependencies: none (`libc` in the unit tests, already a dependency of this crate).
// Manual:  docs/files/helper-sandbox-calls.md (every group, why it is refused or left open, how to add a call).
// =============================================================================

use std::ops::RangeInclusive;
use std::sync::OnceLock;

/// The first call number that nobody has put into a group: 463. The highest one below it is `mseal` (462, Linux
/// 6.10). Every sandbox answers `ENOSYS` from here on. That is what an older kernel answers, so a program uses its
/// older way, where `EPERM` would stop some programs.
///
/// To raise it: read what each new call opens, changes or reaches, add it to its group, then move this number. The
/// unit test `every_call_is_in_exactly_one_group` fails until both are done.
pub const FIRST_UNREVIEWED: u32 = 463;

/// Numbers that x86_64 does not hand out, apart from two that only the kernel's own tracing uses. They are answered
/// like the unreviewed ones, because a later kernel may give them a meaning.
pub const UNUSED: RangeInclusive<u32> = 335..=423;

/// Defines the groups and, for the unit tests, one table with the number that the C library gives to each name.
macro_rules! groups {
    ($($(#[$doc:meta])* $group:ident { $($call:ident = $nr:literal),+ $(,)? })+) => {
        $($(#[$doc])* pub const $group: &[u32] = &[$($nr),+];)+
        /// Every group, for the check that no call is missing.
        pub const ALL_GROUPS: &[&[u32]] = &[$($group),+];
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        const NAMED: &[(u32, libc::c_long, &str)] = &[$($(($nr, tests::names::$call, stringify!($call)),)+)+];
    };
}

groups! {
    // --- What a process does with itself. The parser may use these six groups and nothing else. The converter has
    // --- the same six, and the two calls that ask for the size of its input. ----------------------------------------

    /// Its own memory.
    MEMORY {
        SYS_mmap = 9, SYS_mprotect = 10, SYS_munmap = 11, SYS_brk = 12, SYS_mremap = 25, SYS_mincore = 27,
        SYS_madvise = 28, SYS_get_mempolicy = 239, SYS_membarrier = 324, SYS_map_shadow_stack = 453,
    }
    /// Its own threads: waiting for each other and ending. Starting one is [`PROCESSES`].
    THREADS {
        SYS_sched_yield = 24, SYS_exit = 60, SYS_gettid = 186, SYS_futex = 202, SYS_sched_getaffinity = 204,
        SYS_restart_syscall = 219, SYS_exit_group = 231, SYS_set_robust_list = 273, SYS_rseq = 334,
        SYS_futex_waitv = 449, SYS_futex_wake = 454, SYS_futex_wait = 455, SYS_futex_requeue = 456,
    }
    /// How it handles signals that it receives. Sending one is [`STEERING`].
    OWN_SIGNALS {
        SYS_rt_sigaction = 13, SYS_rt_sigprocmask = 14, SYS_rt_sigreturn = 15, SYS_rt_sigpending = 127,
        SYS_rt_sigtimedwait = 128, SYS_rt_sigsuspend = 130, SYS_sigaltstack = 131,
    }
    /// Reading a clock and sleeping.
    CLOCKS {
        SYS_nanosleep = 35, SYS_gettimeofday = 96, SYS_getrusage = 98, SYS_times = 100, SYS_time = 201,
        SYS_clock_gettime = 228, SYS_clock_getres = 229, SYS_clock_nanosleep = 230,
    }
    /// Facts about itself and the machine, and random bytes.
    ABOUT_ITSELF {
        SYS_getpid = 39, SYS_uname = 63, SYS_getrlimit = 97, SYS_sysinfo = 99, SYS_getuid = 102, SYS_getgid = 104,
        SYS_geteuid = 107, SYS_getegid = 108, SYS_getppid = 110, SYS_getcpu = 309, SYS_getrandom = 318,
    }
    /// Reading and writing what is already open: the document that was handed over, and the pipe for the answer.
    OPEN_DESCRIPTORS {
        SYS_read = 0, SYS_write = 1, SYS_close = 3, SYS_fstat = 5, SYS_poll = 7, SYS_lseek = 8, SYS_pread64 = 17,
        SYS_readv = 19, SYS_writev = 20, SYS_ppoll = 271, SYS_preadv = 295,
    }

    // --- What the sandboxes refuse. Which one refuses what: `Sandbox::refused`. --------------------------------------

    /// Network endpoints: making one, connecting it, or waiting for a connection.
    NETWORK {
        SYS_socket = 41, SYS_connect = 42, SYS_accept = 43, SYS_bind = 49, SYS_listen = 50, SYS_socketpair = 53,
        SYS_accept4 = 288,
    }
    /// io_uring: a program writes requests into shared memory and the kernel carries them out. No filter ever sees
    /// those requests, and they can open, create, rename and delete files and make connections. One of these calls
    /// undoes every other rule, so every sandbox refuses all three.
    QUEUED_IO {
        SYS_io_uring_setup = 425, SYS_io_uring_enter = 426, SYS_io_uring_register = 427,
    }
    /// Other processes of the same person: reading or changing their memory, or copying an open file or connection
    /// out of them.
    OTHER_PROCESSES {
        SYS_ptrace = 101, SYS_process_vm_readv = 310, SYS_process_vm_writev = 311, SYS_pidfd_getfd = 438,
        SYS_process_madvise = 440,
    }
    /// Shared memory, semaphores and message queues that programs find by a number or a name instead of a file.
    SHARED_OBJECTS {
        SYS_shmget = 29, SYS_shmat = 30, SYS_shmctl = 31, SYS_semget = 64, SYS_semop = 65, SYS_semctl = 66,
        SYS_shmdt = 67, SYS_msgget = 68, SYS_msgsnd = 69, SYS_msgrcv = 70, SYS_msgctl = 71, SYS_semtimedop = 220,
        SYS_mq_open = 240, SYS_mq_unlink = 241, SYS_mq_timedsend = 242, SYS_mq_timedreceive = 243,
        SYS_mq_notify = 244, SYS_mq_getsetattr = 245,
    }
    /// The two calls that open a file with flags that a filter can read. Some sandboxes let them open for reading.
    PLAIN_OPENS {
        SYS_open = 2, SYS_openat = 257,
    }
    /// The other ways to open or create a file by its path: `creat` always writes, and `openat2` keeps its flags in
    /// memory, where a filter cannot look.
    OTHER_OPENS {
        SYS_creat = 85, SYS_openat2 = 437,
    }
    /// Changes that need no open file: emptying, moving, linking, creating and deleting names, modes and times.
    FILE_CHANGES {
        SYS_truncate = 76, SYS_ftruncate = 77, SYS_rename = 82, SYS_mkdir = 83, SYS_rmdir = 84, SYS_link = 86,
        SYS_unlink = 87, SYS_chmod = 90, SYS_fchmod = 91, SYS_utime = 132, SYS_utimes = 235, SYS_mkdirat = 258,
        SYS_futimesat = 261, SYS_unlinkat = 263, SYS_renameat = 264, SYS_linkat = 265, SYS_fchmodat = 268,
        SYS_utimensat = 280, SYS_renameat2 = 316, SYS_fchmodat2 = 452,
    }
    /// The changes that not even a helper that writes files needs: symbolic links, device files and named pipes,
    /// owners, and extended attributes.
    RARE_FILE_CHANGES {
        SYS_symlink = 88, SYS_chown = 92, SYS_fchown = 93, SYS_lchown = 94, SYS_mknod = 133, SYS_setxattr = 188,
        SYS_lsetxattr = 189, SYS_fsetxattr = 190, SYS_removexattr = 197, SYS_lremovexattr = 198,
        SYS_fremovexattr = 199, SYS_mknodat = 259, SYS_fchownat = 260, SYS_symlinkat = 266,
    }
    /// Starting a program.
    PROGRAMS {
        SYS_execve = 59, SYS_execveat = 322,
    }
    /// Starting a process or a thread.
    PROCESSES {
        SYS_clone = 56, SYS_fork = 57, SYS_vfork = 58, SYS_clone3 = 435,
    }
    /// Parts of the kernel that no helper needs and that attacks on the kernel start from: namespaces, mounts, keys,
    /// tracing, watching files, opening files by a number instead of a path, kernel modules, and settings of the
    /// whole machine.
    KERNEL_CONTROLS {
        SYS_syslog = 103, SYS_uselib = 134, SYS_personality = 135, SYS_vhangup = 153, SYS_modify_ldt = 154,
        SYS_pivot_root = 155, SYS_adjtimex = 159, SYS_chroot = 161, SYS_acct = 163, SYS_settimeofday = 164,
        SYS_mount = 165, SYS_umount2 = 166, SYS_swapon = 167, SYS_swapoff = 168, SYS_reboot = 169,
        SYS_sethostname = 170, SYS_setdomainname = 171, SYS_iopl = 172, SYS_ioperm = 173, SYS_init_module = 175,
        SYS_delete_module = 176, SYS_quotactl = 179, SYS_lookup_dcookie = 212, SYS_clock_settime = 227,
        SYS_kexec_load = 246, SYS_add_key = 248, SYS_request_key = 249, SYS_keyctl = 250, SYS_unshare = 272,
        SYS_perf_event_open = 298, SYS_fanotify_init = 300, SYS_fanotify_mark = 301, SYS_open_by_handle_at = 304,
        SYS_clock_adjtime = 305, SYS_setns = 308, SYS_kcmp = 312, SYS_finit_module = 313,
        SYS_kexec_file_load = 320, SYS_bpf = 321, SYS_userfaultfd = 323, SYS_open_tree = 428,
        SYS_move_mount = 429, SYS_fsopen = 430, SYS_fsconfig = 431, SYS_fsmount = 432, SYS_fspick = 433,
        SYS_mount_setattr = 442, SYS_quotactl_fd = 443,
    }

    // --- What only the parser and the converter are refused. The others leave these open, for the reason given. ------

    /// Memory settings that a helper may want for speed. They touch nobody else.
    MORE_MEMORY {
        SYS_msync = 26, SYS_mlock = 149, SYS_munlock = 150, SYS_mlockall = 151, SYS_munlockall = 152,
        SYS_remap_file_pages = 216, SYS_mbind = 237, SYS_set_mempolicy = 238, SYS_mlock2 = 325,
        SYS_pkey_mprotect = 329, SYS_pkey_alloc = 330, SYS_pkey_free = 331, SYS_set_mempolicy_home_node = 450,
        SYS_mseal = 462,
    }
    /// Work on descriptors that are already open, and new ones that lead nowhere (pipes, timers, files in memory).
    MORE_DESCRIPTORS {
        SYS_ioctl = 16, SYS_pwrite64 = 18, SYS_pipe = 22, SYS_select = 23, SYS_dup = 32, SYS_dup2 = 33,
        SYS_sendfile = 40, SYS_fcntl = 72, SYS_flock = 73, SYS_fsync = 74, SYS_fdatasync = 75, SYS_readahead = 187,
        SYS_io_setup = 206, SYS_io_destroy = 207, SYS_io_getevents = 208, SYS_io_submit = 209, SYS_io_cancel = 210,
        SYS_epoll_create = 213, SYS_fadvise64 = 221, SYS_epoll_wait = 232, SYS_epoll_ctl = 233, SYS_pselect6 = 270,
        SYS_splice = 275, SYS_tee = 276, SYS_sync_file_range = 277, SYS_vmsplice = 278, SYS_epoll_pwait = 281,
        SYS_signalfd = 282, SYS_timerfd_create = 283, SYS_eventfd = 284, SYS_fallocate = 285,
        SYS_timerfd_settime = 286, SYS_timerfd_gettime = 287, SYS_signalfd4 = 289, SYS_eventfd2 = 290,
        SYS_epoll_create1 = 291, SYS_dup3 = 292, SYS_pipe2 = 293, SYS_pwritev = 296, SYS_memfd_create = 319,
        SYS_copy_file_range = 326, SYS_preadv2 = 327, SYS_pwritev2 = 328, SYS_io_pgetevents = 333,
        SYS_close_range = 436, SYS_epoll_pwait2 = 441, SYS_memfd_secret = 447, SYS_cachestat = 451,
    }
    /// Work on a socket. No sandbox lets a helper make one, so there is nothing to use these on.
    SOCKET_WORK {
        SYS_sendto = 44, SYS_recvfrom = 45, SYS_sendmsg = 46, SYS_recvmsg = 47, SYS_shutdown = 48,
        SYS_getsockname = 51, SYS_getpeername = 52, SYS_setsockopt = 54, SYS_getsockopt = 55, SYS_recvmmsg = 299,
        SYS_sendmmsg = 307,
    }
    /// Looking at names, sizes, times and attributes. The loader of every program needs some of them.
    LOOKING {
        SYS_stat = 4, SYS_lstat = 6, SYS_access = 21, SYS_getdents = 78, SYS_getcwd = 79, SYS_chdir = 80,
        SYS_fchdir = 81, SYS_readlink = 89, SYS_umask = 95, SYS_ustat = 136, SYS_statfs = 137, SYS_fstatfs = 138,
        SYS_sysfs = 139, SYS_sync = 162, SYS_getxattr = 191, SYS_lgetxattr = 192, SYS_fgetxattr = 193,
        SYS_listxattr = 194, SYS_llistxattr = 195, SYS_flistxattr = 196, SYS_getdents64 = 217,
        SYS_inotify_init = 253, SYS_inotify_add_watch = 254, SYS_inotify_rm_watch = 255, SYS_newfstatat = 262,
        SYS_readlinkat = 267, SYS_faccessat = 269, SYS_inotify_init1 = 294, SYS_name_to_handle_at = 303,
        SYS_syncfs = 306, SYS_statx = 332, SYS_faccessat2 = 439, SYS_statmount = 457, SYS_listmount = 458,
    }
    /// Signals, priorities, limits and waiting. A helper needs them for itself and its own children, but they also
    /// reach other processes of the same person: a known limit, see the manual.
    STEERING {
        SYS_wait4 = 61, SYS_kill = 62, SYS_setpgid = 109, SYS_setsid = 112, SYS_rt_sigqueueinfo = 129,
        SYS_getpriority = 140, SYS_setpriority = 141, SYS_sched_setparam = 142, SYS_sched_getparam = 143,
        SYS_sched_setscheduler = 144, SYS_sched_getscheduler = 145, SYS_sched_get_priority_max = 146,
        SYS_sched_get_priority_min = 147, SYS_sched_rr_get_interval = 148, SYS_setrlimit = 160, SYS_tkill = 200,
        SYS_sched_setaffinity = 203, SYS_tgkill = 234, SYS_waitid = 247, SYS_ioprio_set = 251,
        SYS_ioprio_get = 252, SYS_migrate_pages = 256, SYS_move_pages = 279, SYS_rt_tgsigqueueinfo = 297,
        SYS_prlimit64 = 302, SYS_sched_setattr = 314, SYS_sched_getattr = 315, SYS_pidfd_send_signal = 424,
        SYS_pidfd_open = 434, SYS_process_mrelease = 448,
    }
    /// Its own rights and settings. Under "no new privileges" they can only be given up.
    OWN_RIGHTS {
        SYS_pause = 34, SYS_getitimer = 36, SYS_alarm = 37, SYS_setitimer = 38, SYS_setuid = 105, SYS_setgid = 106,
        SYS_getpgrp = 111, SYS_setreuid = 113, SYS_setregid = 114, SYS_getgroups = 115, SYS_setgroups = 116,
        SYS_setresuid = 117, SYS_getresuid = 118, SYS_setresgid = 119, SYS_getresgid = 120, SYS_getpgid = 121,
        SYS_setfsuid = 122, SYS_setfsgid = 123, SYS_getsid = 124, SYS_capget = 125, SYS_capset = 126,
        SYS_prctl = 157, SYS_arch_prctl = 158, SYS_set_tid_address = 218, SYS_timer_create = 222,
        SYS_timer_settime = 223, SYS_timer_gettime = 224, SYS_timer_getoverrun = 225, SYS_timer_delete = 226,
        SYS_get_robust_list = 274, SYS_seccomp = 317, SYS_landlock_create_ruleset = 444,
        SYS_landlock_add_rule = 445, SYS_landlock_restrict_self = 446, SYS_lsm_get_self_attr = 459,
        SYS_lsm_set_self_attr = 460, SYS_lsm_list_modules = 461,
    }
    /// Calls that Linux removed or never built. The kernel itself answers that they do not exist.
    GONE {
        SYS__sysctl = 156, SYS_create_module = 174, SYS_get_kernel_syms = 177, SYS_query_module = 178,
        SYS_nfsservctl = 180, SYS_getpmsg = 181, SYS_putpmsg = 182, SYS_afs_syscall = 183, SYS_tuxcall = 184,
        SYS_security = 185, SYS_set_thread_area = 205, SYS_get_thread_area = 211, SYS_epoll_ctl_old = 214,
        SYS_epoll_wait_old = 215, SYS_vserver = 236,
    }
}

// The calls that a rule or a condition below names on its own.
const OPEN: u32 = 2;
const IOCTL: u32 = 16;
const CLONE: u32 = 56;
const PRCTL: u32 = 157;
const TGKILL: u32 = 234;
const OPENAT: u32 = 257;
const NEWFSTATAT: u32 = 262;
const PRLIMIT64: u32 = 302;
const EXECVEAT: u32 = 322;
const STATX: u32 = 332;
const CLONE3: u32 = 435;

/// Every sandbox that the runtime starts a helper in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sandbox {
    /// The document parser and the dream verifier after they imprisoned themselves: memory, threads, clocks, and the
    /// descriptors that are already open. Nothing else works.
    Parser,
    /// A helper that may read files and changes none: `nxdb` reads, the OCR program, and every program with the
    /// parser's profile until it imprisons itself.
    ReadOnly,
    /// The `nxdb` store writer. It creates, renames and deletes files, and Landlock keeps that inside its store.
    StoreWriter,
    /// The speech and voice helpers: no network, no other processes, no kernel controls. Files stay open to them.
    GpuHelper,
    /// The model converter from its start: no network, no other processes, no threads.
    ConverterStart,
    /// The model converter after it hardened itself: like the parser, but it starts no threads, and it can open files
    /// for reading and ask for their size (its input, through `/proc/self/fd`).
    ConverterChild,
}

/// How a sandbox is written down.
#[derive(Clone, Copy, Debug)]
enum Rule {
    /// Every call works but the ones in these groups. For a filter that a program has to start under: which calls a
    /// loader, a C library or an interpreter makes differs from system to system. Such a filter must leave
    /// [`PROGRAMS`] and [`PLAIN_OPENS`] out, or nothing would start.
    AllBut(&'static [&'static [u32]]),
    /// Only the calls in these groups work. For our own code that has started and is about to read a stranger's file.
    Only(&'static [&'static [u32]]),
}

/// What an argument of a call must be, or the call is refused.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code) // only the filter builder reads the values
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    /// None of these bits.
    NoneOf(u32),
    /// This bit.
    Bit(u32),
    /// Exactly this number (32 bits, as the kernel reads an `int`).
    Exactly(u32),
    /// None of these numbers. SECURITY: only the low 32 bits count, as in the kernel. A filter that compared all 64
    /// could be passed by setting a high bit, which the kernel then ignores (as in CVE-2019-10063).
    NotOneOf(&'static [u32]),
    /// No pointer.
    Null,
}

/// `(call number, argument counted from 0, what it must be)`.
type Condition = (u32, u32, Need);

/// `open` flags that can change a file or make one: `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND`. `O_TMPFILE`
/// works only together with one of the first two, so it is covered.
pub const OPEN_WRITE_FLAGS: u32 = 0o1 | 0o2 | 0o100 | 0o1000 | 0o2000;
/// `CLONE_THREAD`: the new task is a thread of this process, not a process that could outlive it.
const CLONE_THREAD: u32 = 0x0001_0000;
/// `PR_SET_NAME`: a thread gives itself a name.
const PR_SET_NAME: u32 = 15;

/// `ioctl` requests that type into a terminal: `TIOCSTI`, and `TIOCLINUX`, whose paste does the same on a console.
const TYPING_REQUESTS: &[u32] = &[0x5412, 0x541C];

/// For every sandbox that leaves `ioctl` open. SECURITY: a runtime that was started in a terminal shares that terminal
/// with its helpers. A helper that types a command into it has the person's shell run that command, outside of every
/// sandbox, as soon as the runtime ends (the way out of CVE-2017-5226; CWE-693).
const NO_TYPING: Condition = (IOCTL, 1, Need::NotOneOf(TYPING_REQUESTS));

/// Files open for reading only. SECURITY: a list of numbers alone cannot stop `open(path, O_TRUNC)`, which empties an
/// existing file, or `O_CREAT`, which makes a new one (CWE-732).
const READING_OPENS: &[Condition] = &[
    // open(path, flags, mode) and openat(folder, path, flags, mode)
    (OPEN, 1, Need::NoneOf(OPEN_WRITE_FLAGS)),
    (OPENAT, 2, Need::NoneOf(OPEN_WRITE_FLAGS)),
];

impl Sandbox {
    /// All of them, for the checks that hold everywhere.
    pub const ALL: [Sandbox; 6] = [
        Sandbox::Parser,
        Sandbox::ReadOnly,
        Sandbox::StoreWriter,
        Sandbox::GpuHelper,
        Sandbox::ConverterStart,
        Sandbox::ConverterChild,
    ];

    fn rule(self) -> Rule {
        match self {
            Sandbox::Parser => Rule::Only(&[
                MEMORY,
                THREADS,
                OWN_SIGNALS,
                CLOCKS,
                ABOUT_ITSELF,
                OPEN_DESCRIPTORS,
            ]),
            Sandbox::ReadOnly => Rule::AllBut(&[
                NETWORK,
                QUEUED_IO,
                OTHER_PROCESSES,
                SHARED_OBJECTS,
                OTHER_OPENS,
                FILE_CHANGES,
                RARE_FILE_CHANGES,
                KERNEL_CONTROLS,
            ]),
            Sandbox::StoreWriter => Rule::AllBut(&[
                NETWORK,
                QUEUED_IO,
                OTHER_PROCESSES,
                SHARED_OBJECTS,
                RARE_FILE_CHANGES,
                KERNEL_CONTROLS,
            ]),
            // Shared memory stays open: GPU drivers may use it between their own processes.
            Sandbox::GpuHelper => {
                Rule::AllBut(&[NETWORK, QUEUED_IO, OTHER_PROCESSES, KERNEL_CONTROLS])
            }
            Sandbox::ConverterStart => Rule::AllBut(&[
                NETWORK,
                QUEUED_IO,
                OTHER_PROCESSES,
                KERNEL_CONTROLS,
                &[EXECVEAT, CLONE3],
            ]),
            Sandbox::ConverterChild => Rule::Only(&[
                MEMORY,
                THREADS,
                OWN_SIGNALS,
                CLOCKS,
                ABOUT_ITSELF,
                OPEN_DESCRIPTORS,
                &[NEWFSTATAT, STATX],
            ]),
        }
    }

    /// The only calls that work with any argument, for a sandbox that refuses by default (ascending); `None` for a
    /// sandbox that allows by default.
    pub fn allowed_only(self) -> Option<&'static [u32]> {
        static LISTS: [OnceLock<Vec<u32>>; Sandbox::ALL.len()] =
            [const { OnceLock::new() }; Sandbox::ALL.len()];
        match self.rule() {
            Rule::Only(groups) => Some(LISTS[self as usize].get_or_init(|| sorted(groups))),
            Rule::AllBut(_) => None,
        }
    }

    /// The call numbers that the sandbox refuses whatever their arguments are: ascending, each one once. The numbers
    /// from [`FIRST_UNREVIEWED`] on and [`UNUSED`] come on top, in every sandbox.
    ///
    /// Built on first use: in the parent, or in a helper that has only just started, never between `fork` and
    /// `execve` (building it allocates memory, CWE-364).
    pub fn denied(self) -> &'static [u32] {
        static LISTS: [OnceLock<Vec<u32>>; Sandbox::ALL.len()] =
            [const { OnceLock::new() }; Sandbox::ALL.len()];
        LISTS[self as usize].get_or_init(|| match self.rule() {
            Rule::AllBut(groups) => sorted(groups),
            Rule::Only(groups) => {
                let allowed = groups.concat();
                let conditions = self.conditions(0);
                let mut rest = sorted(ALL_GROUPS);
                rest.retain(|nr| !allowed.contains(nr) && !conditions.iter().any(|c| c.0 == *nr));
                rest
            }
        })
    }

    /// The calls that work only with certain arguments. `own_pid` is the process that the filter is for.
    fn conditions(self, own_pid: u32) -> Vec<Condition> {
        let own_process_only = [
            // SECURITY: a signal goes to this process only. `abort` sends one to itself. Any other could stop the
            // runtime (CWE-400).
            (TGKILL, 0, Need::Exactly(own_pid)),
            // SECURITY: prlimit64 reads limits when its third argument is empty, and changes them otherwise.
            (PRLIMIT64, 2, Need::Null),
        ];
        match self {
            Sandbox::ReadOnly => [READING_OPENS, &[NO_TYPING]].concat(),
            Sandbox::ConverterChild => [READING_OPENS, &own_process_only].concat(),
            Sandbox::Parser => {
                let threads = [
                    // SECURITY: threads yes (the PDF reader works with several), processes no: a child process would
                    // have its own limits and would live on when the parser is stopped (CWE-400).
                    (CLONE, 0, Need::Bit(CLONE_THREAD)),
                    // SECURITY: only a thread's name. Other options would, for example, take back the setting that
                    // ends the parser together with the runtime.
                    (PRCTL, 0, Need::Exactly(PR_SET_NAME)),
                ];
                [threads, own_process_only].concat()
            }
            Sandbox::StoreWriter | Sandbox::GpuHelper | Sandbox::ConverterStart => vec![NO_TYPING],
        }
    }
}

/// The members of `groups`, ascending, each one once.
fn sorted(groups: &[&[u32]]) -> Vec<u32> {
    let mut all = groups.concat();
    all.sort_unstable();
    all.dedup();
    all
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use program::{filter, SockFProg, SockFilter};

/// The filter programs (classic BPF, as `seccomp(2)` takes them).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod program {
    use super::*;

    /// The architecture word of x86_64. x32 programs carry it too, see [`X32_SYSCALL_BIT`].
    pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    /// `__X32_SYSCALL_BIT`: set in the call numbers of the x32 ABI, which reach the same kernel functions.
    pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    pub const BPF_LD_W_ABS: u16 = 0x20;
    pub const BPF_JMP_JEQ_K: u16 = 0x15;
    pub const BPF_JMP_JGE_K: u16 = 0x35;
    pub const BPF_JMP_JSET_K: u16 = 0x45;
    pub const BPF_RET_K: u16 = 0x06;
    /// `SECCOMP_RET_ALLOW`.
    pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    /// `SECCOMP_RET_ERRNO | EPERM`: "not permitted".
    pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
    /// `SECCOMP_RET_ERRNO | ENOSYS`: "no such call".
    pub const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x0005_0026;

    /// One instruction, `struct sock_filter`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SockFilter {
        pub code: u16,
        pub jt: u8,
        pub jf: u8,
        pub k: u32,
    }

    /// A program for the kernel, `struct sock_fprog`.
    #[repr(C)]
    pub struct SockFProg {
        pub len: u16,
        pub filter: *const SockFilter,
    }

    /// Where a compare goes on.
    #[derive(Clone, Copy)]
    enum To {
        Next,
        /// Over this many steps.
        Skip(usize),
        Allow,
        /// `EPERM`.
        Refuse,
        /// `ENOSYS`.
        NoSuchCall,
    }

    /// One step of a filter: load a word of `struct seccomp_data`, or compare the loaded word and go on at the first
    /// place when that is true and at the second when it is not.
    #[derive(Clone, Copy)]
    enum Step {
        Load(u32),
        Equal(u32, To, To),
        AtLeast(u32, To, To),
        AnyBit(u32, To, To),
    }

    /// Offsets in `struct seccomp_data`: the call number, the architecture, and argument `i` (low word first).
    const NUMBER: u32 = 0;
    const ARCHITECTURE: u32 = 4;
    const fn argument(i: u32) -> u32 {
        16 + 8 * i
    }

    /// The filter of `sandbox`. Where it names a process, that is the one that calls this function: the parser and the
    /// converter build their full filter themselves. The filters that a parent builds for its child name none.
    ///
    /// # Panics
    /// When a jump does not fit into the 8 bits that classic BPF has. The lists are fixed and shorter, and a unit
    /// test builds every filter.
    pub fn filter(sandbox: Sandbox) -> Vec<SockFilter> {
        use Step::*;
        use To::*;
        let mut steps = vec![
            // SECURITY: a 32-bit call (`int 0x80`) has other numbers, so it is refused before any number is read.
            Load(ARCHITECTURE),
            Equal(AUDIT_ARCH_X86_64, Next, Refuse),
            // SECURITY: x32 calls carry the same architecture word and would slip past the numbers below (CWE-184).
            Load(NUMBER),
            AtLeast(X32_SYSCALL_BIT, Refuse, Next),
            // SECURITY: calls that nobody has looked at yet do not exist here (deny by default). This also covers
            // 512 to 547, which kernels before Linux 5.4 took for x32 calls, `execve` and `ptrace` among them
            // (seccomp(2)).
            AtLeast(FIRST_UNREVIEWED, NoSuchCall, Next),
            AtLeast(*UNUSED.end() + 1, Skip(1), Next),
            AtLeast(*UNUSED.start(), NoSuchCall, Next),
        ];
        // Every way out of a condition is an answer, so the steps after it find the call number still loaded.
        for (call, arg, need) in sandbox.conditions(std::process::id()) {
            let low = Load(argument(arg));
            match need {
                Need::NoneOf(bits) => {
                    steps.extend([Equal(call, Next, Skip(2)), low, AnyBit(bits, Refuse, Allow)])
                }
                Need::Bit(bit) => {
                    steps.extend([Equal(call, Next, Skip(2)), low, AnyBit(bit, Allow, Refuse)])
                }
                Need::Exactly(n) => {
                    steps.extend([Equal(call, Next, Skip(2)), low, Equal(n, Allow, Refuse)])
                }
                Need::NotOneOf(numbers) => {
                    steps.extend([Equal(call, Next, Skip(numbers.len() + 1)), low]);
                    // Every number is compared in turn; what is none of them is fine.
                    let last = numbers.len() - 1;
                    steps.extend(
                        numbers
                            .iter()
                            .enumerate()
                            .map(|(i, n)| Equal(*n, Refuse, if i == last { Allow } else { Next })),
                    );
                }
                Need::Null => steps.extend([
                    Equal(call, Next, Skip(4)),
                    low,
                    Equal(0, Next, Refuse),
                    Load(argument(arg) + 4),
                    Equal(0, Allow, Refuse),
                ]),
            }
        }
        let by_default = match sandbox.allowed_only() {
            Some(allowed) => {
                if sandbox == Sandbox::Parser {
                    // `clone3` keeps its flags in memory, where a filter cannot look. "No such call" makes the C
                    // library start its threads with `clone`, whose flags are checked above.
                    steps.push(Equal(CLONE3, NoSuchCall, Next));
                }
                steps.extend(allowed.iter().map(|nr| Equal(*nr, Allow, Next)));
                SECCOMP_RET_ERRNO_EPERM
            }
            None => {
                let denied = sandbox.denied().iter();
                steps.extend(denied.map(|nr| Equal(*nr, Refuse, Next)));
                SECCOMP_RET_ALLOW
            }
        };
        assemble(&steps, by_default)
    }

    /// Turns `steps` into instructions. The answers stand behind the last step, `by_default` first, so a filter that
    /// runs out of steps gives that one.
    fn assemble(steps: &[Step], by_default: u32) -> Vec<SockFilter> {
        let mut answers = vec![by_default];
        for other in [
            SECCOMP_RET_ALLOW,
            SECCOMP_RET_ERRNO_EPERM,
            SECCOMP_RET_ERRNO_ENOSYS,
        ] {
            if other != by_default {
                answers.push(other);
            }
        }
        let answer = |k: u32| steps.len() + answers.iter().position(|a| *a == k).unwrap_or(0);
        let distance = |at: usize, to: To| -> u8 {
            let target = match to {
                To::Next => at + 1,
                To::Skip(n) => at + 1 + n,
                To::Allow => answer(SECCOMP_RET_ALLOW),
                To::Refuse => answer(SECCOMP_RET_ERRNO_EPERM),
                To::NoSuchCall => answer(SECCOMP_RET_ERRNO_ENOSYS),
            };
            u8::try_from(target - at - 1).expect("the filter is too long for 8-bit jumps")
        };
        let compare = |at, code, k, yes, no| SockFilter {
            code,
            jt: distance(at, yes),
            jf: distance(at, no),
            k,
        };
        let plain = |code, k| SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let mut out: Vec<SockFilter> = steps
            .iter()
            .enumerate()
            .map(|(at, step)| match *step {
                Step::Load(offset) => plain(BPF_LD_W_ABS, offset),
                Step::Equal(k, yes, no) => compare(at, BPF_JMP_JEQ_K, k, yes, no),
                Step::AtLeast(k, yes, no) => compare(at, BPF_JMP_JGE_K, k, yes, no),
                Step::AnyBit(k, yes, no) => compare(at, BPF_JMP_JSET_K, k, yes, no),
            })
            .collect();
        out.extend(answers.iter().map(|k| plain(BPF_RET_K, *k)));
        out
    }

    /// Runs a filter on paper: what it answers for call `nr` with `args` on architecture `arch`. `None` when the
    /// program does something that the filters here never do. (The kernel itself is asked in
    /// tests/sandbox_refusals.rs.)
    #[cfg(test)]
    pub fn evaluate(program: &[SockFilter], arch: u32, nr: u32, args: &[u64; 6]) -> Option<u32> {
        let mut word = 0u32;
        let mut at = 0usize;
        // Jumps only go forward, so a program ends after at most as many steps as it has.
        for _ in 0..program.len() {
            let ins = program.get(at)?;
            let yes = match ins.code {
                BPF_LD_W_ABS => {
                    word = match ins.k {
                        NUMBER => nr,
                        ARCHITECTURE => arch,
                        k if (16..64).contains(&k) && k % 8 == 0 => {
                            args[(k as usize - 16) / 8] as u32
                        }
                        k if (16..64).contains(&k) && k % 8 == 4 => {
                            (args[(k as usize - 16) / 8] >> 32) as u32
                        }
                        _ => return None,
                    };
                    at += 1;
                    continue;
                }
                BPF_JMP_JEQ_K => word == ins.k,
                BPF_JMP_JGE_K => word >= ins.k,
                BPF_JMP_JSET_K => word & ins.k != 0,
                BPF_RET_K => return Some(ins.k),
                _ => return None,
            };
            at += 1 + usize::from(if yes { ins.jt } else { ins.jf });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The C library's names for the calls, plus the fourteen that the `libc` crate does not have yet (numbers from
    /// arch/x86/entry/syscalls/syscall_64.tbl, Linux 6.10).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[allow(non_upper_case_globals)] // spelled as in the `libc` crate
    pub mod names {
        pub use libc::*;
        pub const SYS_create_module: c_long = 174;
        pub const SYS_get_kernel_syms: c_long = 177;
        pub const SYS_query_module: c_long = 178;
        pub const SYS_io_pgetevents: c_long = 333;
        pub const SYS_cachestat: c_long = 451;
        pub const SYS_map_shadow_stack: c_long = 453;
        pub const SYS_futex_wake: c_long = 454;
        pub const SYS_futex_wait: c_long = 455;
        pub const SYS_futex_requeue: c_long = 456;
        pub const SYS_statmount: c_long = 457;
        pub const SYS_listmount: c_long = 458;
        pub const SYS_lsm_get_self_attr: c_long = 459;
        pub const SYS_lsm_set_self_attr: c_long = 460;
        pub const SYS_lsm_list_modules: c_long = 461;
    }

    /// Every number has the name that the C library gives it: a wrong digit would leave one call open and close
    /// another.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn every_number_belongs_to_its_name() {
        for (nr, library, name) in NAMED {
            assert_eq!(libc::c_long::from(*nr), *library, "{name}");
        }
    }

    /// No call below [`FIRST_UNREVIEWED`] is missing, and none is in two groups.
    #[test]
    fn every_call_is_in_exactly_one_group() {
        let mut grouped = ALL_GROUPS.concat();
        grouped.sort_unstable();
        let every: Vec<u32> = (0..FIRST_UNREVIEWED)
            .filter(|nr| !UNUSED.contains(nr))
            .collect();
        assert_eq!(grouped, every);
    }

    /// Nobody gets around the network rule, into another process or at the kernel's controls, and no sandbox forgets
    /// a queue.
    #[test]
    fn every_sandbox_refuses_the_network_queues_other_processes_and_kernel_controls() {
        for s in Sandbox::ALL {
            for nr in [NETWORK, QUEUED_IO, OTHER_PROCESSES, KERNEL_CONTROLS].concat() {
                assert!(s.denied().contains(&nr), "{s:?} leaves call {nr} open");
            }
        }
    }

    /// A sandbox that promises more refuses at least what a weaker one refuses.
    #[test]
    fn a_stricter_sandbox_refuses_everything_that_a_looser_one_refuses() {
        use Sandbox::*;
        for (strict, loose) in [
            (Parser, ConverterChild),
            (Parser, ReadOnly),
            (ConverterChild, ReadOnly),
            (ConverterChild, ConverterStart),
            (ReadOnly, StoreWriter),
            (StoreWriter, GpuHelper),
            (ConverterStart, GpuHelper),
        ] {
            // A call that the strict one lets through on a condition is not in its list. The tests in `filters` look
            // at every condition.
            let missing: Vec<&u32> = loose
                .denied()
                .iter()
                .filter(|nr| !strict.denied().contains(nr))
                .filter(|nr| strict.conditions(0).iter().all(|c| c.0 != **nr))
                .collect();
            assert!(
                missing.is_empty(),
                "{strict:?} misses {missing:?} of {loose:?}"
            );
        }
    }

    /// A filter that is installed before the helper starts must let it start and load its libraries.
    #[test]
    fn a_helper_can_still_start_where_the_filter_comes_first() {
        use Sandbox::*;
        for s in [ReadOnly, StoreWriter, GpuHelper, ConverterStart] {
            assert!(s.allowed_only().is_none());
            let needed = [
                MEMORY,
                THREADS,
                OWN_SIGNALS,
                CLOCKS,
                ABOUT_ITSELF,
                OPEN_DESCRIPTORS,
                PLAIN_OPENS,
                LOOKING,
                OWN_RIGHTS,
                &[59, CLONE],
            ];
            for nr in needed.concat() {
                assert!(!s.denied().contains(&nr), "{s:?} refuses call {nr}");
            }
        }
        // The store writer changes files; Landlock keeps that inside its store.
        for nr in [FILE_CHANGES, OTHER_OPENS].concat() {
            assert!(!StoreWriter.denied().contains(&nr), "call {nr}");
        }
    }

    /// A parent builds these filters for its child, so they must not depend on the process that builds them.
    #[test]
    fn a_filter_for_a_child_names_no_process() {
        use Sandbox::*;
        for s in [ReadOnly, StoreWriter, GpuHelper, ConverterStart] {
            assert_eq!(s.conditions(1), s.conditions(2), "{s:?}");
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    mod filters {
        use super::super::program::*;
        use super::super::*;
        const ALLOW: Option<u32> = Some(SECCOMP_RET_ALLOW);
        const EPERM: Option<u32> = Some(SECCOMP_RET_ERRNO_EPERM);
        const ENOSYS: Option<u32> = Some(SECCOMP_RET_ERRNO_ENOSYS);

        /// Every filter answers every number as its lists say, whatever the arguments are where no condition holds.
        #[test]
        fn every_filter_does_what_its_lists_say() {
            for s in Sandbox::ALL {
                let program = filter(s);
                assert_eq!(program, filter(s), "{s:?} is the same every time");
                let conditions = s.conditions(std::process::id());
                for args in [[0u64; 6], [u64::MAX; 6]] {
                    for nr in 0u32..=2000 {
                        if conditions.iter().any(|c| c.0 == nr) {
                            continue;
                        }
                        let unknown = nr >= FIRST_UNREVIEWED || UNUSED.contains(&nr);
                        let want = if unknown || (s == Sandbox::Parser && nr == CLONE3) {
                            ENOSYS
                        } else if s.denied().contains(&nr) {
                            EPERM
                        } else {
                            ALLOW
                        };
                        assert_eq!(
                            evaluate(&program, AUDIT_ARCH_X86_64, nr, &args),
                            want,
                            "{s:?} call {nr}"
                        );
                    }
                }
                // x32 numbers and the calls of another architecture never pass, also the harmless ones.
                for nr in [0, 1, 41, 59, 231, FIRST_UNREVIEWED] {
                    let x32 = nr | X32_SYSCALL_BIT;
                    assert_eq!(evaluate(&program, AUDIT_ARCH_X86_64, x32, &[0; 6]), EPERM);
                    assert_eq!(evaluate(&program, 0x4000_0003, nr, &[0; 6]), EPERM);
                }
            }
        }

        /// Where files may be read, no flag that changes or makes a file gets through.
        #[test]
        fn reading_sandboxes_open_for_reading_only() {
            for s in [Sandbox::ReadOnly, Sandbox::ConverterChild] {
                let program = filter(s);
                let ask = |nr, args| evaluate(&program, AUDIT_ARCH_X86_64, nr, &args);
                // O_RDONLY with O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK, and with a set high word, which the
                // kernel ignores.
                for f in [
                    0u64,
                    0o2000000,
                    0o200000,
                    0o400000,
                    0o4000,
                    0xffff_ffff << 32,
                ] {
                    assert_eq!(ask(2, [9, f, 9, 9, 9, 9]), ALLOW, "{s:?} open {f:o}");
                    assert_eq!(ask(257, [9, 9, f, 9, 9, 9]), ALLOW, "{s:?} openat {f:o}");
                }
                // O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND, O_TMPFILE | O_RDWR, alone and mixed in.
                for w in [0o1u64, 0o2, 0o100, 0o1000, 0o2000, 0o20200002] {
                    for f in [w, w | 0o2000000, w | 0xffff_ffff << 32] {
                        assert_eq!(ask(2, [0, f, 0, 0, 0, 0]), EPERM, "{s:?} open {f:o}");
                        assert_eq!(ask(257, [0, 0, f, 0, 0, 0]), EPERM, "{s:?} openat {f:o}");
                    }
                }
            }
        }

        /// No sandbox lets a helper type into the terminal that the runtime was started from, also not with bits set
        /// that the kernel ignores. Asking whether something is a terminal (`TCGETS`) works where helpers do that.
        #[test]
        fn no_helper_types_into_a_terminal() {
            for s in Sandbox::ALL {
                let program = filter(s);
                let ask = |request| {
                    let args = [0, request, 0, 0, 0, 0];
                    evaluate(&program, AUDIT_ARCH_X86_64, 16, &args)
                };
                for request in [0x5412u64, 0x541C] {
                    assert_eq!(ask(request), EPERM, "{s:?} {request:x}");
                    assert_eq!(ask(request | 1 << 32), EPERM, "{s:?} {request:x}, high bit");
                }
                let others = match s.allowed_only() {
                    Some(_) => EPERM,
                    None => ALLOW,
                };
                for request in [0x5401u64, 0, u64::MAX] {
                    assert_eq!(ask(request), others, "{s:?} {request:x}");
                }
            }
        }

        /// The parser: threads but no processes, signals only to itself, limits only to read.
        #[test]
        fn the_parser_can_start_threads_and_nothing_else() {
            let program = filter(Sandbox::Parser);
            let ask = |nr, args| evaluate(&program, AUDIT_ARCH_X86_64, nr, &args);
            let me = u64::from(std::process::id());
            // The flags that the C library starts a thread with, and those of a plain `fork`.
            assert_eq!(ask(56, [0x003d_0f00, 0, 0, 0, 0, 0]), ALLOW);
            assert_eq!(ask(56, [0x0120_0011, 0, 0, 0, 0, 0]), EPERM);
            assert_eq!(
                ask(56, [0x1000_0011, 0, 0, 0, 0, 0]),
                EPERM,
                "a new user namespace"
            );
            assert_eq!(ask(435, [0; 6]), ENOSYS);
            assert_eq!(ask(234, [me, me, 6, 0, 0, 0]), ALLOW, "abort");
            assert_eq!(ask(234, [me + 1, me + 1, 9, 0, 0, 0]), EPERM);
            assert_eq!(ask(62, [me, 9, 0, 0, 0, 0]), EPERM);
            assert_eq!(ask(157, [15, 0, 0, 0, 0, 0]), ALLOW);
            assert_eq!(ask(157, [1, 0, 0, 0, 0, 0]), EPERM, "PR_SET_PDEATHSIG");
            assert_eq!(ask(302, [0, 7, 0, 1, 0, 0]), ALLOW);
            assert_eq!(ask(302, [0, 7, 1, 0, 0, 0]), EPERM);
            assert_eq!(ask(302, [0, 7, 1 << 32, 0, 0, 0]), EPERM);
            // What the old filter left open.
            for nr in [
                85, 437, 425, 426, 427, 76, 82, 86, 88, 83, 90, 452, 4, 332, 303,
            ] {
                assert_eq!(ask(nr, [0; 6]), EPERM, "call {nr}");
            }
        }

        /// The converter: like the parser, but no threads, and it reads its input by opening it.
        #[test]
        fn the_converter_reads_files_and_starts_nothing() {
            let program = filter(Sandbox::ConverterChild);
            let ask = |nr, args| evaluate(&program, AUDIT_ARCH_X86_64, nr, &args);
            let me = u64::from(std::process::id());
            // statx and newfstatat; a signal to itself; reading a limit.
            for (nr, args) in [
                (332, [0; 6]),
                (262, [0; 6]),
                (234, [me, me, 6, 0, 0, 0]),
                (302, [0, 7, 0, 1, 0, 0]),
            ] {
                assert_eq!(ask(nr, args), ALLOW, "call {nr}");
            }
            // clone for a thread, clone3, a signal to another process, changing a limit, kill, prctl, getdents64.
            for (nr, args) in [
                (56, [0x003d_0f00, 0, 0, 0, 0, 0]),
                (435, [0; 6]),
                (234, [me + 1, me + 1, 9, 0, 0, 0]),
                (302, [0, 7, 1, 0, 0, 0]),
                (62, [me, 9, 0, 0, 0, 0]),
                (157, [15, 0, 0, 0, 0, 0]),
                (217, [0; 6]),
            ] {
                assert_eq!(ask(nr, args), EPERM, "call {nr}");
            }
        }

        /// The kernel's limits for a program: its length, and every jump inside it.
        #[test]
        fn every_filter_is_a_valid_program() {
            for s in Sandbox::ALL {
                let program = filter(s);
                assert!(program.len() < 4096, "{s:?}");
                for (at, ins) in program.iter().enumerate() {
                    if ins.code != BPF_RET_K {
                        let far = usize::from(ins.jt.max(ins.jf));
                        assert!(at + 1 + far < program.len(), "{s:?} step {at}");
                    }
                }
                assert_eq!(program.last().map(|i| i.code), Some(BPF_RET_K));
            }
        }
    }
}
