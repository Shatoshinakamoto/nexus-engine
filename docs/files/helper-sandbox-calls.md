# System calls of the helper sandboxes

**What this is.** The rules for which Linux system calls each helper program of the runtime may make. They live in one
file, [`crates/nexus-runtime/src/syscall_policy.rs`](../../crates/nexus-runtime/src/syscall_policy.rs). A system call
is the only way for a program to reach a file, the network or another program, so these rules decide what a helper can
do when a hostile document or model file takes it over.

**What reads it.**

- `crates/nexus-runtime/src/isolation.rs` and `sandboxed_converter.rs` turn the rules into seccomp filters and install
  them on Linux x86_64. Nowhere else do these filters exist. The next section says what happens to each helper there.
- `GET /v1/nexus/isolation` reports the call numbers of two profiles, `cpu-parser` and `gpu-helper`, and in `helpers`
  what each helper gets on this computer.

The desktop app's own sandboxes (terminal commands, MCP servers, Lean checks) do not use these rules. They run in
[bubblewrap](https://github.com/containers/bubblewrap) namespaces, where a file outside the sandbox does not exist,
whichever call asks for it.

## Which helper runs where

`GET /v1/nexus/isolation` answers with the same list for the computer it runs on (`helpers`: `confined`,
`not-confined` or `refused`). The list describes the code of 2026-12-26; each helper checks for itself before it starts.

| Helper | Linux on x86_64 | Windows | macOS and other processors |
|---|---|---|---|
| PyTorch converter, document converter (`nexus-docconv`) | sandbox on this page | AppContainer and Job Object (`sandbox_windows.rs`) | not started |
| `nxdb` when it changes a store or an embodied memory | sandbox on this page and Landlock; not started without Landlock | AppContainer and Job Object, may change only its store, and only during this run | not started |
| Tesseract, dream verifier, Piper, voice cloning, services with an isolation profile | sandbox on this page | not started | not started |
| **`nxdb` when it reads a store or an embodied memory** | sandbox on this page | **started without a sandbox** | **started without a sandbox** |

On Windows every run gets an AppContainer of its own (`RunProfile`). When the run ends, its right on the store or memory
folder is taken back and the container is deleted. A container that a killed runtime left behind is removed when the next
runtime starts its first helper.

The last row is an accepted risk ([SECURITY-LOG.md](../SECURITY-LOG.md), 2026-12-13): a store is a file that this
computer wrote or that the person chose. The helper still gets a fixed command line, an empty environment, a
time limit and a limit on the size of its answer. But a fault in its reader, met by a damaged or hostile store, would
run with the rights of the person who started NEXUS. On those systems open only stores that you trust.

## Why one file

Until 2026-12-22 every sandbox had its own hand-written list of forbidden calls. Each of them missed some. The
document parser's list named `open` and `openat`, but not `openat2`, `creat` and io_uring, which open the same file.
See [SECURITY-LOG.md](../SECURITY-LOG.md), entry of 2026-12-22. Three things keep that from coming back:

1. Every call that Linux 6.10 knows (numbers 0 to 334 and 424 to 462, 374 calls) is in exactly one group. A sandbox
   names groups, not calls. A unit test compares the numbers with the C library's and fails when a call is missing or
   is in two groups.
2. Calls that are newer than the list do not work in any sandbox. They answer "no such call" (`ENOSYS`), as an older
   kernel would, so a program that tries one goes on with its older way.
3. The two helpers that read a stranger's file, the document parser and the model converter, have a list of what is
   allowed instead of what is forbidden. The manual page of
   [seccomp(2)](https://man7.org/linux/man-pages/man2/seccomp.2.html) recommends this kind of list where it is possible.

## The sandboxes

| Sandbox | Who runs in it | Kind of list | In short |
|---|---|---|---|
| `Parser` | `nexus-docconv` while it reads a document; the dream verifier while it reads its request | only what is allowed | memory, threads, clocks and the pipes it already has |
| `ConverterChild` | the PyTorch converter while it reads a model file | only what is allowed | the same without threads, and it may open files for reading and ask for their size |
| `ReadOnly` | `nxdb` when it reads a store, Tesseract, and every program with the `cpu-parser` profile until it puts itself into `Parser` | everything but what is refused | reads files, changes none, no network |
| `StoreWriter` | `nxdb` when it changes a store | everything but what is refused | changes files; Landlock keeps that inside its store |
| `GpuHelper` | speech and voice helpers, services started with the `gpu-helper` profile | everything but what is refused | files stay open to it; no network, no other processes, no kernel controls |
| `ConverterStart` | the PyTorch converter from its start until `ConverterChild` | everything but what is refused | no network, no other processes, no kernel controls |

The last four must let an unknown program start and load its libraries. Which calls that takes differs between
systems, so they cannot be lists of what is allowed.

A refused call answers "not permitted" (`EPERM`). The helper is not stopped, so it can report the document as
unreadable. Calls of another processor mode (32-bit, x32) are refused before their number is read.

## The groups

`x` = refused, `r` = only for reading, `c` = only under the condition below the table, empty = works.

| Group | Parser | ConverterChild | ReadOnly | StoreWriter | GpuHelper | ConverterStart |
|---|---|---|---|---|---|---|
| `MEMORY`, `THREADS`, `OWN_SIGNALS`, `CLOCKS`, `ABOUT_ITSELF`, `OPEN_DESCRIPTORS` | | | | | | |
| `NETWORK` | x | x | x | x | x | x |
| `QUEUED_IO` | x | x | x | x | x | x |
| `OTHER_PROCESSES` | x | x | x | x | x | x |
| `SHARED_OBJECTS` | x | x | x | x | | |
| `PLAIN_OPENS` | x | r | r | | | |
| `OTHER_OPENS` | x | x | x | | | |
| `FILE_CHANGES` | x | x | x | | | |
| `RARE_FILE_CHANGES` | x | x | x | x | | |
| `PROGRAMS` | x | x | | | | `execveat` x |
| `PROCESSES` | c | x | | | | `clone3` x |
| `KERNEL_CONTROLS` | x | x | x | x | x | x |
| `LOOKING` | x | x, but `statx` and `newfstatat` work | | | | |
| `STEERING` | c | c | | | | |
| `OWN_RIGHTS` | c | x | | | | |
| `MORE_DESCRIPTORS` | x | x | c | c | c | c |
| `MORE_MEMORY`, `SOCKET_WORK`, `GONE` | x | x | | | | |
| Newer than the list, and unused numbers | x | x | x | x | x | x |

Conditions in `Parser` and `ConverterChild`:

- `clone` only to start a thread (`Parser`), never a process. `clone3` answers "no such call" in `Parser`, because its
  flags are in memory, where a filter cannot look; the C library then uses `clone`.
- `tgkill` only to the helper itself (a crash ends the program this way), never to another process.
- `prlimit64` only to read limits, never to change them.
- `prctl` only to name a thread (`Parser`).

Condition in the four others:

- `ioctl` with any request but `TIOCSTI` and `TIOCLINUX`. These two type into a terminal. A runtime that was started in
  a terminal shares it with its helpers, so a helper that was taken over could type a command that the person's shell
  runs outside of every sandbox ([CVE-2017-5226](https://nvd.nist.gov/vuln/detail/CVE-2017-5226) was this way out of
  another sandbox). Only the low 32 bits of the request are compared, because the kernel reads no more; a filter that
  compares all 64 can be passed ([CVE-2019-10063](https://ubuntu.com/security/CVE-2019-10063)).

### What each group holds, and why

All groups were set on 2026-12-22 by the thread "Audit and finish all roadmaps", at the request of the project's
coordinator after the gap was found. The numbers are in the source file.

| Group | Calls | Why it is refused or left open |
|---|---|---|
| `MEMORY` | `mmap`, `mprotect`, `munmap`, `brk`, `mremap`, `mincore`, `madvise`, `get_mempolicy`, `membarrier`, `map_shadow_stack` | The program's own memory. Nothing runs without it. `RLIMIT_AS` caps the amount. |
| `THREADS` | `sched_yield`, `exit`, `gettid`, `futex`, `sched_getaffinity`, `restart_syscall`, `exit_group`, `set_robust_list`, `rseq`, `futex_waitv`, `futex_wake`, `futex_wait`, `futex_requeue` | Threads of the same program that wait for each other, and ending. |
| `OWN_SIGNALS` | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigpending`, `rt_sigtimedwait`, `rt_sigsuspend`, `sigaltstack` | How the program handles a signal that it receives. |
| `CLOCKS` | `nanosleep`, `gettimeofday`, `getrusage`, `times`, `time`, `clock_gettime`, `clock_getres`, `clock_nanosleep` | Reading a clock and sleeping. |
| `ABOUT_ITSELF` | `getpid`, `uname`, `getrlimit`, `sysinfo`, `getuid`, `getgid`, `geteuid`, `getegid`, `getppid`, `getcpu`, `getrandom` | Facts about itself and the machine, and random bytes. |
| `OPEN_DESCRIPTORS` | `read`, `write`, `close`, `fstat`, `poll`, `lseek`, `pread64`, `readv`, `writev`, `ppoll`, `preadv` | Work on what is already open: the document that was handed over and the pipe for the answer. |
| `NETWORK` | `socket`, `connect`, `accept`, `bind`, `listen`, `socketpair`, `accept4` | No helper needs the network, and stolen data has no other way out of the computer. |
| `QUEUED_IO` | `io_uring_setup`, `io_uring_enter`, `io_uring_register` | The kernel carries out requests from shared memory and no filter sees them. They can open, rename and delete files and make connections, so one of these calls undoes every other rule. |
| `OTHER_PROCESSES` | `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`, `process_madvise` | Reading or changing another program of the same person, or copying an open connection out of it. |
| `SHARED_OBJECTS` | `shmget`, `shmat`, `shmctl`, `shmdt`, `semget`, `semop`, `semctl`, `semtimedop`, `msgget`, `msgsnd`, `msgrcv`, `msgctl`, `mq_open`, `mq_unlink`, `mq_timedsend`, `mq_timedreceive`, `mq_notify`, `mq_getsetattr` | Memory and queues that other programs find by a number or a name. GPU drivers may use them, so `GpuHelper` leaves them open. |
| `PLAIN_OPENS` | `open`, `openat` | The two calls whose flags a filter can read. "Only for reading" refuses `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC` and `O_APPEND`. |
| `OTHER_OPENS` | `creat`, `openat2` | `creat` always writes. `openat2` keeps its flags in memory, where a filter cannot look. |
| `FILE_CHANGES` | `truncate`, `ftruncate`, `rename`, `renameat`, `renameat2`, `mkdir`, `mkdirat`, `rmdir`, `link`, `linkat`, `unlink`, `unlinkat`, `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `utime`, `utimes`, `futimesat`, `utimensat` | They change files without opening them for writing, so `RLIMIT_FSIZE 0` does not stop them. |
| `RARE_FILE_CHANGES` | `symlink`, `symlinkat`, `mknod`, `mknodat`, `chown`, `fchown`, `lchown`, `fchownat`, `setxattr`, `lsetxattr`, `fsetxattr`, `removexattr`, `lremovexattr`, `fremovexattr` | Not even the store writer needs them. |
| `PROGRAMS` | `execve`, `execveat` | A filter that is installed before the helper starts has to allow `execve`. |
| `PROCESSES` | `clone`, `fork`, `vfork`, `clone3` | A child process would have its own limits. It keeps the filter of its parent. |
| `KERNEL_CONTROLS` | namespaces and mounts (`unshare`, `setns`, `mount`, `umount2`, `pivot_root`, `chroot`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`), keys (`add_key`, `request_key`, `keyctl`), tracing and watching (`perf_event_open`, `bpf`, `userfaultfd`, `fanotify_init`, `fanotify_mark`, `lookup_dcookie`, `kcmp`, `syslog`, `acct`), files by number (`open_by_handle_at`), modules and kernels (`init_module`, `finit_module`, `delete_module`, `kexec_load`, `kexec_file_load`), and settings of the machine (`uselib`, `personality`, `vhangup`, `modify_ldt`, `iopl`, `ioperm`, `adjtimex`, `clock_adjtime`, `settimeofday`, `clock_settime`, `swapon`, `swapoff`, `reboot`, `sethostname`, `setdomainname`, `quotactl`, `quotactl_fd`) | No helper needs them, and attacks on the kernel start from them. Docker's [default profile](https://docs.docker.com/engine/security/seccomp/) refuses most of them as well, and programs that use the GPU run under it, so `GpuHelper` refuses them too. |
| `LOOKING` | `stat`, `lstat`, `newfstatat`, `statx`, `access`, `faccessat`, `faccessat2`, `getdents`, `getdents64`, `getcwd`, `chdir`, `fchdir`, `readlink`, `readlinkat`, `umask`, `ustat`, `statfs`, `fstatfs`, `sysfs`, `sync`, `syncfs`, `getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`, `llistxattr`, `flistxattr`, `inotify_init`, `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch`, `name_to_handle_at`, `statmount`, `listmount` | Names, sizes, times and attributes of files. The loader of every program needs some of them. |
| `STEERING` | signals (`kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_open`, `pidfd_send_signal`), waiting (`wait4`, `waitid`, `process_mrelease`), groups (`setpgid`, `setsid`), limits (`setrlimit`, `prlimit64`), priorities and processors (`getpriority`, `setpriority`, `ioprio_set`, `ioprio_get`, `sched_setparam`, `sched_getparam`, `sched_setscheduler`, `sched_getscheduler`, `sched_get_priority_max`, `sched_get_priority_min`, `sched_rr_get_interval`, `sched_setaffinity`, `sched_setattr`, `sched_getattr`), memory pages (`migrate_pages`, `move_pages`) | A program needs them for itself and its own children, but they also reach other programs of the same person. See the known limits. |
| `OWN_RIGHTS` | user and group ids (`setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setfsuid`, `setfsgid`, `setgroups` and their `get` forms, `getpgrp`, `getpgid`, `getsid`), `capget`, `capset`, `prctl`, `arch_prctl`, `set_tid_address`, `get_robust_list`, timers (`pause`, `alarm`, `getitimer`, `setitimer`, `timer_create`, `timer_settime`, `timer_gettime`, `timer_getoverrun`, `timer_delete`), `seccomp`, `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, `lsm_get_self_attr`, `lsm_set_self_attr`, `lsm_list_modules` | Under "no new privileges" a program can only give rights up. |
| `MORE_MEMORY` | `msync`, `mlock`, `mlock2`, `munlock`, `mlockall`, `munlockall`, `remap_file_pages`, `mbind`, `set_mempolicy`, `set_mempolicy_home_node`, `pkey_mprotect`, `pkey_alloc`, `pkey_free`, `mseal` | Memory settings for speed. They touch nobody else. |
| `MORE_DESCRIPTORS` | `ioctl`, `fcntl`, `flock`, `dup`, `dup2`, `dup3`, `pipe`, `pipe2`, `select`, `pselect6`, `epoll_create`, `epoll_create1`, `epoll_ctl`, `epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `eventfd`, `eventfd2`, `signalfd`, `signalfd4`, `timerfd_create`, `timerfd_settime`, `timerfd_gettime`, `pwrite64`, `pwritev`, `pwritev2`, `preadv2`, `sendfile`, `splice`, `tee`, `vmsplice`, `copy_file_range`, `fsync`, `fdatasync`, `sync_file_range`, `readahead`, `fadvise64`, `fallocate`, `cachestat`, `close_range`, `memfd_create`, `memfd_secret`, `io_setup`, `io_destroy`, `io_submit`, `io_cancel`, `io_getevents`, `io_pgetevents` | Work on descriptors that are already open, and new ones that lead nowhere. The older `io_submit` cannot open a file. |
| `SOCKET_WORK` | `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `sendmmsg`, `recvmmsg`, `shutdown`, `getsockname`, `getpeername`, `setsockopt`, `getsockopt` | No sandbox lets a helper make a socket, so there is nothing to use these on. |
| `GONE` | `_sysctl`, `create_module`, `get_kernel_syms`, `query_module`, `nfsservctl`, `getpmsg`, `putpmsg`, `afs_syscall`, `tuxcall`, `security`, `set_thread_area`, `get_thread_area`, `epoll_ctl_old`, `epoll_wait_old`, `vserver` | Removed or never built. The kernel itself answers that they do not exist. |

## How to change an entry

1. **A new kernel call.** Read what it opens, changes or reaches (its manual page, or the kernel source). Add its name
   and number to the group that fits, then raise `FIRST_UNREVIEWED`. The unit test `every_call_is_in_exactly_one_group`
   fails until both are done. If no group fits, make a new one and decide for every sandbox.
2. **A helper needs a call that its sandbox refuses.** Find the call first (see Troubleshooting). Prefer to change the
   helper, for example open the file before `self_imprison`. If the call has to work, allow the single call for that
   sandbox and write the reason beside it, not the whole group.
3. **A new helper.** Use the strictest sandbox that lets it work. If it reads files from strangers, let it start under
   `ReadOnly` and call `isolation::self_imprison` before the first byte.
4. Add the attempt to `crates/nexus-runtime/tests/sandbox_refusals.rs`, update this page and the security log.

**Who approves changes.** The project owner, in a reviewed pull request. A change that opens a call needs a reason in
the source and in the security log.

**Risks of a wrong entry.** A call in the wrong group is open in a sandbox that promises to refuse it. A list that is
too strict stops a helper from starting, or a document from being converted; the helpers fail closed, so the person
sees an error and not a silent loss of protection.

## How it is tested

- Unit tests in `syscall_policy.rs` evaluate each filter for every number from 0 to 2,000, and check that a stricter
  sandbox refuses everything that a looser one refuses.
- `cargo test -p nexus-runtime --test sandbox_refusals` starts a real process in every sandbox. It tries 81 calls
  and compares the kernel's answers and the files on disk. A control run without a sandbox shows that the same calls
  work there. It also checks that the parser can still use memory, threads and clocks.
- The helpers' own tests convert real documents and hostile ones, read scanned pages, and read and change real stores
  inside their sandboxes.

Standards: CWE-184 (incomplete list of disallowed inputs), CWE-693, CWE-250, CWE-636; NIST SP 800-53 AC-6 (least
privilege), CM-7 (least functionality), SC-39 (process isolation), SC-7. This describes controls; formal compliance
needs an assessment.

## Known limits

- **Signals on older kernels.** `ReadOnly`, `StoreWriter`, `GpuHelper` and `ConverterStart` leave `STEERING` open, because
  a helper must be able to end a program that it started. Since 2026-12-26 Landlock keeps the signals inside: a helper can
  signal only itself and the programs it started, and a signal to another program answers `EPERM`. This needs Linux 6.12
  (Landlock version 6, [kernel documentation](https://docs.kernel.org/userspace-api/landlock.html)). On an older kernel a
  helper that was taken over could still stop other programs of the same person. `GET /v1/nexus/isolation` says which it is:
  `signals_stay_inside` is `true` or `false`.
- **Priorities.** Those four can still ask for and lower the priority of other programs of the same person.
- **Reading files.** `ReadOnly`, `GpuHelper` and the converter can read the files that the person can read. They have
  no network to send them to. The store writer is held to its folders by Landlock.
- **What a path names.** A filter sees numbers, not paths. Where the path matters, a second layer is needed (Landlock),
  or the file is opened before the sandbox closes.
- **The kernel itself.** A fault in a call that stays allowed is outside what these rules can stop.
- **Processors and systems.** The filters exist for Linux on x86_64 only. Elsewhere most helpers do not start, but
  `nxdb` still starts when it reads a store or an embodied memory, and then it has no sandbox: see
  [Which helper runs where](#which-helper-runs-where).

## Troubleshooting

- **A helper stops with "Operation not permitted" or "Function not implemented" on one system only.** Its C library or
  a newer release of a program uses a call that the sandbox refuses. Run the helper under
  `strace -f -e trace=all -e status=failed`, look for `EPERM` and `ENOSYS`, and follow "How to change an entry".
- **`every_number_belongs_to_its_name` fails.** A number in the table was mistyped. The kernel's own table is
  `arch/x86/entry/syscalls/syscall_64.tbl`.
- **`GET /v1/nexus/isolation` shows more numbers than before.** Since 2026-12-22 `denied_syscalls` of `cpu-parser`
  holds every call that is not allowed, `allowed_syscalls` the short list that is, and `first_unreviewed_syscall` the
  number from which on every sandbox answers "no such call".
