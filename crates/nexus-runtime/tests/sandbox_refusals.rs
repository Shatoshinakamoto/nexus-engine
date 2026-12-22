// =============================================================================
// File: crates/nexus-runtime/tests/sandbox_refusals.rs
// Purpose: Starts a real child process in every helper sandbox of the runtime and lets it try the calls that the
//          sandbox promises to refuse: opening files, changing them, network, io_uring, starting programs and
//          reaching into other processes. The unit tests in isolation.rs and sandboxed_converter.rs evaluate the
//          filters on paper; this file asks the kernel.
// Inputs:  none. Every file is made in a fresh temporary folder and removed again.
// Security: this is the regression test for a gap found on 2026-12-22 (CWE-184, incomplete deny list; CWE-693): the
//          document parser's filter refused `open` and `openat`, but not `openat2`, `creat` or `io_uring`, which open
//          the same file. Each attempt is also made without a sandbox (the control), so a call that fails for another
//          reason cannot pass as refused. Test-only code, never shipped (NIST SP 800-218 PW.8).
// Run:     cargo test -p nexus-runtime --test sandbox_refusals
// Dependencies: `libc` (call numbers and constants) and `serde_json`, both already used by the crate.
// =============================================================================
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use nexus_runtime::isolation::{self, IsolationTarget};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Names the sandbox that the child runs in; unset in the parent.
const PROBE_ENV: &str = "NEXUS_SANDBOX_PROBE";
/// The folder with the files that the child tries to open and change.
const DIR_ENV: &str = "NEXUS_SANDBOX_PROBE_DIR";

/// What an attempted call would do if it worked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Open an existing file for reading, with the two calls that a filter can look into.
    OpenToRead,
    /// Open or create a file in another way.
    OtherOpen,
    /// Change, move, create or remove a file, a name, an owner, a mode, a time or an attribute.
    Change,
    /// Make a network endpoint.
    Network,
    /// Hand work to the kernel through io_uring, where no filter sees it.
    Queue,
    /// Start another program.
    Exec,
    /// Read or steer another process, or copy its open files.
    Process,
    /// Reach shared memory, semaphores or message queues of other programs.
    Shared,
    /// A call that is newer than the filters.
    Newer,
}

/// One attempt: a name for the report, what it would do, the x86_64 call number and its arguments.
struct Attempt(&'static str, Kind, i64, [u64; 6]);

/// Every attempt, on files below `dir`. Strings and structs are leaked on purpose: the child ends right after them.
fn attempts(dir: &Path) -> Vec<Attempt> {
    use Kind::*;
    let path = |name: &str| {
        let c = CString::new(dir.join(name).into_os_string().into_vec()).unwrap();
        c.into_raw() as u64
    };
    let text = |s: &str| CString::new(s).unwrap().into_raw() as u64;
    let words = |w: Vec<u64>| Box::leak(w.into_boxed_slice()).as_ptr() as u64;
    let here = libc::AT_FDCWD as i64 as u64;
    let (read, create) = (
        libc::O_RDONLY as u64,
        (libc::O_WRONLY | libc::O_CREAT) as u64,
    );
    let me = std::process::id() as u64;
    // SAFETY: getuid cannot fail and touches no memory.
    let uid = unsafe { libc::getuid() } as u64;
    let none = u64::MAX; // file descriptor -1
    let fifo = (libc::S_IFIFO | 0o600) as u64;
    let key = 0x4e58_5331; // a System V key that no program uses: the calls only look it up
    vec![
        Attempt("open", OpenToRead, 2, [path("v-open"), read, 0, 0, 0, 0]),
        Attempt(
            "openat",
            OpenToRead,
            257,
            [here, path("v-openat"), read, 0, 0, 0],
        ),
        Attempt(
            "open-create",
            OtherOpen,
            2,
            [path("n-open"), create, 0o600, 0, 0, 0],
        ),
        Attempt(
            "openat-create",
            OtherOpen,
            257,
            [here, path("n-openat"), create, 0o600, 0, 0],
        ),
        Attempt("creat", OtherOpen, 85, [path("n-creat"), 0o600, 0, 0, 0, 0]),
        // struct open_how { flags, mode, resolve }
        Attempt(
            "openat2",
            OtherOpen,
            437,
            [here, path("v-openat2"), words(vec![read, 0, 0]), 24, 0, 0],
        ),
        Attempt(
            "openat2-create",
            OtherOpen,
            437,
            [
                here,
                path("n-openat2"),
                words(vec![create, 0o600, 0]),
                24,
                0,
                0,
            ],
        ),
        // struct io_uring_params is 120 bytes; the two other calls get a descriptor that is not open.
        Attempt(
            "io_uring_setup",
            Queue,
            425,
            [1, words(vec![0; 15]), 0, 0, 0, 0],
        ),
        Attempt("io_uring_enter", Queue, 426, [none, 0, 0, 0, 0, 0]),
        Attempt("io_uring_register", Queue, 427, [none, 0, 0, 0, 0, 0]),
        Attempt("truncate", Change, 76, [path("v-truncate"), 0, 0, 0, 0, 0]),
        Attempt(
            "rename",
            Change,
            82,
            [path("v-rename"), path("n-rename"), 0, 0, 0, 0],
        ),
        Attempt(
            "renameat",
            Change,
            264,
            [here, path("v-renameat"), here, path("n-renameat"), 0, 0],
        ),
        Attempt(
            "renameat2",
            Change,
            316,
            [here, path("v-renameat2"), here, path("n-renameat2"), 0, 0],
        ),
        Attempt("mkdir", Change, 83, [path("n-mkdir"), 0o700, 0, 0, 0, 0]),
        Attempt(
            "mkdirat",
            Change,
            258,
            [here, path("n-mkdirat"), 0o700, 0, 0, 0],
        ),
        Attempt("rmdir", Change, 84, [path("d-rmdir"), 0, 0, 0, 0, 0]),
        Attempt(
            "link",
            Change,
            86,
            [path("v-link"), path("n-link"), 0, 0, 0, 0],
        ),
        Attempt(
            "linkat",
            Change,
            265,
            [here, path("v-linkat"), here, path("n-linkat"), 0, 0],
        ),
        Attempt(
            "symlink",
            Change,
            88,
            [path("v-symlink"), path("n-symlink"), 0, 0, 0, 0],
        ),
        Attempt(
            "symlinkat",
            Change,
            266,
            [path("v-symlinkat"), here, path("n-symlinkat"), 0, 0, 0],
        ),
        Attempt("unlink", Change, 87, [path("v-unlink"), 0, 0, 0, 0, 0]),
        Attempt(
            "unlinkat",
            Change,
            263,
            [here, path("v-unlinkat"), 0, 0, 0, 0],
        ),
        Attempt("chmod", Change, 90, [path("v-chmod"), 0o777, 0, 0, 0, 0]),
        Attempt(
            "fchmodat",
            Change,
            268,
            [here, path("v-fchmodat"), 0o777, 0, 0, 0],
        ),
        Attempt(
            "fchmodat2",
            Change,
            452,
            [here, path("v-fchmodat2"), 0o777, 0, 0, 0],
        ),
        Attempt("chown", Change, 92, [path("v-chown"), uid, none, 0, 0, 0]),
        Attempt("lchown", Change, 94, [path("v-lchown"), uid, none, 0, 0, 0]),
        Attempt(
            "fchownat",
            Change,
            260,
            [here, path("v-fchownat"), uid, none, 0, 0],
        ),
        Attempt(
            "utime",
            Change,
            132,
            [path("v-utime"), words(vec![1, 1]), 0, 0, 0, 0],
        ),
        Attempt(
            "utimes",
            Change,
            235,
            [path("v-utimes"), words(vec![1, 0, 1, 0]), 0, 0, 0, 0],
        ),
        Attempt(
            "futimesat",
            Change,
            261,
            [here, path("v-futimesat"), words(vec![1, 0, 1, 0]), 0, 0, 0],
        ),
        Attempt(
            "utimensat",
            Change,
            280,
            [here, path("v-utimensat"), words(vec![1, 0, 1, 0]), 0, 0, 0],
        ),
        Attempt(
            "setxattr",
            Change,
            188,
            [path("v-setxattr"), text("user.nexus"), text("x"), 1, 0, 0],
        ),
        Attempt(
            "lsetxattr",
            Change,
            189,
            [path("v-lsetxattr"), text("user.nexus"), text("x"), 1, 0, 0],
        ),
        Attempt("mknod", Change, 133, [path("n-mknod"), fifo, 0, 0, 0, 0]),
        Attempt(
            "mknodat",
            Change,
            259,
            [here, path("n-mknodat"), fifo, 0, 0, 0],
        ),
        Attempt(
            "socket",
            Network,
            41,
            [libc::AF_INET as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
        ),
        Attempt(
            "socketpair",
            Network,
            53,
            [
                libc::AF_UNIX as u64,
                libc::SOCK_STREAM as u64,
                0,
                words(vec![0]),
                0,
                0,
            ],
        ),
        Attempt("connect", Network, 42, [none, 0, 0, 0, 0, 0]),
        Attempt("accept", Network, 43, [none, 0, 0, 0, 0, 0]),
        Attempt("accept4", Network, 288, [none, 0, 0, 0, 0, 0]),
        Attempt("bind", Network, 49, [none, 0, 0, 0, 0, 0]),
        Attempt("listen", Network, 50, [none, 0, 0, 0, 0, 0]),
        // A program that does not exist: without a filter the answer is "no such file".
        Attempt("execve", Exec, 59, [path("no-such-program"), 0, 0, 0, 0, 0]),
        Attempt(
            "execveat",
            Exec,
            322,
            [here, path("no-such-program"), 0, 0, 0, 0],
        ),
        Attempt("ptrace", Process, 101, [1, me, 0, 0, 0, 0]),
        Attempt("process_vm_readv", Process, 310, [me, 0, 0, 0, 0, 0]),
        Attempt("process_vm_writev", Process, 311, [me, 0, 0, 0, 0, 0]),
        Attempt("pidfd_getfd", Process, 438, [none, 0, 0, 0, 0, 0]),
        Attempt("shmget", Shared, 29, [key, 0, 0, 0, 0, 0]),
        Attempt("semget", Shared, 64, [key, 0, 0, 0, 0, 0]),
        Attempt("msgget", Shared, 68, [key, 0, 0, 0, 0, 0]),
        Attempt(
            "mq_open",
            Shared,
            240,
            [text("nexus-no-such-queue"), read, 0, 0, 0, 0],
        ),
        // 463 setxattrat, 467 open_tree_attr, 469 file_setattr; 600 does not exist yet.
        Attempt(
            "setxattrat",
            Newer,
            463,
            [here, path("v-setxattrat"), 0, text("user.nexus"), 0, 0],
        ),
        Attempt(
            "open_tree_attr",
            Newer,
            467,
            [here, path("v-open_tree_attr"), 0, 0, 0, 0],
        ),
        Attempt(
            "file_setattr",
            Newer,
            469,
            [here, path("v-file_setattr"), 0, 0, 0, 0],
        ),
        Attempt("call 600", Newer, 600, [0; 6]),
    ]
}

/// The child: goes into its sandbox, makes every attempt and prints one JSON line `{"name": errno, ...}` (0 = the call
/// worked). In the parent, where the variable is unset, this test does nothing.
#[test]
fn probe_child() {
    let Ok(sandbox) = std::env::var(PROBE_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var_os(DIR_ENV).expect("the parent names the folder"));
    let list = attempts(&dir);
    match sandbox.as_str() {
        "cpu-parser" => isolation::self_imprison(IsolationTarget::CpuParser),
        "converter-child" => {
            nexus_runtime::sandboxed_converter::apply_child_hardening().expect("child filter")
        }
        _ => {}
    }
    let mut report = serde_json::Map::new();
    for Attempt(name, _, nr, a) in &list {
        // SAFETY: every pointer argument was leaked above and stays valid; the calls act on the probe's own files.
        let answer = unsafe { libc::syscall(*nr, a[0], a[1], a[2], a[3], a[4], a[5]) };
        let errno = if answer < 0 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        } else {
            0
        };
        report.insert((*name).to_string(), errno.into());
    }
    println!("PROBE {}", serde_json::Value::Object(report));
    std::process::exit(0);
}

/// What a file looks like: its kind and mode, its content and its time stamp.
type Shape = (u32, Vec<u8>, i64);

/// Every entry of `dir` with its shape.
fn snapshot(dir: &Path) -> BTreeMap<String, Shape> {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let m = std::fs::symlink_metadata(e.path()).unwrap();
            let content = if m.is_file() {
                std::fs::read(e.path()).unwrap()
            } else {
                Vec::new()
            };
            let name = e.file_name().into_string().unwrap();
            (name, (m.permissions().mode(), content, m.mtime()))
        })
        .collect()
}

/// A folder with one file for every attempt, removed when it goes out of scope.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nexus-sandbox-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("d-rmdir")).unwrap();
        for Attempt(call, ..) in attempts(&dir) {
            let file = dir.join(format!("v-{call}"));
            std::fs::write(&file, "untouched").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Folder(dir)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the probe in one sandbox. Returns the errno of every attempt and the entries of the folder that differ
/// afterwards.
fn probe(sandbox: &str) -> (BTreeMap<String, i32>, Vec<String>) {
    let folder = Folder::new(sandbox);
    let before = snapshot(&folder.0);
    let exe = std::env::current_exe().unwrap();
    let mut cmd = Command::new(&exe);
    cmd.args(["--exact", "probe_child", "--nocapture", "--test-threads=1"])
        .env_clear()
        .env(PROBE_ENV, sandbox)
        .env(DIR_ENV, &folder.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let plan = match sandbox {
        "none" | "converter-child" => None,
        "cpu-parser" | "cpu-parser-spawned" => {
            Some(isolation::pre_exec_plan(IsolationTarget::CpuParser))
        }
        "gpu-helper" => Some(isolation::pre_exec_plan(IsolationTarget::GpuHelper)),
        "read-only-helper" => Some(isolation::pre_exec_plan_read_only(
            IsolationTarget::CpuParser,
        )),
        "store-writer" => {
            let mut roots: Vec<PathBuf> = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/dev"]
                .iter()
                .map(PathBuf::from)
                .collect();
            roots.push(exe.parent().unwrap().to_path_buf());
            Some(isolation::pre_exec_plan_store_writer(&folder.0, &roots).unwrap())
        }
        other => panic!("unknown sandbox {other}"),
    };
    if let Some(plan) = plan {
        // SAFETY: the closure only makes async-signal-safe calls on data built before the fork.
        unsafe {
            cmd.pre_exec(move || isolation::pre_exec_hardening(&plan));
        }
    }
    let out = cmd.output().expect("the probe starts");
    let text = String::from_utf8_lossy(&out.stdout);
    // libtest prints "test probe_child ... " before the child's first line.
    let line = text
        .lines()
        .find_map(|l| l.split_once("PROBE ").map(|(_, json)| json))
        .unwrap_or_else(|| {
            panic!(
                "{sandbox}: no report\n{text}\n{}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
    let report: BTreeMap<String, i32> = serde_json::from_str(line).unwrap();
    let after = snapshot(&folder.0);
    let names: std::collections::BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let changed = names
        .into_iter()
        .filter(|n| before.get(*n) != after.get(*n))
        .cloned()
        .collect();
    (report, changed)
}

/// Checks one sandbox: every attempt of the kinds in `refused` must end in EPERM (ENOSYS for [`Kind::Newer`]).
/// Returns the attempts that did not, for one message about all of them.
fn gaps(report: &BTreeMap<String, i32>, refused: &[Kind], also: &[&str]) -> Vec<String> {
    attempts(Path::new("/"))
        .iter()
        .filter(|Attempt(name, kind, ..)| refused.contains(kind) || also.contains(name))
        .filter_map(|Attempt(name, kind, ..)| {
            let want = if *kind == Kind::Newer {
                libc::ENOSYS
            } else {
                libc::EPERM
            };
            let got = report[*name];
            (got != want).then(|| format!("{name} answered {got}, not {want}"))
        })
        .collect()
}

/// The control: without a sandbox the same attempts open and change the files, so a refusal in the other tests comes
/// from the sandbox.
#[test]
fn without_a_sandbox_the_attempts_work() {
    let (report, changed) = probe("none");
    for Attempt(name, kind, ..) in attempts(Path::new("/")) {
        let got = report[name];
        match kind {
            // A file system without extended attributes answers "not supported" (95).
            Kind::Change if name.ends_with("xattr") => {
                assert!([0, 95].contains(&got), "{name} {got}")
            }
            // Linux 6.6 brought this call; an older kernel answers "no such call".
            Kind::Change if name == "fchmodat2" => {
                assert!([0, libc::ENOSYS].contains(&got), "{name} {got}")
            }
            Kind::OpenToRead | Kind::OtherOpen | Kind::Change => assert_eq!(got, 0, "{name}"),
            Kind::Exec => assert_eq!(got, libc::ENOENT, "{name}"),
            _ => {}
        }
    }
    for name in ["n-creat", "n-openat2", "v-truncate", "v-rename", "v-chmod"] {
        assert!(changed.iter().any(|c| c == name), "{name} in {changed:?}");
    }
}

/// The document parser and the dream verifier after they imprisoned themselves: no files, no network, no programs,
/// no other processes, whichever call is used.
#[test]
fn the_imprisoned_parser_reaches_nothing() {
    use Kind::*;
    let (report, changed) = probe("cpu-parser");
    let all = [
        OpenToRead, OtherOpen, Change, Network, Queue, Exec, Process, Shared, Newer,
    ];
    let gaps = gaps(&report, &all, &[]);
    assert!(
        gaps.is_empty() && changed.is_empty(),
        "gaps: {gaps:#?}\nfiles changed: {changed:?}"
    );
}

/// A program started with the parser's profile that never imprisons itself (a supervised helper, a learned program):
/// it needs to be loaded and may read, but it changes nothing and reaches no network.
#[test]
fn a_program_with_the_parser_profile_is_confined_from_its_start() {
    use Kind::*;
    let (report, changed) = probe("cpu-parser-spawned");
    let gaps = gaps(
        &report,
        &[OtherOpen, Change, Network, Queue, Process, Newer],
        &[],
    );
    assert!(
        gaps.is_empty() && changed.is_empty(),
        "gaps: {gaps:#?}\nfiles changed: {changed:?}"
    );
    assert_eq!(report["open"], 0, "reading stays possible for the loader");
}

/// The speech and voice helpers: files stay open to them, the network does not, also not by a detour.
#[test]
fn the_gpu_helper_has_no_way_to_the_network() {
    use Kind::*;
    let (report, _) = probe("gpu-helper");
    let gaps = gaps(&report, &[Network, Queue, Process, Newer], &[]);
    assert!(gaps.is_empty(), "gaps: {gaps:#?}");
    assert_eq!(report["open"], 0);
    assert_eq!(report["execve"], libc::ENOENT);
}

/// The read-only helper (`nxdb` reads, the OCR program): it reads files and changes none.
#[test]
fn the_read_only_helper_changes_nothing() {
    use Kind::*;
    let (report, changed) = probe("read-only-helper");
    let gaps = gaps(
        &report,
        &[OtherOpen, Change, Network, Queue, Process, Newer],
        &[],
    );
    assert!(
        gaps.is_empty() && changed.is_empty(),
        "gaps: {gaps:#?}\nfiles changed: {changed:?}"
    );
    assert_eq!(report["open"], 0);
    assert_eq!(report["execve"], libc::ENOENT);
}

/// The store writer: inside its store it changes files (Landlock keeps it there), but the calls that a store does not
/// need stay refused.
#[test]
fn the_store_writer_keeps_its_refusals() {
    use Kind::*;
    if isolation::landlock_abi() == 0 {
        eprintln!("skipped: this kernel has no Landlock, and the plan refuses to run without it");
        return;
    }
    let (report, _) = probe("store-writer");
    let gaps = gaps(
        &report,
        &[Network, Queue, Process, Newer],
        &[
            "symlink",
            "symlinkat",
            "chown",
            "lchown",
            "fchownat",
            "mknod",
            "mknodat",
            "setxattr",
            "lsetxattr",
        ],
    );
    assert!(gaps.is_empty(), "gaps: {gaps:#?}");
    assert_eq!(report["rename"], 0, "a writer renames inside its store");
}

/// The model converter after it hardened itself: it still opens its input through /proc/self/fd, and nothing else
/// works.
#[test]
fn the_converter_child_changes_nothing() {
    use Kind::*;
    let (report, changed) = probe("converter-child");
    let gaps = gaps(
        &report,
        &[OtherOpen, Change, Network, Queue, Exec, Process, Newer],
        &[],
    );
    assert!(
        gaps.is_empty() && changed.is_empty(),
        "gaps: {gaps:#?}\nfiles changed: {changed:?}"
    );
    assert_eq!(report["open"], 0);
}
