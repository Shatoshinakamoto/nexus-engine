//! File: crates/nexus-p2p-profile/tests/support/second_account.rs
//!
//! Purpose: calls a service as another account of the same computer. The tests `account_lock.rs` of nexus-runtime,
//! nexus-proxy and nexus-router9 include this file, because each can start only its own program.
//!
//! Inputs/outputs: a started program and its port in; statuses out. Trust boundaries: none crossed; everything stays on
//! 127.0.0.1. Security: checks CWE-306 / CWE-668 and NIST AC-3 with a real second account (`nobody`), not a stand-in.
//! Dependencies: `curl`, and `sudo -n` when the test does not run as root. Without them the test says that it was
//! skipped; the rules themselves are tested without a second account in `src/peer_account.rs`.

use std::process::{Command, Stdio};

/// A number that no person and no service uses: `nobody`.
const NOBODY: u32 = 65534;

/// A free port: bound and released at once, because a program takes a number, not an open socket.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn root() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
        s.lines()
            .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0"))
    })
}

/// The start of a `curl` command that runs as `nobody`.
fn as_nobody() -> Command {
    let mut c;
    if root() {
        use std::os::unix::process::CommandExt;
        c = Command::new("curl");
        c.uid(NOBODY).gid(NOBODY);
    } else {
        c = Command::new("sudo");
        c.args(["-n", "-u", "nobody", "curl"]);
    }
    c.current_dir("/").stdin(Stdio::null());
    c
}

/// Status and answer of one request, or `None` when the program could not run.
fn call(mut c: Command, port: u16, method: &str, path: &str) -> Option<(u16, String)> {
    let out = c
        .args(["-s", "-m", "10", "--noproxy", "*", "-X", method])
        .args(["-w", "\n%{http_code}"])
        .arg(format!("http://127.0.0.1:{port}{path}"))
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (body, status) = text.rsplit_once('\n')?;
    Some((status.parse().ok()?, body.to_string()))
}

/// Starts `program` twice, with and without the lock, and calls `paths` as this account and as `nobody`.
///
/// - `program`: gives the command for a port, without the lock.
/// - `paths`: a method and a path each; the first one is a health route.
pub fn check(program: impl Fn(u16) -> Command, paths: &[(&str, &str)]) {
    let can = as_nobody().arg("--version").output();
    if !can.is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: no curl, or this account may not run a program as `nobody`");
        return;
    }
    for lock in [None, Some("1")] {
        let port = free_port();
        let mut c = program(port);
        c.env_remove("NEXUS_ONLY_MY_ACCOUNT")
            .env_remove("NEXUS_MANAGEMENT_TOKEN")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(v) = lock {
            c.env("NEXUS_ONLY_MY_ACCOUNT", v);
        }
        let mut child = c.spawn().unwrap();
        for _ in 0..300 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let mine: Vec<_> = paths
            .iter()
            .map(|(m, p)| call(Command::new("curl"), port, m, p))
            .collect();
        let other: Vec<_> = paths
            .iter()
            .map(|(m, p)| call(as_nobody(), port, m, p))
            .collect();
        // Only the program this test started is stopped.
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            matches!(mine[0], Some((200, _))),
            "health for this account: {:?}",
            mine[0]
        );
        for ((path, mine), other) in paths.iter().zip(&mine).zip(&other) {
            let (mine, other) = (mine.as_ref().unwrap(), other.as_ref().unwrap());
            assert!(!mine.1.contains("other_account_refused"), "{path:?}");
            if lock.is_some() {
                assert_eq!(other.0, 403, "{path:?}: {}", other.1);
                assert!(
                    other.1.contains("other_account_refused"),
                    "{path:?}: {}",
                    other.1
                );
            } else {
                assert_eq!(
                    other.0, mine.0,
                    "without the lock nothing changes: {path:?}"
                );
            }
        }
    }
}
