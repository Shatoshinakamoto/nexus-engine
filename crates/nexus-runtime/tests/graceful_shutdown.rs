// =============================================================================
// File: crates/nexus-runtime/tests/graceful_shutdown.rs
// Purpose: Checks backend ideas 12 and 59 on the real binary: `GET /health` reports the version, and SIGTERM stops
//          the runtime through the graceful-shutdown path (exit status 0) instead of killing it mid-request.
// Inputs: the built `nexus-runtime` binary (Cargo's CARGO_BIN_EXE), a free loopback port, a temporary models folder.
// Security: loopback only, with an empty models folder (NIST SC-7). Unix only (SIGTERM).
// =============================================================================
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A port the OS says is free right now.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Plain HTTP/1.1 GET without a client library; returns the whole response text.
fn get(port: u16, path: &str) -> Option<String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    Some(out)
}

#[test]
fn health_has_the_version_and_sigterm_exits_cleanly() {
    let dir = std::env::temp_dir().join(format!("nexus-runtime-shutdown-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--models-dir",
        ])
        .arg(dir.join("models"))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("runtime.log")).unwrap())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    let body = loop {
        if let Some(r) = get(port, "/health") {
            break r;
        }
        assert!(
            Instant::now() < deadline,
            "the runtime did not answer /health"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(body.contains("\"service\":\"nexus-runtime\""), "{body}");
    assert!(
        body.contains(&format!("\"version\":\"{}\"", env!("CARGO_PKG_VERSION"))),
        "{body}"
    );
    // The start line is printed once the port is open, with the address that is really used.
    let log = std::fs::read_to_string(dir.join("runtime.log")).unwrap();
    assert!(
        log.contains(&format!("listening on http://127.0.0.1:{port} ")),
        "{log}"
    );

    let ok = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(ok.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "the runtime did not stop after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    // Killed by the signal would mean no exit code; graceful shutdown returns from main with 0.
    assert_eq!(
        status.code(),
        Some(0),
        "graceful exit, not death by signal: {status:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
