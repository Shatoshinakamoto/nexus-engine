// =============================================================================
// File: crates/nexus-proxy/tests/nexus_browse_start.rs
// Purpose: Runs the real `nexus-browse` program where it cannot start a browser and checks that it says why. Until
//          2026-12-22 every cause, a Windows computer included, gave "the browser did not start (check --chromium)".
// Inputs:  the built `nexus-browse` (Cargo's CARGO_BIN_EXE) and stand-ins for a browser that cannot run.
// Outputs: assertions on the exit code and stderr; nothing is written and nothing leaves this computer.
// Security: the message holds fixed texts only (CWE-209); a refused start opens no site (CWE-636, NIST SI-11).
// Dependencies: the Rust standard library.
// =============================================================================

use std::process::{Command, Output};

/// Starts `nexus-browse` with `chromium` as its browser. The model address is a closed port and is never reached.
fn browse(chromium: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nexus-browse"))
        .args(["--task", "x", "--allow", "example.com", "--model", "m"])
        .args(["--endpoint", "http://127.0.0.1:9", "--deny-all"])
        .args(["--chromium", chromium])
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn a_browser_that_does_not_start_is_explained() {
    for (chromium, reason) in [
        // Not a program at all, and a program that ends at once.
        ("/etc/hosts", "could not start the browser"),
        ("/bin/sh", "the browser ended"),
    ] {
        let begun = std::time::Instant::now();
        let out = browse(chromium);
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(4), "{chromium}: {err}");
        assert!(
            err.contains("the browser did not start") && err.contains(reason),
            "{chromium}: {err}"
        );
        assert!(out.stdout.is_empty(), "no report without a run");
        // A browser that is gone is noticed at once, not after the 30 s that one command may take.
        assert!(
            begun.elapsed().as_secs() < 20,
            "{chromium}: {:?}",
            begun.elapsed()
        );
    }
}

/// Elsewhere missing flags are an ordinary usage error, and the help is no error.
#[cfg(unix)]
#[test]
fn missing_flags_and_help_are_answered_as_usual() {
    for (args, code, text) in [
        (&[][..], 2, "--task"),
        (&["--help"][..], 0, "Usage: nexus-browse"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_nexus-browse"))
            .args(args)
            .output()
            .unwrap();
        let all = [out.stdout, out.stderr].concat();
        let all = String::from_utf8(all).unwrap();
        assert_eq!(out.status.code(), Some(code), "{all}");
        assert!(all.contains(text), "{all}");
    }
}

/// Windows: the reason comes before anything is checked, so nobody goes looking for another Chromium.
#[cfg(windows)]
#[test]
fn windows_is_refused_with_the_reason() {
    // With flags, and without any: nobody should first look up flags for a program that cannot run here.
    let bare = Command::new(env!("CARGO_BIN_EXE_nexus-browse")).output();
    for out in [browse("relative.exe"), bare.unwrap()] {
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(4), "{err}");
        assert!(err.contains("Windows") && err.contains("WSL"), "{err}");
    }
}
