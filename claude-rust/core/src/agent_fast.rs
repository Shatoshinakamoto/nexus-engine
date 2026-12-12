//! File: claude-rust/core/src/agent_fast.rs
//!
//! Purpose: NTI-39/NTI-40 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the two small pieces that let the `nexus`
//! terminal agent work with fast-anything (the pinned upstream fork in third_party/fast-anything, MIT OR Apache-2.0):
//!
//! 1. `nexus fast ARGS...` runs the fast-anything program with ARGS, so a person who installed NEXUS has one command
//!    name for both tools ([`locate`]).
//! 2. `nexus ... -` reads the task from standard input ([`read_task`]). fast-anything hands its TASK.md to any agent
//!    command on standard input, so `fast-anything port --agent "nexus --endpoint URL --model NAME --mode auto-edit -"`
//!    makes the local NEXUS model the porting agent instead of a cloud CLI.
//!
//! Inputs and trust boundaries:
//! - ARGS come from the person's own command line and are passed on as an argument vector: no shell, so nothing in
//!   them is re-parsed (CWE-78).
//! - The fast-anything program path comes from `NEXUS_FAST_ANYTHING_BIN`, the folder of the running `nexus`, or PATH.
//!   Only absolute locations are accepted; relative PATH entries such as `.` are skipped, so a program planted in the
//!   project folder is never run by name (CWE-426 untrusted search path, NIST SP 800-53 CM-7).
//! - The standard-input task is untrusted text (it may come from another program): it is capped at
//!   [`MAX_STDIN_TASK_BYTES`] (CWE-400 resource exhaustion), must be UTF-8 without NUL bytes (CWE-20 input validation)
//!   and must not be empty. It only becomes the model's task text; it never selects files, commands or approvals.
//!
//! Approvals: when the task comes from standard input, standard input is not a terminal, so the agent's
//! TerminalApprover denies every command (deny by default, NIST AC-3). File edits follow --mode as usual. That is the
//! intended shape for fast-anything: it builds and verifies the port itself after the agent exits.
//!
//! Dependencies: the standard library only.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Largest task accepted on standard input (256 KiB). fast-anything's TASK.md is a few KiB; the cap only stops a
/// runaway pipe from filling memory (CWE-400).
pub const MAX_STDIN_TASK_BYTES: usize = 256 * 1024;

/// Environment variable naming the fast-anything program explicitly (absolute path).
pub const BIN_ENV: &str = "NEXUS_FAST_ANYTHING_BIN";

/// File name of the fast-anything program on this platform.
pub fn bin_name() -> &'static str {
    if cfg!(windows) { "fast-anything.exe" } else { "fast-anything" }
}

/// Reads the agent's task from `r` (standard input for the `-` task argument).
///
/// * `r` - where the task text comes from; read at most `cap + 1` bytes.
/// * `cap` - largest accepted size in bytes (callers pass [`MAX_STDIN_TASK_BYTES`]).
///
/// Returns the task with surrounding whitespace trimmed, or a short error for the person.
///
/// Security: bounded read (CWE-400); refuses non-UTF-8 and NUL bytes, which mean binary input rather than a task
/// (CWE-20); refuses an empty task so a closed pipe does not start an agent with nothing to do. The error text never
/// echoes the input (CWE-209).
pub fn read_task(r: &mut dyn Read, cap: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    // SECURITY: `take(cap + 1)` bounds memory whatever the writer sends; one extra byte tells "exactly cap" from "over".
    r.take(cap as u64 + 1).read_to_end(&mut buf).map_err(|_| "could not read the task from standard input".to_string())?;
    if buf.len() > cap {
        return Err(format!("the task on standard input is over {} KiB", cap / 1024));
    }
    // SECURITY: a NUL byte means binary data, not a task (CWE-20); refuse rather than pass it to the model.
    if buf.contains(&0) {
        return Err("the task on standard input has NUL bytes (binary data?)".into());
    }
    let text = String::from_utf8(buf).map_err(|_| "the task on standard input is not UTF-8 text".to_string())?;
    let text = text.trim();
    if text.is_empty() {
        return Err("the task on standard input is empty".into());
    }
    Ok(text.to_string())
}

/// Finds the fast-anything program.
///
/// Order: `env_bin` (the value of [`BIN_ENV`]), then a `fast-anything` next to the running program (`exe`, as the
/// NEXUS installer places its programs side by side), then each absolute folder in `path_var` (the PATH value).
///
/// * `env_bin` - explicit path; must be absolute and an existing file, else an error (an explicit choice that does
///   not work is reported, not silently replaced by another program).
/// * `exe` - path of the running `nexus` program, if known.
/// * `path_var` - the PATH value, if any.
///
/// Returns the program path, or an error that says how to install or point to it.
///
/// Security: only absolute paths are ever returned. Relative PATH entries (`.`, empty entries, `bin`) are skipped,
/// so running `nexus fast` inside an untrusted project folder cannot pick up a planted `fast-anything` there
/// (CWE-426, CWE-427).
pub fn locate(env_bin: Option<OsString>, exe: Option<PathBuf>, path_var: Option<OsString>) -> Result<PathBuf, String> {
    if let Some(v) = env_bin.filter(|v| !v.is_empty()) {
        let p = PathBuf::from(v);
        // SECURITY: an explicit setting must be absolute (no lookup relative to the current folder, CWE-426).
        if !p.is_absolute() {
            return Err(format!("{BIN_ENV} must be an absolute path"));
        }
        if !p.is_file() {
            return Err(format!("{BIN_ENV} does not name a file"));
        }
        return Ok(p);
    }
    if let Some(dir) = exe.as_deref().and_then(Path::parent).filter(|d| d.is_absolute()) {
        let p = dir.join(bin_name());
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(path) = path_var {
        for dir in std::env::split_paths(&path) {
            // SECURITY: skip relative and empty PATH entries; they resolve against the current (project) folder.
            if !dir.is_absolute() {
                continue;
            }
            let p = dir.join(bin_name());
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err(format!(
        "fast-anything is not installed: build it with `cargo install --locked --path third_party/fast-anything` from a \
         NEXUS checkout, or set {BIN_ENV} to its absolute path"
    ))
}

/// Exit code for `nexus fast`: the child's own code when it is 0..=255, else 1 (killed by a signal or out of range).
pub fn exit_code(code: Option<i32>) -> u8 {
    code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn task_from_stdin_is_trimmed() {
        let mut r = Cursor::new(b"  port the hot loop\n\n".to_vec());
        assert_eq!(read_task(&mut r, 1024).unwrap(), "port the hot loop");
    }

    #[test]
    fn task_at_cap_is_accepted_and_over_cap_refused() {
        let mut r = Cursor::new(vec![b'a'; 2048]);
        assert_eq!(read_task(&mut r, 2048).unwrap().len(), 2048);
        let mut r = Cursor::new(vec![b'a'; 2049]);
        let e = read_task(&mut r, 2048).unwrap_err();
        assert!(e.contains("over 2 KiB"), "{e}");
    }

    #[test]
    fn binary_empty_and_non_utf8_tasks_are_refused() {
        assert!(read_task(&mut Cursor::new(b"a\0b".to_vec()), 64).unwrap_err().contains("NUL"));
        assert!(read_task(&mut Cursor::new(b" \n\t ".to_vec()), 64).unwrap_err().contains("empty"));
        assert!(read_task(&mut Cursor::new(vec![0xff, 0xfe, b'a']), 64).unwrap_err().contains("UTF-8"));
    }

    #[test]
    fn refusal_never_echoes_the_input() {
        let secret = b"\xffTOPSECRET-should-not-appear";
        let e = read_task(&mut Cursor::new(secret.to_vec()), 64).unwrap_err();
        assert!(!e.contains("TOPSECRET"));
    }

    fn fake_bin(dir: &Path) -> PathBuf {
        let p = dir.join(bin_name());
        std::fs::write(&p, b"#!/bin/sh\n").unwrap();
        p
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-agent-fast-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn explicit_setting_wins_and_must_be_absolute_file() {
        let d = tmp("env");
        let bin = fake_bin(&d);
        assert_eq!(locate(Some(bin.clone().into()), None, None).unwrap(), bin);
        assert!(locate(Some("fast-anything".into()), None, None).unwrap_err().contains("absolute"));
        assert!(locate(Some(d.join("missing").into()), None, None).unwrap_err().contains("does not name a file"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sibling_of_nexus_is_found_before_path() {
        let sib = tmp("sib");
        let on_path = tmp("path");
        let want = fake_bin(&sib);
        fake_bin(&on_path);
        let path = std::env::join_paths([on_path.as_path()]).unwrap();
        assert_eq!(locate(None, Some(sib.join("nexus")), Some(path)).unwrap(), want);
        let _ = std::fs::remove_dir_all(&sib);
        let _ = std::fs::remove_dir_all(&on_path);
    }

    #[test]
    fn relative_path_entries_are_skipped() {
        // SECURITY test (CWE-426): a relative PATH entry naming a folder that holds a planted program is ignored.
        let cwd = std::env::current_dir().unwrap();
        let planted = cwd.join(format!("agent-fast-planted-{}", std::process::id()));
        std::fs::create_dir_all(&planted).unwrap();
        fake_bin(&planted);
        let rel = PathBuf::from(planted.file_name().unwrap());
        let path = std::env::join_paths([rel.as_path(), Path::new("")]).unwrap();
        let e = locate(None, None, Some(path)).unwrap_err();
        assert!(e.contains("not installed"), "{e}");
        let _ = std::fs::remove_dir_all(&planted);
    }

    #[test]
    fn exit_codes_are_passed_through_or_one() {
        assert_eq!(exit_code(Some(0)), 0);
        assert_eq!(exit_code(Some(3)), 3);
        assert_eq!(exit_code(Some(-1)), 1);
        assert_eq!(exit_code(Some(300)), 1);
        assert_eq!(exit_code(None), 1);
    }
}
