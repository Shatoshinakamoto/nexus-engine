// =============================================================================
// File: crates/nexus-distil/src/files.rs
// Purpose: moving a finished file over its final name, with patience for Windows. Used by the ledger, the data keys and
//          packages (`handover`) and the outbox of the LoRA provider (nexus-runtime `lora_provider`).
// Inputs / trust boundaries: two paths in a folder of this program, chosen by the caller. Outputs: one move.
// Security controls:
//   - NIST SI-13 / SC-24 (known state on failure): the old file or the new one is there, never half of one.
//   - CWE-400, CWE-835: the wait is bounded (six pauses, 0.63 s together); every other error is reported at once.
// Dependencies: std only.
// =============================================================================

//! A patient rename.

use std::io;
use std::path::Path;
use std::time::Duration;

/// Moves `from` over `to`; an existing `to` is replaced.
///
/// On Windows another program that has just opened one of the two files (a virus scanner, the search index, a reader of
/// the folder) makes the move fail for a moment, although nothing is wrong. Such a failure is tried again.
///
/// # Errors
/// The error of the last try.
pub fn replace(from: &Path, to: &Path) -> io::Result<()> {
    patiently(
        || std::fs::rename(from, to),
        |e| cfg!(windows) && e.raw_os_error().is_some_and(passes_soon),
        std::thread::sleep,
    )
}

/// Windows error codes of a file that somebody else holds: access denied (5), sharing violation (32), lock violation (33).
/// Access denied can also be meant for good; then the bounded wait only delays the answer.
fn passes_soon(code: i32) -> bool {
    matches!(code, 5 | 32 | 33)
}

/// Runs `op` until it works, fails for good, or the pauses are used up.
fn patiently(
    mut op: impl FnMut() -> io::Result<()>,
    again: impl Fn(&io::Error) -> bool,
    mut wait: impl FnMut(Duration),
) -> io::Result<()> {
    for ms in [10, 20, 40, 80, 160, 320] {
        match op() {
            Err(e) if again(&e) => wait(Duration::from_millis(ms)),
            done => return done,
        }
    }
    op()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs an operation that fails `fails` times with `code`; returns the result, the tries and the time waited in ms.
    fn go(fails: u32, code: i32) -> (io::Result<()>, u32, u128) {
        let (mut tries, mut waited) = (0, 0);
        let r = patiently(
            || {
                tries += 1;
                if tries <= fails {
                    Err(io::Error::from_raw_os_error(code))
                } else {
                    Ok(())
                }
            },
            |e| e.raw_os_error().is_some_and(passes_soon),
            |d| waited += d.as_millis(),
        );
        (r, tries, waited)
    }

    #[test]
    fn a_short_lock_is_waited_out_and_nothing_else_is() {
        for code in [5, 32, 33] {
            let (r, tries, waited) = go(2, code);
            assert!(r.is_ok());
            assert_eq!((tries, waited), (3, 30));
        }
        // A missing file or a full disk does not get better by waiting.
        let (r, tries, waited) = go(1, 2);
        assert_eq!(r.unwrap_err().raw_os_error(), Some(2));
        assert_eq!((tries, waited), (1, 0));
        // A lock that stays is reported after a bounded time.
        let (r, tries, waited) = go(100, 32);
        assert_eq!(r.unwrap_err().raw_os_error(), Some(32));
        assert_eq!((tries, waited), (7, 630));
    }

    #[test]
    fn a_file_is_replaced_whole() {
        let d = std::env::temp_dir().join(format!("nxdistil-files-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (new, old) = (d.join("new"), d.join("old"));
        std::fs::write(&new, "new").unwrap();
        std::fs::write(&old, "old").unwrap();
        replace(&new, &old).unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"new");
        assert!(replace(&new, &old).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The reported case (PC run 2026-12-26): somebody holds the target without sharing it.
    #[cfg(windows)]
    #[test]
    fn a_target_that_is_held_for_a_moment_is_replaced() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = std::env::temp_dir().join(format!("nxdistil-held-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (new, old) = (d.join("new"), d.join("old"));
        std::fs::write(&new, "new").unwrap();
        std::fs::write(&old, "old").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&old)
            .unwrap();
        assert!(std::fs::rename(&new, &old).is_err());
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(held);
        });
        replace(&new, &old).unwrap();
        t.join().unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"new");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
