//! File: claude-rust/src-tauri/src/webkit_sandbox.rs
//!
//! Purpose: turns on WebKitGTK's sandbox for the processes that run the app window's page (Linux and the BSDs).
//! The WebKitGTK 4.1 API that Tauri 2 uses starts those web content processes WITHOUT WebKit's bubblewrap and
//! seccomp sandbox unless the app opts in, and Tauri does not opt in. The opt-in call
//! (`webkit_web_context_set_sandbox_enabled`) must run before the first web content process starts, and Tauri
//! offers no hook that early, so the app sets WebKit's own switch, `WEBKIT_FORCE_SANDBOX=1`, at start-up instead.
//! Found by the end-to-end test (tests/e2e/tauri-smoke.mjs), which now checks the result.
//! Inputs: the environment (`WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS`), the bubblewrap program at /usr/bin/bwrap.
//! Outputs: `WEBKIT_FORCE_SANDBOX=1` in this process's environment when the sandbox can start; the state, for the
//!          start-up log and the app's version list (support bundle).
//! Security (plan section 9.4; NIST SP 800-53 SC-39 process isolation, AC-6 least privilege; CWE-250, CWE-653):
//!  - With the sandbox, a page renderer that an attacker took over runs in its own user, PID and network
//!    namespaces, sees system folders read-only and none of the person's files, and runs under a seccomp filter.
//!  - bubblewrap is tried first with the same kinds of namespaces. When it is missing or cannot create them
//!    (some containers, kernels or policies that turn user namespaces off), the app still opens, unsandboxed like
//!    every other Tauri 2 app on Linux, and says so in its log and version list (accepted risk, see
//!    docs/SECURITY-LOG.md). Refusing to start there would leave the person with no app at all.
//!  - A person who sets `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS` is respected (WebKit itself obeys it); the
//!    log records it.
//!  - The probe runs a fixed absolute path with an empty environment, no shell, closed standard streams and a
//!    3-second limit (CWE-78, CWE-426, CWE-400).
//!
//! Dependencies: the Rust standard library only.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Where WebKitGTK's distribution builds look for bubblewrap (its compile-time BWRAP_EXECUTABLE).
pub const BWRAP: &str = "/usr/bin/bwrap";
/// WebKit's switch that turns the sandbox on for the 4.1 API.
const FORCE_VAR: &str = "WEBKIT_FORCE_SANDBOX";
/// WebKit's switch that turns the sandbox off whatever the app asks for.
const DISABLE_VAR: &str = "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS";
/// How long the bubblewrap probe may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Whether the page sandbox is on, and why not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Web content processes run inside bubblewrap with WebKit's seccomp filter.
    On,
    /// The person turned it off with WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS.
    DisabledByEnvironment,
    /// bubblewrap is not installed at /usr/bin/bwrap.
    NoBubblewrap,
    /// bubblewrap is installed but could not create the namespaces it needs.
    BubblewrapFailed,
}

impl State {
    /// A short description for the log and the version list.
    pub fn describe(self) -> &'static str {
        match self {
            State::On => "on (bubblewrap and seccomp)",
            State::DisabledByEnvironment => {
                "off: turned off with WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS"
            }
            State::NoBubblewrap => "off: bubblewrap (/usr/bin/bwrap) is not installed",
            State::BubblewrapFailed => "off: bubblewrap could not start on this system",
        }
    }
}

static STATE: OnceLock<State> = OnceLock::new();

/// The state decided at start-up, or None before [`enable`] ran.
pub fn state() -> Option<State> {
    STATE.get().copied()
}

/// The decision, from its inputs alone (unit-tested).
/// @param disable_var the value of WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS, if set; WebKit treats any value
///        other than "0" as "off".
/// @param bwrap_installed whether /usr/bin/bwrap is an executable file.
/// @param bwrap_works runs the probe; called only when the other inputs allow the sandbox.
pub fn decide(
    disable_var: Option<&str>,
    bwrap_installed: bool,
    bwrap_works: impl FnOnce() -> bool,
) -> State {
    if disable_var.is_some_and(|v| v != "0") {
        return State::DisabledByEnvironment;
    }
    if !bwrap_installed {
        return State::NoBubblewrap;
    }
    if bwrap_works() {
        State::On
    } else {
        State::BubblewrapFailed
    }
}

/// Decides and applies the sandbox setting. Must run at the very start of `main`, before any other thread exists
/// (it changes the process environment) and before GTK or WebKit start.
pub fn enable() -> State {
    let disable = std::env::var(DISABLE_VAR).ok();
    let state = decide(disable.as_deref(), is_executable(Path::new(BWRAP)), probe);
    if state == State::On {
        // SECURITY: WebKit reads this when it creates the web context, so every web content process of the window
        // starts inside the sandbox (NIST SC-39). Setting the environment is sound here: `main` calls this before
        // it starts any thread, so nothing reads the environment concurrently.
        std::env::set_var(FORCE_VAR, "1");
    }
    *STATE.get_or_init(|| state)
}

/// True when `path` is a regular file with an execute bit.
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Runs `bwrap --unshare-all --die-with-parent --ro-bind / / <true>`: the namespaces WebKit's launcher asks for.
/// @returns true when bubblewrap ran the command and it exited 0 within the time limit.
fn probe() -> bool {
    let Some(truth) = ["/usr/bin/true", "/bin/true"]
        .into_iter()
        .find(|p| is_executable(Path::new(p)))
    else {
        return false;
    };
    // SECURITY: fixed absolute program, fixed arguments, empty environment, no shell (CWE-78, CWE-426).
    let spawned = Command::new(BWRAP)
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--ro-bind",
            "/",
            "/",
            truth,
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return false;
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if started.elapsed() < PROBE_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(5));
            }
            // SECURITY: a probe that hangs or cannot be waited for counts as failed, and is stopped (CWE-400).
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sandbox_is_on_only_when_bubblewrap_works_and_nobody_turned_it_off() {
        assert_eq!(decide(None, true, || true), State::On);
        assert_eq!(decide(Some("0"), true, || true), State::On);
        assert_eq!(decide(None, true, || false), State::BubblewrapFailed);
        assert_eq!(decide(None, false, || true), State::NoBubblewrap);
        for v in ["1", "yes", ""] {
            assert_eq!(
                decide(Some(v), true, || true),
                State::DisabledByEnvironment,
                "{v:?}"
            );
        }
    }

    #[test]
    fn the_probe_runs_only_when_it_can_matter() {
        let ran = std::cell::Cell::new(false);
        let _ = decide(Some("1"), true, || {
            ran.set(true);
            true
        });
        let _ = decide(None, false, || {
            ran.set(true);
            true
        });
        assert!(!ran.get());
    }

    #[test]
    fn every_state_has_a_description() {
        for s in [
            State::On,
            State::DisabledByEnvironment,
            State::NoBubblewrap,
            State::BubblewrapFailed,
        ] {
            assert!(!s.describe().is_empty());
        }
        assert!(State::On.describe().starts_with("on"));
        assert!(State::NoBubblewrap.describe().starts_with("off"));
    }
}
