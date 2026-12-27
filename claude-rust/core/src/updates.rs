//! File: claude-rust/core/src/updates.rs
//! Purpose: In-app updates of NEXUS Desktop (plan section 10.4): the bridge methods `updates.check` and
//! `updates.install`, the rules they follow, and the port through which the Tauri shell asks its updater. The core
//! never downloads anything itself; the shell's updater (tauri-plugin-updater) fetches the feed over https,
//! checks the minisign signature of the package with the public key built into the app, and installs it.
//! Inputs: the privacy switch `privacy.allowUpdateChecks`; the feed's answer (untrusted: version, notes, date);
//! the window's `version` argument (untrusted).
//! Outputs: `{ok, available, version, current, notes, date}` for a check; `{ok, installed}` after an install.
//! Security:
//!  - Off by default and enforced here, not only in the interface: with the switch off nothing is contacted
//!    (privacy by default, plan section 10.4; NIST SP 800-53 AC-21 information sharing).
//!  - Nothing is downloaded or installed without a native confirmation that names the exact version, and the
//!    install must match a version a check found in this session, so the window cannot pick another package
//!    (CWE-494, CWE-345, CWE-807).
//!  - The package's signature is checked by the updater with the app's own public key before anything is
//!    installed; a build without a key, or without a feed, reports "not set up" and contacts nothing (fail
//!    closed, NIST SP 800-218 PS.2, SI-7(15)).
//!  - Feed text is cleaned before the window sees it: no control characters, secrets masked, length capped
//!    (CWE-117, CWE-451, CWE-400); the version must be strict semantic-version text (CWE-20).
//!  - An install is refused while a reply, a download or a runtime job is going, because the install ends them
//!    (LTX-X6; NIST SP 800-53 SC-24, fail in known state).
//!
//! Dependencies: crate::describe (the confirmation), crate::errors (cleaning), serde_json.

use crate::approvals::BoxFuture;
use crate::describe::{clean_dialog_text, ApprovalRequest};
use crate::errors::clean_text;
use serde_json::{json, Value};
use std::sync::Mutex;

/// Longest version text accepted from the feed or the window.
pub const MAX_VERSION_CHARS: usize = 64;
/// Longest release-notes text passed to the window (after cleaning).
pub const MAX_NOTES_CHARS: usize = 1000;
/// Longest release-date text passed to the window.
const MAX_DATE_CHARS: usize = 40;

/// Work that an install would cut off (LTX-X6).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Working {
    /// Chat replies being written.
    pub replies: usize,
    /// Model downloads that are transferring.
    pub downloads: usize,
    /// Jobs of the runtime this app started: queued, running or stopping. `None`: the runtime did not say.
    pub jobs: Option<usize>,
}

impl Working {
    /// @returns why an install has to wait, in the person's words; `None` when nothing is going on.
    /// A runtime that does not answer counts as busy: a loaded machine is just when a job is running.
    pub fn reason(&self) -> Option<String> {
        let count = |n: usize, one: &str, many: &str| match n {
            0 => None,
            1 => Some(format!("1 {one}")),
            n => Some(format!("{n} {many}")),
        };
        let list: Vec<String> = [
            count(self.replies, "chat reply", "chat replies"),
            count(self.downloads, "download", "downloads"),
            count(self.jobs.unwrap_or(0), "runtime job", "runtime jobs"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !list.is_empty() {
            return Some(format!(
                "An update closes everything, and this is still running: {}. Wait until it is done or stop it, then install again.",
                list.join(", ")
            ));
        }
        self.jobs.is_none().then(|| {
            "The runtime did not say whether it is working on something. Try again, or stop it on Home first.".into()
        })
    }
}

/// Counts the jobs a worker still has in the runtime's `GET /v1/nexus/jobs` answer.
/// @returns `None` when the answer has no job list. Interrupted jobs do not count: they wait for the person.
pub fn open_jobs(answer: &Value) -> Option<usize> {
    let jobs = answer.get("jobs")?.as_array()?;
    let open = |j: &&Value| {
        matches!(
            j.get("state").and_then(Value::as_str),
            Some("queued" | "running" | "cancel-requested")
        )
    };
    Some(jobs.iter().filter(open).count())
}

/// The answer for an install that has to wait: `{ok: false, error, code: "E_BUSY"}`.
pub fn busy(reason: &str) -> Value {
    failure(reason, "E_BUSY")
}

/// What a check found.
#[derive(Clone, Debug, PartialEq)]
pub struct UpdateInfo {
    /// The new version, as the feed names it.
    pub version: String,
    /// The version running now.
    pub current: String,
    /// Release notes from the feed (untrusted; cleaned before use).
    pub notes: String,
    /// Release date from the feed, if any (untrusted; cleaned before use).
    pub date: Option<String>,
}

/// The shell's updater (tauri-plugin-updater in the app, a fake in tests).
pub trait UpdatePort: Send + Sync {
    /// False when this build has no update feed or no public key: nothing is ever contacted then.
    fn configured(&self) -> bool;
    /// Asks the feed once. `Ok(None)`: this is the newest version.
    fn check(&self) -> BoxFuture<Result<Option<UpdateInfo>, String>>;
    /// Downloads exactly `version`, checks its signature and installs it. The implementation must refuse a
    /// version other than the one the feed offers now.
    fn install(&self, version: String) -> BoxFuture<Result<(), String>>;
}

/// [`UpdatePort`] for a build without updates (tests, development builds, builds made without a key).
pub struct NoUpdates;

impl UpdatePort for NoUpdates {
    fn configured(&self) -> bool {
        false
    }
    fn check(&self) -> BoxFuture<Result<Option<UpdateInfo>, String>> {
        Box::pin(async { Err("not set up".into()) })
    }
    fn install(&self, _version: String) -> BoxFuture<Result<(), String>> {
        Box::pin(async { Err("not set up".into()) })
    }
}

/// True for strict semantic-version text: `MAJOR.MINOR.PATCH`, numbers without leading zeros, and an optional
/// `-prerelease` of letters, digits, dots and hyphens; at most [`MAX_VERSION_CHARS`].
/// SECURITY: allow-list format check of untrusted text before it reaches a dialog or the updater (CWE-20).
pub fn is_version(v: &str) -> bool {
    if v.is_empty() || v.len() > MAX_VERSION_CHARS {
        return false;
    }
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let nums: Vec<&str> = core.split('.').collect();
    let num_ok = |n: &&str| {
        !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n.len() == 1 || !n.starts_with('0'))
    };
    if nums.len() != 3 || !nums.iter().all(num_ok) {
        return false;
    }
    match pre {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.split('.').all(|part| {
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
    }
}

/// The confirmation before an update is downloaded and installed.
/// SECURITY: names the exact version going in and the one being replaced, and says the signature is checked
/// first, so the person decides about what really happens (CWE-451).
pub fn describe_install(info: &UpdateInfo) -> ApprovalRequest {
    ApprovalRequest {
        action: "updates.install".into(),
        target: info.version.clone(),
        title: format!("Install NEXUS Desktop {}?", info.version),
        detail: vec![
            format!("Replaces version {}.", info.current),
            "The package is downloaded from the update feed, and its signature is checked against this app's built-in key before anything is installed.".into(),
            "NEXUS Desktop stops its services and closes for the install (Windows) or installs in place (macOS). Open it again afterwards; it does not restart by itself.".into(),
        ],
        body: json!({ "version": info.version }),
        allow_label: Some("Install".into()),
    }
}

/// Remembers the update the last check found, so an install can only take that one.
#[derive(Default)]
pub struct Offered(Mutex<Option<UpdateInfo>>);

impl Offered {
    /// Stores what a check found (or clears it).
    pub fn set(&self, info: Option<UpdateInfo>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = info;
    }
    /// The offered update, when it is `version`.
    pub fn matching(&self, version: &str) -> Option<UpdateInfo> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|i| i.version == version)
    }
}

/// Feed or updater text made safe to show: no control, line-separator or bidi characters, secrets masked, at most
/// `max` UTF-16 units.
/// SECURITY: bidi overrides could make the notes read differently from what they say (CWE-451); line breaks
/// could fake extra lines (CWE-117).
fn feed_text(text: &str, max: usize) -> String {
    clean_text(&clean_dialog_text(text), max)
}

/// A failed answer in the bridge's usual shape.
fn failure(error: &str, code: &str) -> Value {
    json!({ "ok": false, "error": error, "code": code })
}

/// Bridge `updates.check`.
/// @param allowed the privacy switch. @param port the updater. @param offered this session's offered update.
/// @returns `{ok: true, available: false, current}` or `{ok: true, available: true, version, current, notes,
/// date}`, or a failure with `E_PRIVACY_LOCK`, `E_UNAVAILABLE` or `E_UPSTREAM`.
pub async fn check(
    allowed: bool,
    port: &dyn UpdatePort,
    offered: &Offered,
    current: &str,
) -> Value {
    // SECURITY: the privacy switch is enforced here; with it off, nothing is contacted (AC-21).
    if !allowed {
        return failure(
            "Update checks are turned off in Settings › Privacy.",
            "E_PRIVACY_LOCK",
        );
    }
    if !port.configured() {
        return failure(
            "This build of NEXUS Desktop has no update feed set up. Install new versions by hand.",
            "E_UNAVAILABLE",
        );
    }
    match port.check().await {
        Ok(None) => {
            offered.set(None);
            json!({ "ok": true, "available": false, "current": current })
        }
        Ok(Some(info)) => {
            // SECURITY: the feed is untrusted: a malformed version is refused, text is cleaned and capped.
            if !is_version(&info.version) {
                offered.set(None);
                return failure(
                    "The update feed named a version this app cannot read, so it was ignored.",
                    "E_UPSTREAM",
                );
            }
            let clean = UpdateInfo {
                version: info.version.clone(),
                current: current.to_string(),
                notes: feed_text(&info.notes, MAX_NOTES_CHARS),
                date: info.date.as_deref().map(|d| feed_text(d, MAX_DATE_CHARS)),
            };
            offered.set(Some(clean.clone()));
            json!({
                "ok": true,
                "available": true,
                "version": clean.version,
                "current": clean.current,
                "notes": clean.notes,
                "date": clean.date,
            })
        }
        Err(e) => {
            offered.set(None);
            failure(
                &format!("Could not check for updates: {}", feed_text(&e, 200)),
                "E_UPSTREAM",
            )
        }
    }
}

/// The checks before an install: a version argument that is a version, and the one the last check offered.
/// @returns the offered update, or a failure answer.
pub fn install_target(
    allowed: bool,
    port: &dyn UpdatePort,
    offered: &Offered,
    version: Option<&Value>,
) -> Result<UpdateInfo, Value> {
    if !allowed {
        return Err(failure(
            "Update checks are turned off in Settings › Privacy.",
            "E_PRIVACY_LOCK",
        ));
    }
    if !port.configured() {
        return Err(failure(
            "This build of NEXUS Desktop has no update feed set up.",
            "E_UNAVAILABLE",
        ));
    }
    let Some(v) = version.and_then(Value::as_str).filter(|v| is_version(v)) else {
        return Err(failure("Name the version to install.", "E_BAD_REQUEST"));
    };
    // SECURITY: only the version a check in this session offered can be installed (CWE-807).
    offered.matching(v).ok_or_else(|| {
        failure(
            "Check for updates first; that version is not on offer.",
            "E_BAD_REQUEST",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A feed that answers what the test says and records installs.
    struct Fake {
        configured: bool,
        answer: Result<Option<UpdateInfo>, String>,
        installed: Arc<Mutex<Vec<String>>>,
    }
    impl UpdatePort for Fake {
        fn configured(&self) -> bool {
            self.configured
        }
        fn check(&self) -> BoxFuture<Result<Option<UpdateInfo>, String>> {
            let a = self.answer.clone();
            Box::pin(async move { a })
        }
        fn install(&self, version: String) -> BoxFuture<Result<(), String>> {
            self.installed.lock().unwrap().push(version);
            Box::pin(async { Ok(()) })
        }
    }
    fn info(v: &str, notes: &str) -> UpdateInfo {
        UpdateInfo {
            version: v.into(),
            current: "feed-says".into(),
            notes: notes.into(),
            date: Some("2026-12-01T00:00:00Z".into()),
        }
    }
    fn fake(answer: Result<Option<UpdateInfo>, String>) -> Fake {
        Fake {
            configured: true,
            answer,
            installed: Arc::default(),
        }
    }
    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn work_in_progress_is_named_and_a_silent_runtime_counts_as_busy() {
        let idle = Working { jobs: Some(0), ..Working::default() };
        assert_eq!(idle.reason(), None);
        let some = Working { replies: 1, downloads: 2, jobs: Some(1) }.reason().unwrap();
        assert!(some.contains("1 chat reply, 2 downloads, 1 runtime job."), "{some}");
        assert!(Working::default().reason().unwrap().contains("did not say"));
        // What is known is said, also when the runtime is silent.
        assert!(Working { replies: 2, ..Working::default() }.reason().unwrap().contains("2 chat replies."));
    }

    #[test]
    fn only_jobs_with_a_worker_count() {
        let list = json!({"jobs": [{"state": "queued"}, {"state": "running"}, {"state": "cancel-requested"},
            {"state": "completed"}, {"state": "failed"}, {"state": "cancelled"}, {"state": "interrupted"}, {}]});
        assert_eq!(open_jobs(&list), Some(3));
        assert_eq!(open_jobs(&json!({"jobs": []})), Some(0));
        assert_eq!(open_jobs(&json!({"error": "no"})), None);
    }

    #[test]
    fn versions_are_strict() {
        for ok in ["0.1.0", "1.2.3", "10.20.30", "1.0.0-beta.1", "2.0.0-rc-1"] {
            assert!(is_version(ok), "{ok}");
        }
        for bad in [
            "",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.3-",
            "1.2.3-a..b",
            "v1.2.3",
            "1.2.3 ",
            "1.2.3-é",
            "1.2.3+build",
            &"1".repeat(65),
        ] {
            assert!(!is_version(bad), "{bad}");
        }
    }

    #[test]
    fn nothing_is_contacted_when_the_switch_is_off_or_the_build_has_no_feed() {
        let offered = Offered::default();
        let r = run(check(
            false,
            &fake(Ok(Some(info("9.9.9", "")))),
            &offered,
            "0.1.0",
        ));
        assert_eq!(r["code"], "E_PRIVACY_LOCK");
        let r = run(check(true, &NoUpdates, &offered, "0.1.0"));
        assert_eq!(r["code"], "E_UNAVAILABLE");
        assert!(offered.matching("9.9.9").is_none());
    }

    #[test]
    fn a_check_cleans_feed_text_and_offers_only_a_valid_version() {
        let offered = Offered::default();
        let notes = format!(
            "Fixes\u{202e}\nline two token=abcdef123456 {}",
            "x".repeat(2000)
        );
        let r = run(check(
            true,
            &fake(Ok(Some(info("0.2.0", &notes)))),
            &offered,
            "0.1.0",
        ));
        assert_eq!(r["ok"], true);
        assert_eq!(r["available"], true);
        assert_eq!(
            r["current"], "0.1.0",
            "the running version comes from the app, not the feed"
        );
        let shown = r["notes"].as_str().unwrap();
        assert!(!shown.contains('\n') && !shown.contains('\u{202e}'));
        assert!(
            !shown.contains("abcdef123456"),
            "secret-like text is masked"
        );
        assert!(shown.encode_utf16().count() <= MAX_NOTES_CHARS);
        assert!(offered.matching("0.2.0").is_some());

        let r = run(check(
            true,
            &fake(Ok(Some(info("0.2.0; rm -rf /", "")))),
            &offered,
            "0.1.0",
        ));
        assert_eq!(r["code"], "E_UPSTREAM");
        assert!(
            offered.matching("0.2.0").is_none(),
            "a bad answer clears the earlier offer"
        );

        let r = run(check(true, &fake(Ok(None)), &offered, "0.1.0"));
        assert_eq!(
            (r["ok"].clone(), r["available"].clone()),
            (json!(true), json!(false))
        );
        let r = run(check(
            true,
            &fake(Err("dns error\nat line 2".into())),
            &offered,
            "0.1.0",
        ));
        assert_eq!(r["code"], "E_UPSTREAM");
        assert!(!r["error"].as_str().unwrap().contains('\n'));
    }

    #[test]
    fn only_the_offered_version_can_be_installed() {
        let offered = Offered::default();
        let port = fake(Ok(Some(info("0.2.0", ""))));
        assert_eq!(
            install_target(true, &port, &offered, Some(&json!("0.2.0"))).unwrap_err()["code"],
            "E_BAD_REQUEST",
            "no check yet"
        );
        run(check(true, &port, &offered, "0.1.0"));
        assert_eq!(
            install_target(true, &port, &offered, Some(&json!("0.2.0")))
                .unwrap()
                .version,
            "0.2.0"
        );
        assert_eq!(
            install_target(true, &port, &offered, Some(&json!("0.3.0"))).unwrap_err()["code"],
            "E_BAD_REQUEST"
        );
        assert_eq!(
            install_target(true, &port, &offered, Some(&json!(5))).unwrap_err()["code"],
            "E_BAD_REQUEST"
        );
        assert_eq!(
            install_target(false, &port, &offered, Some(&json!("0.2.0"))).unwrap_err()["code"],
            "E_PRIVACY_LOCK"
        );
        assert_eq!(
            install_target(true, &NoUpdates, &offered, Some(&json!("0.2.0"))).unwrap_err()["code"],
            "E_UNAVAILABLE"
        );
        assert!(
            port.installed.lock().unwrap().is_empty(),
            "nothing installs without the bridge's confirmation"
        );
    }

    #[test]
    fn the_confirmation_names_both_versions_and_the_signature_check() {
        let mut i = info("0.2.0", "");
        i.current = "0.1.0".into();
        let a = describe_install(&i);
        assert_eq!(a.action, "updates.install");
        assert_eq!(a.title, "Install NEXUS Desktop 0.2.0?");
        assert!(a.detail[0].contains("0.1.0"));
        assert!(a.detail[1].contains("signature"));
        assert_eq!(a.body, json!({ "version": "0.2.0" }));
        assert_eq!(a.allow_label.as_deref(), Some("Install"));
        assert!(
            a.detail[2].contains("does not restart"),
            "no surprise restart"
        );
    }
}
