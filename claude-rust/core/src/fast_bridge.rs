//! File: claude-rust/core/src/fast_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: NTI-41 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), the Develop tab's "Speed up this project" card.
//! Six `develop.act` actions drive the pinned fast-anything program (third_party/fast-anything, MIT OR Apache-2.0
//! by EL4CTEO) in an attached project folder: `fastStatus` (read the last scan and the ports), `fastScan` (run the
//! app under a profiler and rank its hot functions), `fastPort` (record real calls and let the local NEXUS model
//! write the Rust port through `nexus ... -`, then build and replay), `fastVerify`, `fastEnable` (switch the app to
//! a verified port) and `fastDisable` (switch back). Pure helpers are in crate::fast_kit.
//! Inputs: window payloads (untrusted); fast-anything's JSON answers (local program, still checked).
//! Outputs: `{ok, ...}` envelopes for the card; activity-log entries; files fast-anything writes in `.fast/` and,
//! after enable only, in the app.
//!
//! Security controls:
//! - Person only: a model (`as: "model"`) may read `fastStatus` and nothing else, also inside a Bypass window,
//!   because these actions run the person's app, run a model that writes native code, or change the app (NIST AC-6).
//! - Native dialogs, every time: scan shows the exact app command; port shows the model, endpoint and function;
//!   enable shows the port's source files, its replay result and the SHA-256 of those sources, and the digest is
//!   checked again just before the switch (CWE-862, CWE-367). Enable never passes `--force`: only a port that
//!   passed verify can be switched on. Disable (the undo) and verify need no dialog.
//! - Programs are found only at absolute locations (crate::agent_fast::locate, next to this app, PATH absolute
//!   entries; CWE-426/CWE-427) and run as argument vectors with `--` before the app command (CWE-78, CWE-88).
//! - Runs happen in the attached folder only, with the reduced check environment (no keys, CWE-526), no stdin, a
//!   time limit, kill on timeout or drop, bounded output (CWE-400), one run at a time (CWE-770).
//! - The porting agent talks only to the local runtime on 127.0.0.1 (CWE-918); with its task on stdin it refuses
//!   every shell command and edits only inside the port's crate folder (NTI-40, agent_cli).
//! - Every run and every decision is written to the hash-chained activity log (NIST AU-2, AU-10).
//!
//! Dependencies: tokio::process (workspace), crate::fast_kit, crate::agent_fast, crate::develop (check environment).

use super::*;
use crate::describe::ApprovalRequest;
use crate::develop::{self, Actor};
use crate::fast_kit as kit;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use tokio::io::AsyncReadExt;

/// True while a fast-anything run is going (one at a time).
static FAST_RUNNING: AtomicBool = AtomicBool::new(false);

struct FastFlag;
impl Drop for FastFlag {
    fn drop(&mut self) {
        FAST_RUNNING.store(false, Ordering::SeqCst);
    }
}

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

/// The program's file name on this platform.
fn exe_name(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

/// Finds a program shipped with NEXUS Desktop (NTI-43): in the installed app's `bin/` folder, next to this app, else in
/// absolute PATH folders. fast-anything also honours NEXUS_FAST_ANYTHING_BIN.
/// @param bundled the installed app's `bin/` folder ([`Bridge::bundled_bin`]). On Linux it is not near the app's own
/// program (`/usr/lib/NEXUS Desktop/bin` and `/usr/bin`), so it cannot be found from there. None in development.
///
/// Security: only absolute candidates; relative PATH entries are skipped (CWE-426, CWE-427). The shipped copy comes
/// before one in a PATH folder.
pub(super) fn find_program(name: &str, bundled: Option<&Path>) -> Option<PathBuf> {
    let file = exe_name(name);
    let exe = std::env::current_exe().ok();
    if name == "fast-anything" {
        if let Some(v) = std::env::var_os(crate::agent_fast::BIN_ENV).filter(|v| !v.is_empty()) {
            // SECURITY: an explicit setting must be an absolute path to a file; otherwise nothing is used.
            return crate::agent_fast::locate(Some(v), None, None).ok();
        }
    }
    if let Some(p) = bundled.filter(|d| d.is_absolute()).map(|d| d.join(&file)).filter(|p| p.is_file()) {
        return Some(p);
    }
    if let Some(dir) = exe.as_deref().and_then(Path::parent).filter(|d| d.is_absolute()) {
        for cand in [
            dir.join(&file),
            dir.join("bin").join(&file),
            dir.join("../Resources/bin").join(&file),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(&file))
        .find(|p| p.is_file())
}

/// What one run returned.
struct FastRun {
    code: Option<i32>,
    timed_out: bool,
    out: Vec<u8>,
    err: Vec<u8>,
}

impl Bridge {
    /// The installed app's `bin/` folder with the programs that ship with it; None in development builds.
    pub(super) fn bundled_bin(&self) -> Option<&Path> {
        self.deps.setup.env.bundled_dir.as_deref().map(Path::new)
    }

    /// `develop.act fast*`: dispatch with the actor rule (model: fastStatus only).
    pub(super) async fn develop_fast(&self, action: &str, actor: Actor, p: &Value) -> Result<Value, BridgeError> {
        // SECURITY: deny by default for the model actor, Bypass or not (NIST AC-6).
        if actor == Actor::Model && action != "fastStatus" {
            return Ok(bad("Only the person can do that."));
        }
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        match action {
            "fastStatus" => self.fast_status(&w.root).await,
            "fastScan" => self.fast_scan(&w.root, p).await,
            "fastPort" => self.fast_port(&w.root, p).await,
            "fastVerify" => self.fast_step(&w.root, p, "verify").await,
            "fastEnable" => self.fast_enable(&w.root, p).await,
            "fastDisable" => self.fast_step(&w.root, p, "disable").await,
            _ => Ok(bad("Unknown action.")),
        }
    }

    /// Runs fast-anything once in `root` with `args`.
    async fn fast_run(&self, root: &Path, args: &[String], secs: u64) -> Result<FastRun, Value> {
        let Some(bin) = find_program("fast-anything", self.bundled_bin()) else {
            return Err(json!({ "ok": false, "code": "E_UNAVAILABLE",
                "error": "fast-anything is not installed. It ships with NEXUS Desktop, or build it with cargo install --locked --path third_party/fast-anything." }));
        };
        if FAST_RUNNING.swap(true, Ordering::SeqCst) {
            return Err(bad("fast-anything is already running. Wait for it to end."));
        }
        let _flag = FastFlag;
        let mut cmd = tokio::process::Command::new(&bin);
        cmd.args(args)
            // The plain `C:\...` form on Windows; a batch file refuses the `\\?\` form that `canonicalize` gives.
            .current_dir(crate::fsutil::plain_path(root))
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        // SECURITY: only the allow-listed environment reaches the program, the app and the agent (CWE-526).
        for k in develop::CHECK_ENV_ALLOW {
            if let Ok(v) = std::env::var(k) {
                cmd.env(k, v);
            }
        }
        // NTI-147: on Windows with a gnu default Rust toolchain, Node ports cannot build (napi-build needs
        // libnode.dll). When the person set no toolchain and an msvc one is installed, the run uses it.
        // SECURITY: the name is allow-list checked in fast_kit before it reaches the environment (CWE-20); the
        // person's own RUSTUP_TOOLCHAIN is never replaced.
        if cfg!(windows) {
            let person_set = std::env::var_os("RUSTUP_TOOLCHAIN").is_some();
            let home = std::env::var_os("RUSTUP_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| std::env::var_os("USERPROFILE").map(|h| std::path::PathBuf::from(h).join(".rustup")));
            if let Some(home) = home {
                // Two small file reads, off the async threads.
                let pick = tokio::task::spawn_blocking(move || kit::msvc_toolchain_in(&home, person_set)).await;
                if let Ok(Some(toolchain)) = pick {
                    cmd.env("RUSTUP_TOOLCHAIN", toolchain);
                }
            }
        }
        cmd.env("NEXUS_DEVELOP_FAST", "1");
        let mut child = cmd.spawn().map_err(|_| bad("fast-anything could not be started."))?;
        let mut out = child.stdout.take();
        let mut err = child.stderr.take();
        let read = async move {
            let (mut o, mut e) = (Vec::new(), Vec::new());
            let (mut a, mut b) = ([0u8; 8192], [0u8; 8192]);
            let (mut od, mut ed) = (out.is_none(), err.is_none());
            while !(od && ed) {
                tokio::select! {
                    r = async { match out.as_mut() { Some(s) => s.read(&mut a).await, None => Ok(0) } }, if !od => {
                        match r { Ok(0) | Err(_) => od = true, Ok(n) => o.extend_from_slice(&a[..n]) }
                    }
                    r = async { match err.as_mut() { Some(s) => s.read(&mut b).await, None => Ok(0) } }, if !ed => {
                        match r { Ok(0) | Err(_) => ed = true, Ok(n) => e.extend_from_slice(&b[..n]) }
                    }
                }
                // SECURITY: bounded memory whatever the program prints (CWE-400); a cut JSON answer is refused later.
                if o.len() > kit::MAX_JSON_BYTES + 1 {
                    o.truncate(kit::MAX_JSON_BYTES + 1);
                }
                if e.len() > 128 * 1024 {
                    let cut = e.len() - 64 * 1024;
                    e.drain(0..cut);
                }
            }
            (o, e)
        };
        match tokio::time::timeout(Duration::from_secs(secs), async {
            let (o, e) = read.await;
            (child.wait().await.ok(), o, e)
        })
        .await
        {
            Ok((st, o, e)) => Ok(FastRun {
                code: st.and_then(|s| s.code()),
                timed_out: false,
                out: o,
                err: e,
            }),
            Err(_) => Ok(FastRun {
                code: None,
                timed_out: true,
                out: vec![],
                err: b"(stopped: time limit reached)".to_vec(),
            }),
        }
    }

    async fn fast_audit(&self, action: &str, target: &str, decision: &str, detail: String) {
        self.audit(NewAuditEntry {
            action: format!("develop.{action}"),
            target: utf16_prefix(target, 200),
            decision: decision.into(),
            detail: utf16_prefix(&detail, 400),
            digest: NO_DIGEST.into(),
        })
        .await;
    }

    /// The envelope for a finished run: the parsed JSON on success, the error tail otherwise.
    fn fast_answer(run: &FastRun, view: impl Fn(&Value) -> Value) -> Value {
        if run.timed_out {
            return bad("fast-anything ran out of time and was stopped.");
        }
        let parsed = kit::parse_json(&run.out);
        match (run.code, parsed) {
            (Some(0), Some(v)) => json!({ "ok": true, "value": view(&v) }),
            // NTI-147: error_text adds a plain-words hint when the output shows the gnu toolchain failure.
            (_, Some(v)) => json!({ "ok": false, "code": "E_FAILED", "value": view(&v),
                "error": kit::error_text(&run.err, &run.out) }),
            _ => json!({ "ok": false, "code": "E_FAILED", "error": kit::error_text(&run.err, &run.out) }),
        }
    }

    async fn fast_status(&self, root: &Path) -> Result<Value, BridgeError> {
        if !root.join(".fast").is_dir() {
            return Ok(json!({ "ok": true, "value": { "scanned": false, "ports": [], "command": [] } }));
        }
        let run = match self
            .fast_run(root, &["--json".into(), "status".into()], kit::SWITCH_SECS)
            .await
        {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        Ok(Self::fast_answer(&run, kit::status_view))
    }

    async fn fast_scan(&self, root: &Path, p: &Value) -> Result<Value, BridgeError> {
        let app = match kit::app_command(field(p, "command")) {
            Ok(a) => a,
            Err(e) => return Ok(bad(e)),
        };
        let duration = match field(p, "duration") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().filter(|d| (1..=3600).contains(d)) {
                Some(d) => Some(d),
                None => return Ok(bad("The time limit must be 1 to 3600 seconds.")),
            },
        };
        let mut detail = vec![
            "fast-anything runs your app under a profiler to find its slowest functions.".to_string(),
            format!("Folder: {}", crate::describe::quote(&root.to_string_lossy(), 200)),
        ];
        // SECURITY: every part of the command, whole: an argument that is left out or cut would run unseen (CWE-451).
        for (i, a) in app.iter().enumerate() {
            detail.push(format!(
                "{} {}",
                if i == 0 { "Program:" } else { "  arg:" },
                crate::describe::quote(a, crate::describe::FULL)
            ));
        }
        detail.push(format!("Time limit: {} s", duration.unwrap_or(kit::SCAN_SECS)));
        detail.push("It writes only to the .fast folder inside the project.".into());
        let req = ApprovalRequest {
            action: "develop.fastScan".into(),
            target: utf16_prefix(&app.join(" "), 200),
            title: "Run your app to find what to speed up?".into(),
            detail,
            body: json!({ "folder": root.to_string_lossy(), "command": app, "duration": duration }),
            allow_label: Some("Run scan".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "The scan did not run."));
        }
        let run = match self
            .fast_run(root, &kit::scan_args(&app, duration), kit::SCAN_SECS + 60)
            .await
        {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        self.fast_audit("fastScan", &app.join(" "), "allowed", format!("exit {:?}", run.code))
            .await;
        Ok(Self::fast_answer(&run, kit::scan_view))
    }

    async fn fast_port(&self, root: &Path, p: &Value) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|s| kit::is_function_id(s))
            .map(str::to_string)
        else {
            return Ok(bad("Pick a function from the scan."));
        };
        let Some(model) = field(p, "model")
            .and_then(Value::as_str)
            .filter(|s| kit::is_model_name(s))
            .map(str::to_string)
        else {
            return Ok(bad("Pick a local model (no spaces in its name)."));
        };
        let attempts = field(p, "attempts").and_then(Value::as_u64).unwrap_or(3).clamp(1, 5) as u32;
        let svc = self.service(ServiceId::Runtime);
        if !svc.state.is_up() {
            return Ok(json!({ "ok": false, "code": "E_UNAVAILABLE",
                "error": "The NEXUS runtime is not running. Start it on Home so the local model can write the port." }));
        }
        let nexus = find_program("nexus", self.bundled_bin());
        let agent = match kit::agent_spec(nexus.as_deref(), svc.port, &model) {
            Ok(a) => a,
            Err(e) => return Ok(bad(e)),
        };
        let req = ApprovalRequest {
            action: "develop.fastPort".into(),
            target: utf16_prefix(&id, 200),
            title: format!(
                "Port {} to Rust with {}?",
                crate::describe::quote(&id, 80),
                crate::describe::quote(&model, 60)
            ),
            detail: vec![
                "fast-anything records real calls to this function (they can hold real data; they stay in .fast)."
                    .into(),
                format!(
                    "The local model {} writes a Rust version through the NEXUS agent:",
                    crate::describe::quote(&model, 80)
                ),
                format!("  {}", crate::describe::quote(&agent, 300)),
                "The agent can edit only the port's own folder and cannot run commands.".into(),
                "fast-anything then builds the Rust code and runs it on the recorded calls.".into(),
                "Warning: building and running code a model wrote is like running a program from the internet.".into(),
                format!(
                    "Attempts: {attempts}. Time limit: {} min. Your app's own files do not change.",
                    kit::PORT_SECS / 60
                ),
            ],
            body: json!({ "folder": root.to_string_lossy(), "id": id, "agent": agent, "attempts": attempts }),
            allow_label: Some("Port".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was ported."));
        }
        let run = match self
            .fast_run(root, &kit::port_args(&id, &agent, attempts), kit::PORT_SECS)
            .await
        {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        self.fast_audit(
            "fastPort",
            &id,
            "allowed",
            format!("model {model}, exit {:?}", run.code),
        )
        .await;
        // NTI-PC-8: what the agent's own log says. The model's closing summary is the MODEL's words: it is sent
        // apart as `modelSummary` and never decides `verified` (only fast-anything's verify does). When the agent's
        // `cargo check --offline` could not run for lack of cached crates, the card names the one command that fixes
        // it (a first-time user has not downloaded the port's crates yet).
        let (r2, id2) = (root.to_path_buf(), id.clone());
        let facts = blocking(move || Ok(kit::read_agent_log(&r2, &id2).map(|b| kit::agent_log_facts(&b))))
            .await?
            .unwrap_or_default();
        let fetch = facts.offline_crates_missing.then(|| kit::fetch_command(root, &id));
        let mut answer = Self::fast_answer(&run, |v| {
            let verify = v.get("verify").cloned().unwrap_or(Value::Null);
            json!({ "id": id, "verified": kit::verify_passed(&verify),
                    "fix": verify.get("fix").and_then(Value::as_str).map(|s| kit::clean_text(s, 2000)),
                    "modelSummary": facts.model_summary, "offline": facts.offline_crates_missing,
                    "fetchCommand": fetch })
        });
        // A failed port without a JSON answer still carries the agent's facts, so the card can explain it.
        if answer.get("value").is_none() && (facts.model_summary.is_some() || facts.offline_crates_missing) {
            answer["value"] = json!({ "id": id, "verified": false, "fix": null,
                "modelSummary": facts.model_summary, "offline": facts.offline_crates_missing, "fetchCommand": fetch });
        }
        Ok(answer)
    }

    /// verify or disable: no dialog (verify replays an approved port; disable is the undo of enable).
    async fn fast_step(&self, root: &Path, p: &Value, step: &str) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|s| kit::is_function_id(s))
            .map(str::to_string)
        else {
            return Ok(bad("Pick a port."));
        };
        let secs = if step == "verify" {
            kit::VERIFY_SECS
        } else {
            kit::SWITCH_SECS
        };
        let run = match self.fast_run(root, &kit::step_args(step, &id), secs).await {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        let action = if step == "verify" { "fastVerify" } else { "fastDisable" };
        self.fast_audit(action, &id, "auto", format!("exit {:?}", run.code))
            .await;
        Ok(Self::fast_answer(&run, |v| {
            json!({ "id": id, "verified": kit::verify_passed(v),
                    "fix": v.get("fix").and_then(Value::as_str).map(|s| kit::clean_text(s, 2000)) })
        }))
    }

    async fn fast_enable(&self, root: &Path, p: &Value) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|s| kit::is_function_id(s))
            .map(str::to_string)
        else {
            return Ok(bad("Pick a port."));
        };
        let status = match self
            .fast_run(root, &["--json".into(), "status".into()], kit::SWITCH_SECS)
            .await
        {
            Ok(r) => match kit::parse_json(&r.out) {
                Some(v) if r.code == Some(0) => v,
                _ => return Ok(bad("fast-anything's status could not be read.")),
            },
            Err(v) => return Ok(v),
        };
        // SECURITY: only a port that passed verify is offered; enable never passes --force.
        if !kit::port_verified(&status, &id) {
            return Ok(bad(
                "Verify this port first: only a port that passed every recorded call can be switched on.",
            ));
        }
        let Some(crate_dir) = kit::crate_dir_of(&status, &id) else {
            return Ok(bad("No such port."));
        };
        let r2 = root.to_path_buf();
        let listed = blocking(move || {
            Ok(kit::port_files(&r2, &crate_dir).and_then(|(d, f)| {
                let digest = kit::port_digest(&d, &f)?;
                Ok((d, f, digest))
            }))
        })
        .await?;
        let (dir, files, digest) = match listed {
            Ok(x) => x,
            Err(e) => return Ok(bad(e)),
        };
        let mut detail = vec![
            "Your app will call this Rust code instead of the original function. It is native code running inside your app.".into(),
            "Read the port before you allow it. Disable switches back at any time.".into(),
            format!("Folder: {}", crate::describe::quote(&dir.to_string_lossy(), 200)),
        ];
        for f in files.iter().take(20) {
            detail.push(format!("  file: {}", crate::describe::quote(f, 200)));
        }
        if files.len() > 20 {
            detail.push(format!("  and {} more files", files.len() - 20));
        }
        detail.push(format!("SHA-256 of these sources: {digest}"));
        let req = ApprovalRequest {
            action: "develop.fastEnable".into(),
            target: utf16_prefix(&id, 200),
            title: format!(
                "Switch your app to the Rust port of {}?",
                crate::describe::quote(&id, 80)
            ),
            detail,
            body: json!({ "folder": root.to_string_lossy(), "id": id, "sha256": digest, "files": files }),
            allow_label: Some("Switch on".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            self.fast_audit("fastEnable", &id, "declined", "not switched on".into())
                .await;
            return Ok(declined(answer.decision, "The app was not changed."));
        }
        // SECURITY: the sources must still be the ones the person saw (CWE-367).
        let (d2, f2) = (dir.clone(), files.clone());
        let again = blocking(move || Ok(kit::port_digest(&d2, &f2))).await?;
        if again.as_deref() != Ok(digest.as_str()) {
            return Ok(bad("The port changed while the dialog was open. Look at it again."));
        }
        let run = match self
            .fast_run(root, &kit::step_args("enable", &id), kit::SWITCH_SECS)
            .await
        {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        self.fast_audit(
            "fastEnable",
            &id,
            "allowed",
            format!("sha256 {digest}, exit {:?}", run.code),
        )
        .await;
        Ok(Self::fast_answer(
            &run,
            |_| json!({ "id": id, "enabled": true, "sha256": digest }),
        ))
    }
}
