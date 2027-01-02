//! File: claude-rust/core/src/develop_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers of the Develop tab: `develop.get` (read the board) and `develop.act` (one
//! allow-listed action). Plain board actions go to crate::develop; four actions need the window's powers and are
//! handled here: `checkApprove` (native confirmation of an exact command), `checkRun` (run an approved check in an
//! attached workspace folder), `creditScan` (scan an attached folder for attribution lines) and `importWorkflows`
//! (turn `.github/workflows` `run:` steps into unapproved checks: local GitHub Actions). NTI-82 adds `converge`
//! (compare an attached folder with the project's acceptance lines and add what is left; read only, nothing runs).
//! NTI-108 adds `explain` (the explain outline of the attached folder's uncommitted changes or of a commit range:
//! checked / reached / assumed / unexplained per changed symbol; read only; git runs only when the folder's
//! `.git/config` passes crate::explain_diff's allow-list, CWE-94).
//! Inputs: window payloads (untrusted). Outputs: `{ok, ...}` envelopes; activity-log entries.
//!
//! Security controls:
//! - `as: "model"` lowers the caller to the model actor (used when the window applies a model's reply); there is
//!   no way to raise it (NIST AC-6).
//! - Commands run only after the person approved the exact argv + folder in a native dialog whose body binds the
//!   SHA-256 digest (CWE-78 mitigated by argv without a shell unless the approved argv itself names one; CWE-862;
//!   NIST CM-7). The digest is checked again just before the run (CWE-367).
//! - Runs are confined to an attached folder (canonical path must stay inside it, CWE-22/CWE-59), get a reduced
//!   environment without keys (crate::develop::CHECK_ENV_ALLOW, CWE-526), no stdin, a time limit, killed on
//!   timeout or drop, and keep only the last 64 KiB of output with control characters removed (CWE-400, CWE-150).
//!   One run at a time (CWE-770).
//! - Approvals, revocations and runs are written to the hash-chained activity log (NIST AU-2, AU-10).
//! - Bypass permissions (`bypassSet`): the person may open a 15/30/60-minute window per project, only through a
//!   native dialog, in which the model actor may approve and run that project's checks without a dialog per
//!   command. Shells, inline code, privilege raising and (NTI-81, crate::command_risk) commands that delete,
//!   overwrite, rewrite history or publish are still refused (develop::bypass_refusal), runs keep
//!   every other control above, every model approval/run is audited with decision "bypass", and closing the
//!   window needs no dialog (kill switch). NIST AC-2(2), AC-6, AU-2; accepted risk in docs/SECURITY-LOG.md.
//!
//! Dependencies: tokio::process (workspace), crate::develop, crate::workspace.

use super::*;
use crate::describe::ApprovalRequest;
use crate::develop::{self, Actor, CheckRun, DevelopStore};
use std::sync::atomic::AtomicBool;
use tokio::io::AsyncReadExt;

/// True while a check runs (one at a time).
static CHECK_RUNNING: AtomicBool = AtomicBool::new(false);

/// NTI-108: most mutation runs one desktop "Prove the marks" press may start (bigger checks go to the terminal).
const MAX_DESKTOP_MUTANTS: usize = 60;

/// NTI-108: the person-facing text for an explain_prove error code (fixed texts, no paths: CWE-209).
fn prove_error_text(code: &str) -> String {
    match code {
        "baseline-failed" => "Your tests fail before any change. Fix them first, then prove the marks.".into(),
        "baseline-timeout" => "Your tests took longer than 15 minutes before any change.".into(),
        "not-owned" => "The folder belongs to another user.".into(),
        "bad-test-command" => "Type your test command, such as cargo test -p my-crate.".into(),
        "bad-prove-path" => "Each path is a folder inside the project, such as crates/my-crate.".into(),
        other => other.to_string(),
    }
}

struct RunFlag;
impl Drop for RunFlag {
    fn drop(&mut self) {
        CHECK_RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Most characters of all per-file views sent to the window with one outline (the IPC reply stays small).
const MAX_DESKTOP_VIEW: usize = 1_536 * 1024;

/// NTI-135: caps the per-file views for the window; files past the cap keep their counts but lose their text
/// (`cut`), so the card still lists them (CWE-400).
fn desktop_view(mut v: nexus_codescan::explain_view::DiffView) -> nexus_codescan::explain_view::DiffView {
    let mut total = 0usize;
    for f in &mut v.files {
        if total + f.text.len() > MAX_DESKTOP_VIEW {
            f.text.clear();
            f.cut = true;
        }
        total += f.text.len();
    }
    v
}

/// One chat request without tools to the NEXUS proxy on `port`, the same route the desktop chat uses. At most `tokens`
/// answer tokens, five minutes and 1 MiB (CWE-400).
fn one_question(port: u16, model: &str, system: &str, user: &str, tokens: u32) -> HttpRequest {
    let body = json!({
        "model": model,
        "stream": false,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "options": {"temperature": 0.2, "num_predict": tokens},
    });
    let mut req = HttpRequest::new(port, "POST", "/api/chat", Some(body));
    req.timeout = Duration::from_secs(300);
    req.max_bytes = 1 << 20;
    req
}

/// The text of the answer to [`one_question`], or a short reason. Security: an error body is not shown (CWE-209).
fn one_answer(reply: Result<crate::http::HttpReply, BridgeError>) -> Result<String, String> {
    let reply = reply.map_err(|e| e.message)?;
    if !(200..300).contains(&reply.status) {
        return Err(format!("The proxy said {}.", reply.status));
    }
    Ok(chat_reply_text(&reply.text))
}

/// The answer text of a proxy `/api/chat` reply: one JSON object (`stream: false`), or NDJSON lines whose
/// `message.content` pieces are joined (a proxy that streams anyway). Anything else gives an empty text.
fn chat_reply_text(body: &str) -> String {
    let piece = |v: &Value| v.pointer("/message/content").and_then(Value::as_str).map(str::to_string);
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        return piece(&v).unwrap_or_default();
    }
    body.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter_map(|v| piece(&v)).collect()
}

fn bad_request(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

impl Bridge {
    pub(super) fn develop_store(&self) -> DevelopStore {
        DevelopStore::new(self.deps.develop_dir.clone())
    }

    /// `develop.get {projectId?}`: the board (or one project's part).
    pub(super) async fn develop_get(&self, p: &Value) -> Result<Value, BridgeError> {
        let project = match field(p, "projectId") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if develop::is_id(s) => Some(s.clone()),
            Some(_) => return Ok(bad_request("Unknown project.")),
        };
        let store = self.develop_store();
        let r = blocking(move || Ok(store.load())).await?;
        Ok(match r {
            Ok(b) => json!({ "ok": true, "board": develop::view(&b, project.as_deref()) }),
            Err(e) => bad_request(e),
        })
    }

    /// `develop.act {action, payload, as?}`.
    pub(super) async fn develop_act(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(action) = field(p, "action")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return Ok(bad_request("Name a Develop action."));
        };
        let payload = field(p, "payload")
            .cloned()
            .unwrap_or(Value::Object(Default::default()));
        if !payload.is_object() {
            return Ok(bad_request("The action's payload must be an object."));
        }
        // SECURITY: the window may only lower its rights to the model actor (AC-6).
        let actor = match field(p, "as").and_then(Value::as_str) {
            Some("model") => Actor::Model,
            None | Some("person") => Actor::Person,
            Some(_) => return Ok(bad_request("Unknown actor.")),
        };
        match action.as_str() {
            // SECURITY: the Bypass window itself is never the model's to open or close (NIST AC-6).
            "bypassSet" if actor == Actor::Model => Ok(bad_request("Only the person can do that.")),
            "bypassSet" => self.develop_bypass_set(&payload).await,
            // SECURITY: fetching from the internet is the person's choice only, never a model's (AC-6, SC-7).
            "creditCompare" if actor == Actor::Model => Ok(bad_request("Only the person can do that.")),
            "creditCompare" => self.develop_credit_compare(&payload).await,
            // SECURITY: NTI-108 "prove the marks" runs the project's tests with edited files: the person's choice
            // only, never a model's, not even inside Bypass (NIST AC-6, AC-3).
            "explainProve" if actor == Actor::Model => Ok(bad_request("Only the person can do that.")),
            "explainProve" => self.develop_explain_prove(&payload).await,
            // SECURITY: NTI-135 summaries send the project's changed code to a model: the person's choice only,
            // after a dialog, never a model's (NIST AC-6, SC-7).
            "explainSummarize" if actor == Actor::Model => Ok(bad_request("Only the person can do that.")),
            "explainSummarize" => self.develop_explain_summarize(&payload).await,
            // SECURITY: NTI-165 sends a board card to a model: the person's choice only, after a dialog (AC-6, SC-7).
            "planQuestions" if actor == Actor::Model => Ok(bad_request("Only the person can do that.")),
            "planQuestions" => self.develop_plan_questions(&payload).await,
            "checkApprove" | "checkRun" | "creditScan" | "importWorkflows" | "converge" | "explain"
                if actor == Actor::Model =>
            {
                // SECURITY: deny by default; only an open Bypass window for this very project lets a model act.
                let Some(project) = self.develop_project_of(&action, &payload).await? else {
                    return Ok(bad_request("Only the person can do that."));
                };
                let store = self.develop_store();
                // The board's own clock (ms since the epoch), the same one set_bypass used.
                let now = develop::now_ms();
                let p2 = project.clone();
                let open = blocking(move || Ok(store.load().map(|b| develop::bypass_active(&b, &p2, now))))
                    .await?
                    .unwrap_or(false);
                if !open {
                    return Ok(bad_request(
                        "Only the person can do that. (Bypass permissions are off for this project.)",
                    ));
                }
                match action.as_str() {
                    "checkApprove" => self.develop_bypass_approve(&payload).await,
                    "checkRun" => self.develop_check_run(&payload, true).await,
                    "creditScan" => self.develop_credit_scan(&payload).await,
                    "converge" => self.develop_converge(&payload, Actor::Model).await,
                    "explain" => self.develop_explain(&payload).await,
                    _ => self.develop_import_workflows(&payload).await,
                }
            }
            // NTI-41: fast-anything card; the model may only read status (rule inside develop_fast).
            "fastStatus" | "fastScan" | "fastPort" | "fastVerify" | "fastEnable" | "fastDisable" => {
                self.develop_fast(&action, actor, &payload).await
            }
            // NTI-112: CLI worker card; the model may only read the presets (rule inside develop_cli_worker).
            "cliWorkerPresets" | "cliWorkerRun" | "cliWorkerApply" | "cliWorkerDiscard" => {
                self.develop_cli_worker(&action, actor, &payload).await
            }
            // The hand-off folder (plan row FQK-6), for the person only (rule inside develop_handoff).
            "handoffPreview" | "handoffExport" | "handoffOpen" | "handoffApply" => {
                self.develop_handoff(&action, actor, &payload).await
            }
            "checkApprove" => self.develop_check_approve(&payload).await,
            "checkRun" => self.develop_check_run(&payload, false).await,
            "creditScan" => self.develop_credit_scan(&payload).await,
            "importWorkflows" => self.develop_import_workflows(&payload).await,
            "converge" => self.develop_converge(&payload, Actor::Person).await,
            "explain" => self.develop_explain(&payload).await,
            _ => {
                let store = self.develop_store();
                let a2 = action.clone();
                let r = blocking(move || Ok(store.act(actor, &a2, &payload))).await?;
                Ok(match r {
                    Ok((value, rev)) => json!({ "ok": true, "value": value, "rev": rev }),
                    Err(e) => bad_request(e),
                })
            }
        }
    }

    /// The project a model's window-power action touches: the check's project for checkApprove/checkRun, the
    /// payload's `projectId` for creditScan/importWorkflows/converge/explain. None when it cannot be told (then deny).
    async fn develop_project_of(&self, action: &str, p: &Value) -> Result<Option<String>, BridgeError> {
        if action == "checkApprove" || action == "checkRun" {
            let Some(id) = field(p, "id")
                .and_then(Value::as_str)
                .filter(|s| develop::is_id(s))
                .map(str::to_string)
            else {
                return Ok(None);
            };
            let store = self.develop_store();
            let b = blocking(move || Ok(store.load())).await?;
            return Ok(b
                .ok()
                .and_then(|b| b.checks.into_iter().find(|c| c.id == id))
                .map(|c| c.project_id));
        }
        Ok(field(p, "projectId")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string))
    }

    /// `bypassSet {projectId, minutes}` (person only): opens a Bypass permissions window after a native dialog,
    /// or closes it at once when `minutes` is 0.
    async fn develop_bypass_set(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(project) = field(p, "projectId")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(bad_request("Unknown project."));
        };
        let Some(minutes) = field(p, "minutes").and_then(Value::as_u64) else {
            return Ok(bad_request("Pick 15, 30 or 60 minutes, or 0 to turn it off."));
        };
        if minutes != 0 && !develop::BYPASS_MINUTES.contains(&minutes) {
            return Ok(bad_request("Pick 15, 30 or 60 minutes, or 0 to turn it off."));
        }
        if minutes > 0 {
            let store = self.develop_store();
            let p2 = project.clone();
            let name = blocking(move || {
                Ok(store
                    .load()
                    .ok()
                    .and_then(|b| b.projects.into_iter().find(|x| x.id == p2))
                    .map(|x| x.name))
            })
            .await?;
            let Some(name) = name else {
                return Ok(bad_request("No such project."));
            };
            let req = ApprovalRequest {
                action: "develop.bypassSet".into(),
                target: utf16_prefix(&name, 200),
                title: format!(
                    "Turn on Bypass permissions for {} for {minutes} minutes?",
                    crate::describe::quote(&name, 80)
                ),
                detail: vec![
                    "For this time, models in this project's chats may approve and run its checks without asking you for each command.".into(),
                    "Warning: build tools such as cargo or npm run the project's own scripts. Only turn this on for code you trust.".into(),
                    "Still asked every time: shell commands, inline code (python -c, node -e), anything that raises privileges, checks from an imported file, and commands that delete, overwrite, rewrite history or publish.".into(),
                    "Runs stay inside the attached folder, without your keys, with a time limit, and every run is logged.".into(),
                    "You can turn it off at any moment with Stop bypass.".into(),
                ],
                body: json!({ "projectId": project, "minutes": minutes }),
                allow_label: Some("Turn on".into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "Bypass permissions stay off."));
            }
        }
        let store = self.develop_store();
        let p2 = project.clone();
        let r = blocking(move || Ok(store.update(|b, now| develop::set_bypass(b, &p2, minutes, now)))).await?;
        self.audit(NewAuditEntry {
            action: "develop.bypassSet".into(),
            target: utf16_prefix(&project, 200),
            decision: if minutes == 0 { "auto".into() } else { "allowed".into() },
            detail: if minutes == 0 { "Bypass permissions off".into() } else { format!("Bypass permissions on for {minutes} min") },
            digest: NO_DIGEST.into(),
        })
        .await;
        match r {
            Ok((v, rev)) => Ok(json!({ "ok": true, "value": v, "rev": rev })),
            Err(e) => Ok(bad_request(e)),
        }
    }

    /// checkApprove by the model inside an open Bypass window: no dialog, but the same digest binding, the
    /// bypass_refusal list, and an audit entry with decision "bypass". Checks from an imported file are refused.
    async fn develop_bypass_approve(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(bad_request("Unknown check."));
        };
        let store = self.develop_store();
        let id2 = id.clone();
        let r = blocking(move || {
            Ok(store.update(|b, now| {
                let c = b.checks.iter().find(|c| c.id == id2).ok_or("No such check.")?;
                // SECURITY: re-check the window under the lock (it may have closed since; CWE-367).
                if !develop::bypass_active(b, &c.project_id, now) {
                    return Err("Bypass permissions are off for this project.".to_string());
                }
                // SECURITY: a command from a file was written by another program, so the person reads it first, also while
                // Bypass is open (CWE-345, NIST AC-6).
                if !c.origin.is_empty() || c.source == "imported" {
                    return Err("This check came from an imported file, so it still needs your approval, even with Bypass permissions.".into());
                }
                if let Some(why) = develop::bypass_refusal(&c.argv) {
                    return Err(why.to_string());
                }
                let c = b.checks.iter_mut().find(|c| c.id == id2).ok_or("No such check.")?;
                c.approved_digest = Some(develop::check_digest(&c.argv, &c.workdir));
                c.updated_at = now;
                Ok((c.name.clone(), serde_json::to_value(&*c).unwrap_or(Value::Null)))
            }))
        })
        .await?;
        match r {
            Ok(((name, v), rev)) => {
                self.audit(NewAuditEntry {
                    action: "develop.checkApprove".into(),
                    target: utf16_prefix(&name, 200),
                    decision: "bypass".into(),
                    detail: "Approved by a model under Bypass permissions".into(),
                    digest: NO_DIGEST.into(),
                })
                .await;
                Ok(json!({ "ok": true, "value": v, "rev": rev }))
            }
            Err(e) => Ok(bad_request(e)),
        }
    }

    pub(super) fn develop_workspace(&self, p: &Value) -> Result<Workspace, Value> {
        field(p, "workspaceId")
            .and_then(Value::as_str)
            .filter(|id| is_workspace_id(id))
            .and_then(|id| self.workspaces.get(id))
            .ok_or_else(|| bad_request("Attach the project's folder first (Chat › Workspace)."))
    }

    async fn develop_check_approve(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(bad_request("Unknown check."));
        };
        let store = self.develop_store();
        let board = match blocking(move || Ok(store.load())).await? {
            Ok(b) => b,
            Err(e) => return Ok(bad_request(e)),
        };
        let Some(c) = board.checks.iter().find(|c| c.id == id).cloned() else {
            return Ok(bad_request("No such check."));
        };
        let digest = develop::check_digest(&c.argv, &c.workdir);
        let shell = c.argv.first().is_some_and(|a| {
            let base = a
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(a)
                .to_ascii_lowercase();
            matches!(
                base.trim_end_matches(".exe"),
                "bash" | "sh" | "zsh" | "pwsh" | "powershell" | "cmd"
            )
        });
        // NTI-69: the raw command comes first; the name is text whoever proposed the check wrote, so it is labelled.
        let mut detail: Vec<String> = c
            .argv
            .iter()
            .enumerate()
            // SECURITY: every argument is listed (a check may have 64): one that is left out would run unseen
            // (CWE-451). The dialog pages a long list.
            .map(|(i, a)| {
                format!(
                    "{} {}",
                    if i == 0 { "Program:" } else { "  arg:" },
                    // SECURITY: NTI-69: never cut (a long argument could hide what runs); the dialog pages it.
                    crate::describe::quote(a, crate::describe::FULL)
                )
            })
            .collect();
        detail.extend([
            format!(
                "Name (written by {}): {}",
                match c.source.as_str() {
                    // The file says who wrote it, which nobody here can check (CWE-345).
                    _ if !c.origin.is_empty() => "another program, in an imported file",
                    "person" => "you",
                    "model" => "a model",
                    "github-actions" => "an imported GitHub Actions workflow",
                    "imported" => "another program, in an imported file",
                    _ => "an unknown source",
                },
                crate::describe::quote(&c.name, 120)
            ),
            format!(
                "Folder: {}",
                if c.workdir.is_empty() {
                    "the attached project folder".to_string()
                } else {
                    crate::describe::quote(&c.workdir, 200)
                }
            ),
            format!("Time limit: {} s", c.timeout_secs),
        ]);
        if shell {
            // SECURITY-WARNING: a shell runs whatever the script says; the person sees the whole text first.
            detail.push(
                "Warning: this runs a shell script. Read every line before you allow it.".into(),
            );
        }
        // SECURITY: NTI-81: name the harm on the dialog so a delete or force-push never reads like `cargo test`
        // (approval fatigue; OWASP LLM08). The person may still allow it; Bypass never can.
        if let Some(family) = crate::command_risk::command_risk(&c.argv).reason() {
            detail.push(format!(
                "Warning: this command {family}. It may not be undoable, and Bypass permissions never cover it."
            ));
        }
        let req = ApprovalRequest {
            action: "develop.checkApprove".into(),
            target: utf16_prefix(&c.name, 200),
            // The title names the program (the raw action), not the proposer's chosen name.
            title: format!(
                "Allow this check to run {}?",
                crate::describe::quote(c.argv.first().map(String::as_str).unwrap_or(""), 80)
            ),
            detail,
            body: json!({ "id": c.id, "argv": c.argv, "workdir": c.workdir, "sha256": digest }),
            allow_label: Some("Approve".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "The check was not approved."));
        }
        let store = self.develop_store();
        let (id2, d2) = (id.clone(), digest.clone());
        let r = blocking(move || {
            Ok(store.update(|b, now| {
                let c = b
                    .checks
                    .iter_mut()
                    .find(|c| c.id == id2)
                    .ok_or("No such check.")?;
                // SECURITY: the command must still be the one the person saw (CWE-367).
                if develop::check_digest(&c.argv, &c.workdir) != d2 {
                    return Err(
                        "The check changed while the dialog was open. Look at it again."
                            .to_string(),
                    );
                }
                c.approved_digest = Some(d2.clone());
                c.updated_at = now;
                Ok(serde_json::to_value(&*c).unwrap_or(Value::Null))
            }))
        })
        .await?;
        match r {
            Ok((v, rev)) => Ok(json!({ "ok": true, "value": v, "rev": rev })),
            Err(e) => Ok(bad_request(e)),
        }
    }

    /// Runs an approved check. `by_model` is true only inside an open Bypass window (recorded as "bypass").
    async fn develop_check_run(&self, p: &Value, by_model: bool) -> Result<Value, BridgeError> {
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(bad_request("Unknown check."));
        };
        let store = self.develop_store();
        let board = match blocking(move || Ok(store.load())).await? {
            Ok(b) => b,
            Err(e) => return Ok(bad_request(e)),
        };
        let Some(c) = board.checks.iter().find(|c| c.id == id).cloned() else {
            return Ok(bad_request("No such check."));
        };
        let digest = develop::check_digest(&c.argv, &c.workdir);
        // SECURITY: only the exact approved command runs (CWE-862, CWE-367).
        if c.approved_digest.as_deref() != Some(digest.as_str()) {
            return Ok(bad_request("Approve this check before it runs."));
        }
        let dir = if c.workdir.is_empty() {
            w.root.clone()
        } else {
            match w.root.join(&c.workdir).canonicalize() {
                Ok(d) if d.starts_with(&w.root) && d.is_dir() => d,
                _ => {
                    return Ok(bad_request(
                        "The check's folder is not inside the attached folder.",
                    ))
                }
            }
        };
        if CHECK_RUNNING.swap(true, Ordering::SeqCst) {
            return Ok(bad_request("Another check is running. Wait for it to end."));
        }
        let _flag = RunFlag;
        let mut cmd = tokio::process::Command::new(&c.argv[0]);
        cmd.args(&c.argv[1..])
            // The plain `C:\...` form on Windows; a batch file refuses the `\\?\` form that `canonicalize` gives.
            .current_dir(crate::fsutil::plain_path(&dir))
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        // SECURITY: only the allow-listed environment reaches the check; keys and tokens stay out (CWE-526).
        for k in develop::CHECK_ENV_ALLOW {
            if let Ok(v) = std::env::var(k) {
                cmd.env(k, v);
            }
        }
        cmd.env("CI", "true").env("NEXUS_DEVELOP_CHECK", "1");
        let started = std::time::Instant::now();
        let mut child = match cmd.spawn() {
            Ok(ch) => ch,
            Err(_) => {
                return Ok(bad_request(
                    "The program could not be started. Check that it is installed and on PATH.",
                ))
            }
        };
        let mut out = child.stdout.take();
        let mut err = child.stderr.take();
        let cap = develop::MAX_CHECK_OUTPUT;
        let read_all = async move {
            let mut buf = Vec::new();
            let mut a = [0u8; 8192];
            let mut b2 = [0u8; 8192];
            let (mut o_done, mut e_done) = (out.is_none(), err.is_none());
            while !(o_done && e_done) {
                tokio::select! {
                    r = async { match out.as_mut() { Some(s) => s.read(&mut a).await, None => Ok(0) } }, if !o_done => {
                        match r { Ok(0) | Err(_) => o_done = true, Ok(n) => buf.extend_from_slice(&a[..n]) }
                    }
                    r = async { match err.as_mut() { Some(s) => s.read(&mut b2).await, None => Ok(0) } }, if !e_done => {
                        match r { Ok(0) | Err(_) => e_done = true, Ok(n) => buf.extend_from_slice(&b2[..n]) }
                    }
                }
                // SECURITY: keep only the tail so a chatty command cannot fill memory (CWE-400).
                if buf.len() > cap * 2 {
                    let cut = buf.len() - cap;
                    buf.drain(0..cut);
                }
            }
            buf
        };
        let limit = Duration::from_secs(c.timeout_secs.min(develop::MAX_CHECK_SECS));
        let (status, output, timed_out) = match tokio::time::timeout(limit, async {
            let buf = read_all.await;
            let st = child.wait().await.ok();
            (st, buf)
        })
        .await
        {
            Ok((st, buf)) => (st, buf, false),
            Err(_) => (None, b"(stopped: time limit reached)".to_vec(), true),
        };
        let exit_code = status.and_then(|s| s.code());
        let passed = !timed_out && status.is_some_and(|s| s.success());
        let run = CheckRun {
            at: (self.deps.now)(),
            exit_code,
            passed,
            timed_out,
            duration_ms: started.elapsed().as_millis() as u64,
            digest: digest.clone(),
            output_tail: develop::tail_text(&output, cap),
        };
        self.audit(NewAuditEntry {
            action: "develop.checkRun".into(),
            target: utf16_prefix(&c.name, 200),
            decision: if by_model { "bypass".into() } else { "auto".into() },
            detail: format!(
                "{} (exit {})",
                if passed { "Passed" } else { "Failed" },
                exit_code.map_or("none".into(), |c| c.to_string())
            ),
            digest: NO_DIGEST.into(),
        })
        .await;
        let store = self.develop_store();
        let (id2, run2) = (id.clone(), run.clone());
        let r = blocking(move || {
            Ok(store.update(|b, _| {
                let c = b
                    .checks
                    .iter_mut()
                    .find(|c| c.id == id2)
                    .ok_or("No such check.")?;
                if develop::check_digest(&c.argv, &c.workdir) == run2.digest {
                    c.last_run = Some(run2.clone());
                }
                Ok(serde_json::to_value(&*c).unwrap_or(Value::Null))
            }))
        })
        .await?;
        match r {
            Ok((v, rev)) => Ok(json!({ "ok": true, "value": v, "run": run, "rev": rev })),
            Err(e) => Ok(bad_request(e)),
        }
    }

    /// `converge {workspaceId, projectId, requireFailingTest?, dryRun?}` (NTI-82): compares the attached folder with
    /// the project's acceptance lines and adds a "Left: ..." triage item for each item that is not built yet.
    /// Security: the folder is only read (crate::develop_converge); new items go through the board rules as `actor`;
    /// a model reaches this only inside an open Bypass window for this project (checked by the caller).
    async fn develop_converge(&self, p: &Value, actor: Actor) -> Result<Value, BridgeError> {
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let Some(project) = field(p, "projectId")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(bad_request("Unknown project."));
        };
        let flag = |k: &str| -> Result<bool, Value> {
            match field(p, k) {
                None | Some(Value::Null) => Ok(false),
                Some(Value::Bool(b)) => Ok(*b),
                Some(_) => Err(bad_request("Options must be true or false.")),
            }
        };
        let opt = match (flag("requireFailingTest"), flag("dryRun")) {
            (Ok(r), Ok(d)) => crate::develop_converge::Options {
                require_failing_test: r,
                dry_run: d,
            },
            (Err(v), _) | (_, Err(v)) => return Ok(v),
        };
        let store = self.develop_store();
        let root = w.root.clone();
        let r = blocking(move || Ok(crate::develop_converge::converge(&store, actor, &project, &root, opt))).await?;
        Ok(match r {
            Ok((report, rev)) => json!({ "ok": true, "converge": report, "rev": rev }),
            Err(e) => bad_request(e),
        })
    }

    /// `explain {workspaceId, range?}` (NTI-108): the explain outline of the attached folder. Without `range`, the
    /// uncommitted changes (`git diff HEAD`); with `range` (`BASE..HEAD` or `BASE`), those commits, read from git's
    /// objects. Returns `{ok, explain: Outline, untrackedHint, changes, risk}` (risk: nexus_codescan::merge_risk, NTI-165).
    /// Security: read only; the range is checked by explain_diff::parse_range (valid_rev, CWE-88); git starts only
    /// after the folder's `.git/config` passed the allow-list and with hardened fixed arguments (CWE-94, CWE-78);
    /// errors are explain_diff's fixed texts (no paths, CWE-209). A model reaches this only inside an open Bypass
    /// window for the payload's project (checked by the caller).
    async fn develop_explain(&self, p: &Value) -> Result<Value, BridgeError> {
        use crate::explain_diff::{self, Source};
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let source = match field(p, "range") {
            None | Some(Value::Null) => Source::WorkingTree { root: w.root.clone() },
            Some(Value::String(r)) if r.trim().is_empty() => Source::WorkingTree { root: w.root.clone() },
            Some(Value::String(r)) => match explain_diff::parse_range(r.trim()) {
                Ok((base, head)) => Source::Range {
                    root: w.root.clone(),
                    base,
                    head,
                },
                Err(e) => return Ok(bad_request(e)),
            },
            Some(_) => return Ok(bad_request("The range must be text such as main..HEAD.")),
        };
        let r = blocking(move || Ok(explain_diff::run(&source))).await?;
        Ok(match r {
            Ok((outline, notes)) => {
                // NTI-135: the change itself per file for the card's diff view, capped for the window.
                // NTI-165: the merge-risk note comes from the whole view, before the window's own cap cuts it.
                let risk = nexus_codescan::merge_risk::assess(&outline, &notes.view);
                let changes = desktop_view(notes.view);
                json!({ "ok": true, "explain": outline, "untrackedHint": notes.untracked_hint, "changes": changes, "risk": risk })
            }
            Err(e) => bad_request(e),
        })
    }

    /// `explainSummarize {workspaceId, range?, model}` (NTI-135, owner review NTI-PC-53): plain-English summaries of
    /// the change (whole change, each file, each changed function) written by `model` through the NEXUS proxy, the
    /// same route the desktop chat uses. Returns `{ok, summary}` (crate::explain_summary::Summary).
    ///
    /// Security: person only (checked by the caller). The changed code leaves the folder for the model, which may
    /// be a cloud model behind the proxy, so a native dialog names the model, the number of files and characters
    /// and the call count before anything is sent (NIST AC-3, SC-7, OWASP LLM02). The diff goes in as data with a
    /// fixed system line (OWASP LLM01); answers are parsed against the expected names, sentences that name things
    /// not in the change are dropped (OWASP LLM09), text is capped and cleaned (explain_summary). At most
    /// explain_summary::MAX_FILES + 1 calls, each with a time limit (CWE-400). Nothing of the code or the answers is
    /// logged; the audit line has counts only (AU-2, CWE-532).
    async fn develop_explain_summarize(&self, p: &Value) -> Result<Value, BridgeError> {
        use crate::explain_diff::{self, Source};
        use crate::explain_summary as es;
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let model = match field(p, "model").and_then(Value::as_str).map(str::trim) {
            // SECURITY: the same model-name allow-list as the chat (CWE-20).
            Some(m) if !m.is_empty() && regex::Regex::new(crate::limits::MODEL_NAME).is_ok_and(|r| r.is_match(m)) => {
                m.to_string()
            }
            _ => return Ok(bad_request("Choose a model to write the summaries.")),
        };
        let (source, shown) = match field(p, "range") {
            None | Some(Value::Null) => {
                (Source::WorkingTree { root: w.root.clone() }, "uncommitted changes".to_string())
            }
            Some(Value::String(r)) if r.trim().is_empty() => {
                (Source::WorkingTree { root: w.root.clone() }, "uncommitted changes".to_string())
            }
            Some(Value::String(r)) => match explain_diff::parse_range(r.trim()) {
                Ok((base, head)) => {
                    let shown = format!("{base}..{head}");
                    (Source::Range { root: w.root.clone(), base, head }, shown)
                }
                Err(e) => return Ok(bad_request(e)),
            },
            Some(_) => return Ok(bad_request("The range must be text such as main..HEAD.")),
        };
        let (outline, notes) = match blocking(move || Ok(explain_diff::run(&source))).await? {
            Ok(x) => x,
            Err(e) => return Ok(bad_request(e)),
        };
        let text_files: Vec<_> =
            notes.view.files.iter().filter(|f| f.status != "binary" && !f.text.is_empty()).collect();
        if text_files.is_empty() {
            return Ok(bad_request("There is no text change to summarize."));
        }
        let files = text_files.len().min(es::MAX_FILES);
        let chars: usize =
            text_files.iter().take(es::MAX_FILES).map(|f| f.text.len().min(es::MAX_CALL_CHARS)).sum();
        let proxy = self.service(ServiceId::Proxy);
        if !proxy.state.is_up() {
            let msg = "The proxy is not running. Start it on Home first.";
            return Ok(json!({ "ok": false, "error": msg, "code": "E_UNAVAILABLE" }));
        }
        let req = ApprovalRequest {
            action: "develop.explainSummarize".into(),
            target: utf16_prefix(&shown, 200),
            title: format!("Send the changed code to {} to summarize it?", crate::describe::quote(&model, 120)),
            detail: vec![
                format!("Model: {} (through the NEXUS proxy, like the chat)", crate::describe::quote(&model, 256)),
                "Folder: the attached project folder".to_string(),
                format!("Change: {}", crate::describe::quote(&shown, 200)),
                format!(
                    "Sends: {files} changed file(s), about {} KB of diff text, in {} model call(s)",
                    chars.div_ceil(1024),
                    files + 1
                ),
                "If the model is a cloud model, this code leaves this computer.".to_string(),
            ],
            body: json!({ "model": model, "range": shown, "files": files, "chars": chars }),
            allow_label: Some("Send and summarize".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was sent."));
        }
        let http = Arc::clone(&self.deps.http);
        let handle = tokio::runtime::Handle::current();
        let (port, m2) = (proxy.port, model.clone());
        let summary = blocking(move || {
            let mut chat = |system: &str, user: &str| -> Result<String, String> {
                let reply = handle.block_on(http.request(one_question(port, &m2, system, user, 1200)));
                one_answer(reply)
            };
            Ok(es::summarize(&outline, &notes.view, &format!("model {model}"), &mut chat))
        })
        .await?;
        // NIST AU-2: counts only, never the code or the summaries.
        self.audit(NewAuditEntry {
            action: "develop.explainSummarize".into(),
            target: utf16_prefix(&shown, 200),
            decision: "allowed".into(),
            detail: utf16_prefix(
                &format!(
                    "{} file(s) summarized in {} call(s), {} failed, {} sentence(s) dropped",
                    summary.files.len(),
                    summary.calls,
                    summary.failed_calls,
                    summary.dropped
                ),
                300,
            ),
            digest: answer.digest.clone(),
        })
        .await;
        Ok(json!({ "ok": true, "summary": summary }))
    }

    /// `planQuestions {id, model}` (NTI-165, video row VID-10): "Question this plan first". One board card goes to
    /// `model` through the NEXUS proxy, which asks up to five questions about what the plan leaves open. Returns
    /// `{ok, questions: [string]}`; an empty list means that the model found nothing open. Nothing is saved here: the
    /// person's answers go into the card with the ordinary `itemUpdate`.
    ///
    /// Security: person only (checked by the caller); the card may go to a cloud model behind the proxy, so a native
    /// dialog names the model and the size first (NIST AC-3, SC-7, OWASP LLM02). The card is data under a fixed
    /// system line (OWASP LLM01) and only cleaned questions come back (crate::plan_questions, OWASP LLM05). One call
    /// with a time limit (CWE-400); the audit line has counts only (AU-2, CWE-532).
    async fn develop_plan_questions(&self, p: &Value) -> Result<Value, BridgeError> {
        use crate::plan_questions as pq;
        let Some(id) = field(p, "id").and_then(Value::as_str).filter(|s| develop::is_id(s)).map(str::to_string) else {
            return Ok(bad_request("Name the card to question."));
        };
        let model = match field(p, "model").and_then(Value::as_str).map(str::trim) {
            // SECURITY: the same model-name allow-list as the chat (CWE-20).
            Some(m) if !m.is_empty() && regex::Regex::new(crate::limits::MODEL_NAME).is_ok_and(|r| r.is_match(m)) => {
                m.to_string()
            }
            _ => return Ok(bad_request("Choose a model to ask the questions.")),
        };
        let store = self.develop_store();
        let board = match blocking(move || Ok(store.load())).await? {
            Ok(b) => b,
            Err(e) => return Ok(bad_request(e)),
        };
        let Some(item) = board.items.iter().find(|i| i.id == id) else {
            return Ok(bad_request("That card is not on the board."));
        };
        // SECURITY: only cards of the same project are named to the model (least data, NIST AC-4).
        let waits_for: Vec<String> = board
            .items
            .iter()
            .filter(|i| i.project_id == item.project_id && item.depends_on.contains(&i.id))
            .map(|i| i.title.clone())
            .collect();
        let prompt = pq::prompt(item, &waits_for);
        let proxy = self.service(ServiceId::Proxy);
        if !proxy.state.is_up() {
            let msg = "The proxy is not running. Start it on Home first.";
            return Ok(json!({ "ok": false, "error": msg, "code": "E_UNAVAILABLE" }));
        }
        let req = ApprovalRequest {
            action: "develop.planQuestions".into(),
            target: id.clone(),
            title: format!("Send this plan to {} to question it?", crate::describe::quote(&model, 120)),
            detail: vec![
                format!("Model: {} (through the NEXUS proxy, like the chat)", crate::describe::quote(&model, 256)),
                format!("Plan: {}", crate::describe::quote(&item.title, 200)),
                format!("Sends: the card's text and checklist, about {} characters, in one call", prompt.chars().count()),
                "If the model is a cloud model, this text leaves this computer.".to_string(),
            ],
            body: json!({ "model": model, "id": id, "chars": prompt.chars().count() }),
            allow_label: Some("Send and question".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was sent."));
        }
        let reply = self.deps.http.request(one_question(proxy.port, &model, pq::SYSTEM, &prompt, 500)).await;
        let result = one_answer(reply);
        let questions = result.as_deref().map(pq::parse).unwrap_or_default();
        // NIST AU-2: counts only, never the plan or the questions.
        self.audit(NewAuditEntry {
            action: "develop.planQuestions".into(),
            target: id,
            decision: "allowed".into(),
            detail: if result.is_ok() { format!("{} question(s)", questions.len()) } else { "the model did not answer".into() },
            digest: answer.digest.clone(),
        })
        .await;
        Ok(match result {
            Ok(_) => json!({ "ok": true, "questions": questions }),
            Err(e) => json!({ "ok": false, "error": e, "code": "E_UNAVAILABLE" }),
        })
    }

    /// `explainProve {workspaceId, range, test, paths?, sample?}` (NTI-108): "prove the marks" on the Develop card.
    /// For each checked and reached Rust function of the range's outline (plus `sample` others), puts `panic!` first
    /// in its body, runs the person's test command once in the attached folder, and restores the file
    /// (crate::explain_prove). Returns `{ok, prove: ProveReport}`.
    ///
    /// Security: person only (checked by the caller); a native dialog shows the whole command, the folder, the
    /// range and the number of runs before anything happens, with the NTI-81 risk warning (NIST AC-3, OWASP LLM08);
    /// argv without a shell (CWE-78); only the allow-listed environment (develop::CHECK_ENV_ALLOW, CWE-526); one
    /// run at a time (the check lock); the folder must be clean and at the range end, and files are restored from
    /// byte copies (explain_prove); at most MAX_DESKTOP_MUTANTS runs so the window is not tied up for hours
    /// (CWE-400). The test output is never shown or stored (CWE-532). Audited with counts only (AU-2).
    async fn develop_explain_prove(&self, p: &Value) -> Result<Value, BridgeError> {
        use crate::explain_diff::{self, Source};
        use crate::explain_prove::{self as ep, ProveOptions};
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let (base, head) = match field(p, "range").and_then(Value::as_str).map(str::trim) {
            Some(r) if !r.is_empty() => match explain_diff::parse_range(r) {
                Ok(x) => x,
                Err(e) => return Ok(bad_request(e)),
            },
            _ => {
                return Ok(bad_request(
                    "Proving the marks needs a commit range that ends at HEAD, such as main..HEAD.",
                ))
            }
        };
        let test = field(p, "test").and_then(Value::as_str).unwrap_or("");
        let argv = ep::split_command(test);
        if argv.is_empty() || test.len() > 2000 || argv.len() > 64 || argv[0].starts_with('-') {
            return Ok(bad_request("Type your test command, such as cargo test -p my-crate."));
        }
        let paths: Vec<String> = match field(p, "paths") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) if a.len() <= 8 => {
                let v: Vec<String> = a.iter().filter_map(Value::as_str).map(|x| x.trim().to_string()).collect();
                if v.len() != a.len() || v.iter().any(|x| x.is_empty() || x.len() > 300) {
                    return Ok(bad_request("Each path is a folder inside the project, such as crates/my-crate."));
                }
                v
            }
            Some(_) => return Ok(bad_request("At most 8 paths.")),
        };
        let sample = match field(p, "sample") {
            None | Some(Value::Null) => 5,
            Some(v) => match v.as_u64() {
                Some(n) if n <= 20 => n as usize,
                _ => return Ok(bad_request("Sample is a number from 0 to 20.")),
            },
        };
        // The outline first (read only), so the dialog can say how many test runs this means.
        let root = w.root.clone();
        let src = Source::Range { root: root.clone(), base: base.clone(), head: head.clone() };
        let outline = match blocking(move || Ok(explain_diff::run(&src))).await? {
            Ok((o, _)) => o,
            Err(e) => return Ok(bad_request(e)),
        };
        let runs = outline
            .symbols
            .iter()
            .filter(|r| matches!(r.kind.as_str(), "fn" | "method") && r.path.ends_with(".rs"))
            .filter(|r| paths.is_empty() || paths.iter().any(|x| ep::in_prefix(&r.path, x)))
            .filter(|r| {
                matches!(r.mark, nexus_codescan::explain::Mark::Checked | nexus_codescan::explain::Mark::Reached)
            })
            .count()
            + sample;
        if runs > MAX_DESKTOP_MUTANTS {
            return Ok(bad_request(format!(
                "That is {runs} test runs; the desktop does at most {MAX_DESKTOP_MUTANTS}. Narrow it with paths, or \
                 run nexus explain {base}..{head} --prove in a terminal."
            )));
        }
        let mut detail: Vec<String> = argv
            .iter()
            .enumerate()
            .map(|(i, a)| {
                format!(
                    "{} {}",
                    if i == 0 { "Program:" } else { "  arg:" },
                    // SECURITY: NTI-69: never cut; the dialog pages long text.
                    crate::describe::quote(a, crate::describe::FULL)
                )
            })
            .collect();
        detail.extend([
            "Folder: the attached project folder".to_string(),
            format!("Commits: {}..{}", crate::describe::quote(&base, 80), crate::describe::quote(&head, 80)),
            format!(
                "Only under: {}",
                if paths.is_empty() {
                    "every changed Rust file".to_string()
                } else {
                    paths.iter().map(|x| crate::describe::quote(x, 120)).collect::<Vec<_>>().join(", ")
                }
            ),
            format!("Runs: up to {} (one baseline run, then one per function), each up to 15 minutes", runs + 1),
            "Each function's file gets a panic! line for one run and is then restored. The folder must have no \
             uncommitted edits."
                .to_string(),
        ]);
        if let Some(family) = crate::command_risk::command_risk(&argv).reason() {
            detail.push(format!("Warning: this command {family}. It may not be undoable."));
        }
        let req = ApprovalRequest {
            action: "develop.explainProve".into(),
            target: utf16_prefix(&format!("{base}..{head}"), 200),
            title: format!(
                "Run {} once per changed function to prove the marks?",
                crate::describe::quote(&argv[0], 80)
            ),
            detail,
            body: json!({ "argv": argv, "range": format!("{base}..{head}"), "paths": paths, "sample": sample }),
            allow_label: Some("Run the tests".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was run."));
        }
        if CHECK_RUNNING.swap(true, Ordering::SeqCst) {
            return Ok(bad_request("A check is running. Wait for it to end."));
        }
        let _flag = RunFlag;
        // SECURITY: only the allow-listed environment reaches the tests (CWE-526).
        let mut env: Vec<(String, String)> = develop::CHECK_ENV_ALLOW
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
            .collect();
        env.push(("CI".into(), "true".into()));
        env.push(("NEXUS_DEVELOP_CHECK".into(), "1".into()));
        let opts = ProveOptions { argv, sample, limit: Duration::from_secs(900), only: paths, env: Some(env) };
        let shown_range = format!("{base}..{head}");
        let r = blocking(move || Ok(ep::prove(&root, &head, &outline, &opts))).await?;
        let (decision, detail, out) = match r {
            Ok(rep) => (
                "allowed",
                format!(
                    "{} test runs; checked and reached caught: {}",
                    rep.mutants.len(),
                    rep.checked_and_reached_caught_pct.map_or("none ran".into(), |x| format!("{x}%"))
                ),
                json!({ "ok": true, "prove": rep }),
            ),
            Err(e) => ("failed", e.clone(), bad_request(prove_error_text(&e))),
        };
        // NIST AU-2: counts and outcome only, never the test output.
        self.audit(NewAuditEntry {
            action: "develop.explainProve".into(),
            target: utf16_prefix(&shown_range, 200),
            decision: decision.into(),
            detail: utf16_prefix(&detail, 300),
            digest: answer.digest.clone(),
        })
        .await;
        Ok(out)
    }

    async fn develop_credit_scan(&self, p: &Value) -> Result<Value, BridgeError> {
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let root = w.root.clone();
        let r = blocking(move || Ok(develop::scan_credits(&root))).await?;
        Ok(json!({ "ok": true, "scan": r }))
    }

    /// `creditCompare {workspaceId, url}` (plan DEV-12): fetches one upstream file from an allow-listed code host
    /// (crate::credit_match::SOURCE_HOSTS) after checking that host's robots.txt, then compares it with the
    /// attached folder's source files by winnowing fingerprints. Returns `{ok, compare: {url, matches, …}}`.
    ///
    /// Security: person only (checked by the caller); Connections must be on (the person's network switch);
    /// https only, no redirects (the plain `get` client), fixed public hosts (CWE-918); robots.txt honoured;
    /// 512 KiB upstream and 24 MiB local caps (CWE-400); the fetch is audited with the host only (AU-2).
    async fn develop_credit_compare(&self, p: &Value) -> Result<Value, BridgeError> {
        use crate::credit_match as cm;
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let url = match cm::raw_source_url(field(p, "url").and_then(Value::as_str).unwrap_or("")) {
            Ok(u) => u,
            Err(e) => return Ok(bad_request(e)),
        };
        let st = self.connections_state().await?;
        if !st.enabled {
            return Ok(json!({ "ok": false, "error": "Connections are off. Switch them on in Connections to compare with an upstream file.", "code": "E_PRIVACY_LOCK" }));
        }
        let host = url.host_str().unwrap_or("").to_string();
        let timeout = Duration::from_secs(15);
        // robots.txt first: a 4xx means no rules (RFC 9309 §2.3.1.3); a 5xx or no answer means "assume disallowed".
        let robots = match self.deps.catalog.get(cm::robots_url(&url), timeout, cm::MAX_ROBOTS_BYTES).await {
            Ok(r) if (200..300).contains(&r.status) => Some(r.text),
            Ok(r) if (400..500).contains(&r.status) => Some(String::new()),
            _ => None,
        };
        let outcome: Result<String, String> = match robots {
            None => Err(format!("{host} did not answer for robots.txt, so nothing was fetched.")),
            Some(rb) if !cm::robots_allows(&rb, url.path()) => {
                Err(format!("{host}'s robots.txt asks robots not to fetch that address, so it was not fetched."))
            }
            Some(_) => match self.deps.catalog.get(url.to_string(), timeout, cm::MAX_UPSTREAM_BYTES).await {
                Ok(r) if (200..300).contains(&r.status) => Ok(r.text),
                Ok(r) if (300..400).contains(&r.status) => Err("The host answered with a redirect; use the file's final raw address.".into()),
                Ok(r) => Err(format!("{host} answered with HTTP {}.", r.status)),
                Err(crate::catalog_search::FetchError::TooLarge) => Err("The upstream file is larger than 512 KiB.".into()),
                Err(_) => Err(format!("{host} could not be reached.")),
            },
        };
        self.audit(NewAuditEntry {
            action: "develop.creditCompare".into(),
            target: utf16_prefix(&host, 200),
            decision: "auto".into(),
            detail: if outcome.is_ok() { "Fetched one upstream file".into() } else { "Not fetched".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        let upstream = match outcome {
            Ok(t) => t,
            Err(e) => return Ok(json!({ "ok": false, "error": e, "code": "E_UNAVAILABLE" })),
        };
        let root = w.root.clone();
        let shown = url.to_string();
        let r = blocking(move || {
            let listing = crate::workspace::files(&root);
            let mut files = Vec::new();
            let mut total = 0usize;
            let mut truncated = listing["truncated"].as_bool().unwrap_or(false);
            for f in listing["files"].as_array().cloned().unwrap_or_default() {
                let rel = f["path"].as_str().unwrap_or("").to_string();
                let bytes = f["bytes"].as_u64().unwrap_or(0) as usize;
                if !cm::worth_comparing(&rel) || bytes > crate::workspace::MAX_READ_BYTES {
                    continue;
                }
                if total + bytes > cm::MAX_LOCAL_BYTES {
                    truncated = true;
                    break;
                }
                total += bytes;
                // SECURITY: workspace::read keeps reads inside the attached folder (CWE-22, CWE-59).
                if let Ok(doc) = crate::workspace::read(&root, &rel) {
                    files.push((rel, doc["text"].as_str().unwrap_or("").to_string()));
                }
            }
            let mut v = cm::compare(&upstream, &files);
            v["url"] = json!(shown);
            if truncated {
                v["truncated"] = json!(true);
            }
            Ok(v)
        })
        .await?;
        Ok(json!({ "ok": true, "compare": r }))
    }

    async fn develop_import_workflows(&self, p: &Value) -> Result<Value, BridgeError> {
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let Some(project) = field(p, "projectId")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(bad_request("Unknown project."));
        };
        let root = w.root.clone();
        let found = blocking(move || {
            let dir = root.join(".github").join("workflows");
            let mut runs = Vec::new();
            // SECURITY: the folder itself must not be a link out of the project (CWE-59).
            let Ok(meta) = std::fs::symlink_metadata(&dir) else {
                return Ok(runs);
            };
            if !meta.is_dir() {
                return Ok(runs);
            }
            let mut names: Vec<String> = std::fs::read_dir(&dir)
                .map(|rd| {
                    rd.filter_map(Result::ok)
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            for name in names
                .into_iter()
                .filter(|n| n.ends_with(".yml") || n.ends_with(".yaml"))
                .take(50)
            {
                let rel = format!(".github/workflows/{name}");
                if let Ok(doc) = crate::workspace::read(&root, &rel) {
                    for (step, cmd) in develop::workflow_runs(doc["text"].as_str().unwrap_or("")) {
                        runs.push((name.clone(), step, cmd));
                    }
                }
            }
            Ok(runs)
        })
        .await?;
        let store = self.develop_store();
        let r = blocking(move || {
            Ok(store.update(|b, now| {
                let mut added = 0usize;
                for (file, step, cmd) in &found {
                    let (argv, _) = develop::workflow_argv(cmd);
                    if b.checks.iter().any(|c| c.project_id == project && c.argv == argv) {
                        continue;
                    }
                    let name: String = format!("{} \u{203a} {}", file.trim_end_matches(".yml").trim_end_matches(".yaml"), if step.is_empty() { "run" } else { step }).chars().take(develop::MAX_TITLE).collect();
                    let payload = json!({ "projectId": project, "name": name, "argv": argv, "source": "github-actions" });
                    // Imported steps go through the same validation as any other check; bad ones are skipped.
                    if develop::apply(b, Actor::Person, "checkAdd", &payload, now).is_ok() {
                        added += 1;
                    }
                }
                Ok(json!({ "found": found.len(), "added": added }))
            }))
        })
        .await?;
        match r {
            Ok((v, rev)) => Ok(json!({ "ok": true, "value": v, "rev": rev })),
            Err(e) => Ok(bad_request(e)),
        }
    }
}
