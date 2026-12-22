//! File: claude-rust/core/src/cli_worker_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: NTI-112 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the Develop board's "Hand to a CLI worker"
//! card. Four `develop.act` actions:
//! - `cliWorkerPresets` (read): the tool presets, whether each program is installed, the sandbox in use;
//! - `cliWorkerRun` (person): copies the project into a scratch task folder, starts the chosen CLI there (inside the
//!   sandbox where this computer has one) with the counting relay as its only model endpoint and the task's token
//!   budget, then lists the files it changed, runs the item's approved checks on the scratch copy (in the sandbox
//!   without network, where there is one) and records the run on the board (a subagent thread linked to the item, plus
//!   a note with tokens, time, changes, checks and how the checks ran);
//! - `cliWorkerApply` (person): writes the run's added and modified files into the project, after a dialog that
//!   lists them with their SHA-256 (the list is computed again and must match, CWE-367);
//! - `cliWorkerDiscard` (person): deletes the run's scratch folder.
//! Pure parts (presets, copy, change list, relay) are in crate::cli_worker.
//!
//! Security controls:
//! - Person only: a model may read the presets and nothing else, also inside a Bypass window (NIST AC-6).
//! - A native dialog before every run (tool, program path, model, endpoint, budget, time limit, sandbox, network,
//!   terms and advisory status) and every apply (files + digest). The dialog cannot be answered by the window.
//! - The CLI runs from an absolute path only (CWE-426/427), as an argument vector (CWE-78), with the reduced
//!   environment of crate::mcp_stdio::spawn_env (no keys or tokens, CWE-526; HOME inside the task folder), a
//!   placeholder API key (CWE-798), stdin closed, a time limit, kill on timeout, bounded output (CWE-400), one run
//!   at a time (CWE-770). On Linux and macOS it runs inside crate::mcp_stdio's sandbox (bubblewrap / Seatbelt):
//!   the person's home is hidden and only the scratch folder is writable. The network stays on because the relay
//!   is a loopback socket; the dialog says so. Without a sandbox (Windows, Linux without bubblewrap) the tool and the
//!   checks run with the person's rights, and the dialog, the card and the board note say that
//!   (crate::cli_worker::protection; CWE-693, CWE-451).
//! - The project folder is not changed by a run; only an approved apply writes, and only regular files at safe
//!   relative paths (crate::cli_worker::apply).
//! - Checks: only checks whose approved digest matches run, on the scratch copy, in the sandbox without network where
//!   this computer has one.
//! - Every run, apply and discard goes to the hash-chained activity log (NIST AU-2, AU-10); worker output shown to
//!   the window is cleaned of control characters (CWE-150).
//!
//! Dependencies: crate::cli_worker, crate::mcp_stdio (sandbox), crate::develop (board), tokio::process.

use super::*;
use crate::cli_worker as cw;
use crate::describe::ApprovalRequest;
use crate::develop::{self, Actor};
use crate::mcp_stdio as ms;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use tokio::io::AsyncReadExt;

/// True while a CLI worker runs (one at a time).
static WORKER_RUNNING: AtomicBool = AtomicBool::new(false);

struct WorkerFlag;
impl Drop for WorkerFlag {
    fn drop(&mut self) {
        WORKER_RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Characters of worker output kept for the card and the note.
const OUTPUT_TAIL: usize = 4_000;
/// Most checks run after one worker run.
const MAX_CHECKS: usize = 3;
/// Names in the scratch folder that are the run's own, never changes (spawn_env puts temp files there).
const OWN_NAMES: [&str; 4] = [cw::TASK_FILE, cw::TASK_FILE_ALT, "tmp", "appdata"];

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

/// The lines of the "Run worker" dialog. Pure, so the text for Windows is checked on any system.
/// Security: every word about protection comes from [`cw::protection`], so no line can claim a sandbox or a closed
/// network that this computer does not have (CWE-451, CWE-693, NIST AC-3).
fn run_lines(
    preset: &cw::Preset,
    program: &Path,
    upstream: &str,
    budget: u64,
    minutes: u64,
    lean: bool,
    iso: &ms::Isolation,
) -> Vec<String> {
    let guard = cw::protection(iso);
    vec![
        format!("Program: {}", crate::describe::quote(&program.to_string_lossy(), 200)),
        format!(
            "It works on a copy of this project in {}/<run>; {}.",
            cw::SCRATCH_DIR,
            guard.copy
        ),
        "Files that look like secrets (.env, keys, credentials) and caches are not copied.".into(),
        format!(
            "Its only model is the local runtime ({upstream}) through a NEXUS relay that counts tokens; budget {budget} tokens, time limit {minutes} min."
        ),
        if iso.confines() {
            format!("Sandbox: {}; {}", guard.label, guard.tool)
        } else {
            guard.tool.into()
        },
        format!("Licence and terms: {}. {}", preset.licence, preset.terms),
        format!("Advisories: {}", preset.advisory),
        if lean {
            "Short instructions: the tool's own system prompt is replaced by NEXUS's short one (for slow local models)."
                .into()
        } else {
            "The tool uses its own system prompt.".into()
        },
        guard.checks.into(),
    ]
}

/// What one process run gave.
struct Ran {
    code: Option<i32>,
    timed_out: bool,
    out: Vec<u8>,
    seconds: f64,
}

/// `<project>/.nexus/cli-workers`, created with a `.gitignore` of `*`. Refuses links on the way (CWE-59).
fn scratch_root(root: &Path) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for part in cw::SCRATCH_DIR.split('/') {
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(format!("{} is not a plain folder.", cw::SCRATCH_DIR))
            }
            Ok(_) => {}
            Err(_) => std::fs::create_dir(&cur).map_err(|_| "The worker folder could not be made.".to_string())?,
        }
    }
    let gi = cur.join(".gitignore");
    if !gi.exists() {
        // Keeps scratch copies out of commits (they may hold a whole copy of the project).
        let _ = std::fs::write(&gi, "*\n");
    }
    Ok(cur)
}

/// The run folder of an existing run (id checked, no link).
fn run_dir(root: &Path, run_id: &str) -> Result<PathBuf, String> {
    if !cw::is_run_id(run_id) {
        return Err("Unknown run.".into());
    }
    let d = root.join(cw::SCRATCH_DIR).join(run_id);
    match std::fs::symlink_metadata(&d) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => Ok(d),
        _ => Err("That run's folder is gone.".into()),
    }
}

fn read_manifest(dir: &Path) -> Result<cw::Copied, String> {
    let v: Value = std::fs::read(dir.join("manifest.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("The run's file list is missing.")?;
    let mut c = cw::Copied::default();
    if let Some(o) = v.get("files").and_then(Value::as_object) {
        for (k, s) in o.iter().take(cw::MAX_COPY_FILES) {
            if let Some(s) = s.as_str() {
                c.files.insert(k.clone(), s.to_string());
            }
        }
    }
    Ok(c)
}

/// Runs `argv` in `dir` with `env`, stdin closed, bounded output, a time limit. It adds no isolation of its own: the
/// caller passes an argv that `mcp_stdio::spawn_argv` wrapped in the sandbox where there is one.
async fn run_bounded(argv: &[String], dir: &Path, env: &[(String, String)], secs: u64) -> Result<Ran, String> {
    let (prog, rest) = argv.split_first().ok_or("Nothing to run.")?;
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(rest)
        .current_dir(dir)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let started = std::time::Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|_| "The program could not be started.".to_string())?;
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let read = async move {
        let mut o = Vec::new();
        let (mut a, mut b) = ([0u8; 8192], [0u8; 8192]);
        let (mut od, mut ed) = (out.is_none(), err.is_none());
        while !(od && ed) {
            tokio::select! {
                r = async { match out.as_mut() { Some(s) => s.read(&mut a).await, None => Ok(0) } }, if !od => {
                    match r { Ok(0) | Err(_) => od = true, Ok(n) => o.extend_from_slice(&a[..n]) }
                }
                r = async { match err.as_mut() { Some(s) => s.read(&mut b).await, None => Ok(0) } }, if !ed => {
                    match r { Ok(0) | Err(_) => ed = true, Ok(n) => o.extend_from_slice(&b[..n]) }
                }
            }
            // SECURITY: bounded memory whatever the program prints (CWE-400); only the tail is kept.
            if o.len() > 256 * 1024 {
                let cut = o.len() - 128 * 1024;
                o.drain(..cut);
            }
        }
        o
    };
    match tokio::time::timeout(Duration::from_secs(secs), async {
        let o = read.await;
        (child.wait().await.ok(), o)
    })
    .await
    {
        Ok((st, o)) => Ok(Ran {
            code: st.and_then(|s| s.code()),
            timed_out: false,
            out: o,
            seconds: started.elapsed().as_secs_f64(),
        }),
        // The child is killed when it is dropped here (kill_on_drop).
        Err(_) => Ok(Ran {
            code: None,
            timed_out: true,
            out: b"(stopped: time limit reached)".to_vec(),
            seconds: secs as f64,
        }),
    }
}

impl Bridge {
    /// `develop.act cliWorker*`: dispatch with the actor rule (model: presets only).
    pub(super) async fn develop_cli_worker(&self, action: &str, actor: Actor, p: &Value) -> Result<Value, BridgeError> {
        if action == "cliWorkerPresets" {
            return Ok(self.cli_worker_presets());
        }
        // SECURITY: deny by default for the model actor, Bypass or not (NIST AC-6).
        if actor == Actor::Model {
            return Ok(bad("Only the person can do that."));
        }
        let w = match self.develop_workspace(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        match action {
            "cliWorkerRun" => self.cli_worker_run(&w.root, p).await,
            "cliWorkerApply" => self.cli_worker_apply(&w.root, p).await,
            "cliWorkerDiscard" => self.cli_worker_discard(&w.root, p).await,
            _ => Ok(bad("Unknown action.")),
        }
    }

    fn cli_worker_presets(&self) -> Value {
        let mut v = cw::presets_view();
        if let Some(list) = v.get_mut("presets").and_then(Value::as_array_mut) {
            for p in list.iter_mut() {
                let prog = p.get("program").and_then(Value::as_str).unwrap_or("");
                p["installed"] = json!(super::fast_bridge::find_program(prog, None).is_some());
            }
        }
        // SECURITY: the label of what limits a worker, not of what limits a local connector: on Windows a connector
        // gets a Job Object and a worker gets nothing, so the card must not show "windows-job" (CWE-693).
        v["sandbox"] = json!(cw::protection(&ms::Isolation::detect()).label);
        v["runtimeUp"] = json!(self.service(ServiceId::Runtime).state.is_up());
        json!({ "ok": true, "value": v })
    }

    async fn cli_worker_audit(&self, action: &str, target: &str, decision: &str, detail: String) {
        self.audit(NewAuditEntry {
            action: format!("develop.{action}"),
            target: utf16_prefix(target, 200),
            decision: decision.into(),
            detail: utf16_prefix(&detail, 400),
            digest: NO_DIGEST.into(),
        })
        .await;
    }

    /// `cliWorkerRun {workspaceId, itemId, preset, model, budget?, minutes?}`.
    async fn cli_worker_run(&self, root: &Path, p: &Value) -> Result<Value, BridgeError> {
        let Some(preset) = field(p, "preset").and_then(Value::as_str).and_then(cw::preset) else {
            let asked = field(p, "preset").and_then(Value::as_str).unwrap_or("");
            if let Some((_, why)) = cw::REFUSED_TOOLS.iter().find(|(t, _)| *t == asked) {
                return Ok(bad(*why));
            }
            return Ok(bad("Pick a worker tool."));
        };
        let Some(model) = field(p, "model")
            .and_then(Value::as_str)
            .filter(|s| crate::fast_kit::is_model_name(s))
            .map(str::to_string)
        else {
            return Ok(bad("Pick a local model (no spaces in its name)."));
        };
        let budget = match field(p, "budget") {
            None | Some(Value::Null) => cw::DEFAULT_BUDGET,
            Some(v) => match v.as_u64().filter(|b| (cw::MIN_BUDGET..=cw::MAX_BUDGET).contains(b)) {
                Some(b) => b,
                None => return Ok(bad("The token budget must be between 1,000 and 5,000,000.")),
            },
        };
        let minutes = match field(p, "minutes") {
            None | Some(Value::Null) => cw::DEFAULT_MINUTES,
            Some(v) => match v.as_u64().filter(|m| (1..=cw::MAX_MINUTES).contains(m)) {
                Some(m) => m,
                None => return Ok(bad("The time limit must be 1 to 60 minutes.")),
            },
        };
        let lean = match field(p, "lean") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Ok(bad("Short instructions must be true or false.")),
        };
        let Some(item_id) = field(p, "itemId")
            .and_then(Value::as_str)
            .filter(|s| develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(bad("Pick an item from the board."));
        };
        let store = self.develop_store();
        let board = match blocking(move || Ok(store.load())).await? {
            Ok(b) => b,
            Err(e) => return Ok(bad(e)),
        };
        let Some(item) = board.items.iter().find(|i| i.id == item_id).cloned() else {
            return Ok(bad("No such item."));
        };
        let svc = self.service(ServiceId::Runtime);
        if !svc.state.is_up() {
            return Ok(json!({ "ok": false, "code": "E_UNAVAILABLE",
                "error": "The NEXUS runtime is not running. Start it on Home so the worker has a model." }));
        }
        let Some(program) = super::fast_bridge::find_program(preset.program, None) else {
            return Ok(json!({ "ok": false, "code": "E_UNAVAILABLE",
                "error": format!("{} is not installed (no `{}` program in an absolute PATH folder).", preset.name, preset.program) }));
        };
        let iso = ms::Isolation::detect();
        // What limits this run, in words: the dialog (run_lines), the board note and the audit entry share them.
        let guard = cw::protection(&iso);
        let upstream = format!("http://127.0.0.1:{}", svc.port);
        let req = ApprovalRequest {
            action: "develop.cliWorkerRun".into(),
            target: utf16_prefix(&item.title, 200),
            title: format!(
                "Hand {} to {} with {}?",
                crate::describe::quote(&item.title, 80),
                preset.name,
                crate::describe::quote(&model, 60)
            ),
            detail: run_lines(preset, &program, &upstream, budget, minutes, lean, &iso),
            body: json!({ "folder": root.to_string_lossy(), "item": item.id, "preset": preset.id,
                          "program": program.to_string_lossy(), "model": model, "budget": budget, "minutes": minutes, "lean": lean }),
            allow_label: Some("Run worker".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            self.cli_worker_audit("cliWorkerRun", &item.id, "declined", preset.id.into())
                .await;
            return Ok(declined(answer.decision, "No worker was started."));
        }
        if WORKER_RUNNING.swap(true, Ordering::SeqCst) {
            return Ok(bad("A CLI worker is already running. Wait for it to end."));
        }
        let _flag = WorkerFlag;

        // 1. Scratch folder: a copy of the project plus the task file.
        let run_id = match cw::new_run_id() {
            Ok(r) => r,
            Err(e) => return Ok(bad(e)),
        };
        let (root2, item2, rid) = (root.to_path_buf(), item.clone(), run_id.clone());
        let prep = blocking(move || {
            Ok((|| -> Result<(PathBuf, PathBuf, cw::Copied, &'static str), String> {
                let base = scratch_root(&root2)?.join(&rid);
                let task = base.join("task");
                std::fs::create_dir_all(&task).map_err(|_| "The worker folder could not be made.".to_string())?;
                let copied = cw::copy_tree(&root2, &task)?;
                let tf = if copied.files.contains_key(cw::TASK_FILE) {
                    cw::TASK_FILE_ALT
                } else {
                    cw::TASK_FILE
                };
                std::fs::write(task.join(tf), cw::task_markdown(&item2))
                    .map_err(|_| "TASK.md could not be written.".to_string())?;
                for d in ["tmp", "appdata"] {
                    let _ = std::fs::create_dir_all(task.join(d));
                }
                let man = json!({ "files": copied.files, "item": item2.id });
                std::fs::write(base.join("manifest.json"), man.to_string())
                    .map_err(|_| "The file list could not be saved.".to_string())?;
                Ok((base, task, copied, tf))
            })())
        })
        .await?;
        let (base, task, copied, task_file) = match prep {
            Ok(x) => x,
            Err(e) => return Ok(bad(e)),
        };

        // 2. Relay, preset files, spawn (in the sandbox where there is one).
        let relay = match cw::Relay::start(&upstream, budget).await {
            Ok(r) => r,
            Err(e) => return Ok(bad(e)),
        };
        let vars = cw::Vars {
            task: cw::task_instruction(&item, task_file),
            dir: task.to_string_lossy().into_owned(),
            base: relay.base(),
            model: model.clone(),
        };
        // SECURITY: the folder goes into a TOML string for Codex's short-instructions file; a quote, backslash or
        // line break in it could change the setting, so such folders run without short instructions (CWE-74).
        let lean = lean && !vars.dir.contains(['"', '\\', '\n', '\r']);
        let (args, env_add, files) = cw::build(preset, &vars, lean);
        for (rel, body) in &files {
            let Some(rel) = crate::work_loop::safe_rel_path(rel) else {
                continue;
            };
            let f = task.join(rel);
            if let Some(parent) = f.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&f, body);
        }
        let mut argv = vec![program.to_string_lossy().into_owned()];
        argv.extend(args);
        let conn = ms::LocalConnector {
            id: "stdio-cli-worker".into(),
            name: preset.name.into(),
            argv,
            env: vec![],
            folders: vec![],
            network: true,
        };
        let path_var = std::env::var("PATH").unwrap_or_default();
        let full = ms::spawn_argv(&conn, &iso, &task, &self.deps.home, &path_var, &ms::ca_paths());
        // SECURITY: no proxy or CA variables (network=false here): the relay is loopback; keys never pass (CWE-526).
        let mut env = ms::spawn_env(&task, &env_add, false);
        env.push(("NO_PROXY".into(), "127.0.0.1,localhost".into()));
        let ran = run_bounded(&full, &task, &env, minutes * 60).await;
        let usage = relay.stop().await;
        let ran = match ran {
            Ok(r) => r,
            Err(e) => return Ok(bad(e)),
        };

        // 3. What changed, then the approved checks on the copy.
        let (task2, copied2) = (task.clone(), copied.clone());
        let ch = blocking(move || Ok(cw::changes(&task2, &copied2, &OWN_NAMES))).await?;
        let (changes, change_err) = match ch {
            Ok(c) => (c, None),
            Err(e) => (vec![], Some(e)),
        };
        let digest = cw::changes_digest(&changes);
        let mut checks_out = Vec::new();
        let mut linked: Vec<&develop::Check> = board.checks.iter().filter(|c| item.check_ids.contains(&c.id)).collect();
        if linked.is_empty() {
            linked = board
                .checks
                .iter()
                .filter(|c| c.project_id == item.project_id)
                .collect();
        }
        for c in linked.into_iter().take(MAX_CHECKS) {
            let ok_digest = c.approved_digest.as_deref() == Some(develop::check_digest(&c.argv, &c.workdir).as_str());
            if !ok_digest {
                checks_out.push(json!({ "name": cw::clean(&c.name, 120), "ran": false, "why": "not approved" }));
                continue;
            }
            let dir = if c.workdir.is_empty() {
                task.clone()
            } else {
                task.join(&c.workdir)
            };
            if !dir.starts_with(&task) || !dir.is_dir() {
                checks_out.push(
                    json!({ "name": cw::clean(&c.name, 120), "ran": false, "why": "folder missing in the copy" }),
                );
                continue;
            }
            let cc = ms::LocalConnector {
                id: "stdio-cli-check".into(),
                name: c.name.clone(),
                argv: c.argv.clone(),
                env: vec![],
                folders: vec![],
                // SECURITY: checks run without network on the worker's copy (NIST SC-7). Only the sandbox can switch it
                // off; without one the dialog said that they run with network (`guard.checks`).
                network: false,
            };
            let cargv = ms::spawn_argv(&cc, &iso, &dir, &self.deps.home, &path_var, &[]);
            let mut cenv = ms::spawn_env(&task, &[], false);
            for k in ["CARGO_HOME", "RUSTUP_HOME"] {
                if let Ok(v) = std::env::var(k) {
                    cenv.push((k.into(), v));
                }
            }
            cenv.push(("CI".into(), "true".into()));
            cenv.push(("NEXUS_DEVELOP_CHECK".into(), "1".into()));
            let r = run_bounded(&cargv, &dir, &cenv, c.timeout_secs.clamp(1, 3600)).await;
            checks_out.push(match r {
                Ok(r) => {
                    json!({ "name": cw::clean(&c.name, 120), "ran": true, "passed": r.code == Some(0) && !r.timed_out,
                                 "exitCode": r.code, "timedOut": r.timed_out,
                                 "tail": develop::tail_text(&r.out, 1500) })
                }
                Err(e) => json!({ "name": cw::clean(&c.name, 120), "ran": false, "why": e }),
            });
        }

        // 4. The record on the board: a subagent thread linked to the item and a note with the numbers.
        let tail = develop::tail_text(&ran.out, OUTPUT_TAIL);
        let u = usage.to_value(relay_budget(budget));
        let checks_line = if checks_out.is_empty() {
            "no approved check for this project; the worker's own report is not trusted".to_string()
        } else {
            checks_out
                .iter()
                .map(|c| {
                    let n = c["name"].as_str().unwrap_or("check");
                    match (c["ran"].as_bool(), c["passed"].as_bool()) {
                        (Some(true), Some(true)) => format!("{n}: passed"),
                        (Some(true), _) => format!("{n}: failed"),
                        _ => format!("{n}: not run ({})", c["why"].as_str().unwrap_or("")),
                    }
                })
                .collect::<Vec<_>>()
                .join("; ")
        };
        let mut body = format!(
            "Worker: {} ({}), model {}\nRun: {}\nExit: {} after {:.0} s{}\nTokens: {} prompt + {} completion = {} of {} budget ({} model calls, {} without usage numbers, {} refused by the runtime, {} refused by the budget)\nSandbox: {}\nChecks on the copy ({}): {}\nChanged files ({}): {}\n",
            preset.name,
            preset.id,
            model,
            run_id,
            ran.code.map_or("none".into(), |c| c.to_string()),
            ran.seconds,
            if ran.timed_out { " (time limit reached)" } else { "" },
            usage.prompt,
            usage.completion,
            usage.total(),
            budget,
            usage.requests,
            usage.unmetered,
            usage.failed,
            usage.refused,
            guard.label,
            guard.checks_note,
            checks_line,
            changes.len(),
            changes.iter().take(40).map(|c| format!("{} {}", c.kind, c.path)).collect::<Vec<_>>().join(", "),
        );
        if let Some(e) = &change_err {
            body.push_str(&format!("Change list: {e}\n"));
        }
        body.push_str(&format!(
            "\nLast output:\n{}\n",
            tail.chars()
                .rev()
                .take(1500)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>()
        ));
        let store = self.develop_store();
        let (pid, iid, tids, title, model_tag, body2) = (
            item.project_id.clone(),
            item.id.clone(),
            item.thread_ids.clone(),
            format!(
                "CLI worker: {} - {}",
                preset.name,
                cw::clean(&item.title.replace('\n', " "), 80)
            ),
            format!("{}/{}", preset.id, model),
            body.chars().take(16_000).collect::<String>(),
        );
        let rid2 = run_id.clone();
        let recorded = blocking(move || {
            Ok((|| -> Result<(String, String), String> {
                let (t, _) = store.act(Actor::Person, "threadCreate", &json!({ "projectId": pid, "title": title.chars().take(120).collect::<String>(), "kind": "subagent", "model": model_tag }))?;
                let tid = t.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                let _ = store.act(Actor::Person, "threadUpdate", &json!({ "id": tid, "status": "done" }));
                let mut all = tids;
                if all.len() < 64 {
                    all.push(tid.clone());
                    let _ = store.act(Actor::Person, "itemUpdate", &json!({ "id": iid, "threadIds": all }));
                }
                let (n, _) = store.act(Actor::Person, "noteAdd", &json!({ "projectId": pid, "kind": "research", "title": format!("CLI worker run {rid2}"), "body": body2, "threadId": tid }))?;
                Ok((tid, n.get("id").and_then(Value::as_str).unwrap_or("").to_string()))
            })())
        })
        .await?;
        let (thread_id, note_id) = recorded.unwrap_or_default();
        self.cli_worker_audit(
            "cliWorkerRun",
            &item.id,
            "allowed",
            format!(
                "{} {} {run_id}: sandbox {}, exit {:?}, tokens {}/{}, {} change(s)",
                preset.id,
                model,
                guard.label,
                ran.code,
                usage.total(),
                budget,
                changes.len()
            ),
        )
        .await;
        let _ = base;
        Ok(json!({ "ok": true, "value": {
            "runId": run_id, "preset": preset.id, "model": model, "exitCode": ran.code, "timedOut": ran.timed_out,
            "seconds": (ran.seconds * 10.0).round() / 10.0, "usage": u,
            "changes": changes.iter().map(cw::Change::to_value).collect::<Vec<_>>(), "changesDigest": digest,
            "changeError": change_err, "checks": checks_out, "outputTail": tail, "threadId": thread_id, "noteId": note_id,
            "sandbox": guard.label,
            "copied": { "files": copied.files.len(), "bytes": copied.bytes, "skippedSecret": copied.skipped_secret,
                        "skippedBig": copied.skipped_big, "skippedLinks": copied.skipped_links },
        }}))
    }

    /// `cliWorkerApply {workspaceId, runId, digest}`: writes the run's added and modified files into the project.
    async fn cli_worker_apply(&self, root: &Path, p: &Value) -> Result<Value, BridgeError> {
        let run_id = field(p, "runId").and_then(Value::as_str).unwrap_or("").to_string();
        let want = field(p, "digest").and_then(Value::as_str).unwrap_or("").to_string();
        let root2 = root.to_path_buf();
        let rid = run_id.clone();
        let listed = blocking(move || {
            Ok((|| -> Result<(PathBuf, Vec<cw::Change>), String> {
                let dir = run_dir(&root2, &rid)?;
                let before = read_manifest(&dir)?;
                let ch = cw::changes(&dir.join("task"), &before, &OWN_NAMES)?;
                Ok((dir, ch))
            })())
        })
        .await?;
        let (dir, changes) = match listed {
            Ok(x) => x,
            Err(e) => return Ok(bad(e)),
        };
        let digest = cw::changes_digest(&changes);
        // SECURITY: the files must be exactly the ones the card showed (CWE-367).
        if want != digest {
            return Ok(bad(
                "The worker's files changed since the card showed them. Look at the run again.",
            ));
        }
        let writes: Vec<&cw::Change> = changes.iter().filter(|c| c.kind != "deleted").collect();
        if writes.is_empty() {
            return Ok(bad("The run changed no files to apply."));
        }
        let mut detail: Vec<String> = writes
            .iter()
            .take(30)
            .map(|c| {
                format!(
                    "{} {} ({} bytes, SHA-256 {}…)",
                    c.kind,
                    crate::describe::quote(&c.path, 120),
                    c.bytes,
                    &c.sha256[..12]
                )
            })
            .collect();
        if writes.len() > 30 {
            detail.push(format!("… and {} more", writes.len() - 30));
        }
        let deleted = changes.len() - writes.len();
        if deleted > 0 {
            detail.push(format!(
                "{deleted} file(s) the worker deleted are NOT deleted here; delete them yourself if you want."
            ));
        }
        detail.push(format!("List digest: {digest}"));
        let req = ApprovalRequest {
            action: "develop.cliWorkerApply".into(),
            target: run_id.clone(),
            title: format!(
                "Write {} file(s) from worker run {run_id} into your project?",
                writes.len()
            ),
            detail,
            body: json!({ "folder": root.to_string_lossy(), "runId": run_id, "digest": digest }),
            allow_label: Some("Apply".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            self.cli_worker_audit("cliWorkerApply", &run_id, "declined", digest)
                .await;
            return Ok(declined(answer.decision, "Nothing was written."));
        }
        let (root2, task) = (root.to_path_buf(), dir.join("task"));
        let ch2 = changes.clone();
        let r = blocking(move || Ok(cw::apply(&root2, &task, &ch2))).await?;
        let n = match r {
            Ok(n) => n,
            Err(e) => {
                self.cli_worker_audit("cliWorkerApply", &run_id, "failed", e.clone())
                    .await;
                return Ok(bad(e));
            }
        };
        self.cli_worker_audit(
            "cliWorkerApply",
            &run_id,
            "allowed",
            format!("{n} file(s), digest {digest}"),
        )
        .await;
        Ok(json!({ "ok": true, "value": { "written": n, "notDeleted": deleted } }))
    }

    /// `cliWorkerDiscard {workspaceId, runId}`: deletes the run's scratch folder (NEXUS's own copy; no dialog).
    async fn cli_worker_discard(&self, root: &Path, p: &Value) -> Result<Value, BridgeError> {
        let run_id = field(p, "runId").and_then(Value::as_str).unwrap_or("").to_string();
        let root2 = root.to_path_buf();
        let rid = run_id.clone();
        let r = blocking(move || {
            Ok(run_dir(&root2, &rid).and_then(|d| {
                // SECURITY: remove_dir_all does not follow links inside the folder (std docs); the folder itself
                // was checked to be a plain folder under .nexus/cli-workers (CWE-59).
                std::fs::remove_dir_all(d).map_err(|_| "The run's folder could not be deleted.".to_string())
            }))
        })
        .await?;
        if let Err(e) = r {
            return Ok(bad(e));
        }
        self.cli_worker_audit("cliWorkerDiscard", &run_id, "allowed", String::new())
            .await;
        Ok(json!({ "ok": true, "value": { "discarded": run_id } }))
    }
}

/// The budget as the relay enforced it.
fn relay_budget(b: u64) -> u64 {
    b.clamp(cw::MIN_BUDGET, cw::MAX_BUDGET)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reported 2026-12-22: the dialog said "(sandboxed, no network)" on computers without a sandbox.
    #[test]
    fn the_run_dialog_claims_only_the_protection_that_is_there() {
        let p = &cw::PRESETS[0];
        let lines = |iso: ms::Isolation| run_lines(p, Path::new("/usr/bin/qwen"), "http://127.0.0.1:1", 1000, 5, true, &iso).join("\n");
        for iso in [ms::Isolation::WindowsJob, ms::Isolation::WindowsLowIntegrity, ms::Isolation::None] {
            let t = lines(iso.clone());
            assert!(t.contains("Warning: no sandbox on this computer"), "{iso:?}: {t}");
            assert!(t.contains("they run without a sandbox too"), "{iso:?}: {t}");
            for claim in ["sandboxed", "no network", "without network", "hidden", "Sandbox: "] {
                assert!(!t.contains(claim), "{iso:?} claims {claim:?}: {t}");
            }
        }
        let t = lines(ms::Isolation::Bubblewrap("/usr/bin/bwrap".into()));
        assert!(t.contains("Sandbox: bubblewrap; your home folder is hidden"), "{t}");
        assert!(t.contains("in the same sandbox without network") && !t.contains("Warning"), "{t}");
    }
}
