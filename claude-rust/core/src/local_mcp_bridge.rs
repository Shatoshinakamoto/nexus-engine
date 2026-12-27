//! File: claude-rust/core/src/local_mcp_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: local connectors in NEXUS Desktop (plan DEV-36): MCP servers the app starts on this computer
//! (`npx …`, `uvx …`, any program) and talks to over standard input and output. Bridge methods:
//! - `localMcp.list`: saved local connectors, which ones run, and the isolation this computer offers;
//! - `localMcp.save {connector}`: adds or edits one, after the person allows the exact command line;
//! - `localMcp.remove {id}` / `localMcp.stop {id}`: stops it (and forgets it).
//!
//! `mcp.tools` and `mcp.call` route `stdio-` ids here (crate::bridge::mcp_bridge).
//! Inputs: window payloads (untrusted); the program's output (untrusted, crate::mcp_stdio caps it).
//! Outputs: checked descriptions, tool lists and tool results as text; never a key value.
//!
//! Security controls:
//! - Everything is refused while Connections are off (the same switch as remote connectors).
//! - Saving asks in a native dialog showing every argument, key name, shared folder, the network setting and
//!   the isolation (NIST AC-3, CM-7). The first start in each app run asks again unless the person just saved it
//!   in this run; an edited command line never reuses an old process (digest check).
//! - Each tool call asks like a remote connector's (OWASP LLM06).
//! - At most crate::mcp_stdio::MAX_RUNNING programs run; idle ones stop after 15 minutes (CWE-400).
//! - Keys reach the program only as the variables the person mapped (crate::mcp_stdio::spawn_env); the activity
//!   log records id, program name and decision, never arguments, keys or results (NIST AU-2, CWE-532).
//!
//! Dependencies: crate::mcp_stdio, crate::mcp_client, crate::vault (shell slot `local-connectors`).

use super::*;
use crate::mcp_client as mc;
use crate::mcp_stdio as ms;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

type Shared = Arc<tokio::sync::Mutex<ms::Session>>;

/// Running servers by "<develop dir>|<id>" (so test bridges in one process never share one).
static RUNNING: LazyLock<Mutex<HashMap<String, Shared>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// "<develop dir>|<id>|<digest>" the person allowed to start in this app run.
static ALLOWED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
/// One start at a time, so two first calls never start two copies.
static START_TURN: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

fn local_bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the dialogs show about isolation.
fn isolation_line(iso: &ms::Isolation, c: &ms::LocalConnector) -> String {
    match iso {
        ms::Isolation::Bubblewrap(_) => format!(
            "Isolation: bubblewrap. It sees the system read-only, and of your home folder only the program folders on your PATH; it can change only its own folder{}.",
            if c.folders.is_empty() { String::new() } else { " and the shared folders".into() }
        ),
        ms::Isolation::Seatbelt(_) => format!(
            "Isolation: macOS sandbox. It can read nothing in your home folder but the program folders on your PATH; it can change only its own folder{}.",
            if c.folders.is_empty() { String::new() } else { " and the shared folders".into() }
        ),
        ms::Isolation::WindowsLowIntegrity => "Isolation: low integrity on Windows (test mode). The program can change files only in its own connector folder, and it stops with the connector with process and memory caps, but it can still read your files and use the network.".into(),
        ms::Isolation::WindowsJob => "Isolation: limited on Windows. The program and everything it starts stop with the connector, with process and memory caps, but it can read and change your files like any program you start yourself.".into(),
        ms::Isolation::None => "Isolation: none on this computer. The program can read and change your files like any program you start yourself.".into(),
    }
}

/// The "Network" line. The connector's network switch is carried out by the sandbox, so where there is none (Windows,
/// Linux without bubblewrap) an "off" switch blocks nothing and the dialog says that.
/// Security: an approval must not rest on a control that is not there (CWE-693, CWE-451, NIST SC-7).
fn network_line(iso: &ms::Isolation, c: &ms::LocalConnector) -> String {
    match (c.network, iso.confines()) {
        (true, _) => "Network: allowed".into(),
        (false, true) => "Network: off".into(),
        (false, false) => "Network: not blocked. You switched it off, but this computer has no sandbox that can do that.".into(),
    }
}

fn describe_lines(c: &ms::LocalConnector, iso: &ms::Isolation) -> Vec<String> {
    // SECURITY: NTI-69: the whole command line is shown (the dialog pages long text and refuses what does not fit),
    // so nothing that runs is cut from view (CWE-451).
    let argv = c.argv.iter().map(|a| crate::describe::quote(a, crate::describe::FULL)).collect::<Vec<_>>().join(" ");
    let mut d = vec![format!("Command: {argv}")];
    d.push(if c.env.is_empty() {
        "Keys handed over: none".into()
    } else {
        format!(
            "Keys handed over: {}",
            c.env.iter().map(|(v, k)| format!("{k} as {v}")).collect::<Vec<_>>().join(", ")
        )
    });
    if !c.folders.is_empty() {
        // Without a sandbox the list limits nothing (the isolation line below says so), so it is only what is shared.
        let what = if iso.confines() { "Folders it may change" } else { "Folders shared with it" };
        d.push(format!("{what}: {}", c.folders.iter().map(|f| crate::describe::quote(f, 200)).collect::<Vec<_>>().join(", ")));
    }
    d.push(network_line(iso, c));
    d.push(isolation_line(iso, c));
    d
}

impl Bridge {
    fn local_key(&self, id: &str) -> String {
        format!("{}|{id}", self.deps.develop_dir.display())
    }

    async fn local_state(&self) -> Result<ms::State, BridgeError> {
        let vault = Arc::clone(&self.deps.vault);
        let v = blocking(move || vault.read_shell("local-connectors")).await?;
        Ok(ms::State::from_value(&v))
    }

    async fn local_store(&self, st: &ms::State) -> Result<(), BridgeError> {
        let vault = Arc::clone(&self.deps.vault);
        let v = st.to_value();
        blocking(move || vault.write_shell("local-connectors", &v)).await
    }

    fn local_stop_now(&self, id: &str) -> bool {
        // Dropping the session kills the program and its process group (crate::mcp_stdio::Session::drop).
        lock(&RUNNING).remove(&self.local_key(id)).is_some()
    }

    /// `localMcp.list`.
    pub(super) async fn local_mcp_list(&self) -> Result<Value, BridgeError> {
        let st = match self.local_state().await {
            Ok(st) => st,
            Err(e) => return Ok(failure(&e)),
        };
        let enabled = self.connections_state().await.map(|c| c.enabled).unwrap_or(false);
        let running = lock(&RUNNING).clone();
        let items: Vec<Value> = st
            .items
            .iter()
            .map(|c| {
                let mut v = c.to_value();
                v["running"] = json!(running.contains_key(&self.local_key(&c.id)));
                v
            })
            .collect();
        Ok(json!({ "ok": true, "enabled": enabled, "isolation": ms::Isolation::detect().label(), "items": items }))
    }

    /// `localMcp.save {connector}`: the person allows the exact command line in a native dialog.
    pub(super) async fn local_mcp_save(&self, raw: Option<&Value>) -> Result<Value, BridgeError> {
        let next = match ms::check_local(raw.unwrap_or(&Value::Null)) {
            Ok(c) => c,
            Err(e) => return Ok(local_bad(e)),
        };
        let _turn = self.connections_turn.lock().await;
        let mut st = match self.local_state().await {
            Ok(st) => st,
            Err(e) => return Ok(failure(&e)),
        };
        let prev = st.items.iter().position(|c| c.id == next.id);
        if prev.is_none() && st.items.len() >= ms::MAX_LOCAL {
            return Ok(json!({ "ok": false, "error": "At most 12 local connectors can be saved. Remove one first.", "code": "E_BUSY" }));
        }
        let changed = prev.map(|i| st.items[i].digest() != next.digest()).unwrap_or(true);
        if changed {
            let iso = ms::Isolation::detect();
            // SECURITY: the person sees and allows exactly what will run (NIST AC-3, CM-7; OWASP LLM06).
            let req = ApprovalRequest {
                action: "localMcp.save".into(),
                target: utf16_prefix(&format!("{} {}", next.id, next.program()), 200),
                title: format!("Allow the local connector {}?", crate::describe::quote(&next.name, 80)),
                detail: describe_lines(&next, &iso),
                body: json!({ "id": next.id }),
                allow_label: Some("Allow".into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "The local connector was not saved."));
            }
            self.local_stop_now(&next.id);
            lock(&ALLOWED).insert(format!("{}|{}", self.local_key(&next.id), next.digest()));
        }
        match prev {
            Some(i) => st.items[i] = next.clone(),
            None => st.items.push(next.clone()),
        }
        if let Err(e) = self.local_store(&st).await {
            return Ok(failure(&e));
        }
        self.audit(NewAuditEntry {
            action: "localMcp.save".into(),
            target: utf16_prefix(&format!("{} {}", next.id, next.program()), 200),
            decision: "allowed".into(),
            detail: if changed { "Saved".into() } else { "Renamed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(json!({ "ok": true, "connector": next.to_value() }))
    }

    /// `localMcp.remove {id}`: stops and forgets it (sends nothing anywhere, so it does not ask; it is recorded).
    pub(super) async fn local_mcp_remove(&self, id: Option<&Value>) -> Result<Value, BridgeError> {
        let Some(id) = id.and_then(Value::as_str).filter(|i| ms::is_local_id(i)).map(str::to_string) else {
            return Ok(local_bad("Unknown local connector."));
        };
        let _turn = self.connections_turn.lock().await;
        let mut st = match self.local_state().await {
            Ok(st) => st,
            Err(e) => return Ok(failure(&e)),
        };
        let before = st.items.len();
        st.items.retain(|c| c.id != id);
        self.local_stop_now(&id);
        lock(&ALLOWED).retain(|k| !k.starts_with(&format!("{}|", self.local_key(&id))));
        if st.items.len() == before {
            return Ok(json!({ "ok": true, "removed": false }));
        }
        if let Err(e) = self.local_store(&st).await {
            return Ok(failure(&e));
        }
        self.audit(NewAuditEntry {
            action: "localMcp.remove".into(),
            target: id.clone(),
            decision: "allowed".into(),
            detail: "Removed".into(),
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(json!({ "ok": true, "removed": true }))
    }

    /// `localMcp.stop {id}`.
    pub(super) async fn local_mcp_stop(&self, id: Option<&Value>) -> Result<Value, BridgeError> {
        let Some(id) = id.and_then(Value::as_str).filter(|i| ms::is_local_id(i)) else {
            return Ok(local_bad("Unknown local connector."));
        };
        Ok(json!({ "ok": true, "stopped": self.local_stop_now(id) }))
    }

    /// The saved connector `id` while Connections are on, or the error answer.
    async fn local_connector(&self, p: &Value) -> Result<Result<ms::LocalConnector, Value>, BridgeError> {
        let Some(id) = field(p, "id").and_then(Value::as_str).filter(|i| ms::is_local_id(i)) else {
            return Ok(Err(local_bad("Unknown connector.")));
        };
        if !self.connections_state().await?.enabled {
            return Ok(Err(json!({ "ok": false, "error": "Connections are off. Switch them on in Connections first.", "code": "E_PRIVACY_LOCK" })));
        }
        Ok(self.local_state().await?.items.into_iter().find(|c| c.id == id).ok_or_else(|| local_bad("Unknown connector.")))
    }

    /// The running session for `c`, starting it (after the person allows it once per app run) when needed.
    async fn local_session(&self, c: &ms::LocalConnector) -> Result<Result<Shared, Value>, BridgeError> {
        let _start = START_TURN.lock().await;
        let key = self.local_key(&c.id);
        let digest = c.digest();
        {
            let mut map = lock(&RUNNING);
            // Idle servers stop; a busy one (locked) is in use and stays.
            map.retain(|_, s| s.try_lock().map(|g| g.last_used.elapsed() < ms::IDLE_STOP).unwrap_or(true));
            if let Some(s) = map.get(&key).cloned() {
                let fresh = s.try_lock().map(|mut g| g.digest == digest && g.alive()).unwrap_or(true);
                if fresh {
                    return Ok(Ok(s));
                }
                map.remove(&key);
            }
            let prefix = format!("{}|", self.deps.develop_dir.display());
            if map.keys().filter(|k| k.starts_with(&prefix)).count() >= ms::MAX_RUNNING {
                return Ok(Err(json!({ "ok": false, "error": "Four local connectors are running. Stop one in Connections first.", "code": "E_BUSY" })));
            }
        }
        let iso = ms::Isolation::detect();
        let allowed_key = format!("{key}|{digest}");
        if !lock(&ALLOWED).contains(&allowed_key) {
            let mut detail = describe_lines(c, &iso);
            detail.push("A Develop chat or the Connections page asked for its tools.".into());
            let req = ApprovalRequest {
                action: "localMcp.start".into(),
                target: utf16_prefix(&format!("{} {}", c.id, c.program()), 200),
                title: format!("Start the local connector {}?", crate::describe::quote(&c.name, 80)),
                detail,
                body: json!({ "id": c.id }),
                allow_label: Some("Start".into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                return Ok(Err(declined(answer.decision, "The local connector did not start.")));
            }
            lock(&ALLOWED).insert(allowed_key);
        }
        // Keys from the key store, by the names the person mapped.
        let mut keys = Vec::new();
        for (var, name) in &c.env {
            let secrets = Arc::clone(&self.deps.secrets);
            let n = name.clone();
            match blocking(move || secrets.get(&n)).await? {
                Some(v) => keys.push((var.clone(), v)),
                None => return Ok(Err(local_bad(format!("The key {name} is not stored. Add it under Settings › Keys.")))),
            }
        }
        // SECURITY: the program works in its own private folder under the app's data (CWE-379).
        let base = self.deps.develop_dir.parent().map(Path::to_path_buf).unwrap_or_else(|| self.deps.develop_dir.clone());
        let workdir = base.join("local-connectors").join(&c.id);
        let made = {
            let w = workdir.clone();
            blocking(move || {
                for d in [w.clone(), w.join("tmp"), w.join("appdata")] as [PathBuf; 3] {
                    crate::fsutil::ensure_private_dir(&d).map_err(|_| BridgeError::internal())?;
                }
                Ok(())
            })
            .await
        };
        if let Err(e) = made {
            return Ok(Err(failure(&e)));
        }
        let path_var = std::env::var("PATH").unwrap_or_default();
        let argv = ms::spawn_argv(c, &iso, &workdir, &self.deps.home, &path_var, &ms::ca_paths());
        let env = ms::spawn_env(&workdir, &keys, c.network);
        let version = self.deps.info.get("version").and_then(Value::as_str).unwrap_or("0").to_string();
        let started = ms::Session::start(&argv, &env, &workdir, digest, &version, &iso).await;
        self.audit(NewAuditEntry {
            action: "localMcp.start".into(),
            target: utf16_prefix(&format!("{} {} ({})", c.id, c.program(), iso.label()), 200),
            decision: "allowed".into(),
            detail: if started.is_ok() { "Started".into() } else { "Failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        match started {
            Ok(s) => {
                let s: Shared = Arc::new(tokio::sync::Mutex::new(s));
                lock(&RUNNING).insert(key, Arc::clone(&s));
                Ok(Ok(s))
            }
            Err(e) => Ok(Err(json!({ "ok": false, "error": e, "code": "E_UNAVAILABLE" }))),
        }
    }

    /// Runs one request; a failed program is dropped so the next call starts it fresh.
    async fn local_rpc(&self, c: &ms::LocalConnector, s: &Shared, make: impl FnOnce(u64) -> Result<String, String>) -> Result<Value, Value> {
        let mut g = s.lock().await;
        match g.rpc(make).await {
            Ok(v) => Ok(v),
            Err(e) => {
                if !g.alive() || e.contains("did not answer") || e.contains("larger than") {
                    drop(g);
                    self.local_stop_now(&c.id);
                }
                Err(json!({ "ok": false, "error": e, "code": "E_UNAVAILABLE" }))
            }
        }
    }

    /// `mcp.tools {id}` for a local connector.
    pub(super) async fn local_tools(&self, p: &Value) -> Result<Value, BridgeError> {
        let c = match self.local_connector(p).await? {
            Ok(c) => c,
            Err(v) => return Ok(v),
        };
        let s = match self.local_session(&c).await? {
            Ok(s) => s,
            Err(v) => return Ok(v),
        };
        let mut tools: Vec<mc::Tool> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..5 {
            let cur = cursor.clone();
            let r = match self.local_rpc(&c, &s, move |id| Ok(mc::tools_list(id, cur.as_deref()))).await {
                Ok(r) => r,
                Err(v) => return Ok(v),
            };
            let (more, next) = mc::parse_tools(&r);
            tools.extend(more);
            cursor = next;
            if cursor.is_none() || tools.len() >= mc::MAX_TOOLS {
                break;
            }
        }
        tools.truncate(mc::MAX_TOOLS);
        Ok(json!({ "ok": true, "tools": tools.iter().map(mc::Tool::to_json).collect::<Vec<_>>() }))
    }

    /// `mcp.call {id, tool, arguments}` for a local connector: asks the person, then runs the tool.
    pub(super) async fn local_call(&self, p: &Value) -> Result<Value, BridgeError> {
        let c = match self.local_connector(p).await? {
            Ok(c) => c,
            Err(v) => return Ok(v),
        };
        let tool = field(p, "tool").and_then(Value::as_str).unwrap_or("").to_string();
        let args = field(p, "arguments").cloned().unwrap_or_else(|| json!({}));
        if let Err(e) = mc::tools_call(1, &tool, &args) {
            return Ok(local_bad(e));
        }
        let target = utf16_prefix(&format!("{} {} {tool}", c.id, c.program()), 200);
        // SECURITY: a model may only ask; each call runs after the person allows it (OWASP LLM06, NIST AC-3).
        let req = ApprovalRequest {
            action: "mcp.call".into(),
            target: target.clone(),
            title: format!("Run {} on {}?", crate::describe::quote(&tool, 80), crate::describe::quote(&c.name, 80)),
            detail: vec![
                format!("Local connector: {} (program {})", crate::describe::quote(&c.name, 80), crate::describe::quote(&c.program(), 80)),
                format!("Arguments: {}", crate::describe::quote(&args.to_string(), 600)),
                crate::tool_place::Place::of(&c.id, &ms::Isolation::detect()).line().into(),
                "A Develop chat asked for this tool. It may read or change files or data this program can reach.".into(),
            ],
            body: json!({ "id": c.id, "tool": tool }),
            allow_label: Some("Run".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "The tool did not run."));
        }
        let s = match self.local_session(&c).await? {
            Ok(s) => s,
            Err(v) => return Ok(v),
        };
        let out = match self.local_rpc(&c, &s, |id| mc::tools_call(id, &tool, &args).map_err(str::to_string)).await {
            Ok(r) => {
                let (text, is_error) = mc::result_text(&r);
                json!({ "ok": true, "text": text, "isError": is_error })
            }
            Err(v) => v,
        };
        self.audit(NewAuditEntry {
            action: "mcp.call".into(),
            target,
            decision: "allowed".into(),
            detail: if out["ok"] == true { "Ran".into() } else { "Failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The connector's network switch is carried out by the sandbox: where there is none the dialog must not say
    /// "Network: off", nor that the folder list limits what the program may change (CWE-693, CWE-451).
    #[test]
    fn the_dialog_says_network_off_only_where_a_sandbox_switches_it_off() {
        let mut c = ms::LocalConnector {
            id: "stdio-test".into(),
            name: "Test".into(),
            argv: vec!["npx".into()],
            env: vec![],
            folders: vec!["/srv/notes".into()],
            network: false,
        };
        for iso in [ms::Isolation::WindowsJob, ms::Isolation::WindowsLowIntegrity, ms::Isolation::None] {
            let text = describe_lines(&c, &iso).join("\n");
            assert!(text.contains("Network: not blocked"), "{iso:?}: {text}");
            assert!(!text.contains("Network: off") && !text.contains("Folders it may change"), "{iso:?}: {text}");
        }
        let bwrap = ms::Isolation::Bubblewrap("/usr/bin/bwrap".into());
        let text = describe_lines(&c, &bwrap).join("\n");
        assert!(text.contains("Network: off") && text.contains("Folders it may change: "), "{text}");
        c.network = true;
        for iso in [bwrap, ms::Isolation::None] {
            assert!(describe_lines(&c, &iso).contains(&"Network: allowed".to_string()));
        }
    }

    /// NTI-69: a long argument is shown whole (the dialog pages it), never cut with an ellipsis.
    #[test]
    fn connector_dialog_shows_the_whole_command_line() {
        let long = format!("--config={}", "a".repeat(480));
        let c = ms::LocalConnector {
            id: "stdio-test".into(),
            name: "Test".into(),
            argv: vec!["npx".into(), "-y".into(), "@scope/server".into(), long.clone()],
            env: vec![],
            folders: vec![],
            network: false,
        };
        let lines = describe_lines(&c, &ms::Isolation::detect());
        assert!(lines[0].contains(&long), "{}", lines[0]);
        assert!(!lines[0].contains('\u{2026}'));
    }
}
