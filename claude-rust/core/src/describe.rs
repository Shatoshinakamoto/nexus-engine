//! File: claude-rust/core/src/describe.rs
//!
//! Purpose: the wording of every native confirmation the app shows (plan sections 4.3 and 4.6): one question and a
//! few plain-English detail lines per sensitive action, built by the shell from the validated request, so the
//! person sees what will really happen and not what the window claims. Port of claude-electron
//! `src/main/describe.ts` and `quote` from `src/main/approvals.ts`; `tests/parity.rs` compares the texts and the
//! request each decision is bound to.
//! Inputs: the resolved request (action, the call that will be sent), the saved settings (tool risk levels), and
//! config changes from `crate::config_diff`.
//! Outputs: ApprovalRequest values for `crate::approvals`.
//! Security:
//!  - The digest is taken over the exact HTTP call the shell will send (method, path, body), so an allowed
//!    decision cannot be reused for a different request (NIST AU-10, CWE-345).
//!  - Values from the window are only quoted: control characters, line and paragraph separators and
//!    bidirectional controls are removed and the text is shortened, so a crafted tool name cannot add lines,
//!    display reversed or hide part of itself ("Trojan Source" style spoofing; CWE-451, CWE-117).
//!  - Unknown tools are described as destructive, the same fail-closed rule the Tools view uses (CWE-636).
//!  - Settings changes that alter what runs show the old and the new command line (CWE-78, NIST CM-5).
//!  - Running a program found by the first-run wizard names the exact path and the one argument (`--version`),
//!    and warns to allow it only for a program the person knows (plan section 5.5, CWE-427, CWE-829).
//!
//! Dependencies: regex, serde_json, crate::config, crate::config_diff, crate::endpoints, crate::js, crate::setup
//! (program names, model sizes).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

use crate::config::{DesktopConfig, ServiceKind, ToolRisk};
use crate::config_diff::ConfigChange;
use crate::endpoints::EndpointCall;
use crate::js::{js_entries, js_to_string, js_trim, nullish_or, shorten, to_js_json, truthy, utf16_len};
use crate::setup::{approx_size, download_bytes, SetupService, MAX_PROGRAM_PATH_CHARS};

/// A request for the person's consent.
#[derive(Clone, Debug, PartialEq)]
pub struct ApprovalRequest {
    /// Bridge action, for example "proxy.toolsExecute" or "config.set".
    pub action: String,
    /// What the action applies to, shown in the dialog and stored in the activity log.
    pub target: String,
    /// The question, verb first.
    pub title: String,
    /// Plain-English detail lines.
    pub detail: Vec<String>,
    /// The validated request the decision applies to; its canonical SHA-256 is recorded.
    pub body: Value,
    /// Label of the button that allows the action (default "Allow once").
    pub allow_label: Option<String>,
}

impl ApprovalRequest {
    /// For the parity test: the same shape as the TypeScript object.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("action".into(), json!(self.action));
        m.insert("target".into(), json!(self.target));
        m.insert("title".into(), json!(self.title));
        m.insert("detail".into(), json!(self.detail));
        m.insert("body".into(), self.body.clone());
        if let Some(l) = &self.allow_label {
            m.insert("allowLabel".into(), json!(l));
        }
        Value::Object(m)
    }
}

static QUOTE_STRIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\x00-\x1f\x7f-\x{9f}\x{2028}\x{2029}\x{202a}-\x{202e}\x{2066}-\x{2069}]+")
        .expect("static pattern")
});

/// Cleans one value quoted in a dialog: no control, separator or bidi characters, at most `max` UTF-16 units.
/// `None` stands for JavaScript's `undefined`.
pub fn quote_value(value: Option<&Value>, max: usize) -> String {
    let text = match value {
        Some(Value::String(s)) => s.clone(),
        None => "undefined".to_string(),
        Some(other) => to_js_json(other),
    };
    // SECURITY: U+2028/U+2029 and the bidi overrides U+202A-202E, U+2066-2069 go too (CWE-451).
    let flat = QUOTE_STRIP.replace_all(&text, " ");
    shorten(js_trim(&flat), max)
}

/// Cleans one dialog line without shortening it: every run of control, separator and bidi characters becomes one
/// space, then the text is trimmed as JavaScript trims (port of claude-ui shared/approval-pages.ts `cleanDialogText`).
pub fn clean_dialog_text(text: &str) -> String {
    js_trim(&QUOTE_STRIP.replace_all(text, " ")).to_string()
}

/// [`quote_value`] for text.
pub fn quote(text: &str, max: usize) -> String {
    quote_value(Some(&Value::String(text.to_string())), max)
}

/// JSON of a value for a dialog line (in full when `max` is FULL); `None` (undefined) is written as null.
fn brief(value: Option<&Value>, max: usize) -> String {
    let text = match value {
        None => "null".to_string(),
        Some(v) => to_js_json(v),
    };
    quote(&text, max)
}

// SECURITY: every value in a question and its detail lines is shown in full (cleaned, never cut), and every change
// is listed: crate::approvals wraps long lines and shows long requests on pages, or refuses one that would need
// more than 8 pages (layout_dialog_detail), so nothing that decides what runs is hidden (CWE-451). Only the audit
// target stays short (it is a label; the digest covers the whole request). Port of claude-electron describe.ts.
/// Shown in full (public so the bridges' own dialogs follow the same rule, NTI-69).
pub const FULL: usize = usize::MAX;

/// Up to this many 9router providers get a line of their own; more are packed into shared lines.
const PROVIDER_LINES: usize = 40;

/// Puts short entries together on lines of at most one dialog row, so that a long list fits a confirmation without
/// leaving an entry out. An entry that is longer than a row gets a line of its own (the dialog wraps it).
/// @param label start of every line. @param items the entries, already cleaned. @param sep text between entries.
/// @returns no line at all for an empty list.
pub fn pack_list(label: &str, items: &[String], sep: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = String::new();
    for i in items {
        let size = utf16_len(label) + utf16_len(&line) + utf16_len(sep) + utf16_len(i);
        if !line.is_empty() && size > crate::approvals::DIALOG_LINE_CHARS {
            out.push(format!("{label}{line}"));
            line.clear();
        }
        if !line.is_empty() {
            line.push_str(sep);
        }
        line.push_str(i);
    }
    if !line.is_empty() {
        out.push(format!("{label}{line}"));
    }
    out
}

/// True when the host of an address is this computer (a loopback address or `localhost`).
/// Security: the parsed host is compared, not the start of the text, so `http://localhost.example.com` or
/// `http://127.0.0.1.example.com` is not called local (CWE-451, CWE-1023).
fn is_this_computer(address: &str) -> bool {
    match url::Url::parse(address).ok().as_ref().and_then(url::Url::host) {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn risk_words(r: ToolRisk) -> &'static str {
    match r {
        ToolRisk::Readonly => "read-only",
        ToolRisk::Write => "writes data",
        ToolRisk::Destructive => "can delete or overwrite data",
    }
}

/// Risk level of a tool from the saved policies; unknown tools count as destructive (fail closed).
pub fn tool_risk(config: &DesktopConfig, tool: &str) -> ToolRisk {
    config.mcp.policy(tool).unwrap_or(ToolRisk::Destructive)
}

fn o(body: Option<&Value>) -> Map<String, Value> {
    match body {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    }
}

fn s(text: &str) -> Value {
    Value::String(text.to_string())
}

/// A string field of a request, trimmed; empty when missing or not a string.
fn param_text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").trim().to_string()
}

fn req(
    action: String,
    body: Value,
    target: String,
    title: String,
    detail: Vec<String>,
    allow: &str,
) -> ApprovalRequest {
    ApprovalRequest {
        action,
        target,
        title,
        detail,
        body,
        allow_label: Some(allow.to_string()),
    }
}

/// What a workflow-v1 contract asks for, in full: who it is for, every task with its own words, and the wishes
/// that nothing enforces. A contract with so many tasks that they need more than 8 pages is refused by the dialog
/// layout, so no task can hide behind the others (CWE-451).
fn workflow_job_lines(b: &Map<String, Value>) -> Vec<String> {
    let text = |m: &Map<String, Value>, k: &str| quote_value(nullish_or(m.get(k), Some(&s("not given"))), FULL);
    let list = |m: &Map<String, Value>, k: &str| {
        let items: Vec<String> = m
            .get(k)
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|v| quote_value(Some(v), FULL)).collect())
            .unwrap_or_default();
        if items.is_empty() { "none".to_string() } else { items.join(", ") }
    };
    let mut lines = vec![format!(
        "Tenant: {}. Owner: {}. Project: {}. Policy snapshot: {}.",
        text(b, "tenant_id"),
        text(b, "owner_id"),
        text(b, "project_id"),
        text(b, "policy_snapshot_id")
    )];
    for task in b.get("tasks").and_then(Value::as_array).into_iter().flatten() {
        let t = o(Some(task));
        lines.push(format!(
            "Task {}: {}, declared as {}. Capabilities it asks for: {}. After: {}. Its text: {}",
            text(&t, "task_id"),
            text(&t, "kind"),
            text(&t, "side_effect_class"),
            list(&t, "required_capabilities"),
            list(&t, "depends_on"),
            text(&t, "description")
        ));
    }
    lines.push(format!(
        "Network access it asks for: {}. Budget: {}. Notes: {}.",
        text(b, "requested_egress"),
        brief(b.get("budget"), FULL),
        brief(b.get("metadata"), FULL)
    ));
    lines.push(
        "The proxy only stores this job. It is carried out by a worker program that you run yourself, and NEXUS does not hold that program to the capabilities, network access or budget named here. A task that is not declared read_only waits for an approval."
            .into(),
    );
    lines
}

/// The confirmation for a sensitive proxy action.
/// @param call the resolved call that will be sent if the person allows it.
pub fn describe_proxy(
    action: &str,
    call: &EndpointCall,
    config: &DesktopConfig,
) -> ApprovalRequest {
    let b = o(call.body.as_ref());
    let act = format!("proxy.{action}");
    let body = call.to_value();
    let empty = s("");
    match action {
        "statePrune" => req(
            act,
            body,
            "engine store".into(),
            "Remove expired artifacts from the engine's store?".into(),
            vec![
                "Artifacts whose time to live has passed are deleted from the proxy's database."
                    .into(),
                "This cannot be undone.".into(),
            ],
            "Remove",
        ),
        "memoriesDelete" => {
            let id = quote_value(nullish_or(b.get("id"), Some(&empty)), FULL);
            let session = quote_value(
                nullish_or(b.get("session_id"), Some(&s("default-session"))),
                FULL,
            );
            req(
                act,
                body,
                if id.is_empty() {
                    "memory".into()
                } else {
                    id.clone()
                },
                "Delete this memory?".into(),
                vec![
                    format!("Memory: {id}"),
                    format!("Session: {session}"),
                    "The engine stops recalling it. This cannot be undone.".into(),
                ],
                "Delete",
            )
        }
        "failuresClear" => {
            let has = truthy(b.get("session_id"));
            let session = if has {
                quote_value(b.get("session_id"), FULL)
            } else {
                String::new()
            };
            req(
                act,
                body,
                if has {
                    session.clone()
                } else {
                    "all sessions".into()
                },
                "Clear the failure memory?".into(),
                vec![
                    "The engine forgets which tool calls failed before, so it may try them again."
                        .into(),
                    if has {
                        format!("Session: {session}")
                    } else {
                        "Applies to every session.".into()
                    },
                ],
                "Clear",
            )
        }
        "toolsExecute" => {
            let tool = quote_value(nullish_or(b.get("tool_name"), Some(&empty)), FULL);
            let tool_name = js_to_string(nullish_or(b.get("tool_name"), Some(&empty)));
            let risk = tool_risk(config, &tool_name);
            let note = if config.mcp.policy(&tool_name).is_some() {
                ""
            } else {
                " (no policy set, so it is treated as destructive)"
            };
            let empty_obj = Value::Object(Map::new());
            req(
                act,
                body,
                if tool.is_empty() {
                    "tool".into()
                } else {
                    tool.clone()
                },
                format!("Run the tool {tool}?"),
                vec![
                    format!("Risk: {}{note}", risk_words(risk)),
                    format!(
                        "Arguments: {}",
                        brief(nullish_or(b.get("args"), Some(&empty_obj)), FULL)
                    ),
                    "The proxy runs it through the MCP gateway with your tool policies.".into(),
                ],
                "Run once",
            )
        }
        "workflowsExecute" => {
            let steps: Vec<Value> = match b.get("steps") {
                Some(Value::Array(a)) => a.clone(),
                _ => vec![],
            };
            let mut lines: Vec<String> = steps
                .iter()
                .enumerate()
                .map(|(i, st)| {
                    let step = o(Some(st));
                    let name = js_to_string(nullish_or(step.get("tool_name"), Some(&empty)));
                    format!(
                        "{}. {} ({})",
                        i + 1,
                        quote(&name, FULL),
                        risk_words(tool_risk(config, &name))
                    )
                })
                .collect();
            lines.push(
                "Steps that write or delete still pause unless the proxy was allowed to run them."
                    .into(),
            );
            let n = steps.len();
            req(
                act,
                body,
                format!("{n} steps"),
                format!(
                    "Run a workflow with {n} {}?",
                    if n == 1 { "step" } else { "steps" }
                ),
                lines,
                "Run once",
            )
        }
        "configSet" => {
            let mut lines: Vec<String> = Vec::new();
            for (k, v) in js_entries(&b).into_iter() {
                if k == "system_instructions_override" {
                    lines.push(match v {
                        Value::String(text) => {
                            format!("New system instructions: {}", quote(text, FULL))
                        }
                        _ => "System instructions: back to the default".into(),
                    });
                } else if *v == Value::Bool(false)
                    && crate::config_diff::GUARD_KEYS.contains(&k.as_str())
                {
                    lines.push(format!("Turns off the guard {k}"));
                } else {
                    lines.push(format!("{}: {}", quote(k, FULL), brief(Some(v), FULL)));
                }
            }
            lines.push("The running proxy uses these values until it stops.".into());
            req(
                act,
                body,
                "proxy tuning".into(),
                "Change the engine's live tuning?".into(),
                lines,
                "Apply",
            )
        }
        "configReset" => req(
            act,
            body,
            "proxy tuning".into(),
            "Reset the engine's live tuning to its defaults?".into(),
            vec![
                "The running proxy goes back to its built-in budgets, caches and guards.".into(),
                "Tuning saved in Settings is not changed.".into(),
            ],
            "Reset",
        ),
        "sessionRootSet" => {
            // SECURITY: both values come from the window, so they are quoted (spoofing characters removed, CWE-451)
            // before the person sees them; the folder is shown whole so the person approves the exact path.
            let session = quote(
                b.get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("default-session"),
                80,
            );
            let root = b
                .get("root")
                .and_then(Value::as_str)
                .filter(|r| !r.trim().is_empty())
                .map(|r| quote(r, FULL));
            match root {
                Some(ref folder) => req(
                    act,
                    body.clone(),
                    format!("session {session}"),
                    "Let this chat session's built-in file tools read a folder?".into(),
                    vec![
                        format!("Folder: {folder}"),
                        format!("Session: {session}"),
                        "The proxy's built-in read and list tools of this session may read files inside it (1 MiB each); \
                         the proxy refuses a folder outside the parents its operator allows."
                            .into(),
                    ],
                    "Allow",
                ),
                None => req(
                    act,
                    body.clone(),
                    format!("session {session}"),
                    "Remove this chat session's folder?".into(),
                    vec![format!("Session: {session}"), "Its built-in file tools fall back to the proxy's own folder setting.".into()],
                    "Remove",
                ),
            }
        }
        "r9ConfigSet" => {
            // SECURITY: names every server that will receive prompts (quoted, spoofing characters removed, CWE-451),
            // so the person approves where their prompts go, not just "save settings" (NIST AC-3, CWE-359).
            // Every provider is listed, whole: the router accepts 128, and one that is left out would get prompts
            // the person never saw it for. A long list is packed into fewer lines; if it still does not fit,
            // crate::approvals refuses the request instead of showing a part of it (CWE-636).
            let mut entries: Vec<(bool, String)> = Vec::new();
            for p in b.get("providers").and_then(Value::as_array).into_iter().flatten() {
                let text = |k: &str| p.get(k).and_then(Value::as_str);
                let url = text("base_url").unwrap_or("?");
                let mut line = format!("{}: {}", quote(text("id").unwrap_or("?"), FULL), quote(url, FULL));
                // SECURITY: a provider also gets the key it names, so the person sees which key goes to which
                // address (CWE-522).
                if let Some(k) = text("key_env").filter(|k| !k.is_empty()) {
                    line.push_str(&format!(" (gets the key in {})", quote(k, FULL)));
                }
                if p.get("enabled").and_then(Value::as_bool) == Some(false) {
                    line.push_str(" (off)");
                }
                entries.push((is_this_computer(url), line));
            }
            let mut lines: Vec<String> = Vec::new();
            for (local, one, many) in [(false, "Remote provider", "Remote providers"), (true, "Local provider", "Local providers")] {
                let group: Vec<String> = entries.iter().filter(|(l, _)| *l == local).map(|(_, t)| t.clone()).collect();
                if entries.len() <= PROVIDER_LINES {
                    lines.extend(group.iter().map(|t| format!("{one} {t}")));
                } else {
                    lines.extend(pack_list(&format!("{many} ({}): ", group.len()), &group, "; "));
                }
            }
            let combos = b.get("combos").and_then(Value::as_array).map_or(0, Vec::len);
            let aliases = b.get("aliases").and_then(Value::as_object).map_or(0, |m| m.len());
            lines.push(format!("{combos} combo(s), {aliases} alias(es). Prompts sent to the router may go to any provider above that is not off."));
            req(act, body, "9router routing".into(), "Change where the 9router endpoint sends prompts?".into(), lines, "Save")
        }
        "r9PoolApply" => {
            // SECURITY: lists every model that will be kept loaded (quoted, CWE-451) and says it uses memory and the GPU.
            let mut lines: Vec<String> = b
                .get("members")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|m| {
                    format!(
                        "{} ({}, {} token window)",
                        quote(m.get("model").and_then(Value::as_str).unwrap_or("?"), FULL),
                        quote(m.get("role").and_then(Value::as_str).unwrap_or("-"), FULL),
                        m.get("num_ctx").and_then(Value::as_u64).unwrap_or(0)
                    )
                })
                .collect();
            if let Some(c) = b.get("combo").and_then(Value::as_str).filter(|c| !c.is_empty()) {
                lines.push(format!("Also saves the swarm combo {}.", quote(c, 60)));
            }
            lines.push("These models stay loaded in memory (and on the graphics card, if Ollama uses one) until you release the pool.".into());
            req(act, body, "9router warm pool".into(), "Keep these models loaded?".into(), lines, "Keep loaded")
        }
        "r9PoolRelease" => req(
            act,
            body,
            "9router warm pool".into(),
            "Release the warm pool?".into(),
            vec!["The pool models are unloaded; local models load on demand again.".into()],
            "Release",
        ),
        "r9BenchStart" => {
            let models = b.get("models").and_then(Value::as_array).map_or(0, Vec::len);
            let network = b.get("network_models").and_then(Value::as_array).map_or(0, Vec::len);
            let mut lines = vec![
                if models == 0 { "Tests every installed local model (up to 12), one at a time.".into() } else { format!("Tests {models} chosen model(s), one at a time.") },
                "Then loads the planned models together and runs them at once.".into(),
                "Models run through Ollama and may use the graphics card: the screen can slow down while it runs. Stop ends it.".into(),
            ];
            // NSR-42: say plainly that network models get real requests sent to the configured network gateway.
            if network > 0 {
                lines.push(format!("Also sends the same test tasks to {network} network model(s) through your network gateway (real requests to other people's computers; free requests only)."));
            }
            req(act, body, "9router benchmark".into(), "Run the local model benchmark?".into(), lines, "Run")
        }
        "workflowV1Submit" => {
            let jid = quote_value(nullish_or(b.get("job_id"), Some(&empty)), FULL);
            req(
                act,
                body,
                if jid.is_empty() { "workflow-v1 job".into() } else { jid.clone() },
                format!("Store the workflow job {}?", if jid.is_empty() { "without an id" } else { &jid }),
                workflow_job_lines(&b),
                "Store job",
            )
        }
        "workflowV1Cancel" => {
            let job = quote(call.path.split('/').nth(4).unwrap_or(""), FULL);
            req(
                act,
                body,
                format!("workflow {job}"),
                format!("Cancel the workflow job {job}?"),
                vec![
                    "Its unfinished tasks are cancelled and no worker can take one or report a result any more. This cannot be undone.".into(),
                    "A worker program that is busy with a task is not stopped by this.".into(),
                ],
                "Cancel job",
            )
        }
        "workflowV1Approve" => {
            let job = quote(call.path.split('/').nth(4).unwrap_or(""), FULL);
            let task = quote_value(nullish_or(b.get("target"), Some(&empty)), FULL);
            let valid = match b.get("ttl_ms").and_then(Value::as_f64) {
                Some(ms) => format!("{} seconds", (ms / 1000.0).floor()),
                None => "a time that could not be read".to_string(),
            };
            req(
                act,
                body,
                format!("approval for {task}"),
                format!("Approve the task {task} of the job {job}?"),
                vec![
                    format!("What it does, by its own words: {}.", quote_value(b.get("operation"), FULL)),
                    format!("SHA-256 of the task as stored: {}. The proxy refuses the approval if it does not fit.", quote_value(b.get("args_digest_hex"), FULL)),
                    format!("Approval {}: valid for {valid}, for one worker and one try. After that, a worker program can carry the task out.", quote_value(b.get("approval_id"), FULL)),
                ],
                "Approve",
            )
        }
        "workflowV1Verify" => {
            let job = quote(call.path.split('/').nth(4).unwrap_or(""), FULL);
            let outcome = quote_value(nullish_or(b.get("outcome"), Some(&empty)), FULL);
            // No task named = the verdict is about the whole run and ends it.
            let about = match b.get("task_id") {
                Some(Value::String(t)) => format!("the task {} of the job {job}", quote(t, FULL)),
                _ => format!("the whole job {job}"),
            };
            req(
                act,
                body,
                format!("verdict {outcome}"),
                format!("Record the verdict \"{outcome}\" on {about}?"),
                vec![
                    format!("Reason given: {}", quote_value(nullish_or(b.get("summary"), Some(&s("none"))), FULL)),
                    format!("SHA-256 of the evidence: {}. NEXUS checks that a file with it is stored in the job, not what the file says.", quote_value(nullish_or(b.get("evidence_sha256"), Some(&s("none"))), FULL)),
                    "A verdict on the whole job ends it as succeeded or failed.".into(),
                ],
                "Record verdict",
            )
        }
        // Only SENSITIVE_PROXY_ACTIONS reach this function; anything else is described generically.
        _ => req(
            act,
            body,
            action.to_string(),
            format!("Allow the proxy action {action}?"),
            vec![format!(
                "Request: {} {}",
                call.method,
                quote(&call.path, FULL)
            )],
            "Allow once",
        ),
    }
}

/// The switch id of the runtime's local diagnostics log (claude-ui/src/lib/diagnostics.ts `DIAGNOSTICS_SWITCH`).
const DIAGNOSTICS_LOG_SWITCH: &str = "diagnostics_local_log";

/// The safeguard switch that keeps the runtime's Offline Mode on
/// (crates/nexus-runtime/src/fourth_mode_safeguards.rs `STRICT_OFFLINE_ID`).
const STRICT_OFFLINE_SWITCH: &str = "offline_airgap_lockdown";

/// Safeguard switches that the runtime only stores: `/v1/nexus/safeguards/evaluate` answers with them and nothing
/// else reads them. The same list as `recorded_only` in crates/nexus-runtime/src/fourth_mode_safeguards.rs.
const RECORDED_ONLY_SWITCHES: [&str; 11] = [
    "pentesting_offensive_security",
    "destructive_fs_and_infra",
    "credential_and_pii_egress",
    "network_ssrf_exfiltration",
    "supply_chain_and_trojan_unicode",
    "privilege_escalation_and_kernel",
    "self_growth_weight_quarantine",
    "epistemic_high_stakes_abstention",
    "hardware_thermal_and_oom_guard",
    "ip_license_and_provenance",
    "runaway_loop_and_budget_breaker",
];

/// What switching a safeguard on or off does, in one sentence for the confirmation dialog.
///
/// `id` is the raw `id` of the request (`None` when it has none or it is not text); `on` is the wanted position.
/// Security: the id comes from the page, so it is only compared with fixed names here and never repeated. The
/// sentence must not promise a protection that the runtime does not have (CWE-1059): the person approves on the
/// strength of it.
fn safeguard_switch_effect(id: Option<&str>, on: bool) -> &'static str {
    match (id, on) {
        // PC finding 2026-12-22 (PRC-62): the diagnostics log is switched through the same route, but it is a local
        // record, not a protection.
        (Some(DIAGNOSTICS_LOG_SWITCH), true) => "The runtime starts recording timings and counts for each request on this computer. Prompts and answers are not recorded.",
        (Some(DIAGNOSTICS_LOG_SWITCH), false) => "The runtime stops recording. Records already saved stay until you delete them.",
        (Some(STRICT_OFFLINE_SWITCH), true) => "The runtime's Offline Mode goes on now and cannot be switched off while this is on, also after a restart. Other programs on this computer can still use the network.",
        (Some(STRICT_OFFLINE_SWITCH), false) => "Offline Mode stays on for now, but it can be switched off again.",
        (Some(id), _) if RECORDED_ONLY_SWITCHES.contains(&id) => "The runtime saves this rule and gives it to programs that ask for it. It blocks nothing by itself, with this on or off.",
        (Some("resource_guard"), true) => "Long runs pause for a moment while RAM or CPU runs short.",
        (Some("resource_guard"), false) => "Long runs no longer pause when RAM or CPU runs short.",
        (Some(id), true) if id.starts_with("storage_") => "Long reads and writes of model files follow this drive safeguard, from the next run on.",
        (Some(id), false) if id.starts_with("storage_") => "Long reads and writes of model files no longer follow this drive safeguard, from the next run on.",
        (Some(_), _) => "The runtime saves this setting. This app does not know what this switch does, so read its text on the Safeguards page first.",
        // The runtime refuses a request without an id. The words are kept for the recorded answers in
        // claude-rust/parity/frozen-electron.json.
        (None, true) => "The runtime adds this check to its answers again.",
        (None, false) => "The runtime stops making this check on its answers.",
    }
}

/// The confirmation for a sensitive runtime action.
pub fn describe_runtime(action: &str, call: &EndpointCall) -> ApprovalRequest {
    let b = o(call.body.as_ref());
    let act = format!("runtime.{action}");
    let body = call.to_value();
    // Community sharing has its own file: its confirmations read a listing's text (PC finding CSH-PC-3b).
    if let Some(request) = crate::describe_share::describe(action, &act, &body, &b) {
        return request;
    }
    let empty = s("");
    match action {
        // The bridge asks with the setting in force (`crate::describe_direct_load::describe`), so that only the changes
        // are listed. Without it, every value is.
        "directLoadSet" => crate::describe_direct_load::describe(call, None),
        "safeguardsToggle" => {
            let on = b.get("enabled") == Some(&Value::Bool(true));
            let id = quote_value(nullish_or(b.get("id"), Some(&empty)), FULL);
            req(
                act,
                body,
                if id.is_empty() {
                    "safeguard".into()
                } else {
                    id.clone()
                },
                if b.get("id").and_then(Value::as_str) == Some(DIAGNOSTICS_LOG_SWITCH) {
                    format!("Turn {} the local diagnostics log?", if on { "on" } else { "off" })
                } else {
                    format!("Turn {} the safeguard {id}?", if on { "on" } else { "off" })
                },
                vec![safeguard_switch_effect(b.get("id").and_then(Value::as_str), on).into()],
                if on { "Turn on" } else { "Turn off" },
            )
        }
        "safeguardsProfile" => {
            let id = quote_value(nullish_or(b.get("profile_id"), Some(&empty)), FULL);
            let mut detail: Vec<String> = vec!["A profile switches several safeguards on or off at once.".into()];
            if b.get("profile_id").and_then(Value::as_str) == Some("strict_airgap") {
                detail.push(safeguard_switch_effect(Some(STRICT_OFFLINE_SWITCH), true).into());
            }
            req(
                act,
                body,
                if id.is_empty() {
                    "profile".into()
                } else {
                    id.clone()
                },
                format!("Apply the safeguard profile {id}?"),
                detail,
                "Apply",
            )
        }
        // Media safety rules (owner request 2026-12-13: the child-safety broad screen is switchable).
        // SECURITY: the dialog names the rule and, for the broad screen, says that the locked core stays on, so the
        // person approves knowing what changes (NIST AC-3, AU-2). The runtime refuses the locked core whatever is
        // approved here.
        "mediaSafeguardsToggle" => {
            let on = b.get("enabled") == Some(&Value::Bool(true));
            let raw = b.get("rule_id").and_then(Value::as_str).unwrap_or("");
            let id = quote_value(nullish_or(b.get("rule_id"), Some(&empty)), FULL);
            let mut detail: Vec<String> = Vec::new();
            if raw == "ms-child-safety-broad-screen" && !on {
                detail.push(
                    "The broad child-safety word screen still flags ordinary text and is not yet fully reliable, \
                     which is why it can be switched off."
                        .into(),
                );
                detail.push(
                    "Child-safety protection stays on: the locked core still refuses a clear minor word with a clear \
                     sexual word in the same sentence, and the safety model layers still check."
                        .into(),
                );
            } else if on {
                detail.push("The runtime makes this media check again.".into());
            } else {
                detail.push("The runtime stops making this media check until it restarts.".into());
            }
            req(
                act,
                body,
                if id.is_empty() { "media rule".into() } else { id.clone() },
                format!("Turn {} the media safety rule {id}?", if on { "on" } else { "off" }),
                detail,
                if on { "Turn on" } else { "Turn off" },
            )
        }
        "governorSet" => req(
            act,
            body,
            quote_value(nullish_or(b.get("model_id"), Some(&s("governor"))), 80),
            "Save the governor settings?".into(),
            vec![
                format!(
                    "Model: {} · {}",
                    quote_value(nullish_or(b.get("model_id"), Some(&empty)), FULL),
                    if b.get("enabled") == Some(&Value::Bool(false)) {
                        "governor off"
                    } else {
                        "governor on"
                    }
                ),
                format!(
                    "Targets: CPU {} %, GPU {} %, memory {} MB",
                    brief(b.get("target_cpu_pct"), FULL),
                    brief(b.get("target_gpu_pct"), FULL),
                    brief(b.get("target_ram_mb"), FULL)
                ),
                if b.get("allow_p2p_sweep_offload") == Some(&Value::Bool(true)) {
                    "Work may be offloaded to sweep peers.".into()
                } else {
                    "No work is offloaded to peers.".into()
                },
            ],
            "Save",
        ),
        "sweepPeersAdd" => {
            let url = quote_value(nullish_or(b.get("endpoint_url"), Some(&empty)), FULL);
            let raw_url = js_to_string(nullish_or(b.get("endpoint_url"), Some(&empty)));
            let plain =
                raw_url.len() >= 5 && raw_url.as_bytes()[..5].eq_ignore_ascii_case(b"http:");
            let shown = nullish_or(
                b.get("display_name"),
                nullish_or(b.get("peer_id"), Some(&empty)),
            );
            let mut detail = vec![
                format!("Address: {url}"),
                format!(
                    "Trust: {}",
                    quote_value(nullish_or(b.get("trust_tier"), Some(&empty)), FULL)
                ),
                "The runtime may send model work to this address.".into(),
            ];
            if plain {
                detail.push("The address uses http, so that traffic is not encrypted.".into());
            }
            req(
                act,
                body,
                quote_value(nullish_or(b.get("peer_id"), Some(&s("peer"))), 80),
                format!("Add the peer {}?", quote_value(shown, FULL)),
                detail,
                "Add peer",
            )
        }
        "sweepPeersRemove" => {
            // The id was checked against [A-Za-z0-9._-]{1,64} when the path was built.
            let id = call.path.rsplit('/').next().unwrap_or("").to_string();
            req(
                act,
                body,
                quote(&id, 80),
                format!("Remove the peer {}?", quote(&id, FULL)),
                vec!["The runtime stops sending work to it.".into()],
                "Remove",
            )
        }
        "tuneForDeviceApply" => req(
            act,
            body,
            "runtime settings".into(),
            "Apply the recommended settings for this device?".into(),
            vec![
                "The runtime changes its own settings to the recommendation you saw.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Apply",
        ),
        "modelLabelSet" => req(
            act,
            body,
            quote_value(nullish_or(b.get("model_sha256"), Some(&s("model"))), 80),
            "Save a local label for this model?".into(),
            vec![
                "Saved locally on this computer with a 'You said' badge (never marked verified).".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Save label",
        ),
        "offlineSet" => req(
            act,
            body,
            "offline policy".into(),
            "Change the runtime's Offline Mode network policy?".into(),
            vec![
                "While Offline Mode is on, the runtime looks nothing up online and transfers nothing for the community hub, IPFS, lesson sharing or site learning.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Apply policy",
        ),
        "retrievalSettingsSet" => req(
            act,
            body,
            "retrieval settings".into(),
            "Change how this computer's runtime sweeps documents for answers?".into(),
            vec![
                "Sets the default sweep mode, slice order and limits for every model; a request can still choose its own.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Save settings",
        ),
        "retrievalModelDefaultsSet" => req(
            act,
            body,
            "model retrieval defaults".into(),
            "Write a new model file with its own sweep defaults?".into(),
            vec![
                "Copies the model unchanged into a new file whose manifest carries these defaults; the original stays as it is.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Write model",
        ),
        "growthLimitsSet" => req(
            act,
            body,
            "growth limits".into(),
            "Change the most a model may grow to (parameters and disk space)?".into(),
            vec![
                "Applies to model growth, live growth and training jobs; growth past a cap is refused.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Apply limits",
        ),
        "compositeCreate" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("composite.nxm"))), 80),
            "Create a new .nxm v2.1 composite bundle in the models folder?".into(),
            vec![
                "Writes a page-aligned .nxm v2.1 composite container inside the runtime models folder.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Create bundle",
        ),
        // UIX-38: each says what stays on the disk and whether it can be undone (CWE-451).
        "compositeAdd" => req(
            act,
            body,
            format!("{} to {}", quote_value(b.get("add").and_then(|a| a.get("file_name")), 80), quote_value(b.get("container_name"), 80)),
            "Add this file to the combined model?".into(),
            vec![
                "The combined model is changed in place. Undo last change takes the part out again.".into(),
                "The file itself stays where it is.".into(),
            ],
            "Add part",
        ),
        "compositeRemove" => req(
            act,
            body,
            format!("{} in {}", quote_value(b.get("component_id"), 80), quote_value(b.get("container_name"), 80)),
            "Take this part out of the combined model?".into(),
            vec![
                "The combined model no longer uses the part. Undo last change brings it back until the space is freed.".into(),
                "A linked file is not deleted.".into(),
            ],
            "Take out",
        ),
        "compositeRelink" => req(
            act,
            body,
            format!("{} in {}", quote_value(b.get("new_rel_path"), 80), quote_value(b.get("container_name"), 80)),
            "Use this file for the part?".into(),
            vec![
                "The runtime reads the file first and refuses one with other content.".into(),
                "Only the place that the combined model looks in changes.".into(),
            ],
            "Use this file",
        ),
        "compositeUndo" => req(
            act,
            body,
            quote_value(b.get("container_name"), 80),
            "Undo the last change of the combined model?".into(),
            vec![
                "Its parts become what they were before the last change.".into(),
            ],
            "Undo",
        ),
        "compositeCompact" => req(
            act,
            body,
            quote_value(b.get("container_name"), 80),
            "Free the space of parts that were taken out?".into(),
            vec![
                "The file is written again without them. The last changes can then no longer be undone.".into(),
            ],
            "Free space",
        ),
        "productionRecordCreate" => req(
            act,
            body,
            quote_value(nullish_or(b.get("job_kind"), Some(&s("production"))), 80),
            "Record a model production provenance entry?".into(),
            vec![
                "Appends a signed-ready provenance & inherited-license entry to the runtime ledger.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Record provenance",
        ),
        "autoConfigureApply" => req(
            act,
            body,
            quote_value(nullish_or(b.get("quality_tier"), Some(&s("auto"))), 80),
            "Apply the auto-configured runtime preset?".into(),
            vec![
                "Updates active execution mode, quality tier, KV cache, threads, and RAM budget on the runtime.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Apply preset",
        ),
        "modelsConvert" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("model"))), 80),
            "Start a model conversion job?".into(),
            vec![
                if b.get("accept_low_fidelity") == Some(&Value::Bool(true)) {
                    "Converts a local model and keeps the result even when its quality is below the limit. The record of the conversion says so.".into()
                } else {
                    "Converts a local model inside the runtime models directory and writes the output bundle.".into()
                },
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Start conversion",
        ),
        "modelsFuse" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("fused-model"))), 80),
            "Start a model fuse job?".into(),
            vec![
                "Reads the chosen local model files, fuses them and writes a new model into the runtime models folder.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Start fuse",
        ),
        "loraTrain" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("lora"))), 80),
            "Start LoRA training?".into(),
            vec![
                "Trains a LoRA adapter on the chosen .nexus model from your JSONL data, inside the runtime. It can use the CPU and memory for a long time; you can cancel it.".into(),
                "The result is a signed .nxu update in the job folder; nothing changes in chat until you install it.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Start training",
        ),
        "growStart" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("grown-model"))), 80),
            "Start a model grow job?".into(),
            vec![
                "Reads the chosen local GGUF models and writes a bigger model (more layers, wider layers or experts) into the runtime models folder. It can use a lot of disk space and time; your growth limits apply and you can cancel it.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Start grow",
        ),
        "aggregateStart" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("combined-update"))), 80),
            "Combine model updates?".into(),
            vec![
                "Checks every chosen .nxu update against the model, combines the ones that pass with a robust method and signs the result with this computer's key. Nothing changes in chat until you install it.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Combine updates",
        ),
        "neuroSet" => req(
            act,
            body,
            quote_value(nullish_or(b.get("model"), Some(&s("model"))), 80),
            "Change this model's Neuro-Synaptic settings?".into(),
            vec![
                "Skipping part of the model's work makes answers faster but can make them slightly worse. The change lasts until the runtime restarts.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Apply settings",
        ),
        "diagnosticsDelete" => req(
            act,
            body,
            "all records".into(),
            "Delete the diagnostics log?".into(),
            vec![
                "Removes every record of run numbers kept on this computer (memory and file). This cannot be undone.".into(),
            ],
            "Delete log",
        ),
        // Desktop parity part 2 (owner 2026-12-01).
        "swarmSettingsSet" => {
            let on = b.get("enabled").and_then(Value::as_bool) == Some(true);
            req(
                act,
                body,
                "peer swarm".into(),
                if on { "Turn the peer swarm on?".into() } else { "Change the peer swarm settings?".into() },
                vec![
                    if on {
                        "This computer will find other NEXUS computers on your network and on the internet, share the model slices you allow and download ones you ask for. The kill switch turns it off at once.".into()
                    } else {
                        "Changes what this computer shares with other NEXUS computers.".into()
                    },
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                if on { "Turn on" } else { "Apply settings" },
            )
        }
        "swarmFetch" => req(
            act,
            body,
            quote_value(nullish_or(b.get("swarm"), Some(&s("swarm"))), 80),
            "Download this model from peers?".into(),
            vec![
                "Downloads the model's slices from other NEXUS computers into your models folder. Every slice is checked against the swarm's signed manifest; a peer that sends a wrong slice is banned.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Download",
        ),
        "sliceRunStart" => req(
            act,
            body,
            quote_value(nullish_or(b.get("model"), Some(&s("model"))), 80),
            "Load every slice of this model?".into(),
            vec![
                "Reads the whole model slice by slice under the RAM budget and measures it. It can use a lot of memory and disk reading for a long time; you can cancel it. Nothing is written.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Start slice run",
        ),
        "sliceFuseStart" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("fused-model"))), 80),
            "Fuse these two models slice by slice?".into(),
            vec![
                "Reads both GGUF models and writes a new merged model folder into the runtime models folder. It can use a lot of disk space and time; you can cancel it.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Start fuse",
        ),
        "gpuCheckStart" => req(
            act,
            body,
            "GPU test".into(),
            "Run the GPU test on this computer's graphics cards?".into(),
            vec![
                "Runs two tiny test calculations on every graphics card, one of which may be drawing your screen. Each one is kept far below the time Windows allows before it resets the display, only one runs at a time, and NEXUS stops waiting after 1.5 seconds.".into(),
                "Save your work in games or video tools first; on some drivers the screen can flicker briefly.".into(),
            ],
            "Run GPU test",
        ),
        "gpuBenchStart" => req(
            act,
            body,
            quote_value(nullish_or(b.get("model"), Some(&s("model"))), 80),
            "Run the GPU offload benchmark?".into(),
            vec![
                "Experimental: answers one prompt on the CPU, then again with one matrix on the chosen GPU, and compares the answers and speed. It loads the model twice.".into(),
                "The chosen GPU may be drawing your screen: each GPU job is size-capped and time-limited and only one runs at a time, but the screen can flicker briefly on some drivers.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Run benchmark",
        ),
        "nxuSignStart" => req(
            act,
            body,
            quote_value(nullish_or(b.get("output_name"), Some(&s("update"))), 80),
            "Sign this adapter as a model update?".into(),
            vec![
                "Signs the LoRA adapter with this computer's update key into a new .nxu file in the models folder's updates folder. Anyone who trusts this key will accept the update.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Sign update",
        ),
        "passiveSet" => {
            let on = b.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            req(
                act,
                body,
                quote_value(nullish_or(b.get("id"), Some(&s("model"))), 80),
                if on { "Turn on passive training for this model?".into() } else { "Turn off passive training for this model?".into() },
                vec![
                    "Passive training trains this model in the background while the computer is idle, within your daily time and growth limits; kept results become signed updates.".into(),
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                if on { "Turn on" } else { "Turn off" },
            )
        }
        // NT-09: network training and adapter generations.
        "networkTrainingSet" => {
            let on = b.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            let publish = on && b.get("publish").and_then(Value::as_bool).unwrap_or(false);
            req(
                act,
                body,
                quote_value(nullish_or(b.get("model"), Some(&s("model"))), 80),
                if !on {
                    "Turn off network training for this model?".into()
                } else if publish {
                    "Train this model over the network and share its updates?".into()
                } else {
                    "Train this model over the network?".into()
                },
                vec![
                    if on {
                        "This computer receives signed model updates from other NEXUS computers for this model, checks each one against your own copy of the model, and combines checked ones into rounds that stay off until you turn them on. The peer swarm must be on with update sharing for anything to arrive.".into()
                    } else {
                        "No more updates are received or shared for this model. Rounds already stored stay in its generations.".into()
                    },
                    if publish {
                        "It also shares merged rounds and this model's own enabled update with every peer in its swarm. Updates are weight changes, never your data, and need a differential-privacy claim unless you turned that rule off.".into()
                    } else {
                        "Nothing from this computer is shared for this model.".into()
                    },
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                if on { "Turn on" } else { "Turn off" },
            )
        }
        // DST-7: lessons between models of this computer.
        "lessonsSet" => {
            let now = b.get("run").and_then(Value::as_bool).unwrap_or(false);
            let level = b.get("level").and_then(Value::as_str);
            let (title, button, what) = match (now, level) {
                (true, _) => (
                    "Give one lesson now?",
                    "Start",
                    "One model of your lessons file teaches another one now, without waiting for the computer to be idle. This can take hours of processor time; it pauses while the runtime answers requests and stays within your daily minutes and growth limits.",
                ),
                (_, Some("local")) => (
                    "Turn on lessons between your models?",
                    "Turn on",
                    "While the computer is idle, the model with the clearly better signed benchmark score teaches the weaker one, one skill at a time. A lesson that does not help is thrown away. A kept one is stored as an adapter that stays off until you enable it.",
                ),
                (_, Some("suggest")) => (
                    "Only suggest lessons?",
                    "Only suggest",
                    "The runtime reads the signed benchmark scores and says which model could teach which. It trains nothing.",
                ),
                _ => (
                    "Turn off lessons between your models?",
                    "Turn off",
                    "A running lesson ends within one training step. Adapters already stored stay where they are.",
                ),
            };
            req(
                act,
                body,
                if now { "now".into() } else { quote_value(nullish_or(b.get("level"), Some(&s("off"))), 80) },
                title.into(),
                vec![
                    what.into(),
                    "Nothing leaves this computer. The choice, the lesson and its check are signed records in your lessons folder.".into(),
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                button,
            )
        }
        // LTS-8: LoRA jobs for other machines. SECURITY: every dialog says who can read the data (CWE-200, CWE-451).
        "loraOrderNew" => {
            let open = b.get("placement").and_then(Value::as_str) != Some("trusted");
            req(
                act,
                body,
                quote_value(nullish_or(b.get("name"), Some(&s("LoRA job"))), 80),
                if open { "Offer this training to the whole network?" } else { "Ask the machines you trust to train this?" }.into(),
                vec![
                    if open {
                        "Any machine may ask for this job, and the one that trains can read and keep your training file. Only go on when everybody may read it."
                    } else {
                        "The machine that trains can read your training file. Deleting it afterwards is a promise nobody can prove."
                    }
                    .into(),
                    "This signs the job with your key and says how large the file is and who may train. The file itself stays here until you pick an offer and confirm again.".into(),
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                "Sign the job",
            )
        }
        "loraOrderRelease" => req(
            act,
            body,
            quote_value(nullish_or(b.get("claim_cid"), None), 80),
            "Send your training file to this machine?".into(),
            vec![
                "The file is encrypted for this one machine on the way there. The machine itself can read it: training needs the plain text.".into(),
                "This cannot be taken back once the file is carried over. If another offer comes first by now, nothing is sent and you are asked again.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Send the file",
        ),
        "loraOrderCheck" => req(
            act,
            body,
            quote_value(nullish_or(b.get("job_cid"), None), 80),
            "Check the returned adapter?".into(),
            vec![
                "Measures the adapter on this computer with your own held-out rows. It can use the processor for a long time; you can cancel it.".into(),
                "The answer, accepted or rejected, is signed with your key and counts in that machine's record. An accepted adapter is stored switched off.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Start the check",
        ),
        "loraOrderForget" => req(
            act,
            body,
            quote_value(nullish_or(b.get("job_cid"), None), 80),
            "Remove this LoRA job from the list?".into(),
            vec![
                "Deletes the job's files in the exchange folder: the job, the encrypted data and what came back. A machine that already has your data keeps it.".into(),
                "Your own data files, an accepted adapter and the signed records stay.".into(),
            ],
            "Remove",
        ),
        "catdbConfigSet" => {
            let on = b.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            let auto = b.get("auto_bound").and_then(Value::as_bool).unwrap_or(false);
            req(
                act,
                body,
                if on { "on".into() } else { "off".into() },
                if on { "Turn on the category database?".into() } else { "Turn off the category database?".into() },
                vec![
                    "The category database keeps passages you teach (and pages you research) on this computer and gives chats the passages related to each prompt.".into(),
                    if on && auto {
                        "Chats with a bound model get its database's context automatically, without asking each time.".into()
                    } else {
                        "Chats only get its context when they name a database.".into()
                    },
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                if on { "Turn on" } else { "Turn off" },
            )
        }
        "embodbConfigSet" => {
            let on = b.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            let write = b.get("allow_write").and_then(Value::as_bool).unwrap_or(false);
            req(
                act,
                body,
                match (on, write) {
                    (false, _) => "off".into(),
                    (true, false) => "on (read only)".into(),
                    (true, true) => "on (agents may write)".into(),
                },
                match (on, write) {
                    (false, _) => "Turn off embodied memory?".into(),
                    (true, false) => "Turn on embodied memory (read only)?".into(),
                    (true, true) => "Turn on embodied memory and let agents write to it?".into(),
                },
                vec![
                    "Embodied memory keeps an agent's map of app screens, its task list, learned skills, how often it succeeds and which notes belong together, in files on this computer. Screen text and typed text are stored only as hashes.".into(),
                    "With writing allowed, an agent holding the runtime token can add to these records. It can never edit your project files through these routes.".into(),
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                if on { "Turn on" } else { "Turn off" },
            )
        }
        "handsPresenceAway" => req(
            act,
            body,
            "away".into(),
            "Let remote hands use this computer again?".into(),
            vec![
                "This removes the \"I'm here\" mark. A remote-hands provider you started on this computer with this presence file may then accept tasks from the requesters you allowed, inside the apps you offered.".into(),
                "Nothing starts by itself: without a running provider this changes nothing.".into(),
            ],
            "I'm away",
        ),
        "nxdbConfigSet" => {
            // A patch (runtime nxdb_routes::ConfigPatch): a key left out keeps its saved value.
            let on = b.get("enabled").and_then(Value::as_bool);
            let auto = b.get("auto_bound").and_then(Value::as_bool);
            let stores = b.get("stores").and_then(Value::as_array).map(Vec::len);
            let mut lines = vec![
                "NXDB stores are databases you built with the nxdb tool. A chat that names one (or, with automatic use, a chat with the model a store is registered for) gets the passages related to its message as numbered reference sources. The runtime only reads a store, in a helper that cannot change files or use the network.".to_string(),
            ];
            match auto {
                Some(true) => lines.push("Chats with a model a store is registered for get its context automatically, without asking each time.".into()),
                Some(false) => lines.push("Chats only get a store's context when they name the store.".into()),
                None => {}
            }
            if let Some(n) = stores {
                lines.push(if n == 1 {
                    "The store list becomes 1 store; its folder is only read, never changed.".into()
                } else {
                    format!("The store list becomes {n} stores; their folders are only read, never changed.")
                });
            }
            lines.push(format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)));
            req(
                act,
                body,
                match on {
                    Some(true) => "on".into(),
                    Some(false) => "off".into(),
                    None => "settings".into(),
                },
                match on {
                    Some(true) => "Turn on NXDB stores as chat context?".into(),
                    Some(false) => "Turn off NXDB stores as chat context?".into(),
                    None => "Change the NXDB store settings?".into(),
                },
                lines,
                match on {
                    Some(true) => "Turn on",
                    Some(false) => "Turn off",
                    None => "Save",
                },
            )
        }
        "sitesSettingsSet" => {
            // Absent `enabled` means "leave it as it is": a settings change, not a switch.
            let on = b.get("enabled").and_then(Value::as_bool);
            req(
                act,
                body,
                match on {
                    Some(true) => "on".into(),
                    Some(false) => "off".into(),
                    None => "settings".into(),
                },
                match on {
                    Some(true) => "Turn on site learning?".into(),
                    Some(false) => "Turn off site learning?".into(),
                    None => "Change site learning settings?".into(),
                },
                vec![
                    "Site learning reads the web sites you ask for, slowly in the background, and teaches their pages to a category database on this computer. It obeys robots.txt, never reads private network addresses, and re-reads a site at most once per refresh window.".into(),
                    "The private-address exceptions, proxy, extra certificates and trusted bundle publishers are not changed here; they stay as set in sitelearn.json.".into(),
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                match on {
                    Some(true) => "Turn on",
                    Some(false) => "Turn off",
                    None => "Save",
                },
            )
        }
        // UIX-15: deleting a finished picture, sound or text from the gallery.
        "trainingRowsRemove" => req(
            act,
            body,
            quote_value(b.get("lineage_or_peer"), 80),
            "Remove every training row from this source?".into(),
            vec!["The rows leave the training data on this computer for good. A model that was already trained on them does not change.".into()],
            "Remove",
        ),
        "runtimeConfigReset" => req(
            act,
            body,
            "runtime settings".into(),
            "Put the runtime's settings back to their defaults?".into(),
            vec![
                "Threads, drafting, answer length, temperature and the other values on Runtime > Overview are replaced and saved.".into(),
                "Models, safeguards and the settings of this app stay as they are.".into(),
            ],
            "Back to defaults",
        ),
        // UIX-23: three steps of sharing a skill, each with what it does and what it does not do (CWE-451).
        "meshSkillExport" => req(
            act,
            body,
            quote_value(b.get("name"), 80),
            "Make a skill file from this knowledge?".into(),
            vec![
                format!("Name: {}, version {}", quote_value(b.get("name"), 80), quote_value(b.get("version"), 40)),
                format!("From the shared knowledge: {}", quote_value(b.get("namespace"), 80)),
                "The runtime takes out secrets and personal data and signs the file with the key of this computer. Nothing is sent. You see every line before you approve it for sharing.".into(),
            ],
            "Make the file",
        ),
        "meshSkillApprove" => req(
            act,
            body,
            quote_value(b.get("digest"), 16),
            "Approve this skill for sharing?".into(),
            vec![
                format!("Digest of the list you read: {}", quote_value(b.get("digest"), 80)),
                "Signs with the key of this computer that exactly these lines may leave it. The file itself is not sent.".into(),
            ],
            "Approve and sign",
        ),
        "meshSkillImport" => req(
            act,
            body,
            "skill".to_string(),
            "Keep this skill from another computer?".into(),
            vec!["The runtime checks the signature and that the sender is on your list. The skill is set aside and not used until its tests have been measured on this computer.".into()],
            "Keep it",
        ),
        // UIX-14: who agreed to what is shown in full, because the record speaks for another person (CWE-451).
        "mediaConsentAdd" => req(
            act,
            body,
            quote_value(b.get("subject"), 80),
            "Record this consent?".into(),
            vec![
                format!("Person: {}", quote_value(b.get("subject"), FULL)),
                format!("Agreed to: {}", quote_value(b.get("purpose"), FULL)),
                format!("Date: {}", quote_value(b.get("granted_date"), 40)),
                "Only record a consent that the person gave you in writing. It lets NEXUS change a picture that shows them.".into(),
            ],
            "Record",
        ),
        "mediaConsentRevoke" => req(
            act,
            body,
            quote_value(b.get("id"), 80),
            "Take this consent back?".into(),
            vec!["Everything made with it on this computer is locked away and can no longer be opened in the gallery. Copies you saved elsewhere stay.".into()],
            "Take back",
        ),
        "galleryRemove" => req(
            act,
            body,
            quote_value(b.get("id"), 80),
            "Delete this from the gallery?".into(),
            vec!["The file and its record are removed from this computer for good. Copies you saved elsewhere stay.".into()],
            "Delete",
        ),
        "generationsSet" => {
            let action = b.get("action").and_then(Value::as_str).unwrap_or("");
            let (title, detail, allow): (&str, &str, &str) = match action {
                "enable" => (
                    "Use this generation for every answer of the model?",
                    "The runtime checks the update's signature and that it was made for your copy of the model, then applies it at every load until you turn it off. The model file itself is never changed.",
                    "Enable",
                ),
                "delete" => (
                    "Delete this generation?",
                    "The stored update file is removed from this computer. If it is the enabled one, the model answers without it from the next load.",
                    "Delete",
                ),
                _ => (
                    "Stop using this model's enabled generation?",
                    "The model answers without the stored update from now on. The update stays stored and can be turned on again.",
                    "Disable",
                ),
            };
            req(
                act,
                body,
                quote_value(nullish_or(b.get("model"), Some(&s("model"))), 80),
                title.into(),
                vec![detail.into(), format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL))],
                allow,
            )
        }
        "adapterSet" => {
            let removing = b.get("job_id").is_none_or(Value::is_null) && b.get("path").is_none_or(Value::is_null);
            req(
                act,
                body,
                quote_value(nullish_or(b.get("model"), Some(&s("model"))), 80),
                if removing { "Remove this model's chat adapter?".into() } else { "Install a chat adapter on this model?".into() },
                vec![
                    "Every chat with this model answers through the adapter until it is removed or the runtime restarts. The runtime verifies the update's signature and base first.".into(),
                    format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
                ],
                if removing { "Remove adapter" } else { "Install adapter" },
            )
        }
        "adapterLibraryAdd" => req(
            act,
            body,
            quote_value(nullish_or(b.get("model"), Some(&s("model"))), 80),
            "Add this add-on, so chats with the model can choose it?".into(),
            vec![
                "Nothing changes until you choose it in a chat. The runtime verifies the signature and the model it was made for first, and loads the model.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Add",
        ),
        "quorumsSave" => req(
            act,
            body,
            quote_value(nullish_or(b.get("id"), Some(&s("quorum"))), 80),
            "Save a custom community quorum definition?".into(),
            vec![
                "Adds or updates a custom quorum policy in the runtime registry.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Save quorum",
        ),
        "quorumsDelete" => {
            let id = call.path.rsplit('/').next().unwrap_or("").to_string();
            req(
                act,
                body,
                quote(&id, 80),
                format!("Delete the custom quorum {}?", quote(&id, FULL)),
                vec!["Removes this custom quorum from the runtime registry.".into()],
                "Delete quorum",
            )
        }
        "stateFork" => req(
            act,
            body,
            quote_value(nullish_or(b.get("branch_name"), Some(&s("branch"))), 80),
            "Fork a Cognitive Git state branch?".into(),
            vec![
                "Creates a new named cognitive state commit on the runtime branch log.".into(),
                format!("Request: {}", brief(Some(&Value::Object(b.clone())), FULL)),
            ],
            "Fork branch",
        ),
        "shareHubSettings" => {
            // SECURITY: the access key is never shown; the dialog says only whether one is saved (CWE-532). The
            // address decides who receives it, so it is shown in full (CWE-451).
            let url = param_text(b.get("url"));
            let key = match b.get("access_key") {
                Some(Value::String(k)) if !k.is_empty() => "A new access key is saved on this computer, readable only by you, and sent only to this hub.",
                Some(_) => "The saved access key is removed.",
                None => "The access key is not changed (a new address starts without one).",
            };
            if url.is_empty() {
                req(
                    act,
                    body,
                    "hub".into(),
                    "Remove the community hub?".into(),
                    vec!["NEXUS forgets the hub's address, its access key and its revocation list. Listings you already have stay.".into()],
                    "Remove hub",
                )
            } else {
                let mut detail = vec![format!("Hub: {}", quote_value(Some(&s(&url)), FULL)), key.to_string()];
                let master = param_text(b.get("revocations_url"));
                if !master.is_empty() {
                    detail.push(format!("Revocation list from: {}", quote_value(Some(&s(&master)), FULL)));
                    detail.push(format!("Checked with the key: {}", quote_value(b.get("revocations_key"), FULL)));
                }
                if b.get("mature") == Some(&Value::Bool(true)) {
                    detail.push("Listings marked mature (18+) are read too.".into());
                }
                req(act, body, quote_value(Some(&s(&url)), 80), "Use this community hub?".into(), detail, "Use hub")
            }
        }
        "shareHubSync" => req(
            act,
            body,
            "hub".into(),
            "Get new listings from your community hub?".into(),
            vec!["NEXUS asks the hub for signed listings and checks every signature. The hub sees your address and your access key. No package is downloaded.".into()],
            "Get listings",
        ),
        _ => req(
            act,
            body,
            action.to_string(),
            format!("Allow the runtime action {action}?"),
            vec![format!(
                "Request: {} {}",
                call.method,
                quote(&call.path, FULL)
            )],
            "Allow once",
        ),
    }
}

/// The command line a service will run with, for the settings approval (never includes environment values).
pub fn command_line(config: &DesktopConfig, kind: ServiceKind) -> String {
    let s = config.services.get(kind);
    std::iter::once(s.binary.as_str())
        .chain(s.args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
}

fn changes_body(changes: &[ConfigChange], next: &DesktopConfig) -> Value {
    json!({ "changes": changes.iter().map(|c| c.path.clone()).collect::<Vec<_>>(), "next": next.to_value() })
}

/// The confirmation for saving settings with sensitive changes (plan §4.6).
pub fn describe_config_save(
    prev: &DesktopConfig,
    next: &DesktopConfig,
    changes: &[ConfigChange],
    action: &str,
) -> ApprovalRequest {
    let sensitive: Vec<&ConfigChange> = changes.iter().filter(|c| c.sensitive).collect();
    let mut lines: Vec<String> = sensitive.iter().map(|c| c.label.clone()).collect();
    for kind in ServiceKind::ALL {
        let (before, after) = (command_line(prev, kind), command_line(next, kind));
        if before != after {
            let name = match kind {
                ServiceKind::Gateway => "MCP Gateway",
                ServiceKind::Proxy => "Proxy",
                ServiceKind::Runtime => "Runtime",
            };
            lines.push(format!("{name} now runs: {after}"));
            lines.push(format!("  (before: {before})"));
        }
    }
    if next.engine_state_path.is_some() && prev.engine_state_path != next.engine_state_path {
        lines.push(
            "The proxy will read and write its memories, tool cards and artifacts in that file."
                .into(),
        );
    }
    let others = changes.len() - sensitive.len();
    if others > 0 {
        lines.push(format!(
            "{others} other {} (appearance, chat and similar).",
            if others == 1 { "change" } else { "changes" }
        ));
    }
    lines.push("Programs, arguments and MCP servers run as you, with your files.".into());
    let importing = action == "config.importJson";
    ApprovalRequest {
        action: action.to_string(),
        target: if importing {
            "settings file"
        } else {
            "settings"
        }
        .into(),
        title: if importing {
            "Import settings that change what NEXUS Desktop runs?"
        } else {
            "Save settings that change what NEXUS Desktop runs?"
        }
        .into(),
        detail: lines,
        body: changes_body(changes, next),
        allow_label: Some(if importing { "Import" } else { "Save" }.into()),
    }
}

/// The confirmation for an import without sensitive changes (an import is always confirmed, plan §4.6).
pub fn describe_import(changes: &[ConfigChange], next: &DesktopConfig) -> ApprovalRequest {
    let lines: Vec<String> = changes.iter().map(|c| c.label.clone()).collect();
    ApprovalRequest {
        action: "config.importJson".into(),
        target: "settings file".into(),
        title: "Import these settings?".into(),
        detail: if lines.is_empty() {
            vec!["The file matches your current settings.".into()]
        } else {
            lines
        },
        body: changes_body(changes, next),
        allow_label: Some("Import".into()),
    }
}

/// The confirmation for resetting every setting.
pub fn describe_reset() -> ApprovalRequest {
    ApprovalRequest {
        action: "config.reset".into(),
        target: "settings".into(),
        title: "Reset every setting to its default?".into(),
        detail: vec![
            "Services, model folders, MCP servers, tool policies and saved tuning go back to their defaults.".into(),
            "Keys in the keychain and your conversations are kept.".into(),
            "The current settings stay in the settings history.".into(),
        ],
        body: json!({ "reset": true }),
        allow_label: Some("Reset".into()),
    }
}

/// The confirmation for removing a key from the keychain.
pub fn describe_secret_remove(name: &str) -> ApprovalRequest {
    ApprovalRequest {
        action: "secrets.remove".into(),
        target: name.to_string(),
        title: format!("Remove the key {} from the keychain?", quote(name, FULL)),
        detail: vec![format!(
            "MCP servers that use ${{secret:{}}} will not start until you add it again.",
            quote(name, FULL)
        )],
        body: json!({ "name": name }),
        allow_label: Some("Remove".into()),
    }
}

/// The confirmation for downloading a model with Ollama. The size is shown when the app knows it (the model the
/// wizard suggests, plan section 5.5).
/// `offline` is true when Offline Mode is on (or the runtime that holds it is not running, so it is on by default):
/// the question then says so and asks for a one-time exception, with Cancel as the default like every question.
pub fn describe_pull(model: &str, offline: bool) -> ApprovalRequest {
    let size = match download_bytes(model) {
        Some(bytes) => format!("About {} to download.", approx_size(bytes as f64)),
        None => "Large models can be many gigabytes.".into(),
    };
    let mut detail = vec![
        "Ollama downloads the model from its registry into its own models folder.".into(),
        size,
    ];
    if offline {
        // SECURITY: the exception is the person's, made in this native question the window cannot answer (CWE-451).
        detail.insert(0, "Offline Mode is on. Allowing this download is a one-time exception; Offline Mode stays on.".into());
    }
    ApprovalRequest {
        action: "models.pull".into(),
        target: model.to_string(),
        title: if offline {
            format!("Offline Mode is on. Download {} anyway, once?", quote(model, FULL))
        } else {
            format!("Download {} with Ollama?", quote(model, FULL))
        },
        detail,
        body: if offline { json!({ "model": model, "offlineException": true }) } else { json!({ "model": model }) },
        allow_label: Some("Download".into()),
    }
}

/// The confirmation before the first-run wizard runs a program it found (plan section 5.5). `path` was already
/// checked by crate::setup::check_program_path: named exactly like the program, at most
/// [`MAX_PROGRAM_PATH_CHARS`] characters, and a regular file.
/// SECURITY: names the exact path and the one argument, so the person decides about what really runs (CWE-829).
/// Longer paths are refused before this point, so [`quote`] never cuts the path here and the "Program: " line
/// stays under the dialog's 300-character line limit (CWE-451).
pub fn describe_check_program(service: SetupService, path: &str) -> ApprovalRequest {
    ApprovalRequest {
        action: "setup.checkProgram".into(),
        target: path.to_string(),
        title: format!("Run {} once to check its version?", service.program_name()),
        detail: vec![
            format!("Program: {}", quote(path, MAX_PROGRAM_PATH_CHARS)),
            "It runs with only --version, without a shell, and is stopped after 3 seconds.".into(),
            "Allow this only if you know where this program came from.".into(),
        ],
        body: json!({ "service": service.as_str(), "path": path }),
        allow_label: Some("Run --version".into()),
    }
}

/// The confirmation for attaching a folder to the chat Workspace (desktop plan P22/P51).
/// @param path the canonical folder (checked by crate::workspace::check_root).
/// Security: the folder is shown whole, spoofing characters removed (CWE-451), and the body names it, so the
/// recorded decision is bound to this exact folder (CWE-347).
pub fn describe_workspace_attach(path: &str) -> ApprovalRequest {
    ApprovalRequest {
        action: "workspace.attach".into(),
        target: path.to_string(),
        title: "Let the chat read files in this folder?".into(),
        detail: vec![
            format!("Folder: {}", quote(path, FULL)),
            "The Chat page may list, read and search text files inside it (1 MiB each) until you remove it or close the app.".into(),
            "Files that usually hold keys (.env, .git, .ssh, *.pem, *.key and similar) are never opened.".into(),
            "Saving a change to a file asks you again, each time, with the change shown.".into(),
        ],
        body: json!({ "path": path }),
        allow_label: Some("Attach".into()),
    }
}

/// The confirmation for saving an edit in an attached folder.
/// @param folder the workspace folder. @param rel the file inside it. @param new_sha256 SHA-256 of the new text.
/// @param current_sha256 the file's SHA-256 now (None for a new file). @param added / removed line counts.
/// @param preview the first changed lines.
/// Security: the body binds the decision to the exact file and the exact new text by its digest (CWE-347); the
/// changed lines are quoted (CWE-451).
#[allow(clippy::too_many_arguments)]
pub fn describe_workspace_save(
    folder: &str,
    rel: &str,
    new_sha256: &str,
    current_sha256: Option<&str>,
    added: usize,
    removed: usize,
    preview: &[String],
) -> ApprovalRequest {
    let mut detail = vec![
        format!("File: {}", quote(rel, FULL)),
        format!("Folder: {}", quote(folder, FULL)),
        if current_sha256.is_some() {
            format!("Change: {added} lines added, {removed} lines removed")
        } else {
            format!("New file with {added} lines")
        },
    ];
    detail.extend(preview.iter().map(|l| quote(l, 130)));
    if added + removed > preview.len() {
        detail.push("The whole change is shown on the Chat page.".into());
    }
    ApprovalRequest {
        action: "workspace.apply".into(),
        target: format!("{folder}/{rel}"),
        title: if current_sha256.is_some() {
            format!("Save changes to {}?", quote(rel, 120))
        } else {
            format!("Create {}?", quote(rel, 120))
        },
        detail,
        body: json!({ "folder": folder, "path": rel, "sha256": new_sha256, "previous_sha256": current_sha256 }),
        allow_label: Some("Save".into()),
    }
}

/// The confirmation for saving a connection whose address or key is new (desktop phase 8, P26).
/// Security: names the host and the key the app will send there, so a key never follows a new address silently
/// (CWE-522, CWE-862); the body binds the decision to the exact connection (CWE-347).
pub fn describe_connection_save(
    c: &crate::connections::Connection,
    is_new: bool,
) -> ApprovalRequest {
    let key = match &c.secret {
        Some(k) => format!(
            "Key sent with each test or request: {} (from Settings › Keys)",
            quote(k, 80)
        ),
        None => "No key is sent.".into(),
    };
    ApprovalRequest {
        action: "connections.save".into(),
        target: c.host(),
        title: if is_new {
            format!("Add the connection {}?", quote(&c.name, 80))
        } else {
            format!("Change the address or key of {}?", quote(&c.name, 80))
        },
        detail: vec![
            format!("Address: {}", quote(&c.base_url, FULL)),
            format!(
                "Kind: {}",
                if c.kind == crate::connections::Kind::P2pAi {
                    "P2P-AI gateway"
                } else {
                    "OpenAI-compatible provider"
                }
            ),
            key,
            "Nothing is sent until Connections are switched on and you test or use this one."
                .into(),
        ],
        body: c.to_value(),
        allow_label: Some("Save".into()),
    }
}

/// The confirmation for switching Connections on.
pub fn describe_connections_enable(hosts: &[String]) -> ApprovalRequest {
    let mut detail = vec!["The app may then contact the services listed under Connections when you test or use them, sending each one only its own key.".to_string()];
    if hosts.is_empty() {
        detail.push("No connection is saved yet.".into());
    } else {
        detail.push(format!("Saved hosts: {}", quote(&hosts.join(", "), FULL)));
    }
    ApprovalRequest {
        action: "connections.setEnabled".into(),
        target: "connections".into(),
        title: "Let the app contact the services in Connections?".into(),
        detail,
        body: json!({ "enabled": true, "hosts": hosts }),
        allow_label: Some("Switch on".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_config;
    use crate::endpoints::{resolve_endpoint, Table};

    /// CSH-10: the hub's access key is a secret; the dialog names the address and never shows the key (CWE-532).
    /// The question before a workflow job is stored names every task, and says what NEXUS does not enforce.
    #[test]
    fn workflow_job_question_shows_every_task_and_promises_nothing() {
        let body = json!({
            "job_id": "job_1", "tenant_id": "t", "owner_id": "me", "project_id": "p", "policy_snapshot_id": "pol",
            "requested_egress": "internet", "budget": {"max_wall_time_ms": 5}, "metadata": {"model": "m"},
            "tasks": [
                {"task_id": "a", "kind": "repository.inspect", "side_effect_class": "read_only", "required_capabilities": ["filesystem.read"], "depends_on": []},
                {"task_id": "b", "kind": "shell.run", "description": "delete\neverything", "side_effect_class": "destructive", "required_capabilities": [], "depends_on": ["a"]},
                {"task_id": "c", "kind": "x"}
            ]
        });
        let call = resolve_endpoint(Table::Proxy, Some(&json!("workflowV1Submit")), Some(&body)).unwrap();
        let text = describe_proxy("workflowV1Submit", &call, &default_config()).detail.join("\n");
        for part in [
            "Task a: repository.inspect, declared as read_only. Capabilities it asks for: filesystem.read.",
            "Task b: shell.run, declared as destructive. Capabilities it asks for: none. After: a. Its text: delete everything",
            "Task c: x, declared as not given.",
            "Network access it asks for: internet.",
            "NEXUS does not hold that program to",
        ] {
            assert!(text.contains(part), "{part:?} missing in {text}");
        }
        assert!(!text.contains("gated"), "{text}");
    }

    /// The other three questions name the job, the task and the exact thing that is allowed.
    #[test]
    fn workflow_cancel_approve_and_verdict_questions_say_what_happens() {
        let ask = |action: &str, body: Value| {
            let call = resolve_endpoint(Table::Proxy, Some(&json!(action)), Some(&body)).unwrap();
            let r = describe_proxy(action, &call, &default_config());
            format!("{}\n{}", r.title, r.detail.join("\n"))
        };
        let digest = "ab".repeat(32);
        let approve = ask("workflowV1Approve", json!({"job_id": "job_1", "tenant_id": "t", "approval_id": "appr:1",
            "operation": "repository.write", "args_digest_hex": digest, "target": "b", "ttl_ms": 600000, "event_id": "e"}));
        for part in ["Approve the task b of the job job_1?", "repository.write", digest.as_str(), "valid for 600 seconds"] {
            assert!(approve.contains(part), "{part:?} missing in {approve}");
        }
        let whole = ask("workflowV1Verify", json!({"job_id": "job_1", "outcome": "passed", "summary": "ok", "evidence_sha256": digest}));
        assert!(whole.contains("Record the verdict \"passed\" on the whole job job_1?"), "{whole}");
        assert!(whole.contains(&digest), "{whole}");
        let one = ask("workflowV1Verify", json!({"job_id": "job_1", "task_id": "b", "outcome": "failed", "summary": "no"}));
        assert!(one.contains("on the task b of the job job_1?"), "{one}");
        let cancel = ask("workflowV1Cancel", json!({"job_id": "job_1", "event_id": "e"}));
        assert!(cancel.contains("Cancel the workflow job job_1?") && cancel.contains("is not stopped by this"), "{cancel}");
    }

    #[test]
    fn hub_settings_dialog_never_shows_the_access_key() {
        let ask = |body: Value| {
            let call = resolve_endpoint(Table::Runtime, Some(&json!("shareHubSettings")), Some(&body)).unwrap();
            describe_runtime("shareHubSettings", &call)
        };
        let r = ask(json!({"url": "https://hub.example.org", "access_key": "sk-very-secret-123", "revocations_url": "https://m.example.org", "revocations_key": "ab".repeat(32)}));
        let shown = format!("{} {} {}", r.title, r.target, r.detail.join(" "));
        assert!(!shown.contains("sk-very-secret-123"), "{shown}");
        assert!(shown.contains("https://hub.example.org") && shown.contains("https://m.example.org"));
        assert!(shown.contains(&"ab".repeat(32)) && shown.contains("A new access key is saved"));
        assert!(ask(json!({"url": "https://hub.example.org"})).detail.join(" ").contains("not changed"));
        assert_eq!(ask(json!({"url": " "})).title, "Remove the community hub?");
        // The other hub actions say what leaves this computer.
        let call = resolve_endpoint(Table::Runtime, Some(&json!("shareHubPublish")), Some(&json!({"package": "demo-1.0.0", "files": true}))).unwrap();
        assert!(describe_runtime("shareHubPublish", &call).detail[0].contains("package files are sent"));
    }

    /// Fault found 2026-12-22: the 9router save question listed the first 40 providers, although the router takes 128
    /// and the last line said that prompts may go to "any provider above".
    #[test]
    fn router9_save_question_names_every_provider_and_key() {
        use crate::approvals::{layout_dialog_detail, DialogLayout};
        let ask = |providers: Vec<Value>| {
            let body = json!({ "providers": providers, "combos": [], "aliases": {} });
            let call = resolve_endpoint(Table::Proxy, Some(&json!("r9ConfigSet")), Some(&body)).unwrap();
            describe_proxy("r9ConfigSet", &call, &default_config()).detail
        };
        let many = |n: usize| -> Vec<Value> {
            (0..n)
                .map(|i| json!({ "id": format!("p{i}"), "format": "openai", "base_url": format!("https://api{i}.provider.example/openai/v1"), "key_env": format!("P{i}_API_KEY") }))
                .collect()
        };
        for n in [1, 40, 41, 128] {
            let detail = ask(many(n));
            let all = detail.join("\n");
            for i in 0..n {
                assert!(all.contains(&format!("p{i}: https://api{i}.provider.example/openai/v1 (gets the key in P{i}_API_KEY)")), "provider {i} of {n} is missing");
            }
            // The largest list the router takes still fits one confirmation.
            assert!(matches!(layout_dialog_detail(&detail), DialogLayout::Pages(_)), "{n}: {} lines", detail.len());
        }
        // "Local" is decided by the host, not by how the address starts; an address that looks local is remote.
        let d = ask(vec![
            json!({ "id": "a", "base_url": "http://127.0.0.1:11434" }),
            json!({ "id": "b", "base_url": "http://[::1]:1/v1", "enabled": false }),
            json!({ "id": "c", "base_url": "http://localhost.evil.example/v1" }),
            json!({ "id": "d", "base_url": "http://127.0.0.1.evil.example/v1" }),
            json!({ "id": "e", "base_url": format!("https://long.example/{}/end", "x".repeat(400)) }),
        ]);
        assert!(d.contains(&"Local provider a: http://127.0.0.1:11434".to_string()), "{d:?}");
        assert!(d.contains(&"Local provider b: http://[::1]:1/v1 (off)".to_string()), "{d:?}");
        assert!(d.contains(&"Remote provider c: http://localhost.evil.example/v1".to_string()), "{d:?}");
        assert!(d.contains(&"Remote provider d: http://127.0.0.1.evil.example/v1".to_string()), "{d:?}");
        assert!(d.iter().any(|l| l.ends_with("/end")), "a long address is shown whole");
    }

    /// DST-7: the dialog says what each choice does, and only the level or "now" is in the request (CWE-915).
    #[test]
    fn lessons_dialog_says_what_starts_and_that_nothing_leaves() {
        let ask = |body: Value| {
            let call = resolve_endpoint(Table::Runtime, Some(&json!("lessonsSet")), Some(&body)).unwrap();
            describe_runtime("lessonsSet", &call)
        };
        let r = ask(json!({"level": "local", "ledger": "/etc", "max_minutes_per_day": 1440}));
        assert_eq!((r.title.as_str(), r.allow_label.as_deref()), ("Turn on lessons between your models?", Some("Turn on")));
        assert_eq!(r.body["body"], json!({"level": "local"}));
        assert!(r.detail[1].starts_with("Nothing leaves this computer") && !r.detail.concat().contains("/etc"));
        assert_eq!(ask(json!({"level": "suggest"})).title, "Only suggest lessons?");
        assert_eq!(ask(json!({"run": true})).title, "Give one lesson now?");
        // Anything else reads as "off", never as a start; the runtime refuses an unknown level.
        for odd in [json!({}), json!({"level": "off"}), json!({"level": "network"}), json!({"run": "yes"})] {
            assert_eq!(ask(odd).title, "Turn off lessons between your models?");
        }
    }

    /// LTS-8: every dialog says who can read the data; `op` is never the body's (CWE-451, CWE-915).
    #[test]
    fn lora_order_dialogs_say_who_can_read_the_data() {
        let ask = |action: &str, body: Value| {
            let call = resolve_endpoint(Table::Runtime, Some(&json!(action)), Some(&body)).unwrap();
            describe_runtime(action, &call)
        };
        let r = ask("loraOrderNew", json!({"name": "a", "placement": "open", "op": "forget", "seed": 1}));
        assert_eq!(r.body["body"], json!({"op": "order", "name": "a", "placement": "open"}));
        assert!(r.title.contains("whole network") && r.detail[0].contains("everybody may read it"));
        // Anything but "trusted" gets the stricter warning.
        assert_eq!(ask("loraOrderNew", json!({})).title, r.title);
        let r = ask("loraOrderNew", json!({"placement": "trusted"}));
        assert!(r.title.contains("you trust") && r.detail[0].contains("can read your training file"));
        let r = ask("loraOrderRelease", json!({"job_cid": "j", "claim_cid": "bafkclaim", "confirmed": true, "data": "/etc"}));
        assert!(r.target.contains("bafkclaim") && r.detail[0].contains("can read it"));
        assert_eq!(r.body["body"], json!({"op": "release", "job_cid": "j", "claim_cid": "bafkclaim", "confirmed": true}));
        assert!(ask("loraOrderCheck", json!({"job_cid": "j"})).detail[1].contains("signed with your key"));
        assert!(ask("loraOrderForget", json!({"job_cid": "j"})).detail[0].contains("already has your data"));
    }

    #[test]
    fn packed_lists_keep_every_entry() {
        let items: Vec<String> = (0..50).map(|i| format!("entry number {i}")).chain(["z".repeat(700)]).collect();
        let lines = pack_list("- names: ", &items, ", ");
        assert!(lines.len() > 1 && lines.iter().all(|l| l.starts_with("- names: ")));
        assert!(lines[..lines.len() - 1].iter().all(|l| l.len() <= crate::approvals::DIALOG_LINE_CHARS));
        let back: Vec<String> = lines.iter().flat_map(|l| l["- names: ".len()..].split(", ").map(String::from)).collect();
        assert_eq!(back, items);
        assert!(pack_list("x: ", &[], ", ").is_empty());
    }

    #[test]
    fn quotes_strip_spoofing_characters() {
        assert_eq!(
            quote("abc\u{202e}dcba\u{2066}x\u{2069}\u{2028}y", 120),
            "abc dcba x y"
        );
        assert_eq!(quote_value(Some(&json!({"a": 1})), 120), "{\"a\":1}");
        assert_eq!(quote(&"x".repeat(10), 5), "xxxx…");
    }

    /// PRC-62 (PC 2026-12-22): the diagnostics log switch is described as a log, every other id as a safeguard.
    #[test]
    fn diagnostics_log_switch_is_not_described_as_an_answer_check() {
        let ask = |id: &str, enabled: bool| {
            let call = resolve_endpoint(Table::Runtime, Some(&json!("safeguardsToggle")), Some(&json!({"id": id, "enabled": enabled}))).unwrap();
            describe_runtime("safeguardsToggle", &call)
        };
        let on = ask("diagnostics_local_log", true);
        assert_eq!(on.title, "Turn on the local diagnostics log?");
        assert!(on.detail[0].contains("Prompts and answers are not recorded") && !on.detail[0].contains("check"));
        let off = ask("diagnostics_local_log", false);
        assert_eq!(off.title, "Turn off the local diagnostics log?");
        assert!(off.detail[0].contains("stops recording"));
        // Any other id, including a look-alike, is a safeguard, and an unknown one promises nothing.
        for id in ["prompt_injection_screen", "diagnostics_local_log2", "Diagnostics_Local_Log"] {
            let r = ask(id, true);
            assert!(r.title.starts_with("Turn on the safeguard "), "{id}");
            assert!(r.detail[0].contains("does not know what this switch does"), "{id}: {}", r.detail[0]);
        }
    }

    /// The dialog says what a safeguard switch really does: a stored rule blocks nothing, strict offline locks Offline
    /// Mode, a drive safeguard is about drives.
    #[test]
    fn safeguard_dialogs_say_what_the_switch_does() {
        let ask = |id: &str, enabled: bool| {
            let call = resolve_endpoint(Table::Runtime, Some(&json!("safeguardsToggle")), Some(&json!({"id": id, "enabled": enabled}))).unwrap();
            describe_runtime("safeguardsToggle", &call).detail[0].clone()
        };
        for id in RECORDED_ONLY_SWITCHES {
            for on in [true, false] {
                assert!(ask(id, on).contains("blocks nothing by itself"), "{id}");
            }
        }
        assert!(ask("offline_airgap_lockdown", true).contains("cannot be switched off while this is on"));
        assert!(ask("offline_airgap_lockdown", false).contains("Offline Mode stays on for now"));
        assert!(ask("storage_write_free_floor", false).contains("drive safeguard"));
        assert!(ask("resource_guard", true).contains("RAM or CPU"));
        let profile = |id: &str| {
            let call = resolve_endpoint(Table::Runtime, Some(&json!("safeguardsProfile")), Some(&json!({"profile_id": id}))).unwrap();
            describe_runtime("safeguardsProfile", &call).detail
        };
        assert!(profile("strict_airgap")[1].contains("Offline Mode"));
        assert_eq!(profile("standard_safe").len(), 1);
    }

    /// The media rule switch names the rule; switching the broad screen off says the locked core stays on.
    #[test]
    fn media_rule_switch_names_the_rule_and_the_core() {
        let call = resolve_endpoint(
            Table::Runtime,
            Some(&json!("mediaSafeguardsToggle")),
            Some(&json!({"rule_id": "ms-child-safety-broad-screen", "enabled": false, "extra": 1})),
        )
        .unwrap();
        let r = describe_runtime("mediaSafeguardsToggle", &call);
        assert_eq!(r.title, "Turn off the media safety rule ms-child-safety-broad-screen?");
        assert!(r.detail[1].contains("the locked core still refuses"));
        assert_eq!(r.allow_label.as_deref(), Some("Turn off"));
        assert_eq!(r.body["body"], json!({"rule_id": "ms-child-safety-broad-screen", "enabled": false}));
        let on = resolve_endpoint(
            Table::Runtime,
            Some(&json!("mediaSafeguardsToggle")),
            Some(&json!({"rule_id": "ms-synthetic-provenance-mark", "enabled": true})),
        )
        .unwrap();
        let r = describe_runtime("mediaSafeguardsToggle", &on);
        assert_eq!(r.title, "Turn on the media safety rule ms-synthetic-provenance-mark?");
        assert_eq!(r.detail, vec!["The runtime makes this media check again.".to_string()]);
    }

    #[test]
    fn unknown_tool_is_destructive() {
        let call = resolve_endpoint(
            Table::Proxy,
            Some(&json!("toolsExecute")),
            Some(&json!({"tool_name": "fs:rm", "args": {"p": "/"}})),
        )
        .unwrap();
        let r = describe_proxy("toolsExecute", &call, &default_config());
        assert_eq!(r.title, "Run the tool fs:rm?");
        assert_eq!(
            r.detail[0],
            "Risk: can delete or overwrite data (no policy set, so it is treated as destructive)"
        );
        assert_eq!(r.detail[1], "Arguments: {\"p\":\"/\"}");
    }

    #[test]
    fn session_folder_names_the_exact_folder() {
        let call = resolve_endpoint(
            Table::Proxy,
            Some(&json!("sessionRootSet")),
            Some(&json!({"session_id": "chat-1", "root": "/home/x/pro\u{202e}ject", "extra": 1})),
        )
        .unwrap();
        let r = describe_proxy("sessionRootSet", &call, &default_config());
        assert_eq!(
            r.title,
            "Let this chat session's built-in file tools read a folder?"
        );
        assert_eq!(
            r.detail[0], "Folder: /home/x/pro ject",
            "spoofing characters removed"
        );
        assert_eq!(
            r.body["body"],
            json!({"session_id": "chat-1", "root": "/home/x/pro\u{202e}ject"}),
            "extra keys dropped"
        );
        let call = resolve_endpoint(
            Table::Proxy,
            Some(&json!("sessionRootSet")),
            Some(&json!({"session_id": "chat-1"})),
        )
        .unwrap();
        assert_eq!(
            describe_proxy("sessionRootSet", &call, &default_config()).title,
            "Remove this chat session's folder?"
        );
    }
}
