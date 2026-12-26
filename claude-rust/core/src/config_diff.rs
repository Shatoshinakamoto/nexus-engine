//! File: claude-rust/core/src/config_diff.rs
//!
//! Purpose: lists what changes between two settings documents in plain English and marks the changes that need
//! the person's native confirmation before they are saved (plan §4.6 "sensitive config"). Port of claude-ui
//! `src/shared/config-diff.ts`; the wording and order are the same, checked by `tests/parity.rs`.
//! Inputs: two configs that already passed `validate_config`.
//! Outputs: a list of `{path, label, sensitive}`, sensitive changes first (stable order otherwise).
//! Security:
//!  - A change is sensitive when it alters what program runs or with which arguments or environment: a
//!    service's binary or args, and any added or edited MCP server. Those changes can run arbitrary code as the
//!    person, so a compromised window must not make them silently (CWE-78, CWE-829, NIST CM-5, AC-3).
//!  - Allowing a new tool and lowering an allowed tool's risk level are sensitive (CWE-269), and so are new
//!    engine system instructions and switching off one of the proxy's guards (CWE-15), because saved tuning is
//!    re-applied at every proxy start.
//!  - Choosing an engine state file other than the app's own is sensitive: the proxy keeps its memories and tool
//!    cards there (CWE-73).
//!  - Removals and stricter settings are not sensitive: they only take capability away.
//!
//! Dependencies: crate::config, crate::canonical, crate::js.

use serde_json::{json, Value};

use crate::canonical::same;
use crate::config::{DesktopConfig, McpServer, ServiceKind, ToolRisk};
use crate::js::{js_to_string, number_to_string, utf16_len, utf16_prefix};

/// One difference between two configs.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfigChange {
    /// Dotted path of the changed key, for example `services.proxy.args` or `mcp.servers.git`.
    pub path: String,
    /// Plain-English description shown to the person and in the approval dialog.
    pub label: String,
    /// True when the shell must confirm the change in a native dialog first.
    pub sensitive: bool,
}

impl ConfigChange {
    pub fn to_value(&self) -> Value {
        json!({ "path": self.path, "label": self.label, "sensitive": self.sensitive })
    }
}

/// The name each supervised service has in labels.
pub fn service_name(kind: ServiceKind) -> &'static str {
    match kind {
        ServiceKind::Proxy => "Proxy",
        ServiceKind::Runtime => "Runtime",
        ServiceKind::Gateway => "MCP Gateway",
    }
}

fn risk_label(r: ToolRisk) -> &'static str {
    match r {
        ToolRisk::Readonly => "read-only",
        ToolRisk::Write => "writes",
        ToolRisk::Destructive => "destructive",
    }
}

/// Proxy tuning switches that protect the person; turning one off is a sensitive change.
pub const GUARD_KEYS: [&str; 3] = [
    "failure_loop_guard",
    "strict_schema_validation",
    "require_fact_provenance",
];

fn describe_server(s: &McpServer) -> String {
    match s {
        McpServer::Stdio { command, args, .. } => {
            crate::js::js_trim(&format!("{} {}", command, args.join(" "))).to_string()
        }
        McpServer::Sse { url, .. } => url.clone(),
    }
}

/// Every difference between `prev` (saved) and `next` (about to be saved), sensitive ones first.
pub fn config_changes(prev: &DesktopConfig, next: &DesktopConfig) -> Vec<ConfigChange> {
    let mut out: Vec<ConfigChange> = Vec::new();
    let mut add = |path: String, label: String, sensitive: bool| {
        out.push(ConfigChange {
            path,
            label,
            sensitive,
        })
    };

    for kind in ServiceKind::ALL {
        let (a, b) = (prev.services.get(kind), next.services.get(kind));
        let (id, name) = (kind.as_str(), service_name(kind));
        if a.binary != b.binary {
            add(
                format!("services.{id}.binary"),
                format!("{name} program: {}", b.binary),
                true,
            );
        }
        if a.args != b.args {
            let shown = if b.args.is_empty() {
                "(none)".to_string()
            } else {
                b.args.join(" ")
            };
            add(
                format!("services.{id}.args"),
                format!("{name} arguments: {shown}"),
                true,
            );
        }
        if a.port != b.port {
            add(
                format!("services.{id}.port"),
                format!("{name} port: {} → {}", a.port, b.port),
                false,
            );
        }
        if a.enabled != b.enabled {
            add(
                format!("services.{id}.enabled"),
                format!(
                    "{name} {}",
                    if b.enabled { "turned on" } else { "turned off" }
                ),
                false,
            );
        }
        if a.auto_start != b.auto_start {
            let verb = if b.auto_start {
                "starts"
            } else {
                "no longer starts"
            };
            add(
                format!("services.{id}.autoStart"),
                format!("{name} {verb} with the app"),
                false,
            );
        }
    }
    if prev.services.ollama_port != next.services.ollama_port {
        add(
            "services.ollama.port".into(),
            format!(
                "Ollama port: {} → {}",
                prev.services.ollama_port, next.services.ollama_port
            ),
            false,
        );
    }
    if prev.mock_upstream != next.mock_upstream {
        let label = if next.mock_upstream {
            "Offline demo replies turned on"
        } else {
            "Offline demo replies turned off (uses your Ollama models)"
        };
        add("mockUpstream".into(), label.into(), false);
    }
    // SECURITY: a new engine state file decides where the proxy reads and writes memories, tool cards and
    // artifacts, so choosing one is confirmed like a program change; going back to the app's own file only takes
    // that away (CWE-73 external control of file name, NIST CM-5).
    if prev.engine_state_path != next.engine_state_path {
        match &next.engine_state_path {
            None => add(
                "engineStatePath".into(),
                "Engine state: back to this app's own file".into(),
                false,
            ),
            Some(path) => add(
                "engineStatePath".into(),
                format!("Engine state file: {path}"),
                true,
            ),
        }
    }
    // SECURITY: the model library folder decides where model downloads and imports are written and which files the
    // runtime lists and loads, so choosing one is confirmed like the engine state file (CWE-73, NIST CM-5); going
    // back to the default only takes that away.
    if prev.model_library_dir != next.model_library_dir {
        match &next.model_library_dir {
            None => add("modelLibraryDir".into(), "Model downloads: back to the default folder".into(), false),
            Some(path) => add("modelLibraryDir".into(), format!("Model downloads folder: {path}"), true),
        }
    }
    if prev.hf_mirror != next.hf_mirror {
        match &next.hf_mirror {
            None => add("hfMirror".into(), "Hugging Face mirror: cleared (use huggingface.co)".into(), false),
            Some(url) => add("hfMirror".into(), format!("Hugging Face mirror: {url}"), true),
        }
    }
    if prev.hf_mirror_trust_hashes != next.hf_mirror_trust_hashes {
        let label = if next.hf_mirror_trust_hashes {
            "Trust the Hugging Face mirror's SHA-256 hashes (instead of huggingface.co)"
        } else {
            "Verify Hugging Face mirror downloads against huggingface.co hashes"
        };
        add("hfMirrorTrustHashes".into(), label.into(), next.hf_mirror_trust_hashes);
    }
    if prev.setup_done != next.setup_done {
        let label = if next.setup_done {
            "First-run setup finished"
        } else {
            "First-run setup shows again at the next start"
        };
        add("setupDone".into(), label.into(), false);
    }

    // SECURITY: switching a feature on, or changing the address, key, folder or statement it uses, is confirmed; each
    // opens something that is closed by default (CWE-1188, NIST CM-5). Taking one away only closes it.
    for e in crate::extras::EXTRAS {
        let (a, b) = (prev.extras.get(e.name), next.extras.get(e.name));
        if a == b {
            continue;
        }
        let label = match b {
            None if e.kind == crate::extras::ExtraKind::Switch => format!("{} turned off", e.label),
            None => format!("{}: cleared", e.label),
            Some(Value::String(s)) => format!("{}: {s}", e.label),
            Some(_) => format!("{} turned on", e.label),
        };
        add(format!("extras.{}", e.name), label, b.is_some());
    }

    // MCP servers are compared by name (case-insensitive); an added or edited server can run a new program.
    let key = |s: &McpServer| s.name().to_lowercase();
    for s in &next.mcp.servers {
        match prev.mcp.servers.iter().find(|o| key(o) == key(s)) {
            None => add(
                format!("mcp.servers.{}", s.name()),
                format!("New tool server {}: {}", s.name(), describe_server(s)),
                true,
            ),
            Some(old) if !same(Some(&old.to_value()), Some(&s.to_value())) => add(
                format!("mcp.servers.{}", s.name()),
                format!("Tool server {} changed: {}", s.name(), describe_server(s)),
                true,
            ),
            Some(_) => {}
        }
    }
    for s in &prev.mcp.servers {
        if !next.mcp.servers.iter().any(|n| key(n) == key(s)) {
            add(
                format!("mcp.servers.{}", s.name()),
                format!("Tool server {} removed", s.name()),
                false,
            );
        }
    }

    let added: Vec<&String> = next
        .mcp
        .allowed_tools
        .iter()
        .filter(|t| !prev.mcp.allowed_tools.contains(t))
        .collect();
    let removed: Vec<&String> = prev
        .mcp
        .allowed_tools
        .iter()
        .filter(|t| !next.mcp.allowed_tools.contains(t))
        .collect();
    // SECURITY: allowing a tool gives the model a new capability, so it is confirmed whatever its risk level
    // (deny by default; CWE-269, NIST AC-6).
    if !added.is_empty() {
        let list = added
            .iter()
            .map(|t| {
                format!(
                    "{t} ({})",
                    risk_label(next.mcp.policy(t).unwrap_or(ToolRisk::Destructive))
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        add(
            "mcp.allowedTools".into(),
            format!("Tools allowed: {list}"),
            true,
        );
    }
    if !removed.is_empty() {
        let list = removed
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        add(
            "mcp.allowedTools".into(),
            format!("Tools no longer allowed: {list}"),
            false,
        );
    }
    for tool in &next.mcp.allowed_tools {
        let (Some(a), Some(b)) = (prev.mcp.policy(tool), next.mcp.policy(tool)) else {
            continue;
        };
        if a == b {
            continue;
        }
        // SECURITY: lowering a risk level weakens approvals and workflow pauses (CWE-269).
        add(
            format!("mcp.toolPolicies.{tool}"),
            format!(
                "Risk level of {tool}: {} → {}",
                risk_label(a),
                risk_label(b)
            ),
            b < a,
        );
    }
    // NTI-86: "Ask me first". Turning it on adds a per-call native approval; turning it off for a tool that stays
    // allowed lets that tool run without one, so it is confirmed (CWE-269, NIST AC-3).
    let asks: Vec<&str> = next
        .mcp
        .approval_tools
        .iter()
        .filter(|t| !prev.mcp.approval_tools.contains(t))
        .map(String::as_str)
        .collect();
    let stops: Vec<&str> = prev
        .mcp
        .approval_tools
        .iter()
        .filter(|t| next.mcp.allowed_tools.contains(t) && !next.mcp.approval_tools.contains(t))
        .map(String::as_str)
        .collect();
    if !asks.is_empty() {
        add(
            "mcp.approvalTools".into(),
            format!("Ask before each call: {}", asks.join(", ")),
            false,
        );
    }
    if !stops.is_empty() {
        add(
            "mcp.approvalTools".into(),
            format!("No longer asks before each call: {}", stops.join(", ")),
            true,
        );
    }

    if prev.model_roots != next.model_roots {
        let shown = if next.model_roots.is_empty() {
            "(none)".to_string()
        } else {
            next.model_roots.join(", ")
        };
        add(
            "modelRoots".into(),
            format!("Model folders: {shown}"),
            false,
        );
    }
    let chat_changes: [(&str, &str, bool, String); 4] = [
        (
            "defaultModel",
            "default model",
            prev.chat.default_model != next.chat.default_model,
            next.chat.default_model.clone(),
        ),
        (
            "temperature",
            "temperature",
            prev.chat.temperature != next.chat.temperature,
            number_to_string(next.chat.temperature),
        ),
        (
            "showReceipts",
            "savings receipts",
            prev.chat.show_receipts != next.chat.show_receipts,
            next.chat.show_receipts.to_string(),
        ),
        (
            "keepHistory",
            "history",
            prev.chat.keep_history != next.chat.keep_history,
            next.chat.keep_history.to_string(),
        ),
    ];
    for (k, words, changed, value) in chat_changes {
        if changed {
            let shown = if value.is_empty() {
                "(none)".to_string()
            } else {
                value
            };
            add(format!("chat.{k}"), format!("Chat {words}: {shown}"), false);
        }
    }
    if prev.privacy.allow_catalog_search != next.privacy.allow_catalog_search {
        let state = if next.privacy.allow_catalog_search {
            "allowed"
        } else {
            "turned off"
        };
        add(
            "privacy.allowCatalogSearch".into(),
            format!("Catalog search {state}"),
            false,
        );
    }
    if prev.privacy.allow_update_checks != next.privacy.allow_update_checks {
        let state = if next.privacy.allow_update_checks {
            "allowed"
        } else {
            "turned off"
        };
        add(
            "privacy.allowUpdateChecks".into(),
            format!("Update checks {state}"),
            false,
        );
    }
    if prev.privacy.allow_mature_models != next.privacy.allow_mature_models {
        let state = if next.privacy.allow_mature_models { "shown" } else { "hidden" };
        add("privacy.allowMatureModels".into(), format!("Mature (18+) models {state}"), false);
    }
    if prev.appearance.theme != next.appearance.theme {
        add(
            "appearance.theme".into(),
            format!("Appearance theme: {}", next.appearance.theme),
            false,
        );
    }
    if prev.appearance.density != next.appearance.density {
        add(
            "appearance.density".into(),
            format!("Appearance density: {}", next.appearance.density),
            false,
        );
    }
    if prev.appearance.reduce_motion != next.appearance.reduce_motion {
        add(
            "appearance.reduceMotion".into(),
            format!(
                "Appearance reduced motion: {}",
                next.appearance.reduce_motion
            ),
            false,
        );
    }
    if prev.quick_ask != next.quick_ask {
        add(
            "shortcuts.quickAsk".into(),
            format!(
                "Global shortcut: {}",
                next.quick_ask.as_deref().unwrap_or("(none)")
            ),
            false,
        );
    }

    let mut tuning_keys: Vec<&String> = prev.tuning.keys().collect();
    for k in next.tuning.keys() {
        if !tuning_keys.contains(&k) {
            tuning_keys.push(k);
        }
    }
    for k in tuning_keys {
        let (a, b) = (prev.tuning.get(k), next.tuning.get(k));
        if same(a, b) {
            continue;
        }
        // SECURITY: new system instructions change every prompt; switching a guard off weakens the proxy's own
        // protections. Saved tuning is applied at every proxy start, so both are confirmed (CWE-15, NIST CM-5).
        let sensitive = (k == "system_instructions_override"
            && matches!(b, Some(Value::String(_))))
            || (GUARD_KEYS.contains(&k.as_str()) && b == Some(&Value::Bool(false)));
        let label = match b {
            None => format!("Engine tuning {k}: back to the proxy default"),
            // New system instructions are shown whole, because they are confirmed (CWE-451).
            Some(Value::String(s)) if sensitive => format!("Engine tuning {k}: {s}"),
            Some(Value::String(s)) => {
                let more = if utf16_len(s) > 40 { "…" } else { "" };
                format!("Engine tuning {k}: {}{more}", utf16_prefix(s, 40))
            }
            Some(other) => format!("Engine tuning {k}: {}", js_to_string(Some(other))),
        };
        add(format!("tuning.{k}"), label, sensitive);
    }
    // Stable sort: sensitive changes first, otherwise the order above.
    out.sort_by_key(|c| !c.sensitive);
    out
}

/// True when saving `next` over `prev` needs the native confirmation.
pub fn needs_confirmation(prev: &DesktopConfig, next: &DesktopConfig) -> bool {
    config_changes(prev, next).iter().any(|c| c.sensitive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{default_config, validate_config};

    #[test]
    fn binary_change_is_sensitive_and_first() {
        let prev = default_config();
        let next = validate_config(
            &json!({"appearance": {"theme": "dark"}, "services": {"proxy": {"binary": "/opt/x"}}}),
        )
        .unwrap();
        let changes = config_changes(&prev, &next);
        assert_eq!(changes[0].path, "services.proxy.binary");
        assert!(changes[0].sensitive);
        assert_eq!(changes[1].label, "Appearance theme: dark");
        assert!(needs_confirmation(&prev, &next));
    }

    #[test]
    fn guard_off_is_sensitive() {
        let prev = default_config();
        let next =
            validate_config(&json!({"tuning": {"failure_loop_guard": false, "top_k_tools": 7}}))
                .unwrap();
        let changes = config_changes(&prev, &next);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].label, "Engine tuning failure_loop_guard: false");
        assert!(changes[0].sensitive && !changes[1].sensitive);
    }
}
