//! File: claude-rust/core/src/methods.rs
//!
//! Purpose: the allow-lists of the bridge contract: the 31 bridge method names (claude-ui
//! `src/bridge/methods.ts`), the proxy and runtime actions and which of them are sensitive, and the vault slot
//! names (claude-ui `src/bridge/types.ts`). `tests/parity.rs` checks every list against the TypeScript one.
//! Inputs/outputs: constants and lookups.
//! Security: these lists are what the shell enforces; any other method or action name is refused before its
//! payload is read (deny by default, CWE-749 exposed dangerous method, ASVS V14.5). Sensitive actions need the
//! person's native confirmation and are written to the activity log (NIST AC-3, AU-2). Adding a name here exposes
//! a new privileged capability to the window, so changes need review.
//! Dependencies: none.

/// Every bridge method the window may call, in the TypeScript order.
pub const BRIDGE_METHODS: [&str; 36] = [
    "app.info",
    "app.openExternal",
    "app.diagnostics",
    "services.list",
    "services.start",
    "services.stop",
    "services.restart",
    "services.logs",
    "services.keep",
    "proxy.call",
    "runtime.call",
    "chat.start",
    "chat.cancel",
    "models.scan",
    "models.pull",
    "catalog.search",
    "config.get",
    "config.set",
    "config.reset",
    "config.exportJson",
    "config.importJson",
    "secrets.list",
    "secrets.set",
    "secrets.remove",
    "approvals.pending",
    "approvals.decline",
    "audit.list",
    "audit.verify",
    "vault.read",
    "vault.write",
    "setup.find",
    "setup.checkProgram",
    "setup.importPreview",
    "setup.ollama",
    "updates.check",
    "updates.install",
];

/// True when `name` is a bridge method (exact match).
pub fn is_bridge_method(name: &str) -> bool {
    BRIDGE_METHODS.contains(&name)
}

/// nexus-proxy routes the window may ask the shell to call.
pub const PROXY_ACTIONS: [&str; 26] = [
    "health",
    "stateSummary",
    "stateDetails",
    "statePrune",
    "memoriesList",
    "memoriesUpsert",
    "memoriesDelete",
    "failuresList",
    "failuresClear",
    "toolsList",
    "toolsRoute",
    "toolsExecute",
    "workflowsExecute",
    "artifactsList",
    "airlockQuery",
    "airlockIngest",
    "graphGet",
    "packerPreview",
    "tags",
    "ps",
    "show",
    "openaiModels",
    "embed",
    "configGet",
    "configSet",
    "configReset",
];

/// nexus-runtime routes the window may ask the shell to call.
pub const RUNTIME_ACTIONS: [&str; 19] = [
    "health",
    "models",
    "safeguardsGet",
    "safeguardsToggle",
    "safeguardsProfile",
    "governorGet",
    "governorSet",
    "governorEvaluate",
    "quorumsList",
    "quorumsEvaluate",
    "sweepPeersList",
    "sweepPeersAdd",
    "sweepPeersRemove",
    "sweepPlan",
    "formatVerify",
    "tuneForDevice",
    "tuneForDeviceApply",
    "stateCommits",
    "runtimeConfigGet",
];

/// Proxy actions that change state or run code: confirmed natively and audited.
pub const SENSITIVE_PROXY_ACTIONS: [&str; 7] = [
    "statePrune",
    "memoriesDelete",
    "failuresClear",
    "toolsExecute",
    "workflowsExecute",
    "configSet",
    "configReset",
];

/// Runtime actions that change state: confirmed natively and audited.
pub const SENSITIVE_RUNTIME_ACTIONS: [&str; 6] = [
    "safeguardsToggle",
    "safeguardsProfile",
    "governorSet",
    "sweepPeersAdd",
    "sweepPeersRemove",
    "tuneForDeviceApply",
];

/// Named slots of the encrypted vault.
pub const VAULT_NAMES: [&str; 4] = ["conversations", "ledger", "workflows", "prompts"];

/// Largest value one vault slot holds (bytes of JSON text).
pub const MAX_VAULT_BYTES: usize = 8 * 1024 * 1024;
