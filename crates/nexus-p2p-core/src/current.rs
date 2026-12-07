//! current -- read back the choices of an existing setup from its `.env`, so the app's form shows them on Open
//! (docs/features/desktop-app.md section 4, "Open an existing setup").
//!
//! Purpose: a person who set up once and opens the folder again should see what is in use (role, names, models,
//! hardware profile, public host, gateway address) instead of the defaults, change one thing and Set up again with
//! Replace. `setup.sh` writes `.env` with no secrets in it (secrets live in `secrets/`), so `.env` is the one place to
//! read; nothing new is written anywhere.
//!
//! Inputs and trust boundaries: `.env` is a file in the folder the person picked. It is treated as untrusted text:
//! only a fixed list of keys is read, and every value must pass the options list's own allow-list for its option
//! ([`Catalog::value_ok`]) or it is dropped, so an edited `.env` can at most leave the default in place (CWE-20,
//! NIST SI-10). The result is only shown in the form; it reaches `setup.sh` through [`crate::build_args`] like any
//! other choice.
//! Security: no secret is read (the token, keys and certificates stay files); input is size-capped by the caller and
//! lines are length-capped here (CWE-400); values are never echoed in errors (CWE-532).
//! Dependencies: serde_json (values in the options list's shape).

use crate::options::Catalog;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Longest `.env` line read. SECURITY: bounds work on a damaged file (CWE-400).
const MAX_LINE: usize = 4096;

/// `.env` keys read back, the option each one fills, and the roles in which it means that option. The other keys
/// are either derived by setup (paths, group ids, probe lists) or lossy (the web mode), so the form keeps its default
/// for them.
const MAP: [(&str, &str); 25] = [
    ("P2P_NODE_NAME", "name"),
    ("P2P_GATEWAY_ID", "gateway-id"),
    ("P2P_PUBLIC_HOST", "public-host"),
    ("P2P_NODE_MODELS", "models"),
    ("P2P_HARDWARE_PROFILE", "hardware"),
    ("P2P_GATEWAY_NODE_URL", "gateway-url"),
    ("P2P_NODE_TLS_PIN_SHA256", "pin"),
    // Added 2026-11-17: an existing setup's website admin and Windows version came back as defaults, so Set up again
    // with Replace dropped the website. Setup writes both into .env (the password stays in secrets/).
    ("WEBSITE_ADMIN_EMAIL", "website-admin-email"),
    ("P2P_WINDOWS_VERSION", "windows-version"),
    // ADR-032 (2026-11-21): an opt-out of the master gateway and the chosen STUN servers must survive Set up again
    // with Replace; otherwise the form would show the defaults (sharing on, no STUN servers) and quietly undo them.
    ("P2P_MASTER", "master"),
    // ADR-037 (2026-11-30): the STUN choice (public, custom, off). Setup writes the public list into
    // P2P_REACH_STUN_SERVERS too, so the typed list comes back only for "custom" (stun-servers requires stun=custom
    // and is dropped below otherwise); a setup from before ADR-037 has no mode and falls back to the rule in
    // from_env.
    ("P2P_REACH_STUN_MODE", "stun"),
    ("P2P_REACH_STUN_SERVERS", "stun-servers"),
    // Added 2026-11-21 (container engines W3): the engine the setup was made with, so Replace keeps Podman.
    ("P2P_CONTAINER_ENGINE", "engine"),
    // ADR-037 P2 (2026-11-30): where Windows jobs run (vm or codex-elevated), so Replace keeps the Codex runner node.
    // A setup from before P2 has no key and keeps the default (vm). The value is checked against the option's
    // choices like every other key read back here.
    ("P2P_WINDOWS_JOBS", "windows-jobs"),
    // ADR-037 P3 (2026-12-01): the node's role (both, models, tools), the gateway's own tools node (off or tools-node)
    // and where the gateway runs tools (any, gateway, tools-node), so Replace keeps them. Setup always writes the role
    // and the tool host, and P2P_GATEWAY_SANDBOX only for tools-node; an older setup keeps the defaults. Each value is
    // checked against the option's choices and offered roles (node-role is not offered for a gateway-only setup).
    ("P2P_NODE_ROLE", "node-role"),
    ("P2P_GATEWAY_SANDBOX", "gateway-sandbox"),
    ("GATEWAY_TOOL_HOST", "tool-host"),
    // Added 2026-11-23 (split sessions): the split model's file, split point, GPUs and backend, so Replace keeps them.
    // The split-model checkbox itself comes back from COMPOSE_FILE (compose.split.yml) like the other overlays.
    ("P2P_SPLIT_MODEL_FILE", "split-model-file"),
    ("P2P_SPLIT_AT", "split-at"),
    ("P2P_SPLIT_GPUS", "split-gpus"),
    ("P2P_SPLIT_BACKEND", "split-backend"),
    // ADR-037 P4 (2026-12-01): how a node finds its gateway (file or auto) and the discovery directories, so Set up
    // again ("Find again") runs the same one-shot pick. One key fills join-directories for a node and
    // advert-directories for an own gateway: each option is offered in its roles only, so only one of them is filled.
    ("P2P_JOIN", "join"),
    ("P2P_DISCOVERY_DIRECTORIES", "join-directories"),
    ("P2P_DISCOVERY_DIRECTORIES", "advert-directories"),
    // ADR-039 M4: a Dev-Orchestrator's lowered slot caps (setup.sh --slots).
    ("P2P_ORCH_SLOTS", "slots"),
];

/// Whole-number `.env` keys read back into number options (the Windows VM's size).
const NUMBERS: [(&str, &str); 3] = [
    ("P2P_WINDOWS_RAM_GB", "windows-ram"),
    ("P2P_WINDOWS_CPUS", "windows-cpus"),
    ("P2P_WINDOWS_DISK_GB", "windows-disk"),
];

/// On/off `.env` keys setup writes as 0 or 1 for a checkbox without an overlay file, and the option each one ticks.
/// ADR-037 P4 (2026-12-01): serving requests from the public network must survive Set up again with Replace.
/// The same phase adds "Only gateways that run tools" (--want-sandbox) and "Let nodes from the public network join"
/// (--open-enrollment).
const FLAGS: [(&str, &str); 3] = [
    ("P2P_NODE_SERVE_PUBLIC_NETWORK", "serve-public-network"),
    ("P2P_WANT_SANDBOX", "want-sandbox"),
    ("P2P_OPEN_ENROLLMENT", "open-enrollment"),
];

/// `P2P_WINDOWS_TOOLKITS` entries (comma list written by setup) and the checkbox each one ticks.
const WIN_TOOLKITS: [(&str, &str); 4] = [
    ("git", "windows-git"),
    ("python", "windows-python"),
    ("node", "windows-node"),
    ("pwsh", "windows-pwsh"),
];

/// An existing setup's role and the choices that could be read back.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Current {
    /// `both`, `node` or `gateway`.
    pub role: String,
    /// Option id to value, each one allowed by the options list for that role.
    pub values: BTreeMap<String, Value>,
}

/// The `KEY=value` pairs of a `.env` text; the last line for a key wins, as in Compose.
fn pairs(env: &str) -> BTreeMap<&str, &str> {
    let mut m = BTreeMap::new();
    for line in env.lines() {
        if line.len() > MAX_LINE || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.trim(), v.trim());
        }
    }
    m
}

/// The role a setup was made for, from what `setup.sh` writes: a gateway profile with no node is `gateway`, with
/// a node `both`; no gateway profile (the node joins one elsewhere) is `node`.
fn role_of(p: &BTreeMap<&str, &str>) -> Option<&'static str> {
    let profiles = p.get("COMPOSE_PROFILES")?;
    let has_gateway = profiles.split(',').any(|x| x.trim() == "gateway");
    let scale = p.get("P2P_NODE_SCALE").copied().unwrap_or("1");
    Some(match (has_gateway, scale) {
        (true, "0") => "gateway",
        (true, _) => "both",
        (false, _) => "node",
    })
}

/// Reads an existing setup's choices from its `.env` text. None when the text is not a setup's `.env`.
///
/// Only options the role offers are filled, and only with values the options list allows; anything else keeps its
/// default in the form.
pub fn from_env(cat: &Catalog, env: &str) -> Option<Current> {
    let p = pairs(env);
    let role = role_of(&p)?;
    let mut values = BTreeMap::new();
    for (key, id) in MAP {
        let (Some(raw), Some(o)) = (p.get(key), cat.get(id)) else {
            continue;
        };
        if raw.is_empty() || !o.offered_in(role) {
            continue;
        }
        let v = Value::String((*raw).to_string());
        // SECURITY: the options list's own allow-list decides; a value it refuses is dropped (CWE-20).
        if cat.value_ok(o, &v, false) {
            values.insert(id.to_string(), v);
        }
    }
    // On/off options that add a compose overlay (website, browser, docker tests, Windows VM): on when every one of
    // its overlay files is in COMPOSE_FILE. File names come from the options list, never from .env (CWE-20).
    let files: Vec<&str> = p
        .get("COMPOSE_FILE")
        .map(|f| f.split([':', ';']).map(str::trim).collect())
        .unwrap_or_default();
    for o in &cat.options {
        if !matches!(o.kind, crate::options::Kind::Bool)
            || o.overlays.is_empty()
            || !o.offered_in(role)
        {
            continue;
        }
        if o.overlays.iter().all(|ov| files.contains(&ov.as_str())) {
            values.insert(o.id.clone(), Value::Bool(true));
        }
    }
    for (key, id) in NUMBERS {
        let (Some(raw), Some(o)) = (p.get(key), cat.get(id)) else {
            continue;
        };
        // SECURITY: digits only, then the options list's range check (CWE-20).
        let Ok(n) = raw.parse::<i64>() else { continue };
        let v = Value::from(n);
        if o.offered_in(role) && cat.value_ok(o, &v, false) {
            values.insert(id.to_string(), v);
        }
    }
    // ADR-039 M4: a Dev-Orchestrator (setup.sh --role dev-orchestrator or --dev-orchestrator). SECURITY: only the
    // exact value ticks the switch (CWE-20).
    if p.get("P2P_GATEWAY_ROLE").copied() == Some("dev-orchestrator")
        && cat
            .get("dev-orchestrator")
            .is_some_and(|o| o.offered_in(role))
    {
        values.insert("dev-orchestrator".to_string(), Value::Bool(true));
    }
    for (key, id) in FLAGS {
        // SECURITY: exactly "1" ticks the box; anything else keeps the default (off), never a guess (CWE-20).
        if p.get(key).copied() == Some("1") && cat.get(id).is_some_and(|o| o.offered_in(role)) {
            values.insert(id.to_string(), Value::Bool(true));
        }
    }
    if let Some(list) = p.get("P2P_WINDOWS_TOOLKITS") {
        for name in list.split(',').map(str::trim) {
            if let Some((_, id)) = WIN_TOOLKITS.iter().find(|(n, _)| *n == name) {
                if cat.get(id).is_some_and(|o| o.offered_in(role)) {
                    values.insert(id.to_string(), Value::Bool(true));
                }
            }
        }
    }
    // --windows-auto (the app's default, 2026-11-23): the VM was asked for "when this computer can run it". Setup may
    // have left it out (no KVM), so COMPOSE_FILE has no compose.windows.yml; the choice still comes back as on, so
    // Replace keeps asking for it once virtualization is turned on.
    if p.get("P2P_WINDOWS_AUTO").copied() == Some("1")
        && cat.get("windows").is_some_and(|o| o.offered_in(role))
    {
        values.insert("windows".to_string(), Value::Bool(true));
    }
    // A setup made before ADR-037 has P2P_REACH_STUN_SERVERS but no P2P_REACH_STUN_MODE: a typed list was the
    // person's own (custom); an empty one keeps the new default (public).
    if !values.contains_key("stun") && values.contains_key("stun-servers") {
        if let Some(o) = cat.get("stun") {
            let v = Value::String("custom".to_string());
            // SECURITY: still checked against the options list's allow-list (CWE-20).
            if o.offered_in(role) && cat.value_ok(o, &v, false) {
                values.insert("stun".to_string(), v);
            }
        }
    }
    // Settings that only mean something with their parent option on are dropped when it is off, so the form never
    // sends a choice setup would refuse (website-admin-email needs website; the Windows settings need windows).
    for o in &cat.options {
        if values.contains_key(&o.id)
            && o.requires.iter().any(|r| {
                r.is.as_ref().is_some_and(|want| {
                    let have = values
                        .get(&r.option)
                        .cloned()
                        .or_else(|| cat.get(&r.option).map(|x| x.default.clone()));
                    have.as_ref() != Some(want)
                })
            })
        {
            values.remove(&o.id);
        }
    }
    Some(Current {
        role: role.to_string(),
        values,
    })
}
