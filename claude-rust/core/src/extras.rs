//! File: claude-rust/core/src/extras.rs
//!
//! Purpose: the optional features that needed an environment variable before (easy-use plan row UIX-11): one list
//! with every switch and value, how each is checked, and which variable of which service it becomes. The person sets
//! them in Settings › Extra features. `claude-ui/src/shared/extras.ts` holds the same list; the parity fixtures
//! compare both.
//! Inputs: the untrusted `extras` object of the settings; key-store values through the caller's lookup.
//! Outputs: a cleaned map (only what is set), and environment entries for `crate::launch`.
//! Security: everything is off until switched on (NIST CM-7, CWE-1188); unknown names are dropped and every value is
//! checked against its own rule (CWE-20); a secret is stored as the name of a key-store entry, never as its value
//! (CWE-522, CWE-312); a plain `http://` address must be this computer, because a token goes with it (CWE-319);
//! turning something on or changing its value is confirmed in the native settings dialog (crate::config_diff, NIST
//! CM-5); extras never travel in a settings file (crate::settings_bundle).
//! Dependencies: serde_json, regex (both already used by crate::config).

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::config::ServiceKind;
use crate::js::{js_trim, utf16_len};
use crate::setup::has_hidden_or_control;

/// How one extra is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtraKind {
    /// On or off; only "on" is stored.
    Switch,
    /// A web address of a program the person runs.
    Address,
    /// The name of a key-store entry.
    Key,
    /// One line of text, at most 500 characters.
    Line,
    /// 64 hexadecimal digits (a public key or a SHA-256).
    Hex,
    /// An absolute folder path.
    Folder,
    /// A whole number of GB from 1 to 16384, or `off`; it reaches the service in MiB.
    Gigabytes,
}

/// One extra: its name in the settings, its rule, and the variable it becomes.
#[derive(Clone, Copy, Debug)]
pub struct Extra {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: ExtraKind,
    /// The switch that must be on for this value to be used ("" for none).
    pub needs: &'static str,
    /// The service that gets the variable; None for one the app itself reads.
    pub service: Option<ServiceKind>,
    /// The environment variable ("" when the switch only guards other values).
    pub env: &'static str,
}

const fn x(name: &'static str, label: &'static str, kind: ExtraKind, needs: &'static str, service: Option<ServiceKind>, env: &'static str) -> Extra {
    Extra { name, label, kind, needs, service, env }
}

use ExtraKind::{Address, Folder, Gigabytes, Hex, Key, Line, Switch};
const PROXY: Option<ServiceKind> = Some(ServiceKind::Proxy);
const RUNTIME: Option<ServiceKind> = Some(ServiceKind::Runtime);

/// Every extra, in the order of the settings page (the same order as `EXTRAS` in extras.ts).
pub const EXTRAS: [Extra; 15] = [
    x("a2aClient", "Outside agents (A2A)", Switch, "", None, ""),
    // Read by `lock_environment`: off means that the services get their lock.
    x("otherAccounts", "Other accounts may use the services", Switch, "", None, ""),
    x("database", "SQLite-NX database", Switch, "", PROXY, "NEXUS_SQLITE_NX"),
    x("databaseKey", "SQLite-NX seal key", Key, "database", PROXY, "NEXUS_SQLITE_NX_SEAL_KEY"),
    x("gatewaySetupDir", "P2P gateway setup folder", Folder, "", RUNTIME, "NEXUS_P2P_GATEWAY_SETUP_DIR"),
    x("modelMemory", "Memory for models (GB)", Gigabytes, "", RUNTIME, "NEXUS_RESIDENCY_BUDGET_MB"),
    x("artex", "ARTEX", Switch, "", PROXY, "NEXUS_ARTEX"),
    x("artexAddress", "ARTEX address", Address, "artex", PROXY, "NEXUS_ARTEX_ENDPOINT"),
    x("artexToken", "ARTEX token", Key, "artex", PROXY, "NEXUS_ARTEX_TOKEN"),
    x("artexAuthorized", "ARTEX authorization", Line, "artex", PROXY, "NEXUS_ARTEX_AUTHORIZED"),
    x("decepticon", "Decepticon", Switch, "", PROXY, "NEXUS_DECEPTICON"),
    x("decepticonAddress", "Decepticon address", Address, "decepticon", PROXY, "NEXUS_DECEPTICON_ENDPOINT"),
    x("decepticonToken", "Decepticon token", Key, "decepticon", PROXY, "NEXUS_DECEPTICON_TOKEN"),
    x("decepticonAuthorized", "Decepticon authorization", Line, "decepticon", PROXY, "NEXUS_DECEPTICON_AUTHORIZED"),
    x("decepticonRules", "Decepticon rules (SHA-256)", Hex, "decepticon", PROXY, "NEXUS_DECEPTICON_ROE_SHA256"),
];

// SECURITY: a closed form without user name, password, query or fragment (CWE-20, CWE-522); linear, no nested
// repetition (CWE-1333).
static ADDRESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^https?://(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]{0,200})?$").expect("static pattern"));
static THIS_COMPUTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^http://(?:127\.0\.0\.1|localhost|\[::1\])(?::|/|$)").expect("static pattern"));
static KEY_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]{1,64}$").expect("static pattern"));
static HEX64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9A-Fa-f]{64}$").expect("static pattern"));
static GIGABYTES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[1-9][0-9]{0,4}$").expect("static pattern"));
static ABSOLUTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:/|[A-Za-z]:[\\/])").expect("static pattern"));
static DOT_DOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|[\\/])\.\.(?:[\\/]|$)").expect("static pattern"));

/// Checks one text value. @returns the cleaned value, or why it is refused.
fn check_text(kind: ExtraKind, s: &str) -> Result<String, &'static str> {
    if utf16_len(s) > 1024 {
        return Err("must be text up to 1024 characters");
    }
    // SECURITY: these would hide what the native question shows, or split a log line (CWE-451, CWE-117).
    if has_hidden_or_control(s) {
        return Err("must not contain control or invisible characters");
    }
    match kind {
        ExtraKind::Address if !ADDRESS.is_match(s) => Err("must be an address such as http://127.0.0.1:8787"),
        ExtraKind::Address if s.starts_with("http://") && !THIS_COMPUTER.is_match(s) => Err("must use https:// unless it is on this computer"),
        ExtraKind::Key if !KEY_NAME.is_match(s) => Err("must be the name of a stored key"),
        ExtraKind::Line if utf16_len(s) > 500 => Err("must be text up to 500 characters"),
        ExtraKind::Hex if !HEX64.is_match(s) => Err("must be 64 hexadecimal digits"),
        ExtraKind::Folder if !ABSOLUTE.is_match(s) || DOT_DOT.is_match(s) => Err("must be an absolute folder path"),
        // 1 GB to 16 TB: the range the runtime accepts for its budget (crates/nexus-runtime/src/residency.rs).
        ExtraKind::Gigabytes if s != "off" && !(GIGABYTES.is_match(s) && s.parse::<u32>().is_ok_and(|n| n <= 16384)) => {
            Err("must be a whole number of GB from 1 to 16384, or off")
        }
        ExtraKind::Hex => Ok(s.to_ascii_lowercase()),
        _ => Ok(s.to_string()),
    }
}

/// Validates the optional `extras` section.
/// @returns only what is set: `true` for a switch that is on, text for a value; in the order of [`EXTRAS`].
/// Security: unknown names are dropped; a wrong value refuses the whole save (CWE-20).
pub fn check_extras(v: Option<&Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    let o = match v {
        None => return Ok(out),
        Some(Value::Object(o)) => o,
        Some(_) => return Err("extras: must be an object".into()),
    };
    for e in EXTRAS {
        let value = match (e.kind, o.get(e.name)) {
            (_, None | Some(Value::Null)) => continue,
            (ExtraKind::Switch, Some(Value::Bool(false))) => continue,
            (ExtraKind::Switch, Some(Value::Bool(true))) => Value::Bool(true),
            (ExtraKind::Switch, Some(_)) => return Err(format!("extras.{}: must be true or false", e.name)),
            (kind, Some(Value::String(s))) => {
                let s = js_trim(s);
                if s.is_empty() {
                    continue;
                }
                Value::String(check_text(kind, s).map_err(|why| format!("extras.{}: {why}", e.name))?)
            }
            (_, Some(_)) => return Err(format!("extras.{}: must be text", e.name)),
        };
        out.insert(e.name.into(), value);
    }
    Ok(out)
}

/// True when the switch `name` is on.
pub fn is_on(extras: &Map<String, Value>, name: &str) -> bool {
    extras.get(name) == Some(&Value::Bool(true))
}

/// The extras a service uses now: its own, with their switch on, as (extra, value).
fn used(extras: &Map<String, Value>, service: ServiceKind) -> impl Iterator<Item = (&'static Extra, &Value)> {
    EXTRAS
        .iter()
        .filter(move |e| e.service == Some(service) && !e.env.is_empty() && (e.needs.is_empty() || is_on(extras, e.needs)))
        .filter_map(move |e| extras.get(e.name).map(|v| (e, v)))
}

/// The key-store entries `service` needs, so only those are read before a start (NIST AC-6).
pub fn key_names(extras: &Map<String, Value>, service: ServiceKind) -> Vec<String> {
    used(extras, service).filter(|(e, _)| e.kind == ExtraKind::Key).filter_map(|(_, v)| v.as_str().map(str::to_string)).collect()
}

/// The environment entries of `service` as (variable, value, is a secret).
/// @param key looks up a key-store entry; None leaves that variable out. The feature then says itself that its token
///   is missing, and the rest of the service still starts.
pub fn environment(extras: &Map<String, Value>, service: ServiceKind, key: &dyn Fn(&str) -> Option<String>) -> Vec<(&'static str, String, bool)> {
    used(extras, service)
        .filter_map(|(e, v)| match (e.kind, v) {
            (ExtraKind::Key, Value::String(name)) => key(name).map(|value| (e.env, value, true)),
            // The runtime reads MiB, and 0 as "no limit"; the text was checked when the settings were read.
            (ExtraKind::Gigabytes, Value::String(s)) => Some((e.env, (s.parse::<u64>().unwrap_or(0) * 1024).to_string(), false)),
            (_, Value::String(s)) => Some((e.env, s.clone(), false)),
            _ => Some((e.env, "1".to_string(), false)),
        })
        .collect()
}

/// The lock of the runtime and the proxy (UIX-21): they answer only the account that runs this app, unless the person
/// allowed the others. @returns the variable and its value, or None.
/// SECURITY: closed is what happens without a setting (CWE-1188, NIST AC-3), and opening it asks in the native dialog.
pub fn lock_environment(extras: &Map<String, Value>) -> Option<(&'static str, &'static str)> {
    (!is_on(extras, "otherAccounts")).then_some(("NEXUS_ONLY_MY_ACCOUNT", "1"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(v: Value) -> Map<String, Value> {
        check_extras(Some(&v)).unwrap()
    }

    #[test]
    fn uix11_everything_is_off_until_it_is_switched_on() {
        assert!(check_extras(None).unwrap().is_empty());
        assert!(ok(json!({ "artex": false, "artexAddress": " ", "PATH": "/tmp/evil" })).is_empty(), "off, empty and unknown are left out");
        let half = ok(json!({ "artexAddress": "http://127.0.0.1:8787", "artexToken": "ARTEX" }));
        assert!(environment(&half, ServiceKind::Proxy, &|_| Some("t".into())).is_empty(), "values without their switch are not used");
        assert!(key_names(&half, ServiceKind::Proxy).is_empty());
    }

    #[test]
    fn uix11_a_service_gets_only_its_own_and_secrets_come_from_the_key_store() {
        let all = ok(json!({ "artex": true, "artexAddress": "http://127.0.0.1:8787", "artexToken": "ARTEX", "gatewaySetupDir": "/srv/gateway", "decepticonRules": "AB".repeat(32) }));
        assert_eq!(all["decepticonRules"], json!("ab".repeat(32)));
        assert_eq!(key_names(&all, ServiceKind::Proxy), ["ARTEX"]);
        let env = environment(&all, ServiceKind::Proxy, &|n| (n == "ARTEX").then(|| "s3".to_string()));
        assert_eq!(env, [("NEXUS_ARTEX", "1".to_string(), false), ("NEXUS_ARTEX_ENDPOINT", "http://127.0.0.1:8787".to_string(), false), ("NEXUS_ARTEX_TOKEN", "s3".to_string(), true)]);
        assert_eq!(environment(&all, ServiceKind::Proxy, &|_| None).len(), 2, "a missing key leaves its variable out");
        assert_eq!(environment(&all, ServiceKind::Runtime, &|_| None), [("NEXUS_P2P_GATEWAY_SETUP_DIR", "/srv/gateway".to_string(), false)]);
    }

    #[test]
    fn uix21_the_services_are_locked_until_the_person_opens_them() {
        assert_eq!(lock_environment(&ok(json!({}))), Some(("NEXUS_ONLY_MY_ACCOUNT", "1")));
        assert_eq!(lock_environment(&ok(json!({ "otherAccounts": false }))), Some(("NEXUS_ONLY_MY_ACCOUNT", "1")));
        assert_eq!(lock_environment(&ok(json!({ "otherAccounts": true }))), None);
    }

    #[test]
    fn uix17_the_memory_limit_reaches_only_the_runtime_in_mib() {
        for (text, mib) in [("1", "1024"), ("8", "8192"), ("16384", "16777216"), ("off", "0")] {
            let set = ok(json!({ "modelMemory": text }));
            assert_eq!(environment(&set, ServiceKind::Runtime, &|_| None), [("NEXUS_RESIDENCY_BUDGET_MB", mib.to_string(), false)]);
            assert!(environment(&set, ServiceKind::Proxy, &|_| None).is_empty());
        }
    }

    #[test]
    fn uix11_hostile_values_are_refused() {
        for (name, bad) in [
            ("artex", json!("1")),
            ("artexAddress", json!("http://example.com:8787")),
            ("artexAddress", json!("http://127.0.0.1.evil.test/")),
            ("artexAddress", json!("https://user:pw@example.com")),
            ("artexAddress", json!("file:///etc/passwd")),
            ("artexToken", json!("a b")),
            ("artexAuthorized", json!("line\nNEXUS_X=1")),
            ("artexAuthorized", json!("a".repeat(501))),
            ("decepticonRules", json!("zz")),
            ("gatewaySetupDir", json!("results")),
            ("gatewaySetupDir", json!("/srv/../etc")),
            ("gatewaySetupDir", json!(5)),
            ("modelMemory", json!(8)),
            ("modelMemory", json!("0")),
            ("modelMemory", json!("16385")),
            ("modelMemory", json!("8 GB")),
            ("modelMemory", json!("OFF")),
        ] {
            assert!(check_extras(Some(&json!({ name: bad }))).is_err(), "{name}");
        }
        assert!(check_extras(Some(&json!([]))).is_err());
        assert!(check_extras(Some(&json!({ "artexAddress": "https://artex.example.com/base" }))).is_ok());
    }
}
