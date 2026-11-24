//! File: claude-rust/core/src/netenv.rs
//!
//! Purpose: the environment every service process starts with. Port of `childEnv` and `noProxyWithLoopback`
//! from claude-electron `src/main/spawn.ts`; `tests/parity.rs` compares the results.
//! Inputs: the app's own environment (partly untrusted: anything that started the app could set it) and the
//! launch plan's variables.
//! Outputs: the child's environment as name/value pairs.
//! Security:
//!  - `NODE_OPTIONS` (could preload code into the Node.js gateway), every `ELECTRON_*` and every inherited
//!    `NEXUS_*` variable are dropped, so settings from outside the app cannot change a service's bind address,
//!    database or upstream (CWE-15, CWE-454). The plan's own variables are added after that.
//!  - Windows rules (`windows` = true): names are compared without case, as Windows does, so `node_options` is
//!    dropped like `NODE_OPTIONS`, an inherited spelling of a plan variable is removed rather than left to
//!    compete with the plan's value, and the proxy bypass list keeps one spelling (CWE-178). Case is compared
//!    with the full Unicode upper-case mapping, as JavaScript's `toUpperCase` does, so a name such as
//!    `NODE_OPT\u{131}ONS` (dotless i) is dropped too.
//!  - The loopback names are always appended to `NO_PROXY` and `no_proxy`, so an HTTP proxy configured in the
//!    environment never receives the traffic the services send each other on 127.0.0.1 (prompts, tool
//!    results), while it still applies to internet hosts (CWE-668, CWE-200, NIST SC-7).
//!
//! Dependencies: crate::launch, crate::js.

use std::collections::HashSet;

use crate::js::js_trim;
use crate::launch::LaunchEnv;

/// Loopback names every service must reach directly.
pub const LOOPBACK_NAMES: [&str; 3] = ["127.0.0.1", "localhost", "::1"];

/// Merges NO_PROXY lists and appends the loopback names, keeping the person's own entries in order and dropping
/// duplicates (compared without case).
pub fn no_proxy_with_loopback(lists: &[Option<&str>]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |entry: &str| {
        let e = js_trim(entry);
        if e.is_empty() || seen.contains(&e.to_lowercase()) {
            return;
        }
        seen.insert(e.to_lowercase());
        out.push(e.to_string());
    };
    for list in lists.iter().flatten() {
        if !list.is_empty() {
            list.split(',').for_each(&mut add);
        }
    }
    LOOPBACK_NAMES.iter().for_each(|n| add(n));
    out.join(",")
}

/// True for inherited variables a service must not see.
pub fn is_dropped_env(name: &str) -> bool {
    name == "NODE_OPTIONS" || name.starts_with("ELECTRON_") || name.starts_with("NEXUS_")
}

/// The environment of a service process: `base` minus the dropped variables, plus the plan's variables, with
/// loopback added to both NO_PROXY spellings. Order: inherited variables in their order, then new ones.
/// Port of claude-electron `childEnv(base, plan, windows)`.
/// @param base the app's own variables (names and values that are valid Unicode).
/// @param plan_env the launch plan's variables; they replace inherited ones of the same name.
/// @param windows compare names without case (Windows rules); the app passes `cfg!(windows)`.
/// @returns the child's variables as name/value pairs.
pub fn child_env(
    base: impl IntoIterator<Item = (String, String)>,
    plan_env: &[LaunchEnv],
    windows: bool,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = Vec::new();
    let set = |env: &mut Vec<(String, String)>, k: &str, v: &str| match env
        .iter_mut()
        .find(|(n, _)| n == k)
    {
        Some(slot) => slot.1 = v.to_string(),
        None => env.push((k.to_string(), v.to_string())),
    };
    // Windows compares names without case; `to_uppercase` is the full Unicode mapping JavaScript uses.
    let fold = |name: &str| {
        if windows {
            name.to_uppercase()
        } else {
            name.to_string()
        }
    };
    for (k, v) in base {
        let name = fold(&k);
        // SECURITY: NODE_OPTIONS, ELECTRON_* and inherited NEXUS_* never reach a service, in any spelling
        // Windows treats as the same variable (CWE-15, CWE-454, CWE-178).
        if is_dropped_env(&name) {
            continue;
        }
        // Windows: one spelling for the proxy bypass list, so the merge below keeps the person's own entries.
        let k = if windows && name == "NO_PROXY" && k != "no_proxy" {
            "NO_PROXY".to_string()
        } else {
            k
        };
        set(&mut env, &k, &v);
    }
    for e in plan_env {
        // Windows: an inherited spelling of a plan variable is removed, so only the plan's value reaches the child
        // (claude-electron does the same, because Node passes only the first of several spellings).
        if windows {
            let want = fold(&e.name);
            env.retain(|(n, _)| *n == e.name || fold(n) != want);
        }
        set(&mut env, &e.name, &e.value);
    }
    let get = |env: &Vec<(String, String)>, k: &str| {
        env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    };
    let (upper, lower) = (get(&env, "NO_PROXY"), get(&env, "no_proxy"));
    // SECURITY: loopback traffic must never reach an HTTP proxy from the environment (CWE-668, NIST SC-7).
    let merged = no_proxy_with_loopback(&[upper.as_deref(), lower.as_deref()]);
    set(&mut env, "NO_PROXY", &merged);
    set(&mut env, "no_proxy", &merged);
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_no_proxy_and_drops_variables() {
        assert_eq!(
            no_proxy_with_loopback(&[Some(" corp.example, LOCALHOST"), None]),
            "corp.example,LOCALHOST,127.0.0.1,::1"
        );
        let base = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("NODE_OPTIONS".to_string(), "--require x".to_string()),
            ("NEXUS_DB_PATH".to_string(), "/tmp/evil".to_string()),
            ("no_proxy".to_string(), "corp".to_string()),
        ];
        let plan = vec![LaunchEnv {
            name: "NEXUS_DB_PATH".into(),
            value: "/data/db".into(),
            secret: false,
        }];
        let env = child_env(base.clone(), &plan, false);
        assert!(env.contains(&("NEXUS_DB_PATH".to_string(), "/data/db".to_string())));
        assert!(!env.iter().any(|(k, _)| k == "NODE_OPTIONS"));
        assert!(env.contains(&(
            "NO_PROXY".to_string(),
            "corp,127.0.0.1,localhost,::1".to_string()
        )));
        // The same input under Windows rules gives the same answer: every name here is already upper case.
        assert_eq!(child_env(base, &plan, true), env);
    }

    #[test]
    fn windows_rules_compare_names_without_case() {
        let base = vec![
            ("node_options".to_string(), "--require x".to_string()),
            // Dotless i: its upper case is I, so JavaScript and these rules read this name as NODE_OPTIONS.
            ("NODE_OPT\u{131}ONS".to_string(), "-r y".to_string()),
            ("Nexus_Db_Path".to_string(), "/tmp/evil".to_string()),
            ("hf_token".to_string(), "inherited".to_string()),
            ("No_Proxy".to_string(), "corp".to_string()),
        ];
        let plan = vec![LaunchEnv {
            name: "HF_TOKEN".into(),
            value: "plan".into(),
            secret: false,
        }];
        let merged = "corp,127.0.0.1,localhost,::1".to_string();
        assert_eq!(
            child_env(base.clone(), &plan, true),
            vec![
                ("NO_PROXY".to_string(), merged.clone()),
                ("HF_TOKEN".to_string(), "plan".to_string()),
                ("no_proxy".to_string(), merged),
            ],
            "dropped in every spelling; the inherited hf_token gives way to the plan's HF_TOKEN"
        );
        // POSIX rules: names are case-sensitive, so none of these is NODE_OPTIONS, NEXUS_* or NO_PROXY.
        let posix = child_env(base, &plan, false);
        assert_eq!(
            posix.len(),
            8,
            "5 inherited, HF_TOKEN and both NO_PROXY spellings"
        );
        assert!(posix.contains(&("node_options".to_string(), "--require x".to_string())));
        assert!(posix.contains(&(
            "NO_PROXY".to_string(),
            "127.0.0.1,localhost,::1".to_string()
        )));
    }
}
