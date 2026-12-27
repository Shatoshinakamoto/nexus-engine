//! File: claude-rust/core/src/launch.rs
//!
//! Purpose: builds the exact program, arguments and environment each supervised service is started with, from
//! the validated settings. The supervisor uses it to start services; the Settings view shows the same plan as a
//! preview with secrets masked. Port of claude-ui `src/shared/launch.ts`; `tests/parity.rs` compares plans.
//! Inputs: a DesktopConfig that passed `validate_config`, the app's data folder, and (for a real start) a fresh
//! gateway token and a keychain lookup.
//! Outputs: a LaunchPlan or a plain-English error.
//! Security:
//!  - Services always bind 127.0.0.1; the reserved flags (bind address, port, database, models folder) are refused
//!    in user arguments, so a settings change cannot expose a service on the network (NIST SC-7, CWE-15).
//!  - Arguments are a list for a shell-less spawn (CWE-78); nothing here is joined into a command line.
//!  - The gateway token and `${secret:NAME}` values are only filled in at spawn time; previews show "••••" plus
//!    the keychain name, and plan entries holding them are marked `secret` so they are never logged (CWE-532,
//!    CWE-798). A missing keychain entry stops the start instead of running a server with an empty credential.
//!  - NTI-86 "Ask me first": the gateway gets the hold list and its own approver token (a second CSPRNG secret, never
//!    the proxy's gateway token, NIST AC-5); the proxy gets a destructive-level grant only for tools in that list,
//!    so a destructive call can only run after the person's yes in the native dialog (NIST AC-3, CWE-269).
//!
//! Dependencies: serde_json, crate::config, crate::js.

use serde_json::{json, Map, Value};

use crate::config::{reserved_flag_in, DesktopConfig, McpServer, ServiceKind, SECRET_REF};
use crate::js::to_js_json;

/// One environment variable of a launch plan.
#[derive(Clone, Debug, PartialEq)]
pub struct LaunchEnv {
    pub name: String,
    pub value: String,
    /// True when the value is a credential: never logged, previewed as a mask.
    pub secret: bool,
}

/// Everything needed to start one service.
#[derive(Clone, Debug, PartialEq)]
pub struct LaunchPlan {
    pub service: ServiceKind,
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<LaunchEnv>,
    /// Working directory: the app data folder, so relative paths never land somewhere unexpected.
    pub cwd: String,
    pub port: u16,
    pub health_url: String,
}

impl LaunchPlan {
    /// The plan for the window (preview) or the parity test; secret values must already be masked.
    pub fn to_value(&self) -> Value {
        json!({
            "service": self.service.as_str(),
            "program": self.program,
            "args": self.args,
            "env": self.env.iter().map(|e| json!({"name": e.name, "value": e.value, "secret": e.secret})).collect::<Vec<_>>(),
            "cwd": self.cwd,
            "port": self.port,
            "healthUrl": self.health_url,
        })
    }
}

/// Where the app keeps its files and helpers.
#[derive(Clone, Debug, Default)]
pub struct LaunchPaths {
    /// The app data root, already created owner-only.
    pub data_dir: String,
    /// Path separator of the host OS ('/' or '\\'); '/' when None.
    pub sep: Option<char>,
    /// Bundled gateway script.
    pub gateway_script: Option<String>,
    /// Absolute path of a Node.js 22.13+ binary for the gateway; overrides `services.gateway.binary`.
    pub node_path: Option<String>,
    /// The bundled single-executable gateway (Node.js and the bundle in one program, plan section 11.2 step N1).
    /// When set it is the program and no script path is passed, so no Node.js has to be installed.
    pub gateway_program: Option<String>,
    /// True when the data folder was chosen with `--nexus-data-dir` (a portable copy or a test copy) and is not the
    /// app's usual folder. The runtime of such a copy keeps its community-hub publisher keys (`share-keys`) and its
    /// peer swarm (`peer-swarm`: settings, node identity, hub settings, shared packages) in the data folder, not in
    /// the person's usual `~/.nexus/share-keys` and `%APPDATA%\nexus` or `~/.config/nexus`.
    pub separate_data_dir: bool,
}

/// Looks up one stored key by name for a start; `None` when no key by that name is stored.
/// SECURITY: borrowed only for the duration of `build_launch_plan`, so a resolved value is never kept by the
/// plan builder itself (CWE-316).
pub type SecretLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Real values for a start; leave empty for a preview.
#[derive(Default)]
pub struct LaunchSecrets<'a> {
    /// Fresh 32-byte gateway token (hex or base64url) from the CSPRNG, new for each start.
    pub gateway_token: Option<String>,
    /// Keychain lookup; returns None when the entry is missing.
    pub resolve_secret: Option<SecretLookup<'a>>,
    /// NTI-86: fresh 32-byte approver token for the gateway's owner approvals (`/v1/approvals`), new for each start
    /// of the gateway and different from the gateway token. Only the shell holds it; the window never sees it.
    pub approver_token: Option<String>,
    /// NTI-103: separate fresh 32-byte approver token for the proxy's MCP-NX approval routes
    /// (`/v1/nexus/mcp/approvals*`), distinct from both `gateway_token` and `approver_token` (NIST AC-5).
    /// `None` in previews and parity fixtures so rendered previews remain unchanged.
    pub proxy_approver_token: Option<String>,
}

const MASK: &str = "••••";

/// Folder of the community hub's publisher keys inside a separate data folder (see [`LaunchPaths::separate_data_dir`]).
pub const SHARE_KEYS_DIR: &str = "share-keys";

/// Folder of the peer swarm inside a separate data folder (see [`LaunchPaths::separate_data_dir`]). It holds the
/// settings file `swarm.json`; the runtime keeps everything else of the swarm in the folder `swarm` beside that file.
pub const PEER_SWARM_DIR: &str = "peer-swarm";

fn join(paths: &LaunchPaths, parts: &[&str]) -> String {
    let sep = paths.sep.unwrap_or('/');
    let root = paths.data_dir.trim_end_matches(['/', '\\']);
    let mut out = root.to_string();
    for p in parts {
        out.push(sep);
        out.push_str(p);
    }
    out
}

fn gateway_env(
    config: &DesktopConfig,
    secrets: &LaunchSecrets<'_>,
    preview: bool,
) -> Result<Vec<LaunchEnv>, String> {
    let mut servers: Vec<Value> = Vec::new();
    for s in &config.mcp.servers {
        match s {
            McpServer::Sse { name, url } => {
                servers.push(json!({"name": name, "options": {"type": "sse", "url": url}}))
            }
            McpServer::Stdio {
                name,
                command,
                args,
                env,
            } => {
                let mut resolved = Map::new();
                for (k, v) in env {
                    let Some(cap) = SECRET_REF.captures(v) else {
                        resolved.insert(k.clone(), Value::String(v.clone()));
                        continue;
                    };
                    let secret_name = &cap[1];
                    if preview {
                        resolved.insert(
                            k.clone(),
                            Value::String(format!("{MASK} (keychain: {secret_name})")),
                        );
                        continue;
                    }
                    let value = secrets.resolve_secret.and_then(|f| f(secret_name));
                    // SECURITY: a missing credential stops the launch instead of starting with an empty secret.
                    let Some(value) = value else {
                        return Err(format!("The key {secret_name} used by {name} is not in the keychain. Add it in Settings › Keys."));
                    };
                    resolved.insert(k.clone(), Value::String(value));
                }
                servers.push(json!({"name": name, "options": {"type": "stdio", "command": command, "args": args, "env": resolved}}));
            }
        }
    }
    let has_secret_env = config
        .mcp
        .servers
        .iter()
        .any(|s| matches!(s, McpServer::Stdio { env, .. } if env.iter().any(|(_, v)| SECRET_REF.is_match(v))));
    Ok(vec![
        LaunchEnv {
            name: "NEXUS_MCP_SERVERS".into(),
            value: to_js_json(&Value::Array(servers)),
            secret: has_secret_env && !preview,
        },
        LaunchEnv {
            name: "NEXUS_MCP_ALLOWED_TOOLS".into(),
            value: config.mcp.allowed_tools.join(","),
            secret: false,
        },
        LaunchEnv {
            name: "NEXUS_MCP_TOOL_POLICIES".into(),
            value: to_js_json(&config.mcp.policies_value()),
            secret: false,
        },
    ])
}

fn token_env(name: &str, secrets: &LaunchSecrets<'_>, preview: bool) -> Result<LaunchEnv, String> {
    if preview {
        return Ok(LaunchEnv {
            name: name.into(),
            value: format!("{MASK} (new random token each start)"),
            secret: true,
        });
    }
    let token = secrets.gateway_token.clone().unwrap_or_default();
    // SECURITY: the gateway and proxy both refuse tokens under 32 bytes; check here so the error is clear.
    if token.len() < 32 {
        return Err("The gateway token must be at least 32 bytes.".to_string());
    }
    Ok(LaunchEnv {
        name: name.into(),
        value: token,
        secret: true,
    })
}

/// Options an earlier Settings page wrote into the runtime's extra arguments although no `nexus-runtime` ever had
/// them (PR #568, 2026-12-24). The runtime stops at the start with "unexpected argument" when it sees one.
const NEVER_RUNTIME_OPTIONS: &[&str] = &["--gpu-share-pct", "--max-concurrent-models"];

/// The runtime's extra arguments without [`NEVER_RUNTIME_OPTIONS`] and their values, so a settings file that holds
/// one starts again. Every other argument keeps its place.
/// SECURITY: only removes text; nothing is added or rewritten (CWE-88). Mirrors `runtimeArgs` in shared/launch.ts.
fn runtime_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        let name = a.split('=').next().unwrap_or(a);
        if !NEVER_RUNTIME_OPTIONS.contains(&name) {
            out.push(a.clone());
        } else if name == a {
            // The value is the next item, unless that is another option.
            it.next_if(|v| !v.starts_with("--"));
        }
    }
    out
}

/// Builds the launch plan for one service.
/// @param preview when true, never needs secrets and masks them.
pub fn build_launch_plan(
    config: &DesktopConfig,
    service: ServiceKind,
    paths: &LaunchPaths,
    secrets: &LaunchSecrets<'_>,
    preview: bool,
) -> Result<LaunchPlan, String> {
    let svc = config.services.get(service);
    if let Some(flag) = reserved_flag_in(service, &svc.args) {
        return Err(format!(
            "{flag} is set by NEXUS Desktop itself and cannot be added as an argument."
        ));
    }
    let port = svc.port;
    let health_url = format!("http://127.0.0.1:{port}/health");
    let cwd = paths.data_dir.clone();
    match service {
        ServiceKind::Proxy => {
            // The engine state file is the app's own unless the person chose to keep NEXUS Studio's (plan section
            // 5.6); the shell checks a chosen file before every start (it must be a SQLite database of the
            // person's).
            let db_path = config
                .engine_state_path
                .clone()
                .unwrap_or_else(|| join(paths, &["services", "nexus_state.db"]));
            let mut args: Vec<String> = vec![
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                port.to_string(),
                "--db-path".into(),
                db_path,
                "--ollama-url".into(),
                format!("http://127.0.0.1:{}", config.services.ollama_port),
            ];
            // Two upstreams (owner request 2026-11-30): with the native runtime enabled, chat for the models it
            // lists goes there and its models appear in the chat's model list. SECURITY: a loopback URL the app
            // builds from its own validated port (SC-7); the flag is reserved so arguments cannot repoint it.
            if config.services.runtime.enabled {
                args.push("--runtime-url".into());
                args.push(format!("http://127.0.0.1:{}", config.services.runtime.port));
            }
            if config.mock_upstream {
                args.push("--mock-ollama".into());
            }
            args.extend(svc.args.iter().cloned());
            let mut env = Vec::new();
            // SECURITY (NTI-103, NIST AC-5): pass a separate shell-only approver token to nexus-proxy
            // when the supervisor supplies one, never reusing the gateway or MCP gateway tokens.
            if !preview {
                if let Some(t) = secrets.proxy_approver_token.as_deref() {
                    if t.len() < 32
                        || secrets.gateway_token.as_deref() == Some(t)
                        || secrets.approver_token.as_deref() == Some(t)
                    {
                        return Err(
                            "The proxy approver token must be at least 32 bytes and differ from the gateway tokens."
                                .to_string(),
                        );
                    }
                    env.push(LaunchEnv {
                        name: "NEXUS_MCP_NX_APPROVER_TOKEN".into(),
                        value: t.to_string(),
                        secret: true,
                    });
                }
            }
            // NTI-110: agents may ask for browser runs only when the person switched it on. SECURITY: the switch opens
            // the asking alone; the proxy hands requests only to this shell, which holds the approver token above, and
            // each run waits for the person's Start (NIST AC-3, CM-7).
            if config.agent_browser_runs {
                env.push(LaunchEnv {
                    name: "NEXUS_BROWSER_AGENT".into(),
                    value: "1".into(),
                    secret: false,
                });
            }
            if config.services.gateway.enabled {
                let token = token_env("NEXUS_MCP_GATEWAY_TOKEN", secrets, preview)?;
                env.push(LaunchEnv {
                    name: "NEXUS_MCP_GATEWAY_URL".into(),
                    value: format!("http://127.0.0.1:{}", config.services.gateway.port),
                    secret: false,
                });
                env.push(token);
                env.push(LaunchEnv {
                    name: "NEXUS_MCP_TOOL_POLICIES".into(),
                    value: to_js_json(&config.mcp.policies_value()),
                    secret: false,
                });
                // SECURITY: the proxy runs a write-level tool only for names the operator lists in
                // NEXUS_ALLOW_WRITE_TOOLS (exact names, no wildcards). Without this, a tool the person allowed in
                // Settings and approved in the native question still failed with "explicitly unapproved" (friction
                // found by the W6 desktop run). Only tools that are allowed AND saved as "write" are listed;
                // "destructive" tools are never granted here, and every run still asks in a native dialog (CWE-269).
                let writable = write_grants(&config.mcp);
                if !writable.is_empty() {
                    env.push(LaunchEnv {
                        name: "NEXUS_ALLOW_WRITE_TOOLS".into(),
                        value: writable.join(","),
                        secret: false,
                    });
                }
                // SECURITY: NTI-86: a destructive tool is granted to the proxy only when the person set it to "Ask
                // me first", so the gateway holds every call of it until the person approves that exact call in
                // the native dialog (NIST AC-3, OWASP LLM06). The gateway refuses to start with a hold list but no
                // approver token, so the hold cannot silently go missing (fail closed).
                let held = destructive_grants(&config.mcp);
                if !held.is_empty() {
                    env.push(LaunchEnv {
                        name: "NEXUS_ALLOW_DESTRUCTIVE_TOOLS".into(),
                        value: held.join(","),
                        secret: false,
                    });
                }
            }
            Ok(LaunchPlan {
                service,
                program: svc.binary.clone(),
                args,
                env,
                cwd,
                port,
                health_url,
            })
        }
        ServiceKind::Runtime => {
            let models_dir = config
                .model_roots
                .first()
                .cloned()
                .unwrap_or_else(|| join(paths, &["models"]));
            let mut args: Vec<String> = vec![
                "serve".into(),
                "--models-dir".into(),
                models_dir,
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                port.to_string(),
            ];
            args.extend(runtime_args(&svc.args));
            // PC finding 2026-12-13: the runtime lists the NEXUS model library from the folder the person chose in
            // Settings (another drive), not only from `~/.cache/nexus/models`. Set only when chosen; the value is a
            // validated absolute folder path (config.rs model_library_dir_, CWE-22).
            let mut env: Vec<LaunchEnv> = config
                .model_library_dir
                .iter()
                .map(|d| LaunchEnv { name: "NEXUS_LIBRARY_DIR".into(), value: d.clone(), secret: false })
                .collect();
            // PC finding 2026-12-22 (PRC-27): the runtime loads a model's signed speed profile (`<model>.nxn`) only
            // when `NEXUS_NNS_NXN` asks for it, and children never inherit `NEXUS_*` from the app (crate::spawn), so
            // a runtime started here could never show or use one. `auto` names only the file next to the model.
            // SECURITY: a fixed value, not window input. The runtime still verifies the profile's signature against
            // this installation's own key before loading it, refuses anything else, and leaves the gate off until
            // the person sets it after a native confirmation (CWE-345, CWE-347; crates/nexus-runtime/src/nxn.rs).
            env.push(LaunchEnv { name: "NEXUS_NNS_NXN".into(), value: "auto".into(), secret: false });
            // PC finding 2026-12-22 (CSH-PC-3b): a copy of the app started with `--nexus-data-dir` signed a package
            // and the runtime wrote the new publisher key into the person's usual `~/.nexus/share-keys`. Children
            // never inherit `NEXUS_*` from the app (crate::spawn), so the runtime had no other folder to use. A
            // separate data folder now holds its own publisher keys. Not set for the usual data folder, so the
            // keys people already have are still found, and the desktop, the IDE and `nexus-share` keep one
            // publisher identity there.
            // SECURITY: the value is built here from the data folder (absolute, owner-only, CWE-276), never from
            // window input (CWE-73); the runtime creates the key folder and file owner-only and checks that on
            // every load (CWE-732, NIST SC-12). A path, not a credential, so it is not marked secret.
            if paths.separate_data_dir {
                env.push(LaunchEnv { name: "NEXUS_SHARE_KEY_DIR".into(), value: join(paths, &[SHARE_KEYS_DIR]), secret: false });
                // The same copy also joined the peer swarm as the person: same node identity, same consent, same
                // shared packages, same saved hub key (PEER-SWARM-PLAN SWM-20). It now has a swarm folder of its
                // own, which starts like a fresh install: off until someone accepts it there. Nothing is moved,
                // copied or deleted in the usual folder.
                // SECURITY: built from the data folder like the line above (CWE-73). The runtime makes the missing
                // folder readable by its owner only before anything is written into it (CWE-732).
                env.push(LaunchEnv { name: "NEXUS_SWARM_SETTINGS".into(), value: join(paths, &[PEER_SWARM_DIR, "swarm.json"]), secret: false });
            }
            Ok(LaunchPlan {
                service,
                program: svc.binary.clone(),
                args,
                env,
                cwd,
                port,
                health_url,
            })
        }
        ServiceKind::Gateway => {
            // The gateway needs at least one server and one allowed tool, or it refuses to start.
            if config.mcp.servers.is_empty() || config.mcp.allowed_tools.is_empty() {
                return Err("Add at least one MCP server and tool (Tools › Toolkits) before starting the gateway.".to_string());
            }
            let token = token_env("NEXUS_MCP_GATEWAY_TOKEN", secrets, preview)?;
            let gw = gateway_env(config, secrets, preview)?;
            let mut env = vec![
                LaunchEnv {
                    name: "NEXUS_MCP_GATEWAY_HOST".into(),
                    value: "127.0.0.1".into(),
                    secret: false,
                },
                LaunchEnv {
                    name: "NEXUS_MCP_GATEWAY_PORT".into(),
                    value: port.to_string(),
                    secret: false,
                },
                token,
                LaunchEnv {
                    name: "NEXUS_DB_PATH".into(),
                    value: join(paths, &["services", "gateway_state.db"]),
                    secret: false,
                },
            ];
            env.extend(gw);
            env.extend(approval_env(config, secrets, preview)?);
            // SECURITY: the bundled single-executable gateway carries its own Node.js and script; it is set only by
            // the app for a release build's own resource folder, never from settings (CWE-427, CWE-829).
            if let Some(program) = paths.gateway_program.clone() {
                return Ok(LaunchPlan {
                    service,
                    program,
                    args: svc.args.clone(),
                    env,
                    cwd,
                    port,
                    health_url,
                });
            }
            // Otherwise the gateway is a Node.js program: `program` is a Node.js 22.13+ binary and `args[0]` its script.
            let script = paths
                .gateway_script
                .clone()
                .unwrap_or_else(|| join(paths, &["gateway", "gateway.js"]));
            let program = paths
                .node_path
                .clone()
                .unwrap_or_else(|| svc.binary.clone());
            let mut args = vec![script];
            args.extend(svc.args.iter().cloned());
            Ok(LaunchPlan {
                service,
                program,
                args,
                env,
                cwd,
                port,
                health_url,
            })
        }
    }
}

/// The preview shown in Settings: the same plan with secrets masked and nothing resolved.
pub fn launch_preview(
    config: &DesktopConfig,
    service: ServiceKind,
    paths: &LaunchPaths,
) -> Result<LaunchPlan, String> {
    build_launch_plan(config, service, paths, &LaunchSecrets::default(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{default_config, validate_config};

    #[test]
    fn proxy_plan_binds_loopback() {
        let paths = LaunchPaths {
            data_dir: "/data/".into(),
            ..Default::default()
        };
        let plan = launch_preview(&default_config(), ServiceKind::Proxy, &paths).unwrap();
        assert_eq!(plan.args[..4], ["--host", "127.0.0.1", "--port", "11435"]);
        assert_eq!(plan.args[5], "/data/services/nexus_state.db");
        // Real replies by default since 2026-11-29: no --mock-ollama unless the person turns demo replies on.
        assert!(!plan.args.iter().any(|a| a == "--mock-ollama"));
        let mut demo = default_config();
        demo.mock_upstream = true;
        let plan = launch_preview(&demo, ServiceKind::Proxy, &paths).unwrap();
        assert_eq!(plan.args.last().unwrap(), "--mock-ollama");
    }

    /// Desktop chat reaches the native runtime: the proxy gets the runtime's loopback URL only while the runtime
    /// service is enabled, and an argument cannot repoint it (reserved flag).
    #[test]
    fn proxy_gets_the_runtime_upstream_only_when_the_runtime_is_enabled() {
        let paths = LaunchPaths {
            data_dir: "/data/".into(),
            ..Default::default()
        };
        let plan = launch_preview(&default_config(), ServiceKind::Proxy, &paths).unwrap();
        let at = plan.args.iter().position(|a| a == "--runtime-url").unwrap();
        assert_eq!(plan.args[at + 1], "http://127.0.0.1:11436");
        let mut off = default_config();
        off.services.runtime.enabled = false;
        let plan = launch_preview(&off, ServiceKind::Proxy, &paths).unwrap();
        assert!(!plan.args.iter().any(|a| a == "--runtime-url"));
        let mut bad = default_config();
        bad.services.proxy.args = vec!["--runtime-url=http://evil.example".into()];
        assert!(launch_preview(&bad, ServiceKind::Proxy, &paths).is_err());
    }

    /// PC finding 2026-12-22 (CSH-PC-3b, SWM-20): a copy started with `--nexus-data-dir` keeps its publisher keys and
    /// its peer swarm in its own data folder; the usual data folder sets nothing, so the keys in
    /// `~/.nexus/share-keys` and the usual swarm folder are still used.
    #[test]
    fn runtime_of_a_separate_data_folder_keeps_its_own_keys_and_swarm() {
        let usual = LaunchPaths { data_dir: "/data/".into(), ..Default::default() };
        let env_of = |plan: &LaunchPlan, name: &str| plan.env.iter().find(|e| e.name == name).map(|e| (e.value.clone(), e.secret));
        let plan = launch_preview(&default_config(), ServiceKind::Runtime, &usual).unwrap();
        assert_eq!(env_of(&plan, "NEXUS_SHARE_KEY_DIR"), None);
        assert_eq!(env_of(&plan, "NEXUS_SWARM_SETTINGS"), None);
        let separate = LaunchPaths { separate_data_dir: true, ..usual.clone() };
        let plan = launch_preview(&default_config(), ServiceKind::Runtime, &separate).unwrap();
        assert_eq!(env_of(&plan, "NEXUS_SHARE_KEY_DIR"), Some(("/data/share-keys".to_string(), false)));
        assert_eq!(env_of(&plan, "NEXUS_SWARM_SETTINGS"), Some(("/data/peer-swarm/swarm.json".to_string(), false)));
        // Last, after the variables every runtime gets; the model library folder does not change them.
        assert_eq!(plan.env.last().unwrap().name, "NEXUS_SWARM_SETTINGS");
        let windows = LaunchPaths { data_dir: "A:\\nexus-tests\\desk\\".into(), sep: Some('\\'), separate_data_dir: true, ..Default::default() };
        let c = validate_config(&json!({"modelLibraryDir": "A:\\nexus-models"})).unwrap();
        let plan = launch_preview(&c, ServiceKind::Runtime, &windows).unwrap();
        assert_eq!(env_of(&plan, "NEXUS_SHARE_KEY_DIR"), Some(("A:\\nexus-tests\\desk\\share-keys".to_string(), false)));
        assert_eq!(env_of(&plan, "NEXUS_SWARM_SETTINGS"), Some(("A:\\nexus-tests\\desk\\peer-swarm\\swarm.json".to_string(), false)));
        assert_eq!(plan.env.len(), 4);
        // Only the runtime signs packages and joins the swarm: the proxy never gets the variables.
        let proxy = launch_preview(&default_config(), ServiceKind::Proxy, &separate).unwrap();
        assert_eq!(env_of(&proxy, "NEXUS_SHARE_KEY_DIR"), None);
        assert_eq!(env_of(&proxy, "NEXUS_SWARM_SETTINGS"), None);
        // The hub access key is never part of a plan: it is typed in the app and kept by the runtime, or given to a
        // runtime the person starts themselves (`NEXUS_SHARE_HUB_KEY`). The app does not pass its own environment
        // on (crate::netenv::is_dropped_env), so a key in it cannot reach a service by accident (CWE-526).
        assert!(plan.env.iter().all(|e| e.name != "NEXUS_SHARE_HUB_KEY"));
        assert!(crate::netenv::is_dropped_env("NEXUS_SHARE_HUB_KEY") && crate::netenv::is_dropped_env("NEXUS_SHARE_KEY_DIR"));
    }

    /// PC finding 2026-12-13: the chosen model library folder reaches the runtime as NEXUS_LIBRARY_DIR (and only
    /// when chosen); the settings refuse relative or `..` folders, and a change is a confirmed (sensitive) change.
    #[test]
    fn runtime_starts_without_the_two_options_it_never_had() {
        let mut c = validate_config(&json!({})).unwrap();
        c.services.runtime.args =
            ["--max-sessions", "2", "--gpu-share-pct", "50", "--cpu-threads", "4", "--max-concurrent-models=3", "--gpu-share-pct", "--enable-p2p-control"]
                .map(String::from)
                .to_vec();
        let paths = LaunchPaths { data_dir: "/data/".into(), ..Default::default() };
        let plan = launch_preview(&c, ServiceKind::Runtime, &paths).unwrap();
        assert_eq!(plan.args[7..], ["--max-sessions", "2", "--cpu-threads", "4", "--enable-p2p-control"]);
    }

    #[test]
    fn runtime_gets_the_chosen_model_library_folder() {
        let paths = LaunchPaths { data_dir: "/data/".into(), ..Default::default() };
        let plan = launch_preview(&default_config(), ServiceKind::Runtime, &paths).unwrap();
        assert_eq!(plan.env.len(), 1, "only the profile setting without a library folder");
        let c = validate_config(&json!({"modelLibraryDir": "A:\\nexus-models"})).unwrap();
        assert_eq!(c.model_library(std::path::Path::new("/home/me")), std::path::PathBuf::from("A:\\nexus-models"));
        let plan = launch_preview(&c, ServiceKind::Runtime, &paths).unwrap();
        assert_eq!(plan.env.len(), 2);
        assert_eq!((plan.env[0].name.as_str(), plan.env[0].value.as_str()), ("NEXUS_LIBRARY_DIR", "A:\\nexus-models"));
        // PRC-27 (PC 2026-12-22): the runtime is always asked to load a signed profile next to the model; nothing
        // else is added, and without a library folder it is the only variable.
        assert_eq!((plan.env[1].name.as_str(), plan.env[1].value.as_str(), plan.env[1].secret), ("NEXUS_NNS_NXN", "auto", false));
        let plain = launch_preview(&default_config(), ServiceKind::Runtime, &paths).unwrap();
        assert_eq!(plain.env.iter().map(|e| (e.name.as_str(), e.value.as_str())).collect::<Vec<_>>(), vec![("NEXUS_NNS_NXN", "auto")]);
        // Saved only when set, after `tuning` (earlier settings keep their exact form).
        assert_eq!(c.to_value().as_object().unwrap().keys().last().unwrap(), "modelLibraryDir");
        assert!(default_config().to_value().get("modelLibraryDir").is_none());
        assert_eq!(validate_config(&json!({"modelLibraryDir": ""})).unwrap().model_library_dir, None);
        for bad in [json!("models"), json!("/a/../b"), json!("~/x"), json!("/a\u{202e}b"), json!(5), json!("/".repeat(1025))] {
            assert!(validate_config(&json!({"modelLibraryDir": bad})).is_err(), "{bad}");
        }
        let changes = crate::config_diff::config_changes(&default_config(), &c);
        let ch = changes.iter().find(|x| x.path == "modelLibraryDir").unwrap();
        assert!(ch.sensitive && ch.label.contains("A:\\nexus-models"));
        let back = crate::config_diff::config_changes(&c, &default_config());
        assert!(!back.iter().find(|x| x.path == "modelLibraryDir").unwrap().sensitive);
    }

    #[test]
    fn bundled_gateway_program_runs_without_a_script_or_node() {
        let c = validate_config(&json!({"services": {"gateway": {"enabled": true, "args": ["--quiet"]}}, "mcp": {"servers": [{"name": "fx", "type": "stdio", "command": "/bin/echo"}], "allowedTools": ["fx:echo"]}})).unwrap();
        let paths = LaunchPaths {
            data_dir: "/d".into(),
            gateway_script: Some("/res/gateway/gateway.js".into()),
            node_path: Some("/usr/bin/node".into()),
            gateway_program: Some("/res/gateway/nexus-gateway".into()),
            ..Default::default()
        };
        let plan = launch_preview(&c, ServiceKind::Gateway, &paths).unwrap();
        // The single executable is the program; the script and any Node.js path are not used.
        assert_eq!(plan.program, "/res/gateway/nexus-gateway");
        assert_eq!(plan.args, ["--quiet"]);
        assert_eq!(plan.cwd, "/d");
        let without = LaunchPaths {
            gateway_program: None,
            ..paths
        };
        let plan = launch_preview(&c, ServiceKind::Gateway, &without).unwrap();
        assert_eq!(plan.program, "/usr/bin/node");
        assert_eq!(plan.args, ["/res/gateway/gateway.js", "--quiet"]);
    }

    #[test]
    fn gateway_needs_a_secret_from_the_keychain() {
        let c = validate_config(&json!({"services": {"gateway": {"enabled": true}}, "mcp": {"servers": [{"name": "gh", "type": "stdio", "command": "npx", "env": {"GITHUB_TOKEN": "${secret:gh}"}}], "allowedTools": ["gh:issues"]}})).unwrap();
        let paths = LaunchPaths {
            data_dir: "/d".into(),
            ..Default::default()
        };
        let preview = launch_preview(&c, ServiceKind::Gateway, &paths).unwrap();
        assert!(preview
            .env
            .iter()
            .any(|e| e.value.contains("•••• (keychain: gh)")));
        let none = |_: &str| None;
        let secrets = LaunchSecrets {
            gateway_token: Some("t".repeat(64)),
            resolve_secret: Some(&none),
            approver_token: None,
            proxy_approver_token: None,
        };
        let err = build_launch_plan(&c, ServiceKind::Gateway, &paths, &secrets, false).unwrap_err();
        assert_eq!(
            err,
            "The key gh used by gh is not in the keychain. Add it in Settings › Keys."
        );
        let short = LaunchSecrets {
            gateway_token: Some("short".into()),
            resolve_secret: None,
            approver_token: None,
            proxy_approver_token: None,
        };
        assert_eq!(
            build_launch_plan(&c, ServiceKind::Proxy, &paths, &short, false).unwrap_err(),
            "The gateway token must be at least 32 bytes."
        );
    }
}


/// NTI-86: names for the gateway's hold list: allowed tools the person set to "Ask me first". Names with a comma or
/// whitespace are skipped, as in [`write_grants`], so one name can never become two (CWE-74).
pub fn approval_names(mcp: &crate::config::McpConfig) -> Vec<String> {
    mcp.approval_tools
        .iter()
        .filter(|t| mcp.allowed_tools.contains(t))
        .filter(|t| !t.is_empty() && !t.contains(',') && !t.chars().any(char::is_whitespace))
        .cloned()
        .collect()
}

/// NTI-86: destructive tools the proxy may forward: only those held for the person's approval at the gateway.
pub fn destructive_grants(mcp: &crate::config::McpConfig) -> Vec<String> {
    approval_names(mcp)
        .into_iter()
        .filter(|t| mcp.policy(t) == Some(crate::config::ToolRisk::Destructive))
        .collect()
}

/// NTI-86: the gateway's owner-approval settings. Empty when no tool is set to "Ask me first".
/// @throws String when a real launch has no approver token of at least 32 bytes, or it equals the gateway token
/// (the gateway refuses both; checked here so the error is clear, NIST AC-5 separation of duties).
fn approval_env(config: &DesktopConfig, secrets: &LaunchSecrets<'_>, preview: bool) -> Result<Vec<LaunchEnv>, String> {
    let names = approval_names(&config.mcp);
    if names.is_empty() {
        return Ok(vec![]);
    }
    let token = if preview {
        format!("{MASK} (new random token each start)")
    } else {
        let t = secrets.approver_token.clone().unwrap_or_default();
        if t.len() < 32 || secrets.gateway_token.as_deref() == Some(t.as_str()) {
            return Err("The approver token must be at least 32 bytes and differ from the gateway token.".to_string());
        }
        t
    };
    Ok(vec![
        LaunchEnv {
            name: "NEXUS_MCP_APPROVAL_TOOLS".into(),
            value: names.join(","),
            secret: false,
        },
        LaunchEnv {
            name: "NEXUS_MCP_APPROVER_TOKEN".into(),
            value: token,
            secret: true,
        },
    ])
}

/// Tool names the proxy may run at write level: allowed in Settings and saved with the "write" risk level.
/// Names with a comma or whitespace are skipped, so one name can never become two grants (CWE-74).
pub fn write_grants(mcp: &crate::config::McpConfig) -> Vec<String> {
    mcp.allowed_tools
        .iter()
        .filter(|t| mcp.policy(t) == Some(crate::config::ToolRisk::Write))
        .filter(|t| !t.is_empty() && !t.contains(',') && !t.chars().any(char::is_whitespace))
        .cloned()
        .collect()
}

#[cfg(test)]
mod write_grant_tests {
    use super::*;
    use crate::config::{McpConfig, ToolRisk};

    #[test]
    fn only_allowed_write_tools_are_granted() {
        let mcp = McpConfig {
            servers: vec![],
            allowed_tools: vec!["fs:write_file".into(), "fs:read_file".into(), "fs:rm".into(), "bad,name".into()],
            tool_policies: vec![
                ("fs:write_file".into(), ToolRisk::Write),
                ("fs:read_file".into(), ToolRisk::Readonly),
                ("fs:rm".into(), ToolRisk::Destructive),
                ("bad,name".into(), ToolRisk::Write),
                ("not:allowed".into(), ToolRisk::Write),
            ],
            approval_tools: vec![],
        };
        assert_eq!(write_grants(&mcp), vec!["fs:write_file".to_string()]);
    }

    #[test]
    fn ask_me_first_holds_calls_at_the_gateway_and_only_then_grants_destructive_tools() {
        // NTI-86: a destructive tool reaches the proxy's grant list only together with the gateway's hold list and a
        // separate approver token; without "Ask me first" it is never granted.
        let cfg = |approval: &[&str]| {
            crate::config::validate_config(&json!({"services": {"gateway": {"enabled": true}}, "mcp": {
                "servers": [{"name": "fs", "type": "sse", "url": "http://127.0.0.1:1/sse"}],
                "allowedTools": ["fs:read", "fs:write_file", "fs:rm"],
                "toolPolicies": {"fs:read": "readonly", "fs:write_file": "write", "fs:rm": "destructive"},
                "approvalTools": approval}}))
            .unwrap()
        };
        let paths = LaunchPaths {
            data_dir: "/d".into(),
            ..Default::default()
        };
        let env_of = |plan: &LaunchPlan, name: &str| plan.env.iter().find(|e| e.name == name).map(|e| e.value.clone());
        let secrets = |approver: Option<&str>| LaunchSecrets {
            gateway_token: Some("t".repeat(64)),
            resolve_secret: None,
            approver_token: approver.map(str::to_string),
            proxy_approver_token: None,
        };
        let plain = cfg(&[]);
        let proxy = build_launch_plan(&plain, ServiceKind::Proxy, &paths, &secrets(None), false).unwrap();
        assert_eq!(env_of(&proxy, "NEXUS_ALLOW_DESTRUCTIVE_TOOLS"), None);
        let gw = build_launch_plan(&plain, ServiceKind::Gateway, &paths, &secrets(None), false).unwrap();
        assert_eq!(
            env_of(&gw, "NEXUS_MCP_APPROVAL_TOOLS"),
            None,
            "no hold list, no approver token needed"
        );

        let ask = cfg(&["fs:rm", "fs:write_file"]);
        let a = "a".repeat(64);
        let proxy = build_launch_plan(&ask, ServiceKind::Proxy, &paths, &secrets(Some(&a)), false).unwrap();
        assert_eq!(
            env_of(&proxy, "NEXUS_ALLOW_DESTRUCTIVE_TOOLS").as_deref(),
            Some("fs:rm")
        );
        assert_eq!(
            env_of(&proxy, "NEXUS_MCP_APPROVER_TOKEN"),
            None,
            "the proxy never gets the approver token"
        );
        let gw = build_launch_plan(&ask, ServiceKind::Gateway, &paths, &secrets(Some(&a)), false).unwrap();
        assert_eq!(
            env_of(&gw, "NEXUS_MCP_APPROVAL_TOOLS").as_deref(),
            Some("fs:write_file,fs:rm"),
            "allowed-tools order"
        );
        let token = gw.env.iter().find(|e| e.name == "NEXUS_MCP_APPROVER_TOKEN").unwrap();
        assert!(token.secret && token.value == a);
        for bad in [None, Some("short"), Some("t".repeat(64).as_str())] {
            let err = build_launch_plan(&ask, ServiceKind::Gateway, &paths, &secrets(bad), false).unwrap_err();
            assert!(err.contains("approver token"), "{err}");
        }
        let preview = launch_preview(&ask, ServiceKind::Gateway, &paths).unwrap();
        assert!(env_of(&preview, "NEXUS_MCP_APPROVER_TOKEN").unwrap().starts_with(MASK));
    }

    #[test]
    fn proxy_approver_token_only_reaches_proxy_and_must_differ() {
        use crate::config::{default_config, validate_config};
        let paths = LaunchPaths {
            data_dir: "/d".into(),
            ..Default::default()
        };
        let env_of = |plan: &LaunchPlan, name: &str| plan.env.iter().find(|e| e.name == name).map(|e| (e.value.clone(), e.secret));
        let p_tok = "p".repeat(64);
        let secrets = LaunchSecrets {
            gateway_token: Some("t".repeat(64)),
            resolve_secret: None,
            approver_token: Some("a".repeat(64)),
            proxy_approver_token: Some(p_tok.clone()),
        };
        let proxy = build_launch_plan(&default_config(), ServiceKind::Proxy, &paths, &secrets, false).unwrap();
        assert_eq!(env_of(&proxy, "NEXUS_MCP_NX_APPROVER_TOKEN"), Some((p_tok, true)));
        let rt = build_launch_plan(&default_config(), ServiceKind::Runtime, &paths, &secrets, false).unwrap();
        assert_eq!(env_of(&rt, "NEXUS_MCP_NX_APPROVER_TOKEN"), None);
        let gw_cfg = validate_config(&json!({"services": {"gateway": {"enabled": true}}, "mcp": {
            "servers": [{"name": "fs", "type": "sse", "url": "http://127.0.0.1:1/sse"}],
            "allowedTools": ["fs:read"]}}))
        .unwrap();
        let gw = build_launch_plan(&gw_cfg, ServiceKind::Gateway, &paths, &secrets, false).unwrap();
        assert_eq!(env_of(&gw, "NEXUS_MCP_NX_APPROVER_TOKEN"), None);
        let preview = launch_preview(&default_config(), ServiceKind::Proxy, &paths).unwrap();
        assert_eq!(env_of(&preview, "NEXUS_MCP_NX_APPROVER_TOKEN"), None);
        for bad in [
            "short".to_string(),
            "t".repeat(64),
            "a".repeat(64),
        ] {
            let bad_secrets = LaunchSecrets {
                gateway_token: Some("t".repeat(64)),
                resolve_secret: None,
                approver_token: Some("a".repeat(64)),
                proxy_approver_token: Some(bad),
            };
            assert!(
                build_launch_plan(&default_config(), ServiceKind::Proxy, &paths, &bad_secrets, false).is_err()
            );
        }
    }

    /// NTI-110: agents' browser requests: off by default, and the switch reaches the proxy only.
    #[test]
    fn nti110_the_switch_for_agents_browser_runs_reaches_the_proxy_only() {
        use crate::config::{default_config, validate_config};
        let paths = LaunchPaths {
            data_dir: "/d".into(),
            ..Default::default()
        };
        let on = validate_config(&json!({"agentBrowserRuns": true, "services": {"gateway": {"enabled": true}}, "mcp": {
            "servers": [{"name": "fs", "type": "sse", "url": "http://127.0.0.1:1/sse"}], "allowedTools": ["fs:read"]}}))
        .unwrap();
        let has = |cfg: &DesktopConfig, kind: ServiceKind| {
            let plan = launch_preview(cfg, kind, &paths).unwrap();
            plan.env.iter().any(|e| e.name == "NEXUS_BROWSER_AGENT" && e.value == "1" && !e.secret)
        };
        assert!(!has(&default_config(), ServiceKind::Proxy));
        assert!(has(&on, ServiceKind::Proxy));
        assert!(!has(&on, ServiceKind::Runtime) && !has(&on, ServiceKind::Gateway));
    }
}
