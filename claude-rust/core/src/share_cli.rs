// =============================================================================
// File: claude-rust/core/src/share_cli.rs
// Purpose: `nexus share ...`, the community sharing hub's front door in the main NEXUS CLI (community sharing hub
//          plan row CSH-11, docs/commands/nexus-share-cli.md). Network actions go to the local runtime's routes
//          (`/v1/nexus/swarm/share/{status,seed,fetch}`, CSH-11); every packaging, signing, search and fit action is
//          handed to the `nexus-share` tool (crate nexus-share in the engine workspace), found next to this program
//          or on PATH, with the arguments passed as a list (no shell).
// Inputs / trust boundaries: command-line arguments (local user); the runtime's answers (local process, bounded);
//          a manifest file the user names (sent as text; the runtime verifies it).
// Outputs: the runtime's JSON answers or the nexus-share tool's output; exit codes 0 ok, 1 refused/failed, 2 usage.
// Security controls:
//   - CWE-78 / OWASP A03: the helper tool is started with an argument list, never through a shell.
//   - CWE-319 / CWE-522: the bearer key (NEXUS_API_KEY, never a flag, never printed) is sent only to a loopback
//     http address or an https address; any other runtime URL is refused before a request is made.
//   - CWE-400: manifest files are capped at 256 KiB before reading the rest; answers are capped at 1 MiB; requests
//     time out.
//   - CWE-22: seed takes a plain package folder name, checked here and again by the runtime.
// Dependencies: reqwest + tokio (workspace, already used by the CLI), serde_json, url.
// =============================================================================

//! `nexus share`: community packages from the main NEXUS CLI.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Largest manifest file sent (nexus-share `MAX_MANIFEST`).
const MAX_MANIFEST: u64 = 256 * 1024;
/// Largest runtime answer read.
const MAX_ANSWER: usize = 1 << 20;
/// Default local runtime address.
const DEFAULT_RUNTIME: &str = "http://127.0.0.1:11435";

/// Help text.
pub fn usage() -> &'static str {
    "usage: nexus share <command> [options]\n\
     \n\
     Network (through the local NEXUS runtime; needs share_community on in swarm.json):\n\
     \x20 status                         seeding store use, packages ready to seed, installed packages, last fetch\n\
     \x20 seed NAME                      seed the package folder swarm/share/packages/NAME\n\
     \x20 fetch MANIFEST.json            fetch a package from community seeders by its signed manifest\n\
     \x20   --runtime URL                runtime address (default http://127.0.0.1:11435; loopback http or https)\n\
     \x20   environment: NEXUS_API_KEY   the runtime's management key (never stored or printed)\n\
     \n\
     Local (handed to the nexus-share tool): pack, verify, install, inspect-lora, profile, fit, cid, index-add,\n\
     index-merge, search, show, snapshot, preview, lease, availability, vote, votes, away, recruit.\n\
     `nexus share help-tool` shows its help.\n"
}

/// Runs `nexus share` with `args` (after `share`). Returns the exit code.
pub fn cli_main(args: &[String]) -> u8 {
    let Some(cmd) = args.first().map(String::as_str) else {
        eprint!("{}", usage());
        return 2;
    };
    match cmd {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            0
        }
        "status" | "seed" | "fetch" => match network(cmd, &args[1..]) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err((code, e)) => {
                eprintln!("nexus share: {e}");
                code
            }
        },
        "help-tool" => run_tool(&["--help".to_string()]),
        _ if TOOL_COMMANDS.contains(&cmd) => run_tool(args),
        _ => {
            eprintln!("nexus share: unknown command {cmd:?}");
            eprint!("{}", usage());
            2
        }
    }
}

/// Commands handed to the nexus-share tool unchanged.
const TOOL_COMMANDS: &[&str] = &[
    "pack",
    "verify",
    "install",
    "inspect-lora",
    "profile",
    "fit",
    "cid",
    "index-add",
    "index-merge",
    "search",
    "show",
    "snapshot",
    "preview",
    "lease",
    "availability",
    "vote",
    "votes",
    "away",
    "recruit",
];

/// The nexus-share tool: beside this program first, else on PATH.
fn tool_path() -> PathBuf {
    let name = if cfg!(windows) {
        "nexus-share.exe"
    } else {
        "nexus-share"
    };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Starts the nexus-share tool with `args`, sharing this terminal.
///
/// # Security
/// Argument list, no shell (CWE-78).
fn run_tool(args: &[String]) -> u8 {
    match std::process::Command::new(tool_path()).args(args).status() {
        Ok(s) => s.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
        Err(_) => {
            eprintln!(
                "nexus share: the nexus-share tool was not found (build it with `cargo build -p nexus-share` in the engine)"
            );
            1
        }
    }
}

type CliErr = (u8, String);

/// True for a plain package folder name (same rule as the runtime route).
pub fn plain_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 100
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Checks the runtime URL: loopback `http` or any `https`, no user info.
///
/// # Security
/// The management key goes only where it cannot be read on the wire by others (CWE-319, CWE-522).
pub fn runtime_url(s: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(s).map_err(|_| "--runtime is not a URL".to_string())?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err("--runtime must not carry a user name or password".into());
    }
    let loopback = match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => Err("--runtime must be a loopback http address or an https address".into()),
    }
}

/// Reads a manifest file, refusing more than 256 KiB.
pub fn read_manifest(p: &Path) -> Result<String, String> {
    let f = std::fs::File::open(p).map_err(|_| format!("cannot read {}", p.display()))?;
    let mut s = String::new();
    // SECURITY: bounded read (CWE-400).
    f.take(MAX_MANIFEST + 1)
        .read_to_string(&mut s)
        .map_err(|_| "the manifest is not UTF-8 text".to_string())?;
    if s.len() as u64 > MAX_MANIFEST {
        return Err("the manifest is larger than 256 KiB".into());
    }
    Ok(s)
}

/// Builds the request (method, path, body) for a network command.
pub fn plan(
    cmd: &str,
    rest: &[String],
) -> Result<(String, Option<serde_json::Value>, String), CliErr> {
    let mut runtime = DEFAULT_RUNTIME.to_string();
    let mut pos: Vec<&String> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--runtime" => {
                runtime = it
                    .next()
                    .cloned()
                    .ok_or((2, "--runtime needs a value".to_string()))?
            }
            s if s.starts_with("--") => return Err((2, format!("unknown option {s}"))),
            _ => pos.push(a),
        }
    }
    runtime_url(&runtime).map_err(|e| (2, e))?;
    let base = runtime.trim_end_matches('/').to_string();
    match (cmd, pos.as_slice()) {
        ("status", []) => Ok((
            format!("{base}/v1/nexus/swarm/share/status"),
            None,
            "GET".into(),
        )),
        ("seed", [name]) => {
            if !plain_name(name) {
                return Err((
                    2,
                    "NAME must be a plain folder name in swarm/share/packages".into(),
                ));
            }
            Ok((
                format!("{base}/v1/nexus/swarm/share/seed"),
                Some(serde_json::json!({"package": name})),
                "POST".into(),
            ))
        }
        ("fetch", [file]) => {
            let m = read_manifest(Path::new(file.as_str())).map_err(|e| (1, e))?;
            Ok((
                format!("{base}/v1/nexus/swarm/share/fetch"),
                Some(serde_json::json!({"manifest": m})),
                "POST".into(),
            ))
        }
        _ => Err((
            2,
            format!("wrong arguments for {cmd}; see `nexus share --help`"),
        )),
    }
}

fn network(cmd: &str, rest: &[String]) -> Result<String, CliErr> {
    let (url, body, method) = plan(cmd, rest)?;
    let key = std::env::var("NEXUS_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    // SECURITY: the shared local client: this computer only, no proxy, no redirects (CWE-200, CWE-601, CWE-918).
    let client = crate::local_http::LocalClient::new(|b| {
        b.timeout(Duration::from_secs(30)).user_agent("NEXUS-share-cli")
    })
    .map_err(|_| (1, "the network client could not start".to_string()))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| (1, "could not start".to_string()))?;
    rt.block_on(async {
        let mut req = if method == "GET" {
            client.get(&url)
        } else {
            client.post(&url)
        }
        .map_err(|e| (2, e.to_string()))?;
        if let Some(k) = key {
            req = req.bearer_auth(k);
        }
        if let Some(b) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(b.to_string());
        }
        let mut r = req
            .send()
            .await
            .map_err(|_| (1, "the NEXUS runtime did not answer".to_string()))?;
        let status = r.status().as_u16();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(c) = r
            .chunk()
            .await
            .map_err(|_| (1, "the answer was cut off".to_string()))?
        {
            // SECURITY: bounded answer (CWE-400).
            if buf.len() + c.len() > MAX_ANSWER {
                return Err((1, "the answer is too large".to_string()));
            }
            buf.extend_from_slice(&c);
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        match status {
            200 | 202 => Ok(text),
            401 | 403 => Err((
                1,
                "the runtime refused the key (set NEXUS_API_KEY to its management key)".into(),
            )),
            _ => Err((1, format!("the runtime answered {status}: {text}"))),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_url_rules() {
        assert!(runtime_url("http://127.0.0.1:11435").is_ok());
        assert!(runtime_url("http://localhost:11435").is_ok());
        assert!(runtime_url("http://[::1]:11435").is_ok());
        assert!(runtime_url("https://node.example:443").is_ok());
        assert!(runtime_url("http://192.168.1.5:11435").is_err());
        assert!(runtime_url("http://user:pw@127.0.0.1:1").is_err());
        assert!(runtime_url("ftp://127.0.0.1").is_err());
    }

    #[test]
    fn plans_routes_and_refuses_bad_input() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (u, b, m) = plan("status", &[]).unwrap();
        assert_eq!(
            (u.as_str(), b, m.as_str()),
            (
                "http://127.0.0.1:11435/v1/nexus/swarm/share/status",
                None,
                "GET"
            )
        );
        let (u, b, _) = plan("seed", &s(&["my-lora"])).unwrap();
        assert!(u.ends_with("/share/seed"));
        assert_eq!(b.unwrap()["package"], "my-lora");
        assert_eq!(plan("seed", &s(&["../x"])).unwrap_err().0, 2);
        assert_eq!(
            plan("seed", &s(&["a", "--runtime", "http://10.0.0.1:1"]))
                .unwrap_err()
                .0,
            2
        );
        assert_eq!(
            plan("fetch", &s(&["/no/such/manifest.json"]))
                .unwrap_err()
                .0,
            1
        );
        assert_eq!(plan("status", &s(&["--bogus"])).unwrap_err().0, 2);
        let d = std::env::temp_dir().join(format!("nexus_share_cli_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("m.json"), "{\"a\":1}").unwrap();
        let (_, b, _) = plan("fetch", &s(&[d.join("m.json").to_str().unwrap()])).unwrap();
        assert_eq!(b.unwrap()["manifest"], "{\"a\":1}");
        std::fs::write(d.join("big.json"), vec![b'x'; 300 * 1024]).unwrap();
        assert!(read_manifest(&d.join("big.json")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_commands_are_usage_errors() {
        assert_eq!(cli_main(&["bogus".to_string()]), 2);
        assert_eq!(cli_main(&[]), 2);
        assert_eq!(cli_main(&["--help".to_string()]), 0);
    }
}
