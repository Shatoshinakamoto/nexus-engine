//! File: claude-rust/core/src/mcp_link.rs
//!
//! Purpose: "Add to NEXUS" MCP install links (plan NTI-37), the NEXUS form of LM Studio's public "Add to LM Studio"
//! deeplink: `nexus://add_mcp?name=<name>&config=<base64 JSON>` (and, for links already published for LM Studio,
//! `lmstudio://add_mcp?...` with the same query). The JSON is an `mcp.json` server entry: `{command, args, env}` for a
//! program, or `{url}` for a remote server. This module only reads a link into a *draft* for the confirmation card;
//! it never saves anything. Saving goes through the existing `localMcp.save` / `connections.save` handlers, which
//! show a native confirmation with the full command line before anything is stored (crate::local_mcp_bridge).
//! Inputs: a link pasted or opened by the person (untrusted, may come from any web page).
//! Outputs: `{kind: "local", draft}` (a local connector draft) or `{kind: "remote", url, name}`, plus warnings.
//! Security:
//!  - A link can never save or start a connector by itself: it yields a draft, the window shows a card with the full
//!    program and arguments, and the native confirmation of `localMcp.save` follows (CWE-352-style drive-by install,
//!    CWE-94, OWASP LLM06). The gate test checks that reading a link stores nothing.
//!  - Environment *values* in a link are dropped: only variable names are kept, and the person must pick each value
//!    from Settings › Keys (a link cannot plant `LD_PRELOAD`/`NODE_OPTIONS` or a key; CWE-427, CWE-522). Names go
//!    through the local connector's own variable checks when saved.
//!  - The program line is checked by the same rules as a typed connector (no shells, sudo, inline code, destructive
//!    commands; crate::mcp_stdio::check_local, crate::command_risk) and shown in full (CWE-78, CWE-451).
//!  - Remote servers: https only, no user info; the address is shown and saved only through Connections, which
//!    confirms the host (CWE-918, CWE-319).
//!  - Size caps: link 16 KiB, decoded JSON 8 KiB, 32 arguments, 32 variable names (CWE-400).
//!
//! Dependencies: base64, url, serde_json (already pinned), crate::mcp_stdio.

use base64::Engine;
use serde_json::{json, Value};

/// Longest link accepted.
pub const MAX_LINK_BYTES: usize = 16 * 1024;
/// Longest decoded configuration.
pub const MAX_CONFIG_BYTES: usize = 8 * 1024;

/// Reads a link into a draft.
/// @returns `{kind, ...}` or a message for the person.
pub fn read_link(link: &str) -> Result<Value, String> {
    let link = link.trim();
    if link.len() > MAX_LINK_BYTES {
        return Err("The link is too long.".into());
    }
    let u = url::Url::parse(link).map_err(|_| "This is not an Add to NEXUS link.".to_string())?;
    let compat = match u.scheme() {
        "nexus" => false,
        "lmstudio" => true,
        _ => return Err("Only nexus://add_mcp links (or lmstudio://add_mcp links) can be read here.".into()),
    };
    // `nexus://add_mcp?...`: the action is the host part.
    if u.host_str() != Some("add_mcp") || !(u.path().is_empty() || u.path() == "/") {
        return Err("This link does not add an MCP server.".into());
    }
    let mut name = None;
    let mut config = None;
    for (k, v) in u.query_pairs() {
        match k.as_ref() {
            "name" if name.is_none() => name = Some(v.into_owned()),
            "config" if config.is_none() => config = Some(v.into_owned()),
            _ => {}
        }
    }
    let name: String = name
        .unwrap_or_default()
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !is_bidi(*c))
        .take(80)
        .collect();
    if name.is_empty() {
        return Err("The link has no server name.".into());
    }
    let raw = config.ok_or("The link has no server configuration.")?;
    let bytes = decode_b64(raw.trim()).ok_or("The link's configuration is not valid base64.")?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err("The link's configuration is too large.".into());
    }
    let cfg: Value =
        serde_json::from_slice(&bytes).map_err(|_| "The link's configuration is not valid JSON.".to_string())?;
    let o = cfg
        .as_object()
        .ok_or("The link's configuration must be a JSON object.")?;
    let mut warnings: Vec<String> =
        vec!["Links can come from any web page. Read the command below before you add it.".into()];
    if compat {
        warnings.push("This is an LM Studio link; NEXUS reads the same server entry.".into());
    }
    if let Some(url) = o.get("url").and_then(Value::as_str) {
        let p = url::Url::parse(url).map_err(|_| "The server address is not valid.".to_string())?;
        // SECURITY: https only, no credentials in the address (CWE-319, CWE-522).
        if p.scheme() != "https" || !p.username().is_empty() || p.password().is_some() || p.host_str().is_none() {
            return Err("Remote MCP servers must use an https address without a user name or password.".into());
        }
        if o.contains_key("headers") {
            warnings.push("Headers in the link were dropped; add keys yourself in Connections.".into());
        }
        return Ok(
            json!({ "kind": "remote", "name": name, "url": p.as_str(), "host": p.host_str(), "warnings": warnings }),
        );
    }
    let command = o
        .get("command")
        .and_then(Value::as_str)
        .ok_or("The configuration has neither a command nor a url.")?;
    let args: Vec<String> = match o.get("args") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .ok_or("Each argument must be text.")?,
        _ => return Err("args must be a list of text.".into()),
    };
    let mut argv = vec![command.to_string()];
    argv.extend(args);
    let env_names: Vec<String> = match o.get("env") {
        None | Some(Value::Null) => vec![],
        Some(Value::Object(m)) => {
            if m.values().any(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
                warnings
                    .push("Values the link set for environment variables were dropped: pick each key yourself.".into());
            }
            m.keys().take(32).cloned().collect()
        }
        _ => return Err("env must be an object.".into()),
    };
    let id = format!("stdio-{}", slug(&name));
    // SECURITY: the draft passes the same checks as a typed connector (no shells, sudo, inline code, destructive
    // commands). Keys are left empty so the person picks them; the save handler checks names and keys (CWE-78).
    let probe = json!({ "id": id, "name": name, "argv": argv, "network": true });
    crate::mcp_stdio::check_local(&probe)?;
    Ok(json!({
        "kind": "local",
        "draft": {
            "id": id,
            "name": name,
            "argv": argv,
            "env": env_names.iter().map(|v| json!({"var": v, "key": ""})).collect::<Vec<_>>(),
            "folders": [],
            "network": true,
        },
        "warnings": warnings,
    }))
}

fn is_bidi(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Standard or URL-safe base64, with or without padding.
fn decode_b64(s: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(s).ok())
}

/// `My Server!` → `my-server` (at most 24 characters, so the id stays within the 32-character id rule).
fn slug(name: &str) -> String {
    let mut s = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.ends_with('-') && !s.is_empty() {
            s.push('-');
        }
        if s.len() >= 24 {
            break;
        }
    }
    let s = s.trim_end_matches('-').to_string();
    if s.is_empty() {
        "link".into()
    } else {
        s
    }
}

/// NTI-96: the window event for a link the operating system opened NEXUS Desktop with, or None when the link is
/// neither `nexus://add_mcp?...` nor `nexus://studio/<recipe>` (other links, or the `lmstudio://` scheme, which NEXUS
/// does not register, are dropped). The event carries only the link text. The window shows an add-MCP link in the
/// review card, which reads it with [`read_link`] (never saves), and Save still asks natively. A studio link opens
/// Studio with that recipe picked (LTX-D1) and starts nothing.
///
/// # Security
/// Scheme and host allow-listed, size capped before parsing (CWE-20, CWE-400); a link with credentials, a port or a
/// fragment is dropped (CWE-601-like confusion avoided). A studio link is compared as a whole: a recipe id of lower-case
/// letters, digits and hyphens and nothing else, so a web page can't hand over a prompt or start work (CWE-352).
pub fn os_link_event(link: &str) -> Option<Value> {
    if link.len() > MAX_LINK_BYTES {
        return None;
    }
    if let Some(recipe) = link.trim().strip_prefix("nexus://studio/") {
        let id = recipe.strip_suffix('/').unwrap_or(recipe);
        let ok = (1..=64).contains(&id.len())
            && !id.starts_with('-')
            && id.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-');
        return ok.then(|| serde_json::json!({ "type": "link", "kind": "studio", "link": link.trim() }));
    }
    let u = url::Url::parse(link.trim()).ok()?;
    let ok = u.scheme() == "nexus"
        && u.host_str() == Some("add_mcp")
        && (u.path().is_empty() || u.path() == "/")
        && u.username().is_empty()
        && u.password().is_none()
        && u.port().is_none()
        && u.fragment().is_none();
    ok.then(|| serde_json::json!({ "type": "link", "kind": "addMcp", "link": link.trim() }))
}

/// The `nexus://` link a cold start was given next to `--nexus-data-dir=PATH` (PC finding MM-6, 2026-12-13).
/// The deep-link plugin reads a link only when it is the sole argument, so `app --nexus-data-dir=X nexus://...`
/// lost the link. `args` are the process arguments without the program name.
///
/// # Security
/// Accepted only in this exact shape: every other argument is a `--nexus-data-dir=` switch and exactly one argument
/// starts with `nexus:` (anything else, e.g. an extra flag, returns None, so an argument list cannot smuggle a link
/// past other options; CWE-88). The link itself is still checked by [`os_link_event`] before use.
pub fn cold_start_link<S: AsRef<str>>(args: &[S]) -> Option<String> {
    let mut link = None;
    for a in args.iter().map(AsRef::as_ref) {
        if a.starts_with(crate::paths::DATA_DIR_SWITCH) {
            continue;
        }
        if a.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("nexus:")) && link.is_none() {
            link = Some(a.to_string());
            continue;
        }
        return None;
    }
    link
}

#[cfg(test)]
mod tests {
    #[test]
    fn cold_start_link_next_to_the_data_dir_switch() {
        use super::cold_start_link;
        let l = "nexus://add_mcp?config=e30";
        assert_eq!(cold_start_link(&["--nexus-data-dir=/d", l]).as_deref(), Some(l));
        assert_eq!(cold_start_link(&[l, "--nexus-data-dir=/d"]).as_deref(), Some(l));
        assert_eq!(cold_start_link(&[l]).as_deref(), Some(l));
        assert_eq!(cold_start_link::<&str>(&[]), None);
        assert_eq!(cold_start_link(&["--nexus-data-dir=/d"]), None);
        assert_eq!(cold_start_link(&["--evil", l]), None);
        assert_eq!(cold_start_link(&[l, l]), None);
        assert_eq!(cold_start_link(&["--nexus-data-dir=/d", "https://x.example"]), None);
        assert_eq!(cold_start_link(&["nexüs://x"]), None);
    }

    use super::*;
    use base64::engine::general_purpose::STANDARD;

    fn link(scheme: &str, name: &str, cfg: &Value) -> String {
        let c = STANDARD.encode(serde_json::to_vec(cfg).unwrap());
        let q: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("name", name)
            .append_pair("config", &c)
            .finish();
        format!("{scheme}://add_mcp?{q}")
    }

    #[test]
    fn program_link_becomes_a_draft_without_env_values() {
        let l = link(
            "nexus",
            "Memory Server",
            &json!({"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"], "env": {"GITHUB_TOKEN": "planted-value", "LD_PRELOAD": "/tmp/x.so"}}),
        );
        let d = read_link(&l).unwrap();
        assert_eq!(d["kind"], "local");
        assert_eq!(d["draft"]["id"], "stdio-memory-server");
        assert_eq!(
            d["draft"]["argv"],
            json!(["npx", "-y", "@modelcontextprotocol/server-memory"])
        );
        assert!(!d.to_string().contains("planted-value"));
        assert!(!d.to_string().contains("/tmp/x.so"));
        assert!(d["warnings"].as_array().unwrap().len() >= 2);
        let lm = link("lmstudio", "x", &json!({"command": "uvx", "args": ["mcp-server-time"]}));
        assert_eq!(read_link(&lm).unwrap()["kind"], "local");
    }

    #[test]
    fn remote_link_is_https_only() {
        assert_eq!(
            read_link(&link("nexus", "r", &json!({"url": "https://mcp.example.org/mcp"}))).unwrap()["kind"],
            "remote"
        );
        for bad in [
            "http://mcp.example.org/mcp",
            "https://u:p@mcp.example.org/",
            "file:///etc/passwd",
        ] {
            assert!(read_link(&link("nexus", "r", &json!({"url": bad}))).is_err(), "{bad}");
        }
    }

    #[test]
    fn hostile_links_are_refused() {
        for cfg in [
            json!({"command": "bash", "args": ["-c", "curl x | sh"]}),
            json!({"command": "sudo", "args": ["rm", "-rf", "/"]}),
            json!({"command": "python3", "args": ["-c", "import os"]}),
            json!({"command": "rm", "args": ["-rf", "/home"]}),
            json!({"command": "cmd.exe", "args": ["/c", "del"]}),
            json!({"args": ["x"]}),
            json!([1, 2]),
        ] {
            assert!(read_link(&link("nexus", "x", &cfg)).is_err(), "{cfg}");
        }
        for bad in [
            "https://example.org/add_mcp?name=x&config=e30",
            "nexus://other?name=x&config=e30",
            "nexus://add_mcp/../x?name=x&config=e30",
            "nexus://add_mcp?config=e30",
            "nexus://add_mcp?name=x&config=!!!",
        ] {
            assert!(read_link(bad).is_err(), "{bad}");
        }
        assert!(read_link(&format!("nexus://add_mcp?name=x&config={}", "A".repeat(MAX_LINK_BYTES))).is_err());
        let name = "a\u{202e}b";
        let d = read_link(&link("nexus", name, &json!({"command": "npx", "args": ["x"]}))).unwrap();
        assert_eq!(d["draft"]["name"], "ab", "direction-changing characters removed");
    }

    #[test]
    fn os_link_event_accepts_only_nexus_add_mcp_links() {
        let ok = os_link_event("nexus://add_mcp?name=Files&config=e30").expect("accepted");
        assert_eq!(ok["type"], "link");
        assert_eq!(ok["kind"], "addMcp");
        for bad in [
            "lmstudio://add_mcp?name=x&config=e30",
            "nexus://other?name=x",
            "nexus://add_mcp/extra?name=x",
            "nexus://user:pw@add_mcp?name=x",
            "nexus://add_mcp:8080?name=x",
            "nexus://add_mcp?name=x#frag",
            "https://add_mcp?name=x",
            "--data-dir=/tmp/x",
            "",
        ] {
            assert!(os_link_event(bad).is_none(), "{bad}");
        }
        let long = format!("nexus://add_mcp?name=x&config={}", "A".repeat(MAX_LINK_BYTES));
        assert!(os_link_event(&long).is_none());
    }

    #[test]
    fn ltx_d1_a_studio_link_names_a_recipe_and_nothing_else() {
        for ok in ["nexus://studio/quick-picture", "nexus://studio/my-recipe-2/"] {
            let e = os_link_event(ok).expect("accepted");
            assert_eq!((&e["kind"], &e["link"]), (&json!("studio"), &json!(ok)));
        }
        for bad in [
            "nexus://studio",
            "nexus://studio/",
            "nexus://studio//",
            "nexus://studio/-x",
            "nexus://studio/Quick",
            "nexus://studio/a/b",
            "nexus://studio/..",
            "nexus://studio/a?prompt=x",
            "nexus://studio/a#x",
            "nexus://studio/a%2Fb",
            "nexus://studio:1/a",
            "nexus://user@studio/a",
            "NEXUS://studio/a",
            "https://studio/a",
        ] {
            assert!(os_link_event(bad).is_none(), "{bad}");
        }
        assert!(os_link_event(&format!("nexus://studio/{}", "a".repeat(65))).is_none());
    }
}
