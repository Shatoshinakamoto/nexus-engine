//! network -- the node side of the Network page (redesign R6, G-13 "the node's own gateway link";
//! docs/restructure/desktop-visibility-and-redesign.md section 3).
//!
//! Purpose: answer "which gateway does this computer's node work for, how does it reach it, and is it joined?"
//! from what setup wrote in `.env`: the gateway id, the gateway's node address, whether the node reaches it on this
//! computer or through the relay to a remote gateway (overlay `compose.remote-gateway.yml`), and how the gateway's
//! certificate is checked (a pinned SHA-256 fingerprint, a CA file, or the system trust). The shell adds the node's
//! own `/status` (joined or not) from `node_local`. The gateway side of the page (the map) reuses the gateway's
//! admin reads that already exist (`insight`), so nothing new is asked of the gateway here.
//!
//! Inputs and trust boundaries: `.env` is the operator's configuration, written by setup.sh. Every value is checked
//! against an allow-list of its shape before it is shown, and anything else is dropped with a plain note (CWE-20);
//! the address is reduced to scheme, host and port (no user info, path or query; CWE-200), and control characters
//! are never kept (CWE-117). The view renders every value as text (CWE-79).
//! Security: read-only; this module runs nothing and reads no secret (the pin is a public certificate fingerprint,
//! the CA path is only checked for being set).
//! Dependencies: serde only (already in the crate).

use serde::Serialize;
use std::collections::BTreeMap;

/// How this computer's node reaches its gateway, as setup wrote it.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct NodeLink {
    /// False when this setup runs no node (role gateway): the rest is then empty.
    pub has_node: bool,
    /// The gateway's id the node checks on every hello (CWE-345), or empty when missing or malformed.
    pub gateway_id: String,
    /// `scheme://host:port` the node dials, or empty when missing or malformed.
    pub address: String,
    /// "local" (the gateway runs in this setup), "remote" (through this setup's relay to another computer's gateway).
    pub path: String,
    /// "pin" (SHA-256 fingerprint), "ca" (a CA file), "system" (the system's trust) or "none" (plain http).
    pub tls: String,
    /// The pinned fingerprint shortened to its first 16 hex characters, for comparing with the gateway's.
    pub pin_short: String,
    /// This setup's node name, and how many node containers it runs.
    pub node_name: String,
    pub node_scale: u32,
    /// Plain notes about values that were dropped because their shape was wrong.
    pub notes: Vec<String>,
}

fn pairs(env: &str) -> BTreeMap<&str, &str> {
    let mut m = BTreeMap::new();
    for line in env
        .lines()
        .filter(|l| l.len() <= 4096 && !l.trim_start().starts_with('#'))
    {
        if let Some((k, v)) = line.split_once('=') {
            // Last line wins, like Compose.
            m.insert(k.trim(), v.trim().trim_matches('"'));
        }
    }
    m
}

/// A gateway id or node name: 1 to 64 of letters, digits, '.', '_' and '-'.
fn name_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// `http(s)://host[:port][/]` reduced to `scheme://host:port`, or None for anything else (user info, path, query,
/// odd characters). SECURITY: the allow-list keeps credentials or paths in a malformed value off the screen (CWE-200).
pub fn address(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let hostport = rest.strip_suffix('/').unwrap_or(rest);
    if hostport.is_empty() || hostport.len() > 260 {
        return None;
    }
    // An IPv6 literal in brackets, or a name or IPv4 address without one.
    let (host, port) = if let Some(after) = hostport.strip_prefix('[') {
        let (h, tail) = after.split_once(']')?;
        if h.is_empty()
            || !h
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return None;
        }
        let port = match tail {
            "" => default_port,
            t => t
                .strip_prefix(':')?
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)?,
        };
        (format!("[{h}]"), port)
    } else {
        let (h, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p > 0)?),
            None => (hostport, default_port),
        };
        if h.is_empty()
            || h.len() > 253
            || !h
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return None;
        }
        (h.to_ascii_lowercase(), port)
    };
    Some(format!("{scheme}://{host}:{port}"))
}

/// Reads the node's gateway link from `.env`. Never fails: missing or malformed values are left empty with a note.
pub fn link_from_env(env: &str) -> NodeLink {
    let p = pairs(env);
    let get = |k: &str| p.get(k).copied().unwrap_or("");
    let files: Vec<&str> = get("COMPOSE_FILE")
        .split([':', ';'])
        .map(str::trim)
        .collect();
    let scale = get("P2P_NODE_SCALE").parse::<u32>().unwrap_or(1).min(64);
    // setup.sh writes P2P_NODE_SCALE=0 for role gateway (no node).
    let has_node = !env.trim().is_empty() && scale > 0;
    let mut l = NodeLink {
        has_node,
        ..Default::default()
    };
    if !has_node {
        return l;
    }
    l.node_scale = scale;
    let note = |l: &mut NodeLink, s: &str| l.notes.push(s.to_string());

    let id = get("P2P_GATEWAY_ID");
    if name_ok(id) {
        l.gateway_id = id.to_string();
    } else {
        note(
            &mut l,
            "P2P_GATEWAY_ID in .env is missing or not a plain name",
        );
    }
    let name = get("P2P_NODE_NAME");
    if name_ok(name) {
        l.node_name = name.to_string();
    }
    match address(get("P2P_GATEWAY_NODE_URL")) {
        Some(a) => l.address = a,
        None => note(
            &mut l,
            "P2P_GATEWAY_NODE_URL in .env is missing or not a plain http(s)://host:port address",
        ),
    }
    l.path = if files.contains(&"compose.remote-gateway.yml") {
        "remote".into()
    } else {
        "local".into()
    };
    let pin = get("P2P_NODE_TLS_PIN_SHA256").to_ascii_lowercase();
    let pin_ok = pin.len() == 64 && pin.chars().all(|c| c.is_ascii_hexdigit());
    l.tls = if l.address.starts_with("http://") {
        "none".into()
    } else if pin_ok {
        l.pin_short = pin[..16].to_string();
        "pin".into()
    } else if !get("P2P_NODE_TLS_CA_FILE").is_empty() {
        "ca".into()
    } else {
        "system".into()
    };
    if !pin.is_empty() && !pin_ok {
        note(
            &mut l,
            "P2P_NODE_TLS_PIN_SHA256 in .env is not 64 hex characters, so it is not shown",
        );
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_setup_with_a_pin() {
        let env = "COMPOSE_FILE=compose.yml\nP2P_NODE_SCALE=1\nP2P_NODE_NAME=alice-pc\nP2P_GATEWAY_ID=volunteer-gw\n\
                   P2P_GATEWAY_NODE_URL=https://gateway:8090\nP2P_NODE_TLS_PIN_SHA256=ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n";
        let l = link_from_env(env);
        assert!(l.has_node);
        assert_eq!(l.gateway_id, "volunteer-gw");
        assert_eq!(l.address, "https://gateway:8090");
        assert_eq!(l.path, "local");
        assert_eq!(l.tls, "pin");
        assert_eq!(l.pin_short, "abcdef0123456789");
        assert_eq!((l.node_name.as_str(), l.node_scale), ("alice-pc", 1));
        assert!(l.notes.is_empty());
    }

    #[test]
    fn remote_gateway_with_a_ca_file() {
        let env = "COMPOSE_FILE=compose.yml:compose.remote-gateway.yml\nP2P_NODE_SCALE=2\nP2P_GATEWAY_ID=gw.example\n\
                   P2P_GATEWAY_NODE_URL=https://GW.Example.org:8090/\nP2P_NODE_TLS_CA_FILE=/keys/ca.pem\n";
        let l = link_from_env(env);
        assert_eq!(l.path, "remote");
        assert_eq!(l.address, "https://gw.example.org:8090");
        assert_eq!((l.tls.as_str(), l.node_scale), ("ca", 2));
    }

    #[test]
    fn gateway_only_has_no_node() {
        let l = link_from_env("COMPOSE_PROFILES=gateway\nP2P_NODE_SCALE=0\nP2P_GATEWAY_ID=gw\n");
        assert!(!l.has_node);
        assert!(l.gateway_id.is_empty() && l.address.is_empty());
        assert!(!link_from_env("").has_node);
    }

    #[test]
    fn malformed_values_are_dropped_with_a_note() {
        // SECURITY: user info, paths, odd schemes and markup never reach the page (CWE-200, CWE-20).
        let env = "P2P_NODE_SCALE=1\nP2P_GATEWAY_ID=<b>gw</b>\nP2P_GATEWAY_NODE_URL=https://user:pw@gw:8090/x?y\n\
                   P2P_NODE_TLS_PIN_SHA256=zz\n";
        let l = link_from_env(env);
        assert!(l.gateway_id.is_empty() && l.address.is_empty() && l.pin_short.is_empty());
        assert_eq!(l.notes.len(), 3);
        for bad in [
            "ftp://gw:21",
            "https://gw:0",
            "https://gw:99999",
            "https://gw/path",
            "https://",
            "gw:8090",
            "https://[zz]:1",
        ] {
            assert_eq!(address(bad), None, "{bad}");
        }
        assert_eq!(
            address("http://10.0.0.5").as_deref(),
            Some("http://10.0.0.5:80")
        );
        assert_eq!(
            address("https://[fd00::1]:8090").as_deref(),
            Some("https://[fd00::1]:8090")
        );
    }
}
