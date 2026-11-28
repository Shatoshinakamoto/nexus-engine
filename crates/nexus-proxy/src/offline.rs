// =============================================================================
// File: crates/nexus-proxy/src/offline.rs
// Security: NIST SP 800-53 SC-7, CWE-918, CWE-20, CWE-400 (loopback-only offline gate before outbound requests).
// Purpose: The proxy side of the one offline switch (`UNX-SEC-13`,
//          `UNX-SR-18`): the same switch the runtime enforces
//          (`backend_protocol::OfflinePolicyState`, `POST /v1/nexus/offline`)
//          and the desktop supervisor mirrors, enforced here against every
//          outbound connection the proxy can make - the upstream Ollama
//          dialect routes (`/api/*`, `/v1/*`) and the MCP Gateway calls.
//
// Semantics (identical to the runtime's):
//   - `offline_mode == false`: everything behaves as before.
//   - `offline_mode == true`: only loopback targets (127.0.0.0/8, `::1`,
//     `localhost`) may be reached - local backends keep working, nothing
//     leaves the machine. The runtime's `allow_lan_p2p` flag is carried here
//     with the same shape so the switch stays one switch; the proxy has no
//     LAN P2P transport yet (`NX-P`), so it is stored and reported, not
//     enforced, until that transport lands.
//   - Every refused attempt increments `blocked_outbound_attempts` and emits
//     a sanitised `offline.blocked` event on `GET /nexus/events` - the
//     counter is readable through the API (`GET /nexus/offline`), which is
//     the task's "state is readable through the API" requirement.
//
// The runtime process keeps being the source of truth for its own switch;
// the proxy holds the same shape so both can be flipped by the same owner
// configuration. This module does not fetch the runtime's state: with no
// runtime reachable, the proxy must still enforce its own switch (fail
// closed), not inherit openness from an absent process.
//
// Security posture:
//   - CWE-918 / SSRF class: the offline gate is checked before any outbound
//     request is built, on the URL string the request would use.
//   - CWE-20: the policy only ever flips through the bounded POST handler;
//     the counter is process-local state, never parsed from input.
//   - CWE-400: the blocked counter saturates instead of overflowing.
// =============================================================================

//! Proxy-side offline switch enforcement (`UNX-SEC-13`).

use serde::{Deserialize, Serialize};

/// The proxy's offline policy. Same field names as the runtime's
/// `OfflinePolicyState` minus the runtime-only internals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyOfflinePolicy {
    /// When true, only loopback targets may be reached.
    pub offline_mode: bool,
    /// Carried for switch parity with the runtime (`NX-P` will enforce it).
    pub allow_lan_p2p: bool,
    /// Outbound attempts refused since process start (saturating).
    pub blocked_outbound_attempts: u64,
}

impl Default for ProxyOfflinePolicy {
    fn default() -> Self {
        Self {
            offline_mode: false,
            allow_lan_p2p: false,
            blocked_outbound_attempts: 0,
        }
    }
}

impl ProxyOfflinePolicy {
    /// True when the host part of `url` is loopback: `localhost`, any
    /// `127.0.0.0/8` address, or `::1`. Checks both the raw authority host
    /// (before WHATWG URL IP normalization) and the parsed host, so
    /// lookalike domains (`127.0.0.1.evil.com`, `localhosty`) and
    /// non-canonical IPv4 spellings (`0x7f000001`, `0177.0.0.1`, `2130706433`)
    /// are never treated as loopback (`CWE-918`, `UNX-SEC-13`).
    pub fn is_loopback_url(url: &str) -> bool {
        // SECURITY (`CWE-918`): inspect the raw authority before `Url::parse`
        // so WHATWG hex/octal/integer IPv4 normalization (e.g. `0x7f000001` ->
        // `127.0.0.1`) cannot smuggle non-canonical hosts through loopback checks.
        let Some((_, rest)) = url.split_once("://") else {
            return false;
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        let raw_host = if host_port.starts_with('[') {
            let Some(end) = host_port.find(']') else {
                return false;
            };
            &host_port[..=end]
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        let raw_ok = if raw_host.eq_ignore_ascii_case("localhost") || raw_host == "[::1]" {
            true
        } else {
            let mut octets = raw_host.split('.');
            let parts: Vec<&str> = octets.by_ref().collect();
            parts.len() == 4
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.bytes().all(|b| b.is_ascii_digit())
                        && (p.len() == 1 || !p.starts_with('0'))
                        && p.parse::<u8>().is_ok()
                })
                && parts[0] == "127"
        };
        if !raw_ok {
            return false;
        }
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return false;
        };
        let host = parsed.host_str().unwrap_or("");
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        let Some(ip) = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .ok()
        else {
            return false;
        };
        match ip {
            std::net::IpAddr::V4(v4) => v4.octets()[0] == 127,
            std::net::IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::LOCALHOST,
        }
    }

    /// Decides whether an outbound request to `url` may proceed. `Ok(())`
    /// when allowed; `Err(reason)` with a fixed, host-only message when the
    /// offline switch blocks it (the reason never echoes query strings or
    /// paths - only the host).
    pub fn check_outbound(&self, url: &str) -> Result<(), String> {
        if !self.offline_mode {
            return Ok(());
        }
        if Self::is_loopback_url(url) {
            return Ok(());
        }
        let host = reqwest::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.chars().take(64).collect::<String>()))
            .unwrap_or_else(|| "unparsed".to_string());
        Err(format!(
            "offline mode: outbound connection to '{host}' refused (loopback only)"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_off_allows_everything() {
        let p = ProxyOfflinePolicy::default();
        assert!(p.check_outbound("http://127.0.0.1:11434/api/tags").is_ok());
        assert!(p
            .check_outbound("https://gateway.example.com/v1/tools")
            .is_ok());
        assert!(p
            .check_outbound("http://192.168.1.10:11434/api/pull")
            .is_ok());
    }

    #[test]
    fn offline_on_allows_only_loopback() {
        let p = ProxyOfflinePolicy {
            offline_mode: true,
            ..Default::default()
        };
        for ok in [
            "http://127.0.0.1:11434/api/tags",
            "http://localhost:11434/v1/models",
            "http://127.9.9.9:8080/api/pull",
            "http://[::1]:11434/api/show",
            "http://LOCALHOST:11434/api/ps",
        ] {
            assert!(p.check_outbound(ok).is_ok(), "{ok}");
        }
        for blocked in [
            "https://gateway.example.com/v1/tools",
            "http://192.168.1.10:11434/api/pull",
            "http://[fe80::1]:11434/api/tags",
            "http://0x7f000001/api/tags",
            "not a url",
        ] {
            let err = p.check_outbound(blocked).expect_err(blocked);
            assert!(err.contains("offline mode"), "{blocked}");
            assert!(err.contains("loopback only"), "{blocked}");
        }
    }

    #[test]
    fn refusal_message_never_echoes_the_path_or_query() {
        let p = ProxyOfflinePolicy {
            offline_mode: true,
            ..Default::default()
        };
        let err = p
            .check_outbound("https://evil.example.com/v1/tools?token=SECRET&x=/etc/passwd")
            .expect_err("blocked");
        assert!(!err.contains("SECRET"), "{err}");
        assert!(!err.contains("passwd"), "{err}");
        assert!(err.contains("evil.example.com"));
    }

    #[test]
    fn loopback_detection_is_strict() {
        assert!(ProxyOfflinePolicy::is_loopback_url("http://localhost/x"));
        assert!(ProxyOfflinePolicy::is_loopback_url("http://127.0.0.1/x"));
        assert!(ProxyOfflinePolicy::is_loopback_url("http://127.255.0.7/x"));
        assert!(ProxyOfflinePolicy::is_loopback_url("http://[::1]/x"));
        assert!(!ProxyOfflinePolicy::is_loopback_url(
            "http://127.0.0.1.evil.com/x"
        ));
        assert!(!ProxyOfflinePolicy::is_loopback_url("http://localhosty/x"));
        assert!(!ProxyOfflinePolicy::is_loopback_url("file:///etc/passwd"));
        assert!(!ProxyOfflinePolicy::is_loopback_url(""));
    }

    #[test]
    fn allow_lan_p2p_is_carried_but_not_yet_enforced_here() {
        // The proxy has no LAN P2P transport; the flag is carried for switch
        // parity and reported, and the loopback rule does not depend on it.
        let p = ProxyOfflinePolicy {
            offline_mode: true,
            allow_lan_p2p: true,
            blocked_outbound_attempts: 0,
        };
        assert!(p.check_outbound("http://192.168.1.10:5001/x").is_err());
        assert!(p.check_outbound("http://127.0.0.1:5001/x").is_ok());
    }
}
