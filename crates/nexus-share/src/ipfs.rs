// =============================================================================
// File: crates/nexus-share/src/ipfs.rs
// Purpose: optional public IPFS for community packages (plan rows CSH-20 / CSH-21, decisions CSH-D1 / CSH-D2):
//          the settings, URLs and parsers for (a) Delegated Routing V1 (`/routing/v1/providers/{cid}`) to find
//          HTTP trustless gateways that hold a CID, (b) trustless gateway CAR requests, (c) the IPFS Pinning Service
//          API and (d) a local Kubo node's RPC (`dag/import`, `routing/provide`). This file has NO network code
//          (sans-IO); nexus-runtime's share_ipfs.rs does the HTTP calls with these values.
// Inputs / trust boundaries: environment settings (local, owner), routing answers and gateway CAR bytes (UNTRUSTED,
//          from the internet). Content from a gateway is never trusted: the runtime installs it with
//          `publish::install`, which verifies every block hash, the signed root and every file.
// Outputs: validated base URLs, request URLs/bodies, and the gateway list parsed from a routing answer.
// Security controls:
//   - Off by default (CSH-D2, CWE-636): nothing here is used unless `NEXUS_SHARE_IPFS=on`; the runtime also
//     refuses while Offline Mode is on (NIST SC-7).
//   - CWE-918 (SSRF): routers, gateways and the pinning service must be `https://` public host names without
//     credentials or ports (manifest::https_url_ok), or plain `http://` on loopback only (the person's own Kubo
//     gateway or pinning proxy). Gateways learned from a routing answer must be DNS names on port 443 with TLS;
//     IP-literal addresses are dropped so a router cannot point the node at private networks.
//   - CWE-20 / CWE-400: routing answers are capped (1 MiB, 200 providers, 16 gateways kept); CIDs are re-parsed
//     before they are placed in a URL path; pin names are allow-listed.
//   - CWE-522 / CWE-532: the pinning token is read from `NEXUS_SHARE_PINNING_TOKEN` only when a request is made and
//     is never part of the settings struct, its Debug output or any status answer.
// Dependencies: serde_json (routing answers), crate::cid (CID parsing), crate::manifest (https URL rule).
// =============================================================================

//! Optional public IPFS: settings and sans-IO request/answer helpers.

use serde_json::{json, Value};

use crate::cid::Cid;

/// Main switch (`on`, `1`, `true`); anything else keeps IPFS off.
pub const SWITCH_ENV: &str = "NEXUS_SHARE_IPFS";
/// Comma-separated Delegated Routing V1 endpoints (`none` for no routing).
pub const ROUTERS_ENV: &str = "NEXUS_SHARE_IPFS_ROUTERS";
/// Comma-separated trustless gateways (`none` for routing-found gateways only).
pub const GATEWAYS_ENV: &str = "NEXUS_SHARE_IPFS_GATEWAYS";
/// The person's own Kubo RPC address (loopback only), e.g. `http://127.0.0.1:5001`.
pub const KUBO_ENV: &str = "NEXUS_SHARE_IPFS_KUBO";
/// The person's pinning service (IPFS Pinning Service API base URL).
pub const PINNING_URL_ENV: &str = "NEXUS_SHARE_PINNING_URL";
/// The pinning service access token (read only when pinning; never stored in settings).
pub const PINNING_TOKEN_ENV: &str = "NEXUS_SHARE_PINNING_TOKEN";
/// Default router (public, run by the IPFS project; checked 2026-12-21, plan sec 7.1).
pub const DEFAULT_ROUTER: &str = "https://delegated-ipfs.dev";
/// Default trustless gateway (public, run by the IPFS project).
pub const DEFAULT_GATEWAY: &str = "https://trustless-gateway.link";
/// Largest routing answer read.
pub const MAX_ROUTING_BYTES: usize = 1 << 20;
/// Gateways kept from one routing answer.
pub const MAX_FOUND_GATEWAYS: usize = 16;
/// The `Accept` header for a trustless CAR answer.
pub const CAR_ACCEPT: &str = "application/vnd.ipld.car;version=1;order=dfs;dups=n";

/// IPFS settings (no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpfsConfig {
    pub enabled: bool,
    pub routers: Vec<String>,
    pub gateways: Vec<String>,
    pub kubo_rpc: Option<String>,
    pub pinning_url: Option<String>,
}

/// True for `http://` on a loopback host with a port (`127.0.0.1`, `localhost`, `[::1]`), no credentials.
pub fn loopback_http_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("http://") else {
        return false;
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let port = ["127.0.0.1:", "localhost:", "[::1]:"]
        .iter()
        .find_map(|h| auth.strip_prefix(h));
    // SECURITY: loopback only, explicit numeric port, no user-info, no control characters (CWE-918).
    u.len() <= 2048
        && !u.chars().any(|c| c.is_control() || c == ' ')
        && port
            .is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// True for an `https://` URL whose host is a DNS name (strict https rule, and the last label has a letter, so
/// IP literals such as `https://10.0.0.1` are refused).
pub fn https_dns_ok(u: &str) -> bool {
    let host = u
        .strip_prefix("https://")
        .and_then(|r| r.split(['/', '?', '#']).next())
        .unwrap_or("");
    // SECURITY: no IP literals, so settings and routers cannot aim at private address ranges (CWE-918).
    crate::manifest::https_url_ok(u)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// True for a router, gateway or pinning base URL the settings may hold.
pub fn base_url_ok(u: &str) -> bool {
    https_dns_ok(u) || loopback_http_ok(u)
}

fn list(
    get: &dyn Fn(&str) -> Option<String>,
    key: &str,
    default: &str,
) -> Result<Vec<String>, String> {
    let raw = get(key).unwrap_or_else(|| default.to_string());
    if raw.trim().eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let u = part.trim_end_matches('/').to_string();
        // SECURITY: an invalid entry fails closed rather than being skipped silently (CWE-636).
        if !base_url_ok(&u) {
            return Err(format!("bad_ipfs_url:{key}"));
        }
        if !out.contains(&u) && out.len() < 8 {
            out.push(u);
        }
    }
    Ok(out)
}

impl IpfsConfig {
    /// Settings from the process environment.
    ///
    /// # Errors
    /// `bad_ipfs_url:<variable>` when a URL is not allowed.
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(&|k| std::env::var(k).ok())
    }

    /// Settings from a variable lookup (tests pass a map).
    ///
    /// # Errors
    /// `bad_ipfs_url:<variable>`.
    pub fn from_vars(get: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let enabled = get(SWITCH_ENV)
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "on" | "1" | "true"));
        let one = |key: &str, ok: fn(&str) -> bool| -> Result<Option<String>, String> {
            match get(key).map(|v| v.trim().trim_end_matches('/').to_string()) {
                None => Ok(None),
                Some(v) if v.is_empty() => Ok(None),
                Some(v) if ok(&v) => Ok(Some(v)),
                Some(_) => Err(format!("bad_ipfs_url:{key}")),
            }
        };
        Ok(IpfsConfig {
            enabled,
            routers: list(get, ROUTERS_ENV, DEFAULT_ROUTER)?,
            gateways: list(get, GATEWAYS_ENV, DEFAULT_GATEWAY)?,
            // SECURITY: the RPC can change the node, so only a loopback Kubo is accepted (CWE-918, NIST AC-3).
            kubo_rpc: one(KUBO_ENV, loopback_http_ok)?,
            pinning_url: one(PINNING_URL_ENV, base_url_ok)?,
        })
    }

    /// A status object without secrets (whether a pinning token is set is a yes/no only).
    pub fn status(&self, token_set: bool) -> Value {
        json!({
            "enabled": self.enabled,
            "routers": self.routers,
            "gateways": self.gateways,
            "kubo_rpc": self.kubo_rpc,
            "pinning_url": self.pinning_url,
            "pinning_token_set": token_set,
        })
    }
}

/// Re-parses `cid` so only a canonical CID text reaches a URL path or query (CWE-20).
///
/// # Errors
/// `bad_cid`.
pub fn cid_text(cid: &str) -> Result<String, String> {
    Cid::parse(cid)
        .map(|c| c.to_string())
        .map_err(|_| "bad_cid".into())
}

/// `GET` URL of a Delegated Routing V1 providers lookup.
///
/// # Errors
/// `bad_cid`.
pub fn providers_url(router: &str, cid: &str) -> Result<String, String> {
    Ok(format!("{router}/routing/v1/providers/{}", cid_text(cid)?))
}

/// `GET` URL of a trustless gateway CAR answer (send [`CAR_ACCEPT`] as `Accept`).
///
/// # Errors
/// `bad_cid`.
pub fn car_url(gateway: &str, cid: &str) -> Result<String, String> {
    Ok(format!(
        "{gateway}/ipfs/{}?format=car&dag-scope=all",
        cid_text(cid)?
    ))
}

/// One multiaddr as an `https://host` gateway base, or None (IP literals, other ports, no TLS are dropped).
fn multiaddr_https(ma: &str) -> Option<String> {
    let p: Vec<&str> = ma.split('/').collect();
    // /dns|dns4|dns6/<host>/tcp/443/https  or  /dns.../<host>/tcp/443/tls/http  (optionally /tls/sni/<host>/http)
    if p.len() < 6
        || !p[0].is_empty()
        || !matches!(p[1], "dns" | "dns4" | "dns6")
        || p[3] != "tcp"
        || p[4] != "443"
    {
        return None;
    }
    let tail = &p[5..];
    let tls = tail == ["https"]
        || tail == ["tls", "http"]
        || (tail.len() == 4 && tail[0] == "tls" && tail[1] == "sni" && tail[3] == "http");
    let url = format!("https://{}", p[2].to_ascii_lowercase());
    // SECURITY: DNS host names only, through the strict https rule (no IP literals, credentials or ports) (CWE-918).
    (tls && https_dns_ok(&url)).then_some(url)
}

/// Parses a Delegated Routing V1 providers answer and returns the HTTP trustless gateways it names.
///
/// Accepts the current schema (`Protocols` array) and the older one (`Protocol` string).
///
/// # Errors
/// `routing_too_large`, `bad_routing_answer`.
pub fn parse_providers(body: &[u8]) -> Result<Vec<String>, String> {
    if body.len() > MAX_ROUTING_BYTES {
        return Err("routing_too_large".into());
    }
    // SECURITY: parsed as data only (CWE-20); unknown fields ignored, sizes capped.
    let v: Value = serde_json::from_slice(body).map_err(|_| "bad_routing_answer")?;
    let Some(list) = v.get("Providers").and_then(Value::as_array) else {
        // An empty answer may be `{"Providers": null}`.
        return if v.get("Providers").is_some_and(Value::is_null) {
            Ok(Vec::new())
        } else {
            Err("bad_routing_answer".into())
        };
    };
    let mut out: Vec<String> = Vec::new();
    for p in list.iter().take(200) {
        let protos: Vec<&str> = match (p.get("Protocols"), p.get("Protocol")) {
            (Some(Value::Array(a)), _) => a.iter().filter_map(Value::as_str).collect(),
            (_, Some(Value::String(s))) => vec![s.as_str()],
            _ => Vec::new(),
        };
        if !protos.contains(&"transport-ipfs-gateway-http") {
            continue;
        }
        let Some(addrs) = p.get("Addrs").and_then(Value::as_array) else {
            continue;
        };
        for a in addrs.iter().filter_map(Value::as_str).take(16) {
            if let Some(u) = multiaddr_https(a) {
                if !out.contains(&u) && out.len() < MAX_FOUND_GATEWAYS {
                    out.push(u);
                }
            }
        }
    }
    Ok(out)
}

/// The gateways to try for one fetch: configured ones first, then those routing found (no duplicates).
pub fn gateways_to_try(cfg: &IpfsConfig, found: &[String]) -> Vec<String> {
    let mut out = cfg.gateways.clone();
    for g in found {
        if !out.contains(g) {
            out.push(g.clone());
        }
    }
    out
}

/// A pin name allowed in a Pinning Service request: 1..=255 of `A-Za-z0-9._-@+:`.
pub fn pin_name_ok(n: &str) -> bool {
    (1..=255).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@+:".contains(&b))
}

/// URL and JSON body of a Pinning Service API "add pin" request (`POST {base}/pins`, `Authorization: Bearer`).
///
/// # Errors
/// `bad_cid`, `bad_pin_name`.
pub fn pin_request(base: &str, cid: &str, name: &str) -> Result<(String, Value), String> {
    if !pin_name_ok(name) {
        return Err("bad_pin_name".into());
    }
    Ok((
        format!("{base}/pins"),
        json!({"cid": cid_text(cid)?, "name": name}),
    ))
}

/// Reads the pin request id and status from a Pinning Service answer (`{"requestid", "status", ...}`).
///
/// # Errors
/// `bad_pin_answer`.
pub fn parse_pin_answer(body: &[u8]) -> Result<(String, String), String> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "bad_pin_answer")?;
    let id = v.get("requestid").and_then(Value::as_str).unwrap_or("");
    let st = v.get("status").and_then(Value::as_str).unwrap_or("");
    let ok_id =
        (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !ok_id || !matches!(st, "queued" | "pinning" | "pinned" | "failed") {
        return Err("bad_pin_answer".into());
    }
    Ok((id.to_string(), st.to_string()))
}

/// Kubo RPC URLs: import a CAR (roots pinned) and announce the root (`POST` both).
///
/// # Errors
/// `bad_cid`.
pub fn kubo_urls(rpc: &str, cid: &str) -> Result<(String, String), String> {
    let c = cid_text(cid)?;
    Ok((
        format!("{rpc}/api/v0/dag/import?pin-roots=true"),
        format!("{rpc}/api/v0/routing/provide?arg={c}&recursive=true"),
    ))
}

/// A multipart/form-data body with one file part (`file`, `content.car`) for Kubo's `dag/import`.
///
/// Returns (content type, body). The boundary is fixed text; it is chosen so it cannot appear in the header and
/// is checked against the CAR bytes.
///
/// # Errors
/// `boundary_collision` (practically impossible; the caller may retry with a different package).
pub fn multipart_car(car: &[u8]) -> Result<(String, Vec<u8>), String> {
    const B: &str = "nexus-share-car-7f3a9c1e5b2d4086";
    if car.windows(B.len()).any(|w| w == B.as_bytes()) {
        return Err("boundary_collision".into());
    }
    let mut body = Vec::with_capacity(car.len() + 256);
    body.extend_from_slice(format!("--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"content.car\"\r\nContent-Type: application/vnd.ipld.car\r\n\r\n").as_bytes());
    body.extend_from_slice(car);
    body.extend_from_slice(format!("\r\n--{B}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={B}"), body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const CID: &str = "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e";

    fn cfg(pairs: &[(&str, &str)]) -> Result<IpfsConfig, String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        IpfsConfig::from_vars(&|k| m.get(k).cloned())
    }

    #[test]
    fn settings_default_off_and_validated() {
        let c = cfg(&[]).unwrap();
        assert!(!c.enabled);
        assert_eq!(c.routers, vec![DEFAULT_ROUTER]);
        assert_eq!(c.gateways, vec![DEFAULT_GATEWAY]);
        assert_eq!(c.kubo_rpc, None);
        let c = cfg(&[
            (SWITCH_ENV, "on"),
            (
                GATEWAYS_ENV,
                "http://127.0.0.1:8080/, https://gw.example.org",
            ),
            (ROUTERS_ENV, "none"),
            (KUBO_ENV, "http://127.0.0.1:5001"),
        ])
        .unwrap();
        assert!(c.enabled);
        assert!(c.routers.is_empty());
        assert_eq!(
            c.gateways,
            vec!["http://127.0.0.1:8080", "https://gw.example.org"]
        );
        for (k, v) in [
            (GATEWAYS_ENV, "http://gw.example.org"),
            (GATEWAYS_ENV, "https://user@gw.example.org"),
            (ROUTERS_ENV, "https://10.0.0.1"),
            (KUBO_ENV, "http://192.168.1.2:5001"),
            (KUBO_ENV, "https://kubo.example.org"),
            (PINNING_URL_ENV, "ftp://pin.example.org"),
        ] {
            assert_eq!(
                cfg(&[(k, v)]).unwrap_err(),
                format!("bad_ipfs_url:{k}"),
                "{k}={v}"
            );
        }
        assert!(!loopback_http_ok("http://127.0.0.1.evil.org:80"));
        assert!(!loopback_http_ok("http://localhost:/x"));
        let st = cfg(&[(PINNING_URL_ENV, "https://pin.example.org")])
            .unwrap()
            .status(true);
        assert_eq!(st["pinning_token_set"], true);
        assert!(!st.to_string().contains("token\":\""));
    }

    #[test]
    fn urls_reparse_cids() {
        assert_eq!(
            car_url("https://gw.example.org", CID).unwrap(),
            format!("https://gw.example.org/ipfs/{CID}?format=car&dag-scope=all")
        );
        assert_eq!(
            providers_url(DEFAULT_ROUTER, CID).unwrap(),
            format!("{DEFAULT_ROUTER}/routing/v1/providers/{CID}")
        );
        assert_eq!(
            car_url("https://gw.example.org", "../../etc").unwrap_err(),
            "bad_cid"
        );
        let (imp, prov) = kubo_urls("http://127.0.0.1:5001", CID).unwrap();
        assert!(imp.ends_with("/api/v0/dag/import?pin-roots=true"));
        assert!(prov.contains(&format!("arg={CID}")));
        let (u, b) = pin_request("https://pin.example.org", CID, "tiny-1.0.0").unwrap();
        assert_eq!(u, "https://pin.example.org/pins");
        assert_eq!(b["name"], "tiny-1.0.0");
        assert_eq!(
            pin_request("https://p.example.org", CID, "a b").unwrap_err(),
            "bad_pin_name"
        );
        assert_eq!(
            parse_pin_answer(br#"{"requestid":"abc-123","status":"queued","pin":{}}"#).unwrap(),
            ("abc-123".to_string(), "queued".to_string())
        );
        assert!(parse_pin_answer(br#"{"requestid":"a/b","status":"queued"}"#).is_err());
    }

    #[test]
    fn routing_answer_keeps_only_tls_dns_gateways() {
        let body = br#"{"Providers":[
          {"Schema":"peer","ID":"12D3KooA","Addrs":["/dns4/gw1.example.org/tcp/443/https","/ip4/10.0.0.5/tcp/443/https"],"Protocols":["transport-ipfs-gateway-http"]},
          {"Schema":"peer","ID":"12D3KooB","Addrs":["/dns/gw2.example.org/tcp/443/tls/sni/gw2.example.org/http","/dns/gw3.example.org/tcp/8080/http"],"Protocols":["transport-ipfs-gateway-http"]},
          {"Schema":"peer","ID":"12D3KooC","Addrs":["/dns4/bs.example.org/tcp/443/https"],"Protocols":["transport-bitswap"]},
          {"Protocol":"transport-ipfs-gateway-http","Schema":"peer","ID":"x","Addrs":["/dns6/gw4.example.org/tcp/443/tls/http","/dns4/127.0.0.1/tcp/443/https"]}
        ]}"#;
        assert_eq!(
            parse_providers(body).unwrap(),
            vec![
                "https://gw1.example.org",
                "https://gw2.example.org",
                "https://gw4.example.org"
            ]
        );
        assert!(parse_providers(br#"{"Providers":null}"#)
            .unwrap()
            .is_empty());
        assert_eq!(parse_providers(b"[]").unwrap_err(), "bad_routing_answer");
        let c = cfg(&[]).unwrap();
        let g = gateways_to_try(
            &c,
            &["https://gw1.example.org".into(), DEFAULT_GATEWAY.into()],
        );
        assert_eq!(g, vec![DEFAULT_GATEWAY, "https://gw1.example.org"]);
    }

    #[test]
    fn multipart_wraps_car() {
        let (ct, body) = multipart_car(b"CARBYTES").unwrap();
        assert!(ct.starts_with("multipart/form-data; boundary="));
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("filename=\"content.car\"\r\n"));
        assert!(s.contains("\r\n\r\nCARBYTES\r\n--"));
        assert!(multipart_car(b"xx--nexus-share-car-7f3a9c1e5b2d4086").is_err());
    }
}
