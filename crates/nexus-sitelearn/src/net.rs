//! File: crates/nexus-sitelearn/src/net.rs
//!
//! Purpose: the SSRF guard's network half. Resolves a host name itself and returns one address
//! that is safe to connect to; the fetcher then pins its connection to exactly that address, so a
//! second DNS answer (DNS rebinding) can never move the request to an internal host.
//!
//! Inputs: a host name or IP literal (already checked by `scope`), a port.
//! Outputs: a `SocketAddr` that is public, or an exact `insecure_allow_private_hosts` exception.
//!
//! Security controls:
//! - CWE-918 / NIST SC-7: every resolved address must be public; one private answer refuses the
//!   whole host (an attacker mixing public and private records gains nothing).
//! - Covers loopback, RFC 1918, CGNAT, link-local (cloud metadata 169.254.169.254), multicast,
//!   documentation, benchmarking, reserved, IPv6 ULA/link-local/site-local, IPv4-mapped IPv6.
//!   Same rules as `nexus-swarm::addr::is_public_ip` (kept as a copy so this crate does not pull
//!   in the swarm's QUIC stack).
//! - CWE-400: DNS lookups run under a timeout.
//!
//! Dependencies: tokio (`lookup_host`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::SiteLearnError;

/// Resolves host names. Tests swap in [`StaticResolver`]; production uses [`SystemResolver`].
pub trait Resolver: Send + Sync {
    /// All addresses for `host:port` (empty when the name does not resolve).
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<SocketAddr>> + Send + '_>>;
}

/// The operating system's resolver, with a 5 second timeout.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<SocketAddr>> + Send + '_>> {
        let target = format!("{host}:{port}");
        Box::pin(async move {
            // SECURITY: bounded DNS wait (CWE-400).
            match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(target))
                .await
            {
                Ok(Ok(it)) => it.take(32).collect(),
                _ => Vec::new(),
            }
        })
    }
}

/// A fixed name -> address map (tests, air-gapped setups).
pub struct StaticResolver(pub Vec<(String, IpAddr)>);

impl Resolver for StaticResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<SocketAddr>> + Send + '_>> {
        let out: Vec<SocketAddr> = self
            .0
            .iter()
            .filter(|(h, _)| h.eq_ignore_ascii_case(host))
            .map(|(_, ip)| SocketAddr::new(*ip, port))
            .collect();
        Box::pin(async move { out })
    }
}

/// Resolves `host` and returns the address to pin the connection to.
///
/// * `allow_private`: true only when `host` is an exact `insecure_allow_private_hosts` entry.
///
/// Errors: `dns_failed` (no answer), `private_address` (any answer is not public).
///
/// Security: deny if ANY answer is non-public, then pin the first (CWE-918, DNS rebinding).
pub async fn resolve_checked(
    resolver: &dyn Resolver,
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<SocketAddr, SiteLearnError> {
    // An IP literal needs no lookup, but goes through the same check.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs = match bare.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => resolver.resolve(host, port).await,
    };
    if addrs.is_empty() {
        return Err(SiteLearnError("dns_failed"));
    }
    if !allow_private && addrs.iter().any(|a| !is_public_ip(a.ip())) {
        return Err(SiteLearnError("private_address"));
    }
    Ok(addrs[0])
}

/// `true` when `ip` is reachable on the public internet (see the file header for the ranges).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            // SECURITY: judge IPv4-mapped forms by their IPv4 part (CWE-180).
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            is_public_v6(v6)
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        || o[0] >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xFE00) == 0xFC00
        || (s[0] & 0xFFC0) == 0xFE80
        || (s[0] & 0xFFC0) == 0xFEC0
        || (s[0] == 0x2001 && s[1] == 0x0DB8)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        // 64:ff9b::/96 NAT64 can wrap an internal IPv4 address; refuse it (CWE-918).
        || (s[0] == 0x0064 && s[1] == 0xff9b)
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_ranges_are_not_public() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "198.18.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "2606:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn one_private_answer_refuses_the_host() {
        let r = StaticResolver(vec![
            ("mixed.example".into(), "1.1.1.1".parse().unwrap()),
            ("mixed.example".into(), "10.0.0.5".parse().unwrap()),
        ]);
        assert_eq!(
            resolve_checked(&r, "mixed.example", 443, false).await,
            Err(SiteLearnError("private_address"))
        );
        assert_eq!(
            resolve_checked(&r, "nothing.example", 443, false).await,
            Err(SiteLearnError("dns_failed"))
        );
        assert_eq!(
            resolve_checked(&r, "[::1]", 443, false).await,
            Err(SiteLearnError("private_address"))
        );
    }
}
