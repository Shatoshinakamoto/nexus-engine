//! File: crates/nexus-swarm/src/addr.rs
//!
//! Purpose: classify IP addresses as globally reachable ("public") or not, for the STUN client and responder and,
//! later, for every address a rendezvous or peer hands us (`SWM-SR-8`).
//!
//! Security controls:
//! - CWE-918 (SSRF) / NIST SC-7: the client refuses to send STUN to, and the swarm refuses to dial, private,
//!   loopback, link-local, carrier-grade NAT, multicast, documentation and other reserved ranges unless the caller
//!   explicitly enables lab mode.
//! - CWE-406: a public responder ignores requests whose source is a reserved address (such sources are spoofed or
//!   local and must not be answered across the internet).
//! - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are judged by their IPv4 part, so a mapped loopback is not
//!   mistaken for a public address (CWE-180).
//!
//! Dependencies: std only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Return `true` when `ip` is a globally routable unicast address.
///
/// # Parameters
/// - `ip`: any IPv4 or IPv6 address.
///
/// # Returns
/// `false` for unspecified, loopback, private (RFC 1918), shared/CGNAT (RFC 6598), link-local, multicast,
/// broadcast, documentation (RFC 5737 / RFC 3849), benchmarking (RFC 2544), reserved (240/4), IETF protocol
/// assignments (192.0.0/24), unique-local IPv6 (fc00::/7), site-local (fec0::/10) and discard (100::/64)
/// addresses; `true` otherwise.
///
/// # Security
/// Deny-by-default for every range that is not reachable on the internet (NIST AC-3); see the module header.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            // SECURITY: judge IPv4-mapped and IPv4-compatible forms by their IPv4 part (CWE-180).
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            is_public_v6(v6)
        }
    }
}

/// `true` for addresses on a private local network: RFC 1918, IPv4 link-local, IPv6 unique-local (fc00::/7) and
/// link-local (fe80::/10). Loopback, unspecified, multicast and everything public are `false`.
///
/// # Security
/// Used only to let LAN peers (heard on the local network) connect; never widens what internet peers can make this
/// node dial (CWE-918).
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_private() || v4.is_link_local();
            }
            let s = v6.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// IPv4 half of [`is_public_ip`].
fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // 0.0.0.0/8 "this network".
        || o[0] == 0
        // 100.64.0.0/10 shared address space (carrier-grade NAT, RFC 6598).
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        // 192.0.0.0/24 IETF protocol assignments (RFC 6890).
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 benchmarking (RFC 2544).
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        // 240.0.0.0/4 reserved for future use.
        || o[0] >= 240)
}

/// IPv6 half of [`is_public_ip`].
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        // fc00::/7 unique local (RFC 4193).
        || (s[0] & 0xFE00) == 0xFC00
        // fe80::/10 link-local.
        || (s[0] & 0xFFC0) == 0xFE80
        // fec0::/10 deprecated site-local.
        || (s[0] & 0xFFC0) == 0xFEC0
        // 2001:db8::/32 documentation (RFC 3849).
        || (s[0] == 0x2001 && s[1] == 0x0DB8)
        // 100::/64 discard-only (RFC 6666).
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        // ::/96 deprecated IPv4-compatible addresses (other than :: and ::1, handled above).
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0))
}

/// The rate-limit bucket an address belongs to: its /24 for IPv4 and its /48 for IPv6.
///
/// # Security
/// Limiting per prefix rather than per address stops one attacker from multiplying their quota by using many
/// addresses of one allocation (CWE-770, `SWM-SR-2`, `SWM-SR-9`).
pub fn rate_bucket(ip: IpAddr) -> [u8; 8] {
    let mut key = [0u8; 8];
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    match ip {
        IpAddr::V4(v4) => {
            key[0] = 4;
            key[1..4].copy_from_slice(&v4.octets()[..3]);
        }
        IpAddr::V6(v6) => {
            key[0] = 6;
            key[1..7].copy_from_slice(&v6.octets()[..6]);
        }
    }
    key
}

/// Text for logs and status pages that hides a public address: only the family and port are kept.
///
/// # Security
/// A node's public IP identifies the user's connection (personal data under most privacy rules); archived logs and
/// shared screenshots must not carry it (CWE-532, CWE-200). Even a /24 narrows the user to one ISP block, so no
/// octet is kept.
pub fn redact_for_log(a: std::net::SocketAddr) -> String {
    match a.ip() {
        IpAddr::V4(_) => format!("x.x.x.x:{}", a.port()),
        IpAddr::V6(_) => format!("[x:x::x]:{}", a.port()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_reserved_and_public() {
        for bad in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "198.18.0.1",
            "198.19.255.1",
            "198.51.100.1",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "2001:db8::1",
            "ff02::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::7f00:1",
        ] {
            assert!(
                !is_public_ip(bad.parse().unwrap()),
                "{bad} should not be public"
            );
        }
        for good in [
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "198.20.0.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                is_public_ip(good.parse().unwrap()),
                "{good} should be public"
            );
        }
    }

    #[test]
    fn redaction_keeps_no_address_bits() {
        let r = redact_for_log("203.0.113.77:2544".parse().unwrap());
        assert_eq!(r, "x.x.x.x:2544");
        assert!(!r.contains("203") && !r.contains("113") && !r.contains("77"));
        assert_eq!(
            redact_for_log("[2001:db8::1]:9".parse().unwrap()),
            "[x:x::x]:9"
        );
    }

    #[test]
    fn buckets_by_prefix() {
        let a = rate_bucket("203.0.113.1".parse().unwrap());
        let b = rate_bucket("203.0.113.200".parse().unwrap());
        let c = rate_bucket("203.0.114.1".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, c);
        let m = rate_bucket("::ffff:203.0.113.7".parse().unwrap());
        assert_eq!(a, m);
        let x = rate_bucket("2001:db8:1:2::1".parse().unwrap());
        let y = rate_bucket("2001:db8:1:ffff::9".parse().unwrap());
        assert_eq!(x, y);
    }
}
