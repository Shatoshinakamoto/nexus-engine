//! File: crates/nexus-swarm/src/responder.rs
//!
//! Purpose: NEXUS's STUN responder (task `SWM-1`). A NEXUS node can answer STUN on its swarm socket for its peers,
//! and the public `nexus-stuns` server (`SWM-2`) is this responder behind its own binary. It answers only Binding
//! requests, with the address it saw.
//!
//! Inputs/outputs: [`Responder::handle`] takes one datagram and its source address and returns the bytes to send
//! back (or nothing); [`serve`] runs it on a socket until a shutdown future completes. Trust boundary: everything
//! the socket receives comes from the internet and may have a spoofed source.
//!
//! Security controls (`SWM-SR-2`):
//! - CWE-406 (amplification): the answer is never larger than the request plus [`MAX_GROWTH`] bytes (one IPv6
//!   address attribute); no SOFTWARE or other attributes are added, and FINGERPRINT only when the request had one.
//!   Combined with the rate limits, a spoofed-source flood gets at most about 2x bytes back at a capped rate.
//! - CWE-770 / CWE-400: token buckets per source prefix (/24 IPv4, /48 IPv6) and one global bucket; the bucket table
//!   has a hard entry cap and fails closed (drops) when full of active sources.
//! - In public mode, requests from reserved addresses (spoofed or local) are dropped; indications, responses,
//!   oversized datagrams, malformed messages and requests with unknown comprehension-required attributes are dropped
//!   silently (no error answers, which would themselves be reflection material).
//! - No logging of request bytes; only counters ([`Stats`]) are kept (CWE-117, CWE-532).
//! - A listen address opens exactly the address family it names ([`listen_socket`], NIST SP 800-53 CM-7).
//!
//! Dependencies: std, tokio (socket loop), socket2 (one socket option that std cannot set before binding).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::addr::{is_public_ip, rate_bucket};
use crate::stun::{self, BINDING_REQUEST};

/// Most bytes an answer may exceed its request by (an XOR-MAPPED-ADDRESS attribute for IPv6 is 24 bytes).
pub const MAX_GROWTH: usize = 24;

/// Largest request the responder answers; a plain Binding request is 20 to about 100 bytes.
pub const MAX_REQUEST_LEN: usize = 548;

/// Responder settings.
#[derive(Debug, Clone)]
pub struct ResponderConfig {
    /// Public mode: drop requests whose source is not a public address. On for `nexus-stuns`; a node answering
    /// LAN peers turns it off.
    pub public_only: bool,
    /// Sustained requests per second per source prefix.
    pub per_prefix_rate: f64,
    /// Burst size per source prefix.
    pub per_prefix_burst: f64,
    /// Sustained requests per second for the whole responder.
    pub global_rate: f64,
    /// Burst size for the whole responder.
    pub global_burst: f64,
    /// Most prefixes tracked at once (memory cap, CWE-400).
    pub max_tracked_prefixes: usize,
}

impl Default for ResponderConfig {
    fn default() -> Self {
        Self {
            public_only: true,
            per_prefix_rate: 10.0,
            per_prefix_burst: 20.0,
            global_rate: 5000.0,
            global_burst: 10000.0,
            max_tracked_prefixes: 65_536,
        }
    }
}

/// Counters for status pages and tests; never contain addresses or bytes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub answered: u64,
    pub dropped_malformed: u64,
    pub dropped_not_request: u64,
    pub dropped_reserved_source: u64,
    pub dropped_rate_limited: u64,
    pub dropped_table_full: u64,
    pub dropped_oversize: u64,
}

/// A token bucket.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn full(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last: now,
        }
    }

    /// Refill for the elapsed time and take one token if there is one.
    fn take(&mut self, rate: f64, burst: f64, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * rate).min(burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The STUN responder state: configuration, rate-limit buckets and counters.
#[derive(Debug)]
pub struct Responder {
    cfg: ResponderConfig,
    buckets: HashMap<[u8; 8], Bucket>,
    global: Bucket,
    stats: Stats,
}

/// Why a request was dropped before rate limiting, used to count it.
enum Drop {
    Oversize,
    Malformed,
    NotRequest,
}

impl Responder {
    /// Make a responder with `cfg`.
    pub fn new(cfg: ResponderConfig) -> Self {
        let now = Instant::now();
        let global = Bucket::full(cfg.global_burst, now);
        Self {
            cfg,
            buckets: HashMap::new(),
            global,
            stats: Stats::default(),
        }
    }

    /// Current counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Answer one datagram.
    ///
    /// # Parameters
    /// - `src`: the source address as the socket reported it (may be spoofed).
    /// - `req`: the datagram (untrusted).
    /// - `now`: the current time (a parameter so tests can drive the rate limiter).
    ///
    /// # Returns
    /// `Some(bytes)` to send back to `src`, or `None` to drop the datagram silently.
    ///
    /// # Security
    /// See the module header: cheap checks first, rate limits before any answer is built, size bound on the answer.
    pub fn handle(&mut self, src: SocketAddr, req: &[u8], now: Instant) -> Option<Vec<u8>> {
        // SECURITY: spoofed or local sources are never answered across the internet (CWE-406).
        if self.cfg.public_only && !is_public_ip(src.ip()) {
            self.stats.dropped_reserved_source += 1;
            return None;
        }
        let parsed = match Self::check(req) {
            Ok(p) => p,
            Err(Drop::Oversize) => {
                self.stats.dropped_oversize += 1;
                return None;
            }
            Err(Drop::Malformed) => {
                self.stats.dropped_malformed += 1;
                return None;
            }
            Err(Drop::NotRequest) => {
                self.stats.dropped_not_request += 1;
                return None;
            }
        };
        // SECURITY: per-prefix and global token buckets before building an answer (CWE-770).
        if !self.admit(src, now) {
            return None;
        }
        let answer = stun::build_binding_success(&parsed.txid, src, parsed.has_fingerprint);
        // SECURITY: hard anti-amplification bound, checked on the final bytes (CWE-406).
        if answer.len() > req.len() + MAX_GROWTH {
            self.stats.dropped_oversize += 1;
            return None;
        }
        self.stats.answered += 1;
        Some(answer)
    }

    /// Structural checks: size, STUN syntax, Binding request, no unknown comprehension-required attributes.
    fn check(req: &[u8]) -> Result<stun::Parsed, Drop> {
        if req.len() > MAX_REQUEST_LEN {
            return Err(Drop::Oversize);
        }
        let parsed = stun::parse(req).map_err(|_| Drop::Malformed)?;
        if parsed.msg_type != BINDING_REQUEST {
            return Err(Drop::NotRequest);
        }
        // RFC 8489 section 6.3.1 would answer 420 here; NEXUS drops instead, so no error answer can be used for
        // reflection. ICE connectivity checks (which carry such attributes) are never meant for this responder.
        if parsed.unknown_required {
            return Err(Drop::Malformed);
        }
        Ok(parsed)
    }

    /// Apply the global and per-prefix buckets; count and refuse when either is empty or the table is full.
    fn admit(&mut self, src: SocketAddr, now: Instant) -> bool {
        if !self
            .global
            .take(self.cfg.global_rate, self.cfg.global_burst, now)
        {
            self.stats.dropped_rate_limited += 1;
            return false;
        }
        let key = rate_bucket(src.ip());
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.cfg.max_tracked_prefixes {
            self.prune(now);
            if self.buckets.len() >= self.cfg.max_tracked_prefixes {
                // SECURITY: fail closed rather than grow without bound (CWE-400).
                self.stats.dropped_table_full += 1;
                return false;
            }
        }
        let (rate, burst) = (self.cfg.per_prefix_rate, self.cfg.per_prefix_burst);
        let bucket = self
            .buckets
            .entry(key)
            .or_insert_with(|| Bucket::full(burst, now));
        if bucket.take(rate, burst, now) {
            true
        } else {
            self.stats.dropped_rate_limited += 1;
            false
        }
    }

    /// Forget prefixes whose bucket would be full again (idle long enough to carry no state).
    fn prune(&mut self, now: Instant) {
        let refill =
            Duration::from_secs_f64(self.cfg.per_prefix_burst / self.cfg.per_prefix_rate.max(1e-9));
        self.buckets
            .retain(|_, b| now.saturating_duration_since(b.last) < refill);
    }
}

/// Open the UDP socket for one listen address of the server.
///
/// An IPv6 address takes IPv6 traffic only, so `0.0.0.0:3478` and `[::]:3478` can be open side by side. By default Linux
/// opens `[::]:PORT` for IPv4 as well and then refuses the second address; Windows already keeps the two apart.
///
/// Must be called inside a tokio runtime (the socket registers with it).
///
/// # Errors
/// The system's error: the port is in use, this machine has no IPv6, it has no such address, or the port needs rights
/// that the process does not have.
///
/// # Security
/// An address opens what it says and nothing more: `[::]:3478` never serves IPv4 too (NIST SP 800-53 CM-7). An IPv4
/// client always reaches an IPv4 socket, so the answer names its IPv4 address and not the form `::ffff:a.b.c.d`.
pub fn listen_socket(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        // SECURITY: must be set before bind; see above.
        s.set_only_v6(true)?;
    }
    // tokio takes over only sockets that never block.
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

/// Run `responder` on `sock` until `shutdown` completes; returns the final counters.
///
/// # Security
/// One fixed receive buffer; datagrams larger than it are truncated by the OS and then fail the exact-length check.
/// Send errors (for example ICMP-unreachable feedback) are ignored so a hostile source cannot stop the loop.
pub async fn serve<F>(sock: &UdpSocket, mut responder: Responder, shutdown: F) -> Stats
where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let mut buf = [0u8; 1500];
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            r = sock.recv_from(&mut buf) => {
                let Ok((n, src)) = r else { continue };
                if let Some(answer) = responder.handle(src, &buf[..n], Instant::now()) {
                    let _ = sock.send_to(&answer, src).await;
                }
            }
        }
    }
    responder.stats()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_can_listen_on_one_port() {
        let v4 = listen_socket(src("0.0.0.0:0")).unwrap();
        let port = v4.local_addr().unwrap().port();
        // A port that is in use is still an error: nothing here shares a port between two servers.
        assert!(listen_socket(SocketAddr::from(([0, 0, 0, 0], port))).is_err());
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            eprintln!("SKIP the IPv6 half: this machine has no IPv6");
            return;
        }
        let v6 = listen_socket(SocketAddr::from(([0u16; 8], port))).unwrap();
        // Each family arrives at its own socket, and an IPv4 sender is seen with its IPv4 address.
        for (sock, from, to) in [(&v4, "127.0.0.1:0", "127.0.0.1"), (&v6, "[::1]:0", "::1")] {
            let c = std::net::UdpSocket::bind(from).unwrap();
            c.send_to(b"x", (to, port)).unwrap();
            let mut buf = [0u8; 4];
            let (n, seen) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
                .await
                .expect("arrives at the socket of its family")
                .unwrap();
            assert_eq!((n, seen), (1, c.local_addr().unwrap()));
        }
    }

    #[test]
    fn answers_a_binding_request_with_the_source() {
        let mut r = Responder::new(ResponderConfig::default());
        let txid = [9u8; 12];
        let req = stun::build_binding_request(&txid);
        let ans = r
            .handle(src("8.8.4.4:5555"), &req, Instant::now())
            .expect("answered");
        let p = stun::parse(&ans).unwrap();
        assert_eq!(p.txid, txid);
        assert_eq!(p.xor_mapped, Some(src("8.8.4.4:5555")));
        assert!(ans.len() <= req.len() + MAX_GROWTH);
    }

    #[test]
    fn minimal_request_gets_a_bounded_answer() {
        // 20-byte request with no attributes (classic clients): answer without FINGERPRINT, 32 / 44 bytes.
        let mut req = stun::build_binding_success(&[1u8; 12], src("1.1.1.1:1"), false);
        req.truncate(20);
        req[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
        req[2..4].copy_from_slice(&0u16.to_be_bytes());
        let mut r = Responder::new(ResponderConfig::default());
        let a4 = r.handle(src("8.8.8.8:1"), &req, Instant::now()).unwrap();
        let a6 = r
            .handle(src("[2606:4700::1]:1"), &req, Instant::now())
            .unwrap();
        assert_eq!((a4.len(), a6.len()), (32, 44));
    }

    #[test]
    fn drops_reserved_sources_in_public_mode_only() {
        let req = stun::build_binding_request(&[2u8; 12]);
        let mut r = Responder::new(ResponderConfig::default());
        assert!(r
            .handle(src("192.168.1.5:1"), &req, Instant::now())
            .is_none());
        assert_eq!(r.stats().dropped_reserved_source, 1);
        let mut lan = Responder::new(ResponderConfig {
            public_only: false,
            ..Default::default()
        });
        assert!(lan
            .handle(src("192.168.1.5:1"), &req, Instant::now())
            .is_some());
    }

    #[test]
    fn drops_responses_indications_garbage_and_oversize() {
        let mut r = Responder::new(ResponderConfig::default());
        let now = Instant::now();
        let resp = stun::build_binding_success(&[3u8; 12], src("1.1.1.1:1"), true);
        assert!(r.handle(src("8.8.8.8:1"), &resp, now).is_none());
        // A bare 20-byte Binding indication (keep-alive).
        let mut ind = stun::build_binding_request(&[3u8; 12]);
        ind.truncate(20);
        ind[0..2].copy_from_slice(&stun::BINDING_INDICATION.to_be_bytes());
        ind[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert!(r.handle(src("8.8.8.8:1"), &ind, now).is_none());
        assert!(r
            .handle(src("8.8.8.8:1"), b"GET / HTTP/1.1\r\n\r\n", now)
            .is_none());
        assert!(r
            .handle(src("8.8.8.8:1"), &vec![0u8; MAX_REQUEST_LEN + 4], now)
            .is_none());
        let s = r.stats();
        assert_eq!(
            (
                s.answered,
                s.dropped_not_request,
                s.dropped_malformed,
                s.dropped_oversize
            ),
            (0, 2, 1, 1)
        );
    }

    #[test]
    fn rate_limits_per_prefix_and_refills() {
        let cfg = ResponderConfig {
            per_prefix_rate: 1.0,
            per_prefix_burst: 3.0,
            ..Default::default()
        };
        let mut r = Responder::new(cfg);
        let req = stun::build_binding_request(&[4u8; 12]);
        let t0 = Instant::now();
        // Three from one /24 pass, the fourth (another address in the same /24) is limited.
        for host in ["9.9.9.1:1", "9.9.9.2:1", "9.9.9.3:1"] {
            assert!(r.handle(src(host), &req, t0).is_some());
        }
        assert!(r.handle(src("9.9.9.4:1"), &req, t0).is_none());
        // Another prefix is unaffected.
        assert!(r.handle(src("9.9.10.1:1"), &req, t0).is_some());
        // One second later one token is back.
        let t1 = t0 + Duration::from_secs(1);
        assert!(r.handle(src("9.9.9.1:1"), &req, t1).is_some());
        assert!(r.handle(src("9.9.9.1:1"), &req, t1).is_none());
        assert_eq!(r.stats().dropped_rate_limited, 2);
    }

    #[test]
    fn global_limit_and_table_cap_fail_closed() {
        let req = stun::build_binding_request(&[5u8; 12]);
        let t0 = Instant::now();
        let mut g = Responder::new(ResponderConfig {
            global_rate: 1.0,
            global_burst: 2.0,
            ..Default::default()
        });
        assert!(g.handle(src("1.0.0.1:1"), &req, t0).is_some());
        assert!(g.handle(src("2.0.0.1:1"), &req, t0).is_some());
        assert!(g.handle(src("3.0.0.1:1"), &req, t0).is_none());
        let mut t = Responder::new(ResponderConfig {
            max_tracked_prefixes: 2,
            ..Default::default()
        });
        assert!(t.handle(src("1.0.0.1:1"), &req, t0).is_some());
        assert!(t.handle(src("2.0.0.1:1"), &req, t0).is_some());
        assert!(t.handle(src("3.0.0.1:1"), &req, t0).is_none());
        assert_eq!(t.stats().dropped_table_full, 1);
        // After the idle period the old prefixes are pruned and a new one fits.
        assert!(t
            .handle(src("3.0.0.1:1"), &req, t0 + Duration::from_secs(5))
            .is_some());
    }
}
