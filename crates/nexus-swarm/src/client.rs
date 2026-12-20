//! File: crates/nexus-swarm/src/client.rs
//!
//! Purpose: NEXUS's STUN client (task `SWM-1`). It asks STUN servers what public address and port they see for one
//! UDP socket (the "server-reflexive" address), and compares the answers from two servers to tell whether the NAT
//! keeps the same mapping for every destination (hole punching can work) or not (a relay is needed, `SWM-12`).
//!
//! Inputs/outputs: a bound tokio `UdpSocket` (the same socket later carries hole punching and QUIC, `SWM-6`), the
//! server addresses (from the NEXUS STUN list, [`crate::servers`], or the user's settings) and [`QueryOptions`].
//! Trust boundary: every datagram the socket receives.
//!
//! Security controls:
//! - CWE-918 / NIST SC-7 (`SWM-SR-8`): servers, including names that resolve through DNS, must be public addresses
//!   unless `allow_private` (lab mode) is set, so a hostile list or DNS answer cannot aim NEXUS at the LAN.
//! - CWE-290 / CWE-330 (`SWM-SR-3`): a 96-bit transaction id from the OS CSPRNG; an answer counts only when it
//!   comes from the exact server address asked, carries that id and is a valid Binding response; everything else is
//!   dropped.
//! - CWE-400: bounded retransmissions and an overall deadline; one receive buffer of fixed size.
//! - A reflexive address in a reserved range is refused outside lab mode (a lying server cannot make NEXUS
//!   advertise a LAN address to the internet).
//!
//! Dependencies: tokio (UDP, timers, DNS through `lookup_host`), ring (CSPRNG).

use std::net::SocketAddr;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use tokio::net::UdpSocket;
use tokio::time::{timeout_at, Instant};

use crate::addr::is_public_ip;
use crate::stun::{self, BINDING_ERROR, BINDING_SUCCESS};

/// Why a STUN query failed. No variant carries network bytes (CWE-209).
#[derive(Debug, thiserror::Error)]
pub enum StunError {
    #[error("STUN server address is not public (enable lab mode for private addresses)")]
    RefusedServer,
    #[error("STUN server name did not resolve to any allowed address")]
    NoAddress,
    #[error("no valid answer before the deadline")]
    Timeout,
    #[error("STUN server answered with error {0}")]
    ServerError(u16),
    #[error("STUN server reported a non-public address (enable lab mode for private addresses)")]
    RefusedMapping,
    #[error("the operating system's random generator failed")]
    Random,
    #[error("socket error: {0}")]
    Io(#[from] std::io::Error),
}

/// Retransmission and safety settings for one query.
#[derive(Debug, Clone)]
pub struct QueryOptions {
    /// First retransmission timeout; doubles after each try (RFC 8489 section 6.2.1 suggests 500 ms).
    pub initial_rto: Duration,
    /// How many requests are sent at most (RFC 8489 uses 7; NEXUS uses 4 so a dead server costs ~7.5 s).
    pub max_attempts: u32,
    /// Hard deadline for the whole query.
    pub total_timeout: Duration,
    /// Lab mode: allow private / loopback servers and reflexive addresses. Off by default.
    ///
    /// SECURITY-WARNING: only for local tests; it turns off the SSRF guard (CWE-918).
    pub allow_private: bool,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            initial_rto: Duration::from_millis(500),
            max_attempts: 4,
            total_timeout: Duration::from_secs(8),
            allow_private: false,
        }
    }
}

/// A fresh 96-bit transaction id from the OS CSPRNG.
///
/// # Errors
/// [`StunError::Random`] if the OS generator fails (fail closed: no predictable id is ever used).
///
/// # Security
/// Unpredictable ids stop an off-path attacker from forging answers (CWE-330, RFC 8489 section 5).
pub fn new_transaction_id() -> Result<[u8; 12], StunError> {
    let mut id = [0u8; 12];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| StunError::Random)?;
    Ok(id)
}

/// Resolve `host:port` to the server addresses NEXUS may query.
///
/// # Parameters
/// - `host_port`: e.g. `stun.cloudflare.com:3478` (from the NEXUS STUN list or user settings).
/// - `allow_private`: lab mode, see [`QueryOptions::allow_private`].
///
/// # Returns
/// Every resolved address that passes the public-address rule, in resolver order.
///
/// # Security
/// The rule is applied after DNS, so a name that resolves to a LAN address (DNS rebinding) is refused (CWE-918).
pub async fn resolve_server(
    host_port: &str,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, StunError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(host_port)
        .await?
        .filter(|a| allow_private || is_public_ip(a.ip()))
        .collect();
    if addrs.is_empty() {
        return Err(StunError::NoAddress);
    }
    Ok(addrs)
}

/// Ask one STUN server for this socket's reflexive address.
///
/// # Parameters
/// - `sock`: a bound UDP socket of the same address family as `server`.
/// - `server`: the server address (already resolved).
/// - `opts`: retransmission settings.
///
/// # Returns
/// The address and port the server saw.
///
/// # Errors
/// [`StunError`] for a refused server or mapping, a server error code, a timeout or a socket error.
///
/// # Security
/// See the module header (source check, CSPRNG transaction id, bounded retries, reserved-range refusal).
pub async fn binding(
    sock: &UdpSocket,
    server: SocketAddr,
    opts: &QueryOptions,
) -> Result<SocketAddr, StunError> {
    // SECURITY: SSRF guard before any packet leaves (CWE-918).
    if !opts.allow_private && !is_public_ip(server.ip()) {
        return Err(StunError::RefusedServer);
    }
    let txid = new_transaction_id()?;
    let request = stun::build_binding_request(&txid);
    let deadline = Instant::now() + opts.total_timeout;
    let mut rto = opts.initial_rto;
    let mut buf = [0u8; stun::MAX_MESSAGE_LEN];

    for _ in 0..opts.max_attempts.max(1) {
        sock.send_to(&request, server).await?;
        let try_deadline = (Instant::now() + rto).min(deadline);
        loop {
            let (n, from) = match timeout_at(try_deadline, sock.recv_from(&mut buf)).await {
                Ok(r) => r?,
                Err(_) => break, // this try timed out: retransmit
            };
            // SECURITY: only the server we asked may answer (CWE-290).
            if from != server {
                continue;
            }
            let Ok(msg) = stun::parse(&buf[..n]) else {
                continue;
            };
            // SECURITY: the answer must carry our own unpredictable transaction id (CWE-330).
            if msg.txid != txid {
                continue;
            }
            // RFC 8489 section 7.3.3: a response with unknown comprehension-required attributes is discarded.
            if msg.unknown_required {
                continue;
            }
            match msg.msg_type {
                BINDING_SUCCESS => {
                    let Some(mapped) = msg.reflexive_address() else {
                        continue;
                    };
                    // SECURITY: a server cannot make us believe (and later advertise) a LAN address.
                    if !opts.allow_private && !is_public_ip(mapped.ip()) {
                        return Err(StunError::RefusedMapping);
                    }
                    return Ok(mapped);
                }
                BINDING_ERROR => return Err(StunError::ServerError(msg.error_code.unwrap_or(0))),
                _ => continue,
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        rto = rto.saturating_mul(2);
    }
    Err(StunError::Timeout)
}

/// How the NAT maps this socket, judged from two or more servers on different IP addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingBehaviour {
    /// Every server saw the same address and port: endpoint-independent mapping; hole punching can work.
    EndpointIndependent,
    /// Servers saw different ports or addresses ("symmetric" NAT): direct connections need the relay (`SWM-12`).
    EndpointDependent,
    /// Fewer than two servers on different IPs answered.
    Unknown,
}

/// One server's answer in a [`MappingReport`].
#[derive(Debug)]
pub struct Observation {
    pub server: SocketAddr,
    pub result: Result<SocketAddr, StunError>,
}

/// The result of [`probe_mapping`].
#[derive(Debug)]
pub struct MappingReport {
    pub observations: Vec<Observation>,
    pub behaviour: MappingBehaviour,
    /// The reflexive address when every answer agreed.
    pub public_address: Option<SocketAddr>,
}

/// Query each server in turn from `sock` and classify the NAT mapping (RFC 5780 section 4.3, first test only).
///
/// # Parameters
/// - `servers`: resolved server addresses; at most 8 are used (CWE-400).
///
/// # Security
/// Every query goes through [`binding`] with its guards; servers are asked one after another, never flooded.
pub async fn probe_mapping(
    sock: &UdpSocket,
    servers: &[SocketAddr],
    opts: &QueryOptions,
) -> MappingReport {
    let mut observations = Vec::new();
    for &server in servers.iter().take(8) {
        let result = binding(sock, server, opts).await;
        observations.push(Observation { server, result });
    }
    let mut seen: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    for o in &observations {
        if let Ok(mapped) = o.result {
            seen.push((o.server, mapped));
        }
    }
    let distinct_server_ips = {
        let mut ips: Vec<_> = seen.iter().map(|(s, _)| s.ip()).collect();
        ips.sort();
        ips.dedup();
        ips.len()
    };
    let all_same = seen.windows(2).all(|w| w[0].1 == w[1].1);
    let behaviour = if distinct_server_ips < 2 {
        MappingBehaviour::Unknown
    } else if all_same {
        MappingBehaviour::EndpointIndependent
    } else {
        MappingBehaviour::EndpointDependent
    };
    let public_address = if !seen.is_empty() && all_same {
        Some(seen[0].1)
    } else {
        None
    };
    MappingReport {
        observations,
        behaviour,
        public_address,
    }
}
