//! File: claude-rust/core/src/settings_lan.rs
//!
//! Purpose: find a settings share on the home network by its code alone (thread "Add project settings export and
//! share codes", 2026-12-07; docs/features/settings-export-and-share.md). A computer that made a share can offer
//! its share folder on the local network; another computer that has only the 16-character code asks the network
//! "who has lookup id X?" and fetches the encrypted envelope from whoever answers. No folder path or relay address
//! has to be typed.
//!
//! Protocol (version 1, IPv4, local network only):
//!  - Query  (UDP to 239.255.73.88:47731, TTL 1): `"NXSQ"` | 1 | lookup id (16 bytes) | nonce (8 bytes) = 29 bytes.
//!  - Answer (UDP back to the asker): `"NXSA"` | 1 | nonce (8) | TCP port (u16 BE) = 15 bytes, only when the share
//!    is here and live.
//!  - Fetch  (TCP to the answerer's address and port): `"NXSG"` | 1 | lookup id (16) = 21 bytes; reply
//!    status (1 = found, 0 = gone) | length (u32 BE) | envelope. Each fetch counts one use of the share.
//!
//! Inputs: UDP and TCP packets from the local network (UNTRUSTED); the folder store of this computer.
//! Outputs: ciphertext envelopes (to askers who know a lookup id); fetched envelopes (to be opened with the code).
//!
//! Security:
//!  - OFF by default: nothing listens until the person turns "Offer my shares on this network" on (desktop) or runs
//!    `nexus-settings serve --lan`; stops when switched off (NIST CM-7, AC-3).
//!  - Only ciphertext leaves: the envelope is AES-256-GCM keyed from the code, which never travels; the lookup id is
//!    a one-way SHA-256 of the code, 128 bits, so ids cannot be guessed or listed (SC-8, CWE-311, CWE-330).
//!  - A fake answer cannot plant settings: the asker opens the envelope with the code's key, and a forged envelope
//!    fails the AES-GCM tag (CWE-345). Answers must echo the asker's random nonce (CWE-290).
//!  - Local network only: packets and connections are accepted only from private, loopback or link-local IPv4
//!    addresses; multicast TTL 1 keeps queries on the local link (SC-7, CWE-200).
//!  - Size and rate caps: fixed packet sizes, envelopes capped at 4 MiB, 2 s read timeouts, at most 8 fetches at
//!    once and 30 answers per address per minute (CWE-400, CWE-770, SC-5).
//!  - Nothing is logged about ids or addresses (CWE-532).
//!
//! Dependencies: tokio (UDP/TCP), std::net (multicast join), crate::settings_share (folder store),
//! crate::rng (nonces).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket as StdUdp};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};

use crate::settings_share::{FolderStore, MAX_ENVELOPE_BYTES};

/// Multicast group (administratively scoped, RFC 2365) and port of the query channel.
pub const LAN_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 73, 88);
/// UDP port of the query channel.
pub const LAN_PORT: u16 = 47731;
const VERSION: u8 = 1;
const QUERY_LEN: usize = 29;
const ANSWER_LEN: usize = 15;
const FETCH_LEN: usize = 21;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_FETCHES: usize = 8;
const ANSWERS_PER_MINUTE: usize = 30;

/// True for addresses on a local network: private (RFC 1918), loopback, link-local, and shared CGNAT space is NOT
/// included (it can be another customer's machine).
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        // IPv6 is not used by protocol v1.
        IpAddr::V6(_) => false,
    }
}

fn lookup_bytes(id: &str) -> Option<[u8; 16]> {
    if !crate::settings_pack::is_lookup_id(id) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&id[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn lookup_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A running responder; dropping [`LanServer::stop`]'s sender or calling it stops both sockets.
pub struct LanServer {
    stop: watch::Sender<bool>,
    /// TCP port that serves fetches.
    pub tcp_port: u16,
    /// UDP port that hears queries (the fixed [`LAN_PORT`] unless a test chose another).
    pub udp_port: u16,
}

impl LanServer {
    /// Stops answering and closes both sockets.
    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for LanServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts answering queries for shares in `store`.
/// @param udp_port the query port ([`LAN_PORT`]; tests pass 0 for any free port).
/// @param join_group join the multicast group (false in tests that send to the port directly).
/// @throws a message when the port is taken (another NEXUS on this computer is already offering).
///
/// Security: see the module header; must only be called after the person switched offering on.
pub async fn serve(
    store: FolderStore,
    udp_port: u16,
    join_group: bool,
) -> Result<LanServer, String> {
    let std_udp =
        StdUdp::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, udp_port)).map_err(|_| {
            "The network-sharing port is in use (is another NEXUS already offering shares?)."
                .to_string()
        })?;
    if join_group {
        std_udp
            .join_multicast_v4(&LAN_GROUP, &Ipv4Addr::UNSPECIFIED)
            .map_err(|_| "Could not listen on the local network.".to_string())?;
    }
    std_udp
        .set_nonblocking(true)
        .map_err(|_| "Could not listen on the local network.".to_string())?;
    let udp = UdpSocket::from_std(std_udp)
        .map_err(|_| "Could not listen on the local network.".to_string())?;
    let udp_port = udp.local_addr().map(|a| a.port()).unwrap_or(udp_port);
    let tcp = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|_| "Could not open the network-sharing port.".to_string())?;
    let tcp_port = tcp
        .local_addr()
        .map(|a| a.port())
        .map_err(|_| "Could not open the network-sharing port.".to_string())?;
    let (stop, mut stop_rx) = watch::channel(false);
    let store = Arc::new(store);

    // Query listener.
    let s1 = Arc::clone(&store);
    let mut rx1 = stop_rx.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let mut budget: HashMap<IpAddr, (Instant, usize)> = HashMap::new();
        loop {
            let (n, from) = tokio::select! {
                _ = rx1.changed() => break,
                r = udp.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => continue },
            };
            // SECURITY: local senders only, exact size and magic (CWE-20, SC-7).
            if n != QUERY_LEN || &buf[..4] != b"NXSQ" || buf[4] != VERSION || !is_local(from.ip()) {
                continue;
            }
            // SECURITY: answers per sender per minute (CWE-770).
            let e = budget.entry(from.ip()).or_insert((Instant::now(), 0));
            if e.0.elapsed() > Duration::from_secs(60) {
                *e = (Instant::now(), 0);
            }
            if e.1 >= ANSWERS_PER_MINUTE {
                continue;
            }
            if budget.len() > 4096 {
                budget.retain(|_, v| v.0.elapsed() <= Duration::from_secs(60));
            }
            let id = lookup_hex(&buf[5..21]);
            let s = Arc::clone(&s1);
            let id2 = id.clone();
            let here = tokio::task::spawn_blocking(move || s.has(&id2, now_secs()))
                .await
                .unwrap_or(false);
            if !here {
                continue;
            }
            if let Some(e) = budget.get_mut(&from.ip()) {
                e.1 += 1;
            }
            let mut ans = Vec::with_capacity(ANSWER_LEN);
            ans.extend_from_slice(b"NXSA");
            ans.push(VERSION);
            ans.extend_from_slice(&buf[21..29]);
            ans.extend_from_slice(&tcp_port.to_be_bytes());
            let _ = udp.send_to(&ans, from).await;
        }
    });

    // Fetch server.
    let gate = Arc::new(Semaphore::new(MAX_FETCHES));
    tokio::spawn(async move {
        loop {
            let (mut sock, from) = tokio::select! {
                _ = stop_rx.changed() => break,
                r = tcp.accept() => match r { Ok(v) => v, Err(_) => continue },
            };
            if !is_local(from.ip()) {
                continue;
            }
            // SECURITY: at most MAX_FETCHES at once; extra connections are closed at once (CWE-400).
            let Ok(permit) = Arc::clone(&gate).try_acquire_owned() else {
                continue;
            };
            let s = Arc::clone(&store);
            tokio::spawn(async move {
                let _permit = permit;
                let mut req = [0u8; FETCH_LEN];
                if tokio::time::timeout(IO_TIMEOUT, sock.read_exact(&mut req))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .is_none()
                    || &req[..4] != b"NXSG"
                    || req[4] != VERSION
                {
                    return;
                }
                let id = lookup_hex(&req[5..21]);
                let env =
                    tokio::task::spawn_blocking(move || s.get(&id, now_secs()).ok().flatten())
                        .await
                        .ok()
                        .flatten();
                let mut out = Vec::new();
                match env {
                    Some(e) if e.len() <= MAX_ENVELOPE_BYTES => {
                        out.push(1);
                        out.extend_from_slice(&(e.len() as u32).to_be_bytes());
                        out.extend_from_slice(&e);
                    }
                    _ => out.extend_from_slice(&[0, 0, 0, 0, 0]),
                }
                let _ = tokio::time::timeout(IO_TIMEOUT * 5, sock.write_all(&out)).await;
            });
        }
    });
    Ok(LanServer {
        stop,
        tcp_port,
        udp_port,
    })
}

/// Asks the local network for a share and fetches its envelope from the first computer that has it.
/// @param id the lookup id (32 hex digits) of a share code.
/// @param target where to send the query: the multicast group (`None`) or one address (tests, a known computer).
/// @param wait how long to wait for answers (about 1.5 s is enough on a home network).
/// @returns the envelope bytes, or None when nobody answered with it.
///
/// Security: answers must come from a local address and echo our random nonce; the envelope is size-capped and is
/// still only ciphertext: the caller opens it with the code's key, so a forged one is refused there.
pub async fn find(
    id: &str,
    target: Option<SocketAddr>,
    wait: Duration,
) -> Result<Option<Vec<u8>>, String> {
    let lookup = lookup_bytes(id).ok_or("Not a share id.")?;
    let nonce: [u8; 8] =
        crate::rng::random_bytes().map_err(|_| "No random numbers available.".to_string())?;
    let udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|_| "Could not use the local network.".to_string())?;
    // SECURITY: TTL 1 so the question never leaves the local network (SC-7).
    let _ = udp.set_multicast_ttl_v4(1);
    let mut q = Vec::with_capacity(QUERY_LEN);
    q.extend_from_slice(b"NXSQ");
    q.push(VERSION);
    q.extend_from_slice(&lookup);
    q.extend_from_slice(&nonce);
    let dest = target.unwrap_or(SocketAddr::V4(SocketAddrV4::new(LAN_GROUP, LAN_PORT)));
    udp.send_to(&q, dest)
        .await
        .map_err(|_| "Could not ask the local network.".to_string())?;
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 64];
    let mut tried = 0;
    while Instant::now() < deadline && tried < 4 {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(Ok((n, from))) = tokio::time::timeout(left, udp.recv_from(&mut buf)).await else {
            break;
        };
        if n != ANSWER_LEN
            || &buf[..4] != b"NXSA"
            || buf[4] != VERSION
            || buf[5..13] != nonce
            || !is_local(from.ip())
        {
            continue;
        }
        tried += 1;
        let port = u16::from_be_bytes([buf[13], buf[14]]);
        if let Some(env) = fetch(SocketAddr::new(from.ip(), port), &lookup).await {
            return Ok(Some(env));
        }
    }
    Ok(None)
}

async fn fetch(addr: SocketAddr, lookup: &[u8; 16]) -> Option<Vec<u8>> {
    let mut s = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let mut req = Vec::with_capacity(FETCH_LEN);
    req.extend_from_slice(b"NXSG");
    req.push(VERSION);
    req.extend_from_slice(lookup);
    tokio::time::timeout(IO_TIMEOUT, s.write_all(&req))
        .await
        .ok()?
        .ok()?;
    let mut head = [0u8; 5];
    tokio::time::timeout(IO_TIMEOUT, s.read_exact(&mut head))
        .await
        .ok()?
        .ok()?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    // SECURITY: size cap before allocating (CWE-400, CWE-789).
    if head[0] != 1 || len == 0 || len > MAX_ENVELOPE_BYTES {
        return None;
    }
    let mut env = vec![0u8; len];
    tokio::time::timeout(IO_TIMEOUT * 5, s.read_exact(&mut env))
        .await
        .ok()?
        .ok()?;
    crate::settings_pack::is_envelope(&env).then_some(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_pack::{seal_envelope, Kdf, ShareToken};

    #[tokio::test]
    async fn finds_a_share_over_loopback_and_counts_uses() {
        let rand = ShareToken::random(64).unwrap().lookup_id();
        let dir = std::env::temp_dir().join(format!("settings-lan-{}", &rand[..12]));
        let store = FolderStore::new(dir.clone());
        let token = ShareToken::random(64).unwrap();
        let env = seal_envelope(b"NXSdemo", Kdf::Token, Some(token.bytes()), None).unwrap();
        let (_, rh) = crate::settings_share::new_revoke_token().unwrap();
        let now = now_secs();
        store
            .put(&token.lookup_id(), &env, now + 600, 1, &rh, now)
            .unwrap();
        let srv = serve(FolderStore::new(dir.clone()), 0, false)
            .await
            .unwrap();
        let target = Some(SocketAddr::from(([127, 0, 0, 1], srv.udp_port)));
        // An unknown id gets no answer.
        let other = ShareToken::random(64).unwrap().lookup_id();
        assert!(find(&other, target, Duration::from_millis(300))
            .await
            .unwrap()
            .is_none());
        // The share is found once (max uses 1), then it is gone.
        let got = find(&token.lookup_id(), target, Duration::from_millis(1500))
            .await
            .unwrap();
        assert_eq!(got.as_deref(), Some(env.as_slice()));
        assert!(find(&token.lookup_id(), target, Duration::from_millis(300))
            .await
            .unwrap()
            .is_none());
        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_addresses_only() {
        assert!(is_local("192.168.1.5".parse().unwrap()));
        assert!(is_local("10.0.0.1".parse().unwrap()));
        assert!(is_local("127.0.0.1".parse().unwrap()));
        assert!(is_local("169.254.3.4".parse().unwrap()));
        assert!(!is_local("8.8.8.8".parse().unwrap()));
        assert!(!is_local("100.64.0.1".parse().unwrap()));
        assert!(!is_local("::1".parse().unwrap()));
        assert!(lookup_bytes("zz").is_none());
    }
}
