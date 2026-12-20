// =============================================================================
// File: crates/nexus-swarm/src/relay.rs
// Purpose: NEXUS relay (peer swarm plan SWM-12) for peers that cannot hole-punch (for example symmetric NATs on both
//          sides). Both peers keep an authenticated QUIC session to a relay; the relay splices one QUIC stream from
//          the caller to one stream towards the callee and copies bytes. The two peers then run their own TLS 1.3
//          handshake end to end inside that spliced stream, with the same pinned Ed25519 node keys as a direct
//          session, so the relay only ever sees ciphertext. Requests and answers inside it use the same compressed
//          frames as direct sessions (SWM-D11), multiplexed by request id.
// Inputs:  relay sessions (QUIC, authenticated by the relay's pinned key and by each client's key); the bytes of
//          relayed streams (untrusted, size- and rate-capped); this node's identity and caller policy.
// Outputs: `Session`s whose peer key was proven by the inner TLS handshake; relay counters (no addresses, no bytes).
// Security controls:
//   - End-to-end encryption and authentication: the inner TLS 1.3 session pins the callee's node key from its
//     signed advert and requires the caller's key, exactly like a direct session; the relay holds neither key, so it
//     cannot read, change or impersonate (NIST SC-8, SC-13, IA-3; CWE-300, CWE-319; SWM-G4, SWM-SR-4).
//   - The relay's word about who is calling is never trusted: the callee learns the caller's key only from the
//     inner handshake and applies its normal caller policy (trusted-only, bans) to that key (CWE-290).
//   - A node can register only its own key as a listener: the key is the one its QUIC session proved (CWE-290).
//   - Quotas at the relay: listeners, concurrent splices in total and per node, bytes per splice, a per-node byte
//     rate, an idle timeout, short header deadlines (CWE-400, CWE-770; NIST SC-5).
//   - Bounded multiplexing on relayed sessions: at most 32 requests in flight each way, every record capped at one
//     frame (CWE-400, CWE-409 via `frame::decode`).
//   - Fixed error codes, no peer bytes in errors or logs (CWE-117, CWE-209).
//   - The kill switch: relayed sessions run over the node's own swarm endpoint, which the kill switch closes
//     (SWM-SR-7, NIST SC-24).
// Dependencies: quinn and rustls (already used by `transport`), tokio-rustls 0.26.6 (already in Cargo.lock, aws-lc-rs
//          provider only) to run TLS over the spliced byte stream instead of writing any TLS code here.
// =============================================================================

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::{Connection, RecvStream, SendStream, VarInt};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinHandle;

use crate::frame;
use crate::settings::kill;
use crate::transport::{self, PeerPolicy, Session, SwarmEndpoint, TransportError};

/// ALPN id of the inner, end-to-end TLS session inside a relayed stream.
pub const RELAYED_ALPN: &[u8] = b"nexus-swarm-relayed/1";
/// Relay protocol version (first byte of every relay stream header).
pub const VERSION: u8 = 1;
/// Client → relay: "relay calls for my key to this session".
pub const OP_LISTEN: u8 = 48;
/// Client → relay: "splice me to this node key".
pub const OP_CONNECT: u8 = 49;
/// Relay → listener: "a caller wants you" (the caller key that follows is a hint only).
pub const OP_INCOMING: u8 = 50;
/// Answer codes (one byte).
pub const STATUS_OK: u8 = 0;
pub const STATUS_REFUSED: u8 = 1;
pub const STATUS_NOT_FOUND: u8 = 2;
pub const STATUS_BAD_REQUEST: u8 = 3;

/// Bytes copied per read when splicing.
const CHUNK: usize = 16 << 10;
/// Deadline for a stream header or a one-byte answer.
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline for the inner TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Requests in flight each way on one relayed session (matches the QUIC stream limit of direct sessions).
const MAX_IN_FLIGHT: usize = 32;
/// Inner handshakes a listener runs at once (CWE-770).
const MAX_PENDING_HANDSHAKES: usize = 16;
/// Record header on a relayed session: kind (1) + request id (4) + length (4).
const REC_HEADER: usize = 9;
const REC_REQUEST: u8 = 1;
const REC_ANSWER: u8 = 2;
const REC_RESET: u8 = 3;

/// Why a relay operation failed. Fixed codes; no peer bytes (CWE-117).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// The kill switch is engaged.
    #[error("relay-killed")]
    Killed,
    /// The relay refused (quota) or the callee refused the call.
    #[error("relay-refused")]
    Refused,
    /// The callee is not listening at this relay.
    #[error("relay-not-found")]
    NotFound,
    /// The relay did not understand the request, or answered something unexpected.
    #[error("relay-bad-answer")]
    BadAnswer,
    /// The inner TLS handshake failed (wrong key, untrusted caller, wrong protocol).
    #[error("relay-handshake-failed")]
    Handshake,
    /// A deadline passed.
    #[error("relay-timeout")]
    Timeout,
    /// The relay session or stream closed.
    #[error("relay-closed")]
    Closed,
}

// ---------------------------------------------------------------------------------------------------------------
// Relayed sessions: request / answer records over the inner TLS stream.
// ---------------------------------------------------------------------------------------------------------------

/// The byte stream the inner TLS runs on (a spliced QUIC stream pair).
trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

struct Shared {
    pending: Mutex<HashMap<u32, oneshot::Sender<Option<Vec<u8>>>>>,
    out: mpsc::Sender<Vec<u8>>,
    closed: watch::Sender<bool>,
}

impl Shared {
    fn shut(&self) {
        self.closed.send_replace(true);
        // Dropping the senders wakes every waiting `request` with an error.
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}

fn record(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(REC_HEADER + body.len());
    v.push(kind);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// One end of a relayed session: multiplexed request / answer records inside the end-to-end TLS stream.
pub(crate) struct RelayedLink {
    shared: Arc<Shared>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(u32, Vec<u8>)>>,
    next_id: AtomicU32,
    permits: Semaphore,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for RelayedLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayedLink").finish_non_exhaustive()
    }
}

impl RelayedLink {
    /// Start the reader and writer for `io`, accepting records of at most one frame of `max_message`.
    fn start(io: Box<dyn Io>, max_message: usize) -> Arc<Self> {
        let max_wire = frame::max_wire_len(max_message);
        let (mut rd, mut wr) = tokio::io::split(io);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (in_tx, in_rx) = mpsc::channel::<(u32, Vec<u8>)>(MAX_IN_FLIGHT);
        let shared = Arc::new(Shared {
            pending: Mutex::new(HashMap::new()),
            out: out_tx,
            closed: watch::channel(false).0,
        });
        let sh = Arc::clone(&shared);
        let writer = tokio::spawn(async move {
            while let Some(rec) = out_rx.recv().await {
                if wr.write_all(&rec).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            sh.shut();
        });
        let sh = Arc::clone(&shared);
        let reader = tokio::spawn(async move {
            let mut head = [0u8; REC_HEADER];
            loop {
                if rd.read_exact(&mut head).await.is_err() {
                    break;
                }
                let kind = head[0];
                let id = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
                let len = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) as usize;
                // SECURITY: one record is at most one capped frame; anything larger ends the session (CWE-400).
                if len > max_wire {
                    break;
                }
                let mut body = vec![0u8; len];
                if rd.read_exact(&mut body).await.is_err() {
                    break;
                }
                match kind {
                    REC_REQUEST => {
                        // SECURITY: bounded queue; a peer that floods requests gets resets (CWE-770).
                        if in_tx.try_send((id, body)).is_err() {
                            let _ = sh.out.try_send(record(REC_RESET, id, &[]));
                        }
                    }
                    REC_ANSWER | REC_RESET => {
                        let tx = sh
                            .pending
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .remove(&id);
                        if let Some(tx) = tx {
                            let _ = tx.send((kind == REC_ANSWER).then_some(body));
                        }
                    }
                    // SECURITY: unknown record kinds end the session (CWE-20).
                    _ => break,
                }
            }
            sh.shut();
        });
        Arc::new(Self {
            shared,
            incoming: tokio::sync::Mutex::new(in_rx),
            next_id: AtomicU32::new(1),
            permits: Semaphore::new(MAX_IN_FLIGHT),
            tasks: vec![writer, reader],
        })
    }

    /// Send one framed request and wait for the framed answer.
    pub(crate) async fn request(&self, wire: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        if *self.shared.closed.borrow() {
            return Err(TransportError::Closed);
        }
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| TransportError::Closed)?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.shared
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, tx);
        if self
            .shared
            .out
            .send(record(REC_REQUEST, id, &wire))
            .await
            .is_err()
        {
            self.shared
                .pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
            return Err(TransportError::Closed);
        }
        match rx.await {
            Ok(Some(answer)) => Ok(answer),
            // The peer reset the request (malformed, oversized or too many in flight).
            Ok(None) => Err(TransportError::BadMessage),
            Err(_) => Err(TransportError::Closed),
        }
    }

    /// The peer's next framed request.
    pub(crate) async fn next_request(&self) -> Option<(Vec<u8>, RelayedReply)> {
        let (id, wire) = self.incoming.lock().await.recv().await?;
        Some((
            wire,
            RelayedReply {
                id,
                out: self.shared.out.clone(),
            },
        ))
    }

    pub(crate) fn close(&self) {
        self.shared.shut();
        for t in &self.tasks {
            t.abort();
        }
    }

    pub(crate) async fn closed(&self) {
        let mut rx = self.shared.closed.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }
}

impl Drop for RelayedLink {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// The answer side of a request received on a relayed session.
#[derive(Debug)]
pub(crate) struct RelayedReply {
    id: u32,
    out: mpsc::Sender<Vec<u8>>,
}

impl RelayedReply {
    pub(crate) async fn send(self, wire: Vec<u8>) -> Result<(), TransportError> {
        self.out
            .send(record(REC_ANSWER, self.id, &wire))
            .await
            .map_err(|_| TransportError::Closed)
    }

    pub(crate) async fn reset(self) {
        let _ = self.out.send(record(REC_RESET, self.id, &[])).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Client side: listen for relayed calls, and call through a relay.
// ---------------------------------------------------------------------------------------------------------------

async fn read_status(r: &mut RecvStream, deadline: Duration) -> Result<u8, RelayError> {
    let mut b = [0u8; 1];
    match tokio::time::timeout(deadline, r.read_exact(&mut b)).await {
        Ok(Ok(())) => Ok(b[0]),
        Ok(Err(_)) => Err(RelayError::Closed),
        Err(_) => Err(RelayError::Timeout),
    }
}

fn status_error(s: u8) -> RelayError {
    match s {
        STATUS_REFUSED => RelayError::Refused,
        STATUS_NOT_FOUND => RelayError::NotFound,
        _ => RelayError::BadAnswer,
    }
}

/// The single peer key of an inner TLS session, if it is exactly one Ed25519 raw key.
fn inner_peer_key(
    certs: Option<&[rustls::pki_types::CertificateDer<'static>]>,
) -> Option<[u8; 32]> {
    match certs? {
        [one] => transport::key_from_spki(one.as_ref()),
        _ => None,
    }
}

/// Register this node at the relay behind `relay` (a session dialed with the relay's pinned key), so peers that
/// cannot reach it directly can call it there. The registration lasts as long as the relay session.
///
/// # Errors
/// [`RelayError::Refused`] when the relay is full, [`RelayError::Closed`] / [`RelayError::Timeout`] otherwise.
pub async fn listen(relay: &Session) -> Result<(), RelayError> {
    if kill::is_engaged() {
        return Err(RelayError::Killed);
    }
    let conn = relay.connection().ok_or(RelayError::BadAnswer)?;
    let (mut s, mut r) = conn.open_bi().await.map_err(|_| RelayError::Closed)?;
    s.write_all(&[VERSION, OP_LISTEN])
        .await
        .map_err(|_| RelayError::Closed)?;
    let _ = s.finish();
    match read_status(&mut r, HEADER_TIMEOUT).await? {
        STATUS_OK => Ok(()),
        other => Err(status_error(other)),
    }
}

/// Call `target` (its node key from a signed advert) through the relay behind `relay`.
///
/// # Errors
/// [`RelayError::NotFound`] when the target is not listening there, [`RelayError::Refused`] on a quota or a refusal
/// by the target, [`RelayError::Handshake`] when the far end does not prove `target`'s key.
///
/// # Security
/// The relay picks which stream to splice us to, so the inner TLS handshake pins `target`: a relay that routes us
/// elsewhere gets a failed handshake, never a session (CWE-300, NIST IA-3).
pub async fn connect(
    relay: &Session,
    ep: &SwarmEndpoint,
    target: [u8; 32],
    deadline: Duration,
) -> Result<Session, RelayError> {
    if kill::is_engaged() {
        return Err(RelayError::Killed);
    }
    let conn = relay.connection().ok_or(RelayError::BadAnswer)?;
    let work = async {
        let (mut s, mut r) = conn.open_bi().await.map_err(|_| RelayError::Closed)?;
        let mut head = vec![VERSION, OP_CONNECT];
        head.extend_from_slice(&target);
        s.write_all(&head).await.map_err(|_| RelayError::Closed)?;
        match read_status(&mut r, deadline).await? {
            STATUS_OK => {}
            other => return Err(status_error(other)),
        }
        let cfg = transport::tls_client_config(ep.identity(), target, RELAYED_ALPN)
            .map_err(|_| RelayError::Handshake)?;
        let name = ServerName::try_from("nexus-swarm").map_err(|_| RelayError::Handshake)?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(name, tokio::io::join(r, s))
            .await
            .map_err(|_| RelayError::Handshake)?;
        let (_, c) = tls.get_ref();
        // Defence in depth: the verifier pinned `target`; check the session's key and protocol too.
        if c.alpn_protocol() != Some(RELAYED_ALPN)
            || inner_peer_key(c.peer_certificates()) != Some(target)
        {
            return Err(RelayError::Handshake);
        }
        let max = ep.options().max_message;
        Ok(Session::relayed(
            RelayedLink::start(Box::new(tls), max),
            conn.remote_address(),
            target,
            max,
        ))
    };
    tokio::time::timeout(deadline, work)
        .await
        .unwrap_or(Err(RelayError::Timeout))
}

/// Relayed calls arriving for this node on one relay session. Dropping it stops listening.
pub struct RelayListener {
    rx: tokio::sync::Mutex<mpsc::Receiver<Session>>,
    task: JoinHandle<()>,
}

impl std::fmt::Debug for RelayListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayListener").finish_non_exhaustive()
    }
}

impl RelayListener {
    /// Accept relayed calls on `relay` (after [`listen`] succeeded). Each call runs the inner TLS handshake as the
    /// server, requiring a caller key allowed by the endpoint's caller policy.
    pub fn start(relay: Session, ep: Arc<SwarmEndpoint>) -> Result<Self, RelayError> {
        let conn = relay.connection().cloned().ok_or(RelayError::BadAnswer)?;
        let (tx, rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let task = tokio::spawn(async move {
            let gate = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
            let relay_addr = conn.remote_address();
            while let Ok((s, r)) = conn.accept_bi().await {
                if kill::is_engaged() {
                    return;
                }
                // SECURITY: a bounded number of handshakes at once; extra calls are dropped (CWE-770).
                let Ok(permit) = Arc::clone(&gate).try_acquire_owned() else {
                    continue;
                };
                let (ep, tx) = (Arc::clone(&ep), tx.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(sess)) =
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, answer_call(s, r, &ep, relay_addr))
                            .await
                    {
                        let _ = tx.send(sess).await;
                    }
                });
            }
        });
        Ok(Self {
            rx: tokio::sync::Mutex::new(rx),
            task,
        })
    }

    /// The next relayed session, or `None` once the relay session has closed.
    pub async fn accept(&self) -> Option<Session> {
        self.rx.lock().await.recv().await
    }
}

impl Drop for RelayListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn answer_call(
    mut s: SendStream,
    mut r: RecvStream,
    ep: &SwarmEndpoint,
    relay_addr: SocketAddr,
) -> Result<Session, RelayError> {
    let mut head = [0u8; 34];
    tokio::time::timeout(HEADER_TIMEOUT, r.read_exact(&mut head))
        .await
        .map_err(|_| RelayError::Timeout)?
        .map_err(|_| RelayError::Closed)?;
    if head[0] != VERSION || head[1] != OP_INCOMING {
        let _ = s.reset(VarInt::from_u32(3));
        return Err(RelayError::BadAnswer);
    }
    // The relay's claim of who is calling is only used to refuse early in trusted-only mode; the inner handshake
    // decides (CWE-290).
    let mut hint = [0u8; 32];
    hint.copy_from_slice(&head[2..]);
    let policy = ep.options().policy.clone();
    if let PeerPolicy::Only(set) = &policy {
        if !set.contains(&hint) {
            let _ = s.write_all(&[STATUS_REFUSED]).await;
            let _ = s.finish();
            return Err(RelayError::Refused);
        }
    }
    s.write_all(&[STATUS_OK])
        .await
        .map_err(|_| RelayError::Closed)?;
    let cfg = transport::tls_server_config(ep.identity(), &policy, RELAYED_ALPN)
        .map_err(|_| RelayError::Handshake)?;
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
        .accept(tokio::io::join(r, s))
        .await
        .map_err(|_| RelayError::Handshake)?;
    let (_, c) = tls.get_ref();
    if c.alpn_protocol() != Some(RELAYED_ALPN) {
        return Err(RelayError::Handshake);
    }
    let key = inner_peer_key(c.peer_certificates()).ok_or(RelayError::Handshake)?;
    let max = ep.options().max_message;
    Ok(Session::relayed(
        RelayedLink::start(Box::new(tls), max),
        relay_addr,
        key,
        max,
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// Relay server.
// ---------------------------------------------------------------------------------------------------------------

/// Relay quotas. Defaults suit a small public relay.
#[derive(Debug, Clone)]
pub struct RelayLimits {
    /// Nodes registered as listeners at once.
    pub max_listeners: usize,
    /// Splices open at once in total.
    pub max_splices: usize,
    /// Splices open at once that involve one node (as caller or callee).
    pub max_splices_per_node: usize,
    /// Bytes one splice may carry (both directions together) before it is cut.
    pub max_bytes_per_splice: u64,
    /// Bytes per second one node may send through the relay (all its splices together).
    pub node_bytes_per_sec: u64,
    /// A splice with no bytes in either direction for this long is closed.
    pub idle: Duration,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_listeners: 10_000,
            max_splices: 1_000,
            max_splices_per_node: 8,
            max_bytes_per_splice: 1 << 30,
            node_bytes_per_sec: 2 << 20,
            idle: Duration::from_secs(120),
        }
    }
}

/// Relay counters (no addresses, no node ids, no bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayCounters {
    pub listeners: u64,
    pub active_splices: u64,
    pub splices: u64,
    pub refused_quota: u64,
    pub not_found: u64,
    pub cut_byte_cap: u64,
    pub bytes_forwarded: u64,
    pub bad_requests: u64,
}

impl RelayCounters {
    /// JSON for the server's stderr lines.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "listeners": self.listeners,
            "active_splices": self.active_splices,
            "splices": self.splices,
            "refused_quota": self.refused_quota,
            "not_found": self.not_found,
            "cut_byte_cap": self.cut_byte_cap,
            "bytes_forwarded": self.bytes_forwarded,
            "bad_requests": self.bad_requests,
        })
    }
}

#[derive(Default)]
struct Counters {
    splices: AtomicU64,
    refused_quota: AtomicU64,
    not_found: AtomicU64,
    cut_byte_cap: AtomicU64,
    bytes_forwarded: AtomicU64,
    bad_requests: AtomicU64,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

/// The relay: listeners by node key, quotas, counters.
pub struct RelayServer {
    limits: RelayLimits,
    listeners: Mutex<HashMap<[u8; 32], Connection>>,
    active: Mutex<HashMap<[u8; 32], usize>>,
    total: AtomicUsize,
    buckets: Mutex<HashMap<[u8; 32], Bucket>>,
    c: Counters,
    tap: Mutex<Option<std::sync::mpsc::Sender<Vec<u8>>>>,
}

impl std::fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayServer")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Answer a caller with a refusal code and end the stream.
async fn refuse(s: &mut SendStream, code: u8) {
    let _ = s.write_all(&[code]).await;
    let _ = s.finish();
}

/// A reserved splice slot; released on drop so every exit path frees its quota.
struct Slot<'a> {
    relay: &'a RelayServer,
    a: [u8; 32],
    b: [u8; 32],
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut act = self.relay.active.lock().unwrap_or_else(|p| p.into_inner());
        for k in [self.a, self.b] {
            if let Some(n) = act.get_mut(&k) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    act.remove(&k);
                    // No splices left for this node: forget its rate bucket so the map stays bounded.
                    self.relay
                        .buckets
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&k);
                }
            }
        }
        self.relay.total.fetch_sub(1, Ordering::Relaxed);
    }
}

impl RelayServer {
    /// A relay with these quotas.
    pub fn new(limits: RelayLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            listeners: Mutex::new(HashMap::new()),
            active: Mutex::new(HashMap::new()),
            total: AtomicUsize::new(0),
            buckets: Mutex::new(HashMap::new()),
            c: Counters::default(),
            tap: Mutex::new(None),
        })
    }

    /// Lab tests only: receive a copy of every chunk the relay forwards, to show it is ciphertext. It sees exactly
    /// what any relay operator could capture, nothing more.
    pub fn set_lab_tap(&self, tx: std::sync::mpsc::Sender<Vec<u8>>) {
        *self.tap.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
    }

    /// Current counters.
    pub fn counters(&self) -> RelayCounters {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        RelayCounters {
            listeners: self
                .listeners
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len() as u64,
            active_splices: self.total.load(Ordering::Relaxed) as u64,
            splices: g(&self.c.splices),
            refused_quota: g(&self.c.refused_quota),
            not_found: g(&self.c.not_found),
            cut_byte_cap: g(&self.c.cut_byte_cap),
            bytes_forwarded: g(&self.c.bytes_forwarded),
            bad_requests: g(&self.c.bad_requests),
        }
    }

    /// Serve every session `ep` accepts until it closes.
    pub async fn serve(self: Arc<Self>, ep: Arc<SwarmEndpoint>) {
        while let Some(s) = ep.accept().await {
            tokio::spawn(Arc::clone(&self).client(s));
        }
    }

    async fn client(self: Arc<Self>, s: Session) {
        let Some(conn) = s.connection().cloned() else {
            return;
        };
        let node = s.peer_key();
        // QUIC caps streams per connection (32), so one client cannot open unbounded work here (CWE-770).
        while let Ok((send, recv)) = conn.accept_bi().await {
            tokio::spawn(Arc::clone(&self).stream(node, conn.clone(), send, recv));
        }
        let mut l = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
        if l.get(&node)
            .is_some_and(|c| c.stable_id() == conn.stable_id())
        {
            l.remove(&node);
        }
    }

    async fn stream(
        self: Arc<Self>,
        node: [u8; 32],
        conn: Connection,
        mut send: SendStream,
        mut recv: RecvStream,
    ) {
        let mut head = [0u8; 2];
        let ok = matches!(
            tokio::time::timeout(HEADER_TIMEOUT, recv.read_exact(&mut head)).await,
            Ok(Ok(()))
        );
        if !ok || head[0] != VERSION {
            self.c.bad_requests.fetch_add(1, Ordering::Relaxed);
            let _ = send.reset(VarInt::from_u32(3));
            return;
        }
        match head[1] {
            OP_LISTEN => {
                // SECURITY: the key registered is the one this QUIC session proved (CWE-290).
                let status = {
                    let mut l = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
                    if l.len() >= self.limits.max_listeners && !l.contains_key(&node) {
                        self.c.refused_quota.fetch_add(1, Ordering::Relaxed);
                        STATUS_REFUSED
                    } else {
                        l.insert(node, conn);
                        STATUS_OK
                    }
                };
                let _ = send.write_all(&[status]).await;
                let _ = send.finish();
            }
            OP_CONNECT => {
                let mut target = [0u8; 32];
                let ok = matches!(
                    tokio::time::timeout(HEADER_TIMEOUT, recv.read_exact(&mut target)).await,
                    Ok(Ok(()))
                );
                if !ok || target == node {
                    self.c.bad_requests.fetch_add(1, Ordering::Relaxed);
                    let _ = send.write_all(&[STATUS_BAD_REQUEST]).await;
                    let _ = send.finish();
                    return;
                }
                self.connect(node, target, send, recv).await;
            }
            _ => {
                self.c.bad_requests.fetch_add(1, Ordering::Relaxed);
                let _ = send.write_all(&[STATUS_BAD_REQUEST]).await;
                let _ = send.finish();
            }
        }
    }

    /// Reserve a splice slot for `a` and `b`, or `None` when a quota is reached (CWE-770).
    fn reserve(&self, a: [u8; 32], b: [u8; 32]) -> Option<Slot<'_>> {
        let mut act = self.active.lock().unwrap_or_else(|p| p.into_inner());
        let per = self.limits.max_splices_per_node;
        if self.total.load(Ordering::Relaxed) >= self.limits.max_splices
            || act.get(&a).copied().unwrap_or(0) >= per
            || act.get(&b).copied().unwrap_or(0) >= per
        {
            return None;
        }
        *act.entry(a).or_default() += 1;
        *act.entry(b).or_default() += 1;
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(Slot { relay: self, a, b })
    }

    async fn connect(
        &self,
        caller: [u8; 32],
        target: [u8; 32],
        mut c_send: SendStream,
        c_recv: RecvStream,
    ) {
        let Some(slot) = self.reserve(caller, target) else {
            self.c.refused_quota.fetch_add(1, Ordering::Relaxed);
            return refuse(&mut c_send, STATUS_REFUSED).await;
        };
        let callee = self
            .listeners
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&target)
            .cloned();
        let Some(callee) = callee else {
            self.c.not_found.fetch_add(1, Ordering::Relaxed);
            return refuse(&mut c_send, STATUS_NOT_FOUND).await;
        };
        let opened = tokio::time::timeout(HEADER_TIMEOUT, callee.open_bi()).await;
        let Ok(Ok((mut t_send, mut t_recv))) = opened else {
            return refuse(&mut c_send, STATUS_NOT_FOUND).await;
        };
        let mut head = vec![VERSION, OP_INCOMING];
        head.extend_from_slice(&caller);
        if t_send.write_all(&head).await.is_err() {
            return refuse(&mut c_send, STATUS_NOT_FOUND).await;
        }
        match read_status(&mut t_recv, HEADER_TIMEOUT).await {
            Ok(STATUS_OK) => {}
            _ => return refuse(&mut c_send, STATUS_REFUSED).await,
        }
        if c_send.write_all(&[STATUS_OK]).await.is_err() {
            return;
        }
        self.c.splices.fetch_add(1, Ordering::Relaxed);
        // From here on the relay only copies bytes: the end-to-end TLS handshake and everything after it pass
        // through unread (SWM-SR-4).
        let used = AtomicU64::new(0);
        let last = AtomicU64::new(0);
        let start = Instant::now();
        let stop = watch::channel(false).0;
        let mut c_recv = c_recv;
        tokio::join!(
            self.pump(&mut c_recv, &mut t_send, caller, &used, &last, start, &stop),
            self.pump(&mut t_recv, &mut c_send, target, &used, &last, start, &stop),
        );
        drop(slot);
    }

    /// Copy one direction of a splice, charging `payer`'s rate bucket and the splice's byte cap.
    #[allow(clippy::too_many_arguments)]
    async fn pump(
        &self,
        from: &mut RecvStream,
        to: &mut SendStream,
        payer: [u8; 32],
        used: &AtomicU64,
        last: &AtomicU64,
        start: Instant,
        stop: &watch::Sender<bool>,
    ) {
        let mut rx = stop.subscribe();
        let mut buf = vec![0u8; CHUNK];
        let idle = self.limits.idle;
        let ok = loop {
            let read = tokio::select! {
                r = tokio::time::timeout(idle, from.read(&mut buf)) => r,
                _ = rx.wait_for(|v| *v) => break false,
            };
            let n = match read {
                Ok(Ok(Some(n))) => n,
                // Clean end of this direction: pass the end on.
                Ok(Ok(None)) => break true,
                Ok(Err(_)) => break false,
                Err(_) => {
                    // No bytes this way for `idle`: close only if the other direction was quiet too.
                    let quiet = start.elapsed().as_millis() as u64 - last.load(Ordering::Relaxed);
                    if quiet >= idle.as_millis() as u64 {
                        break false;
                    }
                    continue;
                }
            };
            last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
            // SECURITY: per-splice byte cap (CWE-770).
            if used.fetch_add(n as u64, Ordering::Relaxed) + n as u64
                > self.limits.max_bytes_per_splice
            {
                self.c.cut_byte_cap.fetch_add(1, Ordering::Relaxed);
                break false;
            }
            // SECURITY: per-node byte rate (CWE-770, NIST SC-5).
            self.take_tokens(payer, n).await;
            if let Some(tap) = self.tap.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
                let _ = tap.send(buf[..n].to_vec());
            }
            if to.write_all(&buf[..n]).await.is_err() {
                break false;
            }
            self.c
                .bytes_forwarded
                .fetch_add(n as u64, Ordering::Relaxed);
        };
        if ok {
            let _ = to.finish();
        } else {
            // Any failure tears down both directions.
            stop.send_replace(true);
            let _ = to.reset(VarInt::from_u32(4));
            let _ = from.stop(VarInt::from_u32(4));
        }
    }

    async fn take_tokens(&self, node: [u8; 32], n: usize) {
        let rate = self.limits.node_bytes_per_sec.max(1) as f64;
        let burst = rate.max((CHUNK * 4) as f64);
        loop {
            let wait = {
                let mut b = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
                let e = b.entry(node).or_insert(Bucket {
                    tokens: burst,
                    at: Instant::now(),
                });
                let now = Instant::now();
                e.tokens = (e.tokens + now.duration_since(e.at).as_secs_f64() * rate).min(burst);
                e.at = now;
                if e.tokens >= n as f64 {
                    e.tokens -= n as f64;
                    None
                } else {
                    Some(Duration::from_secs_f64((n as f64 - e.tokens) / rate))
                }
            };
            match wait {
                None => return,
                Some(w) => tokio::time::sleep(w).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip_layout() {
        let r = record(REC_ANSWER, 7, b"abc");
        assert_eq!(r, vec![2, 0, 0, 0, 7, 0, 0, 0, 3, b'a', b'b', b'c']);
    }

    #[test]
    fn status_codes_map_to_errors() {
        assert_eq!(status_error(STATUS_REFUSED), RelayError::Refused);
        assert_eq!(status_error(STATUS_NOT_FOUND), RelayError::NotFound);
        assert_eq!(status_error(STATUS_BAD_REQUEST), RelayError::BadAnswer);
    }

    #[test]
    fn quota_slots_are_released() {
        let r = RelayServer::new(RelayLimits {
            max_splices: 2,
            max_splices_per_node: 1,
            ..Default::default()
        });
        let (a, b, c, d) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let s1 = r.reserve(a, b).expect("first");
        assert!(r.reserve(a, c).is_none(), "per-node cap");
        let s2 = r.reserve(c, d).expect("second");
        assert!(r.reserve([5; 32], [6; 32]).is_none(), "total cap");
        drop(s1);
        drop(s2);
        assert_eq!(r.counters().active_splices, 0);
        assert!(r.reserve(a, c).is_some());
    }
}
