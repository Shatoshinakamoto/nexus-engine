// =============================================================================
// File: crates/nexus-runtime/src/p2pg_tls.rs
// Purpose: Mutual TLS 1.3 transport and the framed channel for the P2P-AI stage protocol (ADR-038 phase E4,
//          `nexus-runtime stage worker|head`). Same trust model as the C++ `MtlsTransport` / `Channel`, so a NEXUS
//          stage and a C++ stage can talk: a pinned cluster CA, mandatory client certificates, the dialed IP bound
//          to the server certificate's SAN, optional CRL, and the peer's identity taken from its one SPIFFE URI SAN
//          (`spiffe://<trust-domain>/peer/<id>`), which the stage protocol then binds to the signed plan.
// Inputs / trust boundaries: TCP bytes from the network (untrusted until the handshake and frame checks pass);
//          PEM files named by the operator (CA, certificate, private key, CRL).
// Outputs: a [`Channel`] that sends and receives `P2PG` frames with deadlines, and reports the authenticated peer id.
// Security controls:
//   - NIST SC-8 / SC-13 / SP 800-52r2: TLS 1.3 only (rustls, aws-lc-rs provider since NTI-92 with
//     X25519MLKEM768 offered first; no TLS 1.2, no plaintext mode at all).
//   - CWE-287 / CWE-295 / NIST IA-3: client certificates required and chained to the pinned CA (webpki); the
//     client checks the server certificate against the dialed IP address (CWE-297).
//   - CWE-299: a configured CRL is enforced for end-entity certificates (C++ X509_V_FLAG_CRL_CHECK behaviour).
//   - CWE-290: peer id = the certificate's single SPIFFE URI SAN in the configured trust domain.
//   - CWE-400: one deadline per handshake, per frame sent and per frame received; a peer that stalls is dropped.
//   - CWE-770: the frame header is checked against the channel's payload cap before the payload is read.
//   - Known limit: webpki does not implement URI name constraints and refuses CAs that carry them (fail closed).
//     P2P-AI's own p2psplit helper CA sets one; see docs/features/p2pg-stage-worker.md.
// Dependencies: rustls 0.23.46 (workspace pin, aws-lc-rs provider via nexus-tls), nexus-p2pg.
// =============================================================================

//! Mutual TLS 1.3 channel for the P2P-AI stage protocol.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_p2pg::frame::{self, Frame, MsgType, HEADER_SIZE};
use nexus_p2pg::{ErrorCode, P2pgError};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

/// Result of this module: protocol errors with fixed details.
pub type TlsResult<T> = std::result::Result<T, P2pgError>;

fn e(code: ErrorCode, d: &'static str) -> P2pgError {
    P2pgError::new(code, d)
}

/// TLS material and identity rules, from `--ca --cert --key [--crl] [--trust-domain]`.
#[derive(Debug, Clone, Default)]
pub struct TlsFiles {
    /// Cluster CA (trust anchor).
    pub ca: PathBuf,
    /// This node's certificate chain (its URI SAN names this node's peer id).
    pub cert: PathBuf,
    /// Private key for `cert` (secret).
    pub key: PathBuf,
    /// Optional CRL (PEM).
    pub crl: Option<PathBuf>,
    /// Required SPIFFE trust domain of the peer; empty accepts any under the CA.
    pub trust_domain: String,
}

/// TLS provider for the stage channel.
///
/// # Security
/// NTI-92: the workspace aws-lc-rs provider (explicit, not the process default) so a stage offers the hybrid
/// X25519MLKEM768 group first (FIPS 203) and still completes with a classical-only peer such as an older C++ stage.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    nexus_tls::provider()
}

fn load_roots(f: &TlsFiles) -> TlsResult<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    let certs = CertificateDer::pem_file_iter(&f.ca)
        .map_err(|_| e(ErrorCode::InvalidArgument, "failed to load CA cert"))?;
    for c in certs {
        let c = c.map_err(|_| e(ErrorCode::InvalidArgument, "failed to load CA cert"))?;
        roots
            .add(c)
            .map_err(|_| e(ErrorCode::InvalidArgument, "failed to load CA cert"))?;
    }
    if roots.is_empty() {
        return Err(e(ErrorCode::InvalidArgument, "CA file has no certificate"));
    }
    Ok(Arc::new(roots))
}

fn load_crls(f: &TlsFiles) -> TlsResult<Vec<CertificateRevocationListDer<'static>>> {
    let Some(p) = &f.crl else {
        return Ok(Vec::new());
    };
    let crls: Vec<_> = CertificateRevocationListDer::pem_file_iter(p)
        .map_err(|_| e(ErrorCode::InvalidArgument, "failed to load CRL"))?
        .collect::<Result<_, _>>()
        .map_err(|_| e(ErrorCode::InvalidArgument, "failed to load CRL"))?;
    if crls.is_empty() {
        return Err(e(ErrorCode::InvalidArgument, "CRL file has no CRL"));
    }
    Ok(crls)
}

fn load_identity(
    f: &TlsFiles,
) -> TlsResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain: Vec<_> = CertificateDer::pem_file_iter(&f.cert)
        .map_err(|_| e(ErrorCode::InvalidArgument, "failed to load certificate"))?
        .collect::<Result<_, _>>()
        .map_err(|_| e(ErrorCode::InvalidArgument, "failed to load certificate"))?;
    if chain.is_empty() {
        return Err(e(
            ErrorCode::InvalidArgument,
            "certificate file has no certificate",
        ));
    }
    // SECURITY: credentials come from configured files, never compiled in (CWE-321).
    let key = PrivateKeyDer::from_pem_file(&f.key)
        .map_err(|_| e(ErrorCode::InvalidArgument, "failed to load private key"))?;
    Ok((chain, key))
}

/// Server side (tail worker): TLS 1.3 only, client certificate required from the pinned CA.
///
/// # Errors
/// `InvalidArgument` naming the file that failed, or a key that does not match the certificate.
pub fn server_config(f: &TlsFiles) -> TlsResult<Arc<ServerConfig>> {
    let roots = load_roots(f)?;
    let crls = load_crls(f)?;
    let mut vb = WebPkiClientVerifier::builder_with_provider(roots, provider());
    if !crls.is_empty() {
        // SECURITY: enforce the CRL for the leaf (CWE-299), like the C++ X509_V_FLAG_CRL_CHECK.
        vb = vb.with_crls(crls).only_check_end_entity_revocation();
    }
    let verifier = vb
        .build()
        .map_err(|_| e(ErrorCode::InvalidArgument, "client verifier"))?;
    let (chain, key) = load_identity(f)?;
    ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13]) // SECURITY: TLS 1.3 only, no downgrade
        .map_err(|_| e(ErrorCode::InvalidArgument, "TLS 1.3 unavailable"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map(Arc::new)
        .map_err(|_| {
            e(
                ErrorCode::InvalidArgument,
                "private key does not match cert",
            )
        })
}

/// Client side (head): TLS 1.3 only, server checked against the CA and the dialed IP, client certificate sent.
///
/// # Errors
/// As [`server_config`].
pub fn client_config(f: &TlsFiles) -> TlsResult<Arc<ClientConfig>> {
    let roots = load_roots(f)?;
    let crls = load_crls(f)?;
    let mut vb = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider());
    if !crls.is_empty() {
        vb = vb.with_crls(crls).only_check_end_entity_revocation();
    }
    let verifier = vb
        .build()
        .map_err(|_| e(ErrorCode::InvalidArgument, "server verifier"))?;
    let (chain, key) = load_identity(f)?;
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| e(ErrorCode::InvalidArgument, "TLS 1.3 unavailable"))?
        .with_webpki_verifier(verifier)
        .with_client_auth_cert(chain, key)
        .map(Arc::new)
        .map_err(|_| {
            e(
                ErrorCode::InvalidArgument,
                "private key does not match cert",
            )
        })
}

enum Conn {
    Server(Box<StreamOwned<ServerConnection, TcpStream>>),
    Client(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Conn {
    fn tcp(&self) -> &TcpStream {
        match self {
            Conn::Server(s) => &s.sock,
            Conn::Client(s) => &s.sock,
        }
    }
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Server(s) => s.read(b),
            Conn::Client(s) => s.read(b),
        }
    }
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        match self {
            Conn::Server(s) => s.write_all(b).and_then(|_| s.flush()),
            Conn::Client(s) => s.write_all(b).and_then(|_| s.flush()),
        }
    }
    fn close(&mut self) {
        match self {
            Conn::Server(s) => {
                s.conn.send_close_notify();
                let _ = s.flush();
            }
            Conn::Client(s) => {
                s.conn.send_close_notify();
                let _ = s.flush();
            }
        }
        let _ = self.tcp().shutdown(std::net::Shutdown::Both);
    }
}

/// One authenticated, framed session channel (C++ `Channel` over `MtlsTransport`).
pub struct Channel {
    conn: Conn,
    session_id: u64,
    max_payload: usize,
    peer_id: String,
    remote: String,
}

fn ms(d: i64) -> Duration {
    Duration::from_millis(d.max(1) as u64)
}

fn peer_from(certs: Option<&[CertificateDer<'_>]>, trust_domain: &str) -> TlsResult<String> {
    let leaf = certs
        .and_then(|c| c.first())
        .ok_or(e(ErrorCode::InvalidArgument, "no peer certificate"))?;
    nexus_p2pg::spiffe::peer_id_from_cert(leaf.as_ref(), trust_domain)
}

impl Channel {
    /// Completes the server handshake on an accepted socket within `timeout_ms` (slowloris defence, CWE-400).
    ///
    /// # Errors
    /// `InvalidArgument` when the handshake fails or the client certificate has no valid SPIFFE peer id.
    pub fn accept(
        cfg: Arc<ServerConfig>,
        mut tcp: TcpStream,
        trust_domain: &str,
        max_payload: usize,
        timeout_ms: i64,
    ) -> TlsResult<Self> {
        let remote = tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let deadline = Instant::now() + ms(timeout_ms);
        let _ = tcp.set_nodelay(true);
        let mut conn =
            ServerConnection::new(cfg).map_err(|_| e(ErrorCode::InvalidArgument, "TLS setup"))?;
        while conn.is_handshaking() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(e(ErrorCode::InvalidTransition, "TLS handshake timed out"));
            }
            let _ = tcp.set_read_timeout(Some(left));
            let _ = tcp.set_write_timeout(Some(left));
            conn.complete_io(&mut tcp)
                .map_err(|_| e(ErrorCode::InvalidArgument, "TLS handshake failed"))?;
        }
        let peer_id = peer_from(conn.peer_certificates(), trust_domain)?;
        Ok(Self {
            conn: Conn::Server(Box::new(StreamOwned::new(conn, tcp))),
            session_id: 0,
            max_payload,
            peer_id,
            remote,
        })
    }

    /// Dials `addr` (IPv4 literal) and completes the client handshake within `timeout_ms`.
    ///
    /// # Errors
    /// `InvalidArgument` when the connection or handshake fails, or the server has no valid SPIFFE peer id.
    pub fn connect(
        cfg: Arc<ClientConfig>,
        addr: SocketAddr,
        trust_domain: &str,
        session_id: u64,
        max_payload: usize,
        timeout_ms: i64,
    ) -> TlsResult<Self> {
        let deadline = Instant::now() + ms(timeout_ms);
        let mut tcp = TcpStream::connect_timeout(&addr, ms(timeout_ms))
            .map_err(|_| e(ErrorCode::InvalidArgument, "connect failed"))?;
        let _ = tcp.set_nodelay(true);
        // SECURITY: the server certificate must carry a SAN for the dialed IP (CWE-297).
        let name = ServerName::IpAddress(addr.ip().into());
        let mut conn = ClientConnection::new(cfg, name)
            .map_err(|_| e(ErrorCode::InvalidArgument, "TLS setup"))?;
        while conn.is_handshaking() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(e(ErrorCode::InvalidTransition, "TLS handshake timed out"));
            }
            let _ = tcp.set_read_timeout(Some(left));
            let _ = tcp.set_write_timeout(Some(left));
            conn.complete_io(&mut tcp)
                .map_err(|_| e(ErrorCode::InvalidArgument, "TLS handshake failed"))?;
        }
        let peer_id = peer_from(conn.peer_certificates(), trust_domain)?;
        Ok(Self {
            conn: Conn::Client(Box::new(StreamOwned::new(conn, tcp))),
            session_id,
            max_payload,
            peer_id,
            remote: addr.to_string(),
        })
    }

    /// The peer id from the peer's certificate (authenticated).
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Remote address, for logs only (never for authorization).
    pub fn remote(&self) -> &str {
        &self.remote
    }

    /// Session id stamped on sent frames (0 until bound in worker mode).
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Binds an unbound channel to `sid` once. Callers bind only after the plan and the head's Open verified.
    ///
    /// # Errors
    /// `InvalidTransition` when already bound or `sid` is 0.
    pub fn bind_session(&mut self, sid: u64) -> TlsResult<()> {
        if self.session_id != 0 || sid == 0 {
            return Err(e(
                ErrorCode::InvalidTransition,
                "channel session already bound or zero",
            ));
        }
        self.session_id = sid;
        Ok(())
    }

    /// Sends one frame within `timeout_ms`; on timeout the channel is closed (a partial record cannot resume).
    ///
    /// # Errors
    /// `PayloadTooLarge`, or `InvalidTransition` when the write fails or times out.
    pub fn send_frame(
        &mut self,
        t: MsgType,
        seq: u64,
        payload: &[u8],
        timeout_ms: i64,
    ) -> TlsResult<()> {
        let bytes = frame::encode(t, self.session_id, seq, payload, self.max_payload)?;
        let _ = self.conn.tcp().set_write_timeout(Some(ms(timeout_ms)));
        if self.conn.write_all(&bytes).is_err() {
            self.close();
            return Err(e(ErrorCode::InvalidTransition, "send failed or timed out"));
        }
        Ok(())
    }

    fn read_exact_by(&mut self, buf: &mut [u8], deadline: Instant) -> TlsResult<()> {
        let mut got = 0;
        while got < buf.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(e(ErrorCode::InvalidTransition, "receive timed out"));
            }
            let _ = self.conn.tcp().set_read_timeout(Some(left));
            match self.conn.read(&mut buf[got..]) {
                Ok(0) => return Err(e(ErrorCode::Truncated, "connection closed")),
                Ok(n) => got += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(e(ErrorCode::InvalidTransition, "receive timed out"))
                }
                Err(_) => return Err(e(ErrorCode::Truncated, "connection failed")),
            }
        }
        Ok(())
    }

    /// Receives one frame within one deadline of `timeout_ms`. The header (magic, version, type, length cap) is
    /// checked before the payload is read (CWE-770). Framing errors are fatal; the caller ends the session.
    ///
    /// # Errors
    /// Framing errors from `nexus_p2pg::frame`, `Truncated` on EOF, `InvalidTransition` on timeout.
    pub fn recv_frame(&mut self, timeout_ms: i64) -> TlsResult<Frame> {
        let deadline = Instant::now() + ms(timeout_ms);
        let mut h = [0u8; HEADER_SIZE];
        self.read_exact_by(&mut h, deadline)?;
        let header = frame::decode_header(&h, self.max_payload)?;
        let mut payload = vec![0u8; header.payload_len as usize];
        self.read_exact_by(&mut payload, deadline)?;
        frame::finish(header, payload)
    }

    /// Sends one latent frame (C1, `nexus_p2pg::latent`, type 0x4E01) within `timeout_ms`. Only for channels
    /// between two NEXUS peers that agreed to exchange latent packets; a C++ stage would close on it.
    ///
    /// # Errors
    /// `PayloadTooLarge`, or `InvalidTransition` when the write fails or times out (the channel is then closed).
    pub fn send_latent(&mut self, seq: u64, payload: &[u8], timeout_ms: i64) -> TlsResult<()> {
        let bytes =
            nexus_p2pg::latent::encode_frame(self.session_id, seq, payload, self.max_payload)?;
        let _ = self.conn.tcp().set_write_timeout(Some(ms(timeout_ms)));
        if self.conn.write_all(&bytes).is_err() {
            self.close();
            return Err(e(ErrorCode::InvalidTransition, "send failed or timed out"));
        }
        Ok(())
    }

    /// Receives one latent frame within one deadline. The header is checked first (latent type only, length
    /// under this channel's cap, CWE-770); a stage frame here is a fatal `UnknownMessageType`.
    ///
    /// # Errors
    /// Framing errors from `nexus_p2pg::latent`, `Truncated` on EOF, `InvalidTransition` on timeout.
    pub fn recv_latent(&mut self, timeout_ms: i64) -> TlsResult<nexus_p2pg::latent::LatentFrame> {
        let deadline = Instant::now() + ms(timeout_ms);
        let mut h = [0u8; HEADER_SIZE];
        self.read_exact_by(&mut h, deadline)?;
        let header = nexus_p2pg::latent::decode_frame_header(&h, self.max_payload)?;
        let mut payload = vec![0u8; header.payload_len as usize];
        self.read_exact_by(&mut payload, deadline)?;
        nexus_p2pg::latent::finish_frame(header, payload)
    }

    /// Sends close_notify and shuts the socket down. Idempotent enough for error paths.
    pub fn close(&mut self) {
        self.conn.close();
    }
}
