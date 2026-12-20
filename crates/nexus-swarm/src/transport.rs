// =============================================================================
// File: crates/nexus-swarm/src/transport.rs
// Purpose: Peer sessions for the NEXUS swarm (peer swarm plan SWM-6, decisions SWM-D6 and SWM-D11): QUIC with
//          TLS 1.3 over the same UDP socket the STUN client used, both ends authenticated by their swarm node keys
//          (Ed25519 raw public keys, RFC 7250, no X.509 and no certificate authority), compressed-then-encrypted
//          request / response messages, and hole punching by racing simultaneous dials over every candidate address.
//          `Session` also wraps relayed sessions (`relay`, SWM-12) so callers use one API for both.
// Inputs:  this node's `NodeIdentity`, a bound UDP socket, the capability switches (consent), candidate addresses and
//          the expected node key of a peer (from its signed advert, SWM-3). Everything from the network is untrusted.
// Outputs: `Session`s with an authenticated peer node id.
// Security controls:
//   - TLS 1.3 only, aws-lc-rs provider (NTI-92, X25519MLKEM768 first), AEAD suites only (AES-GCM, ChaCha20-Poly1305); no 0-RTT data (replay) (NIST SC-8,
//     SC-13, SP 800-52r2; CWE-319, CWE-294).
//   - Mutual authentication: the dialer pins the peer's node key from its signed advert; the listener requires a
//     client key and learns the caller's node id from the handshake. Only Ed25519 keys, one key, no chain; any other
//     key type or encoding is refused (NIST IA-3, SC-23; CWE-295, CWE-287; SWM-SR-4).
//   - The node's private key never leaves `NodeIdentity`; TLS signs through it (CWE-321, SP 800-57).
//   - No traffic before consent and none after the kill switch: binding needs `switches.enabled` and a released kill
//     switch, and engaging the kill switch closes the endpoint and every session (SWM-SR-7, NIST SC-24).
//   - Dialing and accepting only public addresses unless the caller asks for lab mode (CWE-918, NIST SC-7, SWM-SR-8).
//   - Address validation (QUIC Retry) before a handshake from an unvalidated source, on top of QUIC's 3x
//     anti-amplification limit (CWE-406).
//   - Resource limits: streams per connection, receive windows, idle timeout, message size (CWE-400, CWE-770).
//   - Every message is a `frame` (per-message DEFLATE with a size-capped inflate) inside the encrypted stream
//     (SWM-D11, CWE-409).
// Dependencies: quinn 0.11.12 and rustls 0.23.46 (aws-lc-rs provider via nexus-tls, NTI-92); see Cargo.toml.
// =============================================================================

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, EndpointConfig, IdleTimeout, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureAlgorithm, SignatureScheme};

use crate::capability::CapabilitySwitches;
use crate::frame;
use crate::identity::NodeIdentity;
use crate::settings::kill;

/// ALPN protocol id for NEXUS swarm sessions; a peer that does not offer it is refused.
pub const ALPN: &[u8] = b"nexus-swarm/1";
/// TLS server name used on every dial. Authentication is by pinned key, so the name carries no meaning.
const SERVER_NAME: &str = "nexus-swarm";
/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410): SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING }.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// Bidirectional streams a peer may have open at once on one connection (CWE-770).
const MAX_STREAMS: u32 = 32;
/// Per-stream and per-connection receive windows.
const STREAM_WINDOW: u32 = (frame::MAX_MESSAGE_BYTES + frame::HEADER_LEN) as u32;
const CONN_WINDOW: u32 = 64 << 20;

/// Why a transport operation failed. Fixed codes; no peer bytes (CWE-117).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The kill switch is engaged.
    #[error("swarm-killed")]
    Killed,
    /// The swarm is not turned on (no consent).
    #[error("swarm-disabled")]
    Disabled,
    /// A non-public address outside lab mode.
    #[error("swarm-address-not-public")]
    AddressNotPublic,
    /// No candidate address was given.
    #[error("swarm-no-candidates")]
    NoCandidates,
    /// TLS or QUIC configuration could not be built.
    #[error("swarm-tls-config")]
    Config,
    /// The UDP socket could not be used.
    #[error("swarm-socket")]
    Socket,
    /// The handshake failed: wrong key, no key, wrong protocol, or the peer refused us.
    #[error("swarm-handshake-failed")]
    Handshake,
    /// No candidate answered before the deadline.
    #[error("swarm-timeout")]
    Timeout,
    /// The session or stream closed or was reset.
    #[error("swarm-session-closed")]
    Closed,
    /// A message was too large or malformed.
    #[error("swarm-bad-message")]
    BadMessage,
}

impl From<frame::FrameError> for TransportError {
    fn from(_: frame::FrameError) -> Self {
        TransportError::BadMessage
    }
}

/// Which callers a listening node accepts at the TLS layer.
#[derive(Debug, Clone)]
pub enum PeerPolicy {
    /// Any caller that proves an Ed25519 node key. What it may do is decided per request by
    /// [`CapabilitySwitches::authorize`].
    AnyAuthenticated,
    /// Only these node keys (the "trusted peers only" mode, `SWM-SR-9`).
    Only(HashSet<[u8; 32]>),
}

/// Options for an endpoint.
#[derive(Debug, Clone)]
pub struct EndpointOptions {
    /// Who may call in.
    pub policy: PeerPolicy,
    /// Allow loopback and private addresses (tests and LAN labs only).
    pub lab: bool,
    /// Accept calls from, and allow `punch_connect_lan` to dial, private LAN addresses (`addr::is_lan_ip`).
    /// Loopback stays refused unless `lab`.
    pub allow_lan: bool,
    /// Largest message accepted from a peer (clamped to `frame::MAX_MESSAGE_BYTES`).
    pub max_message: usize,
    /// Close a session after this long without packets.
    pub idle_timeout: Duration,
    /// Send a keep-alive this often (also keeps the NAT mapping open).
    pub keep_alive: Duration,
}

impl Default for EndpointOptions {
    fn default() -> Self {
        Self {
            policy: PeerPolicy::AnyAuthenticated,
            lab: false,
            allow_lan: false,
            max_message: frame::MAX_MESSAGE_BYTES,
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(10),
        }
    }
}

/// The SubjectPublicKeyInfo DER of an Ed25519 public key.
pub fn spki_der(public_key: &[u8; 32]) -> Vec<u8> {
    let mut v = ED25519_SPKI_PREFIX.to_vec();
    v.extend_from_slice(public_key);
    v
}

/// The Ed25519 key in an SPKI, if and only if the SPKI is exactly an Ed25519 key.
///
/// # Security
/// Exact-match parse: any other algorithm, extra bytes or a short key is refused (CWE-295, CWE-20).
pub fn key_from_spki(der: &[u8]) -> Option<[u8; 32]> {
    if der.len() != ED25519_SPKI_PREFIX.len() + 32
        || der[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX
    {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&der[ED25519_SPKI_PREFIX.len()..]);
    Some(k)
}

/// TLS signing through the node identity; the private key stays inside `NodeIdentity`.
#[derive(Debug)]
struct IdentityKey(Arc<NodeIdentity>);

impl SigningKey for IdentityKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(IdentitySigner(Arc::clone(&self.0))) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(spki_der(
            &self.0.public_key(),
        )))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

#[derive(Debug)]
struct IdentitySigner(Arc<NodeIdentity>);

impl Signer for IdentitySigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.0.sign(message).to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Raw-public-key verifier for both directions.
#[derive(Debug)]
struct PeerVerifier {
    /// Dialer side: the one key the peer must have. Listener side: unused (`policy` decides).
    pinned: Option<[u8; 32]>,
    policy: PeerPolicy,
    provider: Arc<CryptoProvider>,
}

impl PeerVerifier {
    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), rustls::Error> {
        use rustls::CertificateError as CE;
        // SECURITY: exactly one Ed25519 raw key, no chain (CWE-295).
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(CE::BadEncoding));
        }
        let key = key_from_spki(end_entity.as_ref())
            .ok_or(rustls::Error::InvalidCertificate(CE::BadEncoding))?;
        let ok = match (&self.pinned, &self.policy) {
            (Some(p), _) => *p == key,
            (None, PeerPolicy::AnyAuthenticated) => true,
            (None, PeerPolicy::Only(set)) => set.contains(&key),
        };
        if ok {
            Ok(())
        } else {
            // SECURITY: wrong or untrusted node key: refuse the handshake (NIST IA-3).
            Err(rustls::Error::InvalidCertificate(
                CE::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify13(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
        let spki = SubjectPublicKeyInfoDer::from(cert.as_ref());
        verify_tls13_signature_with_raw_key(
            message,
            &spki,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)
            .map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // SECURITY: TLS 1.2 is never negotiated (protocol versions are TLS 1.3 only); refuse anyway.
        Err(rustls::Error::General("tls12-refused".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify13(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for PeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)
            .map(|_| ClientCertVerified::assertion())
    }
    fn client_auth_mandatory(&self) -> bool {
        // SECURITY: every caller must prove a node key (NIST IA-3).
        true
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12-refused".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify13(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// TLS provider for swarm QUIC and relayed sessions.
///
/// # Security
/// NTI-92: explicit workspace aws-lc-rs provider; X25519MLKEM768 (FIPS 203 hybrid) is offered first and classical
/// X25519 remains, so an older node that only speaks X25519 still connects. Ed25519 raw-key verification is
/// supported by aws-lc-rs exactly as by ring.
fn provider() -> Arc<CryptoProvider> {
    nexus_tls::provider()
}

fn certified_key(id: &Arc<NodeIdentity>) -> Arc<CertifiedKey> {
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki_der(&id.public_key()))],
        Arc::new(IdentityKey(Arc::clone(id))),
    ))
}

fn transport_config(o: &EndpointOptions) -> Result<Arc<TransportConfig>, TransportError> {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS));
    // Requests and answers use bidirectional streams only.
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.stream_receive_window(VarInt::from_u32(STREAM_WINDOW));
    t.receive_window(VarInt::from_u32(CONN_WINDOW));
    t.max_idle_timeout(Some(
        IdleTimeout::try_from(o.idle_timeout).map_err(|_| TransportError::Config)?,
    ));
    t.keep_alive_interval(Some(o.keep_alive));
    Ok(Arc::new(t))
}

/// TLS 1.3 server settings for swarm sessions with `alpn` (QUIC sessions and relayed sessions, `SWM-12`).
///
/// # Security
/// TLS 1.3 only, client key mandatory and checked against `policy`, no 0-RTT (NIST SC-8, IA-3; CWE-294, CWE-295).
pub(crate) fn tls_server_config(
    id: &Arc<NodeIdentity>,
    policy: &PeerPolicy,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, TransportError> {
    let p = provider();
    let verifier = Arc::new(PeerVerifier {
        pinned: None,
        policy: policy.clone(),
        provider: Arc::clone(&p),
    });
    let mut tls = rustls::ServerConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::Config)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified_key(id)),
        ));
    tls.alpn_protocols = vec![alpn.to_vec()];
    // SECURITY: no 0-RTT data, so nothing a peer sends can be replayed (CWE-294).
    tls.max_early_data_size = 0;
    Ok(tls)
}

/// TLS 1.3 client settings that pin the peer's node key `expected`, with `alpn`.
///
/// # Security
/// The server must prove exactly `expected` (from a signed advert); this node proves its own key (NIST IA-3, SC-23).
pub(crate) fn tls_client_config(
    id: &Arc<NodeIdentity>,
    expected: [u8; 32],
    alpn: &[u8],
) -> Result<rustls::ClientConfig, TransportError> {
    let p = provider();
    let verifier = Arc::new(PeerVerifier {
        pinned: Some(expected),
        policy: PeerPolicy::AnyAuthenticated,
        provider: Arc::clone(&p),
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::Config)?
        .dangerous()
        // SECURITY: "dangerous" is rustls's name for a custom verifier; ours pins the node key from a signed advert,
        // which is stricter than CA validation for this use (CWE-295).
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(certified_key(id)),
        ));
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.enable_early_data = false;
    Ok(tls)
}

fn server_config(
    id: &Arc<NodeIdentity>,
    o: &EndpointOptions,
) -> Result<quinn::ServerConfig, TransportError> {
    let tls = tls_server_config(id, &o.policy, ALPN)?;
    let q = QuicServerConfig::try_from(tls).map_err(|_| TransportError::Config)?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(q));
    sc.transport_config(transport_config(o)?);
    Ok(sc)
}

fn client_config(
    id: &Arc<NodeIdentity>,
    expected: [u8; 32],
    o: &EndpointOptions,
) -> Result<quinn::ClientConfig, TransportError> {
    let tls = tls_client_config(id, expected, ALPN)?;
    let q = QuicClientConfig::try_from(tls).map_err(|_| TransportError::Config)?;
    let mut cc = quinn::ClientConfig::new(Arc::new(q));
    cc.transport_config(transport_config(o)?);
    Ok(cc)
}

fn address_allowed(a: SocketAddr, lab: bool) -> bool {
    lab || crate::addr::is_public_ip(a.ip())
}

fn lan_allowed(a: SocketAddr, o: &EndpointOptions) -> bool {
    address_allowed(a, o.lab) || (o.allow_lan && crate::addr::is_lan_ip(a.ip()))
}

/// The node key of an established connection's peer.
fn peer_key(conn: &Connection) -> Option<[u8; 32]> {
    let any = conn.peer_identity()?;
    let certs = any.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    match certs.as_slice() {
        [one] => key_from_spki(one.as_ref()),
        _ => None,
    }
}

/// A QUIC endpoint for swarm sessions on one UDP socket.
pub struct SwarmEndpoint {
    endpoint: Endpoint,
    id: Arc<NodeIdentity>,
    options: EndpointOptions,
    kill_task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for SwarmEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwarmEndpoint")
            .field("node", &self.id.node_id())
            .finish_non_exhaustive()
    }
}

impl SwarmEndpoint {
    /// Start QUIC on `socket` (normally the socket the STUN client used, so peers see the same mapping).
    ///
    /// Must be called inside a tokio runtime.
    ///
    /// # Errors
    /// [`TransportError::Disabled`] without consent, [`TransportError::Killed`] while the kill switch is engaged,
    /// [`TransportError::Config`] / [`TransportError::Socket`] on setup failures.
    ///
    /// # Security
    /// Deny by default (SWM-SR-7): no endpoint exists before consent; the kill switch closes it.
    pub fn bind(
        socket: UdpSocket,
        id: Arc<NodeIdentity>,
        switches: &CapabilitySwitches,
        options: EndpointOptions,
    ) -> Result<Self, TransportError> {
        if !switches.enabled {
            return Err(TransportError::Disabled);
        }
        if kill::is_engaged() {
            return Err(TransportError::Killed);
        }
        let sc = server_config(&id, &options)?;
        socket
            .set_nonblocking(true)
            .map_err(|_| TransportError::Socket)?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(sc),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|_| TransportError::Socket)?;
        // SECURITY: the kill switch closes every session at once (NIST SC-24, SWM-SR-7).
        let watched = endpoint.clone();
        let mut rx = kill::subscribe();
        let kill_task = tokio::spawn(async move {
            loop {
                if *rx.borrow_and_update() || kill::is_engaged() {
                    watched.close(VarInt::from_u32(1), b"kill");
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            endpoint,
            id,
            options,
            kill_task,
        })
    }

    /// The local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint
            .local_addr()
            .map_err(|_| TransportError::Socket)
    }

    /// This node's id (hex public key).
    pub fn node_id(&self) -> String {
        self.id.node_id()
    }

    /// This node's identity (relayed sessions sign their inner TLS handshake with it, `SWM-12`).
    pub(crate) fn identity(&self) -> &Arc<NodeIdentity> {
        &self.id
    }

    /// The endpoint's options (relayed sessions use the same caller policy and message cap, `SWM-12`).
    pub(crate) fn options(&self) -> &EndpointOptions {
        &self.options
    }

    /// Dial a pinned NEXUS server (rendezvous or relay) at `addr` and require that it holds `expected`.
    ///
    /// Same as [`Self::connect`], except that `private_server` (the operator-only `SWM-13` switch, INSECURE — DEV
    /// ONLY) also admits private LAN addresses ([`crate::addr::is_lan_ip`]; loopback stays refused outside lab).
    ///
    /// # Errors
    /// As [`Self::connect`].
    ///
    /// # Security
    /// Used only for servers whose key is pinned in settings, never for addresses taken from adverts, so a forged
    /// advert cannot make the node dial into the LAN (CWE-918).
    pub async fn connect_server(
        &self,
        addr: SocketAddr,
        expected: [u8; 32],
        private_server: bool,
    ) -> Result<Session, TransportError> {
        if private_server && !self.options.lab && crate::addr::is_lan_ip(addr.ip()) {
            return self.dial(addr, expected).await;
        }
        self.connect(addr, expected).await
    }

    /// Dial a peer at one address and require that it holds `expected` (its node key from a signed advert).
    ///
    /// # Errors
    /// [`TransportError::AddressNotPublic`], [`TransportError::Handshake`] (wrong key or refused),
    /// [`TransportError::Killed`].
    pub async fn connect(
        &self,
        addr: SocketAddr,
        expected: [u8; 32],
    ) -> Result<Session, TransportError> {
        if kill::is_engaged() {
            return Err(TransportError::Killed);
        }
        if !address_allowed(addr, self.options.lab) {
            return Err(TransportError::AddressNotPublic);
        }
        self.dial(addr, expected).await
    }

    /// The handshake half of [`Self::connect`]; callers have already checked `addr`.
    async fn dial(&self, addr: SocketAddr, expected: [u8; 32]) -> Result<Session, TransportError> {
        if kill::is_engaged() {
            return Err(TransportError::Killed);
        }
        let cc = client_config(&self.id, expected, &self.options)?;
        let connecting = self
            .endpoint
            .connect_with(cc, addr, SERVER_NAME)
            .map_err(|_| TransportError::Handshake)?;
        let conn = connecting.await.map_err(|_| TransportError::Handshake)?;
        // Defence in depth: the verifier already pinned the key; check what the session reports.
        match peer_key(&conn) {
            Some(k) if k == expected => Ok(Session::quic(conn, k, self.options.max_message)),
            _ => {
                conn.close(VarInt::from_u32(2), b"key");
                Err(TransportError::Handshake)
            }
        }
    }

    /// Hole punching with candidate pairing: dial every candidate address of the peer at once and keep the first
    /// session that completes. When both peers call this towards each other at about the same time, each side's
    /// first packets open its own NAT for the other, so the retransmitted handshake gets through (works for
    /// endpoint-independent and address-restricted NATs; symmetric NATs need the relay, `SWM-12`).
    ///
    /// # Errors
    /// [`TransportError::NoCandidates`], [`TransportError::Timeout`], or the last refusal when every candidate failed.
    pub async fn punch_connect(
        &self,
        candidates: &[SocketAddr],
        expected: [u8; 32],
        deadline: Duration,
    ) -> Result<Session, TransportError> {
        self.punch_inner(candidates, expected, deadline, false)
            .await
    }

    /// [`SwarmEndpoint::punch_connect`] that may also dial private LAN addresses (when `allow_lan` is set).
    ///
    /// # Security
    /// Call it only for peers heard on the local network; for peers learned from the internet use
    /// `punch_connect`, so a remote advert cannot make this node dial hosts on the user's LAN (CWE-918).
    pub async fn punch_connect_lan(
        &self,
        candidates: &[SocketAddr],
        expected: [u8; 32],
        deadline: Duration,
    ) -> Result<Session, TransportError> {
        self.punch_inner(candidates, expected, deadline, true).await
    }

    async fn punch_inner(
        &self,
        candidates: &[SocketAddr],
        expected: [u8; 32],
        deadline: Duration,
        lan: bool,
    ) -> Result<Session, TransportError> {
        // SECURITY: at most 8 candidates, public only (outside lab mode and LAN dials), so a forged advert cannot
        // make this node spray packets at many hosts (CWE-918, CWE-406).
        let ok = |a: &SocketAddr| {
            if lan {
                lan_allowed(*a, &self.options)
            } else {
                address_allowed(*a, self.options.lab)
            }
        };
        let list: Vec<SocketAddr> = candidates.iter().copied().filter(ok).take(8).collect();
        if list.is_empty() {
            return Err(if candidates.is_empty() {
                TransportError::NoCandidates
            } else {
                TransportError::AddressNotPublic
            });
        }
        let mut set = tokio::task::JoinSet::new();
        for a in list {
            let cc = client_config(&self.id, expected, &self.options)?;
            let Ok(connecting) = self.endpoint.connect_with(cc, a, SERVER_NAME) else {
                continue;
            };
            let max_message = self.options.max_message;
            set.spawn(async move {
                let conn = connecting.await.map_err(|_| TransportError::Handshake)?;
                match peer_key(&conn) {
                    Some(k) if k == expected => Ok(Session::quic(conn, k, max_message)),
                    _ => Err(TransportError::Handshake),
                }
            });
        }
        let race = async {
            let mut last = TransportError::Handshake;
            while let Some(r) = set.join_next().await {
                match r {
                    Ok(Ok(s)) => return Ok(s),
                    Ok(Err(e)) => last = e,
                    Err(_) => {}
                }
            }
            Err(last)
        };
        let out = tokio::time::timeout(deadline, race)
            .await
            .unwrap_or(Err(TransportError::Timeout));
        // Dropping the set aborts the other attempts.
        set.abort_all();
        out
    }

    /// Wait for the next caller. Returns `None` once the endpoint is closed (for example by the kill switch).
    ///
    /// Handshakes that fail (no key, untrusted key, wrong protocol, non-public source) are skipped.
    pub async fn accept(&self) -> Option<Session> {
        loop {
            let incoming = self.endpoint.accept().await?;
            if kill::is_engaged() {
                incoming.refuse();
                return None;
            }
            if !lan_allowed(incoming.remote_address(), &self.options) {
                incoming.ignore();
                continue;
            }
            // SECURITY: prove the source address before spending a handshake on it (CWE-406).
            if !incoming.remote_address_validated() {
                let _ = incoming.retry();
                continue;
            }
            let Ok(connecting) = incoming.accept() else {
                continue;
            };
            let Ok(conn) = connecting.await else { continue };
            if let Some(k) = peer_key(&conn) {
                return Some(Session::quic(conn, k, self.options.max_message));
            }
            conn.close(VarInt::from_u32(2), b"key");
        }
    }

    /// Close every session and stop the endpoint.
    pub fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"bye");
    }

    /// Wait until every connection has closed (after `close` or the kill switch).
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

impl Drop for SwarmEndpoint {
    fn drop(&mut self) {
        self.kill_task.abort();
    }
}

/// An authenticated session with one peer: a direct QUIC connection, or a session relayed through a NEXUS relay
/// (`SWM-12`) whose end-to-end TLS 1.3 the relay cannot read. Both offer the same request / answer API.
#[derive(Debug, Clone)]
pub struct Session {
    link: Link,
    peer: [u8; 32],
    max_message: usize,
}

#[derive(Debug, Clone)]
enum Link {
    /// Direct QUIC connection (possibly hole-punched).
    Quic(Connection),
    /// Inner TLS session over a stream spliced by a relay at the given address.
    Relayed(Arc<crate::relay::RelayedLink>, SocketAddr),
}

/// The answer side of a request received on a session.
#[derive(Debug)]
pub struct Reply {
    inner: ReplyInner,
}

#[derive(Debug)]
enum ReplyInner {
    Quic(quinn::SendStream),
    Relayed(crate::relay::RelayedReply),
}

impl Reply {
    /// Send the answer (compressed then encrypted) and finish the stream.
    ///
    /// # Errors
    /// [`TransportError::BadMessage`] if too large, [`TransportError::Closed`] if the stream is gone.
    pub async fn send(self, msg: &[u8]) -> Result<(), TransportError> {
        let wire = frame::encode(msg)?;
        match self.inner {
            ReplyInner::Quic(mut send) => {
                send.write_all(&wire)
                    .await
                    .map_err(|_| TransportError::Closed)?;
                send.finish().map_err(|_| TransportError::Closed)?;
                Ok(())
            }
            ReplyInner::Relayed(r) => r.send(wire).await,
        }
    }
}

impl Session {
    pub(crate) fn quic(conn: Connection, peer: [u8; 32], max_message: usize) -> Self {
        Self {
            link: Link::Quic(conn),
            peer,
            max_message,
        }
    }

    pub(crate) fn relayed(
        link: Arc<crate::relay::RelayedLink>,
        relay: SocketAddr,
        peer: [u8; 32],
        max_message: usize,
    ) -> Self {
        Self {
            link: Link::Relayed(link, relay),
            peer,
            max_message,
        }
    }

    /// The QUIC connection of a direct session (the relay protocol opens raw streams on it). `None` when relayed.
    pub(crate) fn connection(&self) -> Option<&Connection> {
        match &self.link {
            Link::Quic(c) => Some(c),
            Link::Relayed(..) => None,
        }
    }

    /// Whether this session goes through a relay (`SWM-12`).
    pub fn is_relayed(&self) -> bool {
        matches!(self.link, Link::Relayed(..))
    }

    /// The peer's node key, proven in the handshake.
    pub fn peer_key(&self) -> [u8; 32] {
        self.peer
    }

    /// The peer's node id (hex).
    pub fn peer_node_id(&self) -> String {
        hex::encode(self.peer)
    }

    /// The peer's current address (for the desktop view; redact before logging). For a relayed session this is the
    /// relay's address: the peer's own address is never learned through a relay.
    pub fn remote_address(&self) -> SocketAddr {
        match &self.link {
            Link::Quic(c) => c.remote_address(),
            Link::Relayed(_, relay) => *relay,
        }
    }

    /// Send one request and wait for its answer.
    ///
    /// # Errors
    /// [`TransportError::BadMessage`] for oversized or malformed messages, [`TransportError::Closed`] otherwise.
    pub async fn request(&self, msg: &[u8]) -> Result<Vec<u8>, TransportError> {
        let wire = frame::encode(msg)?;
        let answer = match &self.link {
            Link::Quic(conn) => {
                let (mut send, mut recv) =
                    conn.open_bi().await.map_err(|_| TransportError::Closed)?;
                send.write_all(&wire)
                    .await
                    .map_err(|_| TransportError::Closed)?;
                send.finish().map_err(|_| TransportError::Closed)?;
                // SECURITY: never read more than one capped frame (CWE-400).
                recv.read_to_end(frame::max_wire_len(self.max_message))
                    .await
                    .map_err(|_| TransportError::BadMessage)?
            }
            Link::Relayed(link, _) => link.request(wire).await?,
        };
        Ok(frame::decode(&answer, self.max_message)?)
    }

    /// Wait for the peer's next request. `None` when the session has closed.
    ///
    /// A request that is oversized or malformed resets its stream and is skipped.
    pub async fn next_request(&self) -> Option<(Vec<u8>, Reply)> {
        match &self.link {
            Link::Quic(conn) => loop {
                let (send, mut recv) = conn.accept_bi().await.ok()?;
                let Ok(wire) = recv
                    .read_to_end(frame::max_wire_len(self.max_message))
                    .await
                else {
                    let _ = recv.stop(VarInt::from_u32(3));
                    continue;
                };
                match frame::decode(&wire, self.max_message) {
                    Ok(msg) => {
                        return Some((
                            msg,
                            Reply {
                                inner: ReplyInner::Quic(send),
                            },
                        ))
                    }
                    Err(_) => {
                        let mut send = send;
                        let _ = send.reset(VarInt::from_u32(3));
                    }
                }
            },
            Link::Relayed(link, _) => loop {
                let (wire, reply) = link.next_request().await?;
                match frame::decode(&wire, self.max_message) {
                    Ok(msg) => {
                        return Some((
                            msg,
                            Reply {
                                inner: ReplyInner::Relayed(reply),
                            },
                        ))
                    }
                    Err(_) => reply.reset().await,
                }
            },
        }
    }

    /// Close the session.
    pub fn close(&self) {
        match &self.link {
            Link::Quic(c) => c.close(VarInt::from_u32(0), b"bye"),
            Link::Relayed(l, _) => l.close(),
        }
    }

    /// Wait until the session is closed by either side; returns quietly.
    pub async fn closed(&self) {
        match &self.link {
            Link::Quic(c) => {
                let _ = c.closed().await;
            }
            Link::Relayed(l, _) => l.closed().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_round_trip_and_strict_parse() {
        let k = [7u8; 32];
        let der = spki_der(&k);
        assert_eq!(der.len(), 44);
        assert_eq!(key_from_spki(&der), Some(k));
        let mut longer = der.clone();
        longer.push(0);
        assert_eq!(key_from_spki(&longer), None);
        let mut other_alg = der.clone();
        other_alg[8] = 0x71; // Ed448 OID
        assert_eq!(key_from_spki(&other_alg), None);
        assert_eq!(key_from_spki(&der[..43]), None);
    }
}
