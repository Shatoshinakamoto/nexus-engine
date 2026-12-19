// =============================================================================
// File: crates/nexus-mesh/src/transport.rs
// Purpose: The live mesh transport named by `nexus-mesh.toml` `[transport] kind = "noise_ik"`:
//          Noise_IK_25519_ChaChaPoly_SHA256 over TCP, plus an Ed25519 channel binding that ties
//          the Noise static key to the node's CA-signed certificate (encyclopedia CAP-1169 /
//          Domain VI "Noise_IK_X25519_ChaCha20Poly1305 private mesh").
// Inputs:  a TCP stream (untrusted bytes from the network), this node's Ed25519 identity,
//          certificate and X25519 Noise key, the pinned cluster CA key, an allow-list closure.
// Outputs: an authenticated, encrypted [`Channel`] that sends and receives length-capped messages.
// Trust boundary: everything read from the socket is attacker controlled until the Noise
//          handshake AND the certificate + channel-binding signature check have both passed.
// Security controls:
//   - NIST SC-8 / SC-13, FIPS-style AEAD use: ChaCha20-Poly1305 (Noise) from the vetted `snow`
//     crate (no home-made crypto, CWE-327). Mutual authentication: Noise IK authenticates both
//     static keys; the Ed25519 proof over the Noise handshake hash binds them to the CA-signed
//     node identity (NIST IA-3, CWE-287 / CWE-306), so a stolen Noise key alone is not enough.
//   - Reflection / replay: the signed message carries the role byte and the handshake hash,
//     which is unique per session (fresh ephemerals), CWE-294.
//   - Revocation and allow-list are checked before any application byte is accepted (AC-3).
//   - CWE-400 / CWE-770: per-message cap (16 MiB), Noise message cap 65 535 bytes, socket read
//     and write timeouts, no retry after a handshake error (the session is dropped, which also
//     sidesteps the rollback class of RUSTSEC-2026-0626).
//   - Keys: the X25519 private key file is written atomically and restricted to the owner.
// Dependencies: `snow` =0.10.3 (Noise framework, default resolver: x25519 via curve25519-dalek,
//          ChaCha20-Poly1305 and SHA-256 from RustCrypto); past RUSTSEC-2024-0011 and
//          RUSTSEC-2026-0626; OSV checked 2026-12-08.
// =============================================================================

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::identity::{verify, MeshIdentity, NodeCert, Purpose, Role, VerifiedPeer};
use crate::{parse_hex, MeshError, Result};

/// The Noise protocol name (pattern IK, X25519, ChaCha20-Poly1305, SHA-256).
pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
/// Prologue mixed into the handshake hash so a different protocol can never complete with us.
pub const PROLOGUE: &[u8] = b"NEXUS-MESH-V1 noise_ik";
/// Largest Noise transport message (Noise spec limit).
pub const MAX_NOISE_MSG: usize = 65_535;
/// AEAD tag length.
const TAG: usize = 16;
/// Largest application message carried on a channel.
pub const MAX_APP_MSG: usize = 16 * 1024 * 1024;
/// Socket read/write timeout.
pub const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// This node's X25519 Noise static key pair.
#[derive(Clone)]
pub struct NoiseKey {
    private: [u8; 32],
    public: [u8; 32],
}

impl std::fmt::Debug for NoiseKey {
    // SECURITY: never print the private half (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NoiseKey({})", hex::encode(self.public))
    }
}

fn params() -> snow::params::NoiseParams {
    // The constant is a valid Noise name; parsing it cannot fail at run time.
    NOISE_PARAMS.parse().expect("valid noise params")
}

impl NoiseKey {
    /// Generates a fresh key pair from the OS CSPRNG (through snow's resolver).
    pub fn generate() -> Result<Self> {
        let kp = snow::Builder::new(params())
            .generate_keypair()
            .map_err(|_| MeshError("noise_keygen"))?;
        let private: [u8; 32] = kp
            .private
            .as_slice()
            .try_into()
            .map_err(|_| MeshError("noise_keygen"))?;
        let public: [u8; 32] = kp
            .public
            .as_slice()
            .try_into()
            .map_err(|_| MeshError("noise_keygen"))?;
        Ok(Self { private, public })
    }

    /// Loads the key from `path` (64 hex chars of the private half) or creates it (0600).
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let text = std::fs::read_to_string(path).map_err(|_| MeshError("noise_key_read"))?;
            let private: [u8; 32] =
                parse_hex(text.trim()).map_err(|_| MeshError("noise_key_bad"))?;
            return Self::from_private(private);
        }
        let k = Self::generate()?;
        crate::write_atomic(path, hex::encode(k.private).as_bytes())?;
        crate::restrict_file(path);
        Ok(k)
    }

    /// Rebuilds the pair from the private half (public = X25519 base-point multiple).
    pub fn from_private(private: [u8; 32]) -> Result<Self> {
        let public = x25519_public(&private)?;
        Ok(Self { private, public })
    }

    /// Public key bytes.
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// Public key hex (goes into the peer's `noise_pubkey`).
    pub fn public_hex(&self) -> String {
        hex::encode(self.public)
    }
}

/// Derives the X25519 public key of `private` without hand-written curve arithmetic: a
/// one-message Noise `X` handshake transmits the initiator's static public key encrypted, and
/// the local throwaway responder reads it back. snow only exposes public keys of pairs it
/// generated itself, so this keeps all curve maths inside the vetted library (CWE-327).
fn x25519_public(private: &[u8; 32]) -> Result<[u8; 32]> {
    let px: snow::params::NoiseParams = "Noise_X_25519_ChaChaPoly_SHA256"
        .parse()
        .map_err(|_| MeshError("noise_key_bad"))?;
    let resp = snow::Builder::new(px.clone())
        .generate_keypair()
        .map_err(|_| MeshError("noise_key_bad"))?;
    let mut init = snow::Builder::new(px.clone())
        .local_private_key(private)
        .map_err(|_| MeshError("noise_key_bad"))?
        .remote_public_key(&resp.public)
        .map_err(|_| MeshError("noise_key_bad"))?
        .build_initiator()
        .map_err(|_| MeshError("noise_key_bad"))?;
    let mut r = snow::Builder::new(px)
        .local_private_key(&resp.private)
        .map_err(|_| MeshError("noise_key_bad"))?
        .build_responder()
        .map_err(|_| MeshError("noise_key_bad"))?;
    let mut buf = [0u8; 256];
    let n = init
        .write_message(&[], &mut buf)
        .map_err(|_| MeshError("noise_key_bad"))?;
    let mut out = [0u8; 256];
    r.read_message(&buf[..n], &mut out)
        .map_err(|_| MeshError("noise_key_bad"))?;
    let pk = r.get_remote_static().ok_or(MeshError("noise_key_bad"))?;
    pk.try_into().map_err(|_| MeshError("noise_key_bad"))
}

/// What this node brings to a handshake.
pub struct Local<'a> {
    /// Ed25519 identity.
    pub id: &'a MeshIdentity,
    /// CA-signed certificate for `id`.
    pub cert: &'a NodeCert,
    /// Noise static key.
    pub noise: &'a NoiseKey,
    /// Pinned cluster CA public key.
    pub ca: [u8; 32],
    /// Returns true when the peer key is allowed to connect (known peer, not revoked).
    pub allowed: &'a dyn Fn(&[u8; 32]) -> bool,
    /// Clock for certificate expiry.
    pub now_ms: u64,
}

/// The binding message each side sends inside the encrypted channel.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    cert: NodeCert,
    sig: String,
}

fn binding_msg(h: &[u8], initiator: bool, signer_noise_pub: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(h.len() + 33);
    m.extend_from_slice(h);
    m.push(initiator as u8);
    m.extend_from_slice(signer_noise_pub);
    m
}

/// An authenticated, encrypted channel to one verified peer.
pub struct Channel {
    stream: TcpStream,
    ts: snow::TransportState,
    /// The peer as proven by its certificate.
    pub peer: VerifiedPeer,
    /// The Noise handshake hash (unique per session).
    pub handshake_hash: [u8; 32],
    /// Bytes sent and received on the wire (telemetry).
    pub wire_bytes: (u64, u64),
}

fn write_raw(stream: &mut TcpStream, msg: &[u8]) -> Result<u64> {
    let len = u16::try_from(msg.len()).map_err(|_| MeshError("noise_msg_too_large"))?;
    stream
        .write_all(&len.to_be_bytes())
        .map_err(|_| MeshError("io"))?;
    stream.write_all(msg).map_err(|_| MeshError("io"))?;
    Ok(2 + msg.len() as u64)
}

fn read_raw(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut l = [0u8; 2];
    stream.read_exact(&mut l).map_err(|_| MeshError("io"))?;
    let n = u16::from_be_bytes(l) as usize;
    // SECURITY: the u16 length already caps a message at 65 535 bytes (CWE-770).
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).map_err(|_| MeshError("io"))?;
    Ok(buf)
}

fn setup(stream: &TcpStream) -> Result<()> {
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|_| MeshError("io"))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|_| MeshError("io"))?;
    stream.set_nodelay(true).map_err(|_| MeshError("io"))?;
    Ok(())
}

/// Dials a peer whose Noise static key and Ed25519 identity are known (`IK` initiator).
///
/// Errors: `io`, `noise_*`, certificate errors, `peer_not_allowed`, `wrong_peer`, `binding_sig`.
/// Security: the responder must prove the expected Ed25519 key; anything else drops the session.
pub fn connect(
    mut stream: TcpStream,
    local: &Local<'_>,
    remote_noise: &[u8; 32],
    expect_peer: &[u8; 32],
) -> Result<Channel> {
    setup(&stream)?;
    let mut hs = snow::Builder::new(params())
        .prologue(PROLOGUE)
        .map_err(|_| MeshError("noise_build"))?
        .local_private_key(&local.noise.private)
        .map_err(|_| MeshError("noise_build"))?
        .remote_public_key(remote_noise)
        .map_err(|_| MeshError("noise_build"))?
        .build_initiator()
        .map_err(|_| MeshError("noise_build"))?;
    let mut buf = vec![0u8; MAX_NOISE_MSG];
    let n = hs
        .write_message(&[], &mut buf)
        .map_err(|_| MeshError("noise_handshake"))?;
    let mut sent = write_raw(&mut stream, &buf[..n])?;
    let m2 = read_raw(&mut stream)?;
    let mut recv = 2 + m2.len() as u64;
    let mut scratch = vec![0u8; MAX_NOISE_MSG];
    hs.read_message(&m2, &mut scratch)
        .map_err(|_| MeshError("noise_handshake"))?;
    finish(
        stream,
        hs,
        local,
        true,
        Some(expect_peer),
        &mut sent,
        &mut recv,
    )
}

/// Accepts one inbound session (`IK` responder).
///
/// Errors: as [`connect`]. Security: the initiator's Noise static is authenticated by IK and
/// its identity by the certificate + binding; unknown or revoked peers are dropped.
pub fn accept(mut stream: TcpStream, local: &Local<'_>) -> Result<Channel> {
    setup(&stream)?;
    let mut hs = snow::Builder::new(params())
        .prologue(PROLOGUE)
        .map_err(|_| MeshError("noise_build"))?
        .local_private_key(&local.noise.private)
        .map_err(|_| MeshError("noise_build"))?
        .build_responder()
        .map_err(|_| MeshError("noise_build"))?;
    let m1 = read_raw(&mut stream)?;
    let mut recv = 2 + m1.len() as u64;
    let mut scratch = vec![0u8; MAX_NOISE_MSG];
    hs.read_message(&m1, &mut scratch)
        .map_err(|_| MeshError("noise_handshake"))?;
    let mut buf = vec![0u8; MAX_NOISE_MSG];
    let n = hs
        .write_message(&[], &mut buf)
        .map_err(|_| MeshError("noise_handshake"))?;
    let mut sent = write_raw(&mut stream, &buf[..n])?;
    finish(stream, hs, local, false, None, &mut sent, &mut recv)
}

fn finish(
    stream: TcpStream,
    hs: snow::HandshakeState,
    local: &Local<'_>,
    initiator: bool,
    expect_peer: Option<&[u8; 32]>,
    sent: &mut u64,
    recv: &mut u64,
) -> Result<Channel> {
    if !hs.is_handshake_finished() {
        return Err(MeshError("noise_handshake"));
    }
    let h: [u8; 32] = hs
        .get_handshake_hash()
        .try_into()
        .map_err(|_| MeshError("noise_handshake"))?;
    let remote_noise: [u8; 32] = hs
        .get_remote_static()
        .ok_or(MeshError("noise_handshake"))?
        .try_into()
        .map_err(|_| MeshError("noise_handshake"))?;
    let ts = hs
        .into_transport_mode()
        .map_err(|_| MeshError("noise_handshake"))?;
    let mut ch = Channel {
        stream,
        ts,
        peer: VerifiedPeer {
            pubkey: [0; 32],
            namespaces: vec![],
            allow_export: false,
            role: Role::Guest,
        },
        handshake_hash: h,
        wire_bytes: (*sent, *recv),
    };
    // Channel binding: sign (h, role, my Noise static) with the Ed25519 identity.
    let sig = local.id.sign(
        Purpose::Channel,
        &binding_msg(&h, initiator, &local.noise.public),
    );
    let mine = Binding {
        cert: local.cert.clone(),
        sig: hex::encode(sig),
    };
    let body = serde_json::to_vec(&mine).map_err(|_| MeshError("encode"))?;
    // Order is fixed: the initiator proves itself first; the responder checks that proof BEFORE
    // revealing its own certificate, so an unauthenticated dialer learns nothing (CWE-200).
    if initiator {
        ch.send(&body)?;
        let theirs = ch.recv(64 * 1024)?;
        ch.peer = check_binding(&theirs, local, &h, initiator, &remote_noise, expect_peer)?;
    } else {
        let theirs = ch.recv(64 * 1024)?;
        ch.peer = check_binding(&theirs, local, &h, initiator, &remote_noise, expect_peer)?;
        ch.send(&body)?;
    }
    // Live telemetry: authenticated channel up (peer key prefix, handshake wire bytes).
    crate::telemetry::emit(
        "mesh.noise",
        &hex::encode(ch.peer.pubkey),
        crate::telemetry::Kind::Progress,
        (ch.wire_bytes.0 + ch.wire_bytes.1) as f64,
        None,
        true,
    );
    Ok(ch)
}

/// Verifies the peer's binding message: CA certificate, expected key, allow-list, and the
/// Ed25519 signature over (handshake hash, peer role, peer Noise static).
fn check_binding(
    bytes: &[u8],
    local: &Local<'_>,
    h: &[u8; 32],
    initiator: bool,
    remote_noise: &[u8; 32],
    expect_peer: Option<&[u8; 32]>,
) -> Result<VerifiedPeer> {
    let theirs: Binding = serde_json::from_slice(bytes).map_err(|_| MeshError("decode"))?;
    let pk = theirs.cert.verify(&local.ca, local.now_ms)?;
    if let Some(e) = expect_peer {
        if &pk != e {
            return Err(MeshError("wrong_peer"));
        }
    }
    // SECURITY: deny by default: unknown or revoked peers never reach application code (AC-3).
    if !(local.allowed)(&pk) {
        return Err(MeshError("peer_not_allowed"));
    }
    let sig = hex::decode(&theirs.sig).map_err(|_| MeshError("binding_sig"))?;
    if !verify(
        &pk,
        Purpose::Channel,
        &binding_msg(h, !initiator, remote_noise),
        &sig,
    ) {
        return Err(MeshError("binding_sig"));
    }
    Ok(VerifiedPeer {
        pubkey: pk,
        namespaces: theirs.cert.namespaces.clone(),
        allow_export: theirs.cert.allow_export,
        role: theirs.cert.role,
    })
}

impl Channel {
    /// Sends one application message (split into Noise messages; first a 4-byte length).
    ///
    /// Errors: `message_too_large`, `noise_encrypt`, `io`.
    pub fn send(&mut self, msg: &[u8]) -> Result<()> {
        if msg.len() > MAX_APP_MSG {
            return Err(MeshError("message_too_large"));
        }
        let mut out = vec![0u8; MAX_NOISE_MSG];
        let n = self
            .ts
            .write_message(&(msg.len() as u32).to_be_bytes(), &mut out)
            .map_err(|_| MeshError("noise_encrypt"))?;
        self.wire_bytes.0 += write_raw(&mut self.stream, &out[..n])?;
        for chunk in msg.chunks(MAX_NOISE_MSG - TAG) {
            let n = self
                .ts
                .write_message(chunk, &mut out)
                .map_err(|_| MeshError("noise_encrypt"))?;
            self.wire_bytes.0 += write_raw(&mut self.stream, &out[..n])?;
        }
        Ok(())
    }

    /// Receives one application message of at most `max` bytes.
    ///
    /// Errors: `message_too_large` (length header over `max` or [`MAX_APP_MSG`]), `noise_decrypt`
    /// (any tampered byte), `io`. Security: the length is checked before allocating (CWE-789).
    pub fn recv(&mut self, max: usize) -> Result<Vec<u8>> {
        let mut plain = vec![0u8; MAX_NOISE_MSG];
        let raw = read_raw(&mut self.stream)?;
        self.wire_bytes.1 += 2 + raw.len() as u64;
        let n = self
            .ts
            .read_message(&raw, &mut plain)
            .map_err(|_| MeshError("noise_decrypt"))?;
        if n != 4 {
            return Err(MeshError("noise_decrypt"));
        }
        let total = u32::from_be_bytes(
            plain[..4]
                .try_into()
                .map_err(|_| MeshError("noise_decrypt"))?,
        ) as usize;
        if total > max.min(MAX_APP_MSG) {
            return Err(MeshError("message_too_large"));
        }
        let mut msg = Vec::with_capacity(total);
        while msg.len() < total {
            let raw = read_raw(&mut self.stream)?;
            self.wire_bytes.1 += 2 + raw.len() as u64;
            let n = self
                .ts
                .read_message(&raw, &mut plain)
                .map_err(|_| MeshError("noise_decrypt"))?;
            if msg.len() + n > total {
                return Err(MeshError("noise_decrypt"));
            }
            msg.extend_from_slice(&plain[..n]);
            if n == 0 {
                return Err(MeshError("noise_decrypt"));
            }
        }
        Ok(msg)
    }

    /// Sends a serde value as JSON.
    pub fn send_json<T: Serialize>(&mut self, v: &T) -> Result<()> {
        let b = serde_json::to_vec(v).map_err(|_| MeshError("encode"))?;
        self.send(&b)
    }

    /// Receives a JSON value of at most `max` bytes (unknown fields refused by the type).
    pub fn recv_json<T: for<'de> Deserialize<'de>>(&mut self, max: usize) -> Result<T> {
        let b = self.recv(max)?;
        serde_json::from_slice(&b).map_err(|_| MeshError("decode"))
    }
}
