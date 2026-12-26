//! File: crates/nexus-mesh/src/identity.rs
//!
//! Purpose: mesh node identity and trust (`CAP-202`, `CAP-228`).
//!
//! - [`MeshIdentity`]: one Ed25519 key per node, used only for the knowledge mesh.
//! - [`NodeCert`]: the team's offline **cluster CA** signs each member's public key, its
//!   namespaces, its export right and an expiry. Peers pin the CA public key from
//!   `nexus-mesh.toml` (`trusted_cluster_ca_pubkey`).
//! - Mutual handshake: both sides send a [`Hello`] (certificate + fresh 32-byte nonce) and then a
//!   signature over the transcript hash of both hellos. A peer is accepted only after its
//!   certificate chains to the pinned CA, is unexpired and unrevoked, and its proof verifies.
//! - [`Delegation`]: a member issues a short-lived, read-only, no-export guest grant for one
//!   namespace (`CAP-228`), bounded by the member's own certificate and a maximum TTL.
//!
//! Trust boundary: hellos, proofs and delegations come from the network (untrusted).
//!
//! Security controls:
//! - Ed25519 from `ring` (NIST FIPS 186-5, SC-13; CWE-327 no home-made crypto); keys from the OS
//!   CSPRNG (CWE-330).
//! - Domain separation: every signature covers `NEXUS-MESH-V1\n<purpose>\n` + message, so a
//!   signature made for one purpose (cert, handshake, skill, bundle, tombstone) can never be
//!   replayed as another, and mesh signatures can never be confused with swarm (`SWM-D2`) or
//!   `.nxu` signatures (NIST SP 800-57 5.2 key-usage separation).
//! - Canonical, length-prefixed signed bytes (no JSON ambiguity, CWE-345).
//! - Fresh nonces from both sides prevent handshake replay (CWE-294); the transcript binds both
//!   certificates (no unknown-key-share).
//! - Key file 0600, atomic create, never silently replaced (CWE-732); key bytes never printed.
//!
//! Dependencies: ring, hex, serde.

use std::path::Path;

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::{parse_hex, MeshError, Result};

/// Signature domain prefix for every mesh signature.
pub const SIGN_DOMAIN: &[u8] = b"NEXUS-MESH-V1\n";
/// Largest guest delegation lifetime accepted anywhere (7 days); config may lower it.
pub const MAX_GUEST_TTL_MS: u64 = 7 * 24 * 3600 * 1000;

/// What a signature is for (part of the signed bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Cluster CA signing a node certificate.
    NodeCert,
    /// Handshake transcript proof.
    Handshake,
    /// `.nxskill` capsule publisher signature.
    Skill,
    /// `.nxbundle` origin signature.
    Bundle,
    /// Peer tombstone (revocation).
    Tombstone,
    /// Guest delegation.
    Delegation,
    /// Task-claim beacon.
    TaskClaim,
    /// Publish-preview approval.
    PublishApproval,
    /// Origin signature over one synced row or claim (lineage for revocation, CAP-210).
    Item,
    /// Purge command (right to be forgotten, CAP-237).
    Purge,
    /// Noise channel binding: Ed25519 over the Noise handshake hash (transport.rs).
    Channel,
    /// Federated consultation query and answer (CAP-217).
    Consult,
    /// Mesh sweep slice result (CAP-218).
    SweepResult,
    /// Ternary outer-momentum delta (CAP-212).
    OuterDelta,
    /// Shared project twin manifest (CAP-226).
    Twin,
    /// Security advisory relayed by a sentinel node (CAP-227).
    Advisory,
    /// Benchmark leaderboard entry (CAP-235).
    Leaderboard,
    /// Verifier re-execution receipt (CAP-225).
    VerifierReceipt,
    /// One segment of a deep-grid engine's streamed delta / capsule / bundle log (fourth mode column 3).
    DeepStream,
}

impl Purpose {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::NodeCert => b"node-cert",
            Self::Handshake => b"handshake",
            Self::Skill => b"nxskill",
            Self::Bundle => b"nxbundle",
            Self::Tombstone => b"tombstone",
            Self::Delegation => b"delegation",
            Self::TaskClaim => b"task-claim",
            Self::PublishApproval => b"publish-approval",
            Self::Item => b"item",
            Self::Purge => b"purge",
            Self::Channel => b"noise-channel",
            Self::Consult => b"consult",
            Self::SweepResult => b"sweep-result",
            Self::OuterDelta => b"outer-delta",
            Self::Twin => b"twin",
            Self::Advisory => b"advisory",
            Self::Leaderboard => b"leaderboard",
            Self::VerifierReceipt => b"verifier-receipt",
            Self::DeepStream => b"deep-stream",
        }
    }
}

fn signed_bytes(purpose: Purpose, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(SIGN_DOMAIN.len() + 24 + msg.len());
    v.extend_from_slice(SIGN_DOMAIN);
    v.extend_from_slice(purpose.tag());
    v.push(b'\n');
    v.extend_from_slice(msg);
    v
}

/// A mesh node's Ed25519 key pair.
pub struct MeshIdentity {
    pair: Ed25519KeyPair,
    pkcs8: Vec<u8>,
}

impl std::fmt::Debug for MeshIdentity {
    // SECURITY: never print key material (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshIdentity")
            .field("public_key", &self.public_hex())
            .finish()
    }
}

impl MeshIdentity {
    /// Creates a fresh key from the OS CSPRNG (kept in memory only).
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| MeshError("keygen"))?;
        Self::from_pkcs8(doc.as_ref())
    }

    /// Loads a PKCS#8 v2 Ed25519 key.
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self> {
        let pair = Ed25519KeyPair::from_pkcs8(bytes).map_err(|_| MeshError("bad_key"))?;
        Ok(Self {
            pair,
            pkcs8: bytes.to_vec(),
        })
    }

    /// Loads the key at `path`, creating it (0600, atomic) when the file does not exist.
    ///
    /// Security: an existing unreadable or malformed key is an error and is never replaced,
    /// because replacing it would silently change this node's identity (CWE-754).
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(b) => Self::from_pkcs8(&b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let id = Self::generate()?;
                crate::write_atomic(path, &id.pkcs8)?;
                Ok(id)
            }
            Err(_) => Err(MeshError("key_unreadable")),
        }
    }

    /// Writes the key to `path` (0600, atomic). Used by `nexus-mesh keygen`.
    pub fn save(&self, path: &Path) -> Result<()> {
        if path.exists() {
            // SECURITY: never overwrite an identity (CWE-754).
            return Err(MeshError("key_exists"));
        }
        crate::write_atomic(path, &self.pkcs8)
    }

    /// The PKCS#8 key bytes. SECURITY: secret; only for the encrypted `.nxbrain` backup.
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.pair.public_key().as_ref());
        k
    }

    /// The public key as lower-case hex (the node's mesh id).
    pub fn public_hex(&self) -> String {
        hex::encode(self.public_key())
    }

    /// Signs `msg` for `purpose`.
    pub fn sign(&self, purpose: Purpose, msg: &[u8]) -> [u8; 64] {
        let s = self.pair.sign(&signed_bytes(purpose, msg));
        let mut out = [0u8; 64];
        out.copy_from_slice(s.as_ref());
        out
    }
}

/// Verifies an Ed25519 signature made by [`MeshIdentity::sign`].
pub fn verify(public_key: &[u8; 32], purpose: Purpose, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&signed_bytes(purpose, msg), sig)
        .is_ok()
}

/// Role carried by a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Full member (may sync, may delegate guests).
    Member,
    /// Guest (read only, never exports).
    Guest,
}

/// A node certificate signed by the cluster CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCert {
    /// Node public key (hex, 32 bytes).
    pub node_pubkey: String,
    /// Human label (not trusted for decisions).
    pub label: String,
    /// Namespaces this node may join.
    pub namespaces: Vec<String>,
    /// Whether the node may export (publish) from these namespaces.
    pub allow_export: bool,
    /// Role.
    pub role: Role,
    /// Issue time.
    pub issued_at_ms: u64,
    /// Expiry.
    pub expires_at_ms: u64,
    /// CA signature (hex, 64 bytes).
    pub ca_sig: String,
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_le_bytes());
    out.extend_from_slice(b);
}

impl NodeCert {
    /// The canonical bytes the CA signs (every field except `ca_sig`, length-prefixed).
    pub fn signed_body(&self) -> Vec<u8> {
        let mut v = Vec::new();
        put(&mut v, self.node_pubkey.as_bytes());
        put(&mut v, self.label.as_bytes());
        put(&mut v, &(self.namespaces.len() as u64).to_le_bytes());
        for ns in &self.namespaces {
            put(&mut v, ns.as_bytes());
        }
        put(
            &mut v,
            &[
                self.allow_export as u8,
                matches!(self.role, Role::Guest) as u8,
            ],
        );
        put(&mut v, &self.issued_at_ms.to_le_bytes());
        put(&mut v, &self.expires_at_ms.to_le_bytes());
        v
    }

    /// Issues a certificate for `node_pubkey` signed by `ca`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        ca: &MeshIdentity,
        node_pubkey: &[u8; 32],
        label: &str,
        namespaces: Vec<String>,
        allow_export: bool,
        role: Role,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self> {
        if expires_at_ms <= issued_at_ms {
            return Err(MeshError("cert_lifetime"));
        }
        for ns in &namespaces {
            crate::config::validate_namespace_name(ns)?;
        }
        let mut c = Self {
            node_pubkey: hex::encode(node_pubkey),
            label: label.chars().take(64).collect(),
            namespaces,
            allow_export: allow_export && role == Role::Member,
            role,
            issued_at_ms,
            expires_at_ms,
            ca_sig: String::new(),
        };
        c.ca_sig = hex::encode(ca.sign(Purpose::NodeCert, &c.signed_body()));
        Ok(c)
    }

    /// Verifies the certificate against the pinned CA key at time `now_ms`.
    ///
    /// Errors: `cert_sig` (not signed by the pinned CA), `cert_expired`, `cert_not_yet_valid`,
    /// `bad_hex`.
    ///
    /// Security: the CA key comes only from the owner's config (pinning, NIST IA-5(2), SC-17).
    pub fn verify(&self, ca_pubkey: &[u8; 32], now_ms: u64) -> Result<[u8; 32]> {
        let pk: [u8; 32] = parse_hex(&self.node_pubkey)?;
        let sig: [u8; 64] = parse_hex(&self.ca_sig)?;
        if !verify(ca_pubkey, Purpose::NodeCert, &self.signed_body(), &sig) {
            return Err(MeshError("cert_sig"));
        }
        if now_ms < self.issued_at_ms {
            return Err(MeshError("cert_not_yet_valid"));
        }
        if now_ms >= self.expires_at_ms {
            return Err(MeshError("cert_expired"));
        }
        Ok(pk)
    }
}

/// Handshake hello: certificate + fresh nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// The sender's CA-signed certificate.
    pub cert: NodeCert,
    /// 32 random bytes (hex).
    pub nonce: String,
}

impl Hello {
    /// Builds a hello with a fresh CSPRNG nonce.
    pub fn new(cert: NodeCert) -> Result<Self> {
        let mut n = [0u8; 32];
        SystemRandom::new()
            .fill(&mut n)
            .map_err(|_| MeshError("rng"))?;
        Ok(Self {
            cert,
            nonce: hex::encode(n),
        })
    }
}

/// Transcript hash binding both hellos (initiator first).
pub fn transcript(initiator: &Hello, responder: &Hello) -> [u8; 32] {
    crate::sha256(&[
        b"nexus-mesh-handshake-v1",
        &initiator.cert.signed_body(),
        initiator.cert.ca_sig.as_bytes(),
        initiator.nonce.as_bytes(),
        &responder.cert.signed_body(),
        responder.cert.ca_sig.as_bytes(),
        responder.nonce.as_bytes(),
    ])
}

/// Signs the transcript for one side (`is_initiator` distinguishes the two proofs, so one
/// side's proof can never be reflected back as the other's, CWE-294).
pub fn prove(id: &MeshIdentity, t: &[u8; 32], is_initiator: bool) -> [u8; 64] {
    let mut m = t.to_vec();
    m.push(is_initiator as u8);
    id.sign(Purpose::Handshake, &m)
}

/// A peer that completed the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// Peer public key.
    pub pubkey: [u8; 32],
    /// Namespaces from its certificate.
    pub namespaces: Vec<String>,
    /// Export right.
    pub allow_export: bool,
    /// Role.
    pub role: Role,
}

/// Verifies the remote side of a handshake.
///
/// Parameters: `ca` pinned CA key; `peer_hello` what the peer sent; `proof` its transcript
/// signature; `t` the transcript; `peer_is_initiator` which side the peer played; `revoked`
/// tombstoned keys; `now_ms` clock.
/// Errors: certificate errors, `revoked`, `proof_sig`, `bad_nonce`.
///
/// Security: deny by default: every check must pass (NIST IA-3 device authentication, AC-3).
pub fn verify_peer(
    ca: &[u8; 32],
    peer_hello: &Hello,
    proof: &[u8],
    t: &[u8; 32],
    peer_is_initiator: bool,
    revoked: &dyn Fn(&[u8; 32]) -> bool,
    now_ms: u64,
) -> Result<VerifiedPeer> {
    let _: [u8; 32] = parse_hex(&peer_hello.nonce).map_err(|_| MeshError("bad_nonce"))?;
    let pk = peer_hello.cert.verify(ca, now_ms)?;
    if revoked(&pk) {
        return Err(MeshError("revoked"));
    }
    let mut m = t.to_vec();
    m.push(peer_is_initiator as u8);
    if !verify(&pk, Purpose::Handshake, &m, proof) {
        return Err(MeshError("proof_sig"));
    }
    Ok(VerifiedPeer {
        pubkey: pk,
        namespaces: peer_hello.cert.namespaces.clone(),
        allow_export: peer_hello.cert.allow_export,
        role: peer_hello.cert.role,
    })
}

/// A guest grant issued by a member (`CAP-228`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    /// The issuing member's certificate.
    pub delegator: NodeCert,
    /// Guest public key (hex).
    pub guest_pubkey: String,
    /// The one namespace granted.
    pub namespace: String,
    /// Expiry.
    pub expires_at_ms: u64,
    /// Always false: guests never export. Kept explicit so a verifier refuses a tampered `true`.
    pub allow_export: bool,
    /// Delegator signature (hex).
    pub sig: String,
}

impl Delegation {
    fn body(&self) -> Vec<u8> {
        let mut v = Vec::new();
        put(&mut v, &self.delegator.signed_body());
        put(&mut v, self.delegator.ca_sig.as_bytes());
        put(&mut v, self.guest_pubkey.as_bytes());
        put(&mut v, self.namespace.as_bytes());
        put(&mut v, &self.expires_at_ms.to_le_bytes());
        put(&mut v, &[self.allow_export as u8]);
        v
    }

    /// Issues a guest grant. Errors: `not_member`, `namespace_not_held`, `guest_ttl`.
    pub fn issue(
        member: &MeshIdentity,
        member_cert: NodeCert,
        guest_pubkey: &[u8; 32],
        namespace: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Self> {
        if member_cert.role != Role::Member {
            return Err(MeshError("not_member"));
        }
        if !member_cert.namespaces.iter().any(|n| n == namespace) {
            return Err(MeshError("namespace_not_held"));
        }
        if ttl_ms == 0 || ttl_ms > MAX_GUEST_TTL_MS {
            return Err(MeshError("guest_ttl"));
        }
        let mut d = Self {
            delegator: member_cert,
            guest_pubkey: hex::encode(guest_pubkey),
            namespace: namespace.to_string(),
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            allow_export: false,
            sig: String::new(),
        };
        d.sig = hex::encode(member.sign(Purpose::Delegation, &d.body()));
        Ok(d)
    }

    /// Verifies the grant at `now_ms` with the config's `max_ttl_ms`.
    ///
    /// Errors: delegator certificate errors, `not_member`, `namespace_not_held`, `guest_export`,
    /// `delegation_sig`, `guest_expired`, `guest_ttl` (outlives the delegator or the cap).
    /// Returns the guest public key.
    pub fn verify(&self, ca: &[u8; 32], now_ms: u64, max_ttl_ms: u64) -> Result<[u8; 32]> {
        let member_pk = self.delegator.verify(ca, now_ms)?;
        if self.delegator.role != Role::Member {
            return Err(MeshError("not_member"));
        }
        if !self
            .delegator
            .namespaces
            .iter()
            .any(|n| n == &self.namespace)
        {
            return Err(MeshError("namespace_not_held"));
        }
        if self.allow_export {
            // SECURITY: a guest can never export (CAP-228 allow_export = false).
            return Err(MeshError("guest_export"));
        }
        let sig: [u8; 64] = parse_hex(&self.sig)?;
        if !verify(&member_pk, Purpose::Delegation, &self.body(), &sig) {
            return Err(MeshError("delegation_sig"));
        }
        if now_ms >= self.expires_at_ms {
            return Err(MeshError("guest_expired"));
        }
        if self.expires_at_ms > self.delegator.expires_at_ms
            || self.expires_at_ms.saturating_sub(now_ms) > max_ttl_ms.min(MAX_GUEST_TTL_MS)
        {
            return Err(MeshError("guest_ttl"));
        }
        parse_hex(&self.guest_pubkey)
    }
}
