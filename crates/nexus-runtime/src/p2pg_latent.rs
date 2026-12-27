//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/p2pg_latent.rs
// Purpose: Send and receive fourth-mode `LatentThoughtPacket`s between two NEXUS peers over the P2PG mutual-TLS
//          channel (p2p porting plan, Phase C item 1, "C1"). The wire format and its checks live in
//          `nexus_p2pg::latent`; this file converts the runtime's packet, applies the outbound text check
//          (`mesh_egress`, C2) and keeps per-session sequence state.
//          Opt-in: nothing in the runtime opens a latent channel by itself; a caller that already holds an
//          authenticated `p2pg_tls::Channel` to a NEXUS peer uses [`LatentSender`] / [`LatentReceiver`].
// Inputs / trust boundaries: the peer's frames (untrusted until `open_latent` verified them); the peer id from its
//          TLS certificate; the operator's trust file (`Verifier`); our own signing identity.
// Outputs: verified `LatentThoughtPacket`s; fixed error codes.
// Security controls:
//   - Transport: TLS 1.3 only with mutual certificate authentication (`p2pg_tls`, CWE-295/CWE-297); TLS 1.3
//     ciphers are AEAD only (AES-GCM or ChaCha20-Poly1305; the AES-GCM suites are the FIPS-approved choice).
//   - CWE-290: the signer checked is the channel's TLS peer id, never a name in the packet.
//   - CWE-347: Ed25519 over a domain-separated transcript (session, sequence, body).
//   - CWE-294: `SequenceGuard` per session: first 0, then strictly +1; replays and gaps are refused.
//   - CWE-798 / CWE-200: ids leaving the machine pass `mesh_egress::guard_text(LatentPacket)`, which refuses on a
//     credential marker (signed ids cannot be scrubbed).
//   - CWE-770: the channel's payload cap is `latent_max_payload(limits)`; dimensions and counts are capped.
// Dependencies: nexus-p2pg (this workspace), the runtime's `fourth_mode` and `mesh_egress` modules.
// =============================================================================

use nexus_p2pg::frame::SequenceGuard;
use nexus_p2pg::keys::{Identity, Verifier};
use nexus_p2pg::latent::{self, LatentLimits, LatentPacket};
use nexus_p2pg::{ErrorCode, P2pgError};

use crate::fourth_mode::{EpistemicEstimate, LatentThoughtPacket};
use crate::mesh_egress::{guard_text, EgressPath};
use crate::p2pg_tls::Channel;

/// Most sessions one receiver tracks at once (CWE-770).
pub const MAX_LATENT_SESSIONS: usize = 1024;

fn refused(_: crate::mesh_egress::EgressRefused) -> P2pgError {
    // SECURITY: the refusal carries no matched text (CWE-209, CWE-532).
    P2pgError::new(
        ErrorCode::InvalidArgument,
        "latent packet id carries a likely secret",
    )
}

/// The wire packet for `t`, after the outbound text check on its ids.
///
/// # Errors
/// `InvalidArgument` when an id carries a credential marker (egress refused).
pub fn packet_from_thought(t: &LatentThoughtPacket) -> Result<LatentPacket, P2pgError> {
    guard_text(EgressPath::LatentPacket, &t.sender_slice_id).map_err(refused)?;
    for id in &t.provenance_artifact_ids {
        guard_text(EgressPath::LatentPacket, id).map_err(refused)?;
    }
    Ok(LatentPacket {
        sender_slice_id: t.sender_slice_id.clone(),
        anchor: t.anchor_vector_512d.clone(),
        sigma_epistemic: t.epistemic_estimate.sigma_epistemic,
        provenance: t.provenance_artifact_ids.clone(),
    })
}

/// The runtime packet for a verified wire packet. Only `sigma_epistemic` travels; the other estimate fields are
/// neutral values the receiver recomputes from its own heads.
pub fn thought_from_packet(p: LatentPacket) -> LatentThoughtPacket {
    LatentThoughtPacket {
        sender_slice_id: p.sender_slice_id,
        anchor_vector_512d: p.anchor,
        epistemic_estimate: EpistemicEstimate {
            sigma_aleatoric: 0.0,
            sigma_epistemic: p.sigma_epistemic,
            p_supported: 0.0,
            p_contradicted: 0.0,
            should_abstain_and_ask: false,
        },
        provenance_artifact_ids: p.provenance,
    }
}

/// Sends latent packets on one session with consecutive sequence numbers.
pub struct LatentSender {
    identity: Identity,
    limits: LatentLimits,
    next_seq: u64,
}

impl LatentSender {
    /// A sender signing with `identity` (the key the peer lists for our TLS peer id).
    pub fn new(identity: Identity, limits: LatentLimits) -> Self {
        Self {
            identity,
            limits,
            next_seq: 0,
        }
    }

    /// Checks, seals and sends `t` on `ch`; the sequence advances only after a successful send.
    ///
    /// # Errors
    /// Egress refusal, packet checks, `Overflow` at the last sequence, or the channel's send errors.
    pub fn send(
        &mut self,
        ch: &mut Channel,
        t: &LatentThoughtPacket,
        timeout_ms: i64,
    ) -> Result<(), P2pgError> {
        let p = packet_from_thought(t)?;
        let seq = self.next_seq;
        let payload = latent::seal_latent(&self.identity, ch.session_id(), seq, &p, &self.limits)?;
        ch.send_latent(seq, &payload, timeout_ms)?;
        // SECURITY: checked increment, no wrap back to a used sequence (CWE-190, CWE-294).
        self.next_seq = seq
            .checked_add(1)
            .ok_or(P2pgError::new(ErrorCode::Overflow, "sequence"))?;
        Ok(())
    }
}

/// Receives and verifies latent packets from the channel's authenticated peer.
pub struct LatentReceiver {
    verifier: Verifier,
    limits: LatentLimits,
    guard: SequenceGuard,
}

impl LatentReceiver {
    /// A receiver trusting the keys in `verifier`.
    pub fn new(verifier: Verifier, limits: LatentLimits) -> Self {
        Self {
            verifier,
            limits,
            guard: SequenceGuard::new(MAX_LATENT_SESSIONS),
        }
    }

    /// The payload cap to give the channel for these limits.
    pub fn max_payload(&self) -> usize {
        latent::latent_max_payload(&self.limits)
    }

    /// Receives one frame, verifies it as signed by the TLS peer, checks the sequence and returns the packet.
    /// Any error is fatal for the session: the caller closes the channel (no resync on peer bytes).
    ///
    /// # Errors
    /// Framing, `BadSignature`, `SequenceReplay` / `SequenceGap`, body checks, or a frame for another session.
    pub fn recv(
        &mut self,
        ch: &mut Channel,
        timeout_ms: i64,
    ) -> Result<LatentThoughtPacket, P2pgError> {
        let f = ch.recv_latent(timeout_ms)?;
        // SECURITY: a bound channel takes frames of its own session only (CWE-345).
        if ch.session_id() != 0 && f.session_id != ch.session_id() {
            return Err(P2pgError::new(
                ErrorCode::InvalidTransition,
                "latent frame for another session",
            ));
        }
        // SECURITY: verify against the TLS peer id before touching the sequence state (CWE-290, CWE-347).
        let p = latent::open_latent(
            &self.verifier,
            ch.peer_id(),
            f.session_id,
            f.sequence,
            &f.payload,
            &self.limits,
        )?;
        self.guard.accept(f.session_id, f.sequence)?;
        Ok(thought_from_packet(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thought(id: &str) -> LatentThoughtPacket {
        LatentThoughtPacket {
            sender_slice_id: id.into(),
            anchor_vector_512d: vec![0.5; 512],
            epistemic_estimate: EpistemicEstimate {
                sigma_aleatoric: 0.1,
                sigma_epistemic: 0.2,
                p_supported: 0.9,
                p_contradicted: 0.0,
                should_abstain_and_ask: false,
            },
            provenance_artifact_ids: vec!["artifact-1".into()],
        }
    }

    #[test]
    fn nxlp_bytes_match_the_runtime_encoder() {
        let t = thought("slice-1");
        assert_eq!(
            latent::encode_nxlp(&t.anchor_vector_512d, 0.2),
            t.to_wire_bytes()
        );
        assert_eq!(
            LatentThoughtPacket::from_wire_bytes(&t.to_wire_bytes()).unwrap(),
            t.anchor_vector_512d
        );
    }

    #[test]
    fn ids_with_credentials_never_leave() {
        assert!(packet_from_thought(&thought("slice-1")).is_ok());
        assert!(packet_from_thought(&thought("sk-AAAABBBBCCCCDDDD")).is_err());
        let mut t = thought("slice-1");
        t.provenance_artifact_ids
            .push("hf_AAAABBBBCCCCDDDDEEEE".into());
        let e = packet_from_thought(&t).unwrap_err();
        assert!(!format!("{e:?}").contains("AAAA"));
    }

    #[test]
    fn conversion_keeps_vector_ids_and_sigma() {
        let t = thought("slice-1");
        let back = thought_from_packet(packet_from_thought(&t).unwrap());
        assert_eq!(back.anchor_vector_512d, t.anchor_vector_512d);
        assert_eq!(back.provenance_artifact_ids, t.provenance_artifact_ids);
        assert_eq!(back.epistemic_estimate.sigma_epistemic, 0.2);
    }
}
