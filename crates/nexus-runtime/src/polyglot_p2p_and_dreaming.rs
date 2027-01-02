//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Polyglot Zero-Port-Forwarding Decentralized P2P Transport Stack (DBlockbuster-inspired
//! multi-network + NEXUS P2P + LAN open-source dev mesh) and TandemForge-inspired
//! GitHub Dreaming & Opt-In Unattended Auto-Autopilot Policy Evaluator.
//!
//! Security: pure policy evaluator with no file, network or process access; unattended autopilot stays opt-in through the UACL policy (NIST SP 800-53 AC-6 least privilege).

use crate::uacl_opt_in::{UaclOptInPolicy, UaclScope};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolyglotP2pTransport {
    LanMdnsDevMesh,
    NexusQuicStun,
    WebRtcIcePublicStun,
    Libp2pAutoNatDcutr,
    IrohDerpMagicSock,
    MainlineDhtWebTorrent,
    NostrPublicRelaySignaling,
    CentralOptInDirectory,
}

impl PolyglotP2pTransport {
    pub const ZERO_PORT_FORWARD_DECENTRALIZED: &'static [PolyglotP2pTransport] = &[
        Self::LanMdnsDevMesh,
        Self::NexusQuicStun,
        Self::WebRtcIcePublicStun,
        Self::Libp2pAutoNatDcutr,
        Self::IrohDerpMagicSock,
        Self::MainlineDhtWebTorrent,
        Self::NostrPublicRelaySignaling,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DreamAutopilotMode {
    GithubDreaming,
    InteractiveAutopilot,
    UnattendedAutoAutopilot,
}

#[derive(Debug, Clone)]
pub struct DreamAutopilotRequest {
    pub mode: DreamAutopilotMode,
    pub opt_in_unattended_no_approval: bool,
    pub sandboxed_container: bool,
}

pub fn evaluate_dream_autopilot(
    req: &DreamAutopilotRequest,
    uacl: &UaclOptInPolicy,
) -> Result<&'static str, String> {
    if req.mode == DreamAutopilotMode::UnattendedAutoAutopilot && !req.opt_in_unattended_no_approval
    {
        return Err("unattended auto-autopilot requires explicit opt-in".into());
    }
    if req.sandboxed_container {
        if !uacl.is_allowed(UaclScope::SandboxExec) {
            return Err("sandboxed dreaming/autopilot requires UaclScope::SandboxExec".into());
        }
        return Ok("approved:sandboxed-container");
    }
    if !uacl.is_allowed(UaclScope::OutOfSandboxProcessExec) {
        return Err(
            "out-of-sandbox dreaming/autopilot refused without UaclScope::OutOfSandboxProcessExec"
                .into(),
        );
    }
    Ok("approved:out-of-sandbox-high-risk")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polyglot_transports_and_tandemforge_dream_autopilot_enforce_sandbox_and_uacl() {
        assert_eq!(
            PolyglotP2pTransport::ZERO_PORT_FORWARD_DECENTRALIZED.len(),
            7
        );
        let mut uacl = UaclOptInPolicy::default();
        uacl.grant(UaclScope::SandboxExec);

        let r1 = DreamAutopilotRequest {
            mode: DreamAutopilotMode::UnattendedAutoAutopilot,
            opt_in_unattended_no_approval: true,
            sandboxed_container: true,
        };
        assert_eq!(
            evaluate_dream_autopilot(&r1, &uacl).unwrap(),
            "approved:sandboxed-container"
        );

        let r2 = DreamAutopilotRequest {
            mode: DreamAutopilotMode::GithubDreaming,
            opt_in_unattended_no_approval: true,
            sandboxed_container: false,
        };
        assert!(evaluate_dream_autopilot(&r2, &uacl).is_err());

        uacl.grant(UaclScope::OutOfSandboxProcessExec);
        assert_eq!(
            evaluate_dream_autopilot(&r2, &uacl).unwrap(),
            "approved:out-of-sandbox-high-risk"
        );
    }
}
