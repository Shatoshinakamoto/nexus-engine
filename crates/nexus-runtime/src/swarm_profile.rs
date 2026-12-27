//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/swarm_profile.rs
// Purpose: Receiving side of `.nxn` profile sharing over the peer swarm (peer swarm plan SWM-17). The swarm moves
//          profile bytes on a topic per base model (`nexus_swarm::topic::TopicKind::Nxn`, switch `share.nxn`); this
//          module decides whether a received profile may be used: it must parse, be signed by a key the user trusts,
//          and name the base model that is loaded. A profile that fails is refused and its sender gets a strike.
// Inputs:  `ReceivedBlob` from `SwarmManager::subscribe_profiles` (UNTRUSTED bytes from an authenticated peer), the
//          payload digest of the loaded base model, and the set of trusted signing-key ids.
// Outputs: a verified `NxnProfile`, or a fixed refusal code.
// Security controls:
//   - CWE-345 / CWE-347 / NIST SI-7: full `nxn::parse_and_verify` (Ed25519 over every section, trusted key set,
//     base digest binding) before anything else looks at the profile; deny by default (an empty trusted set trusts
//     nothing, NIST AC-3).
//   - SWM-SR-6: a sender whose profile fails verification gets a strike; three and it is refused by the swarm.
//   - NNS-D3: a verified profile only suggests; this module never turns a gate on.
//   - CWE-209: refusals are the `.nxn` module's fixed codes; profile content is never echoed.
// Dependencies: `nexus_swarm` (workspace crate), crate `nxn`.
// =============================================================================

use std::collections::BTreeSet;

use nexus_swarm::manager::SwarmManager;
use nexus_swarm::topic::ReceivedBlob;

use crate::nxn::{self, NxnProfile, Refusal};

/// Verify a profile received from the swarm against the loaded base and the trusted keys.
///
/// # Parameters
/// - `blob`: what `subscribe_profiles` delivered (its SHA-256 already checked by the swarm, content untrusted).
/// - `base_sha256`: payload digest of the base model this node has loaded.
/// - `trusted_keys`: signing-key ids (as `SigningKey::key_id`) the user trusts for profiles.
/// - `strike`: called with the sender's node key when the profile is refused (normally
///   [`SwarmManager::report_bad_blob`]).
///
/// # Errors
/// The `.nxn` refusal (for example an untrusted key, a base mismatch, a bad signature or a malformed file).
///
/// # Security
/// Nothing in the profile is used unless every check passes (CWE-345). A refusal always strikes: the sender chose
/// to offer bytes on this base's profile topic, so a wrong base or unknown signer is the sender's fault, not noise.
pub fn verify_received(
    blob: &ReceivedBlob,
    base_sha256: &[u8; 32],
    trusted_keys: &BTreeSet<String>,
    strike: impl FnOnce([u8; 32]),
) -> Result<NxnProfile, Refusal> {
    match nxn::parse_and_verify(&blob.bytes, base_sha256, trusted_keys) {
        Ok(p) => Ok(p),
        Err(e) => {
            // SECURITY: provable fault of the sender -> strike (SWM-SR-6).
            strike(blob.from_node);
            Err(e)
        }
    }
}

/// [`verify_received`] with the manager's strike list.
///
/// # Errors
/// As [`verify_received`].
pub fn accept_profile(
    manager: &SwarmManager,
    blob: &ReceivedBlob,
    base_sha256: &[u8; 32],
    trusted_keys: &BTreeSet<String>,
) -> Result<NxnProfile, Refusal> {
    verify_received(blob, base_sha256, trusted_keys, |n| {
        manager.report_bad_blob(n)
    })
}

/// Offer a profile that passed [`verify_received`] / [`accept_profile`] to stages of `swarm` (`SWM-17`), so a peer
/// can ask for it with `profile=<16 hex of blob_sha256>`. Call it only with a verified profile and the swarm id of
/// the model whose base digest it was verified against.
///
/// # Security
/// `blob_sha256` is the swarm's checked digest of the exact bytes that were verified (CWE-345); the stage backend
/// caps how many profiles it keeps (CWE-400).
pub fn offer_to_stages(swarm: [u8; 32], blob_sha256: [u8; 32], profile: &NxnProfile) {
    crate::swarm_stage::shared_backend().add_profile(swarm, blob_sha256, profile.gate.clone());
}
