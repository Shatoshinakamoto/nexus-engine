//! File: crates/nexus-swarm/src/capability.rs
//!
//! Purpose: the closed set of things a NEXUS node can offer a swarm, per model (task `SWM-15`, plan section 6.1),
//! and the local switches that decide which of them are advertised and which peer requests are served. It covers
//! every runtime: native engines, direct GGUF / safetensors loading, the Rubik's Cube ring, the Neuro-Synaptic
//! Runtime and `.nxn` profiles, the Omnimodal Generative Efferent Cortex (OGEC), `.nxu` sharing and swarmed sliced
//! training.
//!
//! Inputs/outputs: capability names from adverts and requests (untrusted), the user's switches (trusted, from
//! settings in `SWM-5`), the trusted-peer set. Output: parse results and allow / deny decisions.
//!
//! Security controls:
//! - NIST AC-3 / CISA Secure by Design: deny by default. Every switch starts off; nothing is advertised or served
//!   until the user turns it on, and a request is re-checked against the switches when it arrives (a stale advert
//!   never grants anything).
//! - `SWM-D7` (owner decision 2026-12-01): inference and training across peers have a peer scope, `Trusted` (only
//!   keys the user added) or `All` (any authenticated peer; prompts are visible to the peers that compute). Peers
//!   are always authenticated; `All` widens who may compute, not who may listen.
//! - OGEC stages are offered only when this node's own media gate is installed (`ogec_gate_ready`): the stage that
//!   sees the prompt runs the prompt gate, and the requesting node runs the output gate with the locked child-safety
//!   rule (project decision D10), which no switch or peer can turn off.
//! - CWE-20: names are a closed set; the only variable parts (architecture, modality) are allow-listed patterns.
//!
//! Dependencies: std only.

use std::collections::HashSet;

/// OGEC output kinds that can run as swarm stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Modality {
    Text,
    Speech,
    Music,
    Image,
    Video,
}

impl Modality {
    pub fn as_str(self) -> &'static str {
        match self {
            Modality::Text => "text",
            Modality::Speech => "speech",
            Modality::Music => "music",
            Modality::Image => "image",
            Modality::Video => "video",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "text" => Modality::Text,
            "speech" => Modality::Speech,
            "music" => Modality::Music,
            "image" => Modality::Image,
            "video" => Modality::Video,
            _ => return None,
        })
    }
}

/// One capability a node offers for one model.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Capability {
    /// Serve verified model slices (GGUF slice plan pieces, `.nxm` chunk ranges).
    ShareSlices,
    /// Serve signed `.nxn` Neuro-Synaptic profiles for the model.
    ShareNxn,
    /// Serve signed `.nxu` / `.nxz` adapter updates for the model.
    ShareNxu,
    /// Serve this node's redacted public diagnostics report (DIAG-6, owner direction 2026-12-07). The report is
    /// public by design: any authenticated peer may read it.
    ShareDiag,
    /// Serve signed site-learning bundles (SL-7b, docs/features/site-learning.md): one node's polite crawl of a
    /// public site, so other nodes need not crawl it again. Receivers import only bundles signed by keys they trust.
    ShareSites,
    /// Serve signed embodied packs (EMB-15, docs/features/embodied-databases.md): how one node's agent learned an
    /// app's screens and skills, so other nodes need not explore it again. Receivers import only packs signed by
    /// keys they trust, with capped evidence.
    ShareSkills,
    /// Serve signed lesson bundles (LRN-9b, docs/features/experience-memory.md): verified failure->fix summaries
    /// stripped of secrets and private notes. Receivers import only bundles signed by trusted publisher keys.
    ShareLessons,
    /// Serve signed community share packages as IPFS blocks (CSH-12, docs/features/community-sharing-hub.md):
    /// quorums, LoRA adapters, skills and other items the person chose to seed. Every block is checked against its
    /// CID by the receiver; the server only says what it holds and sends block bytes.
    ShareCommunity,
    /// Run layer stages with a native per-architecture engine; the suffix is the architecture (`[a-z0-9]{1,24}`).
    RunEngine(String),
    /// Run layer stages with direct GGUF / safetensors loading.
    RunDirect,
    /// Run a band of slices in a Rubik's Cube ring across peers.
    RunCubeStage,
    /// Run NNSR gated sparse stages.
    RunNnsrStage,
    /// Run OGEC generator stages for one output kind.
    RunOgec(Modality),
    /// Train LoRA on the slices this node holds (swarmed sliced training).
    TrainLoraSlice,
    /// Aggregate `.nxu` updates for a topic.
    TrainAggregate,
}

/// The group a capability belongs to, which decides the switch that governs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Share,
    Inference,
    Training,
}

impl Capability {
    /// Wire name, e.g. `run.engine.llama`.
    pub fn name(&self) -> String {
        match self {
            Capability::ShareSlices => "share.slices".into(),
            Capability::ShareNxn => "share.nxn".into(),
            Capability::ShareNxu => "share.nxu".into(),
            Capability::ShareDiag => "share.diag".into(),
            Capability::ShareSites => "share.sites".into(),
            Capability::ShareSkills => "share.skills".into(),
            Capability::ShareLessons => "share.lessons".into(),
            Capability::ShareCommunity => "share.community".into(),
            Capability::RunEngine(a) => format!("run.engine.{a}"),
            Capability::RunDirect => "run.direct".into(),
            Capability::RunCubeStage => "run.cube.stage".into(),
            Capability::RunNnsrStage => "run.nnsr.stage".into(),
            Capability::RunOgec(m) => format!("run.ogec.{}", m.as_str()),
            Capability::TrainLoraSlice => "train.lora.slice".into(),
            Capability::TrainAggregate => "train.aggregate".into(),
        }
    }

    /// Parse a wire name; `None` for anything outside the closed set (CWE-20).
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "share.slices" => Capability::ShareSlices,
            "share.nxn" => Capability::ShareNxn,
            "share.nxu" => Capability::ShareNxu,
            "share.diag" => Capability::ShareDiag,
            "share.sites" => Capability::ShareSites,
            "share.skills" => Capability::ShareSkills,
            "share.lessons" => Capability::ShareLessons,
            "share.community" => Capability::ShareCommunity,
            "run.direct" => Capability::RunDirect,
            "run.cube.stage" => Capability::RunCubeStage,
            "run.nnsr.stage" => Capability::RunNnsrStage,
            "train.lora.slice" => Capability::TrainLoraSlice,
            "train.aggregate" => Capability::TrainAggregate,
            _ => {
                if let Some(arch) = s.strip_prefix("run.engine.") {
                    if arch.is_empty()
                        || arch.len() > 24
                        || !arch
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    {
                        return None;
                    }
                    Capability::RunEngine(arch.to_string())
                } else {
                    let m = s.strip_prefix("run.ogec.")?;
                    Capability::RunOgec(Modality::parse(m)?)
                }
            }
        })
    }

    /// Which switch governs this capability.
    pub fn group(&self) -> Group {
        match self {
            Capability::ShareSlices
            | Capability::ShareNxn
            | Capability::ShareNxu
            | Capability::ShareDiag
            | Capability::ShareSites
            | Capability::ShareSkills
            | Capability::ShareLessons
            | Capability::ShareCommunity => Group::Share,
            Capability::TrainLoraSlice | Capability::TrainAggregate => Group::Training,
            _ => Group::Inference,
        }
    }
}

/// Who may use this node's compute for inference or training.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerScope {
    /// Only peers whose keys the user added (default when the feature is turned on).
    Trusted,
    /// Any authenticated peer (owner request 2026-12-01). They can see the prompts or data they help compute.
    All,
}

/// The user's switches. `Default` is everything off (deny by default).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilitySwitches {
    /// The one consent switch (`swarm.enabled`); nothing is offered without it.
    pub enabled: bool,
    /// Serve model slices (`swarm.seed`).
    pub seed: bool,
    /// Serve `.nxn` profiles.
    pub share_nxn: bool,
    /// Serve `.nxu` updates.
    pub share_nxu: bool,
    /// Share (and collect) redacted public diagnostics reports (`share.diag`, DIAG-6).
    pub share_diag: bool,
    /// Share (and collect) signed site-learning bundles (`share.sites`, SL-7b).
    pub share_sites: bool,
    /// Share (and collect) signed embodied packs (`share.skills`, EMB-15).
    pub share_skills: bool,
    /// Share (and collect) signed lesson bundles (`share.lessons`, LRN-9b).
    pub share_lessons: bool,
    /// Seed community share packages (`share.community`, CSH-12).
    pub share_community: bool,
    /// Distributed inference and its peer scope (`swarm.inference.enabled` / `swarm.inference.peers`).
    pub inference: Option<PeerScope>,
    /// Swarmed training and its peer scope.
    pub training: Option<PeerScope>,
    /// This node's OGEC media gate is installed and active.
    pub ogec_gate_ready: bool,
}

/// Why a request was refused (fixed codes, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    #[error("swarm-disabled")]
    SwarmDisabled,
    #[error("capability-switched-off")]
    SwitchedOff,
    #[error("peer-not-trusted")]
    PeerNotTrusted,
    #[error("ogec-gate-missing")]
    OgecGateMissing,
}

impl CapabilitySwitches {
    /// Whether `cap` may be advertised at all (ignores the peer).
    pub fn advertisable(&self, cap: &Capability) -> bool {
        self.check(cap, None, &HashSet::new()).is_ok()
    }

    /// Decide whether `peer` may use `cap` right now.
    ///
    /// # Parameters
    /// - `peer`: the authenticated public key of the requesting peer.
    /// - `trusted`: keys the user added to the trusted list.
    ///
    /// # Security
    /// Deny by default; called on every request, not only when advertising (NIST AC-3, `SWM-SR-7`).
    pub fn authorize(
        &self,
        cap: &Capability,
        peer: &[u8; 32],
        trusted: &HashSet<[u8; 32]>,
    ) -> Result<(), Denied> {
        self.check(cap, Some(peer), trusted)
    }

    fn check(
        &self,
        cap: &Capability,
        peer: Option<&[u8; 32]>,
        trusted: &HashSet<[u8; 32]>,
    ) -> Result<(), Denied> {
        if !self.enabled {
            return Err(Denied::SwarmDisabled);
        }
        let scope = match cap.group() {
            Group::Share => {
                let on = match cap {
                    Capability::ShareSlices => self.seed,
                    Capability::ShareNxn => self.share_nxn,
                    // SECURITY: each share kind names its own switch; nothing falls through to another (NIST AC-3).
                    Capability::ShareDiag => self.share_diag,
                    Capability::ShareSites => self.share_sites,
                    Capability::ShareSkills => self.share_skills,
                    Capability::ShareLessons => self.share_lessons,
                    Capability::ShareCommunity => self.share_community,
                    _ => self.share_nxu,
                };
                return if on { Ok(()) } else { Err(Denied::SwitchedOff) };
            }
            Group::Inference => self.inference,
            Group::Training => self.training,
        };
        let scope = scope.ok_or(Denied::SwitchedOff)?;
        if matches!(cap, Capability::RunOgec(_)) && !self.ogec_gate_ready {
            return Err(Denied::OgecGateMissing);
        }
        match (scope, peer) {
            (PeerScope::All, _) | (_, None) => Ok(()),
            (PeerScope::Trusted, Some(p)) if trusted.contains(p) => Ok(()),
            _ => Err(Denied::PeerNotTrusted),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_unknowns_are_refused() {
        for c in [
            Capability::ShareSlices,
            Capability::ShareNxn,
            Capability::ShareNxu,
            Capability::ShareDiag,
            Capability::ShareSites,
            Capability::ShareSkills,
            Capability::ShareLessons,
            Capability::ShareCommunity,
            Capability::RunEngine("deepseek2".into()),
            Capability::RunDirect,
            Capability::RunCubeStage,
            Capability::RunNnsrStage,
            Capability::RunOgec(Modality::Video),
            Capability::TrainLoraSlice,
            Capability::TrainAggregate,
        ] {
            assert_eq!(Capability::parse(&c.name()), Some(c));
        }
        for bad in [
            "",
            "share",
            "run.engine.",
            "run.engine.Llama",
            "run.engine.a-b",
            "run.ogec.smell",
            "p2p.relay",
        ] {
            assert_eq!(Capability::parse(bad), None, "{bad}");
        }
        assert_eq!(
            Capability::parse(&format!("run.engine.{}", "a".repeat(25))),
            None
        );
    }

    #[test]
    fn default_denies_everything() {
        let s = CapabilitySwitches::default();
        let peer = [1u8; 32];
        for c in [
            Capability::ShareSlices,
            Capability::RunCubeStage,
            Capability::TrainLoraSlice,
        ] {
            assert!(!s.advertisable(&c));
            assert_eq!(
                s.authorize(&c, &peer, &HashSet::new()),
                Err(Denied::SwarmDisabled)
            );
        }
    }

    #[test]
    fn scopes_and_switches() {
        let peer = [1u8; 32];
        let friend = [2u8; 32];
        let trusted: HashSet<[u8; 32]> = [friend].into_iter().collect();
        let mut s = CapabilitySwitches {
            enabled: true,
            seed: true,
            ..Default::default()
        };
        assert!(s
            .authorize(&Capability::ShareSlices, &peer, &trusted)
            .is_ok());
        assert_eq!(
            s.authorize(&Capability::ShareNxn, &peer, &trusted),
            Err(Denied::SwitchedOff)
        );
        assert_eq!(
            s.authorize(&Capability::RunCubeStage, &peer, &trusted),
            Err(Denied::SwitchedOff)
        );
        s.inference = Some(PeerScope::Trusted);
        assert_eq!(
            s.authorize(&Capability::RunCubeStage, &peer, &trusted),
            Err(Denied::PeerNotTrusted)
        );
        assert!(s
            .authorize(&Capability::RunCubeStage, &friend, &trusted)
            .is_ok());
        assert!(s.advertisable(&Capability::RunCubeStage));
        s.inference = Some(PeerScope::All);
        assert!(s
            .authorize(&Capability::RunCubeStage, &peer, &trusted)
            .is_ok());
        // OGEC needs the local gate even with scope All.
        assert_eq!(
            s.authorize(&Capability::RunOgec(Modality::Image), &peer, &trusted),
            Err(Denied::OgecGateMissing)
        );
        s.ogec_gate_ready = true;
        assert!(s
            .authorize(&Capability::RunOgec(Modality::Image), &peer, &trusted)
            .is_ok());
        // Training has its own switch.
        assert_eq!(
            s.authorize(&Capability::TrainLoraSlice, &peer, &trusted),
            Err(Denied::SwitchedOff)
        );
        s.training = Some(PeerScope::Trusted);
        assert!(s
            .authorize(&Capability::TrainLoraSlice, &friend, &trusted)
            .is_ok());
        // Turning the swarm off denies everything at once (kill switch).
        s.enabled = false;
        assert_eq!(
            s.authorize(&Capability::ShareSlices, &friend, &trusted),
            Err(Denied::SwarmDisabled)
        );
    }
}
