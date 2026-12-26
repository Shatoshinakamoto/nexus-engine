//! File: crates/nexus-swarm/src/settings.rs
//!
//! Purpose: the swarm settings file (`swarm.json`), the one-time consent, and the process-wide kill switch (task
//! `SWM-5`, decision `SWM-D3`). Everything starts off except passive LAN listening; turning the swarm on needs the
//! current consent version, after which joining the swarms of eligible models is automatic.
//!
//! Inputs/outputs: the settings file (local, written by the user through the CLI, the desktop or the management
//! route; still parsed as untrusted bytes); returns [`SwarmSettings`] and the [`CapabilitySwitches`] derived from it.
//! The kill switch is in-process state every swarm task checks.
//!
//! Security controls:
//! - NIST AC-3 / CISA Secure by Design (`SWM-SR-7`): deny by default; a missing file means "off"; a file that fails
//!   validation is an error and the caller treats the swarm as off (fail closed).
//! - Consent: `enabled = true` is only valid with `consent_version` equal to [`CONSENT_VERSION`]; when the consent
//!   text changes the version goes up and every node is off until the user accepts again.
//! - CWE-20 / CWE-400: `deny_unknown_fields`, list and value caps, `host:port` and hex allow-lists; file size cap;
//!   regular files only (CWE-59); atomic writes (temporary file, fsync, rename).
//! - Kill switch: [`kill::engage`] flips an atomic flag and wakes every watcher at once; the route and CLI also save
//!   `enabled = false`, so a restart stays off.
//!
//! Dependencies: serde, serde_json, tokio (watch channel for the kill switch).

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::capability::{CapabilitySwitches, PeerScope};
use crate::servers::DEFAULT_STUN_SERVERS;

/// Current consent text version. Raise it whenever [`CONSENT_TEXT`] changes in a way users must re-read.
pub const CONSENT_VERSION: u32 = 1;

/// What the user agrees to when turning the swarm on (shown by the CLI and the desktop).
pub const CONSENT_TEXT: &str = "Turning on the NEXUS swarm lets this computer find and talk to other NEXUS \
computers on the internet. The STUN servers in your list and every peer you connect to will see your public IP \
address. Your node will join the swarm of each model you allow and, if seeding is on, upload verified pieces of \
those model files to other peers, within your disk and upload limits. Sharing inference or training is off until \
you turn it on separately; when it is on, the peers that compute for you (or that you compute for) can see the \
prompts or data involved, and with 'all peers' that can be anyone running NEXUS. You can turn everything off at \
any time with the kill switch.";

/// Largest settings file accepted.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;
/// Most STUN servers or rendezvous entries.
pub const MAX_SERVERS: usize = 16;
/// Most trusted peers.
pub const MAX_TRUSTED: usize = 256;

/// Peer scope as written in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Trusted,
    All,
}

/// Distributed inference or training settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ComputeSharing {
    pub enabled: bool,
    pub peers: Scope,
}

/// Swarm grants from an outside issuer (ADR-038 E10 / E9d; [`crate::grant`]). Off and empty by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct GrantSettings {
    /// Accept grants at all (the p2p profile route refuses every grant while this is off).
    pub accept: bool,
    /// Pinned issuer keys (64 lowercase hex Ed25519 public keys, at most [`crate::grant::MAX_ISSUERS`]).
    pub issuers: Vec<String>,
    /// Pinned ML-DSA-65 issuer key ids (16 lowercase hex SHA-256 prefixes, matching `nxu::trusted_pq_keys`;
    /// at most [`crate::grant::MAX_ISSUERS`]). When non-empty, only v2 hybrid grants from one of these keys pass.
    pub pq_issuers: Vec<String>,
    /// Refuse classical-only (v1) grants even when `NEXUS_REQUIRE_PQ` is unset (`CCR-2`, `NTI-106` part 2). A v2
    /// grant then needs a key from `pq_issuers`; while that list is empty, every grant is refused (fail closed).
    pub require_pq: bool,
    /// "Head only" runs (P2P-AI ADR-039 M6 option B): a staged generation through the p2p profile may run without a
    /// grant, with this node as head and its stage peers found by NEXUS's own peering (the peers' own scopes decide,
    /// as on the management route). Off by default; counts only while `accept` is on and an issuer is pinned
    /// ([`SwarmSettings::own_peering_head`]).
    pub own_peering: bool,
}

/// The settings file. `Default` is the safe state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SwarmSettings {
    /// File format version.
    pub version: u32,
    /// The consent switch (`swarm.enabled`).
    pub enabled: bool,
    /// The consent version the user accepted (0 = never).
    pub consent_version: u32,
    /// Listen for NEXUS adverts on the local network (receive only; announcing needs `enabled`).
    pub lan_listen: bool,
    /// Upload verified slices of joined models (only while `enabled`). Off by default; a value that is already in a
    /// saved file stays as it is.
    pub seed: bool,
    /// Serve `.nxn` profiles.
    pub share_nxn: bool,
    /// Serve `.nxu` updates.
    pub share_nxu: bool,
    /// Share this node's redacted public diagnostics report and collect others' (DIAG-6). Off by default; the
    /// report is public to every authenticated peer.
    pub share_diag: bool,
    /// Share this node's learned-site bundles and collect others' (SL-7b). Off by default. Bundles hold text of
    /// public web pages; receivers import only bundles from publisher keys they listed in `sitelearn.json`.
    pub share_sites: bool,
    /// Share this node's embodied packs (screen atlas + skills of the apps listed in `embodb.json` `share_apps`)
    /// and collect others' (EMB-15). Off by default; receivers import only packs from keys they listed.
    pub share_skills: bool,
    /// Share verified lesson bundles (fix candidates / verified lessons from `catdb.json` `share_lessons_dbs`)
    /// and collect others' (LRN-9b). Off by default; receivers import only from trusted publisher keys.
    pub share_lessons: bool,
    /// Seed community share packages (quorums, LoRA adapters, skills...) the person chose to keep available, and
    /// fetch from other seeders (CSH-12). Off by default (plan decision CSH-D3: ask once).
    pub share_community: bool,
    /// Use public IPFS gateways (and the person's own pinning service or Kubo) for community packages (CSH-20/21).
    /// Off by default; `NEXUS_SHARE_IPFS` in the environment wins over this. Independent of `enabled`: it opens no
    /// swarm connection and Offline Mode still refuses it.
    pub share_ipfs: bool,
    /// Pass signed benchmark records (jobs, claims, results, score cards) on to other peers and collect theirs
    /// (NBS-34). Off by default; works only together with `share_community`.
    pub share_bench: bool,
    /// Benchmark signer keys (64 lowercase hex) this person knows. The others together may fill at most half of the
    /// record store.
    pub bench_known_keys: Vec<String>,
    /// Pass the signed training records of this computer's ledger on to other peers and collect those of the signers
    /// it believes (DST-9; both come from `distil-auto.json`). Off by default; works only together with
    /// `share_community`.
    pub share_distil: bool,
    /// Distributed inference.
    pub inference: ComputeSharing,
    /// Swarmed training.
    pub training: ComputeSharing,
    /// STUN servers, `host:port`.
    pub stun_servers: Vec<String>,
    /// NEXUS rendezvous servers, `<64-hex node id>@host:port` (none by default until NEXUS servers exist).
    pub rendezvous: Vec<String>,
    /// NEXUS relays, `<64-hex node id>@host:port`, used only when a direct connection cannot be made (`SWM-12`). The
    /// relay forwards end-to-end encrypted bytes it cannot read. None by default.
    pub relays: Vec<String>,
    /// Trusted peer node ids (64 lowercase hex).
    pub trusted_peers: Vec<String>,
    /// Swarm grants (off by default): who may name trusted members for one swarm or training topic.
    pub grants: GrantSettings,
    /// UDP port for the swarm socket; 0 = any free port.
    pub port: u16,
    /// Disk the swarm may use for slices of models the user did not load (MiB).
    pub max_disk_mb: u64,
    /// Upload cap (kbit/s).
    pub max_upload_kbps: u32,
    /// Proof-of-work bits this node mints once for its key and puts in its adverts (NT-10; 0 = none, at most 28).
    /// Older NEXUS versions refuse adverts that carry a stamp, so leave it 0 unless the swarm asks for it.
    pub advert_work_bits: u8,
    /// Least proof-of-work a peer's advert must carry to be kept (NT-10; 0 = none, at most 28). Raises the cost of
    /// flooding the swarm with throw-away keys; peers without a stamp are then not seen.
    pub min_peer_work_bits: u8,
    /// RTM-19 (2026-12-12): put this node's fit facts (`<state dir>/fit-summary.json`) into its adverts. Off by
    /// default: older NEXUS versions refuse adverts with unknown keys, and fit facts describe this machine.
    pub advert_fit: bool,
}

impl Default for SwarmSettings {
    fn default() -> Self {
        Self {
            version: 1,
            enabled: false,
            consent_version: 0,
            lan_listen: true,
            // SECURITY: nothing is uploaded until the person turns this on (least functionality, NIST CM-7).
            seed: false,
            share_nxn: false,
            share_nxu: false,
            share_diag: false,
            share_sites: false,
            share_skills: false,
            share_lessons: false,
            share_community: false,
            share_ipfs: false,
            share_bench: false,
            bench_known_keys: Vec::new(),
            share_distil: false,
            inference: ComputeSharing::default(),
            training: ComputeSharing::default(),
            stun_servers: DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect(),
            rendezvous: Vec::new(),
            relays: Vec::new(),
            trusted_peers: Vec::new(),
            grants: GrantSettings::default(),
            port: 0,
            max_disk_mb: 50 * 1024,
            max_upload_kbps: 20_000,
            advert_work_bits: 0,
            min_peer_work_bits: 0,
            advert_fit: false,
        }
    }
}

/// `host:port` with a DNS name, IPv4 address or bracketed IPv6 address and a port 1..=65535.
pub fn valid_host_port(s: &str) -> bool {
    if s.len() > 255 {
        return false;
    }
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let port_ok = port.parse::<u16>().map(|p| p > 0).unwrap_or(false);
    let host_ok = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        inner.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    port_ok && host_ok
}

/// Split a rendezvous entry `<node id>@host:port` into the pinned key and the address text.
pub fn parse_rendezvous(s: &str) -> Option<([u8; 32], &str)> {
    let (id, hp) = s.split_once('@')?;
    if !valid_node_id(id) || !valid_host_port(hp) {
        return None;
    }
    let mut k = [0u8; 32];
    hex::decode_to_slice(id, &mut k).ok()?;
    Some((k, hp))
}

/// 64 lowercase hex characters.
fn valid_node_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 16 lowercase hex characters (ML-DSA-65 key id, SHA-256 prefix of the raw public key).
fn valid_pq_key_id(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl SwarmSettings {
    /// Check every rule; see the module header.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err("swarm settings: unsupported version".into());
        }
        if self.enabled && self.consent_version != CONSENT_VERSION {
            return Err("swarm settings: turning the swarm on needs the current consent (run `nexus-runtime swarm enable`)".into());
        }
        if self.stun_servers.len() > MAX_SERVERS
            || self.rendezvous.len() > MAX_SERVERS
            || self.relays.len() > MAX_SERVERS
        {
            return Err(format!("swarm settings: at most {MAX_SERVERS} STUN servers, rendezvous servers and relays each"));
        }
        // SECURITY: relays are pinned by key like rendezvous servers, so a relay cannot be impersonated (CWE-295, SWM-12).
        if self.relays.iter().any(|r| parse_rendezvous(r).is_none()) {
            return Err("swarm settings: a relay entry is not <64-hex node id>@host:port".into());
        }
        // Rendezvous entries are `<node id>@host:port`: the rendezvous's key is pinned like any peer's (SWM-9).
        if self
            .rendezvous
            .iter()
            .any(|r| parse_rendezvous(r).is_none())
        {
            return Err(
                "swarm settings: a rendezvous entry is not <64-hex node id>@host:port".into(),
            );
        }
        if let Some(bad) = self.stun_servers.iter().find(|s| !valid_host_port(s)) {
            let _ = bad; // SECURITY: the bad value is not echoed (CWE-117).
            return Err("swarm settings: a server entry is not host:port".into());
        }
        if self.trusted_peers.len() > MAX_TRUSTED {
            return Err(format!(
                "swarm settings: at most {MAX_TRUSTED} trusted peers"
            ));
        }
        if !self.trusted_peers.iter().all(|p| valid_node_id(p)) {
            return Err(
                "swarm settings: a trusted peer is not a 64-character lowercase hex node id".into(),
            );
        }
        if self.bench_known_keys.len() > MAX_TRUSTED
            || !self.bench_known_keys.iter().all(|k| valid_node_id(k))
        {
            return Err(format!(
                "swarm settings: bench_known_keys takes at most {MAX_TRUSTED} keys of 64 lowercase hex characters"
            ));
        }
        // SECURITY: few, well-formed pinned issuers (CWE-20, CWE-347); a grant from any other key is refused.
        if self.grants.issuers.len() > crate::grant::MAX_ISSUERS {
            return Err(format!(
                "swarm settings: at most {} grant issuers",
                crate::grant::MAX_ISSUERS
            ));
        }
        if !self.grants.issuers.iter().all(|p| valid_node_id(p)) {
            return Err(
                "swarm settings: a grant issuer is not a 64-character lowercase hex key".into(),
            );
        }
        if self.grants.pq_issuers.len() > crate::grant::MAX_ISSUERS
            || !self.grants.pq_issuers.iter().all(|p| valid_pq_key_id(p))
        {
            return Err(format!(
                "swarm settings: pq_issuers takes at most {} 16-character lowercase hex key ids",
                crate::grant::MAX_ISSUERS
            ));
        }
        // SECURITY: bounded so start-up minting and the requirement stay finite (CWE-400).
        if self.advert_work_bits > crate::work::MAX_WORK_BITS
            || self.min_peer_work_bits > crate::work::MAX_WORK_BITS
        {
            return Err(format!(
                "swarm settings: proof-of-work bits must be 0..={}",
                crate::work::MAX_WORK_BITS
            ));
        }
        if self.max_disk_mb > 100 * 1024 * 1024 {
            return Err("swarm settings: max_disk_mb is above 100 TiB".into());
        }
        if self.max_upload_kbps == 0 {
            return Err("swarm settings: max_upload_kbps must be at least 1".into());
        }
        Ok(())
    }

    /// The capability switches these settings grant (`ogec_gate_ready` comes from the runtime).
    ///
    /// # Security
    /// Everything is off unless `enabled` and valid consent (deny by default); the kill switch overrides all.
    pub fn switches(&self, ogec_gate_ready: bool) -> CapabilitySwitches {
        let on = self.enabled && self.consent_version == CONSENT_VERSION && !kill::is_engaged();
        let scope = |c: &ComputeSharing| {
            c.enabled.then_some(match c.peers {
                Scope::Trusted => PeerScope::Trusted,
                Scope::All => PeerScope::All,
            })
        };
        CapabilitySwitches {
            enabled: on,
            seed: on && self.seed,
            share_nxn: on && self.share_nxn,
            share_nxu: on && self.share_nxu,
            share_diag: on && self.share_diag,
            share_sites: on && self.share_sites,
            share_skills: on && self.share_skills,
            share_lessons: on && self.share_lessons,
            share_community: on && self.share_community,
            inference: if on { scope(&self.inference) } else { None },
            training: if on { scope(&self.training) } else { None },
            ogec_gate_ready,
        }
    }

    /// Pinned grant issuers as keys; empty while `grants.accept` is off (deny by default).
    pub fn grant_issuers(&self) -> Vec<[u8; 32]> {
        if !self.grants.accept {
            return Vec::new();
        }
        self.grants
            .issuers
            .iter()
            .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
            .collect()
    }

    /// Pinned ML-DSA-65 grant issuer key ids; empty while `grants.accept` is off (deny by default).
    pub fn grant_pq_issuers(&self) -> Vec<String> {
        if !self.grants.accept {
            return Vec::new();
        }
        self.grants.pq_issuers.clone()
    }

    /// Effective post-quantum requirement for grants: desktop setting OR a pinned ML-DSA key OR `NEXUS_REQUIRE_PQ`
    /// (`CCR-2`). While this is true and [`Self::grant_pq_issuers`] is empty, no grant passes
    /// ([`crate::grant::verify_with_policy`]).
    pub fn grant_require_pq(&self) -> bool {
        self.grants.require_pq
            || !self.grants.pq_issuers.is_empty()
            || nexus_pq_sign::Policy::from_env().require_pq
    }

    /// Whether grantless "head only" runs are allowed through the p2p profile: `grants.own_peering` **and** grants
    /// accepted with at least one pinned issuer, so the switch alone never opens the route (fail closed, CWE-636).
    pub fn own_peering_head(&self) -> bool {
        self.grants.own_peering && !self.grant_issuers().is_empty()
    }

    /// Trusted peers as keys.
    pub fn trusted_set(&self) -> HashSet<[u8; 32]> {
        self.trusted_peers
            .iter()
            .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
            .collect()
    }
}

/// Read the settings. A missing file gives the defaults (off); anything invalid is an error (fail closed).
pub fn load(path: &Path) -> Result<SwarmSettings, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(SwarmSettings::default()),
        Err(_) => return Err("swarm settings: the file could not be read".into()),
    };
    // SECURITY: regular file only (CWE-59), size cap (CWE-400).
    if !meta.file_type().is_file() {
        return Err("swarm settings: the path is not a regular file".into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err("swarm settings: the file is larger than 64 KiB".into());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|_| "swarm settings: the file could not be read".to_string())?;
    let s: SwarmSettings = serde_json::from_str(&text)
        .map_err(|e| format!("swarm settings: not valid ({})", e.classify_name()))?;
    s.validate()?;
    Ok(s)
}

/// Short name of a serde_json error class (no input text, CWE-209).
trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "io",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "unknown key or wrong type",
            serde_json::error::Category::Eof => "truncated",
        }
    }
}

/// Validate and write the settings atomically.
pub fn save(path: &Path, s: &SwarmSettings) -> Result<(), String> {
    use std::io::Write;
    s.validate()?;
    let body = serde_json::to_string_pretty(s)
        .map_err(|_| "swarm settings: internal encode error".to_string())?
        + "\n";
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if !m.file_type().is_file() {
            return Err("swarm settings: the path is not a regular file".into());
        }
    }
    let parent = path
        .parent()
        .ok_or("swarm settings: the path has no folder")?;
    std::fs::create_dir_all(parent)
        .map_err(|_| "swarm settings: the folder could not be created".to_string())?;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("swarm settings: the file could not be written".into());
    }
    Ok(())
}

/// The process-wide kill switch.
pub mod kill {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    use tokio::sync::watch;

    static ENGAGED: AtomicBool = AtomicBool::new(false);

    fn channel() -> &'static watch::Sender<bool> {
        static TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
        TX.get_or_init(|| watch::channel(false).0)
    }

    /// Stop every swarm activity now. Swarm tasks watch [`subscribe`] and close their sockets.
    pub fn engage() {
        ENGAGED.store(true, Ordering::SeqCst);
        // `send_replace` stores the value even when nobody is subscribed yet; `send` would drop it and a later
        // subscriber would see a stale state (fixed in SWM-6).
        channel().send_replace(true);
    }

    /// Allow swarm activity again (after the user turns the swarm back on with consent).
    pub fn release() {
        ENGAGED.store(false, Ordering::SeqCst);
        channel().send_replace(false);
    }

    /// Whether the kill switch is engaged.
    pub fn is_engaged() -> bool {
        ENGAGED.load(Ordering::SeqCst)
    }

    /// A receiver that changes when the switch is engaged or released.
    pub fn subscribe() -> watch::Receiver<bool> {
        channel().subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::Capability;

    /// Tests that read `switches()` or touch the global kill switch run one at a time.
    static KILL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// P2P-AI ADR-039 M6 option B: the own-peering switch counts only with grants on and an issuer pinned.
    #[test]
    fn own_peering_needs_grants_on_and_an_issuer() {
        let mut s = SwarmSettings::default();
        assert!(!s.own_peering_head(), "off by default");
        s.grants.own_peering = true;
        assert!(!s.own_peering_head(), "switch alone, grants off");
        s.grants.accept = true;
        assert!(!s.own_peering_head(), "grants on, no issuer");
        s.grants.issuers.push("ab".repeat(32));
        assert!(s.own_peering_head());
        s.grants.accept = false;
        assert!(!s.own_peering_head(), "grants off again");
        // Older files without the field still load (serde default), as off.
        let old: SwarmSettings =
            serde_json::from_str(r#"{"grants":{"accept":true,"issuers":[]}}"#).unwrap();
        assert!(!old.grants.own_peering);
        assert!(old.grants.pq_issuers.is_empty());
        assert!(!old.grants.require_pq);
        // Valid 16-hex ML-DSA key id accepted; denied while grants.accept is off, returned when on.
        s.grants.pq_issuers.push("0123456789abcdef".into());
        assert!(s.validate().is_ok());
        assert!(s.grant_pq_issuers().is_empty());
        s.grants.accept = true;
        assert_eq!(s.grant_pq_issuers(), vec!["0123456789abcdef".to_string()]);
        assert!(s.grant_require_pq());
        s.grants.pq_issuers = vec!["0123456789ABCDEF".into()];
        assert!(s.validate().is_err());
    }

    fn tmpfile(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("nexus-swarm-settings-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("swarm.json")
    }

    #[test]
    fn defaults_are_off_and_missing_file_is_default() {
        let _g = KILL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let s = load(&tmpfile("missing")).unwrap();
        assert_eq!(s, SwarmSettings::default());
        let sw = s.switches(true);
        assert!(!sw.enabled && !sw.seed && sw.inference.is_none() && sw.training.is_none());
        assert!(!sw.advertisable(&Capability::ShareSlices));
        assert!(s.lan_listen);
    }

    #[test]
    fn enabling_needs_current_consent() {
        let _g = KILL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = SwarmSettings {
            enabled: true,
            ..Default::default()
        };
        assert!(s.validate().is_err());
        s.consent_version = CONSENT_VERSION;
        assert!(s.validate().is_ok());
        let sw = s.switches(false);
        // The consent alone uploads nothing: every sharing switch is still off.
        assert!(sw.enabled && !sw.seed && sw.inference.is_none());
        s.seed = true;
        assert!(s.switches(false).seed);
        s.inference = ComputeSharing {
            enabled: true,
            peers: Scope::All,
        };
        assert_eq!(s.switches(false).inference, Some(PeerScope::All));
    }

    #[test]
    fn validation_rules() {
        let ok = SwarmSettings::default();
        assert!(ok.validate().is_ok());
        for bad_server in [
            "nohostport",
            "host:0",
            "host:99999",
            "-bad.example:3478",
            "a b:1",
            "[::1:1",
            ":3478",
        ] {
            let s = SwarmSettings {
                stun_servers: vec![bad_server.into()],
                ..Default::default()
            };
            assert!(s.validate().is_err(), "{bad_server}");
        }
        let id = "ab".repeat(32);
        let s = SwarmSettings {
            rendezvous: vec![
                format!("{id}@[2001:db8::1]:443"),
                format!("{id}@rv.example.org:443"),
            ],
            ..Default::default()
        };
        assert!(s.validate().is_ok());
        assert_eq!(
            parse_rendezvous(&s.rendezvous[1]).unwrap(),
            ([0xab; 32], "rv.example.org:443")
        );
        // A rendezvous without a pinned key, or with a bad key, is refused.
        for bad in [
            "rv.example.org:443".to_string(),
            format!("{}@rv.example.org:443", "AB".repeat(32)),
            format!("{id}@"),
        ] {
            let s = SwarmSettings {
                rendezvous: vec![bad.clone()],
                ..Default::default()
            };
            assert!(s.validate().is_err(), "{bad}");
        }
        let s = SwarmSettings {
            trusted_peers: vec!["AB".repeat(32)],
            ..Default::default()
        };
        assert!(s.validate().is_err());
        let s = SwarmSettings {
            trusted_peers: vec!["ab".repeat(32)],
            ..Default::default()
        };
        assert_eq!(s.trusted_set().len(), 1);
        let s = SwarmSettings {
            stun_servers: vec!["a.example:1".into(); MAX_SERVERS + 1],
            ..Default::default()
        };
        assert!(s.validate().is_err());
        let s = SwarmSettings {
            max_upload_kbps: 0,
            ..Default::default()
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn save_load_round_trip_and_fail_closed() {
        let p = tmpfile("rt");
        let s = SwarmSettings {
            enabled: true,
            consent_version: CONSENT_VERSION,
            seed: false,
            ..Default::default()
        };
        save(&p, &s).unwrap();
        assert_eq!(load(&p).unwrap(), s);
        // A saved `seed` keeps its value; a file that does not name it does not upload.
        std::fs::write(&p, r#"{"seed": true}"#).unwrap();
        assert!(load(&p).unwrap().seed);
        std::fs::write(&p, "{}").unwrap();
        assert!(!load(&p).unwrap().seed);
        std::fs::write(&p, r#"{"enabled": true, "surprise": 1}"#).unwrap();
        assert!(load(&p).is_err());
        std::fs::write(&p, r#"{"enabled": true}"#).unwrap();
        assert!(load(&p).is_err(), "enabled without consent is refused");
        std::fs::write(&p, vec![b' '; MAX_FILE_BYTES as usize + 1]).unwrap();
        assert!(load(&p).is_err());
        // Invalid settings are never written.
        assert!(save(
            &p,
            &SwarmSettings {
                enabled: true,
                ..Default::default()
            }
        )
        .is_err());
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn kill_switch_overrides_everything() {
        let _g = KILL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let s = SwarmSettings {
            enabled: true,
            consent_version: CONSENT_VERSION,
            ..Default::default()
        };
        let mut rx = kill::subscribe();
        kill::engage();
        assert!(kill::is_engaged());
        assert!(rx.has_changed().unwrap());
        assert!(*rx.borrow_and_update());
        assert!(!s.switches(true).enabled);
        kill::release();
        assert!(s.switches(true).enabled);
    }
}
