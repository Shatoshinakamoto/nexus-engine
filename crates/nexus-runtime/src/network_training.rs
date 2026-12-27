// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/network_training.rs
// Purpose: The training side of public network mode (roadmap NT-08, consumer
//          half). The peer swarm (`nexus-swarm`, owned by the peering thread)
//          moves opaque blobs on a topic per base model. This module decides
//          what those blobs mean for one local model:
//            1. quarantine: a blob is unpacked (`.nxz`, bomb caps) and fully
//               verified against this machine's own copy of the base before
//               anything is kept;
//            2. verdicts: a refusal that is the sender's fault becomes a
//               strike on the sending node (three strikes and the swarm
//               refuses it); local policy refusals do not;
//            3. rounds: once enough accepted updates wait, they are combined
//               robustly (`aggregate_job`), signed by this node, linked to the
//               previous round, and stored as a DISABLED adapter generation
//               (`adapter_generations`, NT-05): the user enables it;
//            4. sharing (opt-in per model): merged rounds and the model's own
//               enabled local generation are published, DP-checked first.
// Inputs:  `network-training.json` (per-user policy, off by default), blobs
//          from the swarm (UNTRUSTED), the local `.nexus` base, the node's
//          update signing key, the growth limits.
// Outputs: `<models_dir>/.nexus-network/<hash of name>/` (inbox, pending
//          list, status), stored generations, published blobs, a status view
//          for `GET /v1/nexus/network/training` and the CLI.
// Trust boundaries: everything from the network; the local policy file.
// Security controls:
//   - Off by default twice: a model must be enabled here AND the swarm's
//     `share_nxu` switch (with its consent and kill switch) must be on
//     (NIST AC-3, CM-7, SC-24). `NEXUS_NETWORK_TRAINING_LOOP=0` turns the loop off.
//   - Size cap before decoding, `.nxz` decoded with exact-size and bomb caps,
//     then the full fail-closed `.nxu` verifier: signature, validity window,
//     base digest, allow-listed targets, shapes, finite values, network norm
//     cap (5 % by default), DP claim (`require_dp`, on by default), optional
//     trusted signers (CWE-345, CWE-347, CWE-409, CWE-400, CWE-20).
//   - Bounded quarantine: at most `max_pending` waiting updates, 4 per sending
//     node, 1 per signer (newest kept), a seen-list against replays (CWE-400,
//     CWE-770, CWE-294).
//   - Robust combination (clipping, trimmed mean / median / Multi-Krum, one
//     vote per signer) bounds a minority's pull; the merged result must pass
//     the same verifier before it is stored (NIST SI-7).
//   - Sybil controls (NT-10): a signer is "new" until one of its updates has
//     counted in a round at least `established_hours` ago (and it was counted
//     more often than it was left out). A round admits only as many new
//     signers as it needs to reach `min_updates`, and once enough
//     established signers take part, new ones stay a strict minority; never
//     more than `max_new_signers` (oldest first; the rest wait). New signers
//     hold at most twice that many inbox places, and an established signer's
//     update displaces a new one from a full inbox. Reputation is per key and
//     never carries over to a new key (anti-whitewashing). Trusted signers
//     count as established.
//   - Network results are never applied by themselves: they are stored
//     disabled (reversible, the base is never written).
//   - Updates are data only (safetensors tensors); nothing is executed
//     (CWE-502). Files are named by content hash, links refused (CWE-22,
//     CWE-59). Status and logs hold fixed codes and hex ids only (CWE-117,
//     CWE-532).
// Dependencies: crate modules (`nxu`, `nxu_wire`, `aggregate_job`,
//          `adapter_generations`, `growth_limits`, `swarm_node`), the
//          `nexus-swarm` crate already in the workspace, serde, tokio.
// =============================================================================

use crate::adapter_generations::{Source, Store};
use crate::nxu::{self, BaseView, Refusal, VerifyPolicy};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Environment variable naming the policy file.
pub const ENV_POLICY_FILE: &str = "NEXUS_NETWORK_TRAINING";
/// Operator override: `0` keeps the network training loop off.
pub const ENV_LOOP: &str = "NEXUS_NETWORK_TRAINING_LOOP";
/// Store folder name inside the models folder.
pub const STORE_DIR: &str = ".nexus-network";
/// Most waiting updates from one sending node.
pub const MAX_PENDING_PER_NODE: usize = 4;
/// Size of the replay seen-list.
const MAX_SEEN: usize = 4096;
/// Largest pending / status file.
const MAX_STATE_BYTES: u64 = 1024 * 1024;
/// Most signer records kept per model (the least useful are dropped first); keeps `status.json` under
/// `MAX_STATE_BYTES` together with the seen-list (CWE-400).
const MAX_SIGNERS: usize = 2048;

fn t() -> bool {
    true
}
fn d_eps() -> u64 {
    8000
}
fn d_norm() -> u64 {
    50
}
fn d_method() -> String {
    "trimmed-mean".into()
}
fn d_trim() -> u32 {
    200
}
fn d_krum() -> usize {
    1
}
fn d_rank() -> usize {
    8
}
fn d_min() -> usize {
    3
}
fn d_pending() -> usize {
    32
}
fn d_round() -> u32 {
    60
}
fn d_mib() -> u64 {
    256
}
fn d_new() -> usize {
    3
}
fn d_hours() -> u32 {
    24
}

/// One model's entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetModel {
    /// Model name in the models folder (a `.nexus` file).
    pub model: String,
    /// Receive, check and merge updates for this model.
    pub enabled: bool,
    /// Also publish merged rounds and this model's own enabled local generation.
    #[serde(default)]
    pub publish: bool,
}

/// `network-training.json`. Every key is documented in `docs/configuration/network-training.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub models: Vec<NetModel>,
    /// Refuse updates without a DP claim at or below `max_dp_epsilon_milli`, and never publish one.
    #[serde(default = "t")]
    pub require_dp: bool,
    #[serde(default = "d_eps")]
    pub max_dp_epsilon_milli: u64,
    /// Network norm cap: `||(alpha/r)·B·A|| / ||W||` in thousandths.
    #[serde(default = "d_norm")]
    pub max_rel_norm_milli: u64,
    /// `trimmed-mean`, `median` or `multi-krum`.
    #[serde(default = "d_method")]
    pub method: String,
    #[serde(default = "d_trim")]
    pub trim_milli: u32,
    #[serde(default = "d_krum")]
    pub krum_f: usize,
    /// Rank of merged rounds.
    #[serde(default = "d_rank")]
    pub rank: usize,
    /// Fewest accepted updates for a round.
    #[serde(default = "d_min")]
    pub min_updates: usize,
    /// Most updates waiting per model.
    #[serde(default = "d_pending")]
    pub max_pending: usize,
    /// Fewest minutes between rounds.
    #[serde(default = "d_round")]
    pub round_minutes: u32,
    /// Trusted-signers mode: only these Ed25519 public keys (64 hex) are accepted.
    #[serde(default)]
    pub trusted_signers: Option<Vec<String>>,
    /// Largest accepted blob, MiB (the swarm's own cap is 256).
    #[serde(default = "d_mib")]
    pub max_update_mib: u64,
    /// Sybil control (NT-10): most new signers admitted to one round. New signers also hold at most twice this
    /// many inbox places.
    #[serde(default = "d_new")]
    pub max_new_signers: usize,
    /// Sybil control (NT-10): hours after a signer's first counted round before it counts as established.
    #[serde(default = "d_hours")]
    pub established_hours: u32,
    /// NTI-91: refuse received updates without an ML-DSA-65 signature (format v1). Off by default so peers that
    /// have not upgraded still take part; turn on once every peer signs hybrid.
    #[serde(default)]
    pub require_pq: bool,
    /// When set, only updates whose ML-DSA-65 key has one of these SHA-256 digests (64 lowercase hex, printed as
    /// `pq_key_sha256` by `update verify`) are accepted; implies `require_pq`, and an empty list accepts nobody.
    /// SECURITY: `require_pq` alone asks for a second signature, from any key; the pin says whose it must be
    /// (CWE-347, NIST IA-3). Left out of the saved file when unset, so older versions still read that file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_pq_keys: Option<Vec<String>>,
}

impl Default for NetworkPolicy {
    /// Nothing enabled; DP required; 5 % norm cap; trimmed mean of at least 3 updates at most hourly.
    fn default() -> Self {
        Self {
            models: Vec::new(),
            require_dp: true,
            max_dp_epsilon_milli: d_eps(),
            max_rel_norm_milli: d_norm(),
            method: d_method(),
            trim_milli: d_trim(),
            krum_f: d_krum(),
            rank: d_rank(),
            min_updates: d_min(),
            max_pending: d_pending(),
            round_minutes: d_round(),
            trusted_signers: None,
            max_update_mib: d_mib(),
            max_new_signers: d_new(),
            established_hours: d_hours(),
            require_pq: false,
            trusted_pq_keys: None,
        }
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl NetworkPolicy {
    /// Range-checks every key (CWE-20).
    pub fn validate(&self) -> Result<(), String> {
        if self.models.len() > 64 {
            return Err("at most 64 models".into());
        }
        let mut seen = BTreeSet::new();
        for m in &self.models {
            let clean = crate::server::validate_model_name(&m.model).map_err(|e| e.to_string())?;
            if clean != m.model || !seen.insert(m.model.as_str()) {
                return Err("each model is listed once, by its exact name".into());
            }
        }
        if !(100..=100_000).contains(&self.max_dp_epsilon_milli) {
            return Err("max_dp_epsilon_milli must be within 100..=100000".into());
        }
        if !(1..=MAX_REL_NORM_MILLI).contains(&self.max_rel_norm_milli) {
            return Err(format!(
                "max_rel_norm_milli must be within 1..={MAX_REL_NORM_MILLI}"
            ));
        }
        if !(3..=256).contains(&self.min_updates) {
            return Err("min_updates must be within 3..=256".into());
        }
        if !(self.min_updates..=256).contains(&self.max_pending) {
            return Err("max_pending must be within min_updates..=256".into());
        }
        if !(1..=10_080).contains(&self.round_minutes) {
            return Err("round_minutes must be within 1..=10080".into());
        }
        if !(1..=256).contains(&self.max_update_mib) {
            return Err("max_update_mib must be within 1..=256".into());
        }
        // At least `min_updates`, or a network with no established signers yet could never hold its first round.
        if !(self.min_updates..=256).contains(&self.max_new_signers) {
            return Err("max_new_signers must be within min_updates..=256".into());
        }
        if self.established_hours > 8760 {
            return Err("established_hours must be within 0..=8760".into());
        }
        if let Some(ts) = &self.trusted_signers {
            if ts.len() > 1024 || ts.iter().any(|k| !is_hex(k, 64)) {
                return Err(
                    "trusted_signers must be at most 1024 lowercase 64-hex public keys".into(),
                );
            }
        }
        // SECURITY: a mistyped pin is an error and not a silent "trust nobody" or "trust anybody" (CWE-20).
        if let Some(pins) = &self.trusted_pq_keys {
            if pins.len() > 1024 || pins.iter().any(|k| !is_hex(k, 64)) {
                return Err(
                    "trusted_pq_keys must be at most 1024 lowercase 64-hex SHA-256 digests".into(),
                );
            }
        }
        self.aggregate_settings().validate()?;
        Ok(())
    }

    /// The combination settings of a round.
    pub fn aggregate_settings(&self) -> crate::aggregate_job::AggregateSettings {
        crate::aggregate_job::AggregateSettings {
            method: self.method.clone(),
            trim: self.trim_milli as f64 / 1000.0,
            krum_f: self.krum_f,
            rank: self.rank,
            min_updates: self.min_updates,
            max_rel_norm: Some(self.max_rel_norm_milli as f64 / 1000.0),
            max_update_bytes: self.max_update_mib * 1024 * 1024,
        }
    }

    /// The verify policy for received updates at `now`.
    pub fn verify_policy(&self, now: i64) -> VerifyPolicy {
        let mut p = VerifyPolicy::at(now);
        p.max_update_bytes = self.max_update_mib * 1024 * 1024;
        p.max_rel_norm = self.max_rel_norm_milli as f64 / 1000.0;
        if self.require_dp {
            p.max_dp_epsilon = Some(self.max_dp_epsilon_milli as f64 / 1000.0);
        }
        p.trusted_peers = self
            .trusted_signers
            .as_ref()
            .map(|v| v.iter().cloned().collect());
        // SECURITY: the setting adds to `NEXUS_REQUIRE_PQ` and never switches it off (CWE-757).
        p.require_pq |= self.require_pq;
        p.trusted_pq_keys = self
            .trusted_pq_keys
            .as_ref()
            .map(|v| v.iter().cloned().collect());
        p
    }

    /// Whether `signer` counts as established at `now` (Sybil control, NT-10): a trusted signer, or one whose updates
    /// counted in a round at least `established_hours` ago and were counted more often than left out.
    pub fn is_established(&self, signer: &str, rec: Option<&SignerRecord>, now: i64) -> bool {
        if self
            .trusted_signers
            .as_ref()
            .is_some_and(|t| t.iter().any(|k| k == signer))
        {
            return true;
        }
        rec.is_some_and(|r| {
            r.counted_rounds >= 1
                && r.counted_rounds > r.excluded_rounds
                && now.saturating_sub(r.first_counted_at) >= self.established_hours as i64 * 3600
        })
    }

    /// How many new signers a round may admit next to `established` established ones (Sybil control, NT-10):
    /// - with at least `min_updates` established signers, new ones stay a strict minority (at most `established - 1`);
    /// - with fewer, only as many as the round needs to reach `min_updates` (so a new network can start);
    /// - never more than `max_new_signers`.
    pub fn new_signers_allowed(&self, established: usize) -> usize {
        let room = if established >= self.min_updates {
            established - 1
        } else {
            self.min_updates - established
        };
        room.min(self.max_new_signers)
    }

    /// Inbox places new signers may hold together.
    pub fn new_pending_cap(&self) -> usize {
        (2 * self.max_new_signers).min(self.max_pending)
    }

    /// The entry of `model`, when enabled.
    pub fn enabled(&self, model: &str) -> Option<&NetModel> {
        self.models.iter().find(|m| m.model == model && m.enabled)
    }
}

/// Default policy path: `NEXUS_NETWORK_TRAINING`, else `network-training.json` next to the growth limits file.
pub fn default_policy_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_POLICY_FILE) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    Some(
        crate::growth_limits::default_policy_path()?
            .parent()?
            .join("network-training.json"),
    )
}

/// Reads the policy; a missing file is the default (nothing enabled).
pub fn load_policy(path: &Path) -> Result<NetworkPolicy, String> {
    let Some(text) = crate::passive_train::read_small(path, "network training")? else {
        return Ok(NetworkPolicy::default());
    };
    let p: NetworkPolicy = serde_json::from_str(&text)
        .map_err(|_| "the network training file is not valid".to_string())?;
    p.validate()?;
    Ok(p)
}

/// Validates and writes the policy atomically.
pub fn save_policy(path: &Path, p: &NetworkPolicy) -> Result<(), String> {
    p.validate()?;
    let body = serde_json::to_string_pretty(p).map_err(|_| "internal: encode".to_string())?;
    crate::passive_train::write_atomic(path, &(body + "\n"), "network training")
}

/// Turns `model` on or off (adds it when missing).
pub fn set_model(p: &mut NetworkPolicy, model: &str, enabled: bool, publish: bool) {
    match p.models.iter_mut().find(|m| m.model == model) {
        Some(m) => {
            m.enabled = enabled;
            m.publish = publish;
        }
        None => p.models.push(NetModel {
            model: model.to_string(),
            enabled,
            publish,
        }),
    }
}

// -----------------------------------------------------------------------------
// Verdicts
// -----------------------------------------------------------------------------

/// Largest value of `max_rel_norm_milli`: 50 %.
pub const MAX_REL_NORM_MILLI: u64 = 500;

/// What happened to one received blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// Verified and waiting for the next round.
    Accepted { update_id: String, signer: String },
    /// Already seen, pending, or stored.
    Duplicate { update_id: String },
    /// Refused with a stable code; `strike` when the sender is at fault.
    Refused { code: String, strike: bool },
}

/// Whether a verifier refusal is the sender's fault (a strike) or a local policy / clock matter (no strike).
///
/// `NormTooLarge` counts as a fault here; [`Inbox::offer`] decides it more exactly: only above the largest cap that any
/// computer can set.
///
/// Security: only provable misbehaviour costs a peer (forged, altered, wrong base, out-of-bounds values); honest
/// peers with different settings, clocks or keys are refused without penalty (SWM-SR-6).
pub fn strikes(r: Refusal) -> bool {
    !matches!(
        r,
        Refusal::Expired
            | Refusal::NotYetValid
            | Refusal::DpRequired
            | Refusal::PeerNotTrusted
            | Refusal::PeerBanned
            // This computer's own switch (NEXUS_REQUIRE_PQ): a file with the older single signature is valid.
            | Refusal::PqRequired
            // A newer format from an honest peer, or a problem with our own base file.
            | Refusal::UnsupportedVersion
            | Refusal::BaseUnreadable
    )
}

// -----------------------------------------------------------------------------
// Inbox
// -----------------------------------------------------------------------------

/// One waiting update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub update_id: String,
    /// Signer's public key (64 hex).
    pub signer: String,
    /// Sending node key (64 hex).
    pub from_node: String,
    pub issued_at: i64,
    pub received_at: i64,
}

/// What this node has seen of one signer's updates in its own rounds (Sybil control, NT-10). Kept per model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerRecord {
    /// When an update of this signer first counted in a round (unix seconds; 0 = never).
    pub first_counted_at: i64,
    /// Rounds where its update counted.
    pub counted_rounds: u64,
    /// Rounds where its update was combined but left out (for example by Multi-Krum).
    pub excluded_rounds: u64,
    pub last_round_at: i64,
}

/// Per-model counters and history, shown by the status route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxStatus {
    pub accepted: u64,
    pub duplicates: u64,
    /// Refusals by stable code.
    pub refused: BTreeMap<String, u64>,
    pub strikes_reported: u64,
    pub rounds: u64,
    pub last_round_at: Option<i64>,
    /// Update id of the last merged round (the parent of the next).
    pub last_round_id: Option<String>,
    /// Last round failure code, if the last attempt failed.
    pub last_round_error: Option<String>,
    /// Update ids this node published (newest last, at most 256).
    pub published: Vec<String>,
    /// Replay guard: update ids already seen (newest last, at most 4096).
    pub seen: Vec<String>,
    pub pending: Vec<Pending>,
    /// Signer records by public key (64 hex), at most `MAX_SIGNERS` (NT-10).
    #[serde(default)]
    pub signers: BTreeMap<String, SignerRecord>,
    /// Times a new signer's waiting update was held back from a round by `max_new_signers` (NT-10).
    #[serde(default)]
    pub deferred_new: u64,
}

/// A finished round.
#[derive(Debug, Clone)]
pub struct RoundOutcome {
    pub generation: crate::adapter_generations::Generation,
    /// The signed merged `.nxu`.
    pub bytes: Vec<u8>,
    pub report: serde_json::Value,
}

/// The quarantine inbox of one model.
#[derive(Debug, Clone)]
pub struct Inbox {
    dir: PathBuf,
    model: String,
}

fn hex32(b: &[u8; 32]) -> String {
    hex::encode(b)
}

fn no_link(p: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => {
            Err("the network training folder contains a link; refusing".into())
        }
        _ => Ok(()),
    }
}

impl Inbox {
    /// The inbox of `model` under `models_dir` (the folder is a hash of the validated name, CWE-22).
    pub fn open(models_dir: &Path, model: &str) -> Result<Self, String> {
        let clean = crate::server::validate_model_name(model).map_err(|e| e.to_string())?;
        if clean != model {
            return Err(format!(
                "give the model name as `list` shows it: '{clean}' (no spaces around it, no .nexus/.nxm/.dbrt ending)"
            ));
        }
        let root = models_dir.join(STORE_DIR);
        no_link(&root)?;
        let dir = root.join(&nxu::sha256_hex(model.as_bytes())[..32]);
        no_link(&dir)?;
        Ok(Self {
            dir,
            model: model.to_string(),
        })
    }

    fn inbox_dir(&self) -> PathBuf {
        self.dir.join("inbox")
    }

    fn file_of(&self, update_id: &str) -> PathBuf {
        self.inbox_dir().join(format!("{}.nxu", &update_id[..16]))
    }

    /// Reads the status (empty when new). A broken file is refused, never guessed (fail closed).
    pub fn status(&self) -> Result<InboxStatus, String> {
        let p = self.dir.join("status.json");
        no_link(&p)?;
        // The status holds the 4096-entry seen-list and the signer records, so it has its own cap (1 MiB) instead of
        // the 256 KiB cap of small settings files (a full seen-list alone is about 275 KB).
        let Some(text) = read_state(&p)? else {
            return Ok(InboxStatus::default());
        };
        let s: InboxStatus = serde_json::from_str(&text)
            .map_err(|_| "the network inbox status is not valid".to_string())?;
        for p in &s.pending {
            if !is_hex(&p.update_id, 64) || !is_hex(&p.signer, 64) || !is_hex(&p.from_node, 64) {
                return Err("the network inbox status is not valid".into());
            }
        }
        if s.signers.len() > MAX_SIGNERS || s.signers.keys().any(|k| !is_hex(k, 64)) {
            return Err("the network inbox status is not valid".into());
        }
        Ok(s)
    }

    /// The status for people (route and CLI): the replay list and the per-signer records are replaced by counts, so
    /// the view stays small and does not list every key this node has met (CWE-200).
    pub fn status_view(
        &self,
        policy: &NetworkPolicy,
        now: i64,
    ) -> Result<serde_json::Value, String> {
        let mut s = self.status()?;
        let established = s
            .signers
            .iter()
            .filter(|(k, r)| policy.is_established(k, Some(r), now))
            .count();
        let known = s.signers.len();
        let waiting_new = s
            .pending
            .iter()
            .filter(|p| !policy.is_established(&p.signer, s.signers.get(&p.signer), now))
            .count();
        s.seen.clear();
        s.signers.clear();
        let mut v = serde_json::to_value(&s).map_err(|_| "internal: encode".to_string())?;
        v["signers_known"] = known.into();
        v["signers_established"] = established.into();
        v["waiting_new_signers"] = waiting_new.into();
        Ok(v)
    }

    fn save(&self, s: &InboxStatus) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|_| "the network training folder could not be created".to_string())?;
        no_link(&self.dir)?;
        let body = serde_json::to_string(s).map_err(|_| "internal: encode".to_string())?;
        crate::passive_train::write_atomic(
            &self.dir.join("status.json"),
            &body,
            "network inbox status",
        )
    }

    /// Quarantine step for one received blob: unpack, verify against `base`, bound, keep.
    ///
    /// `previous` returns the bytes of an update this node already holds (for `.nxz` round deltas).
    ///
    /// Security: see the module header. Nothing is written for a refused blob.
    #[allow(clippy::too_many_arguments)]
    pub fn offer<B: BaseView>(
        &self,
        policy: &NetworkPolicy,
        base: &B,
        arch: &str,
        blob: &[u8],
        from_node: [u8; 32],
        previous: impl Fn(&str) -> Option<Vec<u8>>,
        now: i64,
    ) -> Result<Verdict, String> {
        let mut st = self.status()?;
        // Files of waiting updates that this one displaces. They are deleted only after the new state is saved, so a
        // full drive or an interrupted write never loses an update that was already accepted.
        let mut displaced: Vec<String> = Vec::new();
        let verdict = self.judge(
            &mut st,
            &mut displaced,
            policy,
            base,
            arch,
            blob,
            from_node,
            previous,
            now,
        )?;
        match &verdict {
            Verdict::Accepted { .. } => st.accepted += 1,
            Verdict::Duplicate { .. } => st.duplicates += 1,
            Verdict::Refused { code, strike } => {
                *st.refused.entry(code.clone()).or_default() += 1;
                if *strike {
                    st.strikes_reported += 1;
                }
            }
        }
        self.finish_offer(&st, &verdict, &displaced)?;
        Ok(verdict)
    }

    /// The last step of [`Self::offer`]: saves the new state, then deletes the files of the `displaced` updates. When
    /// the state cannot be saved, the file of the new update is deleted instead.
    fn finish_offer(
        &self,
        st: &InboxStatus,
        verdict: &Verdict,
        displaced: &[String],
    ) -> Result<(), String> {
        if let Err(e) = self.save(st) {
            // The saved state still lists the older updates and knows nothing of the new file.
            if let Verdict::Accepted { update_id, .. } = verdict {
                let _ = std::fs::remove_file(self.file_of(update_id));
            }
            return Err(e);
        }
        for id in displaced {
            let _ = std::fs::remove_file(self.file_of(id));
        }
        Ok(())
    }

    /// The checks of [`Self::offer`]. Changes `st` only in memory and writes only the file of an accepted update; the
    /// ids of waiting updates that it replaces go to `displaced`, whose files the caller deletes after saving `st`.
    #[allow(clippy::too_many_arguments)]
    fn judge<B: BaseView>(
        &self,
        st: &mut InboxStatus,
        displaced: &mut Vec<String>,
        policy: &NetworkPolicy,
        base: &B,
        arch: &str,
        blob: &[u8],
        from_node: [u8; 32],
        previous: impl Fn(&str) -> Option<Vec<u8>>,
        now: i64,
    ) -> Result<Verdict, String> {
        let refuse = |code: &str, strike: bool| {
            Ok(Verdict::Refused {
                code: code.into(),
                strike,
            })
        };
        let max = policy.max_update_mib * 1024 * 1024;
        // SECURITY: size cap before any decoding (CWE-400).
        if blob.len() as u64 > max {
            return refuse("too_large", true);
        }
        // SECURITY: a `.nxz` is decoded with exact-size and bomb caps (CWE-409); anything else must be a `.nxu`.
        let unpacked;
        let bytes: &[u8] = if blob.starts_with(crate::nxu_wire::MAGIC) {
            match crate::nxu_wire::unpack(blob, max, &previous) {
                Ok(b) => {
                    unpacked = b;
                    &unpacked
                }
                // A round delta against an update we do not hold is not the sender's fault.
                Err(crate::nxu_wire::WireRefusal::MissingPrevious) => {
                    return refuse("wire_missing_previous", false)
                }
                Err(r) => return refuse(r.code(), true),
            }
        } else {
            blob
        };
        let update_id = nxu::sha256_hex(bytes);
        // SECURITY: replay guard (CWE-294): seen, pending or already stored updates are not processed again.
        if st.seen.contains(&update_id) || st.pending.iter().any(|p| p.update_id == update_id) {
            return Ok(Verdict::Duplicate { update_id });
        }
        remember(&mut st.seen, &update_id, MAX_SEEN);
        // SECURITY: the full fail-closed verifier against this node's own base (CWE-345, CWE-347, CWE-20).
        let v = match nxu::verify(bytes, base, &policy.verify_policy(now)) {
            Ok(v) => v,
            // The norm cap is a setting of this computer (`max_rel_norm_milli`). An update that another computer could
            // accept with the largest cap that can be set is refused like one that breaks any other local rule.
            Err(Refusal::NormTooLarge) => {
                let mut widest = policy.verify_policy(now);
                widest.max_rel_norm = MAX_REL_NORM_MILLI as f64 / 1000.0;
                let beyond_any = matches!(
                    nxu::verify(bytes, base, &widest),
                    Err(Refusal::NormTooLarge)
                );
                return refuse(Refusal::NormTooLarge.code(), beyond_any);
            }
            Err(r) => return refuse(r.code(), strikes(r)),
        };
        if v.manifest.base.arch != arch {
            return refuse("wrong_arch", true);
        }
        // Bounds (CWE-400, CWE-770): one per signer (newest kept), a few per sending node, a total cap.
        let node = hex32(&from_node);
        // The waiting updates as they would be with this one; `st` takes them over only when the new file is written.
        let mut waiting = st.pending.clone();
        let mut replaced: Vec<String> = Vec::new();
        if let Some(i) = waiting.iter().position(|p| p.signer == v.manifest.peer) {
            if waiting[i].issued_at >= v.manifest.issued_at {
                return refuse("older_than_pending", false);
            }
            replaced.push(waiting.remove(i).update_id);
        }
        // SECURITY (Sybil, NT-10): new signers share a small number of inbox places, so a flood of fresh keys
        // cannot crowd out peers this node already knows (CWE-770). No strike: a new key is not misbehaviour.
        let established =
            policy.is_established(&v.manifest.peer, st.signers.get(&v.manifest.peer), now);
        if !established {
            let new_waiting = waiting
                .iter()
                .filter(|p| !policy.is_established(&p.signer, st.signers.get(&p.signer), now))
                .count();
            if new_waiting >= policy.new_pending_cap() {
                return refuse("new_signer_limit", false);
            }
        }
        if waiting.iter().filter(|p| p.from_node == node).count() >= MAX_PENDING_PER_NODE {
            return refuse("sender_limit", false);
        }
        if waiting.len() >= policy.max_pending {
            // An established signer displaces the newest waiting update of a new signer, if there is one.
            let newest_new = waiting
                .iter()
                .enumerate()
                .filter(|(_, p)| !policy.is_established(&p.signer, st.signers.get(&p.signer), now))
                .max_by_key(|(_, p)| p.received_at)
                .map(|(i, _)| i);
            match (established, newest_new) {
                (true, Some(i)) => replaced.push(waiting.remove(i).update_id),
                _ => return refuse("inbox_full", false),
            }
        }
        let dir = self.inbox_dir();
        std::fs::create_dir_all(&dir)
            .map_err(|_| "the network inbox could not be created".to_string())?;
        no_link(&dir)?;
        let f = self.file_of(&update_id);
        no_link(&f)?;
        let _ = std::fs::remove_file(&f);
        // SECURITY: written before anything is given up for it: a refusal here (free-space floor, full drive) leaves the
        // waiting updates and the saved state as they were (CWE-460).
        nxu::write_update_file(&f, bytes)?;
        st.pending = waiting;
        displaced.append(&mut replaced);
        st.pending.push(Pending {
            update_id: update_id.clone(),
            signer: v.manifest.peer.clone(),
            from_node: node,
            issued_at: v.manifest.issued_at,
            received_at: now,
        });
        Ok(Verdict::Accepted {
            update_id,
            signer: v.manifest.peer,
        })
    }

    /// Runs a round when enough updates wait and the round interval has passed: combine robustly, sign, link to the
    /// previous round, store as a disabled generation of the model, clear the inbox.
    ///
    /// Returns `Ok(None)` when it is not time yet.
    ///
    /// # Errors
    /// A combination, verification or storage failure (also recorded as `last_round_error`; the interval still
    /// applies so a failing round is not retried in a tight loop).
    #[allow(clippy::too_many_arguments)]
    pub fn round<B: BaseView>(
        &self,
        policy: &NetworkPolicy,
        base: &B,
        arch: &str,
        store: &Store,
        signing: &crate::media_signing::SigningKey,
        limits: &crate::growth_limits::GrowthLimits,
        now: i64,
    ) -> Result<Option<RoundOutcome>, String> {
        let mut st = self.status()?;
        if st.pending.len() < policy.min_updates {
            return Ok(None);
        }
        if let Some(last) = st.last_round_at {
            if now.saturating_sub(last) < policy.round_minutes as i64 * 60 {
                return Ok(None);
            }
        }
        // SECURITY (Sybil, NT-10): every established signer's update, plus the new signers `new_signers_allowed`
        // permits (the longest waiting first; a strict minority once enough established signers take part); the
        // other new ones wait for a later round.
        let (mut chosen, mut new): (Vec<Pending>, Vec<Pending>) = st
            .pending
            .iter()
            .cloned()
            .partition(|p| policy.is_established(&p.signer, st.signers.get(&p.signer), now));
        new.sort_by_key(|p| (p.received_at, p.update_id.clone()));
        let allowed = policy.new_signers_allowed(chosen.len());
        let held_back = new.len().saturating_sub(allowed);
        chosen.extend(new.into_iter().take(allowed));
        if chosen.len() < policy.min_updates {
            return Ok(None);
        }
        st.last_round_at = Some(now);
        let files: Vec<PathBuf> = chosen.iter().map(|p| self.file_of(&p.update_id)).collect();
        let labels: Vec<String> = chosen
            .iter()
            .map(|p| p.update_id[..16].to_string())
            .collect();
        let res = crate::aggregate_job::combine_updates_linked(
            base,
            arch,
            &files,
            &labels,
            None,
            &policy.aggregate_settings(),
            signing,
            st.last_round_id.clone(),
        )
        .and_then(|c| {
            let g = store.add(
                &self.model,
                base,
                &c.bytes,
                Source::Network,
                false,
                limits,
                now,
            )?;
            Ok(RoundOutcome {
                generation: g,
                bytes: c.bytes,
                report: c.report,
            })
        });
        match res {
            Ok(out) => {
                let used: BTreeSet<&str> = chosen.iter().map(|p| p.update_id.as_str()).collect();
                st.pending.retain(|p| {
                    let keep = !used.contains(p.update_id.as_str());
                    if !keep {
                        let _ = std::fs::remove_file(self.file_of(&p.update_id));
                    }
                    keep
                });
                st.deferred_new += held_back as u64;
                record_contributions(&mut st.signers, &out.report, now);
                st.rounds += 1;
                st.last_round_id = Some(out.generation.update_id.clone());
                st.last_round_error = None;
                self.save(&st)?;
                Ok(Some(out))
            }
            Err(e) => {
                // Updates that no longer verify (expired while waiting) leave the inbox.
                let pol = policy.verify_policy(now);
                let still: Vec<Pending> = st
                    .pending
                    .iter()
                    .filter(|p| {
                        let ok = nxu::read_update_file(
                            &self.file_of(&p.update_id),
                            pol.max_update_bytes,
                        )
                        .map(|b| nxu::verify(&b, base, &pol).is_ok())
                        .unwrap_or(false);
                        if !ok {
                            let _ = std::fs::remove_file(self.file_of(&p.update_id));
                        }
                        ok
                    })
                    .cloned()
                    .collect();
                st.pending = still;
                st.last_round_error = Some(round_error_code(&e).into());
                self.save(&st)?;
                Err(e)
            }
        }
    }

    /// Records that `update_id` was published.
    pub fn mark_published(&self, update_id: &str) -> Result<(), String> {
        let mut st = self.status()?;
        if !st.published.iter().any(|p| p == update_id) {
            remember(&mut st.published, update_id, 256);
            self.save(&st)?;
        }
        Ok(())
    }
}

/// Reads `status.json` (regular file, at most `MAX_STATE_BYTES`, CWE-59 / CWE-400).
fn read_state(path: &Path) -> Result<Option<String>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("the network inbox status could not be read".into()),
    };
    if !meta.file_type().is_file() {
        return Err("the network inbox status must be a regular file".into());
    }
    if meta.len() > MAX_STATE_BYTES {
        return Err("the network inbox status is too large".into());
    }
    std::fs::read_to_string(path)
        .map(Some)
        .map_err(|_| "the network inbox status could not be read".into())
}

/// Updates the signer records from a round's report (`contributions[].peer` / `.counted`). Only signers whose update
/// counted earn standing; one left out (for example by Multi-Krum) is recorded as excluded (NT-10). When the map
/// grows past `MAX_SIGNERS`, the records with the fewest counted rounds and the oldest last round go first.
fn record_contributions(
    signers: &mut BTreeMap<String, SignerRecord>,
    report: &serde_json::Value,
    now: i64,
) {
    for c in report["contributions"].as_array().into_iter().flatten() {
        let Some(peer) = c["peer"].as_str().filter(|p| is_hex(p, 64)) else {
            continue;
        };
        let r = signers.entry(peer.to_string()).or_default();
        if c["counted"].as_bool() == Some(true) {
            if r.counted_rounds == 0 {
                r.first_counted_at = now;
            }
            r.counted_rounds += 1;
        } else {
            r.excluded_rounds += 1;
        }
        r.last_round_at = now;
    }
    while signers.len() > MAX_SIGNERS {
        let Some(k) = signers
            .iter()
            .min_by_key(|(k, r)| (r.counted_rounds, r.last_round_at, (*k).clone()))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        signers.remove(&k);
    }
}

fn remember(list: &mut Vec<String>, id: &str, cap: usize) {
    list.push(id.to_string());
    if list.len() > cap {
        let n = list.len() - cap;
        list.drain(..n);
    }
}

/// A fixed code for a round failure (never the free text, CWE-209).
fn round_error_code(e: &str) -> &'static str {
    if e.contains("growth refused") {
        "growth_limit"
    } else if e.contains("at most") && e.contains("generations") {
        "generation_limit"
    } else if e.contains("min_updates") || e.contains("no target") || e.contains("too few") {
        "too_few_updates"
    } else {
        "round_failed"
    }
}

/// Whether this node may publish `bytes` under `policy`: it must verify against the base with the network norm
/// cap and, with `require_dp`, carry a DP claim within the limit (the design's "refuse to share non-DP adapters").
pub fn may_publish<B: BaseView>(
    policy: &NetworkPolicy,
    base: &B,
    bytes: &[u8],
    now: i64,
) -> Result<(), String> {
    nxu::verify(bytes, base, &policy.verify_policy(now))
        .map(|_| ())
        .map_err(|r| format!("not shared: {}", r.code()))
}

/// Whether the enabled generation `g` is this node's own to offer to others: not a merged round (the loop sends those
/// itself) and not a shared adapter the person took from the community hub.
///
/// # Security
/// A community item in use is signed again here for the exact model file (hub plan row CSH-48), so by its signature it
/// looks like this node's own training. Its mark keeps it from being sent out as that (CWE-345), and keeps someone
/// else's work from being passed on without its licence and its publisher's name.
fn is_own_training(g: &crate::adapter_generations::Generation) -> bool {
    g.source != Source::Network && g.hub.is_none()
}

/// Packs a `.nxu` for the wire (byte-shuffle stride 4: merged rounds are F32).
pub fn pack_for_wire(nxu_bytes: &[u8]) -> Result<Vec<u8>, String> {
    crate::nxu_wire::pack(
        nxu_bytes,
        crate::nxu_wire::Codec::Shuffle { stride: 4 },
        None,
    )
}

// -----------------------------------------------------------------------------
// The serve loop
// -----------------------------------------------------------------------------

/// Seconds between ticks (`NEXUS_NETWORK_TRAINING_TICK_SECONDS`, 5..=3600, default 30).
pub fn tick_seconds() -> u64 {
    std::env::var("NEXUS_NETWORK_TRAINING_TICK_SECONDS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| (5..=3600).contains(v))
        .unwrap_or(30)
}

/// Live, in-memory view for the status route (fixed codes only).
#[derive(Debug, Clone, Default, Serialize)]
pub struct LiveModel {
    pub subscribed: bool,
    pub base_sha256: Option<String>,
    pub last_error: Option<String>,
}

fn live() -> &'static std::sync::Mutex<BTreeMap<String, LiveModel>> {
    static L: std::sync::OnceLock<std::sync::Mutex<BTreeMap<String, LiveModel>>> =
        std::sync::OnceLock::new();
    L.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

/// The live view of every model the loop handles.
pub fn live_status() -> BTreeMap<String, LiveModel> {
    live().lock().map(|m| m.clone()).unwrap_or_default()
}

fn set_live(model: &str, f: impl FnOnce(&mut LiveModel)) {
    if let Ok(mut m) = live().lock() {
        f(m.entry(model.to_string()).or_default());
    }
}

/// The base hash of a model file, cached by path, size and modification time (hashing a large model is slow).
struct HashCache(BTreeMap<String, (PathBuf, u64, u128, String)>);

impl HashCache {
    fn get(&mut self, model: &str, path: &Path) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        let mtime = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos();
        if let Some((p, len, mt, sha)) = self.0.get(model) {
            if p == path && *len == meta.len() && *mt == mtime {
                return Some(sha.clone());
            }
        }
        let sha = crate::lora_overlay::file_sha256(path).ok()?;
        self.0.insert(
            model.to_string(),
            (path.to_path_buf(), meta.len(), mtime, sha.clone()),
        );
        Some(sha)
    }
}

/// The background loop inside `serve`: subscribes enabled models to their swarm topic, judges what arrives,
/// strikes misbehaving senders, runs rounds and publishes when allowed. Does nothing while the policy enables no
/// model, the swarm is off, or `NEXUS_NETWORK_TRAINING_LOOP=0`.
pub async fn run_loop(state: std::sync::Arc<crate::server::RuntimeAppState>) {
    if std::env::var(ENV_LOOP)
        .map(|v| v.trim() == "0")
        .unwrap_or(false)
    {
        return;
    }
    let mut subs: Subs = BTreeMap::new();
    let mut hashes = HashCache(BTreeMap::new());
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(tick_seconds())).await;
        let Some(path) = default_policy_path() else {
            continue;
        };
        let policy = match load_policy(&path) {
            Ok(p) => p,
            Err(_) => continue,
        };
        tick(&state, &policy, &mut subs, &mut hashes).await;
    }
}

/// What a model's swarm topic delivers.
struct Queue {
    /// SHA-256 of the base file this subscription belongs to.
    base: [u8; 32],
    rx: tokio::sync::mpsc::Receiver<nexus_swarm::topic::ReceivedBlob>,
    /// An update that was taken from `rx` and could not be kept yet; it is the first one of the next pass.
    held: Option<std::sync::Arc<nexus_swarm::topic::ReceivedBlob>>,
}

type Subs = BTreeMap<String, Queue>;

/// Updates judged per pass.
const MAX_PER_PASS: usize = 16;

/// Hands the received updates to `judge`, one at a time and at most [`MAX_PER_PASS`] (CWE-770).
///
/// `room` says whether the drive has space for one more update; it is asked only when there is one, so an empty queue
/// never counts as a full drive. An update that finds no room, or that `judge` could not keep (`Err`), stays in
/// `q.held` for the next pass: it was already taken from the peer and would not arrive a second time (CWE-460).
///
/// Returns the code of the reason why the pass stopped early, for the status page.
async fn take_received<F, Fut>(
    q: &mut Queue,
    room: impl Fn() -> bool,
    mut judge: F,
) -> Result<(), &'static str>
where
    F: FnMut(std::sync::Arc<nexus_swarm::topic::ReceivedBlob>) -> Fut,
    Fut: std::future::Future<Output = Result<(), &'static str>>,
{
    for _ in 0..MAX_PER_PASS {
        let next = q
            .held
            .take()
            .or_else(|| q.rx.try_recv().ok().map(std::sync::Arc::new));
        let Some(b) = next else { break };
        if !room() {
            q.held = Some(b);
            return Err("drive_full");
        }
        if let Err(code) = judge(std::sync::Arc::clone(&b)).await {
            // SECURITY: a file that makes the check itself fail is given up, or it would block the queue for good
            // (CWE-400). Every other reason lies on this computer and can pass.
            if code != "verify_failed" {
                q.held = Some(b);
            }
            return Err(code);
        }
    }
    Ok(())
}

/// One pass of the loop (separate so tests can drive it).
async fn tick(
    state: &std::sync::Arc<crate::server::RuntimeAppState>,
    policy: &NetworkPolicy,
    subs: &mut Subs,
    hashes: &mut HashCache,
) {
    // Models no longer enabled stop receiving.
    subs.retain(|m, _| policy.enabled(m).is_some());
    for entry in policy.models.iter().filter(|m| m.enabled) {
        let model = entry.model.clone();
        if let Err(code) = model_tick(state, policy, entry, subs, hashes).await {
            set_live(&model, |l| l.last_error = Some(code.to_string()));
        }
    }
}

async fn model_tick(
    state: &std::sync::Arc<crate::server::RuntimeAppState>,
    policy: &NetworkPolicy,
    entry: &NetModel,
    subs: &mut Subs,
    hashes: &mut HashCache,
) -> Result<(), &'static str> {
    let model = entry.model.as_str();
    // Nothing to do (and no model to load) while the swarm is off.
    if crate::swarm_node::manager_status().is_none() {
        set_live(model, |l| l.subscribed = false);
        return Err("swarm_not_running");
    }
    let path = crate::server::resolve_model_path(&state.models_dir, model)
        .map_err(|_| "model_not_found")?;
    if path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("nexus"))
        != Some(true)
    {
        return Err("not_a_nexus_model");
    }
    let engine = state
        .get_or_load_engine(model)
        .await
        .map_err(|_| "model_not_loaded")?;
    let (m2, p2) = (model.to_string(), path.clone());
    let sha_hex = {
        // Hashing can take seconds: off the async threads.
        let mut cache = std::mem::replace(hashes, HashCache(BTreeMap::new()));
        let (cache, sha) = tokio::task::spawn_blocking(move || {
            let sha = cache.get(&m2, &p2);
            (cache, sha)
        })
        .await
        .map_err(|_| "hash_failed")?;
        *hashes = cache;
        sha.ok_or("base_unreadable")?
    };
    let sha: [u8; 32] = hex::decode(&sha_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("base_unreadable")?;
    set_live(model, |l| l.base_sha256 = Some(sha_hex.clone()));
    // (Re)subscribe when new, when the base changed, or when the swarm restarted (closed channel).
    let need = match subs.get(model) {
        Some(q) => q.base != sha || q.rx.is_closed(),
        None => true,
    };
    if need {
        subs.remove(model);
        match crate::swarm_node::with_manager(|m| m.subscribe_blobs(sha)) {
            Some(Ok(rx)) => {
                let held = None;
                subs.insert(
                    model.to_string(),
                    Queue {
                        base: sha,
                        rx,
                        held,
                    },
                );
            }
            Some(Err(_)) => {
                set_live(model, |l| l.subscribed = false);
                return Err("swarm_share_nxu_off");
            }
            None => {
                set_live(model, |l| l.subscribed = false);
                return Err("swarm_not_running");
            }
        }
    }
    set_live(model, |l| {
        l.subscribed = true;
        l.last_error = None;
    });
    let inbox = Inbox::open(&state.models_dir, model).map_err(|_| "inbox_unavailable")?;
    let store = Store::for_models_dir(&state.models_dir);
    // SECURITY: files that other computers sent are written under the drive safeguards of the Safeguards page (free
    // space floor, slow-down pause), like the files of every other job (CWE-400). A config the guard refuses skips
    // this pass (fail closed).
    let write_cfg = state.safeguards.read().await.drive_write_config();
    let guard = std::sync::Arc::new(
        nexus_ollama::write_guard::WriteGuard::new(write_cfg)
            .map_err(|_| "drive_safeguard_settings_refused")?,
    );
    let judge = |b: std::sync::Arc<nexus_swarm::topic::ReceivedBlob>| {
        let guard = std::sync::Arc::clone(&guard);
        let (eng, pol, inb, st2, sh, from) = (
            std::sync::Arc::clone(&engine),
            policy.clone(),
            inbox.clone(),
            store.clone(),
            sha_hex.clone(),
            b.from_node,
        );
        let m3 = model.to_string();
        async move {
            let verdict = tokio::task::spawn_blocking(move || {
                let _scope = nexus_ollama::write_guard::enter_scope(guard);
                let base = crate::lora_overlay::NexusBase::new(eng.file(), sh.clone());
                let arch = base.arch_id().to_string();
                // Round deltas may refer to an update this node stores as a generation (hash-pinned read).
                let prev = |id: &str| -> Option<Vec<u8>> { st2.generation_bytes(&m3, id).ok() };
                inb.offer(&pol, &base, &arch, &b.bytes, from, prev, nxu::unix_now())
            })
            .await
            .map_err(|_| "verify_failed")?
            .map_err(|e| {
                if nexus_ollama::write_guard::is_disk_floor(&e) {
                    "drive_full"
                } else {
                    "inbox_unavailable"
                }
            })?;
            if let Verdict::Refused { strike: true, code } = &verdict {
                crate::swarm_node::with_manager(|m| m.report_bad_blob(from));
                crate::security_events::record(
                    crate::security_events::EventKind::IntegrityFailure,
                    "network-training",
                    code,
                    "",
                );
            }
            Ok(())
        }
    };
    // Room for an update of the largest size is asked for before each one. When the pass stops early, the round and the
    // publishing below still run: they work with the updates that are already here.
    let room = || {
        guard
            .check_free(
                &state.models_dir,
                policy.max_update_mib.saturating_mul(1024 * 1024),
            )
            .is_ok()
    };
    let taken = match subs.get_mut(model) {
        Some(q) => take_received(q, room, judge).await,
        None => Ok(()),
    };
    // A round, when it is time.
    let (eng, pol, inb, st2, sh) = (
        std::sync::Arc::clone(&engine),
        policy.clone(),
        inbox.clone(),
        store.clone(),
        sha_hex.clone(),
    );
    let round = tokio::task::spawn_blocking(move || -> Result<Option<RoundOutcome>, String> {
        let _scope = nexus_ollama::write_guard::enter_scope(guard);
        let base = crate::lora_overlay::NexusBase::new(eng.file(), sh);
        let arch = base.arch_id().to_string();
        let key_path = nxu::default_key_path().ok_or("no update signing key location")?;
        let signing = nxu::load_update_key(&key_path)?;
        let (limits, _) = crate::growth_limits::resolve(None, &Default::default())?;
        inb.round(&pol, &base, &arch, &st2, &signing, &limits, nxu::unix_now())
    })
    .await
    .map_err(|_| "round_failed")?;
    let mut to_publish: Vec<Vec<u8>> = Vec::new();
    if let Ok(Some(out)) = round {
        if entry.publish {
            to_publish.push(out.bytes);
        }
    }
    // The model's own enabled local generation, once, when sharing is on and it passes the network checks.
    if entry.publish {
        if let Ok(Some((g, bytes))) = store.active_bytes(model, &sha_hex) {
            let done = inbox
                .status()
                .map(|s| s.published.contains(&g.update_id))
                .unwrap_or(true);
            if !done && is_own_training(&g) {
                let base = crate::lora_overlay::NexusBase::new(engine.file(), sha_hex.clone());
                if may_publish(policy, &base, &bytes, nxu::unix_now()).is_ok() {
                    to_publish.push(bytes);
                }
            }
        }
    }
    for nxu_bytes in to_publish {
        let id = nxu::sha256_hex(&nxu_bytes);
        // Packing and the manager's own hashing of the blob run off the async threads; the node slot is taken only
        // for the publish call itself (peering thread's request: the status route waits on the same lock).
        let sent = tokio::task::spawn_blocking(move || {
            let wire = pack_for_wire(&nxu_bytes).map_err(|_| "pack_failed")?;
            match crate::swarm_node::with_manager(|m| m.publish_blob(sha, wire)) {
                Some(Ok(_)) => Ok(()),
                _ => Err("publish_failed"),
            }
        })
        .await
        .map_err(|_| "publish_failed")?;
        match sent {
            Ok(()) => {
                let _ = inbox.mark_published(&id);
            }
            Err(code) => return Err(code),
        }
    }
    taken
}

// -----------------------------------------------------------------------------
// HTTP routes
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/network/training`: the policy summary and, per listed model, what the loop is doing and the
/// inbox counters (accepted, refused by code, strikes, rounds, published ids, waiting updates). Management read.
///
/// Security: only fixed codes, counts and hex ids leave the server; the replay list is not shown (CWE-200).
pub async fn handle_status(
    axum::extract::State(_state): axum::extract::State<
        std::sync::Arc<crate::server::RuntimeAppState>,
    >,
) -> axum::Json<serde_json::Value> {
    let models_dir = _state.models_dir.clone();
    let view = tokio::task::spawn_blocking(move || {
        let path = default_policy_path();
        let policy = match path.as_deref().map(load_policy) {
            Some(Ok(p)) => p,
            Some(Err(e)) => return serde_json::json!({ "ok": false, "error": e }),
            None => NetworkPolicy::default(),
        };
        let live = live_status();
        let models: Vec<serde_json::Value> = policy
            .models
            .iter()
            .map(|m| {
                let inbox = Inbox::open(&models_dir, &m.model)
                    .and_then(|i| i.status_view(&policy, nxu::unix_now()));
                serde_json::json!({
                    "model": m.model,
                    "enabled": m.enabled,
                    "publish": m.publish,
                    "live": live.get(&m.model),
                    "inbox": inbox.as_ref().ok(),
                    "inbox_error": inbox.err(),
                })
            })
            .collect();
        serde_json::json!({
            "ok": true,
            "loop_enabled": !std::env::var(ENV_LOOP).map(|v| v.trim() == "0").unwrap_or(false),
            "tick_seconds": tick_seconds(),
            "swarm_running": crate::swarm_node::manager_status().is_some(),
            "policy": {
                "require_dp": policy.require_dp,
                "max_dp_epsilon_milli": policy.max_dp_epsilon_milli,
                "max_rel_norm_milli": policy.max_rel_norm_milli,
                "method": policy.method,
                "min_updates": policy.min_updates,
                "max_pending": policy.max_pending,
                "round_minutes": policy.round_minutes,
                "trusted_signers_only": policy.trusted_signers.is_some(),
                "max_new_signers": policy.max_new_signers,
                "established_hours": policy.established_hours,
            },
            "models": models,
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({ "ok": false, "error": "internal" }));
    axum::Json(view)
}

/// `POST /v1/nexus/network/training` body: turn network training on or off for one model.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToggleRequest {
    pub model: String,
    pub enabled: bool,
    #[serde(default)]
    pub publish: bool,
}

/// `POST /v1/nexus/network/training`: management route that adds, enables or disables a model in
/// `network-training.json`. The swarm's own `share_nxu` switch and consent still decide whether anything flows.
///
/// Security: management token (CWE-306); the name is validated (CWE-22); the change is an audited exposure change
/// (NIST AU-2).
pub async fn handle_toggle(
    axum::extract::State(_state): axum::extract::State<
        std::sync::Arc<crate::server::RuntimeAppState>,
    >,
    axum::Json(req): axum::Json<ToggleRequest>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let path = default_policy_path().ok_or("no network training file location")?;
        let mut p = load_policy(&path)?;
        set_model(&mut p, &req.model, req.enabled, req.publish);
        save_policy(&path, &p)?;
        Ok(serde_json::json!({ "ok": true, "model": req.model, "enabled": req.enabled, "publish": req.publish }))
    })
    .await
    .unwrap_or_else(|_| Err("internal".into()));
    match res {
        Ok(v) => {
            crate::security_events::record(
                crate::security_events::EventKind::ExposureChange,
                "network-training",
                if v["enabled"] == true {
                    "model-enabled"
                } else {
                    "model-disabled"
                },
                v["model"].as_str().unwrap_or(""),
            );
            axum::Json(v).into_response()
        }
        Err(e) => (
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            axum::Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::needless_range_loop, clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use crate::growth_limits::GrowthLimits;
    use crate::media_signing::SigningKey;
    use crate::native_io::{encode, write_streaming, Dt, PlannedTensor};
    use crate::nxu::{AdapterTensor, BaseRef, SafetensorsBase, SignRequest, Stats};

    static NOW_CELL: std::sync::LazyLock<i64> = std::sync::LazyLock::new(nxu::unix_now);

    fn now() -> i64 {
        *NOW_CELL
    }
    const OUT: usize = 8;
    const INP: usize = 6;
    const T: [&str; 2] = [
        "model.layers.0.self_attn.q_proj.weight",
        "model.layers.0.mlp.down_proj.weight",
    ];

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_nettrain_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn base(d: &Path, fill: f32) -> SafetensorsBase {
        let p = d.join(format!("base-{fill}.safetensors"));
        let plan: Vec<PlannedTensor> = T
            .iter()
            .map(|n| PlannedTensor {
                name: n.to_string(),
                dtype: Dt::F32,
                shape: vec![OUT, INP],
            })
            .collect();
        write_streaming(&p, &[], &plan, 1 << 20, |_, _| {
            Ok(encode(Dt::F32, &[fill; OUT * INP]))
        })
        .unwrap();
        SafetensorsBase::open(&p, None, Some("llama".into())).unwrap()
    }

    /// A signed update; `scale` sets its size (1.0 is well under the 5 % cap), `dp` its claim.
    fn update(
        k: &SigningKey,
        b: &SafetensorsBase,
        seed: u32,
        scale: f32,
        dp: Option<u64>,
        issued: i64,
    ) -> Vec<u8> {
        let mut t = Vec::new();
        for (j, name) in T.iter().enumerate() {
            let stem = name.strip_suffix(".weight").unwrap();
            let a: Vec<f32> = (0..2 * INP)
                .map(|i| (((i as u32 + seed + j as u32) % 5) as f32 - 2.0) * 0.01 * scale)
                .collect();
            let bb: Vec<f32> = (0..OUT * 2)
                .map(|i| (((i as u32 + seed) % 3) as f32 - 1.0) * 0.01 * scale.abs())
                .collect();
            t.push(AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![2, INP],
                data: encode(Dt::F32, &a),
            });
            t.push(AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![OUT, 2],
                data: encode(Dt::F32, &bb),
            });
        }
        let req = SignRequest {
            base: BaseRef {
                sha256: b.sha256().to_string(),
                arch: "llama".into(),
                params: (2 * OUT * INP) as u64,
            },
            alpha_milli: 4000,
            parent: None,
            stats: Stats {
                rows: 10 + seed as u64,
                steps: 5,
                dp_epsilon_milli: dp,
                clip_norm_milli: if dp.is_some() { 1000 } else { 0 },
            },
            issued_at: issued,
            lifetime_s: 86_400,
        };
        nxu::build_update(k, &t, &req).unwrap()
    }

    fn keys(d: &Path, n: usize) -> Vec<SigningKey> {
        (0..n)
            .map(|i| SigningKey::load_or_create_at(&d.join(format!("k{i}.pk8"))).unwrap())
            .collect()
    }

    fn no_caps() -> GrowthLimits {
        GrowthLimits {
            max_parameters: None,
            max_storage_bytes: None,
            min_free_disk_bytes: 0,
        }
    }

    fn node(i: u8) -> [u8; 32] {
        [i; 32]
    }

    fn none(_: &str) -> Option<Vec<u8>> {
        None
    }

    #[test]
    fn policy_is_off_by_default_and_range_checked() {
        let p = NetworkPolicy::default();
        assert!(
            p.models.is_empty() && p.require_dp && p.max_rel_norm_milli == 50 && p.min_updates == 3
        );
        p.validate().unwrap();
        let mut bad = p.clone();
        bad.min_updates = 2;
        assert!(bad.validate().is_err());
        let mut bad = p.clone();
        bad.max_rel_norm_milli = 900;
        assert!(bad.validate().is_err());
        let mut bad = p.clone();
        bad.models.push(NetModel {
            model: "../x".into(),
            enabled: true,
            publish: false,
        });
        assert!(bad.validate().is_err());
        let mut bad = p.clone();
        bad.trusted_signers = Some(vec!["zz".into()]);
        assert!(bad.validate().is_err());
        // A pin for the ML-DSA-65 key is checked, saved and handed to the verifier; without one the key stays out
        // of the file, because older versions refuse unknown keys.
        let mut bad = p.clone();
        bad.trusted_pq_keys = Some(vec!["AB".repeat(32)]);
        assert!(
            bad.validate().is_err(),
            "upper case is not the printed form"
        );
        let mut pinned = p.clone();
        pinned.trusted_pq_keys = Some(vec!["ab".repeat(32)]);
        pinned.validate().unwrap();
        let text = serde_json::to_string(&pinned).unwrap();
        assert_eq!(
            serde_json::from_str::<NetworkPolicy>(&text).unwrap(),
            pinned
        );
        assert_eq!(
            pinned.verify_policy(0).trusted_pq_keys,
            Some(std::collections::BTreeSet::from(["ab".repeat(32)]))
        );
        assert!(p.verify_policy(0).trusted_pq_keys.is_none());
        assert!(!serde_json::to_string(&p)
            .unwrap()
            .contains("trusted_pq_keys"));
        assert!(
            serde_json::from_str::<NetworkPolicy>(r#"{"evil":1}"#).is_err(),
            "unknown keys refused"
        );
        let d = tmp("pol");
        let f = d.join("network-training.json");
        assert_eq!(load_policy(&f).unwrap(), p, "missing file = default");
        let mut q = p.clone();
        set_model(&mut q, "tiny", true, false);
        save_policy(&f, &q).unwrap();
        assert!(load_policy(&f).unwrap().enabled("tiny").is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn quarantine_accepts_honest_updates_and_strikes_only_provable_misbehaviour() {
        let d = tmp("quar");
        let b = base(&d, 1.0);
        let other = base(&d, 2.0);
        let ks = keys(&d, 6);
        let inbox = Inbox::open(&d.join("models"), "tiny").unwrap();
        let pol = NetworkPolicy::default();
        let offer = |bytes: &[u8], n: u8| {
            inbox
                .offer(&pol, &b, "llama", bytes, node(n), none, now())
                .unwrap()
        };

        // An honest DP update, raw and packed.
        let u0 = update(&ks[0], &b, 1, 1.0, Some(3000), now());
        assert!(matches!(offer(&u0, 1), Verdict::Accepted { .. }));
        assert!(
            matches!(offer(&u0, 2), Verdict::Duplicate { .. }),
            "replays are not processed again"
        );
        let u1 = pack_for_wire(&update(&ks[1], &b, 2, 1.0, Some(3000), now())).unwrap();
        assert!(matches!(offer(&u1, 1), Verdict::Accepted { .. }));

        // Local policy: no DP claim (require_dp) is refused without a strike.
        let nodp = update(&ks[2], &b, 3, 1.0, None, now());
        assert_eq!(
            offer(&nodp, 3),
            Verdict::Refused {
                code: "dp_required".into(),
                strike: false
            }
        );
        // Clock: expired, no strike.
        let old = update(&ks[2], &b, 4, 1.0, Some(3000), now() - 2 * 86_400);
        assert_eq!(
            offer(&old, 3),
            Verdict::Refused {
                code: "expired".into(),
                strike: false
            }
        );

        // Provable misbehaviour: strikes.
        let wrong = update(&ks[3], &other, 5, 1.0, Some(3000), now());
        assert_eq!(
            offer(&wrong, 4),
            Verdict::Refused {
                code: "wrong_base".into(),
                strike: true
            }
        );
        let mut flipped = update(&ks[3], &b, 6, 1.0, Some(3000), now());
        let n = flipped.len();
        flipped[n - 1] ^= 1;
        assert!(matches!(
            offer(&flipped, 4),
            Verdict::Refused { strike: true, .. }
        ));
        let big = update(&ks[3], &b, 7, 400.0, Some(3000), now());
        assert_eq!(
            offer(&big, 4),
            Verdict::Refused {
                code: "norm_too_large".into(),
                strike: true
            }
        );
        // Over this computer's 5 % and under the largest cap that can be set (50 %): refused, and no fault.
        let above_ours = update(&ks[3], &b, 7, 20.0, Some(3000), now());
        assert_eq!(
            offer(&above_ours, 4),
            Verdict::Refused {
                code: "norm_too_large".into(),
                strike: false
            }
        );
        assert!(matches!(
            offer(b"garbage", 4),
            Verdict::Refused { strike: true, .. }
        ));
        let mut bomb = pack_for_wire(&u0).unwrap();
        // A cut stream: refused by the exact-size decoder before use.
        bomb.truncate(bomb.len() - 5);
        assert!(matches!(
            offer(&bomb, 4),
            Verdict::Refused { strike: true, .. }
        ));

        // One per signer (newest kept), a per-node cap.
        let newer = update(&ks[0], &b, 8, 1.0, Some(3000), now() + 10);
        assert!(matches!(offer(&newer, 1), Verdict::Accepted { .. }));
        assert_eq!(
            offer(&update(&ks[0], &b, 9, 1.0, Some(3000), now() + 5), 1),
            Verdict::Refused {
                code: "older_than_pending".into(),
                strike: false
            }
        );
        let st = inbox.status().unwrap();
        assert_eq!(st.pending.len(), 2);
        assert_eq!(st.strikes_reported, 5);
        for i in 4..6 {
            assert!(matches!(
                offer(
                    &update(&ks[i], &b, 20 + i as u32, 1.0, Some(3000), now()),
                    1
                ),
                Verdict::Accepted { .. }
            ));
        }
        let extra = keys(&d.join("x"), 1);
        assert_eq!(
            offer(&update(&extra[0], &b, 40, 1.0, Some(3000), now()), 1),
            Verdict::Refused {
                code: "sender_limit".into(),
                strike: false
            }
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A full drive must not cost an update that was already accepted: the signer's older file is given up only when
    /// the newer one is written and the new state is saved.
    #[test]
    fn a_refused_write_keeps_the_waiting_update() {
        let d = tmp("fulldrive");
        let b = base(&d, 1.0);
        let ks = keys(&d, 1);
        let inbox = Inbox::open(&d.join("models"), "tiny").unwrap();
        let pol = NetworkPolicy::default();
        let first = update(&ks[0], &b, 1, 1.0, Some(3000), now() - 10);
        let newer = update(&ks[0], &b, 2, 1.0, Some(3000), now());
        let id_of = |v: Verdict| match v {
            Verdict::Accepted { update_id, .. } => update_id,
            other => panic!("not accepted: {other:?}"),
        };
        let old = id_of(
            inbox
                .offer(&pol, &b, "llama", &first, node(1), none, now())
                .unwrap(),
        );

        // The largest floor the guard takes: no test drive has that much free space, so the write is refused.
        let full = std::sync::Arc::new(
            nexus_ollama::write_guard::WriteGuard::new(
                nexus_ollama::write_guard::WriteGuardConfig {
                    min_free_bytes: Some(64 << 40),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        {
            let _scope = nexus_ollama::write_guard::enter_scope(full);
            let e = inbox
                .offer(&pol, &b, "llama", &newer, node(1), none, now())
                .unwrap_err();
            assert!(nexus_ollama::write_guard::is_disk_floor(&e), "{e}");
        }
        let st = inbox.status().unwrap();
        assert_eq!(st.pending.len(), 1);
        assert_eq!(st.pending[0].update_id, old);
        assert_eq!(
            std::fs::read(inbox.file_of(&old)).unwrap(),
            first,
            "the accepted update is still there"
        );

        // With room again, the same newer update is taken and the older file goes.
        let new = id_of(
            inbox
                .offer(&pol, &b, "llama", &newer, node(1), none, now())
                .unwrap(),
        );
        let st = inbox.status().unwrap();
        assert_eq!(st.pending.len(), 1);
        assert_eq!(st.pending[0].update_id, new);
        assert!(!inbox.file_of(&old).exists());
        assert_eq!(std::fs::read(inbox.file_of(&new)).unwrap(), newer);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A state file that cannot be saved must not leave the new update's file behind: nothing would ever delete it.
    #[test]
    fn a_state_that_cannot_be_saved_leaves_no_file() {
        let d = tmp("nosave");
        let b = base(&d, 1.0);
        let ks = keys(&d, 1);
        let inbox = Inbox::open(&d.join("models"), "tiny").unwrap();
        let mut st = InboxStatus::default();
        let bytes = update(&ks[0], &b, 1, 1.0, Some(3000), now());
        // The update is judged and written; then a folder stands in the place of the state file.
        let pol = NetworkPolicy::default();
        let id = nxu::sha256_hex(&bytes);
        let v = inbox
            .judge(
                &mut st,
                &mut Vec::new(),
                &pol,
                &b,
                "llama",
                &bytes,
                node(1),
                none,
                now(),
            )
            .unwrap();
        assert!(matches!(v, Verdict::Accepted { .. }) && inbox.file_of(&id).exists());
        std::fs::create_dir_all(inbox.dir.join("status.json").join("inner")).unwrap();
        assert!(inbox.finish_offer(&st, &v, &[]).is_err());
        assert!(!inbox.file_of(&id).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An update that was taken from the queue is not lost when the drive is full or this computer cannot store it, and
    /// an empty queue is no full drive.
    #[tokio::test]
    async fn received_updates_wait_until_they_can_be_kept() {
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let mut q = Queue {
            base: [0; 32],
            rx,
            held: None,
        };
        let seen = std::cell::RefCell::new(Vec::new());
        // Judges by writing the number down; `fail` is the code for the update with that number.
        let judge = |fail: Option<(u8, &'static str)>| {
            let seen = &seen;
            move |b: std::sync::Arc<nexus_swarm::topic::ReceivedBlob>| async move {
                match fail {
                    Some((n, code)) if b.bytes[0] == n => Err(code),
                    _ => {
                        seen.borrow_mut().push(b.bytes[0]);
                        Ok(())
                    }
                }
            }
        };
        assert_eq!(take_received(&mut q, || false, judge(None)).await, Ok(()));
        for n in 1..=4u8 {
            tx.try_send(nexus_swarm::topic::ReceivedBlob {
                sha256: [n; 32],
                from_node: node(n),
                bytes: vec![n],
            })
            .unwrap();
        }
        for _ in 0..2 {
            assert_eq!(
                take_received(&mut q, || false, judge(None)).await,
                Err("drive_full")
            );
        }
        // The store fails at 2: 1 is kept, 2 waits. Then the check itself breaks at 3, and only 3 is given up.
        let store = judge(Some((2, "inbox_unavailable")));
        assert_eq!(
            take_received(&mut q, || true, store).await,
            Err("inbox_unavailable")
        );
        let broken = judge(Some((3, "verify_failed")));
        assert_eq!(
            take_received(&mut q, || true, broken).await,
            Err("verify_failed")
        );
        assert_eq!(take_received(&mut q, || true, judge(None)).await, Ok(()));
        assert_eq!(*seen.borrow(), [1, 2, 4]);
    }

    /// Only a sender's own fault costs a strike. This computer's switches (a second signature, a privacy claim, trusted
    /// signers) and its clock do not.
    #[test]
    fn local_rules_cost_the_sender_nothing() {
        for r in [
            Refusal::PqRequired,
            Refusal::DpRequired,
            Refusal::PeerNotTrusted,
            Refusal::PeerBanned,
            Refusal::Expired,
            Refusal::NotYetValid,
            Refusal::UnsupportedVersion,
            Refusal::BaseUnreadable,
        ] {
            assert!(!strikes(r), "{}", r.code());
        }
        for r in [
            Refusal::BadSignature,
            Refusal::BodyHashMismatch,
            Refusal::WrongBase,
            Refusal::NormTooLarge,
        ] {
            assert!(strikes(r), "{}", r.code());
        }
        // The same through the inbox: a file with one signature, where this computer asks for two.
        let d = tmp("onesig");
        let b = base(&d, 1.0);
        let k = keys(&d, 1);
        let mut pol = NetworkPolicy::default();
        pol.require_pq = true;
        let inbox = Inbox::open(&d.join("models"), "tiny").unwrap();
        let one = update(&k[0], &b, 1, 1.0, Some(3000), now());
        assert_eq!(
            inbox
                .offer(&pol, &b, "llama", &one, node(1), none, now())
                .unwrap(),
            Verdict::Refused {
                code: "pq_required".into(),
                strike: false
            }
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_round_merges_robustly_links_rounds_and_stores_a_disabled_generation() {
        let d = tmp("round");
        let b = base(&d, 1.0);
        let ks = keys(&d, 8);
        let models = d.join("models");
        let inbox = Inbox::open(&models, "tiny").unwrap();
        let store = Store::at(models.join(".nexus-generations"));
        let mut pol = NetworkPolicy::default();
        pol.round_minutes = 1;
        let me = SigningKey::load_or_create_at(&d.join("me.pk8")).unwrap();
        // Two updates are not enough.
        for i in 0..2 {
            inbox
                .offer(
                    &pol,
                    &b,
                    "llama",
                    &update(
                        &ks[i],
                        &b,
                        i as u32,
                        1.0,
                        Some(2000 + i as u64 * 1000),
                        now(),
                    ),
                    node(i as u8),
                    none,
                    now(),
                )
                .unwrap();
        }
        assert!(inbox
            .round(&pol, &b, "llama", &store, &me, &no_caps(), now())
            .unwrap()
            .is_none());
        inbox
            .offer(
                &pol,
                &b,
                "llama",
                &update(&ks[2], &b, 2, 1.0, Some(5000), now()),
                node(2),
                none,
                now(),
            )
            .unwrap();
        let r1 = inbox
            .round(&pol, &b, "llama", &store, &me, &no_caps(), now())
            .unwrap()
            .expect("a round");
        assert_eq!(r1.generation.source, Source::Network);
        assert_eq!(
            r1.generation.dp_epsilon_milli,
            Some(5000),
            "the weakest input's claim"
        );
        assert_eq!(r1.report["counted"], 3);
        let idx = store.load("tiny").unwrap().unwrap();
        assert!(
            idx.active.is_none(),
            "network rounds are never enabled by themselves"
        );
        let st = inbox.status().unwrap();
        assert!(st.pending.is_empty() && st.rounds == 1);
        // The merged round passes the network checks, so it may be shared.
        may_publish(&pol, &b, &r1.bytes, now()).unwrap();

        // The next round links to the first; too soon is refused by the interval.
        for i in 3..6 {
            inbox
                .offer(
                    &pol,
                    &b,
                    "llama",
                    &update(&ks[i], &b, i as u32, 1.0, Some(3000), now() + 1),
                    node(i as u8),
                    none,
                    now() + 1,
                )
                .unwrap();
        }
        assert!(inbox
            .round(&pol, &b, "llama", &store, &me, &no_caps(), now() + 2)
            .unwrap()
            .is_none());
        let r2 = inbox
            .round(&pol, &b, "llama", &store, &me, &no_caps(), now() + 61)
            .unwrap()
            .unwrap();
        assert_eq!(
            r2.generation.parent.as_deref(),
            Some(r1.generation.update_id.as_str())
        );
        let chain = store.chain("tiny", &r2.generation.update_id).unwrap();
        assert_eq!(chain.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_community_adapter_in_use_is_never_offered_as_own_training() {
        let own = crate::adapter_generations::Generation {
            update_id: "a".repeat(64),
            file: format!("gen-{}.nxu", "a".repeat(16)),
            parent: None,
            signer: "b".repeat(16),
            rank: 4,
            targets: 2,
            dp_epsilon_milli: Some(3000),
            issued_at: 1,
            expires_at: 2,
            added_at: 1,
            bytes: 10,
            source: Source::File,
            hub: None,
        };
        assert!(is_own_training(&own));
        let merged = crate::adapter_generations::Generation {
            source: Source::Network,
            ..own.clone()
        };
        assert!(!is_own_training(&merged));
        let item = crate::adapter_generations::Generation {
            hub: Some(
                crate::adapter_generations::HubOrigin::new(
                    "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy",
                )
                .unwrap(),
            ),
            ..own
        };
        assert!(!is_own_training(&item));
    }

    #[test]
    fn a_poisoning_minority_cannot_drag_the_round() {
        let d = tmp("poison");
        let b = base(&d, 1.0);
        let ks = keys(&d, 10);
        let models = d.join("models");
        let inbox = Inbox::open(&models, "tiny").unwrap();
        let store = Store::at(models.join(".nexus-generations"));
        let mut pol = NetworkPolicy::default();
        pol.method = "median".into();
        // This test is about the robust combination, not the new-signer cap (all ten keys are new here).
        pol.max_new_signers = 16;
        let me = SigningKey::load_or_create_at(&d.join("me.pk8")).unwrap();
        // 7 honest updates (same direction) and 3 crafted ones at the norm cap in the opposite direction.
        // Every signer is collected so that all ten can be marked established before the round (see below).
        let mut signers = Vec::new();
        for i in 0..7 {
            let v = inbox
                .offer(
                    &pol,
                    &b,
                    "llama",
                    &update(&ks[i], &b, 0, 1.0, Some(3000), now()),
                    node(i as u8),
                    none,
                    now(),
                )
                .unwrap();
            if let Verdict::Accepted { signer, .. } = v {
                signers.push(signer);
            }
        }
        for i in 7..10 {
            let v = inbox
                .offer(
                    &pol,
                    &b,
                    "llama",
                    &update(&ks[i], &b, 0, -4.0, Some(3000), now()),
                    node(i as u8),
                    none,
                    now(),
                )
                .unwrap();
            assert!(matches!(v, Verdict::Accepted { .. }), "{v:?}");
            if let Verdict::Accepted { signer, .. } = v {
                signers.push(signer);
            }
        }
        assert_eq!(signers.len(), 10, "every update must be accepted");
        // All ten signers are new, so the NT-10 Sybil cap would admit only `min_updates` of them, picked by
        // update id among equal arrival times: a random 3 of 10 (fresh keys each run), sometimes 2 crafted
        // ones, which made this test flaky. Marking all ten as established puts every update in the round,
        // which is the 7-against-3 case this test is about.
        pol.trusted_signers = Some(signers);
        let r = inbox
            .round(&pol, &b, "llama", &store, &me, &no_caps(), now())
            .unwrap()
            .unwrap();
        // The merged delta points the honest way: compare with one honest update's dense delta.
        let honest = update(&ks[0], &b, 0, 1.0, Some(3000), now());
        // The check below reads the round's own output, signed by `me`; with a trusted list set, the verifier
        // would refuse that signer, so the list is only for the round itself.
        pol.trusted_signers = None;
        let pol_v = pol.verify_policy(now());
        let (_, hd) = nxu::verified_factors(&honest, &b, &pol_v).unwrap();
        let (_, md) = nxu::verified_factors(&r.bytes, &b, &pol_v).unwrap();
        for t in T {
            let h = hd[t].to_dense().data;
            let m = md[t].to_dense().data;
            let dot: f64 = h
                .iter()
                .zip(&m)
                .map(|(x, y)| (*x as f64) * (*y as f64))
                .sum();
            assert!(
                dot > 0.0,
                "{t}: the round was dragged against the honest majority"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sybil_controls_cap_new_signers_and_let_established_ones_through() {
        let d = tmp("sybil");
        let b = base(&d, 1.0);
        let ks = keys(&d, 14);
        let models = d.join("models");
        let inbox = Inbox::open(&models, "tiny").unwrap();
        let store = Store::at(models.join(".nexus-generations"));
        let mut pol = NetworkPolicy::default();
        pol.round_minutes = 1;
        pol.max_pending = 8;
        pol.max_new_signers = 3;
        pol.established_hours = 1;
        assert_eq!(pol.new_pending_cap(), 6);
        let me = SigningKey::load_or_create_at(&d.join("me.pk8")).unwrap();
        // Phase 1: eight fresh keys (a Sybil flood, or a new network) send updates.
        let t0 = now();
        let mut verdicts = Vec::new();
        for i in 0..8 {
            let u = update(&ks[i], &b, i as u32, 1.0, Some(3000), t0);
            verdicts.push(
                inbox
                    .offer(&pol, &b, "llama", &u, node(i as u8), none, t0)
                    .unwrap(),
            );
        }
        let accepted = verdicts
            .iter()
            .filter(|v| matches!(v, Verdict::Accepted { .. }))
            .count();
        assert_eq!(
            accepted, 6,
            "new signers hold at most 2 x max_new_signers places: {verdicts:?}"
        );
        for v in &verdicts[6..] {
            assert_eq!(
                v,
                &Verdict::Refused {
                    code: "new_signer_limit".into(),
                    strike: false
                }
            );
        }
        // The round admits only three new signers; the other three wait.
        let r1 = inbox
            .round(&pol, &b, "llama", &store, &me, &no_caps(), t0)
            .unwrap()
            .expect("a first round from new signers (bootstrap)");
        assert_eq!(r1.report["inputs"], 3);
        let st = inbox.status().unwrap();
        assert_eq!(st.pending.len(), 3);
        assert_eq!(st.deferred_new, 3);
        assert_eq!(st.signers.len(), 3);
        let first: Vec<String> = st.signers.keys().cloned().collect();
        // Not yet established: an hour has not passed.
        let v = inbox.status_view(&pol, t0 + 60).unwrap();
        assert_eq!(v["signers_known"], 3);
        assert_eq!(v["signers_established"], 0);
        assert_eq!(v["waiting_new_signers"], 3);
        assert_eq!(
            v["seen"].as_array().unwrap().len(),
            0,
            "the replay list is not shown"
        );
        assert_eq!(
            v["signers"].as_object().unwrap().len(),
            0,
            "signer keys are not listed"
        );

        // Phase 2, "two hours later": move the records' clock back instead of waiting (the round's own verifier uses
        // the real clock, so the updates themselves stay current).
        let mut moved = st.clone();
        for r in moved.signers.values_mut() {
            r.first_counted_at -= 7200;
            r.last_round_at -= 7200;
        }
        moved.last_round_at = moved.last_round_at.map(|t| t - 7200);
        inbox.save(&moved).unwrap();
        let st = moved;
        // The three counted signers are established; more fresh keys arrive first and fill the inbox.
        let t1 = now();
        assert!(first
            .iter()
            .all(|k| pol.is_established(k, st.signers.get(k), t1)));
        for i in 8..11 {
            let u = update(&ks[i], &b, i as u32, 1.0, Some(3000), t1);
            let v = inbox
                .offer(&pol, &b, "llama", &u, node(i as u8), none, t1)
                .unwrap();
            assert!(matches!(v, Verdict::Accepted { .. }), "{v:?}");
        }
        let u = update(&ks[11], &b, 11, 1.0, Some(3000), t1);
        assert_eq!(
            inbox
                .offer(&pol, &b, "llama", &u, node(11), none, t1)
                .unwrap(),
            Verdict::Refused {
                code: "new_signer_limit".into(),
                strike: false
            }
        );
        // Established signers still get in; the third one displaces the newest new signer from the full inbox.
        let est: Vec<&SigningKey> = ks
            .iter()
            .filter(|k| first.contains(&k.public_key_hex()))
            .collect();
        assert_eq!(est.len(), 3);
        for (j, k) in est.iter().enumerate() {
            let u = update(k, &b, 20 + j as u32, 1.0, Some(3000), t1);
            let v = inbox
                .offer(&pol, &b, "llama", &u, node(20 + j as u8), none, t1)
                .unwrap();
            assert!(
                matches!(v, Verdict::Accepted { .. }),
                "established signer {j}: {v:?}"
            );
        }
        let st = inbox.status().unwrap();
        assert_eq!(st.pending.len(), 8);
        let new_waiting = st
            .pending
            .iter()
            .filter(|p| !pol.is_established(&p.signer, st.signers.get(&p.signer), t1))
            .count();
        assert_eq!(new_waiting, 5);
        // The second round: all three established signers plus two new ones (a strict minority).
        let r2 = inbox
            .round(&pol, &b, "llama", &store, &me, &no_caps(), t1)
            .unwrap()
            .expect("a second round");
        assert_eq!(r2.report["inputs"], 5);
        let st = inbox.status().unwrap();
        assert_eq!(st.pending.len(), 3);
        assert_eq!(st.deferred_new, 6);
        for k in &first {
            assert_eq!(
                st.signers[k].counted_rounds, 2,
                "established signers keep earning standing"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn new_signer_settings_are_range_checked_and_trusted_signers_count_as_established() {
        let mut p = NetworkPolicy::default();
        assert_eq!((p.max_new_signers, p.established_hours), (3, 24));
        p.max_new_signers = 2;
        assert!(
            p.validate().is_err(),
            "below min_updates the first round could never happen"
        );
        p.max_new_signers = 257;
        assert!(p.validate().is_err());
        p.max_new_signers = 3;
        p.established_hours = 8761;
        assert!(p.validate().is_err());
        p.established_hours = 0;
        p.validate().unwrap();
        let k = "ab".repeat(32);
        assert!(!p.is_established(&k, None, 100));
        // Rounds: enough new ones to reach min_updates; then a strict minority; never above max_new_signers.
        assert_eq!(p.new_signers_allowed(0), 3);
        assert_eq!(p.new_signers_allowed(1), 2);
        assert_eq!(p.new_signers_allowed(3), 2);
        assert_eq!(p.new_signers_allowed(10), 3);
        let rec = SignerRecord {
            first_counted_at: 100,
            counted_rounds: 1,
            excluded_rounds: 0,
            last_round_at: 100,
        };
        assert!(
            p.is_established(&k, Some(&rec), 100),
            "0 hours: one counted round is enough"
        );
        let left_out = SignerRecord {
            excluded_rounds: 1,
            ..rec.clone()
        };
        assert!(
            !p.is_established(&k, Some(&left_out), 100),
            "left out as often as counted"
        );
        p.established_hours = 24;
        assert!(!p.is_established(&k, Some(&rec), 100 + 3600));
        assert!(p.is_established(&k, Some(&rec), 100 + 24 * 3600));
        p.trusted_signers = Some(vec![k.clone()]);
        assert!(p.is_established(&k, None, 0));
        // Older policy files without the new keys still load with the defaults.
        let old: NetworkPolicy = serde_json::from_str(r#"{"models":[]}"#).unwrap();
        assert_eq!((old.max_new_signers, old.established_hours), (3, 24));
    }

    #[test]
    fn a_full_replay_list_and_signer_records_still_load() {
        // Regression: the status file used the 256 KiB cap of small settings files, so a full 4096-entry seen-list
        // (about 275 KB) made the inbox unreadable and stopped network training for the model.
        let d = tmp("bigstate");
        let inbox = Inbox::open(&d.join("models"), "tiny").unwrap();
        let mut st = InboxStatus::default();
        for i in 0..MAX_SEEN {
            st.seen.push(format!("{i:064x}"));
        }
        let mut sg = BTreeMap::new();
        let report = serde_json::json!({ "contributions": (0..MAX_SIGNERS + 10)
            .map(|i| serde_json::json!({ "peer": format!("{i:064x}"), "counted": i % 2 == 0 }))
            .collect::<Vec<_>>() });
        record_contributions(&mut sg, &report, 1000);
        assert_eq!(sg.len(), MAX_SIGNERS, "signer records are bounded");
        assert!(
            sg.values().filter(|r| r.counted_rounds == 1).count() > MAX_SIGNERS / 2 - 1,
            "least useful dropped first"
        );
        st.signers = sg;
        inbox.save(&st).unwrap();
        let size = std::fs::metadata(inbox.dir.join("status.json"))
            .unwrap()
            .len();
        assert!(size > 256 * 1024 && size <= MAX_STATE_BYTES, "{size}");
        let back = inbox.status().unwrap();
        assert_eq!(back.seen.len(), MAX_SEEN);
        assert_eq!(back.signers.len(), MAX_SIGNERS);
        let _ = std::fs::remove_dir_all(&d);
    }
}
