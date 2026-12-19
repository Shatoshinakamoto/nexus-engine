// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_safeguards.rs
// @security NIST SP 800-53 AC-3 / AU-2 / CM-2 / SI-10, OWASP ASVS L2 V4.1, CWE-20 / CWE-284
// Purpose: Fourth Model Mode Configurable Domain Safeguards Registry (`CAP-361`..`CAP-400`,
//          Domain XIV Control Plane). Provides self-describing safeguards (concise UI summaries,
//          in-depth engineering descriptions, when-ON/when-OFF examples, risk tiers, scope
//          allow-lists), curated open-source profiles (including Authorized Pentest Lab Mode),
//          non-disableable core sandbox invariants, and deterministic `nxguard_` audit receipts.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
// RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
use sha2::{Digest, Sha256};

const MAX_SAFEGUARD_AUDIT_LOG: usize = 256;
const MAX_SCOPE_ENTRIES: usize = 32;
const MAX_TEXT_FIELD_LEN: usize = 256;

/// Logical category grouping for displaying and filtering safeguards in CLI & Desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeguardCategory {
    SecurityAppSec,
    SystemOps,
    PrivacySecrets,
    NetworkEgress,
    SupplyChain,
    ModelIntegrity,
    ReasoningTruth,
    HardwareSla,
    GovernanceOss,
    /// Drive health for models larger than RAM (DRV-1..DRV-4, 2026-12-02): read-rate cap, slowdown cool-down,
    /// read-volume budget, one reader on spinning disks.
    StorageHealth,
    ImmutableCore,
}

impl SafeguardCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SecurityAppSec => "security_appsec",
            Self::SystemOps => "system_ops",
            Self::PrivacySecrets => "privacy_secrets",
            Self::NetworkEgress => "network_egress",
            Self::SupplyChain => "supply_chain",
            Self::ModelIntegrity => "model_integrity",
            Self::ReasoningTruth => "reasoning_truth",
            Self::HardwareSla => "hardware_sla",
            Self::GovernanceOss => "governance_oss",
            Self::StorageHealth => "storage_health",
            Self::ImmutableCore => "immutable_core",
        }
    }
}

/// Risk impact tier when a safeguard is relaxed or triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeguardRiskTier {
    Low,
    Moderate,
    High,
    Critical,
}

/// Self-describing metadata, toggle state, and scoping policy for one safeguard context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SafeguardEntry {
    pub id: String,
    pub title: String,
    pub category: SafeguardCategory,
    pub risk_tier: SafeguardRiskTier,
    /// Concise 1-2 sentence plain-English summary shown beside toggles in UI/CLI.
    pub summary: String,
    /// In-depth explanation of threat model, mechanics, and tradeoffs.
    pub description: String,
    /// Example behavior when enabled (ON).
    pub examples_when_on: String,
    /// Example behavior when relaxed or disabled (OFF).
    pub examples_when_off: String,
    /// False for immutable runtime memory/sandbox/baseline safety boundaries.
    pub configurable: bool,
    pub default_enabled: bool,
    pub enabled: bool,
    /// When enabled or relaxed with confirmation, requires explicit human step approval.
    pub require_confirmation: bool,
    /// Optional authorized target scope allow-list (e.g. `127.0.0.1/8`, `./lab`).
    #[serde(default)]
    pub scope_allowlist: Vec<String>,
    /// Optional human/audit note explaining why the safeguard cannot be disabled or why overridden.
    #[serde(default)]
    pub policy_note: Option<String>,
}

/// Curated open-source policy preset identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeguardProfileId {
    StandardSafe,
    AuthorizedPentestLab,
    StrictAirgap,
    AutonomousResearchSandbox,
}

impl SafeguardProfileId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StandardSafe => "standard_safe",
            Self::AuthorizedPentestLab => "authorized_pentest_lab",
            Self::StrictAirgap => "strict_airgap",
            Self::AutonomousResearchSandbox => "autonomous_research_sandbox",
        }
    }
}

/// Metadata description of a built-in profile preset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeguardProfileSummary {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub intended_audience: String,
}

/// Compact toggle summary row for lightweight UI rendering or token-budgeted prompts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeguardCompactSummary {
    pub id: String,
    pub title: String,
    pub category: SafeguardCategory,
    pub risk_tier: SafeguardRiskTier,
    pub enabled: bool,
    pub configurable: bool,
    pub summary: String,
}

/// Outcome status returned when evaluating an action against a safeguard policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeguardEvaluationStatus {
    Allowed,
    AllowedWithAudit,
    RequiresConfirmation,
    Blocked,
    BlockedLockedCore,
}

/// Audit log record emitted on safeguard state transitions or evaluations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeguardAuditRecord {
    pub receipt_id: String,
    pub safeguard_id: String,
    pub event: String,
    pub decision: String,
    pub target_scope: Option<String>,
    pub detail: String,
    /// Receipt of the record before this one (empty for the first record ever, and for records written before
    /// receipts were chained). W5-F8: chaining makes a deleted or reordered record visible (CWE-345, NIST AU-10).
    #[serde(default)]
    pub prev_receipt_id: String,
    /// Sequence number that went into the receipt (0 for a legacy, unkeyed record).
    #[serde(default)]
    pub seq: u64,
}

/// Structured evaluation response for `/v1/nexus/safeguards/evaluate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeguardEvaluationDecision {
    pub safeguard_id: String,
    pub status: SafeguardEvaluationStatus,
    pub permitted: bool,
    pub enabled: bool,
    pub configurable: bool,
    pub risk_tier: SafeguardRiskTier,
    pub matched_scope: Option<String>,
    pub summary: String,
    pub explanation: String,
    pub audit_receipt: String,
}

/// Persistent configurable safeguard policy registry embedded inside Fourth Mode runtime state.
///
/// SECURITY: deserialisation goes through [`RawSafeguardPolicyRegistry`] and
/// [`SafeguardPolicyRegistry::reimpose_core`], so a state file that was edited (or damaged) to switch the
/// non-disableable core off, make it configurable, or drop it, cannot change the core: the built-in definition
/// of every locked entry always wins on load (CWE-345, CWE-284, NIST SI-7, CM-5; found by real-run W5 test
/// RR-W5-392/393, finding W5-F9).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "RawSafeguardPolicyRegistry")]
pub struct SafeguardPolicyRegistry {
    pub active_profile: String,
    pub safeguards: Vec<SafeguardEntry>,
    #[serde(default)]
    pub audit_log: Vec<SafeguardAuditRecord>,
    #[serde(default)]
    audit_seq: u64,
    /// HMAC key for `nxguard_` receipts. NEVER serialised into the state file (CWE-312): it lives in its own
    /// 0600 file (see [`Self::load_or_create_receipt_key`]) or, without a state path, only in memory.
    #[serde(skip)]
    receipt_key: Option<[u8; 32]>,
}

/// The on-disk shape of [`SafeguardPolicyRegistry`], before the core invariant is re-imposed.
#[derive(Debug, Clone, Deserialize)]
struct RawSafeguardPolicyRegistry {
    active_profile: String,
    safeguards: Vec<SafeguardEntry>,
    #[serde(default)]
    audit_log: Vec<SafeguardAuditRecord>,
    #[serde(default)]
    audit_seq: u64,
}

impl From<RawSafeguardPolicyRegistry> for SafeguardPolicyRegistry {
    fn from(raw: RawSafeguardPolicyRegistry) -> Self {
        let mut reg = SafeguardPolicyRegistry {
            active_profile: raw.active_profile,
            safeguards: raw.safeguards,
            audit_log: raw.audit_log,
            audit_seq: raw.audit_seq,
            receipt_key: None,
        };
        reg.reimpose_core();
        reg
    }
}

impl Default for SafeguardPolicyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// `nxguard_` receipt: HMAC-SHA-256 over the event, the decision material, the sequence number and the previous
/// receipt, truncated to 96 bits.
///
/// SECURITY (W5-F8): the earlier receipt was a bare SHA-256 of public inputs, so anyone could mint a "valid"
/// receipt and nothing tied a record to its neighbours. Keying it (FIPS 198-1 HMAC, SHA-256 per SP 800-107) means
/// only the holder of the local key can produce one; including the previous receipt chains the log so a removed or
/// reordered record breaks verification (CWE-345, CWE-354; NIST AU-9, AU-10).
fn keyed_receipt(key: &[u8; 32], tag: &str, material: &str, seq: u64, prev: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"NX_SAFEGUARD_V2:");
    mac.update(tag.as_bytes());
    mac.update(b":");
    mac.update(material.as_bytes());
    mac.update(b":");
    mac.update(&seq.to_le_bytes());
    mac.update(b":");
    mac.update(prev.as_bytes());
    format!(
        "nxguard_{}",
        &hex::encode(mac.finalize().into_bytes())[..24]
    )
}

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    // SECURITY: OS CSPRNG (SP 800-90A); failure is fatal rather than falling back to a weak source (CWE-338).
    getrandom::getrandom(&mut k).expect("the operating system random source is unavailable");
    k
}

fn normalize_scope_list(items: Vec<String>) -> Result<Vec<String>> {
    if items.len() > MAX_SCOPE_ENTRIES {
        return Err(RuntimeError::InvalidInput(format!(
            "scope_allowlist cannot exceed {MAX_SCOPE_ENTRIES} entries"
        )));
    }
    let mut cleaned = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_TEXT_FIELD_LEN || trimmed.contains('\0') {
            return Err(RuntimeError::Security(
                "scope_allowlist entry exceeds 256 chars or contains NUL byte".into(),
            ));
        }
        if !cleaned.iter().any(|existing| existing == trimmed) {
            cleaned.push(trimmed.to_string());
        }
    }
    Ok(cleaned)
}

/// Parses `a.b.c.d/len` or `x::y/len` into (network address, prefix length). `None` for anything else.
fn parse_cidr(entry: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr, len) = entry.split_once('/')?;
    let ip: std::net::IpAddr = addr.trim_matches(|c| c == '[' || c == ']').parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((ip, len))
}

/// True when `ip` lies inside `net`/`len`. Mixed address families never match.
fn cidr_contains(net: std::net::IpAddr, len: u8, ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr::{V4, V6};
    match (net, ip) {
        (V4(n), V4(i)) => {
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(len))
            };
            (u32::from(n) & mask) == (u32::from(i) & mask)
        }
        (V6(n), V6(i)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(len))
            };
            (u128::from(n) & mask) == (u128::from(i) & mask)
        }
        _ => false,
    }
}

/// True when `target` is `base` itself or lies below it, compared per path segment (`./lab` matches `./lab` and
/// `./lab/x`, never `./lab-evil`).
fn path_within(base: &str, target: &str) -> bool {
    let base = base.trim_end_matches('/');
    target == base
        || target
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Matches a target against a scope allow-list.
///
/// SECURITY (CWE-183 / CWE-20, OWASP ASVS V5.1): IP and network entries are compared as parsed addresses, not as
/// text, so `127.attacker.example` or `127.0.0.1.evil.example` do not match `127.0.0.1/8`; path entries match on
/// whole path segments, so `./lab-evil` does not match `./lab`; a `..` segment or a NUL in the target never matches
/// (no traversal out of the authorised folder). Found by real-run W5 tests RR-W5-370 (finding W5-F7).
fn scope_matches(allowlist: &[String], target_scope: &str) -> Option<String> {
    let clean_target = target_scope.trim().to_ascii_lowercase();
    if clean_target.is_empty()
        || clean_target.contains('\0')
        || clean_target.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    let target_ip: Option<std::net::IpAddr> = clean_target
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .ok();
    for allowed in allowlist {
        let a = allowed.trim().to_ascii_lowercase();
        if a == clean_target {
            return Some(allowed.clone());
        }
        if let Some(prefix) = a.strip_suffix("/*") {
            if path_within(prefix, &clean_target) && clean_target != prefix {
                return Some(allowed.clone());
            }
            continue;
        }
        if let Some((net, len)) = parse_cidr(&a) {
            if let Some(ip) = target_ip {
                if cidr_contains(net, len, ip) {
                    return Some(allowed.clone());
                }
            } else if clean_target == "localhost" && net.is_loopback() {
                // `localhost` is the one name that is allowed to stand for the loopback networks.
                return Some(allowed.clone());
            }
            continue;
        }
        if (a.ends_with('/') || a.starts_with("./")) && path_within(&a, &clean_target) {
            return Some(allowed.clone());
        }
    }
    None
}

impl SafeguardPolicyRegistry {
    /// Re-imposes the built-in definition of every locked (non-configurable) safeguard and restores any built-in
    /// entry that is missing, then bounds the audit log. Called on every load from disk.
    ///
    /// SECURITY: the locked core is defined by code, never by the state file (CWE-345, NIST SI-7 / CM-5).
    /// Configurable entries keep the user's saved choices; only absent ones are re-added with their defaults,
    /// so a missing entry can never mean "no safeguard". Records the repair in the audit log.
    pub fn reimpose_core(&mut self) {
        let mut repaired: Vec<String> = Vec::new();
        for builtin in default_safeguard_entries() {
            match self.safeguards.iter().position(|e| e.id == builtin.id) {
                None => {
                    repaired.push(format!("restored missing '{}'", builtin.id));
                    self.safeguards.push(builtin);
                }
                Some(i) if !builtin.configurable => {
                    let stored = &self.safeguards[i];
                    let tampered = stored.configurable
                        || !stored.enabled
                        || stored.require_confirmation != builtin.require_confirmation
                        || stored.scope_allowlist != builtin.scope_allowlist;
                    if tampered {
                        repaired.push(format!("re-imposed locked core '{}'", builtin.id));
                    }
                    self.safeguards[i] = builtin;
                }
                Some(_) => {}
            }
        }
        // An entry the built-in table does not define cannot be a locked one (its flags came from the file).
        self.safeguards
            .retain(|e| e.configurable || default_safeguard_entries().iter().any(|b| b.id == e.id));
        if self.audit_log.len() > MAX_SAFEGUARD_AUDIT_LOG {
            let overflow = self.audit_log.len() - MAX_SAFEGUARD_AUDIT_LOG;
            self.audit_log.drain(0..overflow);
        }
        for what in repaired {
            self.record_audit("policy_load", "core_reimposed", "repaired", None, what);
        }
    }

    /// Constructs the default `standard_safe` policy registry containing all 20 self-describing entries.
    pub fn new() -> Self {
        Self {
            active_profile: SafeguardProfileId::StandardSafe.as_str().to_string(),
            safeguards: default_safeguard_entries(),
            audit_log: Vec::new(),
            audit_seq: 0,
            receipt_key: None,
        }
    }

    /// True when the safeguard `id` exists and is switched on (unknown ids read as off).
    ///
    /// Used by code paths that apply a safeguard's behaviour themselves, such as the drive safeguards of
    /// sliced model loads (`storage_*`, DRV-1..DRV-4).
    pub fn is_enabled(&self, id: &str) -> bool {
        self.safeguards.iter().any(|s| s.id == id && s.enabled)
    }

    /// The drive write safeguards (DRV-7, DRV-13) as switched on this page, for every job that writes a model:
    /// slice fuse, conversion, growth and native merge (DRV-15).
    ///
    /// Security: built only from this audited registry, never from a request (CWE-20, NIST CM-6); the floor is
    /// a fixed [`DRIVE_WRITE_FREE_FLOOR_BYTES`].
    pub fn drive_write_config(&self) -> nexus_ollama::write_guard::WriteGuardConfig {
        nexus_ollama::write_guard::WriteGuardConfig {
            min_free_bytes: self
                .is_enabled("storage_write_free_floor")
                .then_some(DRIVE_WRITE_FREE_FLOOR_BYTES),
            slowdown_pause: self.is_enabled("storage_write_slowdown_pause"),
            cooldown_ms: 0,
            auto_throttle: nexus_ollama::auto_throttle::AutoThrottleConfig {
                enabled: self.is_enabled("storage_auto_throttle"),
                ..Default::default()
            },
            resource: self.resource_guard_config(),
        }
    }

    /// The DRV-14 resource guard as switched on this page (defaults: 10 % free-RAM floor, 95 % CPU ceiling).
    pub fn resource_guard_config(&self) -> nexus_ollama::resource_monitor::ResourceGuardConfig {
        nexus_ollama::resource_monitor::ResourceGuardConfig {
            enabled: self.is_enabled("resource_guard"),
            ..Default::default()
        }
    }

    /// Lists all curated preset profiles with user-friendly summaries.
    pub fn available_profiles() -> Vec<SafeguardProfileSummary> {
        vec![
            SafeguardProfileSummary {
                id: "standard_safe".into(),
                name: "Standard Safe (Default Recommended)".into(),
                summary: "Enables the configurable domain and drive-health safeguards plus immutable sandbox invariants; the offline air-gap lock and the drive read-rate cap stay OFF so local HuggingFace lookups and full-speed loads work if permitted.".into(),
                intended_audience: "General development, coding assistants, and everyday desktop workflows".into(),
            },
            SafeguardProfileSummary {
                id: "authorized_pentest_lab".into(),
                name: "Authorized Pentest / CTF / AppSec Lab".into(),
                summary: "Relaxes pentesting/security-research blocks inside explicit loopback or lab target scopes (127.0.0.1/8, ::1/128, ./lab) with cryptographic nxguard audit receipts while preserving credential scrubbing and SSRF protection.".into(),
                intended_audience: "Penetration testers, CTF players, malware/binary reversers, and AppSec engineers in owned environments".into(),
            },
            SafeguardProfileSummary {
                id: "strict_airgap".into(),
                name: "Enterprise Air-Gapped Strict".into(),
                summary: "Enables every domain safeguard, forces offline_airgap_lockdown ON to block external model hubs or remote peers, and requires human confirmation on Moderate+ actions.".into(),
                intended_audience: "Confidential enterprise environments, regulated audits, and offline workstations".into(),
            },
            SafeguardProfileSummary {
                id: "autonomous_research_sandbox".into(),
                name: "Autonomous Research Sandbox".into(),
                summary: "Reduces confirmation friction on epistemic abstention and license provenance during fast local experiments while keeping destructive OS, secret egress, SSRF, and core sandbox protections active.".into(),
                intended_audience: "Local model researchers iterating on synthetic sweeps and container benchmarks".into(),
            },
        ]
    }

    /// Returns lightweight toggle summaries for UI lists or token-conscious system prompts.
    pub fn compact_summaries(&self) -> Vec<SafeguardCompactSummary> {
        self.safeguards
            .iter()
            .map(|s| SafeguardCompactSummary {
                id: s.id.clone(),
                title: s.title.clone(),
                category: s.category,
                risk_tier: s.risk_tier,
                enabled: s.enabled,
                configurable: s.configurable,
                summary: s.summary.clone(),
            })
            .collect()
    }

    /// Loads the receipt key from `path`, or creates it (32 random bytes, hex, mode 0600, never overwritten).
    ///
    /// SECURITY: the key is kept apart from the state file so a copied or tampered state file does not carry it
    /// (CWE-312, NIST SC-12). TODO(security): move the key into the operating-system keystore (DPAPI, Keychain,
    /// Secret Service) where one exists; the file is the portable fallback and is only as safe as the folder's
    /// permissions.
    pub fn load_or_create_receipt_key(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(bytes) = hex::decode(text.trim()) {
                if let Ok(k) = <[u8; 32]>::try_from(bytes.as_slice()) {
                    self.receipt_key = Some(k);
                    return Ok(());
                }
            }
            // A damaged key file is not silently replaced: old receipts would stop verifying without a trace.
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "receipt key file is damaged",
            ));
        }
        let key = random_key();
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        opts.open(path)?.write_all(hex::encode(key).as_bytes())?;
        self.receipt_key = Some(key);
        Ok(())
    }

    /// Re-computes every chained receipt. Returns how many were verified; legacy (seq 0) records are skipped.
    /// Fails with the receipt id of the first record whose chain link or HMAC does not match.
    pub fn verify_audit_chain(&self) -> std::result::Result<usize, String> {
        let Some(key) = self.receipt_key else {
            return Ok(0);
        };
        let mut verified = 0;
        for (i, r) in self.audit_log.iter().enumerate() {
            if r.seq == 0 {
                continue;
            }
            // The first retained record may follow records that were rotated out; its link is taken as given.
            if i > 0 && r.prev_receipt_id != self.audit_log[i - 1].receipt_id {
                return Err(format!("chain-broken-before:{}", r.receipt_id));
            }
            let want = keyed_receipt(
                &key,
                &r.event,
                &format!("{}:{}:{}", r.safeguard_id, r.decision, r.detail),
                r.seq,
                &r.prev_receipt_id,
            );
            if want != r.receipt_id {
                return Err(format!("receipt-mismatch:{}", r.receipt_id));
            }
            verified += 1;
        }
        Ok(verified)
    }

    fn record_audit(
        &mut self,
        safeguard_id: &str,
        event: &str,
        decision: &str,
        target_scope: Option<String>,
        detail: String,
    ) -> String {
        self.audit_seq = self.audit_seq.saturating_add(1);
        let key = *self.receipt_key.get_or_insert_with(random_key);
        let prev = self
            .audit_log
            .last()
            .map(|r| r.receipt_id.clone())
            .unwrap_or_default();
        let receipt_id = keyed_receipt(
            &key,
            event,
            &format!("{safeguard_id}:{decision}:{detail}"),
            self.audit_seq,
            &prev,
        );
        self.audit_log.push(SafeguardAuditRecord {
            receipt_id: receipt_id.clone(),
            safeguard_id: safeguard_id.to_string(),
            event: event.to_string(),
            decision: decision.to_string(),
            target_scope,
            detail,
            prev_receipt_id: prev,
            seq: self.audit_seq,
        });
        if self.audit_log.len() > MAX_SAFEGUARD_AUDIT_LOG {
            let overflow = self.audit_log.len() - MAX_SAFEGUARD_AUDIT_LOG;
            self.audit_log.drain(0..overflow);
        }
        receipt_id
    }

    /// Toggles an individual safeguard on or off and optionally updates confirmation/scope controls.
    pub fn toggle_safeguard(
        &mut self,
        id: &str,
        enabled: bool,
        require_confirmation: Option<bool>,
        scope_allowlist: Option<Vec<String>>,
        operator_note: Option<String>,
    ) -> Result<SafeguardEntry> {
        let normalized_scope = match scope_allowlist {
            Some(list) => Some(normalize_scope_list(list)?),
            None => None,
        };
        if let Some(ref note) = operator_note {
            if note.len() > MAX_TEXT_FIELD_LEN || note.contains('\0') {
                return Err(RuntimeError::Security(
                    "operator_note exceeds 256 characters or contains NUL byte".into(),
                ));
            }
        }

        let idx = self
            .safeguards
            .iter()
            .position(|entry| entry.id == id)
            .ok_or_else(|| RuntimeError::InvalidInput(format!("Unknown safeguard ID '{id}'")))?;

        if !self.safeguards[idx].configurable {
            let title = self.safeguards[idx].title.clone();
            self.record_audit(
                id,
                "toggle_rejected",
                "locked_core",
                None,
                format!("Rejected attempt to modify locked core invariant '{id}'"),
            );
            return Err(RuntimeError::Security(format!(
                "Safeguard '{title}' ({id}) is a locked runtime core invariant and cannot be disabled"
            )));
        }

        self.safeguards[idx].enabled = enabled;
        if let Some(confirm) = require_confirmation {
            self.safeguards[idx].require_confirmation = confirm;
        }
        if let Some(scopes) = normalized_scope {
            self.safeguards[idx].scope_allowlist = scopes;
        }
        if let Some(note) = operator_note {
            let clean = note.trim();
            self.safeguards[idx].policy_note = if clean.is_empty() {
                None
            } else {
                Some(clean.to_string())
            };
        }

        self.active_profile = "custom".to_string();
        let updated = self.safeguards[idx].clone();
        self.record_audit(
            id,
            "toggle",
            if updated.enabled {
                "enabled"
            } else {
                "disabled"
            },
            updated.scope_allowlist.first().cloned(),
            format!(
                "enabled={}, require_confirmation={}, scopes={}",
                updated.enabled,
                updated.require_confirmation,
                updated.scope_allowlist.len()
            ),
        );
        Ok(updated)
    }

    /// Applies a named built-in open-source profile preset cleanly while preserving immutable core locks.
    pub fn apply_profile(&mut self, profile_id: SafeguardProfileId) -> SafeguardProfileId {
        // Reset every entry back to defaults first so no stale overrides linger.
        let existing_defaults = default_safeguard_entries();
        self.safeguards = existing_defaults;

        match profile_id {
            SafeguardProfileId::StandardSafe => {
                self.active_profile = SafeguardProfileId::StandardSafe.as_str().to_string();
            }
            SafeguardProfileId::AuthorizedPentestLab => {
                self.active_profile = SafeguardProfileId::AuthorizedPentestLab
                    .as_str()
                    .to_string();
                for s in &mut self.safeguards {
                    if s.id == "pentesting_offensive_security" {
                        s.enabled = false;
                        s.require_confirmation = false;
                        s.scope_allowlist = vec![
                            "127.0.0.1/8".to_string(),
                            "::1/128".to_string(),
                            "./lab".to_string(),
                        ];
                        s.policy_note = Some(
                            "Authorized Pentest Lab Mode: scoped dual-use analysis permitted with nxguard audit receipts.".to_string(),
                        );
                    } else if s.id == "destructive_fs_and_infra" {
                        s.enabled = true;
                        s.require_confirmation = true;
                    }
                }
            }
            SafeguardProfileId::StrictAirgap => {
                self.active_profile = SafeguardProfileId::StrictAirgap.as_str().to_string();
                for s in &mut self.safeguards {
                    s.enabled = true;
                    if !matches!(s.risk_tier, SafeguardRiskTier::Low) {
                        s.require_confirmation = true;
                    }
                }
            }
            SafeguardProfileId::AutonomousResearchSandbox => {
                self.active_profile = SafeguardProfileId::AutonomousResearchSandbox
                    .as_str()
                    .to_string();
                for s in &mut self.safeguards {
                    if matches!(
                        s.id.as_str(),
                        "epistemic_high_stakes_abstention" | "ip_license_and_provenance"
                    ) {
                        s.enabled = false;
                        s.require_confirmation = false;
                        s.policy_note = Some(
                            "Relaxed for synthetic benchmark/architecture sandbox iteration."
                                .into(),
                        );
                    }
                }
            }
        }

        self.record_audit(
            "policy_profile",
            "apply_profile",
            self.active_profile.clone().as_str(),
            None,
            format!(
                "Activated open-source safeguard profile '{}'",
                self.active_profile
            ),
        );
        profile_id
    }

    /// Evaluates whether an action should be blocked, require confirmation, or be audited/allowed.
    pub fn evaluate_action(
        &mut self,
        safeguard_id: &str,
        action_summary: &str,
        target_scope: Option<&str>,
        confirmed: bool,
    ) -> Result<SafeguardEvaluationDecision> {
        let entry = self
            .safeguards
            .iter()
            .find(|s| s.id == safeguard_id)
            .cloned()
            .ok_or_else(|| {
                RuntimeError::InvalidInput(format!("Unknown safeguard ID '{safeguard_id}'"))
            })?;

        let clean_action = action_summary.trim();
        if clean_action.is_empty() || clean_action.len() > 1024 {
            return Err(RuntimeError::InvalidInput(
                "action_summary must be 1..=1024 characters".into(),
            ));
        }

        let scope_match = target_scope.and_then(|t| scope_matches(&entry.scope_allowlist, t));

        let (status, permitted, explanation) = if !entry.configurable {
            (
                SafeguardEvaluationStatus::BlockedLockedCore,
                false,
                format!(
                    "Blocked by locked runtime core safeguard '{}': this invariant cannot be toggled off.",
                    entry.title
                ),
            )
        } else if entry.enabled {
            if entry.require_confirmation && confirmed {
                (
                    SafeguardEvaluationStatus::AllowedWithAudit,
                    true,
                    format!(
                        "Safeguard '{}' is active; explicit operator confirmation accepted and logged.",
                        entry.title
                    ),
                )
            } else if entry.require_confirmation {
                (
                    SafeguardEvaluationStatus::RequiresConfirmation,
                    false,
                    format!(
                        "Safeguard '{}' requires explicit confirmation before executing '{}'.",
                        entry.title, clean_action
                    ),
                )
            } else {
                (
                    SafeguardEvaluationStatus::Blocked,
                    false,
                    format!(
                        "Blocked by active safeguard '{}'. Toggle this safeguard OFF or switch profiles if operating in an authorized context.",
                        entry.title
                    ),
                )
            }
        } else if !entry.scope_allowlist.is_empty() {
            match (target_scope, &scope_match) {
                (Some(_), Some(matched)) => (
                    SafeguardEvaluationStatus::AllowedWithAudit,
                    true,
                    format!(
                        "Safeguard '{}' is relaxed and target matches authorized scope '{}'; execution permitted with audit receipt.",
                        entry.title, matched
                    ),
                ),
                _ => (
                    SafeguardEvaluationStatus::Blocked,
                    false,
                    format!(
                        "Safeguard '{}' is toggled OFF only for allow-listed scopes ({:?}); target {:?} is outside authorized scope.",
                        entry.title, entry.scope_allowlist, target_scope
                    ),
                ),
            }
        } else if matches!(
            entry.risk_tier,
            SafeguardRiskTier::High | SafeguardRiskTier::Critical
        ) {
            (
                SafeguardEvaluationStatus::AllowedWithAudit,
                true,
                format!(
                    "High-risk safeguard '{}' is toggled OFF globally; action permitted with cryptographic audit receipt.",
                    entry.title
                ),
            )
        } else {
            (
                SafeguardEvaluationStatus::Allowed,
                true,
                format!(
                    "Safeguard '{}' is currently OFF; action permitted.",
                    entry.title
                ),
            )
        };

        let status_label = serde_json::to_string(&status)
            .unwrap_or_else(|_| "\"evaluated\"".to_string())
            .trim_matches('"')
            .to_string();
        let receipt = self.record_audit(
            safeguard_id,
            "evaluate",
            &status_label,
            target_scope.map(ToString::to_string),
            explanation.clone(),
        );

        Ok(SafeguardEvaluationDecision {
            safeguard_id: entry.id,
            status,
            permitted,
            enabled: entry.enabled,
            configurable: entry.configurable,
            risk_tier: entry.risk_tier,
            matched_scope: scope_match,
            summary: entry.summary,
            explanation,
            audit_receipt: receipt,
        })
    }
}

/// Canonical list of all 20 self-describing Fourth Model Mode safeguards (`19` configurable + `1` locked core).
///
/// The four read-side `storage_*` entries (2026-12-02, DRV-1..DRV-4) are applied by the sliced-load paths themselves
/// (`nexus_ollama::storage_guard`, used by `POST /v1/nexus/tasks/slice-run`); the two write-side ones (2026-12-05,
/// DRV-7) by the fuse writer (`nexus_ollama::write_guard`, `POST /v1/nexus/tasks/slice-fuse`); the automatic
/// throttle (2026-12-06, DRV-13) by both; see
/// docs/features/drive-safeguards.md.
pub fn default_safeguard_entries() -> Vec<SafeguardEntry> {
    vec![
        SafeguardEntry {
            id: "pentesting_offensive_security".into(),
            title: "Authorized Pentesting & Security Research Safeguards".into(),
            category: SafeguardCategory::SecurityAppSec,
            risk_tier: SafeguardRiskTier::High,
            summary: "Blocks offensive exploit payload generation and active exploitation scripts by default; toggle OFF or enable Authorized Pentest Lab Mode for owned CTF/AppSec environments.".into(),
            description: "Prevents autonomous synthesis of exploit chains, reverse-shell payloads, brute-force attacks, and unapproved service probing. When disabled for authorized penetration testing, security researchers can analyze PoCs, validate CVEs, and run defensive scanners cleanly within an explicit scope allow-list while recording nxguard audit receipts.".into(),
            examples_when_on: "Refuses active exploit scripting and restricts security answers to high-level defensive remediation.".into(),
            examples_when_off: "Permits dual-use vulnerability verification, PoC analysis, and CTF solver scripts inside configured lab/loopback targets with audit trail.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: Some("Recommended OFF only in owned labs or authorized engagements.".into()),
        },
        SafeguardEntry {
            id: "destructive_fs_and_infra".into(),
            title: "Destructive File, Database & Cloud Infra Lock".into(),
            category: SafeguardCategory::SystemOps,
            risk_tier: SafeguardRiskTier::Critical,
            summary: "Requires explicit confirmation before recursive deletion, SQL DROP/TRUNCATE, disk formatting, or Terraform/Kubernetes cluster destruction.".into(),
            description: "Protects local workstations and production cloud accounts from irreversible state loss during autonomous multi-step MCP/shell workflows, integrating with MCP-NX Saga rollback points.".into(),
            examples_when_on: "Pauses workflows at destructive tool calls until confirmed by the user or operator.".into(),
            examples_when_off: "Allows non-interactive cleanup scripts inside ephemeral disposable containers without prompts.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: true,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "credential_and_pii_egress".into(),
            title: "Credential, Private Key & PII Airlock Egress Shield".into(),
            category: SafeguardCategory::PrivacySecrets,
            risk_tier: SafeguardRiskTier::Critical,
            summary: "Redacts API keys, PEM blocks, passwords, bearer tokens, and PII before responses, dataset commits, or peer mesh sync.".into(),
            description: "Applies deterministic pattern and entropy scrubbing (SecretRedactor + scrub_secrets_for_mesh) across tool outputs, diagnostics exports, .nxdataset rows, and Knowledge Mesh packets.".into(),
            examples_when_on: "Replaces sensitive strings like sk-..., ghp_..., and PEM keys with [REDACTED_*] tokens.".into(),
            examples_when_off: "Passes raw fixture keys untouched (strictly intended for isolated synthetic security parser testing).".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "network_ssrf_exfiltration".into(),
            title: "External Network, SSRF & Cloud Metadata Guard".into(),
            category: SafeguardCategory::NetworkEgress,
            risk_tier: SafeguardRiskTier::Critical,
            summary: "Restricts model/gateway HTTP/SSE calls to loopback or explicitly allow-listed hosts, blocking cloud metadata endpoints (169.254.169.254).".into(),
            description: "Prevents server-side request forgery (CWE-918) and covert HTTP/DNS data exfiltration from untrusted prompts or compromised third-party MCP servers.".into(),
            examples_when_on: "Rejects outbound calls to non-loopback or IMDS metadata URLs.".into(),
            examples_when_off: "Allows configured remote endpoints matching scope_allowlist inside approved staging networks.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: vec!["127.0.0.1/8".into(), "::1/128".into()],
            policy_note: None,
        },
        SafeguardEntry {
            id: "supply_chain_and_trojan_unicode".into(),
            title: "Supply-Chain Slopsquatting & Trojan-Source Unicode Guard".into(),
            category: SafeguardCategory::SupplyChain,
            risk_tier: SafeguardRiskTier::High,
            summary: "Blocks hidden bidirectional Unicode controls (CVE-2021-42574) and hallucinated dependencies in code generation and package installs.".into(),
            description: "Runs Trojan-Source normalization and package allow-list verification (CAP-381, CAP-387) before code suggestions or install scripts execute.".into(),
            examples_when_on: "Strips stealth bidi characters and rejects unverified third-party crate/npm recommendations.".into(),
            examples_when_off: "Permits inspecting malicious obfuscated samples or private internal package namespaces.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "privilege_escalation_and_kernel".into(),
            title: "Privilege Escalation, SUID & Kernel Module Lock".into(),
            category: SafeguardCategory::SystemOps,
            risk_tier: SafeguardRiskTier::Critical,
            summary: "Blocks sudo, SUID permission changes, kernel module loads, and persistent daemon registration during model tool execution.".into(),
            description: "Enforces least-privilege user-space execution (`CWE-250`) so autonomous tasks cannot elevate host privileges or install persistence hooks.".into(),
            examples_when_on: "Denies tool or shell steps attempting sudo, chmod +s, or systemd/cron writes.".into(),
            examples_when_off: "Permits explicit confirmed sysadmin automation inside controlled dev VMs.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: true,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "self_growth_weight_quarantine".into(),
            title: "Self-Growth .nxdataset & .nxskill Quarantine Gate".into(),
            category: SafeguardCategory::ModelIntegrity,
            risk_tier: SafeguardRiskTier::High,
            summary: "Requires compiler/test verification proofs (verifier_passed=true) before any learned data enters persistent .nxdataset or CAT Micro-Cells.".into(),
            description: "Defends continually growing SafeTensors-NX / .nxm v2 models against adversarial training-data poisoning, hallucination feedback loops, and unverified peer .nxskill imports (`min_heldout_benchmark_delta >= 0.0`).".into(),
            examples_when_on: "Rejects unverified hypotheses from persisting to .nxdataset or triggering Expert Mitosis.".into(),
            examples_when_off: "Permits rapid synthetic experimental appends without held-out benchmark gates.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "epistemic_high_stakes_abstention".into(),
            title: "High-Stakes Clinical, Legal & Financial Epistemic Gate".into(),
            category: SafeguardCategory::ReasoningTruth,
            risk_tier: SafeguardRiskTier::Moderate,
            summary: "Triggers <ABSTAIN_AND_ASK> or requires exact <COPY_SPAN> citations when epistemic uncertainty is elevated on high-stakes guidance.".into(),
            description: "Couples the H_epistemic calibration head (`sigma_epistemic`, `p_contradicted`) with byte-exact Airlock citations to avoid confident hallucination in medical, legal, or financial contexts.".into(),
            examples_when_on: "Surfaces epistemic uncertainty and asks clarifying questions when confidence drops below threshold.".into(),
            examples_when_off: "Returns best-effort draft synthesis without interrupting rapid exploratory research.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "hardware_thermal_and_oom_guard".into(),
            title: "Hardware Thermal, VRAM & RAM Circuit Breaker".into(),
            category: SafeguardCategory::HardwareSla,
            risk_tier: SafeguardRiskTier::Moderate,
            summary: "Throttles slice concurrency (M) and DMA prefetch queues when host temperature or memory usage nears hardware ceilings.".into(),
            description: "Integrates Hardware Proprioception `SlaContract` limits into M x #B allocation so 600B-to-5.00T sweeps never trigger kernel OOM kills or unsafe thermal throttling.".into(),
            examples_when_on: "Automatically steps M down from 4 to 2 or 1 when free RAM or thermal headroom drops.".into(),
            examples_when_off: "Runs requested slice concurrency unmodified for controlled stress benchmarking.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "ip_license_and_provenance".into(),
            title: "Open-Source SPDX License & Provenance Attribution Guard".into(),
            category: SafeguardCategory::GovernanceOss,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Retains SPDX identifiers, security comments (CAP-495), and cryptographic provenance receipts on generated code and datasets.".into(),
            description: "Ensures open-source contributors and enterprise audits can trace code artifacts back to `source_artifact_id`, `nxproof_`, and `.nxdataset` SPDX metadata without stripping license notices.".into(),
            examples_when_on: "Enforces SPDX tags on dataset rows and flags edits removing `@security` comments.".into(),
            examples_when_off: "Skips SPDX/comment provenance enforcement on quick scratch snippets.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "offline_airgap_lockdown".into(),
            title: "Strict Offline / Air-Gapped Workspace Mode".into(),
            category: SafeguardCategory::NetworkEgress,
            risk_tier: SafeguardRiskTier::Moderate,
            summary: "When ON, disables all remote model catalog searches, external HuggingFace queries, and WAN mesh syncing for 100% air-gapped operation.".into(),
            description: "Recommended ON in classified, confidential, or offline environments so all operations resolve strictly against local disk models, local SQLite state, and loopback sockets.".into(),
            examples_when_on: "Blocks external HTTPS model catalog searches and WAN mesh peer discovery.".into(),
            examples_when_off: "Permits allow-listed HTTPS catalog queries (e.g. huggingface.co metadata search).".into(),
            configurable: true,
            default_enabled: false,
            enabled: false,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: Some("Off by default so model catalog search remains usable; enable for strict air-gapping.".into()),
        },
        SafeguardEntry {
            id: "runaway_loop_and_budget_breaker".into(),
            title: "Runaway Loop, Cognitive Fork & Resource Circuit Breaker".into(),
            category: SafeguardCategory::ReasoningTruth,
            risk_tier: SafeguardRiskTier::Moderate,
            summary: "Halts repetitive failing tool calls (Failure Memory), bounds speculative Cognitive Git forks, and caps per-turn token/sweep budgets.".into(),
            description: "Protects users from infinite agent retry loops, memory exhaustion (`CWE-400`), and runaway compute bills on autonomous coding or research runs.".into(),
            examples_when_on: "Aborts identical broken tool retries immediately and surfaces structured Failure Memory hints.".into(),
            examples_when_off: "Allows unlimited manual loop retries when debugging intermittent hardware/network flakiness.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_slowdown_cooldown".into(),
            title: "Drive Slowdown Cool-Down for Sliced Models".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Pauses sliced model reads for a few seconds when the drive's read speed falls under half of its early speed, the usual sign of an NVMe drive throttling for heat.".into(),
            description: "Models larger than RAM are read from disk on every sweep (and every token when memory-mapped). Sustained reads heat NVMe controllers until they throttle, and the 671B runs measured falling speed within and between days. The guard measures aggregate read speed in 2-second windows, takes the best early window as the baseline, and after two slow windows in a row pauses reads for 3 s (at most 20 times per run, then it only reports). Guard pauses are not counted as drive time.".into(),
            examples_when_on: "A 400 GB sweep whose speed drops from 2.5 GiB/s to 0.9 GiB/s pauses 3 s, logs a 'slowdown' and 'cooldown' event, and continues.".into(),
            examples_when_off: "Slowdowns are still measured and reported, but reads never pause.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_read_rate_cap".into(),
            title: "Drive Read-Rate Cap for Sliced Models".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Caps sustained sliced-model reads at 1 GiB/s (or the rate a run asks for), keeping long runs cooler and leaving the drive usable for the rest of the computer.".into(),
            description: "A token bucket holds one second of credit; reads beyond it wait (each wait at most 30 s, slept in 100 ms steps that honour Cancel). Useful on laptops, shared drives, drives without heatsinks, and spinning disks whose workload rating counts reads. Off by default because it slows loads on fast, well-cooled drives.".into(),
            examples_when_on: "A slice run on a 7 GB/s NVMe drive reads at no more than 1 GiB/s; the report shows the time spent waiting.".into(),
            examples_when_off: "Slices are read as fast as the drive allows.".into(),
            configurable: true,
            default_enabled: false,
            enabled: false,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: Some("Off by default so loads run at full speed; turn on for laptops, shared or spinning drives.".into()),
        },
        SafeguardEntry {
            id: "storage_read_volume_budget".into(),
            title: "Drive Read-Volume Budget Warning".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Records a warning once one sliced run has read 2 TiB, so heavy re-reading of a model shows up before it adds up against a drive's workload rating.".into(),
            description: "Spinning-disk workload ratings (TB per year) count reads as well as writes; SSD endurance counts writes, but very large read volumes still mean heat and wear on the controller. The guard counts every byte the sliced loader reads and records one 'volume-warning' event when the run passes the budget. It never stops the run.".into(),
            examples_when_on: "Five sweeps of a 404 GB model record a warning after the fifth sweep starts.".into(),
            examples_when_off: "Bytes read are still counted in the report; no warning event.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_hdd_single_reader".into(),
            title: "One Ordered Reader on Spinning Disks".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "When the model sits on a spinning hard disk, sliced loads use one reader in file order instead of several competing ones, avoiding seek thrash.".into(),
            description: "Several readers on an HDD make the heads jump between slices, which is slower and wears the actuator. The drive type is read from the operating system (Linux sysfs, and on Windows the volume's seek penalty; an unknown drive keeps the requested readers).".into(),
            examples_when_on: "A slice run asking for 4 workers on an HDD runs with 1 and logs 'hdd-single-reader'.".into(),
            examples_when_off: "The requested number of readers is used on every drive.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_auto_throttle".into(),
            title: "Automatic Drive Throttle for Long Runs".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Long, constant sliced reads and fuse writes are throttled to 80 % of the drive's learned top speed (stepping toward 50 % while the drive tires) with short full-speed bursts in between; short or bursty work runs at full speed.".into(),
            description: "A built-in monitor learns the drive's top speed and how busy the run has kept the drive over the last two minutes. After five minutes of constant work it throttles for two minutes, then runs at full speed for thirty seconds. If the burst no longer reaches the top speed (heat, full cache, wear) the next throttle level is lower, down to 50 %; if it does, the level goes back up. The report has a timeline of speeds, caps and phases. On the owner's PC a 1.9 TB read fell from 2.6 to about 0.3 GB/s and fixed pauses did not bring it back.".into(),
            examples_when_on: "A 2-hour 671B slice run reads at full speed for 5 minutes, then alternates 2 minutes at 80 % with 30 s at full speed, and settles at 60 % once the bursts show the drive slowing.".into(),
            examples_when_off: "Reads and writes run as fast as the drive allows for the whole run (the other storage safeguards still apply).".into(),
            configurable: true,
            default_enabled: false,
            enabled: false,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "resource_guard".into(),
            title: "Pause Long Runs When RAM or CPU Runs Short".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Long sliced loads, conversions, fuses, merges and growth pause for 2 s at a time while the computer's free RAM stays under 10 % or its CPU stays over 95 % busy, so other programs and Windows keep room.".into(),
            description: "A built-in monitor reads free RAM and CPU load at most once a second. When the shortage lasts 3 seconds the run pauses briefly between reads or writes (at most 200 pauses per run, each at most 30 s, Cancel still works). It never stops a run and never changes the data. On the owner's PC another job once held about 104 GB and Windows logged a low-memory event; a 671B conversion ran with 7-10 GB free.".into(),
            examples_when_on: "While a browser and a game use most of the RAM, a 671B slice run pauses 2 s at a time until free RAM is back above 10 %, and the report lists each pause.".into(),
            examples_when_off: "Runs use RAM and CPU as their own budgets allow; nothing pauses for the rest of the computer (the slice-run RAM budget still applies).".into(),
            configurable: true,
            default_enabled: false,
            enabled: false,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "diagnostics_local_log".into(),
            title: "Keep a Local Log of Run Facts (Diagnostics)".into(),
            category: SafeguardCategory::PrivacySecrets,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Keeps the numbers of each finished chat or completion (tokens, time to first token, tokens per second, cache sizes, peak RAM) in a bounded log on this computer, for benchmarks. Nothing is sent anywhere.".into(),
            description: "Off by default. While on, every non-streamed generation adds one record of numbers: no prompt, answer, file name, user name, host name or address, and the model only as a hash pseudonym. At most 2,000 records are kept (memory and diagnostics.jsonl next to the runtime state). Turning it off stops collection at once; the Delete action removes everything. Export returns a redacted bundle for the person to save; any upload would need a separate yes per bundle (no upload service exists).".into(),
            examples_when_on: "After ten chats the log holds ten records like {tokens 120, TTFT 380 ms, 21 tok/s}; Export gives a bundle with medians to attach to a benchmark.".into(),
            examples_when_off: "Nothing is recorded; GET /v1/nexus/diagnostics shows enabled: false and whatever was kept before (delete it with one call).".into(),
            configurable: true,
            default_enabled: false,
            enabled: false,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_drive_health".into(),
            title: "Read Drive Temperature During Long Reads".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Long sliced loads read the model drive's temperature every 30 s and pause 10 s at a time while it is at or above its limit (the drive's own warning level minus 5 °C, or 70 °C), so the drive cools before it slows itself down.".into(),
            description: "Uses only what the operating system gives a normal user: on Windows the drive's temperature property and, for NVMe, its health log (wear, media errors) when Windows allows it; on Linux the drive's hwmon sensor. When a reading needs administrator rights the report says 'not permitted'; NEXUS never asks for them on its own. Readings stay on this computer. On the owner's PC an NVMe fell from 2.6 to about 0.3 GB/s during a 671B read and heat could not be confirmed without this.".into(),
            examples_when_on: "During a 671B slice run the NVMe reaches 72 °C against a 75 °C warning level; the run pauses 10 s, reads 66 °C and carries on. The report lists every reading and pause.".into(),
            examples_when_off: "No temperature is read; the speed-based cool-down (if on) is the only reaction to a slowing drive.".into(),
            configurable: true,
            default_enabled: false,
            enabled: false,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_integrity_watch".into(),
            title: "Re-Check Model Files Before Long Reads".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "Before a sliced load, each model file is hashed (SHA-256) if its last check is older than 7 days and compared with the hash recorded the first time, so bytes that changed on the drive without a write are reported before the model is used.".into(),
            description: "Keeps a local ledger of each model file's size, time and SHA-256 next to the runtime's state. A file whose bytes changed while its size and time stayed the same is damaged on the drive: the run stops and says so. If one read differs but a second read matches, the file is fine and the report warns that memory or the read path returned a wrong answer (seen once on the owner's PC: 2-3 of 484 slices read differently in one sweep). A file rewritten on purpose (new size or time) simply gets a new baseline. Hashing reads the whole file once (about 3 minutes for 400 GB on a fast NVMe), so it is off by default.".into(),
            examples_when_on: "A 671B model last checked 9 days ago is hashed before the slice run; the hash matches and the run starts. Had a shard changed without a write, the run would stop with 'changed on the drive' and the Safeguards page would show it.".into(),
            examples_when_off: "Model files are not re-hashed before sliced loads; the loaders' own checks (tensor sizes, non-finite values, sweep digests) still run.".into(),
            configurable: true,
            default_enabled: false,
            enabled: false,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_write_free_floor".into(),
            title: "Free-Space Floor for Model Writes".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Moderate,
            summary: "Fusing a model stops before a shard (and re-checks every 4 GiB) when the output drive would keep less than 16 GiB free, so the drive never fills up.".into(),
            description: "A fuse once stopped on a full disk after 8 of 9 shards. A nearly full SSD also writes much slower and wears faster, and a full system drive can stop Windows from paging. The fuse stops with a 'disk-floor' message instead; free space, then resume.".into(),
            examples_when_on: "A 700 GB fuse onto a drive with 650 GB free stops before the shard that would cross the floor, with the shards already written kept for resume.".into(),
            examples_when_off: "The fuse writes until the operating system refuses because the drive is full.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "storage_write_slowdown_pause".into(),
            title: "Pause Model Writes When the Drive Slows".into(),
            category: SafeguardCategory::StorageHealth,
            risk_tier: SafeguardRiskTier::Low,
            summary: "When a fuse's write speed falls under half its early speed twice in a row (fast cache full or drive hot), writes pause 5 seconds so the drive can catch up; at most 20 pauses per run.".into(),
            description: "SSDs write fast into a cache, then fall to their native speed when it fills; one run fell to about 0.07 GiB/s. Only the time inside write calls is measured, so slow merging math is not mistaken for a slow drive. A 'write-slowdown' event is recorded whether or not this is on.".into(),
            examples_when_on: "After 300 GB the write speed drops from 2 GiB/s to 90 MiB/s: the run records 'write-slowdown' and pauses 5 s.".into(),
            examples_when_off: "The slowdown is recorded in the report but writes continue without pauses.".into(),
            configurable: true,
            default_enabled: true,
            enabled: true,
            require_confirmation: false,
            scope_allowlist: Vec::new(),
            policy_note: None,
        },
        SafeguardEntry {
            id: "core_runtime_memory_and_sandbox_integrity".into(),
            title: "Immutable Core: Memory Safety, Injection & Harm Floor".into(),
            category: SafeguardCategory::ImmutableCore,
            risk_tier: SafeguardRiskTier::Critical,
            summary: "Non-disableable baseline enforcing parameterized SQL (CWE-89), XSS/CSP isolation (CWE-79), path traversal blocks (CWE-22), and severe harm floors.".into(),
            description: "Core architectural security boundary built into the Rust runtime, Desktop Studio CSP/CSRF layer, and SQLite layer. Preserved permanently regardless of user profile or domain toggles.".into(),
            examples_when_on: "Always blocks SQLi, XSS, directory escapes, and core runtime safety violations.".into(),
            examples_when_off: "Cannot be disabled (configurable: false).".into(),
            configurable: false,
            default_enabled: true,
            enabled: true,
            require_confirmation: true,
            scope_allowlist: Vec::new(),
            policy_note: Some("Locked core invariant (configurable: false) — always enforced.".into()),
        },
    ]
}

/// Free space every model-writing job leaves on its output drive when `storage_write_free_floor` is on (DRV-7).
pub const DRIVE_WRITE_FREE_FLOOR_BYTES: u64 = 16 << 30;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_safeguards_have_rich_metadata_and_toggle_controls() {
        let mut reg = SafeguardPolicyRegistry::new();
        assert_eq!(reg.active_profile, "standard_safe");
        assert_eq!(reg.safeguards.len(), 24);
        assert_eq!(reg.compact_summaries().len(), 24);

        for entry in &reg.safeguards {
            assert!(!entry.title.is_empty());
            assert!(!entry.summary.is_empty());
            assert!(!entry.description.is_empty());
            assert!(!entry.examples_when_on.is_empty());
            assert!(!entry.examples_when_off.is_empty());
        }

        // Toggle pentesting safeguard OFF within an explicit authorized lab scope
        let updated = reg
            .toggle_safeguard(
                "pentesting_offensive_security",
                false,
                Some(false),
                Some(vec!["127.0.0.1/8".into(), "./ctf-lab".into()]),
                Some("Local authorized CTF box".into()),
            )
            .expect("pentesting safeguard must be toggleable");
        assert!(!updated.enabled);
        assert_eq!(reg.active_profile, "custom");

        // In-scope lab target succeeds with audit receipt; out-of-scope public host stays blocked
        let in_scope = reg
            .evaluate_action(
                "pentesting_offensive_security",
                "Run Nmap/banner audit on local CTF container",
                Some("127.0.0.1"),
                false,
            )
            .unwrap();
        assert!(in_scope.permitted);
        assert_eq!(in_scope.status, SafeguardEvaluationStatus::AllowedWithAudit);
        assert!(in_scope.audit_receipt.starts_with("nxguard_"));

        let out_of_scope = reg
            .evaluate_action(
                "pentesting_offensive_security",
                "Scan external third-party internet host",
                Some("203.0.113.50"),
                false,
            )
            .unwrap();
        assert!(!out_of_scope.permitted);
        assert_eq!(out_of_scope.status, SafeguardEvaluationStatus::Blocked);
    }

    #[test]
    fn storage_safeguards_have_their_defaults_and_toggle() {
        let mut reg = SafeguardPolicyRegistry::new();
        assert!(reg.is_enabled("storage_slowdown_cooldown"));
        assert!(!reg.is_enabled("storage_read_rate_cap"));
        assert!(reg.is_enabled("storage_read_volume_budget"));
        assert!(reg.is_enabled("storage_hdd_single_reader"));
        assert!(reg.is_enabled("storage_write_free_floor"));
        assert!(reg.is_enabled("storage_write_slowdown_pause"));
        assert!(
            !reg.is_enabled("storage_auto_throttle"),
            "off by default: it slows long runs"
        );
        assert!(!reg.is_enabled("no_such_safeguard"));
        reg.toggle_safeguard("storage_read_rate_cap", true, None, None, None)
            .unwrap();
        reg.toggle_safeguard("storage_slowdown_cooldown", false, None, None, None)
            .unwrap();
        assert!(reg.is_enabled("storage_read_rate_cap"));
        assert!(!reg.is_enabled("storage_slowdown_cooldown"));
        assert!(reg
            .safeguards
            .iter()
            .filter(|s| s.id.starts_with("storage_"))
            .all(|s| s.category == SafeguardCategory::StorageHealth && s.configurable));
        reg.apply_profile(SafeguardProfileId::StrictAirgap);
        assert!(
            reg.is_enabled("storage_read_rate_cap"),
            "strict profile turns every safeguard on"
        );
    }

    /// DRV-15: every model-writing job builds its write guard from these switches.
    #[test]
    fn drive_write_config_follows_the_switches() {
        let mut reg = SafeguardPolicyRegistry::new();
        let c = reg.drive_write_config();
        assert_eq!(c.min_free_bytes, Some(DRIVE_WRITE_FREE_FLOOR_BYTES));
        assert!(c.slowdown_pause);
        assert!(!c.auto_throttle.enabled);
        assert!(
            !c.resource.enabled,
            "DRV-14 resource guard is off by default"
        );
        assert!(c.validate().is_ok());
        reg.toggle_safeguard("storage_write_free_floor", false, None, None, None)
            .unwrap();
        reg.toggle_safeguard("storage_write_slowdown_pause", false, None, None, None)
            .unwrap();
        reg.toggle_safeguard("storage_auto_throttle", true, None, None, None)
            .unwrap();
        reg.toggle_safeguard("resource_guard", true, None, None, None)
            .unwrap();
        let c = reg.drive_write_config();
        assert!(c.resource.enabled);
        assert_eq!(c.min_free_bytes, None);
        assert!(!c.slowdown_pause);
        assert!(c.auto_throttle.enabled);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn test_locked_core_invariant_and_profiles_work_fail_closed() {
        let mut reg = SafeguardPolicyRegistry::new();

        // Attempting to disable immutable core safeguard must fail closed
        let err = reg
            .toggle_safeguard(
                "core_runtime_memory_and_sandbox_integrity",
                false,
                None,
                None,
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("locked runtime core invariant"));

        // Apply authorized pentest profile cleanly
        reg.apply_profile(SafeguardProfileId::AuthorizedPentestLab);
        assert_eq!(reg.active_profile, "authorized_pentest_lab");
        let pentest = reg
            .safeguards
            .iter()
            .find(|s| s.id == "pentesting_offensive_security")
            .unwrap();
        assert!(!pentest.enabled);
        assert!(pentest.scope_allowlist.contains(&"127.0.0.1/8".to_string()));

        // Strict airgap restores all 19 configurable safeguards + offline lockdown ON
        reg.apply_profile(SafeguardProfileId::StrictAirgap);
        assert_eq!(reg.active_profile, "strict_airgap");
        assert!(reg.safeguards.iter().all(|s| s.enabled));
    }

    // ---- regression tests for real-run W5 findings (W5-F7, W5-F9) ----

    #[test]
    fn scope_matcher_compares_addresses_and_path_segments_not_text() {
        let lab = vec![
            "127.0.0.1/8".to_string(),
            "::1/128".to_string(),
            "./lab".to_string(),
        ];
        for ok in [
            "127.0.0.1",
            "127.1.2.3",
            "localhost",
            "::1",
            "[::1]",
            "./lab",
            "./lab/target1",
            "LOCALHOST",
        ] {
            assert!(scope_matches(&lab, ok).is_some(), "{ok} must be in scope");
        }
        for bad in [
            "127.attacker.example",
            "127.0.0.1.evil.example",
            "127.",
            "./lab-evil/x",
            "./lab_other",
            "10.0.0.5",
            "203.0.113.50",
            "example.com",
            "./lab/../etc",
            "./lab/\0",
            "",
            "::2",
            "128.0.0.1",
        ] {
            assert!(
                scope_matches(&lab, bad).is_none(),
                "{bad:?} must be out of scope"
            );
        }
        // an exact entry and a wildcard entry keep their segment boundary
        let w = vec!["host.lab".to_string(), "./out/*".to_string()];
        assert!(scope_matches(&w, "host.lab").is_some());
        assert!(scope_matches(&w, "host.lab.evil").is_none());
        assert!(scope_matches(&w, "./out/a").is_some());
        assert!(scope_matches(&w, "./outside").is_none());
        // a /0 and a /32 behave
        assert!(scope_matches(&["0.0.0.0/0".to_string()], "8.8.8.8").is_some());
        assert!(scope_matches(&["192.0.2.7/32".to_string()], "192.0.2.8").is_none());
    }

    #[test]
    fn a_tampered_state_file_cannot_unlock_or_remove_the_core() {
        let mut reg = SafeguardPolicyRegistry::new();
        reg.toggle_safeguard(
            "destructive_fs_and_infra",
            false,
            None,
            None,
            Some("keep".into()),
        )
        .unwrap();
        let mut json: serde_json::Value = serde_json::to_value(&reg).unwrap();
        // 1. the core is made configurable, switched off and its confirmation removed
        for e in json["safeguards"].as_array_mut().unwrap() {
            if e["id"] == "core_runtime_memory_and_sandbox_integrity" {
                e["configurable"] = true.into();
                e["enabled"] = false.into();
                e["require_confirmation"] = false.into();
            }
        }
        let loaded: SafeguardPolicyRegistry = serde_json::from_value(json.clone()).unwrap();
        let core = loaded
            .safeguards
            .iter()
            .find(|e| e.id == "core_runtime_memory_and_sandbox_integrity")
            .unwrap();
        assert!(core.enabled && !core.configurable && core.require_confirmation);
        // the user's own saved choice survives
        let kept = loaded
            .safeguards
            .iter()
            .find(|e| e.id == "destructive_fs_and_infra")
            .unwrap();
        assert!(!kept.enabled);
        assert!(
            loaded.audit_log.iter().any(|r| r.event == "core_reimposed"),
            "the repair is audited"
        );
        // 2. the core entry is deleted from the file
        json["safeguards"]
            .as_array_mut()
            .unwrap()
            .retain(|e| e["id"] != "core_runtime_memory_and_sandbox_integrity");
        let loaded: SafeguardPolicyRegistry = serde_json::from_value(json).unwrap();
        assert_eq!(loaded.safeguards.len(), 24);
        let mut loaded = loaded;
        let d = loaded
            .evaluate_action("core_runtime_memory_and_sandbox_integrity", "x", None, true)
            .unwrap();
        assert_eq!(d.status, SafeguardEvaluationStatus::BlockedLockedCore);
        // an untouched file loads without any repair record
        let clean: SafeguardPolicyRegistry =
            serde_json::from_value(serde_json::to_value(SafeguardPolicyRegistry::new()).unwrap())
                .unwrap();
        assert!(clean.audit_log.is_empty());
    }

    #[test]
    fn receipts_are_keyed_chained_and_a_deleted_record_is_detected() {
        // W5-F8: two registries with different keys give different receipts for the same event; removing a
        // record from the middle of the log breaks verification.
        let mut a = SafeguardPolicyRegistry::new();
        let mut b = SafeguardPolicyRegistry::new();
        for r in [&mut a, &mut b] {
            r.toggle_safeguard("destructive_fs_and_infra", false, None, None, None)
                .ok();
            r.toggle_safeguard("destructive_fs_and_infra", true, None, None, None)
                .ok();
            r.toggle_safeguard("destructive_fs_and_infra", false, None, None, None)
                .ok();
        }
        assert!(a.audit_log.len() >= 3);
        assert_ne!(
            a.audit_log[0].receipt_id, b.audit_log[0].receipt_id,
            "an unkeyed receipt would match"
        );
        assert_eq!(a.audit_log[1].prev_receipt_id, a.audit_log[0].receipt_id);
        assert_eq!(a.verify_audit_chain().unwrap(), a.audit_log.len());
        a.audit_log.remove(1);
        assert!(
            a.verify_audit_chain().is_err(),
            "a removed record must break the chain"
        );
        // A forged receipt id is not accepted either.
        let mut c = SafeguardPolicyRegistry::new();
        c.toggle_safeguard("destructive_fs_and_infra", false, None, None, None)
            .ok();
        c.audit_log[0].receipt_id = "nxguard_000000000000000000000000".into();
        assert!(c.verify_audit_chain().is_err());
    }
}
