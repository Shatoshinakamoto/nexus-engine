//! File: crates/nexus-mesh/src/config.rs
//!
//! Purpose: the declarative `nexus-mesh.toml` (`CAP-201`) with sync windows and bandwidth limits
//! (`CAP-220`), selective subscriptions (`CAP-224`), the raw-conversation switch (`CAP-208`) and
//! the quarantine bounds (`CAP-209`). One file describes node identity, the pinned cluster CA,
//! transport, static peers, namespaces with their own peer allow-lists, airlock egress rules and
//! quarantine ingress gates.
//!
//! Example (all keys documented in `docs/configuration/nexus-mesh-toml.md`):
//! ```toml
//! enabled = true
//! [node]
//! label = "workstation"
//! trusted_cluster_ca_pubkey = "<64 hex>"
//! [transport]
//! kind = "quic_tls13"
//! bind_addr = "127.0.0.1:19443"
//! [[peers]]
//! node_pubkey = "<64 hex>"
//! addr = "192.0.2.10:19443"
//! [namespaces.team-security-core]
//! peers = ["<64 hex>"]
//! subscribe_tags = ["rust", "cwe"]
//! ```
//!
//! Trust boundary: the file is owner-controlled, but it is still parsed strictly: unknown keys,
//! bad hex, bad names and out-of-range numbers are refused (CWE-20), so a typo can never turn a
//! control off silently.
//!
//! Security controls:
//! - Off by default (`enabled = false`), deny-by-default namespaces (NIST CM-7, AC-3).
//! - The airlock scrubber and secret scan cannot be switched off: `false` is refused
//!   (`airlock_mandatory`, CAP-207 "mandatory").
//! - No secret values live in this file: the namespace master key comes from the environment or
//!   a 0600 key file (CWE-798, CWE-312).
//! - Bounded counts (peers <= 1024, namespaces <= 64, tags <= 64) (CWE-400).
//!
//! Dependencies: toml, serde, serde_json.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{parse_hex, MeshError, Result};

/// Largest config file accepted (256 KiB).
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
/// Hard cap for a `.nxskill` capsule (50 MiB, the encyclopedia's upper bound).
pub const MAX_CAPSULE_BYTES: u64 = 50 * 1024 * 1024;

/// The whole `nexus-mesh.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    /// Master switch. Default false: nothing listens, syncs or exports.
    #[serde(default)]
    pub enabled: bool,
    /// This node.
    pub node: NodeSection,
    /// Transport settings.
    #[serde(default)]
    pub transport: TransportSection,
    /// Static / LAN peers.
    #[serde(default)]
    pub peers: Vec<PeerEntry>,
    /// Namespaces by name.
    #[serde(default)]
    pub namespaces: BTreeMap<String, NamespaceSection>,
    /// Egress rules.
    #[serde(default)]
    pub airlock: AirlockSection,
    /// Ingress gate.
    #[serde(default)]
    pub quarantine: QuarantineSection,
    /// Replication schedule and bandwidth.
    #[serde(default)]
    pub sync: SyncSection,
    /// Cross-tenant privacy.
    #[serde(default)]
    pub privacy: PrivacySection,
}

/// `[node]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    /// Display label (<= 64 chars).
    #[serde(default = "default_label")]
    pub label: String,
    /// The team's offline cluster CA public key (64 hex).
    pub trusted_cluster_ca_pubkey: String,
    /// Maximum guest grant lifetime in hours (1..=168, default 8).
    #[serde(default = "default_guest_hours")]
    pub max_guest_hours: u32,
    /// How the namespace master key is kept: `file` (0600 key file, default) or `tpm` (sealed in
    /// the TPM 2.0, CAP-236; needs the `tpm` build feature on Windows, otherwise fails closed).
    #[serde(default = "default_key_protection")]
    pub key_protection: String,
}

fn default_key_protection() -> String {
    "file".into()
}

fn default_label() -> String {
    "nexus-node".into()
}
fn default_guest_hours() -> u32 {
    8
}

/// `[transport]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportSection {
    /// Transport kind. Allowed: `noise_ik` (Noise_IK_25519_ChaChaPoly_SHA256 over TCP with an
    /// Ed25519 channel binding, transport.rs) and `quic_tls13` (mutual TLS 1.3, the swarm stack).
    #[serde(default = "default_transport")]
    pub kind: String,
    /// Listen address. Default loopback only.
    #[serde(default = "default_bind")]
    pub bind_addr: String,
}

impl Default for TransportSection {
    fn default() -> Self {
        Self {
            kind: default_transport(),
            bind_addr: default_bind(),
        }
    }
}

fn default_transport() -> String {
    "quic_tls13".into()
}
fn default_bind() -> String {
    "127.0.0.1:19443".into()
}

/// One `[[peers]]` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerEntry {
    /// Peer public key (64 hex).
    pub node_pubkey: String,
    /// `host:port`; optional for peers only reached by bundles.
    #[serde(default)]
    pub addr: Option<String>,
    /// Display label.
    #[serde(default)]
    pub label: Option<String>,
    /// The peer's X25519 Noise static public key (64 hex). Required to dial the peer with
    /// `noise_ik` (the IK pattern needs the responder's static key up front).
    #[serde(default)]
    pub noise_pubkey: Option<String>,
}

/// `[namespaces.<name>]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceSection {
    /// Peer public keys allowed in this namespace (each must also be in `[[peers]]`).
    #[serde(default)]
    pub peers: Vec<String>,
    /// Pull only rows / cells carrying one of these tags; empty = all (`CAP-224`).
    #[serde(default)]
    pub subscribe_tags: Vec<String>,
    /// Whether this node may export (publish) from the namespace. Default false.
    #[serde(default)]
    pub allow_export: bool,
    /// Whether exports leave the tenant (cross-org pool); then a DP receipt is required.
    #[serde(default)]
    pub cross_tenant: bool,
}

/// `[airlock]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AirlockSection {
    /// Must stay true (mandatory scrubber).
    #[serde(default = "yes")]
    pub require_pii_scrub: bool,
    /// Must stay true (mandatory secret + entropy scan).
    #[serde(default = "yes")]
    pub require_secret_entropy_scan: bool,
    /// Shannon entropy threshold in bits per char (3.0..=5.5, default 4.0).
    #[serde(default = "default_entropy")]
    pub entropy_threshold_bits: f64,
    /// Refuse raw chat transcripts (`CAP-208`); must stay true.
    #[serde(default = "yes")]
    pub block_raw_conversation_logs: bool,
    /// Replace quoted string literals in code rows (lexical, not a full AST).
    #[serde(default = "yes")]
    pub strip_code_literals: bool,
    /// Workspace roots rewritten to `<workspace>` before export.
    #[serde(default)]
    pub workspace_roots: Vec<String>,
}

impl Default for AirlockSection {
    fn default() -> Self {
        Self {
            require_pii_scrub: true,
            require_secret_entropy_scan: true,
            entropy_threshold_bits: default_entropy(),
            block_raw_conversation_logs: true,
            strip_code_literals: true,
            workspace_roots: Vec::new(),
        }
    }
}

fn yes() -> bool {
    true
}
fn default_entropy() -> f64 {
    4.0
}

/// `[quarantine]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineSection {
    /// Minimum held-out benchmark delta measured locally (default 0.0: no regression).
    #[serde(default)]
    pub min_heldout_benchmark_delta: f64,
    /// Maximum perplexity regression (default 0.002).
    #[serde(default = "default_ppl")]
    pub max_perplexity_regression: f64,
    /// Trust below which a peer's imports are refused (0.0..=1.0, default 0.2) (`CAP-221`).
    #[serde(default = "default_min_trust")]
    pub min_peer_trust: f64,
}

impl Default for QuarantineSection {
    fn default() -> Self {
        Self {
            min_heldout_benchmark_delta: 0.0,
            max_perplexity_regression: default_ppl(),
            min_peer_trust: default_min_trust(),
        }
    }
}

fn default_ppl() -> f64 {
    0.002
}
fn default_min_trust() -> f64 {
    0.2
}

/// `[sync]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SyncSection {
    /// Windows like `"02:00-06:00"` (local time, may wrap midnight). Empty = always.
    #[serde(default)]
    pub windows: Vec<String>,
    /// Bandwidth cap in kilobits per second; 0 = unlimited.
    #[serde(default)]
    pub max_kbps: u32,
    /// Interface kinds allowed (`lan`, `vpn`, `any`). Empty = `lan`.
    #[serde(default)]
    pub interfaces: Vec<String>,
    /// Largest number of rows accepted in one delta (default 10 000, max 1 000 000).
    #[serde(default)]
    pub max_delta_rows: Option<u32>,
}

/// `[privacy]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacySection {
    /// Largest DP epsilon accepted on cross-tenant exports (0 < e <= 16, default 8).
    #[serde(default = "default_eps")]
    pub max_epsilon: f64,
}

impl Default for PrivacySection {
    fn default() -> Self {
        Self {
            max_epsilon: default_eps(),
        }
    }
}

fn default_eps() -> f64 {
    8.0
}

/// Validates a namespace name: `[a-z0-9][a-z0-9-]{0,62}`.
pub fn validate_namespace_name(name: &str) -> Result<()> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
    if ok {
        Ok(())
    } else {
        Err(MeshError("bad_namespace_name"))
    }
}

/// Validates a tag: `[a-z0-9][a-z0-9_.+-]{0,31}`.
pub fn validate_tag(tag: &str) -> Result<()> {
    let b = tag.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'+' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(MeshError("bad_tag"))
    }
}

/// A parsed sync window in minutes of the day; `start > end` wraps midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncWindow {
    /// Start minute (0..1440).
    pub start: u16,
    /// End minute (0..1440), exclusive.
    pub end: u16,
}

impl SyncWindow {
    /// Parses `HH:MM-HH:MM`.
    pub fn parse(s: &str) -> Result<Self> {
        let (a, b) = s.split_once('-').ok_or(MeshError("bad_window"))?;
        let p = |t: &str| -> Result<u16> {
            let (h, m) = t.trim().split_once(':').ok_or(MeshError("bad_window"))?;
            if h.len() != 2 || m.len() != 2 {
                return Err(MeshError("bad_window"));
            }
            let h: u16 = h.parse().map_err(|_| MeshError("bad_window"))?;
            let m: u16 = m.parse().map_err(|_| MeshError("bad_window"))?;
            if h > 23 || m > 59 {
                return Err(MeshError("bad_window"));
            }
            Ok(h * 60 + m)
        };
        let (start, end) = (p(a)?, p(b)?);
        if start == end {
            return Err(MeshError("bad_window"));
        }
        Ok(Self { start, end })
    }

    /// True when `minute_of_day` is inside the window.
    pub fn contains(&self, minute_of_day: u16) -> bool {
        if self.start < self.end {
            minute_of_day >= self.start && minute_of_day < self.end
        } else {
            minute_of_day >= self.start || minute_of_day < self.end
        }
    }
}

impl MeshConfig {
    /// Parses and validates TOML text.
    ///
    /// Errors: `config_too_large`, `config_parse` (syntax or unknown key; the parser message is
    /// not echoed because it can quote file content), and the validation codes of
    /// [`MeshConfig::validate`].
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(MeshError("config_too_large"));
        }
        let cfg: Self = toml::from_str(text).map_err(|_| MeshError("config_parse"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads and parses a file.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let meta = std::fs::metadata(path).map_err(|_| MeshError("config_missing"))?;
        if meta.len() as usize > MAX_CONFIG_BYTES {
            return Err(MeshError("config_too_large"));
        }
        let text = std::fs::read_to_string(path).map_err(|_| MeshError("config_unreadable"))?;
        Self::parse(&text)
    }

    /// Validates every field (see module docs).
    pub fn validate(&self) -> Result<()> {
        let _: [u8; 32] = parse_hex(&self.node.trusted_cluster_ca_pubkey)
            .map_err(|_| MeshError("bad_ca_pubkey"))?;
        if self.node.label.chars().count() > 64 {
            return Err(MeshError("bad_label"));
        }
        if !matches!(self.node.key_protection.as_str(), "file" | "tpm") {
            return Err(MeshError("bad_key_protection"));
        }
        if !(1..=168).contains(&self.node.max_guest_hours) {
            return Err(MeshError("bad_guest_hours"));
        }
        match self.transport.kind.as_str() {
            // SECURITY: allow-list of transports; both authenticate both ends (NIST IA-3).
            "quic_tls13" | "noise_ik" => {}
            _ => return Err(MeshError("bad_transport")),
        }
        self.transport
            .bind_addr
            .parse::<std::net::SocketAddr>()
            .map_err(|_| MeshError("bad_bind_addr"))?;
        if self.peers.len() > 1024 {
            return Err(MeshError("too_many_peers"));
        }
        let mut known = std::collections::BTreeSet::new();
        for p in &self.peers {
            let _: [u8; 32] =
                parse_hex(&p.node_pubkey).map_err(|_| MeshError("bad_peer_pubkey"))?;
            if let Some(n) = &p.noise_pubkey {
                let _: [u8; 32] = parse_hex(n).map_err(|_| MeshError("bad_peer_noise_pubkey"))?;
            }
            if !known.insert(p.node_pubkey.clone()) {
                return Err(MeshError("duplicate_peer"));
            }
            if let Some(a) = &p.addr {
                a.parse::<std::net::SocketAddr>()
                    .map_err(|_| MeshError("bad_peer_addr"))?;
            }
        }
        if self.namespaces.len() > 64 {
            return Err(MeshError("too_many_namespaces"));
        }
        for (name, ns) in &self.namespaces {
            validate_namespace_name(name)?;
            if ns.subscribe_tags.len() > 64 {
                return Err(MeshError("too_many_tags"));
            }
            for t in &ns.subscribe_tags {
                validate_tag(t)?;
            }
            for p in &ns.peers {
                // SECURITY: a namespace may only name peers declared in [[peers]], so one typo
                // cannot grant an unknown key (deny by default, AC-3).
                if !known.contains(p) {
                    return Err(MeshError("namespace_peer_unknown"));
                }
            }
        }
        let a = &self.airlock;
        if !a.require_pii_scrub || !a.require_secret_entropy_scan || !a.block_raw_conversation_logs
        {
            return Err(MeshError("airlock_mandatory"));
        }
        if !(3.0..=5.5).contains(&a.entropy_threshold_bits) {
            return Err(MeshError("bad_entropy_threshold"));
        }
        if a.workspace_roots.len() > 32
            || a.workspace_roots
                .iter()
                .any(|r| r.is_empty() || r.len() > 512)
        {
            return Err(MeshError("bad_workspace_roots"));
        }
        let q = &self.quarantine;
        if !q.min_heldout_benchmark_delta.is_finite()
            || !q.max_perplexity_regression.is_finite()
            || q.max_perplexity_regression < 0.0
            || !(0.0..=1.0).contains(&q.min_peer_trust)
        {
            return Err(MeshError("bad_quarantine"));
        }
        if self.sync.windows.len() > 16 {
            return Err(MeshError("too_many_windows"));
        }
        for w in &self.sync.windows {
            SyncWindow::parse(w)?;
        }
        for i in &self.sync.interfaces {
            if !matches!(i.as_str(), "lan" | "vpn" | "any") {
                return Err(MeshError("bad_interface"));
            }
        }
        if let Some(n) = self.sync.max_delta_rows {
            if n == 0 || n > 1_000_000 {
                return Err(MeshError("bad_max_delta_rows"));
            }
        }
        if !(self.privacy.max_epsilon > 0.0 && self.privacy.max_epsilon <= 16.0) {
            return Err(MeshError("bad_max_epsilon"));
        }
        Ok(())
    }

    /// The pinned CA key.
    pub fn ca_pubkey(&self) -> [u8; 32] {
        // Validated in `validate`.
        parse_hex(&self.node.trusted_cluster_ca_pubkey).unwrap_or([0u8; 32])
    }

    /// Parsed sync windows.
    pub fn windows(&self) -> Vec<SyncWindow> {
        self.sync
            .windows
            .iter()
            .filter_map(|w| SyncWindow::parse(w).ok())
            .collect()
    }

    /// True when replication may run at `minute_of_day` (`CAP-220`). No windows = always.
    pub fn sync_allowed_at(&self, minute_of_day: u16) -> bool {
        let w = self.windows();
        w.is_empty() || w.iter().any(|w| w.contains(minute_of_day))
    }

    /// Row cap per delta.
    pub fn max_delta_rows(&self) -> usize {
        self.sync.max_delta_rows.unwrap_or(10_000) as usize
    }

    /// True when `peer_hex` may access `namespace` (deny by default, `CAP-203`).
    pub fn peer_allowed(&self, namespace: &str, peer_hex: &str) -> bool {
        let ok = self
            .namespaces
            .get(namespace)
            .is_some_and(|ns| ns.peers.iter().any(|p| p == peer_hex));
        // Live ACL decision (1 allowed / 0 denied) for the telemetry stream; namespace name only.
        crate::telemetry::emit(
            "mesh.acl",
            namespace,
            crate::telemetry::Kind::Epistemic,
            f64::from(u8::from(ok)),
            Some(1.0),
            true,
        );
        ok
    }

    /// True when a row with `tags` matches the namespace subscription (`CAP-224`).
    pub fn subscribed(&self, namespace: &str, tags: &[String]) -> bool {
        match self.namespaces.get(namespace) {
            None => false,
            Some(ns) if ns.subscribe_tags.is_empty() => true,
            Some(ns) => tags.iter().any(|t| ns.subscribe_tags.contains(t)),
        }
    }

    /// SHA-256 of the canonical JSON form; nodes compare it to detect config drift and it is
    /// bound into audit events (provenance binding, `CAP-1185`).
    pub fn digest_hex(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(crate::sha256(&[b"nexus-mesh-config-v1", &json]))
    }
}

/// Token-bucket bandwidth limiter (`CAP-220` `max_kbps`). Deterministic: the caller passes the
/// clock, so tests and the sync loop agree.
#[derive(Debug, Clone)]
pub struct Bandwidth {
    bytes_per_s: u64,
    burst: u64,
    tokens: f64,
    last_ms: u64,
}

impl Bandwidth {
    /// A limiter for `kbps` (0 = unlimited) with a 4 KiB-page burst of 16 pages.
    pub fn new(kbps: u32, now_ms: u64) -> Self {
        let bytes_per_s = kbps as u64 * 1000 / 8;
        let burst = 16 * 4096;
        Self {
            bytes_per_s,
            burst,
            tokens: burst as f64,
            last_ms: now_ms,
        }
    }

    /// Takes `bytes`; returns how many milliseconds the caller must wait first (0 = send now).
    pub fn take(&mut self, bytes: u64, now_ms: u64) -> u64 {
        if self.bytes_per_s == 0 {
            return 0;
        }
        let dt = now_ms.saturating_sub(self.last_ms) as f64 / 1000.0;
        self.last_ms = now_ms.max(self.last_ms);
        self.tokens = (self.tokens + dt * self.bytes_per_s as f64).min(self.burst as f64);
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            0
        } else {
            ((-self.tokens) / self.bytes_per_s as f64 * 1000.0).ceil() as u64
        }
    }
}
