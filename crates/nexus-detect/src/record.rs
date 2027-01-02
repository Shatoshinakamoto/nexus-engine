// =============================================================================
// File: crates/nexus-detect/src/record.rs
// Purpose: Stage 7 of detection, the Tag Record writer (`UNX-DET-07`, page 04
//          section 9, spec `docs/specs/unx-tag-record.md`): turns what the
//          sniffer, the header readers and the rule engine found into a Tag
//          Record that validates against
//          `registry/schemas/unx-tag-record.schema.json`, caches records by
//          content digest and rule-pack digest, and keeps machine-dependent
//          status and user labels in a separate local overlay.
// Inputs:  `SniffReport`, optional GGUF / safetensors headers, an optional
//          `RuleOutcome`, the SHA-256 of the file's bytes, and caller choices
//          (subject kind, integrity, provenance, a display name). All text that
//          came from a model file is untrusted.
// Outputs: `TagRecord` (plain data, JSON), `DroppedTag` notes, cache files and
//          an overlay file in folders the caller chooses.
// Trust boundary: Everything that came from a file. The cache and overlay
//          folders are machine-local and also read back as untrusted (a cache
//          file could have been edited).
// Security controls:
//   - UNX-SR-11 / CWE-200: the record has no path field; every string is
//     checked by `looks_local` and replaced or refused, and trainer keys were
//     already withheld by the header readers.
//   - UNX-SR-10 / CWE-150 / CWE-451: every displayed string goes through
//     `display_safe` and is cut to the schema's byte cap.
//   - UNX-SR-09 / CWE-345: trust ranks derived > declared > guessed; the
//     loser of a disagreement is kept in `disagreements`; `verified` exists
//     only in the overlay and expires when the backend version changes.
//   - Allow-list vocabularies (ASVS V5.1): tasks, features, roles,
//     architectures, base groups and licences must be in the pinned
//     registries; anything else is dropped and reported, never stored.
//   - CWE-400: caps on items per array and on the serialised record
//     (256 KiB); cache and overlay files are size-checked before parsing.
//   - CWE-59 / CWE-367: cache and overlay files must be regular files (links
//     refused); writes go to a new temporary file (create_new, 0600 on Unix)
//     that is synced and renamed into place.
//   - CWE-20: a cache file is used only if it parses with unknown fields
//     refused, validates, and names the subject and rule pack asked for.
// Dependencies: serde, serde_json, sha2 (all workspace-pinned).
// =============================================================================

//! Tag Record writer, record cache and local status overlay (`UNX-DET-07`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::gguf::{GgufHeader, GgufMeta, GgufTensor};
use crate::registry::SafetyClass;
use crate::rules::{Facts, RuleOutcome, TensorFact};
use crate::safetensors::SafetensorsHeader;
use crate::sniff::{SniffReport, Trust as SniffTrust};
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Version of the NEXUS taxonomy this writer emits (`UNX-TAX-07`).
pub const NX_TAXONOMY_VERSION: &str = "1.0.0";
/// Largest serialised record, in bytes (spec section 4, `UNX-SR-03`).
pub const MAX_RECORD_BYTES: usize = 256 * 1024;
/// Most entries in any array of a record.
pub const MAX_ITEMS: usize = 256;
/// Largest overlay file read back, in bytes.
pub const MAX_OVERLAY_BYTES: u64 = 16 * 1024 * 1024;
/// Rule-pack version and digest used when no rule pack ran: SHA-256 of no bytes.
pub const NO_RULE_PACK_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub(crate) const HF_TASKS_JSON: &str = include_str!("../../../registry/unx-hf-tasks.json");
pub(crate) const FEATURES_JSON: &str =
    include_str!("../../../registry/unx-features-and-roles.json");
pub(crate) const LICENSES_JSON: &str = include_str!("../../../registry/unx-license-flags.json");

// ----------------------------------------------------------------------------
// Record types: one Rust type per schema object, unknown fields refused.
// ----------------------------------------------------------------------------

/// Trust level stored in a record. `verified` is deliberately absent: it lives
/// only in the local overlay (spec section 1, rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// Only a name or an untrusted rule pack suggests it.
    Guessed,
    /// The file's own metadata says so.
    Declared,
    /// The structure of the bytes proves it.
    Derived,
}

impl From<SniffTrust> for Trust {
    fn from(t: SniffTrust) -> Self {
        match t {
            SniffTrust::Derived => Trust::Derived,
            SniffTrust::Guessed => Trust::Guessed,
        }
    }
}

/// `taxonomy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Taxonomy {
    /// NEXUS taxonomy version.
    pub nx: String,
    /// Pinned `@huggingface/tasks` version.
    pub hf_tasks: String,
}

/// `rule_pack`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePackRef {
    /// Pack version.
    pub version: String,
    /// Pack SHA-256, lower-case hex.
    pub sha256: String,
}

/// What a record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubjectKind {
    /// One file.
    Component,
    /// Shards or sidecars that form one model.
    Group,
    /// A multi-modal `.nxm`.
    Composite,
}

/// `subject`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    /// Kind.
    pub kind: SubjectKind,
    /// `sha256:<64 hex>` of the content.
    pub id: String,
    /// Display-safe name, at most 128 bytes.
    pub display_name: String,
    /// Where the model lives (`UNX-DET-16`): `local` (this machine),
    /// `upstream-local` (another store on this machine) or `remote` (a
    /// registry entry whose bytes are not on disk). Absent means `local`,
    /// so records written before the field existed stay valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// `modality`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Modality {
    /// Input modalities.
    #[serde(rename = "in")]
    pub inputs: Vec<String>,
    /// Output modalities.
    #[serde(rename = "out")]
    pub outputs: Vec<String>,
}

/// One piece of evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Rule id, when a rule produced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Header key or tensor name, when one applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// What was seen, display-safe, at most 256 bytes.
    pub saw: String,
}

/// One task.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskTag {
    /// Hub `pipeline_tag` id or `nx:` extension.
    pub id: String,
    /// Optional Hub subtask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtask: Option<String>,
    /// Trust level.
    pub trust: Trust,
    /// Confidence in 0..=1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    /// `complete` or `incomplete` (set by the compatibility checker, `UNX-DET-06`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<String>,
    /// Roles missing for completeness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_roles: Option<Vec<String>>,
    /// At least one piece of evidence.
    pub evidence: Vec<Evidence>,
}

/// One intrinsic feature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureTag {
    /// Feature id from `registry/unx-features-and-roles.json`.
    pub id: String,
    /// Trust level.
    pub trust: Trust,
    /// Evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
}

/// One role binding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleTag {
    /// Component digest, `sha256:<hex>`.
    pub component: String,
    /// Role id from `registry/unx-features-and-roles.json`.
    pub role: String,
    /// Trust level.
    pub trust: Trust,
}

/// One lineage relation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedFrom {
    /// Target id.
    pub target: String,
    /// Relation.
    pub relation: String,
    /// `derived` or `declared` only.
    pub trust: Trust,
}

/// `architecture`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Architecture {
    /// `arch:<family>`.
    pub arch: String,
    /// Optional structural class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_class: Option<String>,
    /// `base:<group>`.
    pub base_group: String,
    /// Parameter count from the tensor table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<u64>,
    /// Layer count from the header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layers: Option<u64>,
    /// Hidden width from the header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u64>,
    /// Context length from the header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<u64>,
    /// Lineage (`UNX-DET-17` fills it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived_from: Vec<DerivedFrom>,
}

/// `format`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatInfo {
    /// Container id from `registry/unx-formats.json`, or `unknown`.
    pub container: String,
    /// Encoding (`q4_k_m`, `f16`, ...) or `unknown`.
    pub encoding: String,
    /// Effective safety class.
    pub safety_class: SafetyClass,
}

/// Integrity state of the subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Integrity {
    /// No digest or signature covers the file.
    #[default]
    NotCovered,
    /// A digest exists and has not been checked yet.
    DigestPending,
    /// A declared digest matched.
    DigestVerified,
    /// A signature verified.
    SignatureVerified,
    /// The container could be signed but is not.
    Unsigned,
    /// A digest or signature did not match.
    Mismatch,
}

/// Where the subject came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    /// Converted on this machine.
    LocalConversion,
    /// Produced (trained, merged) on this machine.
    LocalProduction,
    /// Downloaded from a hub.
    HubDownload,
    /// Imported from a folder.
    Imported,
    /// Not known.
    #[default]
    Unknown,
}

/// Declared descriptive metadata that reached the record (`UNX-FMT-03`):
/// languages, base models and the declared size label, exactly as the file
/// states them. Every string is display-safe at build time; the block is a
/// claim and never carries derived trust.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredMeta {
    /// `general.languages`, display-safe, at most 32 entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// `general.base_model.*.name`, display-safe, at most 32 entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub base_models: Vec<String>,
    /// `general.size_label`, display-safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_label: Option<String>,
}

/// `governance`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Governance {
    /// Licence id from `registry/unx-license-flags.json`, or `unknown`.
    pub license: String,
    /// Licence flags.
    pub license_flags: Vec<String>,
    /// Integrity.
    pub integrity: Integrity,
    /// Provenance.
    pub provenance: Provenance,
    /// Sensitive-use flags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive: Vec<String>,
}

/// `resources` (header-derived estimates).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// Bytes of the subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// Estimated RAM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_ram_bytes: Option<u64>,
    /// Native resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_resolution: Option<String>,
    /// Sample rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate_hz: Option<u64>,
}

/// `usage` - the hints a caller needs to run the component (`UNX-TAX-09`).
/// Everything here is declared: a sharing-site record, a producer's
/// metadata key or a naming convention named in `source`. Nothing is
/// inferred from weights.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// Trigger words for textual inversions and adapters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_words: Vec<String>,
    /// Native resolution declared by the producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_resolution: Option<String>,
    /// Noise prediction type declared by the producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prediction_type: Option<String>,
    /// Recommended settings, each `key: value`, display-safe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended: Vec<String>,
    /// The metadata key or convention that supplied each hint.
    #[serde(default)]
    pub source: Vec<String>,
}

/// One disagreement between trust levels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disagreement {
    /// Layer.
    pub layer: String,
    /// Value kept.
    pub winner: String,
    /// Value that lost.
    pub loser: String,
    /// Why.
    pub reason: String,
}

/// The subject locations of `UNX-DET-16`. `remote` is always provider-declared.
pub const LOCATIONS: [&str; 3] = ["local", "upstream-local", "remote"];

/// A Tag Record, version 1 (`UNX-DOC-02`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagRecord {
    /// Always 1.
    pub tag_record_version: u32,
    /// Taxonomy versions.
    pub taxonomy: Taxonomy,
    /// Rule pack that produced the derived tags.
    pub rule_pack: RulePackRef,
    /// Subject.
    pub subject: Subject,
    /// Modalities.
    pub modality: Modality,
    /// Tasks.
    pub tasks: Vec<TaskTag>,
    /// Intrinsic features.
    pub features: Vec<FeatureTag>,
    /// Roles.
    pub roles: Vec<RoleTag>,
    /// Architecture and lineage.
    pub architecture: Architecture,
    /// Format and encoding.
    pub format: FormatInfo,
    /// Declared descriptive metadata (`UNX-FMT-03`): languages, base models,
    /// size label — omitted when the source declares none of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<DeclaredMeta>,
    /// Governance.
    pub governance: Governance,
    /// Resources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
    /// Usage hints, when the metadata carries any (`UNX-TAX-09`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// Disagreements.
    pub disagreements: Vec<Disagreement>,
    /// Dimensions that could not be determined.
    pub unknowns: Vec<String>,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub generated_at: String,
}

/// A tag that was not stored, and why. Returned beside the record so that a
/// caller can log it; it never goes into the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DroppedTag {
    /// Layer named by the rule or metadata.
    pub layer: String,
    /// Value, display-safe.
    pub value: String,
    /// Reason.
    pub reason: String,
}

// ----------------------------------------------------------------------------
// Vocabularies: the pinned registries, parsed once.
// ----------------------------------------------------------------------------

/// The allow-lists a record is checked against.
#[derive(Debug)]
pub struct Vocabulary {
    pub(crate) hf_tasks_version: String,
    pub(crate) tasks: BTreeSet<String>,
    pub(crate) features: BTreeSet<String>,
    pub(crate) roles: BTreeSet<String>,
    pub(crate) architectures: BTreeSet<String>,
    pub(crate) base_groups: BTreeSet<String>,
    /// Lower-cased licence id, SPDX id or alias -> (licence id, flags).
    pub(crate) licenses: BTreeMap<String, (String, Vec<String>)>,
    /// Licence id -> one sentence a person must see before they accept it (revenue or user limits, LTX-E26).
    pub(crate) licence_notices: BTreeMap<String, String>,
}

const MODALITIES: [&str; 15] = [
    "text",
    "image",
    "audio",
    "video",
    "3d",
    "vector",
    "score",
    "labels",
    "boxes",
    "mask",
    "depth",
    "keypoints",
    "table",
    "timeseries",
    "action",
];

fn ids(v: &serde_json::Value, key: &str) -> Result<BTreeSet<String>> {
    let arr = v
        .get(key)
        .and_then(|a| a.as_array())
        .ok_or_else(|| DetectError::Registry(format!("registry has no `{key}` list")))?;
    let mut out = BTreeSet::new();
    for item in arr {
        // Lists are either plain strings or objects with an `id`.
        let id = item
            .as_str()
            .or_else(|| item.get("id").and_then(|i| i.as_str()))
            .ok_or_else(|| DetectError::Registry(format!("`{key}` entry has no id")))?;
        out.insert(id.to_string());
    }
    Ok(out)
}

impl Vocabulary {
    /// Parses the three registries. Used once for the built-in copy.
    ///
    /// # Errors
    /// [`DetectError::Registry`] when a registry is malformed.
    pub fn from_json(hf_tasks: &str, features: &str, licenses: &str) -> Result<Self> {
        let bad = |e: serde_json::Error| DetectError::Registry(format!("vocabulary: {e}"));
        let hf: serde_json::Value = serde_json::from_str(hf_tasks).map_err(bad)?;
        let fr: serde_json::Value = serde_json::from_str(features).map_err(bad)?;
        let lf: serde_json::Value = serde_json::from_str(licenses).map_err(bad)?;
        let mut tasks = ids(&hf, "tasks")?;
        tasks.extend(ids(&hf, "nx_extensions")?);
        let mut lic = BTreeMap::new();
        let mut licence_notices = BTreeMap::new();
        for l in lf
            .get("licenses")
            .and_then(|a| a.as_array())
            .ok_or_else(|| DetectError::Registry("no licences".into()))?
        {
            let id = l.get("id").and_then(|i| i.as_str()).unwrap_or_default();
            if id.is_empty() {
                return Err(DetectError::Registry("licence without id".into()));
            }
            let flags: Vec<String> = l
                .get("flags")
                .and_then(|f| f.as_array())
                .map(|f| {
                    f.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            lic.insert(id.to_ascii_lowercase(), (id.to_string(), flags.clone()));
            if let Some(spdx) = l.get("spdx").and_then(|s| s.as_str()) {
                lic.insert(spdx.to_ascii_lowercase(), (id.to_string(), flags.clone()));
            }
            // LTX-E26: the names model hubs use for the same licence (`license_name:` on a card).
            for alias in l
                .get("aliases")
                .and_then(|a| a.as_array())
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str())
            {
                // SECURITY: an alias may never take over a name that already means another licence (CWE-863).
                if lic
                    .insert(alias.to_ascii_lowercase(), (id.to_string(), flags.clone()))
                    .is_some_and(|(old, _)| old != id)
                {
                    return Err(DetectError::Registry(format!(
                        "licence alias used twice: {alias}"
                    )));
                }
            }
            if let Some(n) = l.get("notice").and_then(|n| n.as_str()) {
                licence_notices.insert(id.to_string(), n.to_string());
            }
        }
        Ok(Self {
            hf_tasks_version: hf
                .get("pinned_version")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DetectError::Registry("no pinned_version".into()))?
                .to_string(),
            tasks,
            features: ids(&fr, "intrinsic_features")?,
            roles: ids(&fr, "roles")?,
            architectures: ids(&lf, "architectures")?,
            base_groups: ids(&lf, "base_groups")?,
            licenses: lic,
            licence_notices,
        })
    }

    /// The sentence a person must see before accepting `licence` (a registry id), when the licence has a limit
    /// that its flags do not show: a revenue or user threshold (LTX-E26). First-party text, safe to display.
    pub fn licence_notice(&self, licence: &str) -> Option<&str> {
        self.licence_notices.get(licence).map(String::as_str)
    }

    /// Every role id in the registry (`UNX-TAX-03`), for table validation.
    pub fn roles(&self) -> std::collections::BTreeSet<String> {
        self.roles.iter().cloned().collect()
    }

    /// Every `base:` group id in the registry (`UNX-TAX-04`), for table validation.
    pub fn base_groups(&self) -> std::collections::BTreeSet<String> {
        self.base_groups.iter().cloned().collect()
    }

    /// Every allow-listed id, for a taxonomy route or a user interface.
    pub fn lists(&self) -> TaxonomyLists {
        TaxonomyLists {
            nx: NX_TAXONOMY_VERSION.into(),
            hf_tasks: self.hf_tasks_version.clone(),
            modalities: MODALITIES.iter().map(|m| m.to_string()).collect(),
            tasks: self.tasks.iter().cloned().collect(),
            features: self.features.iter().cloned().collect(),
            roles: self.roles.iter().cloned().collect(),
            architectures: self.architectures.iter().cloned().collect(),
            base_groups: self.base_groups.iter().cloned().collect(),
            licenses: self
                .licenses
                .values()
                .map(|(id, _)| id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        }
    }

    /// The vocabulary compiled into this build from `registry/`.
    pub fn builtin() -> &'static Vocabulary {
        static V: OnceLock<Vocabulary> = OnceLock::new();
        V.get_or_init(|| {
            Vocabulary::from_json(HF_TASKS_JSON, FEATURES_JSON, LICENSES_JSON)
                .expect("built-in registries are validated by the tests")
        })
    }
}

/// The allow-listed vocabularies, versions first (see [`Vocabulary::lists`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaxonomyLists {
    /// NEXUS taxonomy version.
    pub nx: String,
    /// Pinned `@huggingface/tasks` version.
    pub hf_tasks: String,
    /// Modality tokens.
    pub modalities: Vec<String>,
    /// Hub task ids and `nx:` extensions.
    pub tasks: Vec<String>,
    /// Intrinsic features.
    pub features: Vec<String>,
    /// Component roles.
    pub roles: Vec<String>,
    /// `arch:*` ids.
    pub architectures: Vec<String>,
    /// `base:*` ids.
    pub base_groups: Vec<String>,
    /// Licence ids.
    pub licenses: Vec<String>,
}

// ----------------------------------------------------------------------------
// Text helpers.
// ----------------------------------------------------------------------------

/// True when a string looks like a local detail: an absolute or home path, a
/// Windows drive or share, or a `file:` URL (`UNX-SR-11`, CWE-200).
pub fn looks_local(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    let b = l.as_bytes();
    l.starts_with('/')
        || l.starts_with('~')
        || l.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
        || l.contains("file:")
        || [
            "/home/",
            "/users/",
            "/root/",
            "/tmp/",
            "/mnt/",
            "/var/",
            "\\users\\",
            "/media/",
            "/volumes/",
        ]
        .iter()
        .any(|p| l.contains(p))
}

/// Cuts `s` to at most `max` bytes on a character boundary.
fn cap_bytes(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Display-safe, capped and free of local details; `None` when nothing is left.
fn clean(raw: &str, max: usize) -> Option<String> {
    // SECURITY: strip control, bidi and invisible characters first (UNX-SR-10).
    let (s, _) = display_safe(raw);
    let s = cap_bytes(s.trim().to_string(), max);
    // SECURITY: refuse anything that looks like a path (UNX-SR-11, CWE-200).
    if s.is_empty() || looks_local(&s) {
        None
    } else {
        Some(s)
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The file-name stem of a display name, lower-cased and token-safe, for
/// the "the file name is the trigger" convention of textual inversions
/// (ComfyUI `load_embed` matches the prompt name against the embeddings
/// directory). `None` when nothing usable remains.
pub(crate) fn file_stem_of(name: &str) -> Option<String> {
    let stem = name.rsplit_once('.').map_or(name, |(a, _)| a);
    let lowered = stem
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .collect::<String>();
    if is_token(&lowered, 64) {
        Some(lowered)
    } else {
        None
    }
}

fn is_token(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Formats a time as `YYYY-MM-DDTHH:MM:SSZ` (UTC). Times before 1970 become 1970.
pub fn utc_timestamp(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (proleptic Gregorian), H. Hinnant's algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// Streams a reader through SHA-256 and returns `sha256:<hex>`.
///
/// The caller decides how long it may take: hashing a large model reads every
/// byte, so call it in the background for big files.
///
/// # Errors
/// I/O errors from the reader.
pub fn content_digest<R: Read>(reader: &mut R) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("sha256:{}", hex(&h.finalize())))
}

// ----------------------------------------------------------------------------
// Facts for the rule engine.
// ----------------------------------------------------------------------------

/// Facts from a safetensors header: the tensor table and string metadata.
pub fn facts_from_safetensors(header: &SafetensorsHeader, format: Option<&str>) -> Facts {
    let mut f = Facts {
        format: format.map(str::to_string),
        metadata: header.metadata.clone(),
        ..Facts::default()
    };
    for t in &header.tensors {
        f.tensors.insert(
            t.name.clone(),
            TensorFact {
                dtype: t.dtype.clone(),
                shape: t.shape.clone(),
            },
        );
    }
    f
}

/// Facts from a GGUF header: scalar metadata rendered as text, plus the tensor
/// table when the descriptors were read with [`crate::gguf::read_gguf_tensors`]
/// (shapes outermost first). Arrays, long strings and templates are not given to
/// rules; `tokenizer.ggml.tokens` is given as its element count under
/// `tokenizer.ggml.tokens.count`.
pub fn facts_from_gguf(header: &GgufHeader, tensors: &[GgufTensor], format: Option<&str>) -> Facts {
    let mut f = Facts {
        format: format.map(str::to_string),
        ..Facts::default()
    };
    for t in tensors {
        f.tensors.insert(
            t.name.clone(),
            TensorFact {
                dtype: crate::gguf::ggml_type_name(t.ggml_type),
                shape: t.shape.clone(),
            },
        );
    }
    match header.metadata.get("tokenizer.ggml.tokens") {
        Some(GgufMeta::ArraySummary { len, .. }) => {
            f.metadata
                .insert("tokenizer.ggml.tokens.count".into(), len.to_string());
        }
        Some(GgufMeta::Array(items)) => {
            f.metadata.insert(
                "tokenizer.ggml.tokens.count".into(),
                items.len().to_string(),
            );
        }
        _ => {}
    }
    for (k, v) in &header.metadata {
        let s = match v {
            GgufMeta::Uint(n) => n.to_string(),
            GgufMeta::Int(n) => n.to_string(),
            GgufMeta::Float(x) => x.to_string(),
            GgufMeta::Bool(b) => b.to_string(),
            GgufMeta::Str { text, .. } => text.clone(),
            _ => continue,
        };
        f.metadata.insert(k.clone(), s);
    }
    f
}

// ----------------------------------------------------------------------------
// Building a record.
// ----------------------------------------------------------------------------

/// Everything the writer needs for one subject.
#[derive(Debug, Clone, Copy)]
pub struct RecordInput<'a> {
    /// Component, group or composite.
    pub kind: SubjectKind,
    /// `sha256:<hex>` from [`content_digest`].
    pub subject_id: &'a str,
    /// Name to show; the declared name is used when absent. Never a path.
    pub display_name: Option<&'a str>,
    /// Stage 1 result.
    pub sniff: &'a SniffReport,
    /// GGUF header, when the file is GGUF.
    pub gguf: Option<&'a GgufHeader>,
    /// GGUF tensor descriptors, when they were read; empty otherwise. They name the encoding of a file that
    /// declares no `general.file_type` (RRB-057).
    pub gguf_tensors: &'a [GgufTensor],
    /// Safetensors header, when the file is safetensors.
    pub safetensors: Option<&'a SafetensorsHeader>,
    /// Stage 4 result.
    pub rules: Option<&'a RuleOutcome>,
    /// Integrity state known to the caller.
    pub integrity: Integrity,
    /// Provenance known to the caller.
    pub provenance: Provenance,
    /// Size of the subject in bytes.
    pub total_bytes: Option<u64>,
    /// Where the subject lives (`UNX-DET-16`): `local`, `upstream-local` or
    /// `remote`. `None` means local.
    pub location: Option<&'a str>,
    /// Time of writing.
    pub generated_at: SystemTime,
}

/// The `general.file_type` values of GGUF that have a well-known name.
fn gguf_encoding(ftype: u64) -> Option<&'static str> {
    Some(match ftype {
        0 => "f32",
        1 => "f16",
        2 => "q4_0",
        3 => "q4_1",
        7 => "q8_0",
        8 => "q5_0",
        9 => "q5_1",
        10 => "q2_k",
        11 => "q3_k_s",
        12 => "q3_k_m",
        13 => "q3_k_l",
        14 => "q4_k_s",
        15 => "q4_k_m",
        16 => "q5_k_s",
        17 => "q5_k_m",
        18 => "q6_k",
        32 => "bf16",
        _ => return None,
    })
}

/// The encoding that holds most of a GGUF file's values, from its tensor descriptors (RRB-057).
///
/// Weighted by element count, not by tensor count: a small quantised model has many tiny `F32` norm tensors.
/// Ties go to the alphabetically first name, so the answer does not depend on file order. The name is the GGML
/// block type (`q4_k`), never a recipe such as `q4_k_m`, which the descriptors do not tell.
///
/// # Security
/// Descriptors are attacker-controlled: products and sums saturate (CWE-190), and only a short plain token is
/// returned (CWE-116). `None` when there is nothing to go by.
fn gguf_tensor_encoding(tensors: &[GgufTensor]) -> Option<String> {
    let mut elements: BTreeMap<u32, u64> = BTreeMap::new();
    for t in tensors {
        let n = t.shape.iter().fold(1u64, |a, d| a.saturating_mul(*d));
        let sum = elements.entry(t.ggml_type).or_default();
        *sum = sum.saturating_add(n);
    }
    elements
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(ty, n)| (crate::gguf::ggml_type_name(ty).to_ascii_lowercase(), n))
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(name, _)| name)
        .filter(|name| is_token(name, 64))
}

fn gguf_uint(h: &GgufHeader, key: &str) -> Option<u64> {
    match h.metadata.get(key) {
        Some(GgufMeta::Uint(n)) => Some(*n),
        Some(GgufMeta::Int(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    }
}

/// Normalises `llama`, `arch:llama` or `Llama` to `arch:llama`.
fn prefixed(prefix: &str, raw: &str) -> String {
    let v = raw.trim().to_ascii_lowercase();
    let v = v.strip_prefix(prefix).unwrap_or(&v).to_string();
    format!("{prefix}{v}")
}

struct Builder<'v> {
    vocab: &'v Vocabulary,
    dropped: Vec<DroppedTag>,
}

impl Builder<'_> {
    fn drop_tag(&mut self, layer: &str, value: &str, reason: &str) {
        if self.dropped.len() < MAX_ITEMS {
            self.dropped.push(DroppedTag {
                layer: layer.into(),
                value: cap_bytes(display_safe(value).0, 128),
                reason: reason.into(),
            });
        }
    }
}

/// Builds a Tag Record and validates it.
///
/// Rules emit tags in layers `modality-in`, `modality-out`, `task`, `feature`,
/// `role`, `arch` and `base`. Multi-valued layers take every value any rule
/// emitted (best confidence kept); `arch` and `base` take the rule engine's
/// single choice. Values outside the pinned vocabularies are dropped and listed
/// in the second return value.
///
/// # Errors
/// [`DetectError::Record`] when the subject id is malformed or the finished
/// record does not validate (which would be a bug, not a property of the file).
///
/// # Security
/// Every string from the file is made display-safe, capped and checked for
/// local details; trust ranks derived > declared > guessed (UNX-SR-09).
pub fn build_record(
    input: &RecordInput<'_>,
    vocab: &Vocabulary,
) -> Result<(TagRecord, Vec<DroppedTag>)> {
    let subject_ok = input
        .subject_id
        .strip_prefix("sha256:")
        .is_some_and(is_hex64);
    if !subject_ok {
        return Err(DetectError::Record(
            "subject id must be sha256:<64 hex>".into(),
        ));
    }
    let mut b = Builder {
        vocab,
        dropped: Vec::new(),
    };
    let gd = input.gguf.map(|h| &h.declared);
    let sd = input.safetensors.map(|h| &h.declared);

    // --- rule pack ---------------------------------------------------------
    let rule_pack = match input.rules {
        Some(o) => {
            if !is_token(&o.pack_version, 64) || !is_hex64(&o.pack_sha256) {
                return Err(DetectError::Record(
                    "rule pack version must be [a-z0-9._-]{1,64}".into(),
                ));
            }
            RulePackRef {
                version: o.pack_version.clone(),
                sha256: o.pack_sha256.clone(),
            }
        }
        None => RulePackRef {
            version: "none".into(),
            sha256: NO_RULE_PACK_SHA256.into(),
        },
    };

    // --- subject -------------------------------------------------------------
    let declared_name = gd
        .and_then(|d| d.name.as_deref().or(d.basename.as_deref()))
        .or(sd.and_then(|d| d.title.as_deref()));
    let display_name = input
        .display_name
        .and_then(|n| clean(n, 128))
        .or_else(|| declared_name.and_then(|n| clean(n, 128)))
        .unwrap_or_else(|| "unnamed model".to_string());

    // --- tags from rules -----------------------------------------------------
    let is_remote = input.location == Some("remote");
    // Pack-level trust: `guessed` for a user pack or a polyglot, else `derived`.
    // SECURITY: UNX-DET-16 — remote records have no inspected bytes on this
    // machine, so facts are provider-declared and never `derived` (CWE-345).
    let pack_trust: Trust = input
        .rules
        .and_then(|o| o.tags.first().map(|t| Trust::from(t.trust)))
        .unwrap_or(Trust::Guessed);
    let pack_trust = if is_remote {
        pack_trust.min(Trust::Declared)
    } else {
        pack_trust
    };
    // SECURITY: a rule that read only declared metadata gives at most `declared`
    // (UNX-SR-09, CWE-345): metadata is a claim, not structure.
    let hit_trust = |metadata_only: bool| {
        if metadata_only || is_remote {
            pack_trust.min(Trust::Declared)
        } else {
            pack_trust
        }
    };
    // Best (confidence, rule id, explanation, trust) per (layer, value); hits are in id order.
    let mut best: BTreeMap<(String, String), (f64, String, String, Trust)> = BTreeMap::new();
    if let Some(o) = input.rules {
        for h in &o.hits {
            for e in &h.emit {
                let key = (e.layer.clone(), e.value.clone());
                let better = best.get(&key).is_none_or(|c| h.confidence > c.0);
                if better {
                    best.insert(
                        key,
                        (
                            h.confidence,
                            h.rule_id.clone(),
                            h.explain.clone(),
                            hit_trust(h.metadata_only),
                        ),
                    );
                }
            }
        }
    }
    let evidence_for = |rule: &str, explain: &str| Evidence {
        rule: clean(rule, 128),
        key: None,
        saw: clean(explain, 256).unwrap_or_else(|| "rule matched".into()),
    };

    let mut modality = Modality::default();
    let mut tasks: BTreeMap<String, TaskTag> = BTreeMap::new();
    let mut features: BTreeMap<String, FeatureTag> = BTreeMap::new();
    let mut roles: BTreeMap<String, Trust> = BTreeMap::new();
    for ((layer, value), (conf, rule, explain, trust)) in &best {
        match layer.as_str() {
            "modality-in" | "modality-out" => {
                if !MODALITIES.contains(&value.as_str()) {
                    b.drop_tag(layer, value, "not a modality token");
                    continue;
                }
                let list = if layer == "modality-in" {
                    &mut modality.inputs
                } else {
                    &mut modality.outputs
                };
                if !list.contains(value) {
                    list.push(value.clone());
                }
            }
            "task" => {
                if !b.vocab.tasks.contains(value) {
                    b.drop_tag(layer, value, "not a Hub task id or nx extension");
                    continue;
                }
                tasks.insert(
                    value.clone(),
                    TaskTag {
                        id: value.clone(),
                        subtask: None,
                        trust: *trust,
                        confidence: Some(*conf),
                        completeness: None,
                        missing_roles: None,
                        evidence: vec![evidence_for(rule, explain)],
                    },
                );
            }
            "feature" => {
                if !b.vocab.features.contains(value) {
                    // SECURITY: environmental features never enter a stored record (spec section 2).
                    b.drop_tag(layer, value, "not an intrinsic feature id");
                    continue;
                }
                features.insert(
                    value.clone(),
                    FeatureTag {
                        id: value.clone(),
                        trust: *trust,
                        evidence: vec![evidence_for(rule, explain)],
                    },
                );
            }
            "role" => {
                if !b.vocab.roles.contains(value) {
                    b.drop_tag(layer, value, "not a role id");
                    continue;
                }
                roles.insert(value.clone(), *trust);
            }
            "arch" | "base" => {} // single-valued, handled below
            _ => b.drop_tag(layer, value, "unknown layer"),
        }
    }

    // Declared tasks: GGUF `general.tags` entries equal to a Hub task id (page 03 section 9).
    if let Some(d) = gd {
        for t in &d.tags {
            let t = t.trim().to_ascii_lowercase();
            if b.vocab.tasks.contains(&t) && !tasks.contains_key(&t) {
                tasks.insert(
                    t.clone(),
                    TaskTag {
                        id: t.clone(),
                        subtask: None,
                        trust: Trust::Declared,
                        confidence: None,
                        completeness: None,
                        missing_roles: None,
                        evidence: vec![Evidence {
                            rule: None,
                            key: Some("general.tags".into()),
                            saw: cap_bytes(format!("general.tags lists {t}"), 256),
                        }],
                    },
                );
            }
        }
    }

    // Declared roles from sharing-site sidecar keys (`UNX-TAX-09`): the
    // site said it, the file did not prove it, so trust stays `declared`.
    // The tables are validated against the role registry at load time, so a
    // mapped role cannot be off-list.
    let eco = crate::image_ecosystem::ImageEcosystem::builtin(vocab).ok();
    if let Some(st) = input.safetensors {
        if let Some(e) = eco.as_ref() {
            let (site_roles, _) = e.declared_site_tags(&st.metadata);
            for r in site_roles {
                roles.entry(r).or_insert(Trust::Declared);
            }
        }
    }

    // --- architecture --------------------------------------------------------
    let mut disagreements = Vec::new();
    let chosen = |layer: &str| {
        input
            .rules
            .and_then(|o| o.tags.iter().find(|t| t.layer == layer))
            .map(|t| t.value.clone())
    };
    let rule_arch = chosen("arch").map(|v| prefixed("arch:", &v));
    let arch_trust = chosen("arch")
        .and_then(|v| best.get(&("arch".to_string(), v)).map(|c| c.3))
        .unwrap_or(pack_trust);
    let declared_arch = gd
        .and_then(|d| d.architecture.as_deref())
        .or(sd.and_then(|d| d.architecture.as_deref()))
        .map(|v| prefixed("arch:", v));
    let known = |v: &Option<String>, b: &mut Builder<'_>| -> Option<String> {
        match v {
            Some(a) if b.vocab.architectures.contains(a) => Some(a.clone()),
            Some(a) => {
                b.drop_tag("arch", a, "not in the architecture registry");
                None
            }
            None => None,
        }
    };
    let rule_arch = known(&rule_arch, &mut b);
    let declared_arch = known(&declared_arch, &mut b);
    let arch = match (&rule_arch, &declared_arch) {
        (Some(r), Some(d)) if r != d => {
            // SECURITY: structure outranks claims, and a claim outranks a guess
            // (UNX-SR-09). On a tie of trust levels the declared key wins.
            let (winner, loser, reason) = if arch_trust == Trust::Derived {
                (
                    r.clone(),
                    d.clone(),
                    "tensor structure outranks declared metadata",
                )
            } else {
                (
                    d.clone(),
                    r.clone(),
                    "declared metadata outranks a rule that is not structural",
                )
            };
            disagreements.push(Disagreement {
                layer: "architecture".into(),
                winner: winner.clone(),
                loser,
                reason: reason.into(),
            });
            winner
        }
        (Some(r), _) => r.clone(),
        (None, Some(d)) => d.clone(),
        (None, None) => "arch:unknown".into(),
    };
    let mut base_group = chosen("base")
        .map(|v| prefixed("base:", &v))
        .filter(|v| {
            let ok = vocab.base_groups.contains(v);
            if !ok {
                b.drop_tag("base", v, "not in the base-group registry");
            }
            ok
        })
        .unwrap_or_else(|| "base:unknown".into());
    // A seeded site base-model name refines an unknown base group
    // (`UNX-TAX-09`; the fallback is never returned as a suggestion).
    if let Some(st) = input.safetensors {
        if let Some(e) = eco.as_ref() {
            let (_, site_base) = e.declared_site_tags(&st.metadata);
            if let Some(bg) = site_base {
                if base_group == "base:unknown" {
                    base_group = bg;
                }
            }
        }
    }

    let mut params = None;
    if let Some(h) = input.safetensors {
        // SECURITY: checked arithmetic on attacker-declared shapes (CWE-190).
        params = h.tensors.iter().try_fold(0u64, |acc, t| {
            t.shape
                .iter()
                .try_fold(1u64, |p, d| p.checked_mul(*d))
                .and_then(|n| acc.checked_add(n))
        });
    }
    let (layers, width, context) = match (input.gguf, gd.and_then(|d| d.architecture.as_deref())) {
        (Some(h), Some(a)) if is_token(&a.to_ascii_lowercase(), 64) => (
            gguf_uint(h, &format!("{a}.block_count")),
            gguf_uint(h, &format!("{a}.embedding_length")),
            gguf_uint(h, &format!("{a}.context_length")),
        ),
        _ => (None, None, None),
    };

    // --- format --------------------------------------------------------------
    let container = input
        .sniff
        .format
        .as_deref()
        .filter(|f| is_token(f, 64))
        .unwrap_or("unknown")
        .to_string();
    let encoding = if let Some(ft) = gd.and_then(|d| d.file_type) {
        gguf_encoding(ft)
            .map(str::to_string)
            .unwrap_or_else(|| format!("gguf-ftype-{ft}"))
    } else if let Some(h) = input.safetensors {
        // Most common dtype by tensor count; ties go to the alphabetically first.
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for t in &h.tensors {
            *counts.entry(t.dtype.to_ascii_lowercase()).or_default() += 1;
        }
        counts
            .into_iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            .map(|(d, _)| d)
            .filter(|d| is_token(d, 64))
            .unwrap_or_else(|| "unknown".into())
    } else {
        // No declared `general.file_type`: read it off the tensor descriptors instead of saying "unknown" (RRB-057).
        gguf_tensor_encoding(input.gguf_tensors).unwrap_or_else(|| "unknown".into())
    };
    // SECURITY: fail closed; an unidentified file is S2 (page 02, CWE-436).
    let safety_class = input.sniff.safety_class.unwrap_or(SafetyClass::S2);

    // --- governance ----------------------------------------------------------
    let declared_license = gd
        .and_then(|d| d.license.as_deref())
        .or(sd.and_then(|d| d.license.as_deref()));
    // `UNX-SEC-09`: a declared licence may be a full SPDX expression (`MIT OR
    // Apache-2.0`). A single known id maps directly; anything else goes
    // through the licence aggregator, which keeps the expression whole as
    // evidence, maps every part through the flag table and takes the most
    // restrictive reading. A single-part expression that maps after
    // normalization (case, `LicenseRef-` spelling) still yields its id;
    // multi-part expressions keep `license` = `unknown` (the record schema
    // carries one id) with the union of the parts' registry flags.
    let declared_license_str = declared_license.map(str::trim).unwrap_or("");
    let (license, license_flags) = match vocab
        .licenses
        .get(&declared_license_str.to_ascii_lowercase())
    {
        Some((id, flags)) => (id.clone(), flags.clone()),
        None if declared_license_str.is_empty() => {
            ("unknown".to_string(), vec!["unknown".to_string()])
        }
        None => {
            let agg = crate::license_aggregate::aggregate_expression(vocab, declared_license_str);
            if agg.valid && agg.licenses.len() == 1 && agg.unknown_parts.is_empty() {
                let id = agg.licenses[0].clone();
                let flags = vocab
                    .licenses
                    .get(&id.to_ascii_lowercase())
                    .map(|(_, f)| f.clone())
                    .unwrap_or_else(|| vec!["unknown".to_string()]);
                (id, flags)
            } else if agg.valid && !agg.licenses.is_empty() {
                ("unknown".to_string(), agg.registry_flags)
            } else {
                ("unknown".to_string(), vec!["unknown".to_string()])
            }
        }
    };

    // --- unknowns ------------------------------------------------------------
    let mut unknowns = Vec::new();
    if modality.inputs.is_empty() && modality.outputs.is_empty() {
        unknowns.push("modality".to_string());
    }
    if tasks.is_empty() {
        unknowns.push("tasks".into());
    }
    if arch == "arch:unknown" {
        unknowns.push("architecture".into());
    }
    if base_group == "base:unknown" {
        unknowns.push("base".into());
    }
    if license == "unknown" {
        unknowns.push("license".into());
    }
    if container == "unknown" {
        unknowns.push("format".into());
    }
    if encoding == "unknown" {
        unknowns.push("encoding".into());
    }

    let subject_id = input.subject_id.to_string();
    let mut tasks: Vec<TaskTag> = tasks.into_values().collect();
    let mut features: Vec<FeatureTag> = features.into_values().collect();
    let mut roles: Vec<RoleTag> = roles
        .into_iter()
        .map(|(role, trust)| RoleTag {
            component: subject_id.clone(),
            role,
            trust,
        })
        .collect();
    tasks.truncate(MAX_ITEMS);
    features.truncate(MAX_ITEMS);
    roles.truncate(MAX_ITEMS);

    // `UNX-FMT-03`: languages, base models and the declared size label reach
    // the record as claims — display-safe, capped, never derived trust. The
    // block is omitted entirely when the file declares none of them, so older
    // records stay byte-compatible.
    let declared = gd.and_then(|d| {
        let languages: Vec<String> = d
            .languages
            .iter()
            .filter_map(|s| clean(s, 64))
            .take(32)
            .collect();
        let base_models: Vec<String> = d
            .base_models
            .iter()
            .filter_map(|b| b.name.as_deref().and_then(|n| clean(n, 128)))
            .take(32)
            .collect();
        let size_label = d.size_label.as_deref().and_then(|s| clean(s, 64));
        if languages.is_empty() && base_models.is_empty() && size_label.is_none() {
            None
        } else {
            Some(DeclaredMeta {
                languages,
                base_models,
                size_label,
            })
        }
    });
    let usage = eco.as_ref().and_then(|e| {
        input
            .safetensors
            .and_then(|h| e.usage_from_metadata(&h.metadata, Some(display_name.as_str())))
    });
    let record = TagRecord {
        tag_record_version: 1,
        taxonomy: Taxonomy {
            nx: NX_TAXONOMY_VERSION.into(),
            hf_tasks: vocab.hf_tasks_version.clone(),
        },
        rule_pack,
        subject: Subject {
            kind: input.kind,
            id: subject_id,
            display_name,
            location: match input.location {
                None => None,
                Some(l) if LOCATIONS.contains(&l) => Some(l.to_string()),
                // Fail closed (`CWE-20`): an off-list location is an error,
                // never a silently local record.
                Some(_) => {
                    return Err(DetectError::Record(
                        "subject.location must be local, upstream-local or remote".into(),
                    ))
                }
            },
        },
        modality,
        tasks,
        features,
        roles,
        architecture: Architecture {
            arch,
            structural_class: None,
            base_group,
            params,
            layers,
            width,
            context,
            derived_from: Vec::new(),
        },
        format: FormatInfo {
            container,
            encoding,
            safety_class,
        },
        declared,
        governance: Governance {
            license,
            license_flags,
            integrity: input.integrity,
            provenance: input.provenance,
            sensitive: Vec::new(),
        },
        resources: input.total_bytes.map(|n| Resources {
            total_bytes: Some(n),
            ..Resources::default()
        }),
        usage,
        disagreements,
        unknowns,
        generated_at: utc_timestamp(input.generated_at),
    };
    validate_record(&record, vocab)?;
    Ok((record, b.dropped))
}

// ----------------------------------------------------------------------------
// Validation.
// ----------------------------------------------------------------------------

fn walk_strings(v: &serde_json::Value, depth: usize, f: &mut dyn FnMut(&str) -> bool) -> bool {
    if depth > 8 {
        return false;
    }
    match v {
        serde_json::Value::String(s) => f(s),
        serde_json::Value::Array(a) => a.iter().all(|x| walk_strings(x, depth + 1, f)),
        serde_json::Value::Object(o) => o.values().all(|x| walk_strings(x, depth + 1, f)),
        _ => true,
    }
}

/// Checks a record against the schema's constraints that types alone do not
/// carry, and against the "no local details" rule.
///
/// # Errors
/// [`DetectError::Record`] naming the first broken constraint.
pub fn validate_record(r: &TagRecord, vocab: &Vocabulary) -> Result<()> {
    let fail = |m: &str| Err(DetectError::Record(m.to_string()));
    if r.tag_record_version != 1 {
        return fail("tag_record_version must be 1");
    }
    if !is_token(&r.taxonomy.nx, 64) {
        return fail("taxonomy.nx");
    }
    let semver = r.taxonomy.hf_tasks.split('.').collect::<Vec<_>>();
    if r.taxonomy.hf_tasks.len() > 32
        || semver.len() != 3
        || semver
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()))
    {
        return fail("taxonomy.hf_tasks");
    }
    if !is_token(&r.rule_pack.version, 64) || !is_hex64(&r.rule_pack.sha256) {
        return fail("rule_pack");
    }
    let is_digest = |s: &str| s.strip_prefix("sha256:").is_some_and(is_hex64);
    if !is_digest(&r.subject.id) {
        return fail("subject.id");
    }
    if r.subject.display_name.is_empty() || r.subject.display_name.len() > 128 {
        return fail("subject.display_name");
    }
    if let Some(loc) = &r.subject.location {
        if !LOCATIONS.contains(&loc.as_str()) {
            return fail("subject.location");
        }
        if loc == "remote" {
            // UNX-DET-16: a remote record's facts are provider-declared - no
            // bytes were inspected, so the engine cannot have proven anything.
            // Derived trust on such a record would be a fabricated proof.
            if r.tasks.iter().any(|t| t.trust == Trust::Derived)
                || r.features.iter().any(|f| f.trust == Trust::Derived)
                || r.roles.iter().any(|x| x.trust == Trust::Derived)
            {
                return fail("a remote record is provider-declared and never derived");
            }
        }
    }
    for list in [&r.modality.inputs, &r.modality.outputs] {
        let set: BTreeSet<&String> = list.iter().collect();
        if set.len() != list.len() || list.iter().any(|m| !MODALITIES.contains(&m.as_str())) {
            return fail("modality");
        }
    }
    if r.tasks.len() > MAX_ITEMS
        || r.features.len() > MAX_ITEMS
        || r.roles.len() > MAX_ITEMS
        || r.disagreements.len() > MAX_ITEMS
        || r.unknowns.len() > MAX_ITEMS
    {
        return fail("too many items");
    }
    if let Some(u) = &r.usage {
        if u.trigger_words.len() > 16
            || u.recommended.len() > 16
            || u.source.len() > 16
            || u.trigger_words.iter().any(|w| w.is_empty() || w.len() > 64)
            || u.recommended.iter().any(|w| w.is_empty() || w.len() > 128)
            || u.source.iter().any(|w| w.is_empty() || w.len() > 128)
            || u.native_resolution
                .as_ref()
                .is_some_and(|x| x.is_empty() || x.len() > 64)
            || u.prediction_type
                .as_ref()
                .is_some_and(|x| x.is_empty() || x.len() > 64)
        {
            return fail("usage");
        }
    }
    for t in &r.tasks {
        if !vocab.tasks.contains(&t.id) || t.id.len() > 96 || t.evidence.is_empty() {
            return fail("tasks");
        }
        if t.confidence.is_some_and(|c| !(0.0..=1.0).contains(&c)) {
            return fail("tasks.confidence");
        }
        if t.completeness
            .as_deref()
            .is_some_and(|c| c != "complete" && c != "incomplete")
        {
            return fail("tasks.completeness");
        }
        for e in &t.evidence {
            if e.saw.len() > 256
                || e.rule.as_ref().is_some_and(|x| x.len() > 128)
                || e.key.as_ref().is_some_and(|x| x.len() > 128)
            {
                return fail("tasks.evidence");
            }
        }
    }
    if r.features.iter().any(|f| !vocab.features.contains(&f.id)) {
        return fail("features");
    }
    if r.roles
        .iter()
        .any(|x| !is_digest(&x.component) || !vocab.roles.contains(&x.role))
    {
        return fail("roles");
    }
    let a = &r.architecture;
    if !vocab.architectures.contains(&a.arch) || !vocab.base_groups.contains(&a.base_group) {
        return fail("architecture");
    }
    if a.derived_from.iter().any(|d| d.trust == Trust::Guessed) {
        return fail("architecture.derived_from trust");
    }
    if r.format.container.len() > 64 || r.format.encoding.len() > 64 {
        return fail("format");
    }
    if let Some(d) = &r.declared {
        if d.languages.len() > 32
            || d.base_models.len() > 32
            || d.languages.iter().any(|s| s.is_empty() || s.len() > 64)
            || d.base_models.iter().any(|s| s.is_empty() || s.len() > 128)
            || d.size_label
                .as_ref()
                .is_some_and(|s| s.is_empty() || s.len() > 64)
        {
            return fail("declared");
        }
    }
    if r.governance.license.len() > 128 {
        return fail("governance.license");
    }
    if r.disagreements.iter().any(|d| {
        d.layer.len() > 32 || d.winner.len() > 128 || d.loser.len() > 128 || d.reason.len() > 256
    }) {
        return fail("disagreements");
    }
    let uniq: BTreeSet<&String> = r.unknowns.iter().collect();
    if uniq.len() != r.unknowns.len() || r.unknowns.iter().any(|u| u.len() > 64) {
        return fail("unknowns");
    }
    let g = r.generated_at.as_bytes();
    let ts_ok = g.len() == 20
        && g.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !ts_ok {
        return fail("generated_at");
    }
    let v = serde_json::to_value(r).map_err(|e| DetectError::Record(e.to_string()))?;
    // SECURITY: no string anywhere may carry a local detail (UNX-SR-11, CWE-200),
    // and none may carry control or bidi characters (UNX-SR-10).
    if !walk_strings(&v, 0, &mut |s| {
        !looks_local(s) && display_safe(s).0.len() == s.len()
    }) {
        return fail("a string holds a local detail or hidden characters");
    }
    let bytes = serde_json::to_vec(r).map_err(|e| DetectError::Record(e.to_string()))?;
    if bytes.len() > MAX_RECORD_BYTES {
        return fail("record larger than 256 KiB");
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// Files: shared safe read and atomic write.
// ----------------------------------------------------------------------------

/// Reads a regular file of at most `max` bytes; `Ok(None)` when it does not exist.
fn read_capped(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // SECURITY: no links, FIFOs or devices (CWE-59).
    if !meta.file_type().is_file() {
        return Err(DetectError::NotRegularFile);
    }
    if meta.len() > max {
        return Err(DetectError::Limit("file larger than its cap".into()));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    // SECURITY: take() bounds the read even if the file grew after the check (CWE-367).
    File::open(path)?.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(DetectError::Limit("file larger than its cap".into()));
    }
    Ok(Some(buf))
}

/// Writes `bytes` to `path` through a new temporary file in the same folder.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or(DetectError::OutsideRoot)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".tmp-{}-{nanos}", std::process::id()));
    let mut opts = OpenOptions::new();
    // SECURITY: create_new refuses an existing file or planted link (CWE-59).
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: owner-only permissions (NIST SP 800-53 AC-3).
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
}

// ----------------------------------------------------------------------------
// Record cache.
// ----------------------------------------------------------------------------

/// Records cached by content digest and rule-pack digest (page 04 section 10).
#[derive(Debug, Clone)]
pub struct RecordCache {
    dir: PathBuf,
}

impl RecordCache {
    /// Uses an existing folder chosen by the caller (machine-local).
    ///
    /// # Errors
    /// [`DetectError::RootNotDirectory`] when the folder does not exist.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(DetectError::RootNotDirectory);
        }
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn file(&self, subject_id: &str, pack_sha256: &str) -> Option<PathBuf> {
        let s = subject_id.strip_prefix("sha256:")?;
        // SECURITY: the file name is built only from validated hex (CWE-22).
        (is_hex64(s) && is_hex64(pack_sha256))
            .then(|| self.dir.join(format!("{s}-{pack_sha256}.json")))
    }

    /// Returns the cached record, or `None` when absent, unreadable or not valid.
    /// A bad cache file is a miss, so the record is simply built again.
    pub fn get(
        &self,
        subject_id: &str,
        pack_sha256: &str,
        vocab: &Vocabulary,
    ) -> Option<TagRecord> {
        let path = self.file(subject_id, pack_sha256)?;
        let bytes = read_capped(&path, MAX_RECORD_BYTES as u64).ok()??;
        // SECURITY: unknown fields refused, then validated, then matched to the key (CWE-20).
        let r: TagRecord = serde_json::from_slice(&bytes).ok()?;
        (validate_record(&r, vocab).is_ok()
            && r.subject.id == subject_id
            && r.rule_pack.sha256 == pack_sha256)
            .then_some(r)
    }

    /// Stores a record after validating it.
    ///
    /// # Errors
    /// [`DetectError::Record`] for an invalid record, or I/O errors.
    pub fn put(&self, record: &TagRecord, vocab: &Vocabulary) -> Result<()> {
        validate_record(record, vocab)?;
        let path = self
            .file(&record.subject.id, &record.rule_pack.sha256)
            .ok_or_else(|| DetectError::Record("bad cache key".into()))?;
        let bytes =
            serde_json::to_vec_pretty(record).map_err(|e| DetectError::Record(e.to_string()))?;
        write_atomic(&path, &bytes)
    }
}

// ----------------------------------------------------------------------------
// Local status overlay.
// ----------------------------------------------------------------------------

/// Machine-dependent state of a subject (never stored in a record).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalState {
    /// A backend that can run it is installed.
    Available,
    /// No installed backend can run it.
    NoRuntime,
    /// Blocked by policy or by a changed file.
    Blocked,
    /// Could run but has not been probed.
    Unverified,
}

/// A conformance probe that succeeded on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    /// Task id.
    pub task: String,
    /// Backend name.
    pub backend: String,
    /// Backend version at the time of the probe.
    pub backend_version: String,
    /// When.
    pub verified_at: String,
}

/// A label the user set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserLabel {
    /// Layer.
    pub layer: String,
    /// Value.
    pub value: String,
    /// When.
    pub set_at: String,
}

/// Overlay entry for one subject.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayEntry {
    /// Current state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<LocalState>,
    /// Successful probes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified: Vec<Verification>,
    /// User labels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_labels: Vec<UserLabel>,
}

/// The local overlay: status, probes and user labels keyed by subject id.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalOverlay {
    /// Format version, 1.
    pub overlay_version: u32,
    /// Entries by `sha256:<hex>`.
    pub entries: BTreeMap<String, OverlayEntry>,
}

fn overlay_text(raw: &str) -> Result<String> {
    // SECURITY: overlay text is shown in the UI, so it gets the same treatment (UNX-SR-10).
    clean(raw, 128).ok_or_else(|| DetectError::Record("empty or path-like overlay text".into()))
}

impl LocalOverlay {
    /// Loads an overlay file, or an empty overlay when it does not exist.
    ///
    /// # Errors
    /// I/O errors, a link or non-file, a file over 16 MiB, or malformed JSON.
    pub fn load(path: &Path) -> Result<Self> {
        match read_capped(path, MAX_OVERLAY_BYTES)? {
            None => Ok(Self {
                overlay_version: 1,
                entries: BTreeMap::new(),
            }),
            Some(b) => {
                let o: Self = serde_json::from_slice(&b)
                    .map_err(|e| DetectError::Record(format!("overlay: {e}")))?;
                if o.overlay_version != 1
                    || o.entries
                        .keys()
                        .any(|k| !k.strip_prefix("sha256:").is_some_and(is_hex64))
                {
                    return Err(DetectError::Record("overlay: bad version or key".into()));
                }
                Ok(o)
            }
        }
    }

    /// Saves atomically, owner-only on Unix.
    ///
    /// # Errors
    /// I/O errors.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| DetectError::Record(e.to_string()))?;
        if bytes.len() as u64 > MAX_OVERLAY_BYTES {
            return Err(DetectError::Limit("overlay larger than 16 MiB".into()));
        }
        write_atomic(path, &bytes)
    }

    fn entry(&mut self, subject_id: &str) -> Result<&mut OverlayEntry> {
        if !subject_id.strip_prefix("sha256:").is_some_and(is_hex64) {
            return Err(DetectError::Record(
                "subject id must be sha256:<64 hex>".into(),
            ));
        }
        Ok(self.entries.entry(subject_id.to_string()).or_default())
    }

    /// Sets the machine state of a subject.
    ///
    /// # Errors
    /// [`DetectError::Record`] for a malformed subject id.
    pub fn set_state(&mut self, subject_id: &str, state: LocalState) -> Result<()> {
        self.entry(subject_id)?.state = Some(state);
        Ok(())
    }

    /// Records a successful probe, replacing an older one for the same task and backend.
    ///
    /// # Errors
    /// [`DetectError::Record`] for a malformed id or text.
    pub fn record_verification(
        &mut self,
        subject_id: &str,
        task: &str,
        backend: &str,
        backend_version: &str,
        at: SystemTime,
    ) -> Result<()> {
        let v = Verification {
            task: overlay_text(task)?,
            backend: overlay_text(backend)?,
            backend_version: overlay_text(backend_version)?,
            verified_at: utc_timestamp(at),
        };
        let e = self.entry(subject_id)?;
        e.verified
            .retain(|x| !(x.task == v.task && x.backend == v.backend));
        if e.verified.len() >= MAX_ITEMS {
            return Err(DetectError::Limit("too many probes for one subject".into()));
        }
        e.verified.push(v);
        Ok(())
    }

    /// Tasks verified for a subject with this exact backend version. A probe made
    /// with another version does not count (spec section 1, rule 3).
    pub fn verified_tasks(
        &self,
        subject_id: &str,
        backend: &str,
        backend_version: &str,
    ) -> Vec<String> {
        self.entries
            .get(subject_id)
            .map(|e| {
                e.verified
                    .iter()
                    .filter(|v| v.backend == backend && v.backend_version == backend_version)
                    .map(|v| v.task.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Drops every probe of `backend` not made with `current_version`, for example
    /// after the backend was updated. Returns how many were dropped.
    pub fn expire_backend(&mut self, backend: &str, current_version: &str) -> usize {
        let mut n = 0;
        for e in self.entries.values_mut() {
            let before = e.verified.len();
            e.verified
                .retain(|v| v.backend != backend || v.backend_version == current_version);
            n += before - e.verified.len();
        }
        n
    }

    /// Sets a user label, replacing an earlier one in the same layer.
    ///
    /// # Errors
    /// [`DetectError::Record`] for a malformed id or text.
    pub fn set_user_label(
        &mut self,
        subject_id: &str,
        layer: &str,
        value: &str,
        at: SystemTime,
    ) -> Result<()> {
        let l = UserLabel {
            layer: overlay_text(layer)?,
            value: overlay_text(value)?,
            set_at: utc_timestamp(at),
        };
        let e = self.entry(subject_id)?;
        e.user_labels.retain(|x| x.layer != l.layer);
        if e.user_labels.len() >= MAX_ITEMS {
            return Err(DetectError::Limit("too many labels for one subject".into()));
        }
        e.user_labels.push(l);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{apply, PackOrigin, RulePack};
    use crate::safetensors::{SafetensorsDeclared, TensorDesc};
    use std::time::Duration;

    const ID: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    fn at() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_795_000_000)
    }

    fn sniff(format: &str) -> SniffReport {
        SniffReport {
            format: Some(format.into()),
            format_version: None,
            trust: Some(SniffTrust::Derived),
            safety_class: Some(SafetyClass::S0),
            default_action: None,
            guidance: None,
            matches: Vec::new(),
            extension: None,
            extension_claims: Vec::new(),
            extension_mismatch: false,
            polyglot: false,
            findings: Vec::new(),
        }
    }

    fn st_header() -> SafetensorsHeader {
        SafetensorsHeader {
            header_len: 0,
            data_len: 0,
            tensors: vec![TensorDesc {
                name: "model.diffusion_model.input_blocks.0.0.weight".into(),
                dtype: "F16".into(),
                shape: vec![320, 4, 3, 3],
                data_offsets: [0, 0],
            }],
            metadata: BTreeMap::new(),
            declared: SafetensorsDeclared {
                title: Some("\u{202E}/home/alice/secret-model".into()),
                license: Some("Apache-2.0".into()),
                architecture: Some("llama".into()),
                ..SafetensorsDeclared::default()
            },
            findings: Vec::new(),
        }
    }

    const PACK: &str = r#"{"pack_id":"t","version":"0.1.0","rules":[
      {"id":"image.unet","family":"image","explain":"UNet input block with 4 latent channels",
       "when":{"shape_at":[{"key":"model.diffusion_model.input_blocks.0.0.weight","axis":1,"equals":4}]},
       "emit":[{"layer":"role","value":"denoiser-unet"},{"layer":"arch","value":"unet-ldm"},
               {"layer":"task","value":"text-to-image"},{"layer":"modality-in","value":"text"},
               {"layer":"modality-out","value":"image"},{"layer":"feature","value":"streaming"},
               {"layer":"task","value":"/home/alice"}],
       "confidence":0.9}]}"#;

    fn input<'a>(
        s: &'a SniffReport,
        h: &'a SafetensorsHeader,
        o: Option<&'a RuleOutcome>,
    ) -> RecordInput<'a> {
        RecordInput {
            kind: SubjectKind::Component,
            subject_id: ID,
            display_name: None,
            sniff: s,
            gguf: None,
            gguf_tensors: &[],
            safetensors: Some(h),
            rules: o,
            integrity: Integrity::DigestPending,
            provenance: Provenance::Imported,
            total_bytes: Some(1234),
            location: None,
            generated_at: at(),
        }
    }

    #[test]
    fn builtin_vocabulary_loads() {
        let v = Vocabulary::builtin();
        assert!(v.tasks.contains("text-generation"));
        assert!(v.tasks.contains("nx:voice-chat"));
        assert!(v.roles.contains("lora"));
        assert_eq!(v.licenses.get("apache-2.0").unwrap().0, "apache-2.0");
    }

    #[test]
    fn det16_location_is_validated_and_remote_is_provider_declared() {
        let pack = RulePack::from_json(PACK, PackOrigin::Builtin).unwrap();
        let s = sniff("safetensors");
        let h = st_header();
        let facts = facts_from_safetensors(&h, Some("safetensors"));
        let o = apply(&pack, &facts);
        let v = Vocabulary::builtin();

        // The three locations build; an off-list one is refused at build time.
        for good in ["local", "upstream-local", "remote"] {
            let mut inp = input(&s, &h, Some(&o));
            inp.location = Some(good);
            let (r, _) = build_record(&inp, v).unwrap();
            assert_eq!(r.subject.location.as_deref(), Some(good));
        }
        let mut bad = input(&s, &h, Some(&o));
        bad.location = Some("cloud");
        assert!(build_record(&bad, v).is_err());

        // A remote record may not carry `derived` trust anywhere: its facts
        // are provider-declared, never engine-proven (no bytes inspected).
        let mut inp = input(&s, &h, Some(&o));
        inp.location = Some("remote");
        let (mut r, _) = build_record(&inp, v).unwrap();
        if !r.tasks.is_empty() {
            // The rule pack emits `declared` for metadata-only rules, so a
            // record may already validate; force the case the ceiling forbids.
            r.tasks[0].trust = Trust::Derived;
            let err = validate_record(&r, v).unwrap_err();
            assert!(err.to_string().contains("provider-declared"), "{err}");
        }
        // The same record at `local` validates.
        r.subject.location = None;
        validate_record(&r, v).unwrap_or_else(|e| panic!("local variant must validate: {e}"));
        r.subject.location = Some("upstream-local".into());
        validate_record(&r, v).unwrap();
    }

    #[test]
    fn record_from_rules_validates_and_has_no_local_details() {
        let pack = RulePack::from_json(PACK, PackOrigin::Builtin).unwrap();
        let s = sniff("safetensors");
        let h = st_header();
        let facts = facts_from_safetensors(&h, Some("safetensors"));
        let o = apply(&pack, &facts);
        let (r, dropped) = build_record(&input(&s, &h, Some(&o)), Vocabulary::builtin()).unwrap();
        assert_eq!(
            r.subject.display_name, "unnamed model",
            "path-like title refused"
        );
        assert_eq!(r.architecture.arch, "arch:unet-ldm");
        assert_eq!(
            r.disagreements.len(),
            1,
            "declared llama lost to derived unet-ldm"
        );
        assert_eq!(r.disagreements[0].loser, "arch:llama");
        assert_eq!(r.tasks[0].id, "text-to-image");
        assert_eq!(r.tasks[0].trust, Trust::Derived);
        assert_eq!(r.modality.inputs, vec!["text"]);
        assert_eq!(r.roles[0].role, "denoiser-unet");
        assert!(r.features.is_empty(), "environmental feature dropped");
        assert!(dropped.iter().any(|d| d.value == "streaming"));
        assert!(dropped.iter().any(|d| d.layer == "task"));
        assert_eq!(r.governance.license, "apache-2.0");
        assert_eq!(r.format.encoding, "f16");
        assert_eq!(r.architecture.params, Some(320 * 4 * 3 * 3));
        assert_eq!(r.generated_at.len(), 20);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("alice") && !json.contains('\u{202E}'));
    }

    /// RRB-057: the tensor descriptors name the encoding when the file declares none; hostile sizes do not overflow.
    #[test]
    fn gguf_encoding_comes_from_the_tensors_when_undeclared() {
        let t = |name: &str, ggml_type: u32, shape: &[u64]| GgufTensor {
            name: name.into(),
            ggml_type,
            shape: shape.to_vec(),
            offset: 0,
        };
        assert_eq!(gguf_tensor_encoding(&[]), None);
        assert_eq!(gguf_tensor_encoding(&[t("e", 0, &[0, 8])]), None);
        // Three small F32 norms against one large Q4_K weight: the weight decides.
        let mixed = [
            t("n1", 0, &[8]),
            t("n2", 0, &[8]),
            t("n3", 0, &[8]),
            t("w", 12, &[64, 64]),
        ];
        assert_eq!(gguf_tensor_encoding(&mixed).as_deref(), Some("q4_k"));
        // A tie is decided by name, in either order.
        let (a, b) = (t("a", 1, &[4]), t("b", 0, &[4]));
        assert_eq!(
            gguf_tensor_encoding(&[a.clone(), b.clone()]).as_deref(),
            Some("f16")
        );
        assert_eq!(gguf_tensor_encoding(&[b, a]).as_deref(), Some("f16"));
        // Hostile: the element count overflows, and the type number has no name.
        let big = [t("x", 999, &[u64::MAX, u64::MAX]), t("y", 999, &[u64::MAX])];
        assert_eq!(gguf_tensor_encoding(&big).as_deref(), Some("ggml_999"));
    }

    #[test]
    fn user_pack_tags_are_guessed_and_lose_to_declared() {
        let pack = RulePack::from_json(PACK, PackOrigin::User).unwrap();
        let s = sniff("safetensors");
        let h = st_header();
        let o = apply(&pack, &facts_from_safetensors(&h, Some("safetensors")));
        let (r, _) = build_record(&input(&s, &h, Some(&o)), Vocabulary::builtin()).unwrap();
        assert_eq!(r.tasks[0].trust, Trust::Guessed);
        assert_eq!(r.architecture.arch, "arch:llama");
        assert_eq!(r.disagreements[0].winner, "arch:llama");
    }

    #[test]
    fn without_rules_unknowns_are_listed_and_unknown_files_are_s2() {
        let mut s = sniff("safetensors");
        s.format = None;
        s.safety_class = None;
        let mut h = st_header();
        h.declared = SafetensorsDeclared::default();
        let (r, _) = build_record(&input(&s, &h, None), Vocabulary::builtin()).unwrap();
        assert_eq!(r.format.safety_class, SafetyClass::S2);
        assert_eq!(r.rule_pack.sha256, NO_RULE_PACK_SHA256);
        for u in [
            "modality",
            "tasks",
            "architecture",
            "base",
            "license",
            "format",
        ] {
            assert!(r.unknowns.iter().any(|x| x == u), "{u}");
        }
    }

    #[test]
    fn validation_refuses_local_details_and_bad_values() {
        let s = sniff("safetensors");
        let h = st_header();
        let (r, _) = build_record(&input(&s, &h, None), Vocabulary::builtin()).unwrap();
        let v = Vocabulary::builtin();
        let mut bad = r.clone();
        bad.governance.license = "C:\\Users\\bob\\licence.txt".into();
        assert!(validate_record(&bad, v).is_err());
        let mut bad = r.clone();
        bad.subject.display_name = "x\u{202E}y".into();
        assert!(validate_record(&bad, v).is_err());
        let mut bad = r.clone();
        bad.generated_at = "2026-11-25 00:00:00".into();
        assert!(validate_record(&bad, v).is_err());
        let mut bad = r.clone();
        bad.architecture.arch = "arch:not-registered".into();
        assert!(validate_record(&bad, v).is_err());
        let mut bad = r;
        bad.subject.id = "sha256:abc".into();
        assert!(validate_record(&bad, v).is_err());
        let mut i = input(&s, &h, None);
        i.subject_id = "../../etc/passwd";
        assert!(build_record(&i, v).is_err());
        // `verified` cannot even be parsed as a stored trust level.
        assert!(serde_json::from_str::<Trust>("\"verified\"").is_err());
    }

    #[test]
    fn timestamps_are_utc_rfc3339() {
        assert_eq!(utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            utc_timestamp(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            utc_timestamp(UNIX_EPOCH + Duration::from_secs(1_795_000_000)),
            "2026-11-18T11:06:40Z"
        );
    }

    #[test]
    fn content_digest_is_sha256() {
        let d = content_digest(&mut &b"abc"[..]).unwrap();
        assert_eq!(
            d,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
