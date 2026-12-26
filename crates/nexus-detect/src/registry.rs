// =============================================================================
// File: crates/nexus-detect/src/registry.rs
// Purpose: Loads the declarative format registry `registry/unx-formats.json`
//          (`UNX-DOC-09`) so the sniffer is driven by data: a format with a
//          fixed magic is added by editing the registry, not the code.
// Inputs:  The registry JSON. The built-in copy is compiled in from the
//          repository; `from_json` accepts another copy (for tests or updates).
// Outputs: `FormatRegistry` with validated, normalised entries.
// Trust boundary: The registry is repository data, reviewed like code, but it is
//          still validated (sizes, counts, hex, duplicates) before use (CWE-20).
// Security controls:
//   - CWE-20 / CWE-400: caps on entry count, magic length, offset and marker count;
//     unknown detection methods are refused rather than ignored (fail closed).
// Dependencies: serde, serde_json.
// =============================================================================

//! The format registry (`registry/unx-formats.json`).

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::{DetectError, Result};

/// The registry as committed in the repository (`UNX-DOC-09`).
const BUILTIN_JSON: &str = include_str!("../../../registry/unx-formats.json");

/// Caps on registry content (CWE-400).
const MAX_FORMATS: usize = 1024;
const MAX_MAGIC_BYTES: usize = 64;
const MAX_MAGIC_OFFSET: u64 = 1024 * 1024;
const MAX_MARKERS: usize = 64;

/// Safety class of a format (page 02): S0 safe to parse, S1 safe with care, S2 can
/// carry code. Ordered so that the higher class wins when several apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SafetyClass {
    /// Plain data, parsed in the core.
    S0,
    /// Data with a complex structure; parsed with extra limits or in a helper.
    S1,
    /// Can carry executable content (pickle and similar); refused or sandboxed.
    S2,
}

/// How a format is recognised (registry `detection.method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    /// Fixed bytes at a fixed offset.
    MagicBytes,
    /// Little-endian u64 length followed by a JSON object (safetensors family).
    FramedJsonHeader,
    /// ZIP archive whose member names contain the markers.
    ZipCentralDirectory,
    /// POSIX tar archive whose member names contain the markers.
    TarHeader,
    /// Protobuf model; not byte-sniffed in this version (extension hint only).
    ProtobufBounded,
    /// XML root element; not byte-sniffed in this version (extension hint only).
    XmlRoot,
    /// Folder layout recognised by file names (not a single-file format).
    FolderMarkers,
    /// No usable signature: recognised by extension only, at the lowest trust.
    ExtensionOnlyOpaque,
}

#[derive(Debug, Deserialize)]
struct RawRegistry {
    schema_version: u32,
    formats: Vec<RawFormat>,
}

#[derive(Debug, Deserialize)]
struct RawFormat {
    id: String,
    name: String,
    kind: String,
    extensions: Vec<String>,
    detection: RawDetection,
    safety_class: SafetyClass,
    planned_tier: String,
    default_action: String,
    #[serde(default)]
    guidance: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawDetection {
    method: Method,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    magic_hex: Option<String>,
    #[serde(default)]
    markers: Vec<String>,
}

/// One validated registry entry.
#[derive(Debug, Clone, Serialize)]
pub struct FormatEntry {
    /// Stable id, for example `gguf`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// `single-file`, `folder-layout`, `archive`, `opaque`, ...
    pub kind: String,
    /// Lower-case extensions with the leading dot.
    pub extensions: Vec<String>,
    /// Recognition method.
    pub method: Method,
    /// Byte offset of the magic.
    pub offset: u64,
    /// Magic bytes (empty when the method has none).
    pub magic: Vec<u8>,
    /// Member or file names the method looks for.
    pub markers: Vec<String>,
    /// Safety class.
    pub safety_class: SafetyClass,
    /// Planned support tier (T1 to T4).
    pub planned_tier: String,
    /// What NEXUS does with the format by default.
    pub default_action: String,
    /// Guidance shown when the format is refused.
    pub guidance: Option<String>,
}

/// The validated format registry.
#[derive(Debug, Clone)]
pub struct FormatRegistry {
    formats: Vec<FormatEntry>,
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.len() / 2 > MAX_MAGIC_BYTES {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

impl FormatRegistry {
    /// The registry compiled in from `registry/unx-formats.json`, parsed once.
    ///
    /// # Panics
    /// Never in a released build: the built-in copy is checked by this crate's tests.
    pub fn builtin() -> &'static FormatRegistry {
        static REG: OnceLock<FormatRegistry> = OnceLock::new();
        REG.get_or_init(|| {
            FormatRegistry::from_json(BUILTIN_JSON)
                .expect("registry/unx-formats.json is validated by the crate tests")
        })
    }

    /// Parses and validates a registry document.
    ///
    /// # Errors
    /// [`DetectError::Registry`] for an unknown schema version, too many entries, a
    /// duplicate id, bad hex, an oversized magic or offset, or a magic-bytes entry
    /// without a magic.
    pub fn from_json(json: &str) -> Result<Self> {
        let raw: RawRegistry =
            serde_json::from_str(json).map_err(|e| DetectError::Registry(e.to_string()))?;
        if raw.schema_version != 1 {
            return Err(DetectError::Registry(format!(
                "unsupported schema_version {}",
                raw.schema_version
            )));
        }
        if raw.formats.len() > MAX_FORMATS {
            return Err(DetectError::Registry("too many formats".into()));
        }
        let mut seen = std::collections::HashSet::new();
        let mut formats = Vec::with_capacity(raw.formats.len());
        for f in raw.formats {
            if !seen.insert(f.id.clone()) {
                return Err(DetectError::Registry(format!("duplicate id {}", f.id)));
            }
            let magic = match f.detection.magic_hex.as_deref() {
                Some(h) => decode_hex(h)
                    .ok_or_else(|| DetectError::Registry(format!("bad magic_hex for {}", f.id)))?,
                None => Vec::new(),
            };
            let offset = f.detection.offset.unwrap_or(0);
            if offset > MAX_MAGIC_OFFSET || f.detection.markers.len() > MAX_MARKERS {
                return Err(DetectError::Registry(format!(
                    "limits exceeded for {}",
                    f.id
                )));
            }
            if f.detection.method == Method::MagicBytes && magic.is_empty() {
                return Err(DetectError::Registry(format!("{} has no magic", f.id)));
            }
            formats.push(FormatEntry {
                id: f.id,
                name: f.name,
                kind: f.kind,
                extensions: f
                    .extensions
                    .iter()
                    .map(|e| e.to_ascii_lowercase())
                    .collect(),
                method: f.detection.method,
                offset,
                magic,
                markers: f.detection.markers,
                safety_class: f.safety_class,
                planned_tier: f.planned_tier,
                default_action: f.default_action,
                guidance: f.guidance,
            });
        }
        Ok(Self { formats })
    }

    /// All entries, in registry order.
    pub fn formats(&self) -> &[FormatEntry] {
        &self.formats
    }

    /// The entry with `id`, if any.
    pub fn get(&self, id: &str) -> Option<&FormatEntry> {
        self.formats.iter().find(|f| f.id == id)
    }

    /// File formats whose extensions include `ext` (lower-case, with dot). Folder
    /// layouts are left out: one of their files alone does not claim the layout.
    pub fn claimed_by_extension(&self, ext: &str) -> Vec<&FormatEntry> {
        self.formats
            .iter()
            .filter(|f| {
                f.method != Method::FolderMarkers
                    && f.kind != "folder-layout"
                    && f.extensions.iter().any(|e| e == ext)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_registry_loads_and_has_the_container_magics() {
        let r = FormatRegistry::builtin();
        assert!(r.formats().len() >= 20);
        assert_eq!(r.get("nexus-v1").unwrap().magic, b"NEXUS\x00\x01\x00");
        assert_eq!(r.get("nxm-v2").unwrap().magic, b"NXM\x00\x02\x00\x00\x00");
        assert_eq!(r.get("gguf").unwrap().magic, b"GGUF");
        assert_eq!(
            r.get("pickle-raw-or-joblib").unwrap().safety_class,
            SafetyClass::S2
        );
        assert!(r
            .claimed_by_extension(".gguf")
            .iter()
            .any(|f| f.id == "gguf"));
        // UNX-FMT-14: the LiteRT-LM and MediaPipe bundle kinds are named by
        // extension (page 02 section 3.9), so they are never shown as unknown.
        assert!(r
            .claimed_by_extension(".litertlm")
            .iter()
            .any(|f| f.id == "litertlm-bundle"));
        assert!(r
            .claimed_by_extension(".task")
            .iter()
            .any(|f| f.id == "mediapipe-task-bundle"));
    }

    /// The guidance is shown to people as the reason of a refusal, so it holds no plan number.
    #[test]
    fn builtin_guidance_holds_no_plan_number() {
        for f in FormatRegistry::builtin().formats() {
            let text = f.guidance.as_deref().unwrap_or("");
            assert!(!text.contains("UNX-"), "{}: {text}", f.id);
            assert!(!text.contains("page 0"), "{}: {text}", f.id);
        }
    }

    #[test]
    fn malformed_registries_are_refused() {
        let one = |det: &str| {
            format!(
                r#"{{"schema_version":1,"task_id":"UNX-DOC-09","formats":[{{"id":"x","name":"x","kind":"single-file","extensions":[],"detection":{det},"safety_class":"S0","planned_tier":"T1","default_action":"inspect-only"}}]}}"#
            )
        };
        assert!(FormatRegistry::from_json(&one(
            r#"{"method":"magic-bytes","rule":"r","magic_hex":"4747"}"#
        ))
        .is_ok());
        assert!(FormatRegistry::from_json(&one(r#"{"method":"magic-bytes","rule":"r"}"#)).is_err());
        assert!(FormatRegistry::from_json(&one(
            r#"{"method":"magic-bytes","rule":"r","magic_hex":"zz"}"#
        ))
        .is_err());
        assert!(FormatRegistry::from_json(&one(
            r#"{"method":"magic-bytes","rule":"r","magic_hex":"474"}"#
        ))
        .is_err());
        assert!(FormatRegistry::from_json(&one(r#"{"method":"teleport","rule":"r"}"#)).is_err());
        assert!(FormatRegistry::from_json(&one(&format!(
            r#"{{"method":"magic-bytes","rule":"r","magic_hex":"{}"}}"#,
            "00".repeat(65)
        )))
        .is_err());
        assert!(FormatRegistry::from_json(r#"{"schema_version":2,"formats":[]}"#).is_err());
    }
}
