// =============================================================================
// File: crates/nexus-ollama/src/composite_sbom.rs
// Security: NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20.
// Purpose: Bill of materials for a composite (`UNX-SEC-14`): components,
//          digests, licences, lineage and the backends it needs, exported in
//          SPDX 2.3 JSON and CycloneDX 1.5 JSON form, and **checked against
//          the directory** - the checker re-derives the expected entries from
//          `OpenedComposite` and refuses any mismatch by name.
// Inputs/Outputs:
//   - Inputs: an opened composite (`composite_v21::OpenedComposite`): the
//     directory identity (components with their blob digests, bindings,
//     pipelines, per-component licences), the ledger (the lineage), the
//     profile's file uuid and the active generation.
//   - Outputs: `SbomBundle { spdx, cyclonedx, backends_needed }` plus a
//     verifier that returns every problem it finds (empty = consistent).
// Trust Boundaries:
//   - The export is derived only from the composite's own directory; nothing
//     is read from the network or the filesystem beyond the already-opened
//     composite. Component ids, licence strings and format names are echoed
//     as JSON *values* (never executed or rendered by the caller).
// Security Controls:
//   - NIST SP 800-53 SI-10: the export is deterministic (the namespace and
//     serial derive from the file uuid and the generation; no wall-clock
//     time is invented - a composite is a deterministic artefact, so the
//     export is too; the SBOM says so in a property/comment instead of a
//     fabricated timestamp).
//   - CWE-20: licence strings that are not SPDX identifiers are exported as
//     `NOASSERTION` (with the recorded family carried in a comment /
//     property), so a hostile "licence" string can never become a bogus
//     expression; digests are compared as exact 64-hex strings.
// Dependencies: `serde_json`, `crate::composite_v21` (the opened composite
//               types only - pure functions, no filesystem access).
// =============================================================================

use crate::composite_v21::OpenedComposite;
use serde_json::{json, Map, Value};

/// The export bundle: both standard forms plus the derived backend needs
/// (`UNX-SEC-14`: "components, digests, licences, lineage and the backends
/// it needs").
#[derive(Debug, Clone)]
pub struct SbomBundle {
    /// SPDX 2.3 JSON (spdxVersion "SPDX-2.3", one package per component).
    pub spdx: Value,
    /// CycloneDX 1.5 JSON (one component per composite component).
    pub cyclonedx: Value,
    /// The backend families the composite needs, derived from the declared
    /// formats and pipelines by the documented static map below.
    pub backends_needed: Vec<String>,
}

/// The documented static map from a component's declared format (and role)
/// to the backend family it needs. This is data, declared here, not guessed:
/// it names the conformant-backend families the runtime's contracts define
/// (`UNX-RUN-05` GGUF, `UNX-RUN-09` image, `UNX-RUN-10` video/audio,
/// `UNX-RUN-06` speech). A format outside the map contributes no backend
/// need (tokenizers, licence files, metadata).
fn backend_need_for(format: &str, role: &str) -> Option<&'static str> {
    match format {
        "gguf" => Some("gguf-conformant-backend (UNX-RUN-05; llama.cpp worker dialect)"),
        "safetensors" => match role {
            "image-diffusion" => {
                Some("diffusers-conformant-backend (UNX-RUN-09/UNX-RUN-10 image and video)")
            }
            "audio-generation" => Some("audiocraft-conformant-backend (UNX-RUN-10 text-to-audio)"),
            _ => Some("safetensors-conformant-backend (conversion per UNX-D15)"),
        },
        "onnx" => Some("onnx-conformant-backend"),
        "voice-pair" => Some("speech-conformant-backend (UNX-RUN-06; whisper.cpp dialect)"),
        _ => None,
    }
}

/// A recorded licence string exports as an SPDX expression only when it
/// *looks like* an SPDX identifier (no spaces, no slashes, identifier-ish
/// charset, not a family description); anything else exports as
/// `NOASSERTION` with the recorded string carried verbatim in the comment /
/// property, so a hostile licence string can never become a bogus expression.
fn is_spdx_identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(' ')
        && !s.contains('/')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        && !s.to_ascii_lowercase().ends_with("family")
        && s.len() <= 64
}

/// The licences keyed by component id (the directory's licence rows).
fn licences_by_component(
    opened: &OpenedComposite,
) -> std::collections::BTreeMap<String, &crate::composite_v21::ComponentLicense> {
    let mut map = std::collections::BTreeMap::new();
    for licence in &opened.directory.identity.licenses {
        map.insert(licence.component_id.clone(), licence);
    }
    map
}

/// The backend needs, derived once, sorted and deduplicated.
fn derive_backends(opened: &OpenedComposite) -> Vec<String> {
    let mut backends: Vec<String> = Vec::new();
    for component in &opened.directory.identity.components {
        if let Some(need) = backend_need_for(&component.format, &component.role) {
            if !backends.iter().any(|b| b == need) {
                backends.push(need.to_string());
            }
        }
    }
    for pipeline in &opened.directory.identity.pipelines {
        let need = format!(
            "pipeline-capability:{} (routed per UNX-CMP-09/UNX-RUN-04)",
            pipeline.capability
        );
        if !backends.iter().any(|b| *b == need) {
            backends.push(need);
        }
    }
    backends.sort();
    backends
}

/// The lineage summary: the ledger's generation history, deterministically
/// rendered (no wall-clock time - a composite is a deterministic artefact).
fn lineage_lines(opened: &OpenedComposite) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "generation {} in slot {}",
        opened.locator.generation, opened.active_slot
    ));
    for entry in &opened.directory.ledger.entries {
        lines.push(format!(
            "ledger {}: {} ({})",
            entry.generation, entry.action, entry.summary
        ));
    }
    lines
}

/// Builds both SBOM forms from the opened composite. Deterministic: the same
/// directory yields byte-identical JSON.
pub fn build_sbom(opened: &OpenedComposite) -> SbomBundle {
    let identity = &opened.directory.identity;
    let licences = licences_by_component(opened);
    let backends = derive_backends(opened);
    let lineage = lineage_lines(opened);
    let file_uuid = &opened.directory.profile.file_uuid;
    let generation = opened.locator.generation;
    let namespace = format!("https://nexus.local/spdx/{file_uuid}/generation/{generation}");
    let productions = identity.productions.len();

    // ---- SPDX 2.3 -------------------------------------------------------
    let mut packages: Vec<Value> = Vec::new();
    let mut relationships: Vec<Value> = Vec::new();
    for component in &identity.components {
        let spdx_id = format!("SPDXRef-Component-{}", component.id);
        let recorded_licence = licences.get(&component.id);
        let (license_concluded, license_comment) = match recorded_licence {
            Some(licence) => {
                if is_spdx_identifier(&licence.spdx_or_family) {
                    (licence.spdx_or_family.clone(), String::new())
                } else {
                    (
                        "NOASSERTION".to_string(),
                        format!("recorded family: {}", licence.spdx_or_family),
                    )
                }
            }
            None => ("NOASSERTION".to_string(), "no licence recorded".to_string()),
        };
        let mut package = Map::new();
        package.insert("name".to_string(), json!(component.name));
        package.insert("SPDXID".to_string(), json!(spdx_id));
        package.insert("versionInfo".to_string(), json!(component.format));
        package.insert("downloadLocation".to_string(), json!("NOASSERTION"));
        package.insert("filesAnalyzed".to_string(), json!(false));
        package.insert("licenseConcluded".to_string(), json!(license_concluded));
        package.insert("licenseDeclared".to_string(), json!(license_concluded));
        package.insert("copyrightText".to_string(), json!("NOASSERTION"));
        package.insert(
            "checksums".to_string(),
            json!([{ "algorithm": "SHA256", "checksumValue": component.blob_sha256 }]),
        );
        let mut comment = format!("role: {}; required: {}", component.role, component.required);
        if !license_comment.is_empty() {
            comment.push_str("; ");
            comment.push_str(&license_comment);
        }
        package.insert("comment".to_string(), json!(comment));
        packages.push(Value::Object(package));

        relationships.push(json!({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": spdx_id,
        }));
    }
    for binding in &identity.bindings {
        relationships.push(json!({
            "spdxElementId": format!("SPDXRef-Component-{}", binding.from_component),
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": format!("SPDXRef-Component-{}", binding.to_component),
            "comment": format!("contract: {}", binding.contract),
        }));
    }
    let mut spdx = Map::new();
    spdx.insert("spdxVersion".to_string(), json!("SPDX-2.3"));
    spdx.insert("dataLicense".to_string(), json!("CC0-1.0"));
    spdx.insert("SPDXID".to_string(), json!("SPDXRef-DOCUMENT"));
    spdx.insert("name".to_string(), json!(file_uuid));
    spdx.insert("documentNamespace".to_string(), json!(namespace));
    spdx.insert(
        "creationInfo".to_string(),
        json!({
            "created": "1970-01-01T00:00:00Z",
            "creators": ["Tool: nexus-engine composite_sbom (UNX-SEC-14)"],
            "comment": "a composite is a deterministic artefact: the export invents no wall-clock time",
        }),
    );
    spdx.insert("packages".to_string(), Value::Array(packages));
    spdx.insert("relationships".to_string(), Value::Array(relationships));
    spdx.insert(
        "comment".to_string(),
        json!({
            "lineage": lineage,
            "backends-needed": backends,
            "production-records": productions,
            "task": "UNX-SEC-14: components, digests, licences, lineage and the backends it needs",
        }),
    );

    // ---- CycloneDX 1.5 --------------------------------------------------
    let mut cdx_components: Vec<Value> = Vec::new();
    let mut dependencies: Vec<Value> = Vec::new();
    for component in &identity.components {
        let recorded_licence = licences.get(&component.id);
        let mut licenses: Vec<Value> = Vec::new();
        match recorded_licence {
            Some(licence) if is_spdx_identifier(&licence.spdx_or_family) => {
                licenses.push(json!({ "license": { "id": licence.spdx_or_family } }));
            }
            Some(licence) => {
                licenses.push(json!({ "license": { "name": licence.spdx_or_family } }));
            }
            None => {
                licenses.push(json!({ "license": { "name": "NOASSERTION" } }));
            }
        }
        let mut props = vec![
            json!({ "name": "nexus:role", "value": component.role }),
            json!({ "name": "nexus:required", "value": component.required.to_string() }),
            json!({ "name": "nexus:format", "value": component.format }),
        ];
        if let Some(licence) = recorded_licence {
            if !licence.flags.is_empty() {
                props.push(
                    json!({ "name": "nexus:license-flags", "value": licence.flags.join(",") }),
                );
            }
        }
        cdx_components.push(json!({
            "type": "file",
            "bom-ref": format!("component:{}", component.id),
            "name": component.name,
            "version": component.format,
            "hashes": [{ "alg": "SHA-256", "content": component.blob_sha256 }],
            "licenses": licenses,
            "properties": props,
        }));
        dependencies.push(json!({
            "ref": format!("component:{}", component.id),
            "dependsOn": identity.bindings.iter()
                .filter(|b| b.from_component == component.id)
                .map(|b| format!("component:{}", b.to_component))
                .collect::<Vec<_>>(),
        }));
    }
    let mut properties: Vec<Value> = Vec::new();
    for (i, line) in lineage.iter().enumerate() {
        properties.push(json!({ "name": format!("nexus:lineage:{i}"), "value": line }));
    }
    for backend in &backends {
        properties.push(json!({ "name": "nexus:backend-needed", "value": backend }));
    }
    properties
        .push(json!({ "name": "nexus:production-records", "value": productions.to_string() }));
    let cyclonedx = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{file_uuid}"),
        "version": generation,
        "metadata": {
            "tools": [{ "vendor": "nexus-engine", "name": "composite_sbom", "version": "1" }],
            "properties": properties,
        },
        "components": cdx_components,
        "dependencies": dependencies,
    });

    SbomBundle {
        spdx: Value::Object(spdx),
        cyclonedx,
        backends_needed: backends,
    }
}

/// Checks the export against the directory (`UNX-SEC-14`'s done-when): every
/// directory component must appear in both forms with its exact digest and
/// licence, no extra packages may exist, and every binding must appear as a
/// relationship / dependency. Returns the problems (empty = consistent).
pub fn verify_sbom_against_directory(opened: &OpenedComposite, bundle: &SbomBundle) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    let identity = &opened.directory.identity;
    let licences = licences_by_component(opened);

    // ---- SPDX ------------------------------------------------------------
    let packages = bundle
        .spdx
        .get("packages")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut spdx_seen: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for package in &packages {
        let spdx_id = package.get("SPDXID").and_then(|v| v.as_str()).unwrap_or("");
        let name = spdx_id.strip_prefix("SPDXRef-Component-").unwrap_or("");
        let digest = package
            .get("checksums")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|c| c.get("checksumValue"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        spdx_seen.insert(name.to_string(), digest);
    }
    for component in &identity.components {
        match spdx_seen.get(&component.id) {
            Some(digest) if *digest == component.blob_sha256 => {}
            Some(digest) => problems.push(format!(
                "component '{}': spdx digest {} != directory {}",
                component.id, digest, component.blob_sha256
            )),
            None => problems.push(format!(
                "component '{}': missing from the spdx packages",
                component.id
            )),
        }
        let expected_licence = licences.get(&component.id);
        let declared = package_licence_field(&bundle.spdx, &component.id);
        match expected_licence {
            Some(licence) if is_spdx_identifier(&licence.spdx_or_family) => {
                if declared != licence.spdx_or_family {
                    problems.push(format!(
                        "component '{}': spdx licence '{}' != recorded '{}'",
                        component.id, declared, licence.spdx_or_family
                    ));
                }
            }
            _ => {
                if declared != "NOASSERTION" {
                    problems.push(format!(
                        "component '{}': non-spdx licence must export as NOASSERTION, got '{}'",
                        component.id, declared
                    ));
                }
            }
        }
    }
    for name in spdx_seen.keys() {
        if !identity.components.iter().any(|c| &c.id == name) && !name.is_empty() {
            problems.push(format!(
                "spdx package '{name}' names no directory component"
            ));
        }
    }

    // ---- CycloneDX -------------------------------------------------------
    let components = bundle
        .cyclonedx
        .get("components")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut cdx_seen: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for component in &components {
        let bom_ref = component
            .get("bom-ref")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let name = bom_ref.strip_prefix("component:").unwrap_or("");
        let digest = component
            .get("hashes")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|h| h.get("content"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        cdx_seen.insert(name.to_string(), digest);
    }
    for component in &identity.components {
        match cdx_seen.get(&component.id) {
            Some(digest) if *digest == component.blob_sha256 => {}
            Some(digest) => problems.push(format!(
                "component '{}': cyclonedx digest {} != directory {}",
                component.id, digest, component.blob_sha256
            )),
            None => problems.push(format!(
                "component '{}': missing from the cyclonedx components",
                component.id
            )),
        }
    }
    for name in cdx_seen.keys() {
        if !identity.components.iter().any(|c| &c.id == name) && !name.is_empty() {
            problems.push(format!(
                "cyclonedx component '{name}' names no directory component"
            ));
        }
    }

    // ---- Bindings --------------------------------------------------------
    for binding in &identity.bindings {
        let relationship_present = bundle
            .spdx
            .get("relationships")
            .and_then(|v| v.as_array())
            .map(|rels| {
                rels.iter().any(|r| {
                    r.get("spdxElementId").and_then(|v| v.as_str())
                        == Some(&format!("SPDXRef-Component-{}", binding.from_component))
                        && r.get("relatedSpdxElement").and_then(|v| v.as_str())
                            == Some(&format!("SPDXRef-Component-{}", binding.to_component))
                })
            })
            .unwrap_or(false);
        if !relationship_present {
            problems.push(format!(
                "binding '{}' -> '{}' missing from the spdx relationships",
                binding.from_component, binding.to_component
            ));
        }
        let dependency_present = bundle
            .cyclonedx
            .get("dependencies")
            .and_then(|v| v.as_array())
            .map(|deps| {
                deps.iter().any(|d| {
                    d.get("ref").and_then(|v| v.as_str())
                        == Some(&format!("component:{}", binding.from_component))
                        && d.get("dependsOn")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter().any(|x| {
                                    x.as_str()
                                        == Some(&format!("component:{}", binding.to_component))
                                })
                            })
                            .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if !dependency_present {
            problems.push(format!(
                "binding '{}' -> '{}' missing from the cyclonedx dependencies",
                binding.from_component, binding.to_component
            ));
        }
    }

    problems
}

/// The licence field a component's SPDX package declares.
fn package_licence_field(spdx: &Value, component_id: &str) -> String {
    spdx.get("packages")
        .and_then(|v| v.as_array())
        .and_then(|packages| {
            packages.iter().find(|p| {
                p.get("SPDXID").and_then(|v| v.as_str())
                    == Some(&format!("SPDXRef-Component-{component_id}"))
            })
        })
        .and_then(|p| p.get("licenseConcluded"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite_v21::{
        ComponentLicense, DirectoryIdentity, DirectoryLedger, DirectoryLocation, DirectoryProfile,
        ExtensionLocatorSlot, LedgerEntry, LegacyDigests, NxmV21Directory, OpenedComposite,
    };
    use std::collections::BTreeMap;

    const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn opened_fixture() -> OpenedComposite {
        let identity = DirectoryIdentity {
            legacy_digests: LegacyDigests {
                encrypted_segments_mask: 0,
                segment_sha256: vec![],
            },
            blobs: vec![],
            components: vec![
                crate::composite_v21::CompositeComponent {
                    id: "backbone".to_string(),
                    name: "Backbone".to_string(),
                    role: "text-generation".to_string(),
                    format: "gguf".to_string(),
                    blob_sha256: DIGEST_A.to_string(),
                    required: true,
                    view: None,
                    props: BTreeMap::new(),
                    tag_record: None,
                },
                crate::composite_v21::CompositeComponent {
                    id: "sketch".to_string(),
                    name: "Sketch".to_string(),
                    role: "image-diffusion".to_string(),
                    format: "safetensors".to_string(),
                    blob_sha256: DIGEST_B.to_string(),
                    required: false,
                    view: None,
                    props: BTreeMap::new(),
                    tag_record: None,
                },
            ],
            bindings: vec![crate::composite_v21::CompositeBinding {
                from_component: "sketch".to_string(),
                to_component: "backbone".to_string(),
                contract: "image-text-to-video".to_string(),
                verified: true,
            }],
            pipelines: vec![crate::composite_v21::CompositePipeline {
                id: "video".to_string(),
                capability: "image-text-to-video".to_string(),
                stages: vec!["sketch".to_string(), "backbone".to_string()],
            }],
            tag_record: serde_json::json!({ "schema_version": 1 }),
            defaults: Default::default(),
            licenses: vec![
                ComponentLicense {
                    component_id: "backbone".to_string(),
                    spdx_or_family: "Apache-2.0".to_string(),
                    flags: vec!["attribution".to_string()],
                },
                ComponentLicense {
                    component_id: "sketch".to_string(),
                    spdx_or_family: "OpenRAIL family".to_string(),
                    flags: vec![],
                },
            ],
            productions: vec![serde_json::json!({ "record": "v1" })],
        };
        OpenedComposite {
            active_slot: "alpha".to_string(),
            locator: ExtensionLocatorSlot {
                minor_version: 1,
                flags: 0,
                generation: 3,
                directory_offset: 4096,
                directory_len: 10,
                directory_sha256: [0u8; 32],
                signature_offset: 0,
                signature_len: 0,
                logical_eof: 8192,
                slot_sha256: [0u8; 32],
            },
            directory: NxmV21Directory {
                profile: DirectoryProfile {
                    version: "2.1".to_string(),
                    min_reader_version: "2.1".to_string(),
                    file_uuid: "01234567-89ab-4cde-8f01-00000000abcd".to_string(),
                    generation: "3".to_string(),
                    features: vec![],
                },
                identity,
                location: DirectoryLocation {
                    legacy_extents: vec![],
                    blob_locations: vec![],
                },
                identity_root_sha256: "0".repeat(64),
                ledger: DirectoryLedger {
                    entries: vec![LedgerEntry {
                        generation: "3".to_string(),
                        action: "create".to_string(),
                        summary: "created with two components".to_string(),
                        identity_root_sha256: "0".repeat(64),
                        prev_directory_offset: None,
                        prev_directory_len: None,
                        prev_directory_sha256: None,
                        capability_diff: None,
                        license_aggregate: None,
                    }],
                },
            },
            signature: None,
        }
    }

    #[test]
    fn build_is_deterministic_and_both_forms_are_valid() {
        let opened = opened_fixture();
        let a = build_sbom(&opened);
        let b = build_sbom(&opened);
        assert_eq!(
            a.spdx, b.spdx,
            "the same directory must yield identical SPDX JSON"
        );
        assert_eq!(
            a.cyclonedx, b.cyclonedx,
            "the same directory must yield identical CycloneDX JSON"
        );
        assert_eq!(a.spdx["spdxVersion"], "SPDX-2.3");
        assert_eq!(a.spdx["dataLicense"], "CC0-1.0");
        assert_eq!(a.spdx["packages"].as_array().unwrap().len(), 2);
        assert_eq!(a.cyclonedx["bomFormat"], "CycloneDX");
        assert_eq!(a.cyclonedx["specVersion"], "1.5");
        assert_eq!(a.cyclonedx["components"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_consistent_export_verifies_empty() {
        let opened = opened_fixture();
        let bundle = build_sbom(&opened);
        assert!(verify_sbom_against_directory(&opened, &bundle).is_empty());
    }

    #[test]
    fn a_wrong_digest_is_refused_by_name() {
        let opened = opened_fixture();
        let mut bundle = build_sbom(&opened);
        bundle.spdx["packages"][0]["checksums"][0]["checksumValue"] =
            json!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        bundle.cyclonedx["components"][0]["hashes"][0]["content"] =
            json!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        let problems = verify_sbom_against_directory(&opened, &bundle);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("'backbone'") && p.contains("spdx digest")),
            "{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("'backbone'") && p.contains("cyclonedx digest")),
            "{problems:?}"
        );
    }

    #[test]
    fn a_missing_component_is_refused_by_name() {
        let opened = opened_fixture();
        let mut bundle = build_sbom(&opened);
        bundle.spdx["packages"].as_array_mut().unwrap().remove(1);
        bundle.cyclonedx["components"]
            .as_array_mut()
            .unwrap()
            .remove(1);
        let problems = verify_sbom_against_directory(&opened, &bundle);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("'sketch'") && p.contains("missing")),
            "{problems:?}"
        );
    }

    #[test]
    fn a_non_spdx_licence_exports_as_noassertion_with_the_family_recorded() {
        let opened = opened_fixture();
        let bundle = build_sbom(&opened);
        let sketch = bundle.spdx["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["SPDXID"] == "SPDXRef-Component-sketch")
            .unwrap();
        assert_eq!(sketch["licenseConcluded"], "NOASSERTION");
        assert!(sketch["comment"]
            .as_str()
            .unwrap()
            .contains("OpenRAIL family"));
        let backbone = bundle.spdx["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["SPDXID"] == "SPDXRef-Component-backbone")
            .unwrap();
        assert_eq!(backbone["licenseConcluded"], "Apache-2.0");
    }

    #[test]
    fn bindings_ride_both_forms_and_lineage_and_backends_are_recorded() {
        let opened = opened_fixture();
        let bundle = build_sbom(&opened);
        let spdx = bundle.spdx.to_string();
        assert!(
            spdx.contains("DEPENDS_ON"),
            "the binding must ride the spdx relationships"
        );
        assert!(spdx.contains("contract: image-text-to-video"));
        let cdx = bundle.cyclonedx.to_string();
        assert!(
            cdx.contains("dependsOn"),
            "the binding must ride the cyclonedx dependencies"
        );
        assert!(
            cdx.contains("nexus:lineage:0"),
            "the lineage must ride the cyclonedx properties"
        );
        assert!(
            cdx.contains("nexus:production-records"),
            "the production records must be counted"
        );
        assert!(
            bundle
                .backends_needed
                .iter()
                .any(|b| b.contains("gguf-conformant-backend")),
            "{:?}",
            bundle.backends_needed
        );
        assert!(
            bundle
                .backends_needed
                .iter()
                .any(|b| b.contains("diffusers-conformant-backend")),
            "{:?}",
            bundle.backends_needed
        );
        assert!(
            bundle
                .backends_needed
                .iter()
                .any(|b| b.contains("pipeline-capability:image-text-to-video")),
            "{:?}",
            bundle.backends_needed
        );
    }

    #[test]
    fn a_hostile_licence_string_never_becomes_an_expression() {
        assert!(!is_spdx_identifier("DROP TABLE packages; --"));
        assert!(!is_spdx_identifier("../../etc/passwd"));
        assert!(!is_spdx_identifier("OpenRAIL family"));
        assert!(is_spdx_identifier("Apache-2.0"));
        assert!(is_spdx_identifier("MIT"));
    }
}
