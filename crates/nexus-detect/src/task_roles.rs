// =============================================================================
// File: crates/nexus-detect/src/task_roles.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-400 (role-id validation against registry, bounded table).
// Purpose: The task-to-roles table (`UNX-TAX-11`, page 03 section 9.2) as
//          data plus the check that turns an unsatisfied capability into an
//          `incomplete` verdict that NAMES the missing parts.
//
// The registry (`registry/unx-task-roles.json`, pinned to the page 03 table)
// states, for every capability of section 9.2:
//   - `required` roles (all must be present),
//   - `required_one_of` groups (at least one listed role must be present,
//     e.g. `denoiser-unet` or `denoiser-dit`),
//   - `required_alternative_groups` (each group is a list of alternative
//     role SETS, one of which must be fully present - this encodes the
//     text-to-speech front-end/synthesizer and image-to-video conditioning
//     structures exactly as the page states them),
//   - `optional` roles (never make a capability incomplete),
//   - `requires_capability` (another capability that must hold, e.g. the
//     text-to-image set behind the control and adapter modifier rows),
//   - `must_match` (the structural checks the rule pack and conformance
//     probes must make) and `notes`.
//
// [`missing_parts`] evaluates a capability against the roles present on a
// record and returns the missing parts as human-readable strings - "missing
// role: vae", "one of: denoiser-unet or denoiser-dit", "alternative set
// missing: one of [tokenizer] or [phonemizer]" - so `incomplete` names what
// is missing, which is the task's Done-when. An unknown capability is an
// error, not an empty list: callers fail closed instead of silently
// declaring something complete (`CWE-20`).
//
// Security posture:
//   - CWE-20: every role id referenced by the table is validated against the
//     `unx-features-and-roles.json` role registry at load time; unknown ids
//     refuse the table rather than silently passing through to records.
//   - CWE-400: capability/role lengths are capped; the table is a fixed,
//     reviewed data file compiled into the binary.
// =============================================================================

//! Task-to-roles table and missing-part evaluation (`UNX-TAX-11`).

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// The built-in table (`UNX-TAX-11`).
pub const TASK_ROLES_JSON: &str = include_str!("../../../registry/unx-task-roles.json");

/// Largest capability id and role id length accepted (`CWE-400`).
pub const MAX_ID_CHARS: usize = 64;

/// One capability's role requirements.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TaskRoles {
    pub capability: String,
    pub required: Vec<String>,
    pub required_one_of: Vec<Vec<String>>,
    pub required_alternative_groups: Vec<Vec<Vec<String>>>,
    pub optional: Vec<String>,
    pub requires_capability: Vec<String>,
    pub must_match: Vec<String>,
    pub notes: String,
}

/// The loaded table, keyed by capability id.
pub struct TaskRoleTable {
    entries: BTreeMap<String, TaskRoles>,
}

impl TaskRoleTable {
    /// Parses and validates the table. Every role id (in any position) must
    /// exist in `known_roles` (the role registry of `UNX-TAX-03`);
    /// `requires_capability` entries must resolve to capabilities in the
    /// table itself. Refuses duplicates and empty ids (`CWE-20`).
    pub fn from_json(json: &str, known_roles: &BTreeSet<String>) -> Result<Self, String> {
        let bad = |m: &str| format!("task roles table: {m}");
        let v: serde_json::Value = serde_json::from_str(json).map_err(|e| bad(&e.to_string()))?;
        let caps = v
            .get("capabilities")
            .and_then(|c| c.as_array())
            .ok_or_else(|| bad("no capabilities array"))?;
        if caps.is_empty() {
            return Err(bad("empty capabilities array"));
        }
        let mut entries = BTreeMap::new();
        for c in caps {
            let get = |k: &str| -> Vec<String> {
                c.get(k)
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let capability = c
                .get("capability")
                .and_then(|x| x.as_str())
                .ok_or_else(|| bad("capability without id"))?
                .to_string();
            if capability.is_empty() || capability.chars().count() > MAX_ID_CHARS {
                return Err(bad("capability id length"));
            }
            let required = get("required");
            let required_one_of: Vec<Vec<String>> = c
                .get("required_one_of")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .map(|g| {
                            g.as_array()
                                .map(|g2| {
                                    g2.iter()
                                        .filter_map(|s| s.as_str().map(str::to_string))
                                        .collect()
                                })
                                .unwrap_or_default()
                        })
                        .collect()
                })
                .unwrap_or_default();
            let required_alternative_groups: Vec<Vec<Vec<String>>> = c
                .get("required_alternative_groups")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .map(|g| {
                            g.as_array()
                                .map(|alts| {
                                    alts.iter()
                                        .map(|alt| {
                                            alt.as_array()
                                                .map(|a2| {
                                                    a2.iter()
                                                        .filter_map(|s| {
                                                            s.as_str().map(str::to_string)
                                                        })
                                                        .collect()
                                                })
                                                .unwrap_or_default()
                                        })
                                        .collect()
                                })
                                .unwrap_or_default()
                        })
                        .collect()
                })
                .unwrap_or_default();
            let optional = get("optional");
            let requires_capability = get("requires_capability");
            let must_match = get("must_match");
            let notes = c
                .get("notes")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            let check = |role: &str, where_: &str| -> Result<(), String> {
                if role.is_empty() || role.chars().count() > MAX_ID_CHARS {
                    return Err(bad(&format!("role id length in {capability} ({where_})")));
                }
                if !known_roles.contains(role) {
                    return Err(bad(&format!(
                        "unknown role '{role}' in {capability} ({where_})"
                    )));
                }
                Ok(())
            };
            for r in &required {
                check(r, "required")?;
            }
            for g in &required_one_of {
                if g.len() < 2 {
                    return Err(bad(&format!(
                        "required_one_of group smaller than 2 in {capability}"
                    )));
                }
                for r in g {
                    check(r, "required_one_of")?;
                }
            }
            for group in &required_alternative_groups {
                if group.len() < 2 {
                    return Err(bad(&format!(
                        "alternative group with fewer than two sets in {capability}"
                    )));
                }
                for alt in group {
                    for r in alt {
                        check(r, "required_alternative_groups")?;
                    }
                }
            }
            for r in &optional {
                check(r, "optional")?;
            }
            if entries
                .insert(
                    capability.clone(),
                    TaskRoles {
                        capability: capability.clone(),
                        required,
                        required_one_of,
                        required_alternative_groups,
                        optional,
                        requires_capability,
                        must_match,
                        notes,
                    },
                )
                .is_some()
            {
                return Err(bad("duplicate capability"));
            }
        }
        // Cross-references must resolve to capabilities of the table.
        for entry in entries.values() {
            for dep in &entry.requires_capability {
                if !entries.contains_key(dep) {
                    return Err(bad(&format!(
                        "{} requires unknown capability '{}'",
                        entry.capability, dep
                    )));
                }
            }
        }
        Ok(Self { entries })
    }

    /// The built-in table validated against the role registry.
    pub fn builtin() -> Result<Self, String> {
        let known: BTreeSet<String> = crate::record::Vocabulary::from_json(
            crate::record::HF_TASKS_JSON,
            crate::record::FEATURES_JSON,
            crate::record::LICENSES_JSON,
        )
        .map_err(|e| format!("task roles table: role registry: {e}"))?
        .roles();
        Self::from_json(TASK_ROLES_JSON, &known)
    }

    /// Every capability id, sorted.
    pub fn capabilities(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// The requirements of one capability; unknown ids are errors (`CWE-20`).
    pub fn get(&self, capability: &str) -> Result<&TaskRoles, String> {
        self.entries
            .get(capability)
            .ok_or_else(|| format!("unknown capability '{capability}'"))
    }

    /// Evaluates one capability against the roles present on a record and the
    /// capabilities already known to hold. Returns the missing parts, each a
    /// human-readable string naming what is absent - so `incomplete` names
    /// the missing part. Empty means the capability's role requirements are
    /// satisfied (structural `must_match` checks are the rule pack's job and
    /// are listed for the caller in [`TaskRoles::must_match`]).
    pub fn missing_parts(
        &self,
        capability: &str,
        present_roles: &BTreeSet<String>,
        satisfied_capabilities: &BTreeSet<String>,
    ) -> Result<Vec<String>, String> {
        let e = self.get(capability)?;
        let mut missing = Vec::new();
        for r in &e.required {
            if !present_roles.contains(r) {
                missing.push(format!("missing role: {r}"));
            }
        }
        for group in &e.required_one_of {
            if !group.iter().any(|r| present_roles.contains(r)) {
                missing.push(format!("one of: {}", group.join(" or ")));
            }
        }
        for (gi, group) in e.required_alternative_groups.iter().enumerate() {
            let any_set = group
                .iter()
                .any(|alt| alt.iter().all(|r| present_roles.contains(r)));
            if !any_set {
                let alts: Vec<String> = group
                    .iter()
                    .map(|alt| format!("[{}]", alt.join(" + ")))
                    .collect();
                missing.push(format!(
                    "alternative set {} missing: {}",
                    gi + 1,
                    alts.join(" or ")
                ));
            }
        }
        for dep in &e.requires_capability {
            if !satisfied_capabilities.contains(dep) {
                missing.push(format!("missing capability: {dep}"));
            }
        }
        Ok(missing)
    }

    /// For one part of a model: every capability that needs at least one of
    /// `present_roles`, with what is still missing. Empty when the roles
    /// already complete a capability (then it is a model, not a part) or fit
    /// none. `any-to-any` has no role list and is never named.
    pub fn needs_of_part(&self, present_roles: &BTreeSet<String>) -> Vec<(String, Vec<String>)> {
        let mut needs = Vec::new();
        for (id, e) in &self.entries {
            let wanted = e
                .required
                .iter()
                .chain(e.required_one_of.iter().flatten())
                .chain(e.required_alternative_groups.iter().flatten().flatten())
                .any(|r| present_roles.contains(r));
            if !wanted {
                continue;
            }
            // The id comes from the table itself, so the lookup cannot fail.
            match self.missing_parts(id, present_roles, &BTreeSet::new()) {
                Ok(m) if m.is_empty() => return Vec::new(),
                Ok(m) => needs.push((id.clone(), m)),
                Err(_) => {}
            }
        }
        needs
    }

    /// True when the role requirements of `capability` are satisfied.
    /// Unknown capabilities are errors, never silently complete (`CWE-20`).
    pub fn is_complete(
        &self,
        capability: &str,
        present_roles: &BTreeSet<String>,
        satisfied_capabilities: &BTreeSet<String>,
    ) -> Result<bool, String> {
        Ok(self
            .missing_parts(capability, present_roles, satisfied_capabilities)?
            .is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known_roles() -> BTreeSet<String> {
        crate::record::Vocabulary::from_json(
            crate::record::HF_TASKS_JSON,
            crate::record::FEATURES_JSON,
            crate::record::LICENSES_JSON,
        )
        .expect("registries")
        .roles()
    }

    #[test]
    fn every_section_9_2_capability_is_in_the_table() {
        let table = TaskRoleTable::builtin().expect("builtin table");
        let expected = [
            "text-generation",
            "image-text-to-text",
            "audio-text-to-text",
            "feature-extraction",
            "sentence-similarity",
            "text-retrieval",
            "text-to-image",
            "image-to-image",
            "image-to-image/image-inpainting",
            "control-features",
            "style-and-subject-adapters",
            "image-to-image/super-resolution",
            "automatic-speech-recognition",
            "text-ranking",
            "text-to-speech",
            "nx:voice-chat",
            "text-to-video",
            "image-to-video",
            "any-to-any",
        ];
        let caps = table.capabilities();
        for e in expected {
            assert!(caps.iter().any(|c| c == e), "{e} missing from the table");
        }
        assert_eq!(
            caps.len(),
            expected.len(),
            "no extra rows beyond section 9.2"
        );
    }

    #[test]
    fn unknown_capability_is_an_error_not_a_silent_complete() {
        let table = TaskRoleTable::builtin().expect("builtin table");
        let present = BTreeSet::new();
        let none = BTreeSet::new();
        assert!(table
            .missing_parts("robotics-obscura", &present, &none)
            .is_err());
        assert!(table
            .is_complete("robotics-obscura", &present, &none)
            .is_err());
    }

    #[test]
    fn a_part_lists_what_it_still_needs_and_nothing_unrelated() {
        let table = TaskRoleTable::builtin().expect("builtin table");
        let unet: BTreeSet<String> = ["denoiser-unet".to_string()].into();
        let needs: BTreeMap<_, _> = table.needs_of_part(&unet).into_iter().collect();
        assert!(needs["text-to-image"].contains(&"missing role: vae".to_string()));
        assert!(!needs.contains_key("text-generation"), "{needs:?}");
        assert!(!needs.contains_key("any-to-any"));
        // Whisper is a whole recogniser on its own.
        let asr: BTreeSet<String> = ["asr".to_string()].into();
        assert!(table.needs_of_part(&asr).is_empty());
        assert!(table.needs_of_part(&BTreeSet::new()).is_empty());
    }

    #[test]
    fn incomplete_names_the_missing_part() {
        let table = TaskRoleTable::builtin().expect("builtin table");
        let none = BTreeSet::new();
        // text-to-image without the VAE: the reason names it.
        let present: BTreeSet<String> = ["text-encoder", "tokenizer", "denoiser-unet"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let missing = table
            .missing_parts("text-to-image", &present, &none)
            .expect("known capability");
        assert!(missing.iter().any(|m| m.contains("vae")), "{missing:?}");
        // The denoiser one-of passes with either denoiser.
        let with_dit: BTreeSet<String> = ["text-encoder", "tokenizer", "denoiser-dit"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let missing2 = table
            .missing_parts("text-to-image", &with_dit, &none)
            .expect("known");
        assert!(missing2.iter().any(|m| m.contains("vae")));
        assert!(!missing2.iter().any(|m| m.contains("denoiser")));
        // Complete: nothing missing.
        let full: BTreeSet<String> = ["text-encoder", "tokenizer", "denoiser-unet", "vae"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(table
            .is_complete("text-to-image", &full, &none)
            .expect("known"));
        // Optional roles never make a capability incomplete.
        let partial_tts: BTreeSet<String> = ["tokenizer", "tts-end-to-end"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(table
            .is_complete("text-to-speech", &partial_tts, &none)
            .expect("known"));
        // Alternative sets: acoustic needs a vocoder or a codec.
        let acoustic_only: BTreeSet<String> = ["tokenizer", "tts-acoustic"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let missing3 = table
            .missing_parts("text-to-speech", &acoustic_only, &none)
            .expect("known");
        assert!(missing3
            .iter()
            .any(|m| m.contains("vocoder") && m.contains("audio-codec")));
        // Requires-capability: the adapter rows need the text-to-image set.
        let lora_only: BTreeSet<String> = ["lora"].iter().map(|s| s.to_string()).collect();
        let missing4 = table
            .missing_parts("style-and-subject-adapters", &lora_only, &none)
            .expect("known");
        assert!(missing4.iter().any(|m| m.contains("text-to-image")));
        let with_t2i: BTreeSet<String> = ["text-to-image"].iter().map(|s| s.to_string()).collect();
        assert!(table
            .is_complete("style-and-subject-adapters", &lora_only, &with_t2i)
            .expect("known"));
    }

    #[test]
    fn tables_with_unknown_roles_or_bad_cross_refs_are_refused() {
        let known = known_roles();
        let src = TASK_ROLES_JSON.replace("\r\n", "\n");
        let mut table_json = src.clone();
        // Inject an unknown role into text-generation's required list.
        table_json = table_json.replace(
            "\"capability\": \"text-generation\",\n   \"required\": [\"llm\", \"tokenizer\"],",
            "\"capability\": \"text-generation\",\n   \"required\": [\"llm\", \"tokenizer\", \"role-not-in-registry\"],",
        );
        assert!(TaskRoleTable::from_json(&table_json, &known).is_err());
        // A requires_capability pointing outside the table is refused.
        let bad_ref = src.replace(
            "\"requires_capability\": [\"text-to-speech\"],",
            "\"requires_capability\": [\"capability-not-in-table\"],",
        );
        assert!(TaskRoleTable::from_json(&bad_ref, &known).is_err());
        // A one-of group smaller than two is refused (it would be a silent
        // plain requirement).
        let small_group = src.replace(
            "\"capability\": \"text-to-image\",\n   \"required\": [\"text-encoder\", \"tokenizer\", \"vae\"],\n   \"required_one_of\": [[\"denoiser-unet\", \"denoiser-dit\"]]",
            "\"capability\": \"text-to-image\",\n   \"required\": [\"text-encoder\", \"tokenizer\", \"vae\"],\n   \"required_one_of\": [[\"denoiser-unet\"]]",
        );
        assert!(TaskRoleTable::from_json(&small_group, &known).is_err());
    }
}
