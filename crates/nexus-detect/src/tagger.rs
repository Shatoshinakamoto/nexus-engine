//! # Built-in tagger: fingerprints plus rule pack v1 (UNX-DET-05)
//!
//! **Purpose.** One call that runs everything shipped with the application over a
//! file's facts: the structural fingerprints of stage 3 (`fingerprint.rs`) and
//! the built-in rule pack of stage 4 (`registry/unx-rules-v1.json`). The two
//! outcomes are joined into the single outcome the Tag Record writer takes.
//!
//! **Inputs.** [`Facts`] built from a file's header. They are untrusted, but
//! they are already parsed within budgets.
//! **Outputs.** The fingerprint hits (which the compatibility checker needs)
//! and one combined [`RuleOutcome`].
//!
//! **Security controls.** This is a pure function over data with no I/O. Rule
//! patterns run in linear time (CWE-1333). Families that do not belong
//! together cap trust at `guessed` (page 04 section 6, CWE-436). Metadata-only
//! rules are marked so that the writer stores them as `declared` (UNX-SR-09).
//!
//! **Dependencies.** None beyond this crate.

use crate::fingerprint::{as_rule_outcome, fingerprint, FingerprintHit};
use crate::rules::{apply, combine, Emit, Facts, RuleOutcome, RulePack};

/// Result of the built-in tagger.
#[derive(Debug, Clone)]
pub struct Tagged {
    /// Structural fingerprints that matched.
    pub fingerprints: Vec<FingerprintHit>,
    /// Fingerprints and rule pack joined (see [`combine`]).
    pub outcome: RuleOutcome,
}

/// Input and output modalities of the tasks the built-in sources emit, from the
/// "in to out" column of page 03 section 4.1. A task not listed adds nothing,
/// so the record keeps `modality` in its unknowns rather than guessing.
const TASK_MODALITIES: &[(&str, &[&str], &[&str])] = &[
    ("text-generation", &["text"], &["text"]),
    ("fill-mask", &["text"], &["text"]),
    ("feature-extraction", &["text"], &["vector"]),
    ("sentence-similarity", &["text"], &["score"]),
    ("text-ranking", &["text"], &["score"]),
    ("text-classification", &["text"], &["labels"]),
    ("automatic-speech-recognition", &["audio"], &["text"]),
    ("text-to-speech", &["text"], &["audio"]),
    (
        "zero-shot-image-classification",
        &["image", "text"],
        &["labels"],
    ),
    ("image-feature-extraction", &["image"], &["vector"]),
    ("image-text-to-text", &["image", "text"], &["text"]),
    ("text-to-image", &["text"], &["image"]),
    ("image-to-image", &["image"], &["image"]),
    ("mask-generation", &["image"], &["mask"]),
    ("depth-estimation", &["image"], &["depth"]),
    ("text-to-video", &["text"], &["video"]),
];

/// Adds the modalities implied by each hit's tasks to that same hit, so they
/// carry its rule id, family and trust (no new family, so no false polyglot).
fn add_task_modalities(outcome: &mut RuleOutcome) {
    for h in &mut outcome.hits {
        let tasks: Vec<String> = h
            .emit
            .iter()
            .filter(|e| e.layer == "task")
            .map(|e| e.value.clone())
            .collect();
        for t in tasks {
            let Some((_, ins, outs)) = TASK_MODALITIES.iter().find(|(id, _, _)| *id == t) else {
                continue;
            };
            for (layer, list) in [("modality-in", *ins), ("modality-out", *outs)] {
                for m in list {
                    if !h.emit.iter().any(|e| e.layer == layer && e.value == *m) {
                        h.emit.push(Emit {
                            layer: layer.into(),
                            value: (*m).into(),
                        });
                    }
                }
            }
        }
    }
}

/// Runs the fingerprints and the built-in rule pack v1 over `facts`.
pub fn tag(facts: &Facts) -> Tagged {
    let fingerprints = fingerprint(facts);
    let fp = as_rule_outcome(&fingerprints);
    let mut rules = apply(RulePack::builtin(), facts);
    // The record names the pack by version token; make it self-describing.
    rules.pack_version = format!("rules-{}", rules.pack_version);
    let mut outcome = combine(&[fp, rules]);
    add_task_modalities(&mut outcome);
    Tagged {
        outcome,
        fingerprints,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Vocabulary;

    #[test]
    fn task_modality_table_uses_registered_ids() {
        let v = Vocabulary::builtin();
        let lists = v.lists();
        for (task, ins, outs) in TASK_MODALITIES {
            assert!(v.tasks.contains(*task), "{task}");
            for m in ins.iter().chain(outs.iter()) {
                assert!(lists.modalities.iter().any(|x| x == m), "{m}");
            }
        }
    }

    #[test]
    fn builtin_pack_emits_only_registered_values() {
        let v = Vocabulary::builtin();
        let mods = v.lists().modalities;
        for (layer, value) in RulePack::builtin().emitted() {
            let ok = match layer.as_str() {
                "task" => v.tasks.contains(&value),
                "role" => v.roles.contains(&value),
                "feature" => v.features.contains(&value),
                "arch" => v.architectures.contains(&format!("arch:{value}")),
                "base" => v.base_groups.contains(&format!("base:{value}")),
                "modality-in" | "modality-out" => mods.contains(&value),
                _ => false,
            };
            assert!(ok, "{layer}={value} is not in the pinned vocabularies");
        }
    }

    #[test]
    fn empty_facts_give_no_tags() {
        let t = tag(&Facts::default());
        assert!(t.fingerprints.is_empty());
        assert!(t.outcome.hits.is_empty());
        assert!(!t.outcome.polyglot);
    }

    #[allow(clippy::field_reassign_with_default)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[test]
    fn medusa_head_tensors_emit_the_draft_head_feature() {
        // A Medusa-style companion head ships as a safetensors adapter whose
        // tensor names start with `medusa` (`AG-04`): the rule fires on the
        // tensor names alone (structure-proven, no config needed).
        let mut f = Facts::default();
        f.format = Some("safetensors".to_string());
        f.tensors.insert(
            "medusa_1.0.weight".to_string(),
            crate::rules::TensorFact {
                shape: vec![4096, 4096],
                dtype: "F32".to_string(),
            },
        );
        f.tensors.insert(
            "medusa_heads.2.weight".to_string(),
            crate::rules::TensorFact {
                shape: vec![4096, 4096],
                dtype: "F32".to_string(),
            },
        );
        let out = tag(&f);
        let feature = out
            .outcome
            .tags
            .iter()
            .find(|t| t.layer == "feature" && t.value == "draft-head")
            .expect("medusa tensors must emit the draft-head feature");
        assert_eq!(
            feature.trust,
            crate::sniff::Trust::Derived,
            "structural hits are derived, not declared"
        );

        // A plain base model has no medusa tensors: no feature.
        let mut plain = Facts::default();
        plain.format = Some("safetensors".to_string());
        plain.tensors.insert(
            "model.layers.0.weight".to_string(),
            crate::rules::TensorFact {
                shape: vec![4096, 4096],
                dtype: "F32".to_string(),
            },
        );
        let out2 = tag(&plain);
        assert!(!out2
            .outcome
            .tags
            .iter()
            .any(|t| t.layer == "feature" && t.value == "draft-head"));
    }
}
