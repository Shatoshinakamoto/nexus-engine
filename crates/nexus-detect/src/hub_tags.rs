// =============================================================================
// File: crates/nexus-detect/src/hub_tags.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-400 (bounded tag reduction and explicit S2 custom_code handling).
// Purpose: Hub tag category mapping (`UNX-TAX-08`, page 03 section 10.4): the
//          Hub's tag listing by type returns nine types; every one gets an
//          explicit mapping here - or is kept as a source tag - so nothing the
//          Hub says about a repository is lost and nothing unmapped is
//          silently promoted into a NEXUS layer.
//
// The mapping (page 03, section 10.4, read from `/api/models-tags-by-type`):
//   - `pipeline_tag`  -> Layer 2 task, but only when the id is in the pinned
//     task registry (the listing shows fewer ids than the package source);
//     anything else stays a source tag.
//   - `library`       -> Layer 6 `lib:<id>`: the library a repository is
//     written for, kept apart from `format:` (one library reads several
//     formats, one format is read by several libraries).
//   - `license`       -> Layer 7 `license:<id>` (section 8 maps the id; the
//     `UNX-SEC-09` aggregator handles expressions).
//   - `language`      -> Layer 7 `lang:<code>`, declared only.
//   - `dataset`       -> Layer 5 lineage note `trained-on:<id>`, declared
//     only, never fetched automatically (`UNX-SR-12`).
//   - `other`         -> split by value: `custom_code` sets safety class S2
//     (page 02) and stays a source tag; `merge` is the section 7 relation;
//     `moe` is a structural tag in layer 5; `4-bit`/`8-bit` are checked
//     against the stored encoding and a disagreement is a finding; the rest
//     stay source tags.
//   - `deploy`        -> source tag only (hosted services, not the file).
//   - `region`        -> source tag only.
//   - `bucket`        -> ignored: it names other users' storage.
//
// A source tag that maps to no layer is still stored with its source and
// shown under "declared by the source" (`UNX-TAX-08` Done-when). Unknown tag
// TYPES (the Hub may add some) are treated as source tags too - fail-open
// for storage, never for safety: only `custom_code` can change the safety
// class, and it does so explicitly.
//
// Security posture:
//   - CWE-20: tag type and value are bounded (`MAX_TAG_TYPE_CHARS`,
//     `MAX_TAG_VALUE_CHARS`); values are reduced before they become part of
//     a `lib:`/`lang:`/`trained-on:` id; the `other` split is exact-match.
//   - CWE-400: caps on lengths; no recursion, no parsing of the value beyond
//     a lowercase reduction.
// =============================================================================

//! Hub tag category mapping (`UNX-TAX-08`).

use serde::{Deserialize, Serialize};

/// Largest Hub tag type string accepted (`CWE-400`).
pub const MAX_TAG_TYPE_CHARS: usize = 32;
/// Largest Hub tag value accepted (`CWE-400`).
pub const MAX_TAG_VALUE_CHARS: usize = 256;

/// What happens to one Hub tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TagAction {
    /// Becomes a Layer 2 task id (already validated against the registry).
    Task,
    /// Becomes a derived tag in a NEXUS layer (`tag` carries it).
    MapToLayer,
    /// `4-bit`/`8-bit`: checked against the stored encoding; a disagreement
    /// is a finding, not a silent overwrite.
    CheckAgainstEncoding,
    /// The section 7 `merge` relation.
    Relation,
    /// Sets the file's safety class to S2 (page 02 `custom_code`).
    SafetyClassS2,
    /// Stored with its source, shown under "declared by the source".
    SourceTag,
    /// Not stored at all (storage bucket names).
    Ignore,
}

/// One decision: what NEXUS does with a Hub tag of a given type and value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubTagDecision {
    pub action: TagAction,
    /// The derived tag when `action` is [`TagAction::Task`] or
    /// [`TagAction::MapToLayer`] (`lang:en`, `lib:transformers`,
    /// `trained-on:<id>`, `license:<id>`, a task id, or `moe`).
    pub tag: Option<String>,
    /// True when the value came from the `other` type and stayed a source tag.
    pub is_source_tag: bool,
}

/// Reduces a Hub tag value to the id text used inside a derived tag:
/// lowercased, ASCII-safe characters kept, whitespace and anything outside
/// `[a-z0-9._-]` dropped, capped. Empty results fall back to the raw
/// lowercased value so evidence is never lost entirely.
fn reduce_id(value: &str) -> String {
    let lower = value.to_lowercase();
    let reduced: String = lower
        .chars()
        .filter(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '.' || *c == '-' || *c == '_'
        })
        .take(MAX_TAG_VALUE_CHARS)
        .collect();
    if reduced.is_empty() {
        lower.chars().take(MAX_TAG_VALUE_CHARS).collect()
    } else {
        reduced
    }
}

/// Maps one Hub tag. `task_in_registry` tells whether a `pipeline_tag` value
/// is one of the pinned package ids (section 4.1's 57 ids); the listing shows
/// fewer, so an unknown pipeline tag stays a source tag rather than becoming
/// a task.
pub fn map_hub_tag(
    tag_type: &str,
    value: &str,
    task_in_registry: impl Fn(&str) -> bool,
) -> HubTagDecision {
    let t: String = tag_type.chars().take(MAX_TAG_TYPE_CHARS).collect();
    let v: String = value.chars().take(MAX_TAG_VALUE_CHARS).collect();
    let lower_v = v.to_lowercase();
    match t.as_str() {
        "pipeline_tag" => {
            if task_in_registry(&v) {
                HubTagDecision {
                    action: TagAction::Task,
                    tag: Some(v),
                    is_source_tag: false,
                }
            } else {
                HubTagDecision {
                    action: TagAction::SourceTag,
                    tag: None,
                    is_source_tag: true,
                }
            }
        }
        "library" => HubTagDecision {
            action: TagAction::MapToLayer,
            tag: Some(format!("lib:{}", reduce_id(&v))),
            is_source_tag: false,
        },
        "license" => HubTagDecision {
            action: TagAction::MapToLayer,
            tag: Some(format!("license:{}", reduce_id(&v))),
            is_source_tag: false,
        },
        "language" => HubTagDecision {
            action: TagAction::MapToLayer,
            tag: Some(format!("lang:{}", reduce_id(&v))),
            is_source_tag: false,
        },
        "dataset" => HubTagDecision {
            action: TagAction::MapToLayer,
            tag: Some(format!("trained-on:{}", reduce_id(&v))),
            is_source_tag: false,
        },
        "other" => match lower_v.as_str() {
            "custom_code" => HubTagDecision {
                action: TagAction::SafetyClassS2,
                tag: None,
                is_source_tag: true,
            },
            "merge" => HubTagDecision {
                action: TagAction::Relation,
                tag: None,
                is_source_tag: true,
            },
            "moe" => HubTagDecision {
                action: TagAction::MapToLayer,
                tag: Some("moe".to_string()),
                is_source_tag: false,
            },
            "4-bit" | "8-bit" => HubTagDecision {
                action: TagAction::CheckAgainstEncoding,
                tag: Some(lower_v),
                is_source_tag: false,
            },
            _ => HubTagDecision {
                action: TagAction::SourceTag,
                tag: None,
                is_source_tag: true,
            },
        },
        // deploy, region: hosted services and regions say nothing about the
        // file's layers; kept with their source.
        "deploy" | "region" => HubTagDecision {
            action: TagAction::SourceTag,
            tag: None,
            is_source_tag: true,
        },
        // bucket: other users' storage.
        "bucket" => HubTagDecision {
            action: TagAction::Ignore,
            tag: None,
            is_source_tag: false,
        },
        // A tag type the Hub added after this table was written is stored as
        // a source tag - nothing is lost, nothing is promoted.
        _ => HubTagDecision {
            action: TagAction::SourceTag,
            tag: None,
            is_source_tag: true,
        },
    }
}

/// Most tags of one repository that are kept (`CWE-400`).
pub const MAX_HUB_TAGS: usize = 64;

/// One tag of a repository together with the decision for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeclaredHubTag {
    /// Hub tag type (`library`, `license`, ...).
    pub kind: String,
    /// The tag as the Hub gave it, display-safe and capped.
    pub value: String,
    /// What NEXUS does with it.
    #[serde(flatten)]
    pub decision: HubTagDecision,
}

/// Reads the tags of a Hub model answer (`GET /api/models/<id>`).
///
/// The answer has one flat `tags` list, in which licences, data sets, regions
/// and services carry their type as a prefix (`license:mit`). The library
/// stands in `library_name` and the task in `pipeline_tag`; both are repeated
/// in the flat list without a type, so those copies are skipped. Everything
/// else has the type `other`: nothing is guessed from the look of a word, so a
/// language code without a type stays a source tag.
///
/// # Security
/// The answer is untrusted. Text is made display-safe and capped, the number
/// of tags is capped, and no tag can lower a safety class (`CWE-20`, `CWE-400`).
pub fn read_hub_answer(
    answer: &serde_json::Value,
    task_in_registry: impl Fn(&str) -> bool,
) -> Vec<DeclaredHubTag> {
    let text = |key: &str| answer.get(key).and_then(|v| v.as_str());
    let library = text("library_name");
    let task = text("pipeline_tag");
    let mut found: Vec<(&str, &str)> = Vec::new();
    found.extend(task.map(|v| ("pipeline_tag", v)));
    found.extend(library.map(|v| ("library", v)));
    for tag in answer
        .get("tags")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
    {
        if Some(tag) == library || Some(tag) == task {
            continue;
        }
        found.push(match tag.split_once(':') {
            Some((kind @ ("license" | "dataset" | "region" | "deploy" | "bucket"), value)) => {
                (kind, value)
            }
            _ => ("other", tag),
        });
    }
    // The one tag that says "this repository runs its own code" must survive the cap.
    found.sort_by_key(|(_, v)| !v.eq_ignore_ascii_case("custom_code"));
    found
        .into_iter()
        .take(MAX_HUB_TAGS)
        .filter_map(|(kind, raw)| {
            let cut: String = raw.chars().take(MAX_TAG_VALUE_CHARS).collect();
            let (value, _) = crate::text::display_safe(&cut);
            let decision = map_hub_tag(kind, &value, &task_in_registry);
            (decision.action != TagAction::Ignore).then(|| DeclaredHubTag {
                kind: kind.to_string(),
                value,
                decision,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned(id: &str) -> bool {
        matches!(
            id,
            "text-generation" | "text-to-image" | "image-feature-extraction"
        )
    }

    #[test]
    fn a_hub_answer_is_read_without_guessing() {
        let answer = serde_json::json!({
            "pipeline_tag": "text-generation", "library_name": "transformers",
            "tags": ["transformers", "text-generation", "license:mit", "dataset:org/ds", "en", "bucket:x", 5, "custom_code"],
        });
        let tags = read_hub_answer(&answer, pinned);
        let seen: Vec<(&str, &str)> = tags
            .iter()
            .map(|t| (t.kind.as_str(), t.value.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                ("other", "custom_code"),
                ("pipeline_tag", "text-generation"),
                ("library", "transformers"),
                ("license", "mit"),
                ("dataset", "org/ds"),
                ("other", "en"),
            ]
        );
        assert_eq!(tags[0].decision.action, TagAction::SafetyClassS2);
        // A flood of tags cannot push the warning out, and junk is no tags.
        let mut many: Vec<String> = (0..5_000).map(|i| format!("t{i}")).collect();
        many.push("custom_code".into());
        let tags = read_hub_answer(&serde_json::json!({ "tags": many }), pinned);
        assert_eq!(tags.len(), MAX_HUB_TAGS);
        assert_eq!(tags[0].decision.action, TagAction::SafetyClassS2);
        assert!(read_hub_answer(&serde_json::json!({ "tags": "x" }), pinned).is_empty());
    }

    #[test]
    fn all_nine_hub_types_have_explicit_decisions() {
        // The nine types from the page 03 table, one decision each.
        assert_eq!(
            map_hub_tag("pipeline_tag", "text-generation", pinned).action,
            TagAction::Task
        );
        assert_eq!(
            map_hub_tag("library", "transformers", pinned).action,
            TagAction::MapToLayer
        );
        assert_eq!(
            map_hub_tag("license", "apache-2.0", pinned).action,
            TagAction::MapToLayer
        );
        assert_eq!(
            map_hub_tag("language", "en", pinned).action,
            TagAction::MapToLayer
        );
        assert_eq!(
            map_hub_tag("dataset", "org/ds", pinned).action,
            TagAction::MapToLayer
        );
        assert_eq!(
            map_hub_tag("other", "moe", pinned).action,
            TagAction::MapToLayer
        );
        assert_eq!(
            map_hub_tag("deploy", "endpoints_compatible", pinned).action,
            TagAction::SourceTag
        );
        assert_eq!(
            map_hub_tag("region", "region:us", pinned).action,
            TagAction::SourceTag
        );
        assert_eq!(
            map_hub_tag("bucket", "eu-01", pinned).action,
            TagAction::Ignore
        );
        // A type the Hub adds later is a source tag, never dropped silently.
        let d = map_hub_tag("brand-new-type", "x", pinned);
        assert_eq!(d.action, TagAction::SourceTag);
        assert!(d.is_source_tag);
    }

    #[test]
    fn derived_tag_ids_are_prefixed_and_reduced() {
        assert_eq!(
            map_hub_tag("library", "Transformers", pinned)
                .tag
                .as_deref(),
            Some("lib:transformers")
        );
        assert_eq!(
            map_hub_tag("language", "EN", pinned).tag.as_deref(),
            Some("lang:en")
        );
        assert_eq!(
            map_hub_tag("dataset", "org/name (subset)", pinned)
                .tag
                .as_deref(),
            Some("trained-on:orgnamesubset")
        );
        assert_eq!(
            map_hub_tag("license", "Apache-2.0", pinned).tag.as_deref(),
            Some("license:apache-2.0")
        );
    }

    #[test]
    fn pipeline_tags_outside_the_registry_stay_source_tags() {
        // The listing shows fewer ids than the package source: an id the
        // pinned registry does not know must not become a task.
        let d = map_hub_tag("pipeline_tag", "robotics-obscura", pinned);
        assert_eq!(d.action, TagAction::SourceTag);
        assert!(d.is_source_tag);
        assert!(d.tag.is_none());
        let d2 = map_hub_tag("pipeline_tag", "image-feature-extraction", pinned);
        assert_eq!(d2.action, TagAction::Task);
        assert_eq!(d2.tag.as_deref(), Some("image-feature-extraction"));
    }

    #[test]
    fn other_values_follow_the_page_03_split() {
        assert_eq!(
            map_hub_tag("other", "custom_code", pinned).action,
            TagAction::SafetyClassS2
        );
        assert!(map_hub_tag("other", "custom_code", pinned).is_source_tag);
        assert_eq!(
            map_hub_tag("other", "merge", pinned).action,
            TagAction::Relation
        );
        assert_eq!(
            map_hub_tag("other", "moe", pinned).tag.as_deref(),
            Some("moe")
        );
        assert_eq!(
            map_hub_tag("other", "4-bit", pinned).action,
            TagAction::CheckAgainstEncoding
        );
        assert_eq!(
            map_hub_tag("other", "8-bit", pinned).action,
            TagAction::CheckAgainstEncoding
        );
        // `decision-model`, `eval-results`, `co2_eq_emissions`: source tags.
        for v in ["decision-model", "eval-results", "co2_eq_emissions"] {
            let d = map_hub_tag("other", v, pinned);
            assert_eq!(d.action, TagAction::SourceTag, "{v}");
            assert!(d.is_source_tag, "{v}");
        }
    }

    #[test]
    fn hostile_values_are_capped_and_reduced() {
        let long = "x".repeat(MAX_TAG_VALUE_CHARS + 500);
        let d = map_hub_tag("library", &long, pinned);
        let tag = d.tag.expect("tag");
        assert!(tag.starts_with("lib:"));
        assert!(tag.chars().count() <= MAX_TAG_VALUE_CHARS + "lib:".len());
        // Control characters and separators never reach a derived id.
        let d2 = map_hub_tag("language", "en\n\t\u{202E}evil", pinned);
        assert_eq!(d2.tag.as_deref(), Some("lang:enevil"));
    }
}
