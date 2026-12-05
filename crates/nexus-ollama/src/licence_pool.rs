// =============================================================================
// File: crates/nexus-ollama/src/licence_pool.rs
// Security: NIST SP 800-53 AC-3, AC-6, AU-3, SI-10; CWE-20, CWE-116, CWE-117,
//           CWE-532, CWE-770, CWE-863.
// Purpose: Runtime licence pools (D31, P2P-AI page 12 section 2.5). Given an
//          opened `.nxm` v2.1 composite and the licences a person accepted,
//          decide which components the runtime may load:
//            - every REQUIRED component must be acceptable, or nothing loads
//              (`licence_pool_denied`);
//            - an OPTIONAL component that is not acceptable is left out of the
//              pool (for example one MoE expert, adapter or dataset shard with
//              a non-commercial licence), so a composite built from parts with
//              different licences can still serve the parts that fit;
//            - the result names every unit and why, so P2P-AI routes a request
//              to the pool that fits and the gateway can record it.
// Inputs:  a `DirectoryIdentity` already parsed and bounded by
//          `composite_v21`; a `LicencePoolPolicy` from the caller (HTTP body
//          or CLI flags). Both are untrusted.
// Outputs: `LicencePoolSelection` (ids, scopes, outcomes, short reason codes).
// Trust boundary: component licence records are data (CWE-116): the declared
//          string is resolved through `registry/unx-license-flags.json` by
//          `nexus_detect::license_aggregate`, never trusted as an id.
// Security controls:
//   - Fail closed: unknown / unparsable / unmapped licences are refused unless
//     the caller explicitly allows unknown; a component with no licence record
//     is unknown, never permissive (CWE-20, CWE-863).
//   - Conjunction: an expression's EVERY licence id must be accepted (stricter
//     than picking an OR branch; documented in docs/features/licence-pools.md).
//   - Narrow only: the policy can only remove components, never add any that
//     the container does not declare (NIST AC-6).
//   - Bounded: at most `MAX_POOL_COMPONENTS` components and
//     `MAX_POLICY_ENTRIES` accepted ids / uses (CWE-770); over the cap the
//     selection is refused as a whole.
//   - No content (CWE-532): only component ids, scopes, licence ids and fixed
//     reason codes are returned; ids come from the validated composite.
// Dependencies: nexus-detect (registry + SPDX aggregator, already a dependency).
// =============================================================================

//! Runtime licence pools: which composite components a licence policy allows.

use serde::{Deserialize, Serialize};

use crate::composite_v21::{runtime_scope_for_role, DirectoryIdentity};
use nexus_detect::license_aggregate::aggregate_expression;
use nexus_detect::record::Vocabulary;

/// Most components evaluated in one selection (matches the manifest cap).
pub const MAX_POOL_COMPONENTS: usize = 256;
/// Most accepted ids or uses in one policy.
pub const MAX_POLICY_ENTRIES: usize = 64;

/// Uses a person may permit (the P2P-AI `deny_use` vocabulary).
pub const KNOWN_USES: &[&str] = &["train", "redistribute", "copy-outputs"];

/// What the person accepts for this run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicencePoolPolicy {
    /// Registry ids or SPDX ids the person accepts (case-insensitive).
    #[serde(default)]
    pub accepted: Vec<String>,
    /// Explicit per-run exception for components whose licence is unknown.
    #[serde(default)]
    pub allow_unknown: bool,
    /// Uses this run needs beyond inference: `train`, `redistribute`,
    /// `copy-outputs`. A component whose terms restrict use is refused when
    /// `train` is named (mirrors the P2P-AI gateway rule 9).
    #[serde(default)]
    pub uses: Vec<String>,
}

/// The decision for one component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PoolUnit {
    /// Component id from the composite.
    pub id: String,
    /// D31 scope (`model`, `adapter`, `dataset`, or empty).
    pub scope: String,
    /// Whether the composite marks it required.
    pub required: bool,
    /// Registry licence ids the declaration resolved to (empty when unknown).
    pub licences: Vec<String>,
    /// `routed`, `licence_unknown`, `licence_denied` or `use_denied`.
    pub outcome: String,
}

/// The pool a policy selects from one composite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicencePoolSelection {
    /// `routed` (everything fits), `routed_partial` (optional parts left out),
    /// `licence_pool_denied` (a required part does not fit; nothing loads), or
    /// `invalid_policy` (the policy itself was refused).
    pub outcome: String,
    /// Component ids the runtime may load, in composite order.
    pub allowed: Vec<String>,
    /// Component ids left out of the pool, in composite order.
    pub excluded: Vec<String>,
    /// Every component's decision.
    pub units: Vec<PoolUnit>,
    /// Short reason (fixed text plus at most one component id).
    pub reason: String,
}

fn refused(outcome: &str, reason: &str) -> LicencePoolSelection {
    LicencePoolSelection {
        outcome: outcome.to_string(),
        allowed: Vec::new(),
        excluded: Vec::new(),
        units: Vec::new(),
        reason: reason.to_string(),
    }
}

/// Normalises the accepted list to registry ids; an entry that is not a
/// single known licence makes the policy invalid (never silently dropped).
fn normalise_accepted(vocab: &Vocabulary, accepted: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for a in accepted {
        let agg = aggregate_expression(vocab, a);
        if !agg.valid || !agg.unknown_parts.is_empty() || agg.licenses.len() != 1 {
            return Err("an accepted entry is not one known licence id".to_string());
        }
        out.push(agg.licenses[0].clone());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Selects the components of `identity` that `policy` allows (see module doc).
pub fn select_licence_pool(
    vocab: &Vocabulary,
    identity: &DirectoryIdentity,
    policy: &LicencePoolPolicy,
) -> LicencePoolSelection {
    if policy.accepted.len() > MAX_POLICY_ENTRIES || policy.uses.len() > MAX_POLICY_ENTRIES {
        return refused("invalid_policy", "too many accepted licences or uses");
    }
    if policy
        .uses
        .iter()
        .any(|u| !KNOWN_USES.contains(&u.as_str()))
    {
        return refused(
            "invalid_policy",
            "unknown use (allowed: train, redistribute, copy-outputs)",
        );
    }
    let accepted = match normalise_accepted(vocab, &policy.accepted) {
        Ok(a) => a,
        Err(e) => return refused("invalid_policy", &e),
    };
    if identity.components.len() > MAX_POOL_COMPONENTS {
        return refused("licence_pool_denied", "too many components to evaluate");
    }
    let needs_train = policy.uses.iter().any(|u| u == "train");
    let mut units = Vec::with_capacity(identity.components.len());
    for comp in &identity.components {
        let declared = identity
            .licenses
            .iter()
            .find(|l| l.component_id == comp.id)
            .map(|l| l.spdx_or_family.trim().to_string())
            .unwrap_or_default();
        let unknown_decl = declared.is_empty()
            || declared.eq_ignore_ascii_case("unknown")
            || declared.eq_ignore_ascii_case("NOASSERTION");
        let agg = aggregate_expression(vocab, &declared);
        let resolved =
            !unknown_decl && agg.valid && agg.unknown_parts.is_empty() && !agg.licenses.is_empty();
        let outcome = if !resolved {
            if policy.allow_unknown {
                "routed"
            } else {
                "licence_unknown"
            }
        } else if !agg.licenses.iter().all(|l| accepted.contains(l)) {
            "licence_denied"
        } else if needs_train
            && agg
                .registry_flags
                .iter()
                .any(|f| f == "use-restrictions" || f == "rail")
        {
            "use_denied"
        } else {
            "routed"
        };
        units.push(PoolUnit {
            id: comp.id.clone(),
            scope: runtime_scope_for_role(&comp.role).to_string(),
            required: comp.required,
            licences: if resolved {
                agg.licenses.clone()
            } else {
                Vec::new()
            },
            outcome: outcome.to_string(),
        });
    }
    let allowed: Vec<String> = units
        .iter()
        .filter(|u| u.outcome == "routed")
        .map(|u| u.id.clone())
        .collect();
    let excluded: Vec<String> = units
        .iter()
        .filter(|u| u.outcome != "routed")
        .map(|u| u.id.clone())
        .collect();
    if let Some(bad) = units.iter().find(|u| u.required && u.outcome != "routed") {
        return LicencePoolSelection {
            outcome: "licence_pool_denied".into(),
            allowed: Vec::new(),
            excluded: units.iter().map(|u| u.id.clone()).collect(),
            reason: format!("required component {} is {}", bad.id, bad.outcome),
            units,
        };
    }
    if allowed.is_empty() {
        return LicencePoolSelection {
            outcome: "licence_pool_denied".into(),
            allowed,
            excluded,
            reason: "no component fits the accepted licences".into(),
            units,
        };
    }
    let outcome = if excluded.is_empty() {
        "routed"
    } else {
        "routed_partial"
    };
    LicencePoolSelection {
        outcome: outcome.into(),
        reason: if excluded.is_empty() {
            "every component fits".into()
        } else {
            format!("{} optional component(s) left out", excluded.len())
        },
        allowed,
        excluded,
        units,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite_v21::{
        ComponentLicense, CompositeComponent, CompositeDefaults, LegacyDigests,
    };
    use std::collections::BTreeMap;

    fn comp(id: &str, role: &str, required: bool) -> CompositeComponent {
        CompositeComponent {
            id: id.into(),
            name: id.into(),
            role: role.into(),
            format: "gguf".into(),
            blob_sha256: "0".repeat(64),
            required,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
        }
    }

    fn identity(parts: &[(&str, &str, bool, Option<&str>)]) -> DirectoryIdentity {
        let mut id = DirectoryIdentity {
            legacy_digests: LegacyDigests {
                encrypted_segments_mask: 0,
                segment_sha256: vec![],
            },
            blobs: vec![],
            components: vec![],
            bindings: vec![],
            pipelines: vec![],
            tag_record: serde_json::json!({}),
            defaults: CompositeDefaults {
                composite: None,
                per_component: None,
            },
            licenses: vec![],
            productions: vec![],
        };
        for (cid, role, req, lic) in parts {
            id.components.push(comp(cid, role, *req));
            if let Some(l) = lic {
                id.licenses.push(ComponentLicense {
                    component_id: cid.to_string(),
                    spdx_or_family: l.to_string(),
                    flags: vec![],
                });
            }
        }
        id
    }

    fn policy(accepted: &[&str]) -> LicencePoolPolicy {
        LicencePoolPolicy {
            accepted: accepted.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn v() -> &'static Vocabulary {
        Vocabulary::builtin()
    }

    #[test]
    fn everything_fits() {
        let id = identity(&[
            ("base", "backbone", true, Some("Apache-2.0")),
            ("lora", "adapter", false, Some("MIT")),
        ]);
        let s = select_licence_pool(v(), &id, &policy(&["apache-2.0", "MIT"]));
        assert_eq!(s.outcome, "routed");
        assert_eq!(s.allowed, vec!["base", "lora"]);
    }

    #[test]
    fn optional_nc_expert_is_left_out() {
        let id = identity(&[
            ("base", "backbone", true, Some("Apache-2.0")),
            ("expert-nc", "adapter", false, Some("CC-BY-NC-4.0")),
        ]);
        let s = select_licence_pool(v(), &id, &policy(&["apache-2.0"]));
        assert_eq!(s.outcome, "routed_partial");
        assert_eq!(s.allowed, vec!["base"]);
        assert_eq!(s.excluded, vec!["expert-nc"]);
        assert_eq!(s.units[1].outcome, "licence_denied");
        assert_eq!(s.units[1].scope, "adapter");
    }

    #[test]
    fn required_unknown_component_denies_the_whole_pool() {
        let id = identity(&[
            ("base", "backbone", true, None),
            ("lora", "adapter", false, Some("MIT")),
        ]);
        let s = select_licence_pool(v(), &id, &policy(&["mit"]));
        assert_eq!(s.outcome, "licence_pool_denied");
        assert!(s.allowed.is_empty());
        assert_eq!(s.units[0].outcome, "licence_unknown");
        // The explicit exception is the only way past unknown.
        let mut p = policy(&["mit"]);
        p.allow_unknown = true;
        assert_eq!(select_licence_pool(v(), &id, &p).outcome, "routed");
    }

    #[test]
    fn merged_expression_needs_every_part_accepted() {
        let id = identity(&[(
            "grown",
            "backbone",
            true,
            Some("Apache-2.0 AND CC-BY-NC-4.0"),
        )]);
        assert_eq!(
            select_licence_pool(v(), &id, &policy(&["apache-2.0"])).outcome,
            "licence_pool_denied"
        );
        assert_eq!(
            select_licence_pool(v(), &id, &policy(&["apache-2.0", "cc-by-nc-4.0"])).outcome,
            "routed"
        );
        // A fake id inside the expression is unknown, not permissive.
        let id = identity(&[("x", "backbone", true, Some("MIT AND Totally-Free"))]);
        assert_eq!(
            select_licence_pool(v(), &id, &policy(&["mit"])).units[0].outcome,
            "licence_unknown"
        );
    }

    #[test]
    fn training_is_refused_for_use_restricted_parts() {
        let id = identity(&[
            ("base", "backbone", true, Some("MIT")),
            ("rail", "adapter", false, Some("LicenseRef-OpenRAIL++")),
        ]);
        let mut p = policy(&["mit", "openrail++"]);
        assert_eq!(select_licence_pool(v(), &id, &p).outcome, "routed");
        p.uses = vec!["train".into()];
        let s = select_licence_pool(v(), &id, &p);
        assert_eq!(s.outcome, "routed_partial");
        assert_eq!(s.units[1].outcome, "use_denied");
    }

    #[test]
    fn bad_policies_are_refused_not_widened() {
        let id = identity(&[("base", "backbone", true, Some("MIT"))]);
        assert_eq!(
            select_licence_pool(v(), &id, &policy(&["not-a-licence"])).outcome,
            "invalid_policy"
        );
        assert_eq!(
            select_licence_pool(v(), &id, &policy(&["MIT OR Apache-2.0"])).outcome,
            "invalid_policy"
        );
        let mut p = policy(&["mit"]);
        p.uses = vec!["mine-bitcoin".into()];
        assert_eq!(select_licence_pool(v(), &id, &p).outcome, "invalid_policy");
        let many: Vec<String> = (0..100).map(|_| "mit".to_string()).collect();
        let p = LicencePoolPolicy {
            accepted: many,
            ..Default::default()
        };
        assert_eq!(select_licence_pool(v(), &id, &p).outcome, "invalid_policy");
        // Empty accepted set accepts nothing.
        assert_eq!(
            select_licence_pool(v(), &id, &policy(&[])).outcome,
            "licence_pool_denied"
        );
    }

    #[test]
    fn unknown_fields_in_policy_json_are_rejected() {
        let r: Result<LicencePoolPolicy, _> =
            serde_json::from_str(r#"{"accepted":["mit"],"accept_everything":true}"#);
        assert!(r.is_err());
    }
}
