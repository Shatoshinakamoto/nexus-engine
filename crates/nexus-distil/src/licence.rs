// =============================================================================
// File: crates/nexus-distil/src/licence.rs
// Purpose: may this teacher train this student, and may the result leave the machine (plan section 7, row DST-2).
//          Terms were read on 2026-12-22; the plan links each source. An engineering control, not legal advice.
// Inputs / trust boundaries: the licence ids of both models (publisher claims, UNTRUSTED) and the operator's explicit
//          yes for terms that travel with the student. The flag table is compiled in through nexus-share.
// Outputs: a scope (refused, local only, shareable), a reason code and the duties to show and carry along.
// Security controls: CWE-636 (an unknown licence or a hosted closed model is refused), CWE-862 (sharing under Gemma
//          terms needs the operator's yes), NIST CM-10 (software usage restrictions).
// Dependencies: nexus-share (licence registry).
// =============================================================================

//! Licence decision for a teacher and a student.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// How far the trained student may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Refused,
    LocalOnly,
    Shareable,
}

/// What the person must do when using or sharing the student.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Duty {
    /// Keep the copyright and licence notices of both models.
    KeepAttribution,
    /// A distributed student's name starts with "Llama".
    NameStartsWithLlama,
    /// Show "Built with Qwen" or "Improved using Qwen" when distributing.
    ShowQwenNotice,
    /// Pass the use restrictions of the source on.
    CarryUseRestrictions,
    /// The student counts as a derivative of the teacher: pass the teacher's terms on.
    PassTeacherTermsOn,
    /// Share only under the same licence.
    SameLicence,
    /// No commercial use.
    NonCommercialOnly,
}

/// The decision with its reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub scope: Scope,
    /// Fixed code; `ok` when nothing limits the scope.
    pub reason: &'static str,
    pub duties: Vec<Duty>,
}

/// One side of the pair.
#[derive(Debug, Clone, Copy)]
pub struct Side<'a> {
    /// SPDX id or registry id.
    pub licence: &'a str,
    /// True for a model that is only reachable through a company's API.
    pub hosted_api: bool,
}

impl<'a> Side<'a> {
    /// A model whose weights are on a machine of the network.
    pub fn weights(licence: &'a str) -> Self {
        Side {
            licence,
            hosted_api: false,
        }
    }
}

fn flags(licence: &str) -> Option<BTreeSet<String>> {
    let f: BTreeSet<String> = nexus_share::licence::flags(licence)?.into_iter().collect();
    (!f.contains("unknown")).then_some(f)
}

/// Whether a LoRA adapter for a model with this licence may be trained for somebody else. `paid`: the requester pays.
///
/// # Errors
/// `licence_unknown`, `licence_forbids_service`, `licence_non_commercial`.
///
/// # Security
/// An unknown licence is a no (CWE-636). The answer is about the base model only; the rights to the data are the
/// requester's to have.
pub fn may_serve(licence: &str, paid: bool) -> Result<(), &'static str> {
    let f = flags(licence).ok_or("licence_unknown")?;
    if f.contains("no-host") {
        return Err("licence_forbids_service");
    }
    if paid && f.contains("non-commercial") {
        return Err("licence_non_commercial");
    }
    Ok(())
}

/// Decides for `teacher` training `student`. `operator_ok` is the operator's explicit yes to share a student that
/// carries the teacher's terms (Gemma 1 to 3n).
pub fn decide(teacher: Side<'_>, student: Side<'_>, operator_ok: bool) -> Decision {
    let refuse = |reason| Decision {
        scope: Scope::Refused,
        reason,
        duties: Vec::new(),
    };
    // SECURITY: provider terms forbid training competing models on API output; no licence id can override it (CWE-636).
    if teacher.hosted_api {
        return refuse("teacher_is_hosted_api");
    }
    if student.hosted_api {
        return refuse("student_has_no_weights");
    }
    let Some(t) = flags(teacher.licence) else {
        return refuse("teacher_licence_unknown");
    };
    let Some(s) = flags(student.licence) else {
        return refuse("student_licence_unknown");
    };
    let (in_t, in_s) = (|x: &str| t.contains(x), |x: &str| s.contains(x));
    let either = |x: &str| t.contains(x) || s.contains(x);

    let mut duties = BTreeSet::new();
    let mut need = |on: bool, d: Duty| {
        if on {
            duties.insert(d);
        }
    };
    need(either("attribution"), Duty::KeepAttribution);
    need(either("non-commercial"), Duty::NonCommercialOnly);
    need(
        either("use-restrictions") || either("rail"),
        Duty::CarryUseRestrictions,
    );
    need(
        either("share-alike") || either("copyleft"),
        Duty::SameLicence,
    );
    need(in_t("distill-derivative"), Duty::PassTeacherTermsOn);
    for (side, f) in [(teacher, &t), (student, &s)] {
        if f.contains("output-naming") {
            let id = side.licence.to_ascii_lowercase();
            need(id.contains("llama"), Duty::NameStartsWithLlama);
            need(id.contains("qwen"), Duty::ShowQwenNotice);
        }
    }

    let same_licence = in_s("share-alike") || in_s("copyleft");
    // The first matching limit names the reason; every limit below only stops sharing, not local use.
    let limit = if either("non-commercial") {
        Some("non_commercial")
    } else if either("no-host") {
        Some("no_host")
    } else if in_t("share-alike") || in_t("copyleft") {
        // Whether a student is a derivative of a copyleft teacher is unsettled, so it stays on the machine.
        Some("teacher_same_licence")
    } else if same_licence && (in_t("use-restrictions") || in_t("rail")) {
        // The student's licence forbids added restrictions and the teacher's terms demand them.
        Some("terms_conflict")
    } else if in_t("distill-derivative") && !operator_ok {
        Some("operator_yes_needed")
    } else {
        None
    };
    Decision {
        scope: match limit {
            Some(_) => Scope::LocalOnly,
            None => Scope::Shareable,
        },
        reason: limit.unwrap_or("ok"),
        duties: duties.into_iter().collect(),
    }
}

/// What the licence of a base model asks of a LoRA adapter that was trained on it without a teacher, when its owner
/// publishes the adapter under that same licence.
///
/// # Security
/// An unknown licence is a no (CWE-636), and so is one that forbids offering the model to others.
pub fn own_adapter(base: &str) -> Decision {
    let side = Side::weights(base);
    let mut d = decide(side, side, true);
    // SECURITY: looked up on its own, because `decide` names only the first limit and "non-commercial" would hide this
    // one (CWE-636).
    let no_host = flags(base).is_some_and(|f| f.contains("no-host"));
    match d.reason {
        "teacher_licence_unknown" => d.reason = "base_licence_unknown",
        _ if no_host => {
            d.scope = Scope::LocalOnly;
            d.reason = "no_host";
        }
        // These two limits guard one model's terms against another's. Here both are the same licence, which the
        // adapter keeps; the duties still say so.
        "non_commercial" | "teacher_same_licence" => {
            d.scope = Scope::Shareable;
            d.reason = "ok";
        }
        _ => {}
    }
    // There is no teacher; the base's own restrictions are in `CarryUseRestrictions`.
    d.duties.retain(|x| *x != Duty::PassTeacherTermsOn);
    d
}

/// Whether a student with these duties may be published under `name`.
pub fn name_ok(duties: &[Duty], name: &str) -> bool {
    !duties.contains(&Duty::NameStartsWithLlama) || name.starts_with("Llama")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(t: &str, s: &str) -> Decision {
        decide(Side::weights(t), Side::weights(s), false)
    }

    #[test]
    fn open_licences_share_and_keep_notices() {
        let x = d("Apache-2.0", "MIT");
        assert_eq!((x.scope, x.reason), (Scope::Shareable, "ok"));
        assert_eq!(x.duties, [Duty::KeepAttribution]);
        assert!(d("CC0-1.0", "CC0-1.0").duties.is_empty());
    }

    #[test]
    fn unknown_or_hosted_teachers_are_refused() {
        for t in ["", "NOASSERTION", "unknown", "my-licence"] {
            assert_eq!(d(t, "MIT").reason, "teacher_licence_unknown", "{t}");
            assert_eq!(d("MIT", t).reason, "student_licence_unknown", "{t}");
        }
        // Even a permissive id does not help a hosted model.
        let api = Side {
            licence: "MIT",
            hosted_api: true,
        };
        assert_eq!(
            decide(api, Side::weights("MIT"), true).scope,
            Scope::Refused
        );
    }

    #[test]
    fn llama_and_qwen_keep_their_naming_rule() {
        for t in [
            "llama3.1",
            "llama3.2",
            "llama3.3",
            "llama4",
            "LicenseRef-Llama-3.3-Community",
            "LicenseRef-Llama-4-Community",
        ] {
            let x = d(t, "Apache-2.0");
            assert_eq!(x.scope, Scope::Shareable, "{t}");
            assert!(x.duties.contains(&Duty::NameStartsWithLlama), "{t}");
            assert!(!name_ok(&x.duties, "my-model"));
            assert!(name_ok(&x.duties, "Llama-my-model"));
        }
        assert!(d("qwen", "MIT").duties.contains(&Duty::ShowQwenNotice));
        assert!(name_ok(&d("qwen", "MIT").duties, "my-model"));
    }

    #[test]
    fn gemma_terms_travel_and_need_a_yes() {
        let x = d("gemma", "Apache-2.0");
        assert_eq!(
            (x.scope, x.reason),
            (Scope::LocalOnly, "operator_yes_needed")
        );
        assert!(x.duties.contains(&Duty::PassTeacherTermsOn));
        let yes = |s| decide(Side::weights("gemma"), Side::weights(s), true);
        assert_eq!(yes("Apache-2.0").scope, Scope::Shareable);
        // The operator's yes does not solve a real conflict between two licences.
        assert_eq!(yes("GPL-3.0-or-later").reason, "terms_conflict");
    }

    #[test]
    fn restricted_weights_stay_local() {
        for t in [
            "CC-BY-NC-4.0",
            "qwen-research",
            "mrl",
            "mnpl-0.1",
            "agpl-3.0",
            "CC-BY-SA-4.0",
        ] {
            assert_eq!(d(t, "MIT").scope, Scope::LocalOnly, "{t}");
        }
        assert_eq!(d("MIT", "CC-BY-NC-4.0").scope, Scope::LocalOnly);
        // A copyleft student may be shared under its own licence.
        let x = d("MIT", "agpl-3.0");
        assert_eq!(x.scope, Scope::Shareable);
        assert!(x.duties.contains(&Duty::SameLicence));
    }

    #[test]
    fn every_listed_licence_gets_a_decision() {
        let table: serde_json::Value =
            serde_json::from_str(include_str!("../../../registry/unx-license-flags.json")).unwrap();
        for l in table["licenses"].as_array().unwrap() {
            let id = l["id"].as_str().unwrap();
            let same = |k: &str| d(l[k].as_str().unwrap(), "MIT");
            assert_eq!(same("id"), same("spdx"), "{id}");
            assert_eq!(
                d(id, "MIT").scope == Scope::Refused,
                id == "unknown",
                "{id}"
            );
        }
    }
}
