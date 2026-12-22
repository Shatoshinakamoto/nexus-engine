// =============================================================================
// File: crates/nexus-distil/src/auto.rs
// Purpose: the automatic choice (plan sections 3 and 8): takes the evidence, the licences, the tier maths and the
//          ledger, and returns every possible teacher and student in the order they should be trained, each blocked
//          pair with its reason. The first unblocked one is the next plan. No randomness anywhere.
// Inputs / trust boundaries: findings computed from verified records, the operator's model list, the merged ledger.
// Security controls: CWE-345 (only results signed by keys the operator names can mark a pair as done, so a stranger
//          cannot stop a pair by claiming it failed), CWE-636 (a model without a listed licence is blocked), CWE-20.
// Dependencies: this crate.
// =============================================================================

//! Ordered candidates and the next plan.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ledger::Ledger;
use crate::licence::{decide, Decision, Scope, Side};
use crate::priority::{priority_micro, Rung};
use crate::record::{Body, Mode, Model, Plan, Reach, MAX_GENERATION};
use crate::select::Finding;

/// What the operator knows about a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelInfo {
    pub cid: String,
    pub name: String,
    pub licence: String,
    /// True for a model behind a company's API. Such a model never teaches.
    #[serde(default)]
    pub hosted_api: bool,
    /// Rung of the tier ladder, 0 = smallest.
    #[serde(default)]
    pub rung: usize,
    /// Any id of the word list, for example its SHA-256. Equal ids allow `logits` mode; unknown means `answers`.
    #[serde(default)]
    pub vocabulary: Option<String>,
}

/// Operator settings for the choice.
#[derive(Debug, Clone)]
pub struct Options {
    pub reach: Reach,
    pub ladder: Vec<Rung>,
    /// Share of requests per axis, 0..=1; axes not listed count as 1.
    pub demand: BTreeMap<String, f64>,
    /// Yes to sharing students that carry their teacher's terms.
    pub operator_ok: bool,
    /// Signers whose finished runs count as done (normally the own key and admitted peers).
    pub believed: BTreeSet<String>,
}

/// One possible lesson.
#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub plan: Plan,
    pub licence: Decision,
    /// Saved climbing cost per task, millionths of the cheapest call.
    pub priority_micro: i64,
    /// Why it may not start now: `licence_refused`, `licence_local_only`, `too_many_generations`, `already_tried`.
    pub blocked: Option<&'static str>,
}

/// Turns proven findings into candidates, best first, blocked ones last.
///
/// # Errors
/// `model_not_listed` (a proven model without an entry in `models`), codes of [`priority_micro`].
pub fn candidates(
    signature: &str,
    findings: &[Finding],
    models: &[ModelInfo],
    ledger: &Ledger,
    opt: &Options,
) -> Result<Vec<Candidate>, String> {
    let by_cid: BTreeMap<&str, &ModelInfo> = models.iter().map(|m| (m.cid.as_str(), m)).collect();
    // Lessons a believed signer already finished, kept or dropped: nobody repeats them.
    let mut done = BTreeSet::new();
    for e in ledger.counted() {
        if let Body::Result(r) = &e.body {
            // SECURITY: a stranger's claim cannot block a pair (CWE-345).
            if !opt.believed.contains(&e.key) {
                continue;
            }
            if let Some(Body::Plan(p)) = ledger.get(&r.plan_cid).map(|e| &e.body) {
                done.insert((
                    p.teacher.cid.clone(),
                    p.student.cid.clone(),
                    p.axis.clone(),
                    p.evidence
                        .clone()
                        .into_iter()
                        .map(|c| c.teacher_result)
                        .collect::<Vec<_>>(),
                ));
            }
        }
    }
    let mut out = Vec::new();
    for f in findings {
        let (Some(t), Some(s), Some((evidence, wins, losses, gain_micro))) =
            (&f.teacher, &f.student, Plan::proof(f))
        else {
            continue;
        };
        let info = |cid: &str| by_cid.get(cid).copied().ok_or("model_not_listed");
        let (ti, si) = (info(t)?, info(s)?);
        let side = |m: &ModelInfo| -> (String, bool) { (m.licence.clone(), m.hosted_api) };
        let ((tl, th), (sl, sh)) = (side(ti), side(si));
        let licence = decide(
            Side {
                licence: &tl,
                hosted_api: th,
            },
            Side {
                licence: &sl,
                hosted_api: sh,
            },
            opt.operator_ok,
        );
        let score = if *s == f.a {
            f.a_score_micro
        } else {
            f.b_score_micro
        };
        let priority = priority_micro(
            &opt.ladder,
            si.rung,
            score as f64 / 1e6,
            gain_micro as f64 / 1e6,
            opt.demand.get(&f.axis).copied().unwrap_or(1.0),
        )?;
        let generation = ledger.generation(t);
        let key = (
            t.clone(),
            s.clone(),
            f.axis.clone(),
            evidence.iter().map(|c| c.teacher_result.clone()).collect(),
        );
        let blocked = if licence.scope == Scope::Refused {
            Some("licence_refused")
        } else if opt.reach == Reach::Network && licence.scope == Scope::LocalOnly {
            Some("licence_local_only")
        } else if generation > MAX_GENERATION {
            Some("too_many_generations")
        } else if done.contains(&key) {
            Some("already_tried")
        } else {
            None
        };
        let model = |m: &ModelInfo| Model {
            cid: m.cid.clone(),
            name: m.name.clone(),
            licence: m.licence.clone(),
        };
        out.push(Candidate {
            plan: Plan {
                teacher: model(ti),
                student: model(si),
                signature: signature.into(),
                axis: f.axis.clone(),
                reach: opt.reach,
                evidence,
                wins,
                losses,
                items: f.items,
                gain_micro,
                scope: licence.scope,
                duties: licence.duties.clone(),
                mode: match (&ti.vocabulary, &si.vocabulary) {
                    (Some(a), Some(b)) if a == b => Mode::Logits,
                    _ => Mode::Answers,
                },
                generation,
            },
            licence,
            priority_micro: priority,
            blocked,
        });
    }
    // Integer keys and CIDs only, so every peer with the same inputs gets the same order.
    out.sort_by(|a, b| {
        let k = |c: &Candidate| {
            (
                c.blocked.is_some(),
                std::cmp::Reverse(c.priority_micro),
                std::cmp::Reverse(c.plan.gain_micro),
            )
        };
        k(a).cmp(&k(b)).then_with(|| {
            let id = |c: &Candidate| {
                (
                    c.plan.student.cid.clone(),
                    c.plan.teacher.cid.clone(),
                    c.plan.axis.clone(),
                )
            };
            id(a).cmp(&id(b))
        })
    });
    Ok(out)
}

/// The best unblocked teachers for the student and axis of the first candidate, at most `n`: the pilot group.
pub fn pilot_group(list: &[Candidate], n: usize) -> Vec<&Candidate> {
    let Some(first) = list.first().filter(|c| c.blocked.is_none()) else {
        return Vec::new();
    };
    let same = |c: &&Candidate| {
        c.blocked.is_none()
            && c.plan.student.cid == first.plan.student.cid
            && c.plan.axis == first.plan.axis
    };
    list.iter().filter(same).take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::licence::Duty;
    use crate::priority::default_ladder;
    use crate::record::tests::{link, run};
    use crate::record::{open, seal, Outcome};
    use crate::select::tests::{cid, key, run as bench};
    use crate::select::{findings, Rule};
    use nexus_bench::registry::Registry;
    use nexus_pq_sign::hybrid::Policy;
    use ring::signature::KeyPair;

    fn info(name: &str, licence: &str, rung: usize) -> ModelInfo {
        ModelInfo {
            cid: cid(name),
            name: name.into(),
            licence: licence.into(),
            hosted_api: false,
            rung,
            vocabulary: Some(if name == "odd" { "x" } else { "qwen" }.into()),
        }
    }

    fn opts() -> Options {
        Options {
            reach: Reach::Local,
            ladder: default_ladder(),
            demand: BTreeMap::new(),
            operator_ok: false,
            believed: BTreeSet::new(),
        }
    }

    /// Three models with 80, 60 and 30 % at maths.
    fn found() -> Vec<Finding> {
        let e = [
            bench("big", "gsm8k", 400, 1, |i| i % 10 < 8),
            bench("mid", "gsm8k", 400, 1, |i| i % 10 < 6),
            bench("odd", "gsm8k", 400, 1, |i| i % 10 < 3),
        ];
        findings(&Registry::builtin(), "t2t", &e, &Rule::LOCAL).unwrap()
    }

    fn list(models: &[ModelInfo], l: &Ledger, o: &Options) -> Vec<Candidate> {
        candidates("t2t", &found(), models, l, o).unwrap()
    }

    fn models() -> Vec<ModelInfo> {
        vec![
            info("big", "Apache-2.0", 2),
            info("mid", "Apache-2.0", 1),
            info("odd", "Apache-2.0", 0),
        ]
    }

    #[test]
    fn the_largest_saving_comes_first_and_the_mode_follows_the_vocabulary() {
        let c = list(&models(), &Ledger::default(), &opts());
        assert_eq!(c.len(), 3);
        assert_eq!(
            (&c[0].plan.teacher.name[..], &c[0].plan.student.name[..]),
            ("big", "odd")
        );
        assert!(c
            .windows(2)
            .all(|w| w[0].priority_micro >= w[1].priority_micro));
        for x in &c {
            x.plan.check().unwrap();
            let odd = x.plan.student.name == "odd";
            assert_eq!(x.plan.mode == Mode::Answers, odd);
            assert_eq!(x.plan.duties, [Duty::KeepAttribution]);
        }
        let group = pilot_group(&c, 3);
        assert_eq!(group.len(), 2);
        assert!(group.iter().all(|x| x.plan.student.name == "odd"));
    }

    #[test]
    fn licences_block_and_never_reorder_silently() {
        let mut m = models();
        m[0].licence = "someone-else".into();
        let c = list(&m, &Ledger::default(), &opts());
        assert_eq!(c[0].plan.teacher.name, "mid");
        assert_eq!(
            c.iter()
                .filter(|x| x.blocked == Some("licence_refused"))
                .count(),
            2
        );
        m[0].licence = "CC-BY-NC-4.0".into();
        let c = list(&m, &Ledger::default(), &opts());
        assert_eq!(
            (c[0].plan.teacher.name.as_str(), c[0].licence.scope),
            ("big", Scope::LocalOnly)
        );
        m.pop();
        assert_eq!(
            candidates("t2t", &found(), &m, &Ledger::default(), &opts()).unwrap_err(),
            "model_not_listed"
        );
    }

    #[test]
    fn finished_lessons_are_not_repeated_unless_a_stranger_claims_them() {
        let first = list(&models(), &Ledger::default(), &opts()).remove(0);
        let mut l = Ledger::default();
        let mut add = |b: Body, seq, prev| {
            let bytes = seal(&b, link(seq, prev), &key(5), None).unwrap();
            let e = open(&bytes, Policy::default()).unwrap();
            l.add(e.clone()).unwrap();
            e.cid
        };
        let p = add(Body::Plan(first.plan.clone()), 0, None);
        let mut r = run();
        (r.kept, r.adapter_cid, r.reason) = (false, None, "loss_gain_too_small".into());
        add(
            Body::Result(Outcome {
                plan_cid: p.clone(),
                run: r,
            }),
            1,
            Some(p),
        );
        assert_eq!(list(&models(), &l, &opts())[0].plan, first.plan);
        let mut o = opts();
        o.believed.insert(hex::encode(key(5).public_key().as_ref()));
        let c = list(&models(), &l, &o);
        assert_ne!(c[0].plan, first.plan);
        assert_eq!(c.last().unwrap().blocked, Some("already_tried"));
    }

    #[test]
    fn demand_moves_the_order_between_axes() {
        let e = [
            bench("a", "gsm8k", 400, 1, |i| i % 10 < 8),
            bench("b", "gsm8k", 400, 1, |i| i % 10 < 5),
            bench("a", "livecodebench", 400, 1, |i| i % 10 < 8),
            bench("b", "livecodebench", 400, 1, |i| i % 10 < 4),
        ];
        let f = findings(&Registry::builtin(), "t2t", &e, &Rule::LOCAL).unwrap();
        let m = [info("a", "MIT", 1), info("b", "MIT", 0)];
        let axis = |o: &Options| {
            candidates("t2t", &f, &m, &Ledger::default(), o).unwrap()[0]
                .plan
                .axis
                .clone()
        };
        assert_eq!(axis(&opts()), "coding");
        let mut o = opts();
        o.demand = [("coding".to_string(), 0.1), ("math".to_string(), 0.9)].into();
        assert_eq!(axis(&o), "math");
        o.demand = [("coding".to_string(), 2.0)].into();
        assert!(candidates("t2t", &f, &m, &Ledger::default(), &o).is_err());
    }
}
