// =============================================================================
// File: crates/nexus-distil/src/effect.rs
// Purpose: what an adapter did to the benchmark scores of its base model (plan row DST-8): the same questions answered
//          without and with the adapter, on the taught axis and on at least one other, in one signed record
//          (`nexus-distil-effect-v1`). A better loss on held-out rows is not yet a better model; this record says whether
//          public benchmarks see a difference, and whether something else got worse. Command: `nexus-distil effect`.
// Inputs / trust boundaries: signed benchmark results of anybody (UNTRUSTED until `select::Evidence::load` accepted
//          them), and the lesson or LoRA job result in the ledger.
// Outputs: the record body, or a fixed code. No files, no network.
// Security controls: CWE-345 / NIST SI-7 (the counts are recomputed from the per-question scores of the cited records;
//          words follow from the counts; the runs with the adapter carry the adapter's own content id as their model, so
//          they can never raise the score of the plain model), CWE-20 / CWE-400 (shape checks, caps), NIST AU-10.
// Dependencies: nexus-bench (registry, axes), `select` (pairing of runs), `answers` thresholds through `select::proves`.
// =============================================================================

//! Benchmark scores of a model without and with an adapter.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use nexus_bench::profile::AXES;
use nexus_bench::registry::{id_ok, Registry};

use crate::ledger::Ledger;
use crate::record::{cid_ok, ensure, Body, MAX_EVIDENCE};
use crate::select::{findings, proves, Evidence, Rule};

/// One benchmark that was run without and with the adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runs {
    pub benchmark: String,
    pub items: u64,
    /// CID of the result record of the plain model.
    pub before_result: String,
    /// CID of the result record of the model with the adapter.
    pub after_result: String,
}

/// What the counts of one axis prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Better,
    Worse,
    /// Also when there are too few questions to tell.
    NoClearDifference,
}

/// The change on one axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxisChange {
    pub axis: String,
    pub runs: Vec<Runs>,
    pub items: u64,
    /// Questions with a higher score with the adapter, and with a lower one.
    pub wins: u64,
    pub losses: u64,
    /// Mean score with the adapter minus the mean score without it, millionths.
    pub gain_micro: i64,
    pub change: Change,
}

/// `nexus-distil-effect-v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    /// The lesson (`nexus-distil-result-v1`) or LoRA job result (`nexus-lora-result-v1`) that made the adapter.
    pub result_cid: String,
    /// The plain model of the runs before.
    pub base_cid: String,
    /// The adapter's content id; it is the model id of the runs after.
    pub adapter_cid: String,
    /// The axis the lesson was about.
    pub taught: AxisChange,
    /// Every other axis that was measured on the same questions, at least one, sorted.
    pub others: Vec<AxisChange>,
    /// The taught axis is better and no other one is worse.
    pub improved: bool,
}

impl AxisChange {
    /// The word that follows from the counts, by the rule for decisions on one machine ([`Rule::LOCAL`]).
    fn follows(&self) -> Change {
        let (w, l, g) = (self.wins, self.losses, self.gain_micro);
        if proves(w, l, self.items, g, &Rule::LOCAL) {
            Change::Better
        } else if proves(l, w, self.items, -g, &Rule::LOCAL) {
            Change::Worse
        } else {
            Change::NoClearDifference
        }
    }

    fn check(&self) -> Result<(), String> {
        ensure(AXES.contains(&self.axis.as_str()), "bad_axis")?;
        ensure((1..=MAX_EVIDENCE).contains(&self.runs.len()), "bad_runs")?;
        let mut seen = BTreeSet::new();
        let mut items = 0u64;
        for r in &self.runs {
            // SECURITY: a benchmark named twice would count its questions twice (CWE-345).
            ensure(
                r.items > 0
                    && id_ok(&r.benchmark, 64)
                    && seen.insert(r.benchmark.as_str())
                    && cid_ok(&r.before_result)
                    && cid_ok(&r.after_result)
                    && r.before_result != r.after_result,
                "bad_runs",
            )?;
            items = items.checked_add(r.items).ok_or("bad_runs")?;
        }
        ensure(items == self.items && items < 1 << 53, "items_mismatch")?;
        ensure(
            self.wins
                .checked_add(self.losses)
                .is_some_and(|n| n <= items),
            "bad_counts",
        )?;
        ensure(
            (-1_000_000..=1_000_000).contains(&self.gain_micro),
            "bad_gain",
        )?;
        // SECURITY: nobody can sign "better" over counts that do not show it (CWE-345).
        ensure(self.change == self.follows(), "bad_change")
    }
}

impl Effect {
    /// Checks every field; the words must follow from the counts.
    ///
    /// # Errors
    /// A short code naming the first problem.
    pub fn check(&self) -> Result<(), String> {
        ensure(cid_ok(&self.result_cid), "bad_result_cid")?;
        ensure(
            cid_ok(&self.base_cid)
                && cid_ok(&self.adapter_cid)
                && self.base_cid != self.adapter_cid,
            "bad_model_cid",
        )?;
        self.taught.check()?;
        ensure((1..AXES.len()).contains(&self.others.len()), "bad_others")?;
        for o in &self.others {
            o.check()?;
        }
        ensure(
            self.others.windows(2).all(|w| w[0].axis < w[1].axis)
                && self.others.iter().all(|o| o.axis != self.taught.axis),
            "bad_others",
        )?;
        ensure(self.improved == self.follows(), "bad_improved")
    }

    fn follows(&self) -> bool {
        self.taught.change == Change::Better
            && self.others.iter().all(|o| o.change != Change::Worse)
    }
}

/// What a result in the ledger says about its adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    pub base_cid: String,
    pub adapter_cid: String,
    /// The taught axis; absent for a LoRA job without a teacher.
    pub axis: Option<String>,
    /// Type signature of the plan.
    pub signature: Option<String>,
}

/// Reads base, adapter and taught axis of result `cid` from the ledger.
///
/// # Errors
/// `result_unknown`, `not_a_result`, `not_kept`, `plan_unknown`, `job_unknown`.
pub fn made(l: &Ledger, cid: &str) -> Result<Made, String> {
    let plan = |cid: &str| match l.held(cid).map(|e| &e.body) {
        Some(Body::Plan(p)) => Ok(p),
        _ => Err("plan_unknown".to_string()),
    };
    match l.held(cid).map(|e| &e.body) {
        None => Err("result_unknown".into()),
        Some(Body::Result(o)) => {
            let p = plan(&o.plan_cid)?;
            Ok(Made {
                base_cid: p.student.cid.clone(),
                adapter_cid: o.run.adapter_cid.clone().ok_or("not_kept")?,
                axis: Some(p.axis.clone()),
                signature: Some(p.signature.clone()),
            })
        }
        Some(Body::Trained(r)) => {
            let Some(Body::Job(j)) = l.held(&r.job_cid).map(|e| &e.body) else {
                return Err("job_unknown".into());
            };
            let p = j.distil.as_ref().map(|d| plan(&d.plan_cid)).transpose()?;
            Ok(Made {
                base_cid: j.base_cid.clone(),
                adapter_cid: r.adapter_cid.clone().ok_or("not_kept")?,
                axis: p.map(|p| p.axis.clone()),
                signature: p.map(|p| p.signature.clone()),
            })
        }
        Some(_) => Err("not_a_result".into()),
    }
}

/// Compares the runs of the plain model with those of the adapter, question by question.
///
/// * `evidence` - verified benchmark results; those of other models are passed over.
/// * `taught` - the axis of the lesson.
///
/// # Errors
/// `too_many_results`, `taught_axis_not_measured` or `other_axis_not_measured` (both runs of one benchmark on the same
/// questions with the same settings are needed), and the codes of [`Effect::check`].
pub fn effect(
    reg: &Registry,
    signature: &str,
    evidence: &[Evidence],
    result_cid: &str,
    made: &Made,
    taught: &str,
) -> Result<Effect, String> {
    let pair: Vec<Evidence> = evidence
        .iter()
        .filter(|e| {
            let m = &e.result.record.model_cid;
            *m == made.base_cid || *m == made.adapter_cid
        })
        .cloned()
        .collect();
    let mut axes: Vec<AxisChange> = findings(reg, signature, &pair, &Rule::LOCAL)?
        .into_iter()
        .filter(|f| f.items > 0)
        .map(|f| {
            // Findings order the two models by id; here the adapter's side comes first.
            let adapter_is_a = f.a == made.adapter_cid;
            let runs = f.shared.into_iter().map(|s| {
                let (after, before) = match adapter_is_a {
                    true => (s.a_result, s.b_result),
                    false => (s.b_result, s.a_result),
                };
                Runs {
                    benchmark: s.benchmark,
                    items: s.items,
                    before_result: before,
                    after_result: after,
                }
            });
            let (wins, losses, gain_micro) = match adapter_is_a {
                true => (f.a_wins, f.b_wins, f.a_gain_micro),
                false => (f.b_wins, f.a_wins, -f.a_gain_micro),
            };
            let mut x = AxisChange {
                axis: f.axis,
                runs: runs.collect(),
                items: f.items,
                wins,
                losses,
                gain_micro,
                change: Change::NoClearDifference,
            };
            x.change = x.follows();
            x
        })
        .collect();
    axes.sort_by(|a, b| a.axis.cmp(&b.axis));
    let at = axes.iter().position(|a| a.axis == taught);
    let taught = axes.remove(at.ok_or("taught_axis_not_measured")?);
    ensure(!axes.is_empty(), "other_axis_not_measured")?;
    let mut e = Effect {
        result_cid: result_cid.into(),
        base_cid: made.base_cid.clone(),
        adapter_cid: made.adapter_cid.clone(),
        taught,
        others: axes,
        improved: false,
    };
    e.improved = e.follows();
    e.check()?;
    Ok(e)
}

/// Recomputes an effect record from the ledger and the benchmark records it cites, so its signer needs no trust.
///
/// # Errors
/// The codes of [`made`] and [`effect`], `evidence_missing`, `evidence_says_otherwise`.
pub fn audit_effect(
    reg: &Registry,
    l: &Ledger,
    x: &Effect,
    evidence: &[Evidence],
    signature: &str,
) -> Result<(), String> {
    x.check()?;
    let made = made(l, &x.result_cid)?;
    ensure(
        made.axis.as_ref().is_none_or(|a| *a == x.taught.axis),
        "evidence_says_otherwise",
    )?;
    let cited: BTreeSet<&str> = [&x.taught]
        .into_iter()
        .chain(&x.others)
        .flat_map(|a| &a.runs)
        .flat_map(|r| [r.before_result.as_str(), r.after_result.as_str()])
        .collect();
    let have: Vec<Evidence> = evidence
        .iter()
        .filter(|e| cited.contains(e.cid.as_str()))
        .cloned()
        .collect();
    let ids: BTreeSet<&str> = have.iter().map(|e| e.cid.as_str()).collect();
    ensure(ids.len() == cited.len(), "evidence_missing")?;
    let signature = made.signature.as_deref().unwrap_or(signature);
    let again = effect(reg, signature, &have, &x.result_cid, &made, &x.taught.axis);
    ensure(again.is_ok_and(|y| y == *x), "evidence_says_otherwise")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::claim::{LoraClaim, LoraResult, Loss};
    use crate::ledger::Added;
    use crate::record::tests::{link, proven, run as lesson};
    use crate::record::{open, seal, Outcome};
    use crate::select::tests::{cid, key, run};
    use crate::service::{tests::job, DataClass, Placement};
    use nexus_pq_sign::hybrid::Policy;

    /// Puts `bodies` into a ledger as one chain; returns the ids.
    fn ledger(bodies: &[&dyn Fn(&[String]) -> Body]) -> (Ledger, Vec<String>) {
        let (mut l, mut ids) = (Ledger::default(), Vec::<String>::new());
        for (i, f) in bodies.iter().enumerate() {
            let at = link(i as u64, ids.last().cloned());
            let e = open(
                &seal(&f(&ids), at, &key(1), None).unwrap(),
                Policy::default(),
            )
            .unwrap();
            ids.push(e.cid.clone());
            assert_eq!(l.add(e).unwrap(), Added::New);
        }
        (l, ids)
    }

    fn a_lesson() -> (Ledger, String, Made) {
        let (l, ids) = ledger(&[&|_| Body::Plan(proven().1), &|ids| {
            Body::Result(Outcome {
                plan_cid: ids[0].clone(),
                run: lesson(),
            })
        }]);
        let m = made(&l, &ids[1]).unwrap();
        (l, ids[1].clone(), m)
    }

    /// Runs of plain model and adapter: `before` and `after` say which of `n` questions are right.
    fn both(
        m: &Made,
        bench: &str,
        n: usize,
        before: impl Fn(usize) -> bool,
        after: impl Fn(usize) -> bool,
    ) -> [Evidence; 2] {
        // `run` takes a tag and hashes it, so the ids are put in afterwards and the record is signed again.
        let with = |model: &str, right: &dyn Fn(usize) -> bool| {
            let mut e = run("x", bench, n, 1, right);
            e.result.record.model_cid = model.into();
            e.cid = cid(&format!("{model} {bench} {n}"));
            e
        };
        [with(&m.base_cid, &before), with(&m.adapter_cid, &after)]
    }

    /// Maths clearly better, everything else as before.
    pub(crate) fn sample() -> Effect {
        let (_, id, m) = a_lesson();
        let ev = [
            both(&m, "gsm8k", 200, |i| i < 80, |i| i < 100),
            both(&m, "bbh", 100, |i| i < 50, |i| i < 50),
        ]
        .concat();
        effect(&Registry::builtin(), "t2t", &ev, &id, &m, "math").unwrap()
    }

    #[test]
    fn a_better_taught_axis_counts_only_when_nothing_else_got_worse() {
        let (l, id, m) = a_lesson();
        assert_eq!(m.axis.as_deref(), Some("math"));
        let reg = Registry::builtin();
        let see = |ev: &[Evidence]| effect(&reg, "t2t", ev, &id, &m, "math");
        let maths = both(&m, "gsm8k", 200, |i| i < 80, |i| i < 100);
        assert_eq!(see(&maths).unwrap_err(), "other_axis_not_measured");
        let same = both(&m, "bbh", 100, |i| i < 50, |i| i < 50);
        assert_eq!(see(&same).unwrap_err(), "taught_axis_not_measured");

        let good = [maths.to_vec(), same.to_vec()].concat();
        let e = see(&good).unwrap();
        assert_eq!(
            (e.taught.wins, e.taught.losses, e.taught.gain_micro),
            (20, 0, 100_000)
        );
        assert_eq!(e.taught.runs[0].after_result, maths[1].cid);
        assert_eq!((e.taught.change, e.improved), (Change::Better, true));
        assert_eq!(e.others[0].change, Change::NoClearDifference);
        audit_effect(&reg, &l, &e, &good, "t2t").unwrap();
        assert_eq!(
            audit_effect(&reg, &l, &e, &good[1..], "t2t").unwrap_err(),
            "evidence_missing"
        );

        // SECURITY: what was forgotten elsewhere is part of the answer.
        let forgot = [
            maths.to_vec(),
            both(&m, "bbh", 100, |i| i < 50, |i| i < 30).to_vec(),
        ]
        .concat();
        let e = see(&forgot).unwrap();
        assert_eq!((e.others[0].change, e.improved), (Change::Worse, false));
        // Too few questions prove nothing, however clear they look.
        let few = [
            both(&m, "gsm8k", 40, |_| false, |_| true).to_vec(),
            same.to_vec(),
        ]
        .concat();
        let e = see(&few).unwrap();
        assert_eq!(
            (e.taught.change, e.improved),
            (Change::NoClearDifference, false)
        );
        // Another model's runs do not get in, and other questions do not line up.
        let mut other = good.clone();
        other[1].result.record.model_cid = cid("somebody else");
        assert_eq!(see(&other).unwrap_err(), "taught_axis_not_measured");
        let mut other = good;
        other[1].result.record.config.seed += 1;
        assert_eq!(see(&other).unwrap_err(), "taught_axis_not_measured");
    }

    #[test]
    fn a_record_cannot_say_more_than_its_counts() {
        let (l, id, m) = a_lesson();
        let reg = Registry::builtin();
        let ev = [
            both(&m, "gsm8k", 200, |i| i < 80, |i| i < 100).to_vec(),
            both(&m, "bbh", 100, |i| i < 50, |i| i < 50).to_vec(),
        ]
        .concat();
        let good = effect(&reg, "t2t", &ev, &id, &m, "math").unwrap();
        let bad: [(&str, fn(&mut Effect)); 10] = [
            ("bad_result_cid", |e| e.result_cid = "x".into()),
            ("bad_model_cid", |e| e.adapter_cid = e.base_cid.clone()),
            ("bad_change", |e| e.taught.wins = 3),
            ("bad_change", |e| e.others[0].change = Change::Better),
            ("bad_counts", |e| e.taught.losses = 181),
            ("items_mismatch", |e| e.taught.items = 199),
            ("bad_gain", |e| e.taught.gain_micro = 1_000_001),
            ("bad_others", |e| e.others.clear()),
            ("bad_others", |e| e.others[0] = e.taught.clone()),
            ("bad_improved", |e| e.improved = false),
        ];
        for (code, edit) in bad {
            let mut e = good.clone();
            edit(&mut e);
            assert_eq!(e.check().unwrap_err(), code);
        }
        // Numbers that agree with each other but not with the cited runs.
        let mut lie = good.clone();
        lie.taught.wins += 1;
        lie.check().unwrap();
        assert_eq!(
            audit_effect(&reg, &l, &lie, &ev, "t2t").unwrap_err(),
            "evidence_says_otherwise"
        );
        // SECURITY: another adapter's runs under this result.
        let mut other = good;
        other.adapter_cid = cid("other adapter");
        assert_eq!(
            audit_effect(&reg, &l, &other, &ev, "t2t").unwrap_err(),
            "evidence_says_otherwise"
        );
    }

    #[test]
    fn a_lora_job_names_base_and_adapter() {
        let (l, ids) = ledger(&[
            &|_| Body::Job(job(DataClass::Public, Placement::Open)),
            &|ids| {
                Body::Claim(LoraClaim {
                    job_cid: ids[0].clone(),
                    data_key: cid("data key"),
                    valid_until: "2026-12-22T20:00:00Z".into(),
                    host_card: None,
                })
            },
            &|ids| {
                Body::Trained(LoraResult {
                    job_cid: ids[0].clone(),
                    claim_cid: ids[1].clone(),
                    loss: Some(Loss {
                        before_micro: 2_000_000,
                        after_micro: 1_500_000,
                    }),
                    kept: true,
                    reason: "kept".into(),
                    adapter_cid: Some(cid("adapter")),
                    receipt_cid: Some(cid("receipt")),
                    data_wiped: true,
                    hardware: "test cpu".into(),
                    wall_ms: 1000,
                })
            },
        ]);
        let m = made(&l, &ids[2]).unwrap();
        assert_eq!((m.base_cid, m.adapter_cid), (cid("base"), cid("adapter")));
        assert_eq!((m.axis, m.signature), (None, None));
        assert_eq!(made(&l, &ids[1]).unwrap_err(), "not_a_result");
        assert_eq!(made(&l, &cid("nothing")).unwrap_err(), "result_unknown");
    }
}
