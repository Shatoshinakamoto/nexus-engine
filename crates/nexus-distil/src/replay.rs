// =============================================================================
// File: crates/nexus-distil/src/replay.rs
// Purpose: the second-provider replay of a LoRA job (plan section 6.3, row LTS-7). After a requester accepted an adapter
//          it may give the same training to another machine as an ordinary second job and compare the two adapters. This
//          file holds the draw (which results are repeated), the second job, the signed comparison
//          (`nexus-lora-replay-v1`) and what a disagreement does to a provider's standing.
//          `nexus-distil repeat` signs the second job, `nexus-runtime lora-compare` measures the distance and signs.
// Inputs / trust boundaries: records of other machines (UNTRUSTED: opened by `record::open`, held by `ledger`).
// Outputs: decisions, a job body, fixed codes. No files, no network.
// Security controls: CWE-345 / NIST SI-7 (training that was not as ordered, for example changed rows that the held-out
//          rows do not show, is found by doing it again elsewhere), CWE-330 (the draw is a signature over the result's
//          id, so a provider cannot know beforehand whether it is checked), CWE-862 (only own jobs; the first provider
//          never gets the second job), CWE-636 (a disputed adapter counts for nobody and is not published), NIST AU-10.
// Dependencies: ring (key pair), nexus-bench (draw, time), `claim`, `ledger`, `service`.
// =============================================================================

//! Repeating a job on a second machine and comparing the adapters.

use std::collections::{BTreeMap, BTreeSet};

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};

use nexus_bench::decentral::{draw, draw_wins, unix_secs, utc_text};

use crate::claim::{job_of, result_fits, standing, LoraResult};
use crate::handover::key_hex;
use crate::ledger::Ledger;
use crate::record::{cid_ok, ensure, Body, Entry};
use crate::service::{LoraJob, Placement};

/// Largest distance of two honest runs, in millionths of the adapter's size (see [`LoraReplay::distance_micro`]).
///
/// Training is bit for bit the same only on the same class of processor; elsewhere rounding differs a little in every
/// step. The measurements behind this number are in docs/features/lora-training-service.md, "Repeating a job".
pub const MAX_DISTANCE_MICRO: u64 = 20_000;
/// Smallest share of a proven provider's results that is repeated, in permille.
pub const MIN_SHARE_PERMILLE: u32 = 50;

/// `nexus-lora-replay-v1`: the requester compared the adapters of two machines that did the same training.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraReplay {
    /// The result that was checked.
    pub result_cid: String,
    /// The other machine's result.
    pub second_cid: String,
    /// Every weight is the same.
    pub same_weights: bool,
    /// Distance of the two weight changes in the weight matrix where it is largest, relative to the larger change of
    /// that matrix, in millionths.
    pub distance_micro: u64,
    /// `distance_micro` is at most [`MAX_DISTANCE_MICRO`].
    pub agrees: bool,
}

impl LoraReplay {
    /// Checks every field; `agrees` must follow from the distance.
    ///
    /// # Errors
    /// A short code naming the first problem.
    pub fn check(&self) -> Result<(), String> {
        ensure(cid_ok(&self.result_cid), "bad_result_cid")?;
        ensure(
            cid_ok(&self.second_cid) && self.second_cid != self.result_cid,
            "bad_second_cid",
        )?;
        // Two changes of size 1 that point in opposite directions are 2 apart; nothing can be further.
        ensure(
            self.distance_micro <= 2_000_000 && (!self.same_weights || self.distance_micro == 0),
            "bad_distance",
        )?;
        // SECURITY: a provider's standing hangs on this word, so it must follow from the number (CWE-345).
        ensure(
            self.agrees == (self.distance_micro <= MAX_DISTANCE_MICRO),
            "bad_agrees",
        )
    }
}

/// Whether two jobs order the same training: base, data, settings and teacher plan.
pub fn same_training(a: &LoraJob, b: &LoraJob) -> bool {
    a.base_cid == b.base_cid && a.distil == b.distil && a.data == b.data && a.settings == b.settings
}

/// Signed, kept results for the same training as `job`, ordered by the same requester. Includes those of `job` itself.
fn results_like<'a>(
    l: &'a Ledger,
    job: &'a Entry,
) -> impl Iterator<Item = (&'a Entry, &'a LoraResult)> {
    l.all_held().filter_map(move |e| {
        let Body::Trained(r) = &e.body else {
            return None;
        };
        let j = l.held(&r.job_cid)?;
        let same = j.key == job.key && same_training(job_of(j).ok()?, job_of(job).ok()?);
        (r.kept && same).then_some((e, r))
    })
}

/// Machines that already delivered an adapter for the same training as `job` to the same requester.
///
/// # Security
/// Such a machine must not get the repeated job: it would only have to send its first adapter again (CWE-345).
pub fn already_trained(l: &Ledger, job: &Entry) -> BTreeSet<String> {
    results_like(l, job)
        .filter(|(_, r)| r.job_cid != job.cid)
        .map(|(e, _)| e.key.clone())
        .collect()
}

/// The accepted result `cid` of an own job.
fn accepted<'a>(l: &'a Ledger, cid: &str, own: &str) -> Result<(&'a Entry, &'a Entry), String> {
    let result = l.held(cid).ok_or("result_unknown")?;
    let Body::Trained(r) = &result.body else {
        return Err("not_a_result".into());
    };
    let job = l.held(&r.job_cid).ok_or("job_unknown")?;
    // SECURITY: only the one who ordered the training knows which data was sent, so nobody else judges it (CWE-862).
    ensure(job.key == own, "not_your_job")?;
    let claim = l.held(&r.claim_cid).ok_or("claim_unknown")?;
    result_fits(job, claim, result)?;
    let mut verdicts = l
        .all_held()
        .filter(|e| e.key == own)
        .filter_map(|e| match &e.body {
            Body::Verdict(v) if v.result_cid == cid => Some(v.accepted),
            _ => None,
        })
        .peekable();
    ensure(verdicts.peek().is_some(), "no_verdict")?;
    ensure(verdicts.all(|ok| ok), "not_accepted")?;
    Ok((job, result))
}

/// Checks that two results may be compared by `own`: both accepted by it, for the same training, from two machines.
///
/// # Errors
/// `result_unknown`, `not_a_result`, `job_unknown`, `not_your_job`, `claim_unknown`, `no_verdict`, `not_accepted`, the
/// codes of [`result_fits`], `same_provider`, `other_training`.
pub fn comparable<'a>(
    l: &'a Ledger,
    first: &str,
    second: &str,
    own: &str,
) -> Result<(&'a Entry, &'a Entry), String> {
    let (ja, a) = accepted(l, first, own)?;
    let (jb, b) = accepted(l, second, own)?;
    // SECURITY: a machine that repeats itself proves nothing (CWE-345).
    ensure(a.key != b.key, "same_provider")?;
    ensure(same_training(job_of(ja)?, job_of(jb)?), "other_training")?;
    Ok((a, b))
}

/// What the requester's comparisons say about one result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Repeated {
    #[default]
    No,
    /// Another machine got the same adapter.
    Agrees,
    /// Another machine got a different adapter, and none got the same one.
    Disputed,
}

/// Reads the comparisons that the `requesters` signed, by result id.
///
/// # Security
/// Only a comparison that its signer could make by [`comparable`] counts. One agreement settles a dispute, because two
/// machines rarely make the same mistake; two keys of one person can, which the feature page says.
pub fn states<'a>(l: &'a Ledger, requesters: &BTreeSet<String>) -> BTreeMap<&'a str, Repeated> {
    let mut out = BTreeMap::new();
    for e in l.all_held().filter(|e| requesters.contains(&e.key)) {
        let Body::Replay(r) = &e.body else { continue };
        if comparable(l, &r.result_cid, &r.second_cid, &e.key).is_err() {
            continue;
        }
        for cid in [&r.result_cid, &r.second_cid] {
            let state = out.entry(cid.as_str()).or_insert(Repeated::Disputed);
            if r.agrees {
                *state = Repeated::Agrees;
            }
        }
    }
    out
}

/// What `requester` found about one result.
pub fn repeated(l: &Ledger, result_cid: &str, requester: &str) -> Repeated {
    let all = states(l, &BTreeSet::from([requester.to_string()]));
    all.get(result_cid).copied().unwrap_or_default()
}

/// Share of a provider's results that is repeated, in permille: all of a new provider, fewer with every accepted job,
/// never below [`MIN_SHARE_PERMILLE`]. `accepted` counts the earlier jobs.
pub fn share_permille(accepted: u64) -> u32 {
    let share = 1000 / accepted.saturating_add(1);
    u32::try_from(share).unwrap_or(1000).max(MIN_SHARE_PERMILLE)
}

/// Whether a result is repeated, and by which job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Repeat {
    pub provider: String,
    pub share_permille: u32,
    /// The draw chose this result.
    pub drawn: bool,
    /// The second job, ready to sign; absent when the result was not drawn.
    pub job: Option<LoraJob>,
}

/// Decides whether the accepted result `cid` is trained again, and prepares the second job.
///
/// * `share` - permille of results to repeat; `None` takes [`share_permille`] of the provider's standing with this
///   requester. 1000 always repeats.
/// * `now` - unix seconds; the second job stays open as long as the first one did.
///
/// # Errors
/// The codes of [`comparable`], `already_repeated` (another machine agreed), `repeat_is_open`, `not_compared_yet`,
/// `job_stays_here` (local job), `no_other_provider`.
///
/// # Security
/// The draw is this requester's own signature over the result's id: a provider cannot foresee it, and asking twice gives
/// the same answer (CWE-330). The second job says nothing about being a check.
pub fn repeat(
    l: &Ledger,
    cid: &str,
    ed: &Ed25519KeyPair,
    share: Option<u32>,
    now: i64,
) -> Result<Repeat, String> {
    let own = key_hex(ed);
    let (job, result) = accepted(l, cid, &own)?;
    let first = job_of(job)?;
    ensure(first.placement != Placement::Local, "job_stays_here")?;
    let state = repeated(l, cid, &own);
    ensure(state != Repeated::Agrees, "already_repeated")?;
    // One repeat at a time: an open second job, or one that is back and only needs comparing, comes first.
    for e in l.all_held().filter(|e| e.key == own && e.cid != job.cid) {
        let Body::Job(j) = &e.body else { continue };
        if !same_training(first, j) {
            continue;
        }
        let answer = l
            .all_held()
            .find(|x| matches!(&x.body, Body::Trained(r) if r.job_cid == e.cid));
        match answer.map(|x| (&x.body, &x.cid)) {
            None => ensure(
                unix_secs(&j.expires_at).is_none_or(|t| now >= t),
                "repeat_is_open",
            )?,
            Some((Body::Trained(r), other)) if r.kept => ensure(
                comparable(l, cid, other, &own).is_err() || compared(l, cid, other, &own),
                "not_compared_yet",
            )?,
            Some(_) => {}
        }
    }
    let believed = BTreeSet::from([own.clone()]);
    let earlier = standing(l, &result.key, &believed).accepted;
    // This result is one of the accepted jobs, unless it is disputed.
    let earlier = earlier.saturating_sub(u64::from(state == Repeated::No));
    let share_permille = share.map_or_else(|| share_permille(earlier), |s| s.min(1000));
    let drawn = draw_wins(&own, cid, &draw(ed, cid), share_permille);
    let mut second = first.clone();
    // SECURITY: a machine that already sent this adapter could just send it again (CWE-345).
    let mut before = already_trained(l, job);
    before.insert(result.key.clone());
    if first.placement == Placement::Trusted {
        second.providers.retain(|k| !before.contains(k));
        ensure(!second.providers.is_empty(), "no_other_provider")?;
    }
    let made = unix_secs(&job.chain.created_at).ok_or("bad_created_at")?;
    let until = unix_secs(&first.expires_at).ok_or("bad_expires_at")?;
    // As long as the first job was open, and at least an hour.
    let open_for = until.saturating_sub(made).max(3600);
    second.expires_at = utc_text(now.saturating_add(open_for)).ok_or("bad_clock")?;
    second.check()?;
    Ok(Repeat {
        provider: result.key.clone(),
        share_permille,
        drawn,
        job: drawn.then_some(second),
    })
}

/// Whether `own` compared these two results.
fn compared(l: &Ledger, a: &str, b: &str, own: &str) -> bool {
    l.all_held().any(|e| {
        e.key == own
            && matches!(&e.body, Body::Replay(r)
                if (r.result_cid == a && r.second_cid == b) || (r.result_cid == b && r.second_cid == a))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::{LoraClaim, LoraVerdict, Loss};
    use crate::ledger::Added;
    use crate::record::tests::link;
    use crate::record::{open, seal};
    use crate::select::tests::{cid, key};
    use crate::service::{tests::job, DataClass};
    use nexus_pq_sign::hybrid::Policy;

    /// Key of the requester.
    const ME: u8 = 9;
    /// Two minutes after every record of these tests (`link`).
    fn now() -> i64 {
        unix_secs("2026-12-22T12:00:00Z").unwrap()
    }

    /// A ledger and the head of every chain in it.
    #[derive(Default)]
    struct World {
        l: Ledger,
        heads: BTreeMap<u8, (u64, Option<String>)>,
    }

    impl World {
        fn add(&mut self, body: Body, k: u8) -> String {
            let h = self.heads.entry(k).or_default();
            let b = seal(&body, link(h.0, h.1.clone()), &key(k), None).unwrap();
            let e = open(&b, Policy::default()).unwrap();
            *h = (h.0 + 1, Some(e.cid.clone()));
            let id = e.cid.clone();
            assert_eq!(self.l.add(e).unwrap(), Added::New);
            id
        }
        /// What provider `k` answers to the job `job_cid`, and the requester's verdict.
        fn answer(&mut self, job_cid: &str, k: u8, accepted: bool) -> String {
            let loss = |after_micro| {
                Some(Loss {
                    before_micro: 2_000_000,
                    after_micro,
                })
            };
            let claim_cid = self.add(
                Body::Claim(LoraClaim {
                    job_cid: job_cid.into(),
                    data_key: cid("data key"),
                    valid_until: "2026-12-22T20:00:00Z".into(),
                    host_card: None,
                }),
                k,
            );
            let result_cid = self.add(
                Body::Trained(LoraResult {
                    job_cid: job_cid.into(),
                    claim_cid,
                    loss: loss(1_500_000),
                    kept: true,
                    reason: "kept".into(),
                    adapter_cid: Some(cid(&format!("adapter {k}"))),
                    receipt_cid: Some(cid("receipt")),
                    data_wiped: true,
                    hardware: "test cpu".into(),
                    wall_ms: 1000,
                }),
                k,
            );
            let verdict = LoraVerdict {
                result_cid: result_cid.clone(),
                heldout_rows: 40,
                loss: loss(if accepted { 1_500_000 } else { 1_999_999 }),
                answers: None,
                accepted,
                reason: if accepted {
                    "accepted"
                } else {
                    "loss_gain_too_small"
                }
                .into(),
            };
            self.add(Body::Verdict(verdict), ME);
            result_cid
        }
        fn ask(&mut self, edit: impl Fn(&mut LoraJob)) -> String {
            let mut j = job(DataClass::Public, Placement::Open);
            edit(&mut j);
            self.add(Body::Job(j), ME)
        }
        fn compare(&mut self, a: &str, b: &str, distance_micro: u64, by: u8) {
            let r = LoraReplay {
                result_cid: a.into(),
                second_cid: b.into(),
                same_weights: false,
                distance_micro,
                agrees: distance_micro <= MAX_DISTANCE_MICRO,
            };
            self.add(Body::Replay(r), by);
        }
        fn repeat(&self, cid: &str, share: Option<u32>) -> Result<Repeat, String> {
            repeat(&self.l, cid, &key(ME), share, now())
        }
        fn standing(&self, k: u8) -> (u64, u64, u64) {
            let s = standing(&self.l, &key_hex(&key(k)), &[key_hex(&key(ME))].into());
            (s.accepted, s.rejected, s.disputed)
        }
        fn state(&self, cid: &str) -> Repeated {
            repeated(&self.l, cid, &key_hex(&key(ME)))
        }
    }

    #[test]
    fn a_comparison_cannot_contradict_its_number() {
        let good = LoraReplay {
            result_cid: cid("a"),
            second_cid: cid("b"),
            same_weights: false,
            distance_micro: MAX_DISTANCE_MICRO,
            agrees: true,
        };
        good.check().unwrap();
        let bad: [(&str, fn(&mut LoraReplay)); 6] = [
            ("bad_result_cid", |r| r.result_cid = "a".into()),
            ("bad_second_cid", |r| r.second_cid = r.result_cid.clone()),
            ("bad_distance", |r| r.same_weights = true),
            ("bad_distance", |r| r.distance_micro = 2_000_001),
            ("bad_agrees", |r| r.distance_micro += 1),
            ("bad_agrees", |r| r.agrees = false),
        ];
        for (code, edit) in bad {
            let mut r = good.clone();
            edit(&mut r);
            assert_eq!(r.check().unwrap_err(), code);
        }
    }

    #[test]
    fn new_providers_are_repeated_always_and_proven_ones_seldom() {
        let shares: Vec<_> = [0, 1, 3, 9, 19, 1000, u64::MAX].map(share_permille).into();
        assert_eq!(shares, [1000, 500, 250, 100, 50, 50, 50]);

        let mut w = World::default();
        let ids: Vec<String> = (0..60)
            .map(|n| {
                let j = w.ask(|j| j.data.bytes = 10_000 + n);
                w.answer(&j, 1, true)
            })
            .collect();
        // Every one of the 60 results has 59 others beside it, so about one in twenty is drawn, always the same ones.
        let drawn = |w: &World| -> Vec<bool> {
            ids.iter()
                .map(|c| w.repeat(c, None).unwrap().drawn)
                .collect()
        };
        let a = drawn(&w);
        assert_eq!(a, drawn(&w));
        let n = a.iter().filter(|d| **d).count();
        assert!((1..=12).contains(&n), "{n}");
        for c in &ids[..5] {
            assert!(w.repeat(c, Some(1000)).unwrap().job.is_some());
            let none = w.repeat(c, Some(0)).unwrap();
            assert!(!none.drawn && none.job.is_none());
        }
    }

    #[test]
    fn a_result_is_repeated_elsewhere_and_a_third_machine_settles_a_dispute() {
        let mut w = World::default();
        let j1 = w.ask(|_| {});
        let r1 = w.answer(&j1, 1, true);
        assert_eq!((w.standing(1), w.state(&r1)), ((1, 0, 0), Repeated::No));
        // The first job of an unknown provider is always repeated, by a job that orders the same training.
        let again = w.repeat(&r1, None).unwrap();
        assert_eq!((again.share_permille, again.drawn), (1000, true));
        let second = again.job.unwrap();
        let first = job(DataClass::Public, Placement::Open);
        assert!(same_training(&first, &second));
        assert!(unix_secs(&second.expires_at).unwrap() > now());
        let j2 = w.add(Body::Job(second), ME);
        assert_eq!(w.repeat(&r1, None).unwrap_err(), "repeat_is_open");
        // SECURITY: the first provider must not get it again; the others may.
        let trained = already_trained(&w.l, w.l.held(&j2).unwrap());
        assert_eq!(trained, [key_hex(&key(1))].into());

        let r2 = w.answer(&j2, 2, true);
        assert_eq!(w.repeat(&r1, None).unwrap_err(), "not_compared_yet");
        comparable(&w.l, &r1, &r2, &key_hex(&key(ME))).unwrap();
        w.compare(&r1, &r2, MAX_DISTANCE_MICRO + 1, ME);
        assert_eq!(
            (w.state(&r1), w.state(&r2)),
            (Repeated::Disputed, Repeated::Disputed)
        );
        assert_eq!((w.standing(1), w.standing(2)), ((0, 0, 1), (0, 0, 1)));

        // A third machine agrees with the first: the second one stays disputed.
        let j3 = w.repeat(&r1, None).unwrap().job.unwrap();
        let j3 = w.add(Body::Job(j3), ME);
        let r3 = w.answer(&j3, 3, true);
        w.compare(&r1, &r3, 700, ME);
        assert_eq!(
            (w.state(&r1), w.state(&r2)),
            (Repeated::Agrees, Repeated::Disputed)
        );
        assert_eq!((w.standing(1), w.standing(2)), ((1, 0, 0), (0, 0, 1)));
        assert_eq!(w.repeat(&r1, None).unwrap_err(), "already_repeated");
    }

    #[test]
    fn only_fitting_comparisons_count() {
        let mut w = World::default();
        let (j1, j2) = (w.ask(|_| {}), w.ask(|_| {}));
        let (r1, r2) = (w.answer(&j1, 1, true), w.answer(&j2, 2, true));
        let own = key_hex(&key(ME));
        let not = |w: &World, a: &str, b: &str, code: &str| {
            assert_eq!(comparable(&w.l, a, b, &own).unwrap_err(), code);
        };
        // SECURITY: a stranger's word about somebody else's job counts nothing.
        w.compare(&r1, &r2, 1_000_000, 5);
        assert_eq!((w.state(&r1), w.standing(1)), (Repeated::No, (1, 0, 0)));
        let stranger = comparable(&w.l, &r1, &r2, &key_hex(&key(5)));
        assert_eq!(stranger.unwrap_err(), "not_your_job");
        assert_eq!(
            repeat(&w.l, &r1, &key(5), None, now()).unwrap_err(),
            "not_your_job"
        );

        // The same machine twice, other data, other settings, a result that was refused, something else.
        let j = w.ask(|_| {});
        let same = w.answer(&j, 1, true);
        not(&w, &r1, &same, "same_provider");
        let j = w.ask(|j| j.data.sha256 = "cd".repeat(32));
        let other = w.answer(&j, 3, true);
        not(&w, &r1, &other, "other_training");
        let j = w.ask(|j| j.settings.seed = 2);
        let other = w.answer(&j, 3, true);
        not(&w, &r1, &other, "other_training");
        let j = w.ask(|_| {});
        let bad = w.answer(&j, 3, false);
        not(&w, &r1, &bad, "not_accepted");
        not(&w, &r1, &j1, "not_a_result");
        not(&w, &r1, &cid("nothing"), "result_unknown");
        // Signed anyway, such a comparison changes nothing.
        w.compare(&r1, &bad, 1_000_000, ME);
        assert_eq!(w.state(&r1), Repeated::No);
    }

    #[test]
    fn a_named_job_goes_only_to_the_machines_that_are_left() {
        let mut w = World::default();
        let mut names = [1, 2].map(|k| key_hex(&key(k)));
        names.sort();
        let trusted = |j: &mut LoraJob| {
            j.data.class = DataClass::Trusted;
            j.placement = Placement::Trusted;
            j.providers = names.to_vec();
        };
        let j = w.ask(trusted);
        let r = w.answer(&j, 1, true);
        let next = w.repeat(&r, None).unwrap().job.unwrap();
        assert_eq!(next.providers, [key_hex(&key(2))]);
        // Nobody is left, and a job of this machine has nobody else at all.
        let j = w.ask(|j| {
            trusted(j);
            j.data.bytes += 1;
            j.providers = vec![key_hex(&key(1))];
        });
        let r = w.answer(&j, 1, true);
        assert_eq!(w.repeat(&r, None).unwrap_err(), "no_other_provider");
        let j = w.ask(|j| {
            j.data.class = DataClass::Private;
            j.placement = Placement::Local;
        });
        let r = w.answer(&j, ME, true);
        assert_eq!(w.repeat(&r, None).unwrap_err(), "job_stays_here");
    }
}
