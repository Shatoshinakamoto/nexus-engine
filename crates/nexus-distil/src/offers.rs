// =============================================================================
// File: crates/nexus-distil/src/offers.rs
// Purpose: what providers sent back for a LoRA job (plan section 6.3, row LTS-4): their signed claims, data keys and
//          benchmark proof, read from folders, and the choice of the one machine that gets the data.
// Inputs / trust boundaries: files from other machines (UNTRUSTED until their signatures and the job's rules hold).
// Outputs: the chosen claim with its data key statement, and a fixed code for every claim that was left out.
// Security controls: CWE-862 / NIST AC-3 (the job's own rule, then the requester's list of providers), CWE-345 (data key,
//          card and claim must carry the same key), CWE-636 (a missing proof is a no), CWE-400 (file and count caps).
// Dependencies: `claim` (the choice), `handover` (data key statements), `scores` (benchmark proof).
// =============================================================================

//! Offers of providers for a LoRA job, and the choice among them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ring::signature::Ed25519KeyPair;
use serde::Serialize;

use nexus_bench::decentral::unix_secs;
use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::PqSigningKey;

use crate::claim::{claim_holds, job_of, pick_claim, Pick, MAX_CLAIMS};
use crate::handover::{open_statement, seal_file, KeyStatement, Receipt};
use crate::ledger::{Ledger, Store};
use crate::record::{open, Body, Entry};
use crate::replay::already_trained;
use crate::scores::{json_files, Scores, MAX_FILE};
use crate::select::read_capped;

/// Whom the requester believes and lets in.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    /// Requesters whose verdicts on earlier jobs count.
    pub believed: BTreeSet<String>,
    /// Keys whose benchmark measurements confirm a score.
    pub measurers: BTreeSet<String>,
    /// When set, only these providers may get the data.
    pub providers: Option<BTreeSet<String>>,
    /// A provider that already sent an adapter for the same training may get it again, for example because the first
    /// adapter has expired. Such a repeat proves nothing (`replay::comparable` refuses it).
    pub again: bool,
}

/// A claim that was left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refused {
    pub claim_cid: String,
    pub provider: String,
    pub reason: String,
}

/// The chosen provider and what is needed to send it the data.
#[derive(Debug, Clone)]
pub struct Chosen {
    pub pick: Pick,
    /// The signed claim, for the requester's own ledger.
    pub claim: Vec<u8>,
    /// The signed data key statement the package is sealed to.
    pub statement: Vec<u8>,
}

/// The data of a job on its way to one provider.
#[derive(Clone, Copy)]
pub struct Parcel<'a> {
    /// The own signed job record.
    pub job: &'a [u8],
    /// The claim the person agreed to. When another provider would get the data by now, nothing is sent.
    pub agreed: Option<&'a str>,
    pub data: &'a Path,
    /// The package to write; must not exist.
    pub out: &'a Path,
}

/// A sealed package and the choice behind it.
#[derive(Debug, Clone)]
pub struct Sent {
    pub receipt: Receipt,
    pub pick: Pick,
    pub refused: Vec<Refused>,
}

/// The folder a provider made for a job: `dir` itself, or `dir/<job cid>` when `dir` is a copy of its whole outbox.
///
/// Security: `job_cid` must come from an opened record, so it is a content id and cannot lead out of `dir` (CWE-22).
pub fn job_folder(dir: &Path, job_cid: &str) -> PathBuf {
    let inner = dir.join(job_cid);
    if inner.is_dir() {
        inner
    } else {
        dir.into()
    }
}

/// Verified files of providers.
#[derive(Default)]
pub struct Offers {
    claims: BTreeMap<String, (Entry, Vec<u8>)>,
    statements: BTreeMap<String, (KeyStatement, Vec<u8>)>,
    scores: Scores,
}

impl Offers {
    /// Reads claims, data keys, host cards and benchmark results from files, or from the `.json` files of folders.
    /// Anything else is passed over: a provider's folder also holds other records.
    ///
    /// # Errors
    /// `unreadable`, `too_many_files`, `too_many_claims`.
    pub fn load(paths: &[PathBuf], policy: Policy) -> Result<Offers, String> {
        let mut o = Offers::default();
        for p in paths {
            for f in json_files(p)? {
                if let Ok(b) = read_capped(&f, MAX_FILE) {
                    o.add(b, policy);
                }
            }
        }
        // SECURITY: a flood of claims is refused, not half judged (CWE-400).
        if o.claims.len() > MAX_CLAIMS {
            return Err("too_many_claims".into());
        }
        Ok(o)
    }

    /// Adds signed bytes when they are a valid claim, data key, card or result.
    pub fn add(&mut self, b: Vec<u8>, policy: Policy) {
        if let Ok(e) = open(&b, policy) {
            if matches!(e.body, Body::Claim(_)) {
                self.claims.insert(e.cid.clone(), (e, b));
            }
        } else if let Ok(s) = open_statement(&b, policy) {
            self.statements.insert(s.cid.clone(), (s, b));
        } else {
            self.scores.add(b, policy);
        }
    }

    /// Whether the data may go to the machine behind `claim`; the statement it would be sealed to.
    fn usable(&self, job: &Entry, claim: &Entry, r: &Rules, now: i64) -> Result<&[u8], String> {
        claim_holds(job, claim, now)?;
        if r.providers
            .as_ref()
            .is_some_and(|p| !p.contains(&claim.key))
        {
            return Err("provider_not_admitted".into());
        }
        let Body::Claim(c) = &claim.body else {
            return Err("not_a_claim".into());
        };
        let (s, bytes) = self.statements.get(&c.data_key).ok_or("no_data_key")?;
        // SECURITY: sealing to a key that another machine signed would hand the data to that machine (CWE-345).
        if s.signer != claim.key {
            return Err("other_data_key".into());
        }
        if !s.valid_at(now) {
            return Err("data_key_expired".into());
        }
        self.scores
            .proof(job_of(job)?, &claim.key, &r.measurers, now)?;
        Ok(bytes)
    }

    /// Picks the provider for `job` (see [`pick_claim`]) among the claims that hold, and lists the others with a reason.
    /// Claims for other jobs are not listed.
    pub fn choose(
        &self,
        job: &Entry,
        ledger: &Ledger,
        r: &Rules,
        now: i64,
    ) -> (Result<Chosen, String>, Vec<Refused>) {
        let (mut good, mut refused) = (Vec::new(), Vec::new());
        // SECURITY: a machine that already sent an adapter for this training would only have to send it again, and the
        // repeat would prove nothing (CWE-345, `replay`).
        let trained = already_trained(ledger, job);
        for (e, _) in self.claims.values() {
            let usable = self.usable(job, e, r, now).and_then(|b| {
                let ok = r.again || !trained.contains(&e.key);
                ok.then_some(b).ok_or("trained_it_before".into())
            });
            match usable {
                Ok(_) => good.push(e.clone()),
                Err(reason) if reason == "other_job" => {}
                Err(reason) => refused.push(Refused {
                    claim_cid: e.cid.clone(),
                    provider: e.key.clone(),
                    reason,
                }),
            }
        }
        // Every claim in `good` showed the score, when the job asks for one.
        let proven = good.iter().map(|e| e.key.clone()).collect();
        let chosen = pick_claim(
            job,
            &good,
            ledger,
            &r.believed,
            &proven,
            r.providers.as_ref(),
            now,
        )
        .and_then(|pick| {
            let (e, claim) = &self.claims[&pick.claim_cid];
            Ok(Chosen {
                statement: self.usable(job, e, r, now)?.to_vec(),
                claim: claim.clone(),
                pick,
            })
        });
        (chosen, refused)
    }

    /// Chooses the provider, seals the data of the job to its key and keeps its claim in the ledger, where the check of
    /// the returned adapter looks it up.
    ///
    /// The caller must have the person's yes for this one job (NIST AC-4).
    ///
    /// # Errors
    /// `choice_changed` when another claim than `s.agreed` would win now, and the codes of [`Offers::choose`],
    /// [`seal_file`] and [`Store::import`].
    ///
    /// # Security
    /// The person's yes counts for the machine they saw, not for one that came later (CWE-367). Without the claim in the
    /// ledger there is no package either (fails closed).
    pub fn release(
        &self,
        s: &Parcel<'_>,
        store: &mut Store,
        r: &Rules,
        (ed, pq): (&Ed25519KeyPair, Option<&PqSigningKey>),
        now: &str,
        policy: Policy,
    ) -> Result<Sent, String> {
        let job = open(s.job, policy)?;
        let secs = unix_secs(now).ok_or("bad_clock")?;
        let (chosen, refused) = self.choose(&job, &store.ledger, r, secs);
        let c = chosen?;
        if s.agreed.is_some_and(|cid| cid != c.pick.claim_cid) {
            return Err("choice_changed".into());
        }
        let receipt = seal_file(s.job, &c.statement, s.data, s.out, ed, pq, now, policy)?;
        if let Err(e) = store.import(&c.claim) {
            let _ = std::fs::remove_file(s.out);
            return Err(e);
        }
        Ok(Sent {
            receipt,
            pick: c.pick,
            refused,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::LoraClaim;
    use crate::handover::DataKey;
    use crate::record::seal;
    use crate::record::tests::link;
    use crate::select::tests::{key, run};
    use crate::service::{tests::job, DataClass, Placement, ScoreNeed};
    use nexus_bench::decentral::unix_secs;
    use nexus_bench::host::{HostCard, HOST_FORMAT};
    use nexus_share::canonical::canonical;

    const NOW: &str = "2026-12-22T12:00:00Z";

    /// A signed claim of key `k` and a data key statement signed by key `by`.
    fn offer(job: &Entry, k: u8, by: u8, until: &str) -> [Vec<u8>; 2] {
        let st = DataKey::generate()
            .unwrap()
            .statement(&key(by), None, "2026-12-01T00:00:00Z", 30)
            .unwrap();
        let claim = Body::Claim(LoraClaim {
            job_cid: job.cid.clone(),
            data_key: open_statement(&st, Policy::default()).unwrap().cid,
            valid_until: until.into(),
            host_card: None,
        });
        [seal(&claim, link(0, None), &key(k), None).unwrap(), st]
    }

    fn asked(edit: impl Fn(&mut crate::service::LoraJob)) -> Entry {
        let mut j = job(DataClass::Public, Placement::Open);
        edit(&mut j);
        let b = seal(&Body::Job(j), link(0, None), &key(9), None).unwrap();
        open(&b, Policy::default()).unwrap()
    }

    #[test]
    fn data_goes_only_to_a_machine_whose_whole_offer_holds() {
        let (now, day) = (unix_secs(NOW).unwrap(), "2026-12-22T20:00:00Z");
        let j = asked(|_| {});
        let mut o = Offers::default();
        let good = offer(&j, 1, 1, day);
        let mut add = |bytes: &[Vec<u8>]| {
            for b in bytes {
                o.add(b.clone(), Policy::default());
            }
        };
        add(&good);
        add(&offer(&j, 2, 3, day)); // the data key of another machine
        add(&offer(&j, 4, 4, day)[..1]); // no data key at all
        add(&offer(&j, 5, 5, "2026-12-22T11:00:00Z")); // too late
        add(&offer(&asked(|j| j.price_cap = 7), 6, 6, day)); // for another job
        add(&[b"{}".to_vec()]);
        let (chosen, refused) = o.choose(&j, &Ledger::default(), &Rules::default(), now);
        let c = chosen.unwrap();
        assert_eq!((&c.claim, &c.statement), (&good[0], &good[1]));
        assert_eq!(c.pick.others, 0);
        let mut why: Vec<_> = refused.iter().map(|r| r.reason.as_str()).collect();
        why.sort_unstable();
        assert_eq!(why, ["claim_not_live", "no_data_key", "other_data_key"]);

        // A list of providers without this one leaves nobody.
        let only = Rules {
            providers: Some(BTreeSet::from(["ab".repeat(32)])),
            ..Rules::default()
        };
        let (none, _) = o.choose(&j, &Ledger::default(), &only, now);
        assert_eq!(none.err().unwrap(), "no_claim_holds");
    }

    #[test]
    fn a_job_that_asks_for_a_score_takes_no_offer_without_proof() {
        let j = asked(|j| {
            j.needs.min_score = Some(ScoreNeed {
                benchmark: "gsm8k".into(),
                limit_micro: 500_000,
                min_items: 100,
                max_age_days: 90,
                confirmed_by: 1,
            })
        });
        let mut o = Offers::default();
        for b in offer(&j, 1, 1, "2026-12-22T20:00:00Z") {
            o.add(b, Policy::default());
        }
        let now = unix_secs(NOW).unwrap();
        let (none, refused) = o.choose(&j, &Ledger::default(), &Rules::default(), now);
        assert!(none.is_err());
        assert_eq!(refused[0].reason, "no_host_card");

        // The same machine with its signed card and result: enough only when an admitted key measured the same.
        let score = |producer| run("base", "gsm8k", 100, producer, |i| i < 60);
        let (own, other) = (score(1), score(2));
        let mut card = HostCard {
            format: HOST_FORMAT.into(),
            node_key: own.result.producer_key.clone(),
            model_cid: own.result.record.model_cid.clone(),
            hardware: own.result.record.hardware.clone(),
            results: vec![own.cid.clone()],
            issued_at: "2026-12-22T09:00:00Z".into(),
            expires_at: "2026-12-29T09:00:00Z".into(),
            sig: None,
        };
        o.add(card.sign(&key(1), None).unwrap(), Policy::default());
        for e in [&own, &other] {
            o.add(
                canonical(&serde_json::to_value(&e.result.record).unwrap()).unwrap(),
                Policy::default(),
            );
        }
        let none = Rules::default();
        let (_, refused) = o.choose(&j, &Ledger::default(), &none, now);
        assert_eq!(refused[0].reason, "not_confirmed");
        // SECURITY: a provider cannot confirm itself (CWE-345).
        let itself = Rules {
            measurers: BTreeSet::from([own.result.producer_key.clone()]),
            ..Rules::default()
        };
        let (_, refused) = o.choose(&j, &Ledger::default(), &itself, now);
        assert_eq!(refused[0].reason, "not_confirmed");
        let peer = Rules {
            measurers: BTreeSet::from([other.result.producer_key.clone()]),
            ..Rules::default()
        };
        let (chosen, refused) = o.choose(&j, &Ledger::default(), &peer, now);
        assert_eq!(chosen.unwrap().pick.provider, own.result.producer_key);
        assert!(refused.is_empty());
    }
}
