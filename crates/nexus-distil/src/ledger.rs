// =============================================================================
// File: crates/nexus-distil/src/ledger.rs
// Purpose: the decentralized ledger (plan section 5, row DST-4). Every signer has its own hash chain; a peer keeps the
//          chains it has received and merges new records in any order. There is no server, no global chain and no coin.
//          `Ledger` is the rule set in memory, `Store` keeps it as one file per record.
// Inputs / trust boundaries: record bytes from other peers and from disk (UNTRUSTED: both are verified again on load).
// Outputs: which records count, proof of a signer rewriting history, whether a result is confirmed.
// Security controls: CWE-345 / NIST AU-10 (only the unbroken start of a chain counts; two records at one place prove a
//          fork and the signer stops counting), CWE-400 (record and byte caps), CWE-362 (a file lock around append,
//          so two local programs cannot fork their own chain; the lock is tried for half a second at most), CWE-59 /
//          CWE-73 (file names are computed CIDs, links are refused), CWE-732 (owner-only folder).
// Dependencies: ring, nexus-pq-sign (keys, private folder), std file locks.
// =============================================================================

//! Per-signer chains, merge and confirmation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;

use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::key_file;
use nexus_pq_sign::mldsa::PqSigningKey;

use crate::record::{open, seal, Body, Entry, Link, Plan, MAX_RECORD};

/// Most records one ledger holds.
pub const MAX_ENTRIES: usize = 100_000;
/// Most records one signer may place, so one key cannot fill the ledger.
pub const MAX_PER_KEY: usize = 20_000;
/// Longest `Store::open` waits for the folder lock before it reports `ledger_in_use`.
const LOCK_WAIT: Duration = Duration::from_millis(500);
/// Pause between two tries of the lock.
const LOCK_STEP: Duration = Duration::from_millis(10);

/// Two different records one signer placed at the same position, or a record that points at a predecessor that does
/// not match. Both CIDs together prove it to anyone who fetches the two records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fork {
    pub seq: u64,
    pub first: String,
    pub second: String,
}

/// What adding a record did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Added {
    New,
    /// Already here.
    Known,
    /// The signer contradicted itself. The record is kept as evidence and nothing of this signer counts any more.
    Forked(Fork),
}

/// State of one signer's chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainStatus {
    pub key: String,
    /// Records from the start without a gap; only these count.
    pub counted: u64,
    /// Records waiting for a missing one before them.
    pub waiting: u64,
    pub head: Option<String>,
    pub fork: Option<Fork>,
}

/// Whether other peers reproduced a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Confirmation {
    pub agree: usize,
    pub disagree: usize,
    /// `unchecked`, `confirmed` or `disputed`.
    pub state: &'static str,
}

#[derive(Default)]
struct Chain {
    links: BTreeMap<u64, String>,
    fork: Option<Fork>,
    counted: u64,
}

/// All chains a peer knows.
#[derive(Default)]
pub struct Ledger {
    entries: BTreeMap<String, Entry>,
    chains: BTreeMap<String, Chain>,
}

impl Ledger {
    /// Adds a verified record. Order does not matter: any peer that has seen the same records has the same state.
    ///
    /// # Errors
    /// `ledger_full`, `signer_full`.
    pub fn add(&mut self, e: Entry) -> Result<Added, String> {
        if self.entries.contains_key(&e.cid) {
            return Ok(Added::Known);
        }
        // SECURITY: bounded memory, and one key cannot crowd out the others (CWE-400).
        if self.entries.len() >= MAX_ENTRIES {
            return Err("ledger_full".into());
        }
        let c = self.chains.entry(e.key.clone()).or_default();
        if c.links.len() >= MAX_PER_KEY {
            return Err("signer_full".into());
        }
        let (seq, cid) = (e.chain.seq, e.cid.clone());
        if c.fork.is_some() {
            // One proof is enough; more records of a forked signer only cost space.
            return Ok(Added::Known);
        }
        let conflict = c.links.get(&seq).cloned();
        if conflict.is_none() {
            c.links.insert(seq, cid.clone());
        }
        self.entries.insert(cid.clone(), e);
        let c = self.chains.get_mut(&self.entries[&cid].key).ok_or("lost")?;
        if let Some(other) = conflict {
            // SECURITY: ordered, so every peer writes down the same proof whatever arrived first (AU-10).
            let (first, second) = if other < cid {
                (other, cid)
            } else {
                (cid, other)
            };
            let fork = Fork { seq, first, second };
            c.fork = Some(fork.clone());
            c.counted = 0;
            return Ok(Added::Forked(fork));
        }
        // Extend the unbroken start as far as the known records allow.
        while let Some(id) = c.links.get(&c.counted) {
            let link = &self.entries[id].chain;
            if c.counted > 0 {
                let before = &c.links[&(c.counted - 1)];
                let prev = &self.entries[before].chain;
                // SECURITY: a wrong predecessor or a clock running backwards means the signer rewrote its past.
                if link.prev.as_ref() != Some(before) || link.created_at < prev.created_at {
                    let fork = Fork {
                        seq: c.counted,
                        first: before.clone(),
                        second: id.clone(),
                    };
                    c.fork = Some(fork.clone());
                    c.counted = 0;
                    return Ok(Added::Forked(fork));
                }
            }
            c.counted += 1;
        }
        Ok(Added::New)
    }

    /// A record that counts: it sits in the unbroken start of a chain without a fork.
    pub fn get(&self, cid: &str) -> Option<&Entry> {
        let e = self.entries.get(cid)?;
        let c = self.chains.get(&e.key)?;
        (c.fork.is_none() && e.chain.seq < c.counted).then_some(e)
    }

    /// A verified record of a signer that never contradicted itself, also when records before it are missing here. Good
    /// enough to read what one record says (a job, a claim, a result somebody sent alone), not to say that a chain is
    /// complete; use [`Ledger::get`] for that.
    pub fn held(&self, cid: &str) -> Option<&Entry> {
        let e = self.entries.get(cid)?;
        self.chains.get(&e.key)?.fork.is_none().then_some(e)
    }

    /// Every record of [`Ledger::held`], by CID.
    pub fn all_held(&self) -> impl Iterator<Item = &Entry> {
        self.entries.keys().filter_map(|c| self.held(c))
    }

    /// Every record that counts, by CID.
    pub fn counted(&self) -> impl Iterator<Item = &Entry> {
        self.entries.keys().filter_map(|c| self.get(c))
    }

    /// Every record held, counted or not.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True without any record.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Status of every signer, by key.
    pub fn chains(&self) -> Vec<ChainStatus> {
        self.chains
            .iter()
            .map(|(k, c)| ChainStatus {
                key: k.clone(),
                counted: c.counted,
                waiting: c.links.len() as u64 - c.counted,
                head: c.counted.checked_sub(1).map(|i| c.links[&i].clone()),
                fork: c.fork.clone(),
            })
            .collect()
    }

    /// Where `key`'s next record goes.
    ///
    /// # Errors
    /// `own_chain_forked`, `own_chain_has_gap`: signing on top would make it worse.
    pub fn next_link(&self, key: &str, now: &str) -> Result<Link, String> {
        let Some(c) = self.chains.get(key) else {
            return Ok(Link {
                seq: 0,
                prev: None,
                created_at: now.into(),
            });
        };
        if c.fork.is_some() {
            return Err("own_chain_forked".into());
        }
        if c.links.len() as u64 != c.counted {
            return Err("own_chain_has_gap".into());
        }
        let head = &c.links[&(c.counted - 1)];
        // A clock that was set back must not break the chain: time never goes below the record before.
        let last = &self.entries[head].chain.created_at;
        Ok(Link {
            seq: c.counted,
            prev: Some(head.clone()),
            created_at: now.max(last.as_str()).into(),
        })
    }

    /// How often other admitted signers reproduced result `cid`. One vote per key, never the trainer's own, and a
    /// check counts only when it used the same held-out rows.
    pub fn confirmation(&self, cid: &str, admitted: &BTreeSet<String>) -> Confirmation {
        let mut votes: BTreeMap<&str, bool> = BTreeMap::new();
        if let Some(Entry {
            key,
            body: Body::Result(r),
            ..
        }) = self.get(cid)
        {
            for e in self.counted() {
                let Body::Check(c) = &e.body else { continue };
                // SECURITY: keys are free, so only admitted ones vote (Sybil, CWE-345).
                if c.result_cid == cid
                    && e.key != *key
                    && admitted.contains(&e.key)
                    && c.heldout_sha256 == r.run.heldout_sha256
                {
                    let same = c.agrees == r.run.kept;
                    // Two checks of one key: a disagreement stands.
                    votes
                        .entry(&e.key)
                        .and_modify(|v| *v &= same)
                        .or_insert(same);
                }
            }
        }
        let agree = votes.values().filter(|v| **v).count();
        let disagree = votes.len() - agree;
        Confirmation {
            agree,
            disagree,
            state: match (agree, disagree) {
                (0, 0) => "unchecked",
                (_, 0) => "confirmed",
                _ => "disputed",
            },
        }
    }

    /// The plans that produced the artefact `cid`, newest teacher first: who taught it, who taught that teacher, ...
    pub fn lineage(&self, cid: &str) -> Vec<(&Entry, &Plan)> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut at = cid.to_string();
        // SECURITY: `seen` ends any circle hostile records could build (CWE-835).
        while seen.insert(at.clone()) {
            let plan = self.counted().find_map(|e| match &e.body {
                Body::Result(r) if r.run.adapter_cid.as_deref() == Some(&at) => {
                    let p = self.get(&r.plan_cid)?;
                    match &p.body {
                        Body::Plan(b) => Some((p, b)),
                        _ => None,
                    }
                }
                _ => None,
            });
            let Some((e, p)) = plan else { break };
            out.push((e, p));
            at = p.teacher.cid.clone();
        }
        out
    }

    /// Generation of a student taught by `teacher_cid`: 1 when the teacher was not distilled itself.
    pub fn generation(&self, teacher_cid: &str) -> u32 {
        1 + self.lineage(teacher_cid).len() as u32
    }
}

/// A ledger on disk: `<dir>/<cid>.json`, one canonical signed record per file.
pub struct Store {
    dir: PathBuf,
    pub ledger: Ledger,
    /// Files that were skipped, with the reason.
    pub skipped: Vec<(String, String)>,
    policy: Policy,
    /// Held while the store is open: one writer at a time.
    _lock: File,
}

impl Store {
    /// Opens or creates a ledger folder and verifies every record in it. Waits up to half a second for the lock.
    ///
    /// # Errors
    /// `ledger_folder`, `ledger_in_use` (another program still writes after the wait), folder permission codes,
    /// `ledger_full`.
    pub fn open(dir: &Path, policy: Policy) -> Result<Self, String> {
        let existed = dir.exists();
        fs::create_dir_all(dir).map_err(|_| "ledger_folder")?;
        key_file::lock_new_dir(dir, existed)?;
        let lock_path = dir.join(".lock");
        // SECURITY: never follow a planted link to another file (CWE-59).
        if fs::symlink_metadata(&lock_path).is_ok_and(|m| !m.is_file()) {
            return Err("ledger_folder".into());
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|_| "ledger_folder")?;
        // SECURITY: two programs appending at once would sign two records for one place, a fork (CWE-362). The lock
        // stays exclusive; only the wait is new. When another thread of this program starts a helper program, the new
        // process holds a copy of every open file until it has started, this lock included, so a lock that was
        // released a moment ago can still look taken. A bounded wait rides that out and still refuses a second writer.
        let give_up = Instant::now() + LOCK_WAIT;
        while lock.try_lock().is_err() {
            if Instant::now() >= give_up {
                return Err("ledger_in_use".into());
            }
            std::thread::sleep(LOCK_STEP);
        }
        let mut s = Store {
            dir: dir.into(),
            ledger: Ledger::default(),
            skipped: Vec::new(),
            policy,
            _lock: lock,
        };
        let mut names: Vec<String> = fs::read_dir(dir)
            .map_err(|_| "ledger_folder")?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.ends_with(".json"))
            .take(MAX_ENTRIES + 1)
            .collect();
        if names.len() > MAX_ENTRIES {
            return Err("ledger_full".into());
        }
        names.sort();
        for n in names {
            // SECURITY: a file is only as good as its signature, and its name must be its content id (CWE-345).
            let r = read_record(&dir.join(&n))
                .and_then(|b| open(&b, policy))
                .and_then(|e| {
                    if n != format!("{}.json", e.cid) {
                        return Err("name_is_not_cid".into());
                    }
                    s.ledger.add(e)
                });
            if let Err(code) = r {
                s.skipped.push((n, code));
            }
        }
        Ok(s)
    }

    /// Verifies and keeps a record from another peer (or a backup).
    ///
    /// # Errors
    /// Codes of [`open`] and [`Ledger::add`], `write_failed`.
    pub fn import(&mut self, bytes: &[u8]) -> Result<(String, Added), String> {
        let e = open(bytes, self.policy)?;
        let cid = e.cid.clone();
        let known = self.ledger.entries.contains_key(&cid);
        let added = self.ledger.add(e)?;
        if !known && self.ledger.entries.contains_key(&cid) {
            self.write(&cid, bytes)?;
        }
        Ok((cid, added))
    }

    /// Signs `body` as the next record of the local key and keeps it; returns its CID.
    ///
    /// # Errors
    /// `own_chain_forked`, `own_chain_has_gap`, `unreadable_records` (a skipped file could be the real head), codes
    /// of [`seal`], `write_failed`.
    pub fn append(
        &mut self,
        body: &Body,
        now: &str,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<String, String> {
        // SECURITY: signing without having read everything could reuse a place in the chain.
        if !self.skipped.is_empty() {
            return Err("unreadable_records".into());
        }
        let key = hex::encode(ed.public_key().as_ref());
        let bytes = seal(body, self.ledger.next_link(&key, now)?, ed, pq)?;
        self.import(&bytes).map(|(cid, _)| cid)
    }

    /// Canonical bytes of a held record.
    ///
    /// # Errors
    /// `not_found`, `unreadable`.
    pub fn bytes(&self, cid: &str) -> Result<Vec<u8>, String> {
        // SECURITY: the name comes from the verified index, not from the caller's text (CWE-22).
        let e = self.ledger.entries.get(cid).ok_or("not_found")?;
        read_record(&self.dir.join(format!("{}.json", e.cid)))
    }

    fn write(&self, cid: &str, bytes: &[u8]) -> Result<(), String> {
        let (tmp, path) = (
            self.dir.join(format!("{cid}.tmp")),
            self.dir.join(format!("{cid}.json")),
        );
        let _ = fs::remove_file(&tmp);
        let put = || -> std::io::Result<()> {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            // The rename makes a record appear whole or not at all, also after a power cut.
            crate::files::replace(&tmp, &path)
        };
        put().map_err(|_| "write_failed".into())
    }
}

/// Reads a record file; links, folders and large files are refused.
///
/// # Errors
/// `unreadable`, `not_a_file`, `too_big`.
pub fn read_record(path: &Path) -> Result<Vec<u8>, String> {
    let m = fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    if !m.is_file() {
        return Err("not_a_file".into());
    }
    let mut out = Vec::new();
    // SECURITY: the cap holds even when the file grows between the check and the read (CWE-367, CWE-400).
    File::open(path)
        .and_then(|f| f.take(MAX_RECORD as u64 + 1).read_to_end(&mut out))
        .map_err(|_| "unreadable")?;
    if out.len() > MAX_RECORD {
        return Err("too_big".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::{link, proven, run};
    use crate::record::{Check, Outcome};
    use crate::select::tests::{cid, key};

    const NOW: &str = "2026-12-22T09:00:00Z";

    fn signed(body: &Body, l: Link, k: u8) -> Entry {
        open(&seal(body, l, &key(k), None).unwrap(), Policy::default()).unwrap()
    }

    fn hex_key(k: u8) -> String {
        hex::encode(key(k).public_key().as_ref())
    }

    fn plan() -> Body {
        Body::Plan(proven().1)
    }

    /// `n` linked plans of signer `k`.
    fn chain(k: u8, n: u64) -> Vec<Entry> {
        let mut out: Vec<Entry> = Vec::new();
        for i in 0..n {
            let prev = out.last().map(|e| e.cid.clone());
            out.push(signed(&plan(), link(i, prev), k));
        }
        out
    }

    #[test]
    fn records_merge_in_any_order() {
        let mut all = chain(1, 4);
        all.extend(chain(2, 3));
        let state = |list: &[Entry]| {
            let mut l = Ledger::default();
            for e in list {
                assert_eq!(l.add(e.clone()), Ok(Added::New));
                assert_eq!(l.add(e.clone()), Ok(Added::Known));
            }
            l.chains()
        };
        let want = state(&all);
        assert_eq!(want.iter().map(|c| c.counted).sum::<u64>(), 7);
        all.reverse();
        assert_eq!(state(&all), want);
        all.swap(1, 5);
        assert_eq!(state(&all), want);
    }

    #[test]
    fn a_gap_waits_and_does_not_count() {
        let c = chain(1, 3);
        let mut l = Ledger::default();
        l.add(c[0].clone()).unwrap();
        l.add(c[2].clone()).unwrap();
        assert!(l.get(&c[0].cid).is_some() && l.get(&c[2].cid).is_none());
        assert_eq!((l.chains()[0].counted, l.chains()[0].waiting), (1, 1));
        assert_eq!(
            l.next_link(&hex_key(1), NOW).unwrap_err(),
            "own_chain_has_gap"
        );
        l.add(c[1].clone()).unwrap();
        assert!(l.get(&c[2].cid).is_some());
    }

    #[test]
    fn rewriting_history_is_proven_the_same_way_everywhere() {
        let c = chain(1, 2);
        let mut other = link(1, Some(c[0].cid.clone()));
        other.created_at = "2026-12-22T10:00:00Z".into();
        let second = signed(&plan(), other, 1);
        let mut forks = Vec::new();
        for order in [[&c[1], &second], [&second, &c[1]]] {
            let mut l = Ledger::default();
            l.add(c[0].clone()).unwrap();
            l.add(order[0].clone()).unwrap();
            let Added::Forked(f) = l.add(order[1].clone()).unwrap() else {
                panic!("fork not seen")
            };
            // Nothing of this signer counts now, but both records are still there as proof.
            assert!(l.get(&c[0].cid).is_none() && l.counted().count() == 0);
            assert_eq!(l.len(), 3);
            assert_eq!(
                l.next_link(&hex_key(1), NOW).unwrap_err(),
                "own_chain_forked"
            );
            forks.push(f);
        }
        assert_eq!(forks[0], forks[1]);
    }

    #[test]
    fn a_wrong_predecessor_or_backdated_record_breaks_the_chain() {
        let c = chain(1, 1);
        let mut early = link(1, Some(c[0].cid.clone()));
        early.created_at = "2026-12-21T00:00:00Z".into();
        for l in [link(1, Some(cid("something else"))), early] {
            let e = signed(&plan(), l, 1);
            for order in [[&c[0], &e], [&e, &c[0]]] {
                let mut l = Ledger::default();
                l.add(order[0].clone()).unwrap();
                assert!(matches!(l.add(order[1].clone()), Ok(Added::Forked(_))));
            }
        }
    }

    fn result(plan_cid: &str, adapter: &str) -> Body {
        let mut r = run();
        r.adapter_cid = Some(cid(adapter));
        Body::Result(Outcome {
            plan_cid: plan_cid.into(),
            run: r,
        })
    }

    fn check(result_cid: &str, agrees: bool) -> Body {
        let r = run();
        Body::Check(Check {
            result_cid: result_cid.into(),
            heldout_sha256: r.heldout_sha256,
            loss_before_micro: r.loss_before_micro,
            loss_after_micro: if agrees {
                r.loss_after_micro
            } else {
                r.loss_before_micro
            },
            answers: None,
            agrees,
            hardware: "x".into(),
        })
    }

    #[test]
    fn only_other_admitted_keys_confirm_a_result() {
        let mut l = Ledger::default();
        let p = signed(&plan(), link(0, None), 1);
        let r = signed(&result(&p.cid, "a"), link(1, Some(p.cid.clone())), 1);
        let own = signed(&check(&r.cid, true), link(2, Some(r.cid.clone())), 1);
        let stranger = signed(&check(&r.cid, true), link(0, None), 2);
        for e in [&p, &r, &own, &stranger] {
            l.add(e.clone()).unwrap();
        }
        let admitted: BTreeSet<String> = [1, 3, 4].map(hex_key).into();
        assert_eq!(l.confirmation(&r.cid, &admitted).state, "unchecked");
        l.add(signed(&check(&r.cid, true), link(0, None), 3))
            .unwrap();
        assert_eq!(l.confirmation(&r.cid, &admitted).state, "confirmed");
        l.add(signed(&check(&r.cid, false), link(0, None), 4))
            .unwrap();
        let c = l.confirmation(&r.cid, &admitted);
        assert_eq!((c.agree, c.disagree, c.state), (1, 1, "disputed"));
    }

    #[test]
    fn lineage_counts_generations_and_ends_on_circles() {
        let mut l = Ledger::default();
        let mut prev = None;
        let mut seq = 0;
        let mut push = |l: &mut Ledger, b: &Body| {
            let e = signed(b, link(seq, prev.clone()), 1);
            seq += 1;
            prev = Some(e.cid.clone());
            l.add(e.clone()).unwrap();
            e.cid
        };
        let mut p = proven().1;
        assert_eq!(l.generation(&p.teacher.cid), 1);
        // good -> a1 -> a2
        let c = push(&mut l, &Body::Plan(p.clone()));
        push(&mut l, &result(&c, "a1"));
        p.teacher.cid = cid("a1");
        let c = push(&mut l, &Body::Plan(p.clone()));
        push(&mut l, &result(&c, "a2"));
        assert_eq!(l.generation(&cid("a2")), 3);
        // A record claiming that "good" itself came from a2 closes the circle; the walk still ends.
        p.teacher.cid = cid("a2");
        let c = push(&mut l, &Body::Plan(p));
        push(&mut l, &result(&c, "good"));
        assert_eq!(l.lineage(&cid("a2")).len(), 3);
    }

    fn folder(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-distil-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_lock_held_for_an_instant_does_not_fail_the_open() {
        let d = folder("instant");
        drop(Store::open(&d, Policy::default()).unwrap());
        // What a helper program started by another thread does: it holds a copy of the lock for a moment.
        let held = OpenOptions::new()
            .write(true)
            .open(d.join(".lock"))
            .unwrap();
        held.try_lock().unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        assert!(Store::open(&d, Policy::default()).is_ok());
        t.join().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_store_survives_a_restart_and_a_clock_set_back() {
        let d = folder("restart");
        let mut s = Store::open(&d, Policy::default()).unwrap();
        let a = s.append(&plan(), NOW, &key(1), None).unwrap();
        // Only one program may write at a time.
        assert_eq!(
            Store::open(&d, Policy::default()).err().unwrap(),
            "ledger_in_use"
        );
        drop(s);
        let mut s = Store::open(&d, Policy::default()).unwrap();
        let b = s
            .append(&plan(), "2020-01-01T00:00:00Z", &key(1), None)
            .unwrap();
        let e = s.ledger.get(&b).unwrap();
        assert_eq!((e.chain.seq, e.chain.prev.as_ref()), (1, Some(&a)));
        assert_eq!(e.chain.created_at, NOW);
        // Another peer gets the same state from the exported bytes.
        let (d2, bytes) = (folder("peer"), [s.bytes(&b).unwrap(), s.bytes(&a).unwrap()]);
        let mut peer = Store::open(&d2, Policy::default()).unwrap();
        for x in &bytes {
            assert_eq!(peer.import(x).unwrap().1, Added::New);
        }
        assert_eq!(peer.ledger.chains(), s.ledger.chains());
        drop((s, peer));
        fs::remove_dir_all(d).unwrap();
        fs::remove_dir_all(d2).unwrap();
    }

    #[test]
    fn edited_or_renamed_files_are_skipped_and_stop_signing() {
        let d = folder("edited");
        let mut s = Store::open(&d, Policy::default()).unwrap();
        let a = s.append(&plan(), NOW, &key(1), None).unwrap();
        let path = d.join(format!("{a}.json"));
        drop(s);
        let good = fs::read(&path).unwrap();
        let text = String::from_utf8(good.clone()).unwrap();
        fs::write(&path, text.replace("\"good\"", "\"evil\"")).unwrap();
        fs::write(d.join("other.json"), &good).unwrap();
        let mut s = Store::open(&d, Policy::default()).unwrap();
        assert!(s.ledger.is_empty());
        assert_eq!(s.skipped.len(), 2);
        assert_eq!(
            s.append(&plan(), NOW, &key(1), None).unwrap_err(),
            "unreadable_records"
        );
        assert_eq!(s.bytes("../../etc/passwd").unwrap_err(), "not_found");
        drop(s);
        fs::remove_dir_all(d).unwrap();
    }
}
