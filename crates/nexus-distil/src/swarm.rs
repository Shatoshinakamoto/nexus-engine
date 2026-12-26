// =============================================================================
// File: crates/nexus-distil/src/swarm.rs
// Purpose: passes the signed training records of a ledger from peer to peer without a gateway or any other server (plan
//          row DST-9, section 5). It uses the record store and the request protocol of the benchmark records
//          (nexus-bench swarm.rs) with its own request types, and moves records between that store and the ledger
//          folder. So a lesson that one of your machines finished is known to the others, and a chain that one machine
//          lost can be read again from its peers.
//          The module does no networking; the swarm session layer (nexus-swarm) or a test moves the bytes.
// Inputs / trust boundaries: records from peers (UNTRUSTED until `record::open` passed), the ledger folder and the list
//          of known signer keys (local).
// Outputs: records in the store that peers read from, and records in the local ledger.
// Security controls:
//   - CWE-347 / CWE-345 / NIST SI-7: a record is verified before it is stored and again when the ledger takes it.
//   - CWE-770 / NIST AC-3: only records of the own key and of the keys the person believes are kept or passed on.
//     Throw-away keys are free, and nothing in a stranger's record would count here.
//   - NIST AU-10: whole chains travel, so a rewritten history is seen by every peer (`ledger::Fork`).
//   - CWE-613: a record from the future is refused. Records do not lapse: a chain counts only from its first record on.
//   - CWE-362: the ledger folder is opened with its own lock; a lesson that holds it wins, the exchange comes later.
// Dependencies: nexus-bench (store, protocol, time), nexus-pq-sign (signature policy), crate ledger and record.
// =============================================================================

//! Training records between peers.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::SystemTime;

use nexus_bench::decentral::{unix_secs, SKEW_SECS};
use nexus_bench::swarm::{Family, Kind, Meta, RecordStore, StoreLimits};
use nexus_pq_sign::hybrid::Policy;
use nexus_share::cid::Cid;
use serde::Serialize;

use crate::ledger::{Added, Store, MAX_ENTRIES, MAX_PER_KEY};
use crate::record;

/// Request type: ids of training records held.
pub const TYPE_LIST: u8 = 52;
/// Request type: training records by id.
pub const TYPE_GET: u8 = 53;
/// Records moved per look into the store.
const PAGE: usize = 1000;

/// Training records as a family of the shared store and protocol.
pub const FAMILY: Family = Family {
    list: TYPE_LIST,
    get: TYPE_GET,
    check,
};

/// Verifies one training record of any kind. `now` is in seconds since 1970.
///
/// # Errors
/// `bad_time`, `from_the_future` and the codes of [`record::open`].
pub fn check(bytes: &[u8], policy: Policy, now: i64) -> Result<Meta, String> {
    let e = record::open(bytes, policy)?;
    let made = unix_secs(&e.chain.created_at).ok_or("bad_time")?;
    // SECURITY: a date far ahead would block the signer's own next record, which may not be older (CWE-613).
    if made > now.saturating_add(SKEW_SECS) {
        return Err("from_the_future".into());
    }
    Ok(Meta {
        kind: Kind::Other(e.body.format()),
        key: e.key,
        until: i64::MAX,
        len: bytes.len(),
    })
}

/// Caps of the store: those of a ledger, and known signers only.
pub fn limits() -> StoreLimits {
    StoreLimits {
        max_records: MAX_ENTRIES,
        max_bytes: 512 << 20,
        key_records: MAX_PER_KEY,
        key_bytes: 128 << 20,
        strangers: false,
    }
}

/// Opens the store in `dir` for the signers `known`.
///
/// # Errors
/// The codes of `RecordStore::open`.
pub fn open_store(
    dir: &Path,
    policy: Policy,
    known: &BTreeSet<String>,
    now: i64,
) -> Result<RecordStore, String> {
    let known = known.iter().cloned().collect();
    RecordStore::open_family(dir, FAMILY, policy, limits(), known, now)
}

/// Where the last [`exchange`] ended, so that an idle minute costs one look at a folder and no signature check.
#[derive(Debug, Default)]
pub struct Place {
    /// Change time of the ledger folder; a new record is a new file in it.
    folder: Option<SystemTime>,
    epoch: u64,
    after: u64,
}

/// What one [`exchange`] moved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Moved {
    /// Records of the ledger that peers can now read.
    pub offered: usize,
    /// Records of peers that the ledger took.
    pub taken: usize,
    /// Records of peers that the ledger refused, for example because a signer has too many.
    pub refused: usize,
}

/// Puts new records of the ledger folder into the store and new records of the store into the ledger. Does nothing
/// when neither changed since `place`.
///
/// * `known` - the signers the store was opened with; the ledger may hold records of others, which stay here.
/// * `now` - seconds since 1970.
///
/// # Errors
/// `ledger_in_use` (a lesson runs: call again later) and the other codes of [`Store::open`].
pub fn exchange(
    ledger: &Path,
    store: &RecordStore,
    known: &BTreeSet<String>,
    policy: Policy,
    now: i64,
    place: &mut Place,
) -> Result<Moved, String> {
    let changed = || std::fs::metadata(ledger).and_then(|m| m.modified()).ok();
    let folder = changed();
    // Arrival numbers start again when the store is opened again, perhaps with other signers: then both are read whole.
    let same = place.epoch == store.epoch();
    let from = if same { place.after } else { 0 };
    let mut done = Moved::default();
    // A ledger folder that does not exist yet is not made for nothing.
    let still = folder.is_none() || (same && folder == place.folder);
    if still && store.page(from, 1, None).is_empty() {
        return Ok(done);
    }
    let mut own = Store::open(ledger, policy)?;
    // SECURITY: every record is verified again by the ledger (CWE-345); a refused one stays out of it.
    let mut after = from;
    loop {
        let page = store.page(after, PAGE, None);
        let Some(last) = page.last() else { break };
        after = last.0;
        for (_, cid, _) in &page {
            if own.ledger.held(cid).is_some() {
                continue;
            }
            let bytes = Cid::parse(cid).ok().and_then(|c| store.get(&c));
            match bytes.map(|b| own.import(&b)) {
                Some(Ok((_, Added::New | Added::Forked(_)))) => done.taken += 1,
                Some(Ok((_, Added::Known))) => {}
                // A file that vanished from the store is asked for again by the next round with a peer.
                Some(Err(_)) | None => done.refused += 1,
            }
        }
    }
    for e in own.ledger.all_held().filter(|e| known.contains(&e.key)) {
        let cid = Cid::parse(&e.cid).map_err(|_| "bad_cid")?;
        if !store.has(&cid) {
            // A store at its cap leaves the record to a later round; the ledger is not affected.
            done.offered += usize::from(store.add(&own.bytes(&e.cid)?, now).is_ok());
        }
    }
    drop(own);
    // What was just offered came from the ledger, so the next call need not look at it again.
    while let Some(last) = store.page(after, PAGE, None).last() {
        after = last.0;
    }
    *place = Place {
        // The time before the folder was read: a record signed meanwhile is seen by the next call. Records taken here
        // change the folder too, so the next call reads it once more.
        folder,
        epoch: store.epoch(),
        after,
    };
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::read_record;
    use crate::record::tests::{link, proven};
    use crate::record::{seal, Body};
    use crate::select::tests::key;
    use nexus_bench::swarm::{pull, Cursor, PullError, RecordPeer, BENCH};
    use ring::signature::KeyPair;
    use std::path::PathBuf;

    const DAY: &str = "2026-12-22T09:00:00Z";
    /// 2026-12-22T09:01:00Z.
    const NOW: i64 = 1_797_930_060;

    struct Dir(PathBuf);
    impl Dir {
        fn new(tag: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("dst9-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            Dir(d)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn name(k: u8) -> String {
        hex::encode(key(k).public_key().as_ref())
    }

    /// One machine: its ledger folder, the store peers read from, and whom it knows.
    struct Machine {
        dir: Dir,
        store: RecordStore,
        known: BTreeSet<String>,
        place: Place,
        cursor: Cursor,
        k: u8,
    }

    impl Machine {
        fn new(k: u8, believes: &[u8]) -> Machine {
            let dir = Dir::new(&k.to_string());
            let known: BTreeSet<String> = believes.iter().chain([&k]).map(|k| name(*k)).collect();
            let store = open_store(&dir.0.join("store"), Policy::default(), &known, NOW).unwrap();
            Machine {
                store,
                known,
                place: Place::default(),
                cursor: Cursor::default(),
                k,
                dir,
            }
        }
        fn ledger(&self) -> PathBuf {
            self.dir.0.join("ledger")
        }
        /// Signs `n` records into the own ledger.
        fn sign(&self, n: usize) {
            let mut s = Store::open(&self.ledger(), Policy::default()).unwrap();
            for _ in 0..n {
                s.append(&Body::Plan(proven().1), DAY, &key(self.k), None)
                    .unwrap();
            }
        }
        fn exchange(&mut self) -> Result<(usize, usize, usize), String> {
            let ledger = self.ledger();
            let p = Policy::default();
            exchange(&ledger, &self.store, &self.known, p, NOW, &mut self.place)
                .map(|m| (m.offered, m.taken, m.refused))
        }
        fn pull(&mut self, from: &Machine) -> Result<(usize, usize), PullError> {
            pull(&Wire(&from.store), &self.store, &mut self.cursor, NOW)
                .map(|r| (r.added, r.skipped))
        }
        fn counted(&self, k: u8) -> usize {
            let s = Store::open(&self.ledger(), Policy::default()).unwrap();
            let n = s.ledger.counted().filter(|e| e.key == name(k)).count();
            n
        }
    }

    struct Wire<'a>(&'a RecordStore);
    impl RecordPeer for Wire<'_> {
        fn request(&self, req: &[u8]) -> Result<Vec<u8>, String> {
            Ok(self.0.serve(req, true, false))
        }
    }

    #[test]
    fn a_ledger_travels_over_a_middle_machine_and_back() {
        // 1 and 3 never meet. 2 believes both, 3 believes both.
        let (mut a, mut b, mut c) = (
            Machine::new(1, &[]),
            Machine::new(2, &[1]),
            Machine::new(3, &[1, 2]),
        );
        a.sign(3);
        b.sign(1);
        assert_eq!(a.exchange(), Ok((3, 0, 0)));
        assert_eq!(b.exchange(), Ok((1, 0, 0)));
        assert_eq!(b.pull(&a).unwrap(), (3, 0));
        assert_eq!(b.exchange(), Ok((0, 3, 0)));
        // Without a ledger folder nothing is made, until there is something to keep.
        assert_eq!(c.exchange(), Ok((0, 0, 0)));
        assert!(!c.ledger().exists());
        assert_eq!(c.pull(&b).unwrap(), (4, 0));
        assert_eq!(c.exchange(), Ok((0, 4, 0)));
        assert_eq!((c.counted(1), c.counted(2)), (3, 1));

        // Nothing new: nothing moves. A new record moves alone.
        assert_eq!(a.exchange(), Ok((0, 0, 0)));
        a.sign(1);
        assert_eq!(a.exchange(), Ok((1, 0, 0)));
        assert_eq!(b.pull(&a).unwrap(), (1, 0));
        assert_eq!(b.exchange(), Ok((0, 1, 0)));

        // The first machine lost its disk and reads its own chain from a peer, so it can go on signing.
        let mut a = Machine::new(1, &[]);
        assert_eq!(
            a.pull(&b).unwrap(),
            (4, 1),
            "the record of 2 is a stranger's here"
        );
        assert_eq!(a.exchange(), Ok((0, 4, 0)));
        a.sign(1);
        assert_eq!(a.counted(1), 5);
    }

    #[test]
    fn strangers_and_altered_records_stay_out() {
        let mut a = Machine::new(11, &[]);
        let mut b = Machine::new(12, &[]);
        a.sign(2);
        a.exchange().unwrap();
        // 12 does not believe 11.
        assert_eq!(b.pull(&a).unwrap(), (0, 2));
        assert_eq!(b.exchange(), Ok((0, 0, 0)));
        assert!(!b.ledger().exists());

        // One changed byte: another id, no valid signature.
        let file = std::fs::read_dir(a.ledger())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "json"))
            .unwrap();
        let text = String::from_utf8(read_record(&file).unwrap()).unwrap();
        let other = text.replacen("\"good\"", "\"goof\"", 1);
        assert_ne!(other, text);
        let p = Policy::default();
        assert_eq!(
            check(other.as_bytes(), p, NOW).unwrap_err(),
            "bad_signature"
        );
        // From the future; a benchmark record's check does not take it either.
        assert_eq!(
            check(text.as_bytes(), p, NOW - 86_400).unwrap_err(),
            "from_the_future"
        );
        assert_eq!(
            (BENCH.check)(text.as_bytes(), p, NOW).unwrap_err(),
            "unknown_format"
        );
        assert_eq!(check(&[b'['; 100_000], p, NOW).unwrap_err(), "too_big");
    }

    #[test]
    fn a_running_lesson_comes_first_and_a_fork_is_seen_by_all() {
        let mut a = Machine::new(21, &[]);
        let mut b = Machine::new(22, &[21]);
        a.sign(1);
        a.exchange().unwrap();
        b.pull(&a).unwrap();
        b.exchange().unwrap();
        assert_eq!(b.counted(21), 1);
        // The same place in the chain signed twice, handed to 22 by somebody else.
        let mut l = link(0, None);
        l.created_at = "2026-12-22T08:00:00Z".into();
        let second = seal(&Body::Plan(proven().1), l, &key(21), None).unwrap();
        b.store.add(&second, NOW).unwrap();
        {
            let _lesson = Store::open(&b.ledger(), Policy::default()).unwrap();
            assert_eq!(b.exchange().unwrap_err(), "ledger_in_use");
        }
        assert_eq!(b.exchange(), Ok((0, 1, 0)));
        assert_eq!(
            b.counted(21),
            0,
            "a signer with two histories does not count"
        );
    }
}
