//! File: crates/nexus-runtime/src/distil_swarm.rs
//!
//! Security summary: CWE-200, CWE-345, CWE-400, CWE-636, CWE-770, NIST AC-3, AU-10, SI-7 (details below).
//!
//! Purpose: signed training records between peers inside `nexus-runtime serve` (plan row DST-9). Once a minute this node
//! asks each community peer for the training records it lacks, puts them into the ledger folder of the person's lessons,
//! and offers the ledger's own new records in turn. So the machines of one person (or of people who believe each other)
//! keep the same ledger without a gateway or any other server.
//!
//! Inputs and trust boundaries: records from peers (UNTRUSTED until verified), the lessons' configuration
//! `distil-auto.json` (ledger folder, key folder, believed signers; local person). Outputs: files in the ledger folder,
//! the store folder `swarm/distil-records/` next to the swarm settings, and a few numbers for the status route.
//!
//! Security controls:
//! - Deny by default (NIST AC-3): nothing runs unless the swarm, `share_community` and `share_distil` are all on and
//!   lessons are set up; the swarm layer checks consent, kill switch and peer scope again on every request.
//! - CWE-636: a configuration that is gone or broken ends the sharing.
//! - CWE-345 / NIST SI-7, AU-10: a record is verified before it is stored and again by the ledger; whole chains travel, so
//!   a signer with two histories is seen by every peer. A peer that sends a wrong record gets a strike.
//! - CWE-770: only records of the own key and of believed signers are kept, up to the caps of a ledger.
//! - CWE-400: the round of `bench_swarm` with its limits on pages, peers and time.
//! - CWE-200: what a record says (model names, scores, LoRA jobs) is readable for every peer; that is why the switch is
//!   its own and off. Training rows, paths and host names are not part of any record.
//!
//! Dependencies: nexus-distil (check, exchange), nexus-bench (store), `bench_swarm` (the round), `distil_auto`, tokio.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use nexus_bench::swarm::RecordStore;
use nexus_distil::keys;
use nexus_distil::swarm::{self, Moved, Place};
use nexus_pq_sign::hybrid::Policy;
use ring::signature::KeyPair;
use serde::Serialize;

use crate::bench_swarm::{sync_once, Round};

/// Time between two rounds.
const ROUND_EVERY: Duration = Duration::from_secs(60);

/// What is shared: the ledger folder, and the signers whose records are kept and passed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sharing {
    pub ledger: PathBuf,
    pub known: BTreeSet<String>,
}

impl Sharing {
    /// From the lessons' configuration file; `None` when lessons are not set up or the file is not usable.
    ///
    /// The level does not matter: a machine whose lessons are off can still keep and pass on the records of the others.
    pub fn from_config(path: &Path) -> Option<Self> {
        let c = crate::distil_auto::load_config(path).ok()?;
        let mut known = c.believe;
        // Reading must not make a key: a machine that never signed has no records of its own.
        if c.keys.join(keys::KEY_FILE).exists() {
            let (ed, _) = keys::load(&c.keys, false).ok()?;
            known.insert(hex::encode(ed.public_key().as_ref()));
        }
        Some(Self {
            ledger: c.ledger,
            known,
        })
    }
}

/// [`Sharing::from_config`] for the configuration this server uses for its lessons. Blocking.
pub fn sharing() -> Option<Sharing> {
    Sharing::from_config(&crate::lessons::config_path()?)
}

/// Seconds since 1970, in the form the record crates use.
fn now() -> i64 {
    i64::try_from(nexus_swarm::discovery::unix_now()).unwrap_or(i64::MAX)
}

/// Opens the record store under the swarm state folder for the signers `known`.
///
/// # Errors
/// The codes of `RecordStore::open`.
pub fn open_store(swarm_dir: &Path, known: &BTreeSet<String>) -> Result<Arc<RecordStore>, String> {
    let dir = swarm_dir.join("distil-records");
    swarm::open_store(&dir, Policy::from_env(), known, now()).map(Arc::new)
}

/// What the last round did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Last {
    /// Unix time.
    pub at: i64,
    pub round: Round,
    pub moved: Moved,
    /// `ledger_in_use` while a lesson runs (the records follow after it), or another fixed code.
    pub waiting: Option<String>,
}

/// Where the exchange with peers and with the ledger folder stands. Keep it between rounds.
#[derive(Debug, Default)]
pub struct Progress {
    epoch: u64,
    cursors: HashMap<[u8; 32], nexus_bench::swarm::Cursor>,
    place: Place,
}

impl Progress {
    /// One round: pull from every community peer that can be reached, then exchange with the ledger folder.
    pub async fn round(
        &mut self,
        net: &nexus_swarm::manager::FetchHandle,
        store: &Arc<RecordStore>,
        sharing: &Sharing,
    ) -> Last {
        // The store was opened again, perhaps because another signer is believed now: records that were passed over
        // before may be wanted, so every peer is asked for its whole list once more.
        if self.epoch != store.epoch() {
            self.epoch = store.epoch();
            self.cursors.clear();
        }
        let round = sync_once(net, Arc::clone(store), &mut self.cursors).await;
        let (st, sh) = (Arc::clone(store), sharing.clone());
        let mut place = std::mem::take(&mut self.place);
        // Files and signature checks: not on an async thread.
        let done = tokio::task::spawn_blocking(move || {
            let policy = Policy::from_env();
            let r = swarm::exchange(&sh.ledger, &st, &sh.known, policy, now(), &mut place);
            (place, r)
        })
        .await;
        let (moved, waiting) = match done {
            Ok((place, r)) => {
                self.place = place;
                match r {
                    Ok(m) => (m, None),
                    Err(e) => (Moved::default(), Some(e)),
                }
            }
            Err(_) => (Moved::default(), Some("internal".into())),
        };
        Last {
            at: now(),
            round,
            moved,
            waiting,
        }
    }
}

fn last() -> &'static Mutex<Option<Last>> {
    static LAST: OnceLock<Mutex<Option<Last>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

/// The state for `GET /v1/nexus/training/lessons`: `null` while nothing is shared, else numbers only (CWE-200).
pub fn status() -> serde_json::Value {
    let Some((_, store, sharing)) = crate::swarm_node::distil() else {
        return serde_json::Value::Null;
    };
    let last = last()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    serde_json::json!({"records": store.size().0, "signers": sharing.known.len(), "last": last})
}

/// Runs a round every minute for the life of the server while the switches are on.
pub async fn sync_loop() {
    let mut progress = Progress::default();
    loop {
        let done = match crate::swarm_node::distil() {
            Some((net, store, sharing)) => Some(progress.round(&net, &store, &sharing).await),
            None => None,
        };
        *last().lock().unwrap_or_else(PoisonError::into_inner) = done;
        tokio::time::sleep(ROUND_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing_comes_from_the_lessons_file_and_makes_nothing() {
        let d = std::env::temp_dir().join(format!("dst9-sharing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("distil-auto.json");
        assert_eq!(Sharing::from_config(&file), None, "not set up");
        let other = "ab".repeat(32);
        let write = |level: &str| {
            let at = |n: &str| d.join(n).display().to_string();
            let v = serde_json::json!({
                "level": level, "results": [], "ledger": at("l"), "keys": at("k"), "adapters": at("a"),
                "adapter_key": at("ak"), "models": [], "data": {}, "believe": [other],
            });
            std::fs::write(&file, v.to_string()).unwrap();
        };
        // Lessons are off, records can still be shared.
        write("off");
        let s = Sharing::from_config(&file).unwrap();
        assert_eq!(s.known, BTreeSet::from([other.clone()]));
        assert!(!d.join("k").exists() && !d.join("l").exists());
        // With a key of its own, the machine's own records count too.
        let (ed, _) = keys::load(&d.join("k"), false).unwrap();
        let s = Sharing::from_config(&file).unwrap();
        assert_eq!(s.known.len(), 2);
        assert!(s.known.contains(&hex::encode(ed.public_key().as_ref())));
        // SECURITY: a broken file ends the sharing (CWE-636).
        write("perhaps");
        assert_eq!(Sharing::from_config(&file), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
