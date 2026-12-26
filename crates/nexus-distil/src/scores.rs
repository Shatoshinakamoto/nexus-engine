// =============================================================================
// File: crates/nexus-distil/src/scores.rs
// Purpose: did this provider's own hardware reach the benchmark score a LoRA job asks for (plan 6.1, rows LTS-3 and
//          LTS-4; benchmark plan section 8.9)? Loads signed host cards and benchmark results from files and applies
//          `nexus_bench::host::check_host`. The provider asks it before it claims, the requester before it sends data.
// Inputs / trust boundaries: card and result files from other machines (UNTRUSTED until their signatures verify).
// Outputs: the card that proves the score, or a fixed code.
// Security controls: CWE-347 (signatures), CWE-345 (the card must carry the key that claims the job; confirmation only by
//          admitted keys), CWE-400 (file and count caps), CWE-59 (links refused), CWE-636 (any doubt is a no).
// Dependencies: nexus-bench (cards, results, the rule itself).
// =============================================================================

//! Host cards and results as the proof of a job's minimum score.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use nexus_bench::decentral::Verified;
use nexus_bench::host::{check_host, verify_host, HostCard, HostResult, Met};
use nexus_bench::registry::Registry;
use nexus_pq_sign::hybrid::Policy;

use crate::select::read_capped;
use crate::service::LoraJob;

/// Largest card or result file.
pub(crate) const MAX_FILE: u64 = 4 << 20;
/// Most files read in one call.
const MAX_FILES: usize = 10_000;

/// Verified cards and results.
#[derive(Default)]
pub struct Scores {
    cards: Vec<Verified<HostCard>>,
    results: Vec<HostResult>,
    /// Signed bytes by CID, to hand the proof on.
    bytes: BTreeMap<String, Vec<u8>>,
}

/// The `.json` files of `path`: itself, or the files directly in the folder, by name.
///
/// # Errors
/// `unreadable`, `too_many_files`.
pub fn json_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    if !m.is_dir() {
        return Ok(vec![path.into()]);
    }
    let mut out: Vec<PathBuf> = std::fs::read_dir(path)
        .map_err(|_| "unreadable")?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        // SECURITY: a flooded folder is refused, not half read (CWE-400).
        .take(MAX_FILES + 1)
        .collect();
    if out.len() > MAX_FILES {
        return Err("too_many_files".into());
    }
    out.sort();
    Ok(out)
}

impl Scores {
    /// Reads files, or the `.json` files of folders. Files that are neither a valid card nor a valid result are passed
    /// over: the same folder also holds other records.
    ///
    /// # Errors
    /// `unreadable`, `too_many_files`.
    pub fn load(paths: &[PathBuf], policy: Policy) -> Result<Scores, String> {
        let mut s = Scores::default();
        for p in paths {
            for f in json_files(p)? {
                if let Ok(b) = read_capped(&f, MAX_FILE) {
                    s.add(b, policy);
                }
            }
        }
        Ok(s)
    }

    /// Adds signed bytes when they are a valid card or result.
    pub fn add(&mut self, b: Vec<u8>, policy: Policy) {
        let cid = if let Ok(c) = verify_host(&b, policy) {
            let cid = c.cid.clone();
            self.cards.push(c);
            cid
        } else if let Ok(r) = HostResult::verify(&b, policy) {
            let cid = r.cid.clone();
            self.results.push(r);
            cid
        } else {
            return;
        };
        self.bytes.insert(cid, b);
    }

    /// The card of `provider` that shows the score `job` asks for, and what was judged. `None` when the job asks for no
    /// score.
    ///
    /// # Errors
    /// `no_host_card`, or why the best card fails (codes of `check_host`).
    ///
    /// # Security
    /// The card must be signed by `provider`, the key that claims the job; a card of another key proves nothing about it
    /// (CWE-345). `admitted` are the keys whose confirming measurements count.
    pub fn proof(
        &self,
        job: &LoraJob,
        provider: &str,
        admitted: &BTreeSet<String>,
        now: i64,
    ) -> Result<Option<(String, Met)>, String> {
        let Some(need) = &job.needs.min_score else {
            return Ok(None);
        };
        let admitted: Vec<String> = admitted.iter().cloned().collect();
        let req = need.as_filter(&admitted);
        let reg = Registry::builtin();
        let mut why = "no_host_card";
        for card in &self.cards {
            if card.record.node_key != provider || card.record.model_cid != job.base_cid {
                continue;
            }
            match check_host(&reg, card, &self.results, &req, now) {
                Ok(met) => return Ok(Some((card.cid.clone(), met))),
                Err(e) => why = e,
            }
        }
        Err(why.into())
    }

    /// A card that `provider` signed about one of `models`, for its advert.
    pub fn card_for(&self, provider: &str, models: &[String]) -> Option<&str> {
        self.cards
            .iter()
            .find(|c| c.record.node_key == provider && models.contains(&c.record.model_cid))
            .map(|c| c.cid.as_str())
    }

    /// The signed bytes of a card and of every held result about the same model, by CID: what a requester needs to check
    /// the score itself, confirming measurements of others included.
    pub fn evidence(&self, card: &str) -> Vec<(&str, &[u8])> {
        let Some(c) = self.cards.iter().find(|c| c.cid == card) else {
            return Vec::new();
        };
        self.results
            .iter()
            .filter(|r| r.result.record.model_cid == c.record.model_cid)
            .map(|r| r.cid.as_str())
            .chain([card])
            .filter_map(|id| {
                Some((
                    self.bytes.get_key_value(id)?.0.as_str(),
                    &self.bytes[id][..],
                ))
            })
            .collect()
    }
}
