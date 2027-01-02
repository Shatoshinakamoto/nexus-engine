//! File: crates/nexus-runtime/src/share_hardware.rs
//!
//! Security summary: CWE-20, CWE-200, CWE-209, CWE-345, CWE-400, CWE-451, NIST SP 800-53 AC-3, SC-5, SI-7, SI-10
//! (details below).
//!
//! Purpose: "On hardware like yours" for a listed model or adapter (community sharing hub plan row CSH-31): what other
//! computers measured for its files, by kind of computer. The numbers are the signed benchmark records that this
//! node's peers passed on (NBS-34); the rules are the export's own (`nexus_bench::hardware`, NBS-55).
//!
//! Route (management token; refuses cross-origin calls; reads this computer only):
//! - `GET /v1/nexus/swarm/share/hardware?cid=` answers `{"ok", "cid", "running", "records", "ram_gib", "max_age_days",
//!   "min_items", "files": [{"path", "classes": [...]}]}`. A class is a row of `nexus-bench-hardware-v1` with
//!   `like_yours` added. `running` false: this node takes part in no record sharing, so nothing can be known.
//!
//! Inputs/outputs and trust boundaries: the address (from the owner's app); the signed listing and the records, which
//! come from strangers. Nothing leaves this computer and nothing is fetched.
//!
//! Security controls:
//! - A record counts only for a file whose content id the signed listing names, after its signature was checked again
//!   (CWE-345, NIST SI-7). One key has one voice, and the middle host decides (rules of the export).
//! - Fresh keys are free, so every answer carries the number of hosts, and nothing here opens or ranks anything
//!   (CWE-451): speed and memory stay claims.
//! - One scan at a time, on a blocking thread, over a store with its own caps (CWE-400, NIST SC-5).
//! - Management read route, because it shows what is listed here (CWE-200); fixed error codes (CWE-209).
//! - The memory of this computer is read from the operating system; no graphics device is opened (owner rule for GPUs).
//!
//! Dependencies: crate modules, nexus-bench, nexus-share, nexus-pq-sign (policy), axum, serde. No new package.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_bench::decentral::{utc_text, Verified};
use nexus_bench::hardware::{HardwareFile, HardwareRules, DEFAULT_MAX_AGE_DAYS, DEFAULT_MIN_ITEMS};
use nexus_bench::host::{verify_host, HostCard, HostResult};
use nexus_bench::registry::Registry;
use nexus_bench::swarm::{Kind as RecordKind, RecordStore, MAX_LIST};
use nexus_pq_sign::hybrid::Policy;
use nexus_share::cid::Cid;
use nexus_share::proof;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::share_installed::{item_cid, signed_manifest};

/// What is compared with a class text.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ThisComputer {
    /// Memory in GiB, rounded up (the operating system reports a little less than what is built in).
    pub ram_gib: u64,
    pub avx2: bool,
    pub neon: bool,
}

impl ThisComputer {
    fn read() -> Self {
        let p = crate::hardware::HardwareProfile::probe_cached();
        Self {
            ram_gib: p.total_ram_bytes.div_ceil(1 << 30),
            avx2: p.has_avx2,
            neon: p.has_neon,
        }
    }

    /// Whether the class text of a provider (`cpu-avx2-32g`) describes a computer like this one: a processor class
    /// whose instruction sets this processor has, with two thirds to one and a half times its memory.
    ///
    /// Security: providers write the text themselves, so only the known spelling can match (CWE-20); a graphics card
    /// never matches, because its memory cannot be read here without touching the card.
    pub(crate) fn is_like(self, class: &str) -> bool {
        let mut parts = class.split('-');
        if parts.next() != Some("cpu") {
            return false;
        }
        let Some(gib) = parts
            .next_back()
            .and_then(|m| m.strip_suffix('g'))
            .and_then(|n| n.parse::<u64>().ok())
        else {
            return false;
        };
        let known = parts.all(|p| match p {
            "avx2" => self.avx2,
            "neon" => self.neon,
            _ => false,
        });
        known
            && gib > 0
            && gib <= 1 << 20
            && gib * 3 >= self.ram_gib * 2
            && gib * 2 <= self.ram_gib * 3
    }
}

/// The two kinds of record that name a model.
#[derive(Deserialize)]
struct Names {
    model_cid: String,
}

/// The verified results and host cards of the store that are about one of `ids`.
///
/// Security: a record that no longer verifies (another signature policy) is left out, never shown (CWE-347).
fn about(
    store: &RecordStore,
    ids: &HashMap<String, usize>,
    policy: Policy,
) -> (Vec<HostResult>, Vec<Verified<HostCard>>) {
    let (mut results, mut cards) = (vec![], vec![]);
    for kind in [RecordKind::Result, RecordKind::Host] {
        let mut after = 0;
        loop {
            let page = store.page(after, MAX_LIST, Some(kind));
            let Some(last) = page.last().map(|r| r.0) else {
                break;
            };
            after = last;
            for (_, cid, _) in page {
                let Some(bytes) = Cid::parse(&cid).ok().and_then(|c| store.get(&c)) else {
                    continue; // dropped meanwhile
                };
                // The name is looked at first: a signature check costs far more than this.
                let wanted = serde_json::from_slice::<Names>(&bytes)
                    .is_ok_and(|n| ids.contains_key(&n.model_cid));
                if !wanted {
                    continue;
                }
                match kind {
                    RecordKind::Result => results.extend(HostResult::verify(&bytes, policy)),
                    _ => cards.extend(verify_host(&bytes, policy)),
                }
            }
        }
    }
    (results, cards)
}

/// What the records of `store` say about the files of the listed item `cid`, seen from `me` at `now` (Unix seconds).
///
/// # Errors
/// `bad_cid`, `not_listed`, codes of the signature check, of the local list and of `HardwareFile::build`.
pub(crate) fn scores(
    swarm_dir: &Path,
    store: Option<&RecordStore>,
    me: ThisComputer,
    cid: &str,
    now: i64,
) -> Result<Value, String> {
    let cid = item_cid(cid).ok_or("bad_cid")?;
    let m = signed_manifest(swarm_dir, &cid)?
        .ok_or("not_listed")?
        .v
        .manifest;
    // SECURITY: only files of the signed listing; a name in a record decides nothing (CWE-345).
    let mut paths = vec![];
    let mut ids: HashMap<String, usize> = HashMap::new();
    for (path, names) in proof::subjects(m.kind, &m.files) {
        for n in names {
            ids.entry(n).or_insert(paths.len());
        }
        paths.push(path.to_string());
    }
    let mut classes: Vec<Vec<Value>> = vec![vec![]; paths.len()];
    if let Some(store) = store.filter(|_| !ids.is_empty()) {
        let (results, cards) = about(store, &ids, Policy::from_env());
        let (file, _) = HardwareFile::build(
            &Registry::builtin(),
            &results,
            &cards,
            &HardwareRules {
                admitted: None,
                max_age_days: DEFAULT_MAX_AGE_DAYS,
                min_items: DEFAULT_MIN_ITEMS,
                cards_only: false,
            },
            &utc_text(now).ok_or("bad_time")?,
        )?;
        for model in file.models {
            let Some(at) = ids.get(&model.model) else {
                continue;
            };
            for c in model.hardware {
                let like = me.is_like(&c.class);
                let mut v = serde_json::to_value(c).map_err(|_| "bad_row")?;
                v["like_yours"] = json!(like);
                // A file has two content ids, so its records can lie in two groups. Hosts of both cannot be added up
                // (one key may be in both), so the group with more hosts speaks for a class (CWE-345).
                let row = &mut classes[*at];
                match row.iter_mut().find(|x| x["class"] == v["class"]) {
                    Some(x) if x["hosts"].as_u64() < v["hosts"].as_u64() => *x = v,
                    Some(_) => {}
                    None => row.push(v),
                }
            }
        }
    }
    let files: Vec<Value> = paths
        .iter()
        .zip(classes)
        .filter(|(_, c)| !c.is_empty())
        .map(|(p, c)| json!({"path": p, "classes": c}))
        .collect();
    Ok(json!({
        "ok": true,
        "cid": cid,
        "running": store.is_some(),
        "records": store.map_or(0, |s| s.size().0),
        "ram_gib": me.ram_gib,
        "max_age_days": DEFAULT_MAX_AGE_DAYS,
        "min_items": DEFAULT_MIN_ITEMS,
        "files": files,
    }))
}

/// Query of `GET /v1/nexus/swarm/share/hardware`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareParams {
    /// The listed item.
    pub cid: String,
}

/// `GET /v1/nexus/swarm/share/hardware?cid=` (management token): measured scores by kind of computer. Reads only.
pub async fn handle_hardware(Query(p): Query<HardwareParams>) -> Response {
    static ONE: Mutex<()> = Mutex::new(());
    let fail = |code: StatusCode, e: &str| -> Response {
        (code, Json(json!({"ok": false, "error": e}))).into_response()
    };
    let Some(swarm_dir) = crate::share_ipfs::swarm_dir() else {
        return fail(StatusCode::CONFLICT, "no settings folder");
    };
    let r = tokio::task::spawn_blocking(move || {
        // SECURITY: one scan of the store at a time (CWE-400).
        let _one = match ONE.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Err("busy".to_string()),
        };
        let store = crate::swarm_node::bench().map(|b| b.1);
        let now = i64::try_from(nexus_swarm::discovery::unix_now()).unwrap_or(i64::MAX);
        scores(
            &swarm_dir,
            store.as_deref(),
            ThisComputer::read(),
            &p.cid,
            now,
        )
    })
    .await
    .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => match e.as_str() {
            "bad_cid" => fail(StatusCode::UNPROCESSABLE_ENTITY, &e),
            "not_listed" => fail(StatusCode::NOT_FOUND, &e),
            "busy" => fail(StatusCode::TOO_MANY_REQUESTS, &e),
            // SECURITY: a fixed code; index and file details stay in the runtime (CWE-209).
            _ => fail(StatusCode::INTERNAL_SERVER_ERROR, "listing_unavailable"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};
    use crate::share_routes::index_add;
    use nexus_bench::record::{ResultRecord, RunConfig, UsageFacts, RESULT_FORMAT};
    use nexus_bench::swarm::StoreLimits;
    use nexus_share::kinds::Kind;
    use ring::signature::Ed25519KeyPair;

    /// 2026-12-21T12:00:00Z.
    const NOW: i64 = 1_797_854_400;
    const ME: ThisComputer = ThisComputer {
        ram_gib: 31,
        avx2: true,
        neon: false,
    };

    #[test]
    fn only_a_processor_class_of_about_this_size_is_like_this_computer() {
        for (class, like) in [
            ("cpu-avx2-32g", true),
            ("cpu-32g", true),
            ("cpu-avx2-24g", true),
            ("cpu-avx2-16g", false),
            ("cpu-avx2-64g", false),
            ("cpu-avx512-32g", false),
            ("cpu-neon-32g", false),
            ("gpu-32g", false),
            ("cpu", false),
            ("cpu-", false),
            ("cpu-avx2-32g\u{202e}", false),
            ("cpu-99999999999999999999g", false),
            ("cpu-18446744073709551615g", false),
            ("cpu-0g", false),
        ] {
            assert_eq!(ME.is_like(class), like, "{class}");
        }
        // A computer whose memory cannot be read is like nothing.
        assert!(!ThisComputer { ram_gib: 0, ..ME }.is_like("cpu-1g"));
    }

    fn result(
        model_cid: &str,
        signer: u8,
        class: &str,
        right: u32,
        usage: Option<UsageFacts>,
    ) -> Vec<u8> {
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: model_cid.into(),
            model_name: "The best model of all".into(),
            benchmark: "gsm8k".into(),
            benchmark_version: "1".into(),
            data_sha256: "ee".repeat(32),
            config: RunConfig {
                shots: 5,
                chain_of_thought: true,
                tools: false,
                thinking: "off".into(),
                temperature_milli: 0,
                seed: 1,
                harness: "nbs".into(),
                harness_version: "1".into(),
            },
            value_micro: i64::from(right) * 10_000,
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: 100,
            item_scores_micro: vec![],
            hardware: class.into(),
            created_at: utc_text(NOW - 3_600).unwrap(),
            usage,
            sig: None,
        };
        r.sign(
            &Ed25519KeyPair::from_seed_unchecked(&[signer; 32]).unwrap(),
            None,
        )
        .unwrap()
    }

    /// Records about the listed file count; records about anything else, and a listing without records, do not.
    #[test]
    fn records_about_the_listed_files_are_shown_by_class() {
        let d = Scratch::new("share-hardware");
        let s = install(
            &d,
            "k",
            Kind::Lora,
            "sql",
            "1.0.0",
            &[("sql.nxu", &crate::share_proof::tests::adapter(None))],
        );
        index_add(&d.0, &s.bytes).unwrap();
        let cid = s.v.manifest_cid.to_string();
        let names = proof::names_of(&s.v.manifest.files[0]);
        let (unixfs, raw) = (names[0].clone().unwrap(), names[1].clone().unwrap());
        let other = Cid::of(nexus_share::cid::CODEC_RAW, b"another model").to_string();
        let store = RecordStore::open(
            &d.0.join("bench-records"),
            Policy::default(),
            StoreLimits::default(),
            Default::default(),
            NOW,
        )
        .unwrap();
        for r in [
            result(&unixfs, 1, "cpu-avx2-32g", 60, None),
            result(&unixfs, 2, "cpu-avx2-32g", 50, None),
            result(&raw, 3, "gpu-24g", 70, None),
            // The same file by its other id, from fewer hosts.
            result(&raw, 1, "cpu-avx2-32g", 90, None),
            result(&other, 4, "cpu-avx2-32g", 99, None),
        ] {
            store.add(&r, NOW).unwrap();
        }
        let v = scores(&d.0, Some(&store), ME, &cid, NOW).unwrap();
        assert_eq!((&v["running"], &v["records"]), (&json!(true), &json!(5)));
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["path"], "sql.nxu");
        let c = files[0]["classes"].as_array().unwrap();
        let mut seen: Vec<_> = c
            .iter()
            .map(|c| {
                (
                    c["class"].as_str().unwrap(),
                    c["hosts"].as_u64().unwrap(),
                    c["like_yours"].as_bool().unwrap(),
                    c["benchmarks"][0]["value_micro"].as_i64().unwrap(),
                )
            })
            .collect();
        seen.sort_unstable();
        // Of two middle hosts the worse one speaks.
        assert_eq!(
            seen,
            [
                ("cpu-avx2-32g", 2, true, 500_000),
                ("gpu-24g", 1, false, 700_000)
            ]
        );
        // Too old a month later.
        let later = scores(&d.0, Some(&store), ME, &cid, NOW + 31 * 86_400).unwrap();
        assert_eq!(later["files"], json!([]));
        // Without record sharing nothing is claimed.
        let off = scores(&d.0, None, ME, &cid, NOW).unwrap();
        assert_eq!(
            (&off["running"], &off["files"]),
            (&json!(false), &json!([]))
        );
        assert_eq!(
            scores(&d.0, None, ME, &other, NOW).unwrap_err(),
            "not_listed"
        );
        assert_eq!(scores(&d.0, None, ME, "../x", NOW).unwrap_err(), "bad_cid");
    }
}
