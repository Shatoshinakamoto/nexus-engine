//! File: crates/nexus-runtime/src/lora_orders.rs
//!
//! Security summary: CWE-22, CWE-59, CWE-200, CWE-209, CWE-306, CWE-362, CWE-367, CWE-400, CWE-862, NIST AC-3, AC-4,
//! AU-2, AU-10 (details below).
//!
//! Purpose: LoRA jobs for other machines, from the desktop (plan row LTS-8, docs/roadmap/
//! AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md section 6): the person writes an order, sees who offers to train it,
//! releases the data to one machine, and has the returned adapter checked. It joins the parts that the commands
//! `nexus-distil claims`, `nexus-distil release` and `nexus-runtime lora-accept` use, and serves
//! `GET` and `POST /v1/nexus/training/orders`.
//!
//! Files, all below one owner-only folder (`lora-orders/` beside the other settings, or `NEXUS_LORA_ORDERS`):
//!  - `keys/`, `ledger/`: the requester's own signing key and records; `orders/`: private notes such as file paths;
//!    `adapters/`: accepted adapters.
//!  - `exchange/out/`: what may leave: `<job>.json` (signed job), `<job>.nxl` (sealed data) with `<job>.claim` (whom it is
//!    for), `<job>.verdict.json`. `exchange/in/<job>/...`: what came back. This program has no network code: the person
//!    carries the files, or `p2pai train carry` does it over a gateway.
//!
//! Trust boundaries: HTTP bodies (UNTRUSTED), everything in `exchange/in` (UNTRUSTED until signatures and the job's own
//! rules hold).
//!
//! Security (CWE and NIST references):
//!  - NIST AC-4 / CWE-200: data only leaves after two separate steps of the person: an order that says who may read it, and
//!    a release that names one claim. A stranger's machine needs the statement that the data is public.
//!  - CWE-367: when another provider would be chosen by now, the release is refused and the person looks again.
//!  - CWE-306 / NIST AC-3: both routes need the management token; the status shows model names, keys and one folder.
//!  - CWE-22: an order is found by comparing its id with the own list, never by building a path from a request.
//!  - CWE-400: caps on orders, folders, rows and file sizes; one check at a time in the whole server.
//!  - NIST AU-2: a release is a security event. NIST AU-10: jobs, claims and verdicts are signed records.
//!
//! Dependencies: `nexus-distil` (records, choice, sealing), `lora_requester` (the check), `lessons` (adapter store), axum.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use nexus_bench::decentral::{unix_secs, utc_text};
use nexus_distil::claim::job_of;
use nexus_distil::handover::{key_hex, write_private};
use nexus_distil::keys;
use nexus_distil::ledger::{read_record, Store};
use nexus_distil::offers::{Offers, Parcel, Rules};
use nexus_distil::record::{self, Body, Settings};
use nexus_distil::service::{Data, DataClass, LoraJob, Needs, Placement};
use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::key_file::lock_new_dir;
use nexus_share::publish::now_utc;
use nexus_share::unixfs::{add_file, NullSink};

use crate::distil_job::{parse_rows, read_text, MAX_HELDOUT};
use crate::growth_limits::GrowthLimits;
use crate::lora_job::LoraJobSettings;
use crate::lora_requester::{accept, unseen, CheckSettings, Returned};
use crate::lora_train::{MAX_DATA_BYTES, MAX_DATA_ROWS, MAX_TRAIN_SEQ};
use crate::native_io::validate_input_file;
use crate::served_model::ServedModel;

/// `NEXUS_LORA_ORDERS` names the folder; else `lora-orders` in the per-user settings folder.
pub const ENV_FOLDER: &str = "NEXUS_LORA_ORDERS";
/// Most orders kept at a time.
const MAX_ORDERS: usize = 100;
/// Most folders read below `exchange/in/<job>`.
const MAX_FOLDERS: usize = 1000;
/// Held-out rows answered in a check, when the person gives no number.
const DEFAULT_ANSWERS: usize = 20;
/// Longest answer in a check, in tokens.
const ANSWER_TOKENS: usize = 256;

/// What the person fills in.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewOrder {
    /// A name for the person's own list.
    pub name: String,
    /// The model as the server lists it.
    pub model: String,
    /// Training rows, JSON lines `{"prompt", "answer"}`. This file goes to the provider.
    pub data: String,
    /// Rows for the check at home. This file never leaves.
    pub heldout: String,
    /// `trusted` (the machines in `providers`) or `open` (anyone).
    pub placement: Placement,
    #[serde(default)]
    pub providers: Vec<String>,
    /// The person states that anybody may read the data. Needed for `open`.
    #[serde(default)]
    pub public: bool,
    pub rank: Option<u32>,
    pub alpha: Option<f64>,
    pub lr: Option<f64>,
    pub steps: Option<u32>,
    pub batch: Option<u32>,
    pub max_hours: Option<u32>,
    pub valid_days: Option<u32>,
    /// Most credits the job may cost; 0 or absent: only free offers.
    pub price_cap: Option<u64>,
}

/// The private notes about one order.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    name: String,
    model: String,
    data: PathBuf,
    heldout: PathBuf,
    created_at: String,
    /// The signed job's content, so that the list can be shown while a check holds the ledger.
    job: LoraJob,
    #[serde(default)]
    sent: Option<SentTo>,
    /// The finished check, as shown.
    #[serde(default)]
    outcome: Option<Value>,
}

/// To whom the data went.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SentTo {
    claim_cid: String,
    provider: String,
    at: String,
    /// Unix time after which no answer is expected any more: the claim's end and the job's hours.
    late_after: i64,
}

/// The orders of this machine's person.
#[derive(Debug)]
pub struct Orders {
    /// `None`: no place for the folder is known, so there are no orders.
    dir: Option<PathBuf>,
    /// One change at a time; a check holds it to its end.
    one: Mutex<()>,
    /// The order whose adapter is being checked.
    checking: Mutex<Option<String>>,
}

fn need(ok: bool, code: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| code.to_string())
}

/// Removes `path`; no file there is fine.
fn gone(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err("not_removed".into()),
        _ => Ok(()),
    }
}

impl Orders {
    /// The folder from the environment or the per-user default.
    pub fn from_env() -> Self {
        let named = std::env::var_os(ENV_FOLDER).filter(|p| !p.is_empty());
        Self::new(named.map(PathBuf::from).or_else(|| {
            let file = crate::growth_limits::default_policy_path()?;
            Some(file.parent()?.join("lora-orders"))
        }))
    }

    /// With an explicit folder; `None` switches orders off (unit tests of the server).
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self {
            dir,
            one: Mutex::new(()),
            checking: Mutex::new(None),
        }
    }

    fn at(&self, name: &str) -> Result<PathBuf, String> {
        Ok(self.dir.as_ref().ok_or("no_settings_folder")?.join(name))
    }

    /// `exchange/out/<job><ext>`; `job` comes from the own list.
    fn out(&self, job: &str, ext: &str) -> Result<PathBuf, String> {
        Ok(self.at("exchange")?.join("out").join(format!("{job}{ext}")))
    }

    /// Takes the place of the one change that may run.
    fn begin(&self) -> Result<MutexGuard<'_, ()>, String> {
        match self.one.try_lock() {
            Ok(g) => Ok(g),
            Err(std::sync::TryLockError::Poisoned(p)) => Ok(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => Err("busy".into()),
        }
    }

    /// Makes the folders. The top one is owner-only before anything is in it (CWE-732).
    fn folders(&self) -> Result<(), String> {
        let top = self.at("")?;
        let existed = top.exists();
        let make = |p: &Path| std::fs::create_dir_all(p).map_err(|_| "folder_not_made".to_string());
        make(&top)?;
        lock_new_dir(&top, existed)?;
        for d in ["orders", "adapters", "exchange/out", "exchange/in"] {
            make(&top.join(d))?;
        }
        Ok(())
    }

    /// All orders by job id. Files that are not orders are passed over.
    fn all(&self) -> Result<BTreeMap<String, Order>, String> {
        let dir = self.at("orders")?;
        let Ok(list) = std::fs::read_dir(&dir) else {
            return Ok(BTreeMap::new());
        };
        let mut all = BTreeMap::new();
        for p in list
            .filter_map(|e| Some(e.ok()?.path()))
            .take(2 * MAX_ORDERS)
        {
            let stem = p.file_stem().and_then(|s| s.to_str());
            let read = |p| crate::passive_train::read_small(p, "order").ok().flatten();
            let Some(o) = read(&p).and_then(|t| serde_json::from_str(&t).ok()) else {
                continue;
            };
            if let (Some(cid), true) = (stem, p.extension().is_some_and(|x| x == "json")) {
                all.insert(cid.to_string(), o);
            }
        }
        Ok(all)
    }

    /// The order with this id.
    ///
    /// SECURITY: the caller's text is only compared with the own list, so it never becomes a path (CWE-22).
    fn find(&self, job: &str) -> Result<(String, Order), String> {
        let found = self.all()?.into_iter().find(|(cid, _)| cid == job);
        found.ok_or_else(|| "no_such_order".into())
    }

    fn save(&self, job: &str, o: &Order) -> Result<(), String> {
        let text = serde_json::to_string_pretty(o).map_err(|_| "order_not_saved")?;
        let path = self.at("orders")?.join(format!("{job}.json"));
        crate::passive_train::write_atomic(&path, &(text + "\n"), "order")
    }

    /// The own public key, hex. `make` creates the key on first use; without it, no key is `None`.
    pub fn key(&self, make: bool) -> Result<Option<String>, String> {
        let dir = self.at("keys")?;
        if !make && !dir.exists() {
            return Ok(None);
        }
        self.folders()?;
        Ok(Some(key_hex(&keys::load(&dir, false)?.0)))
    }

    /// Checks an order, signs the job and puts it where it can be carried to providers. Returns the job's id.
    ///
    /// Reads the whole model file once for its content id, so it takes a while for a large model.
    ///
    /// # Errors
    /// Codes for the field that is wrong: `bad_name`, `name_the_machines`, `say_that_the_data_is_public`,
    /// `heldout_was_sent`, `too_few_rows`, `bad_settings`, those of `LoraJob::check`, and texts about unreadable files.
    ///
    /// # Security
    /// The data itself is not copied or sent here. What the signed job says about who may read it is the rule that
    /// sealing checks again later (NIST AC-4).
    pub fn order(&self, n: &NewOrder, models_dir: &Path) -> Result<String, String> {
        let _one = self.begin()?;
        let name = n.name.trim();
        let plain = |c: char| c.is_alphanumeric() || " ._-()".contains(c);
        need(
            !name.is_empty() && name.chars().count() <= 64 && name.chars().all(plain),
            "bad_name",
        )?;
        need(n.placement != Placement::Local, "local_jobs_train_here")?;
        let mut providers: Vec<String> = n.providers.iter().map(|k| k.trim().into()).collect();
        providers.sort();
        providers.dedup();
        let class = if n.placement == Placement::Open {
            // SECURITY: the person's own statement, never a default (CWE-200, CWE-359).
            need(n.public, "say_that_the_data_is_public")?;
            DataClass::Public
        } else {
            need(!providers.is_empty(), "name_the_machines")?;
            DataClass::Trusted
        };
        need(self.all()?.len() < MAX_ORDERS, "too_many_orders")?;

        let jsonl = |p: &str| validate_input_file(p, "jsonl", MAX_DATA_BYTES);
        let (data, heldout) = (jsonl(&n.data)?, jsonl(&n.heldout)?);
        let text = read_text(&data, MAX_DATA_BYTES)?;
        let rows = parse_rows(&text, MAX_DATA_ROWS, true)?.len() as u64;
        need(rows >= 2, "too_few_rows")?;
        // Found out now, not after days of waiting: rows for the check at home that the provider would have seen.
        need(
            unseen(&text, &heldout)?.len() <= MAX_HELDOUT,
            "too_many_heldout_rows",
        )?;

        let d = LoraJobSettings::default();
        let settings = Settings {
            steps: n.steps.unwrap_or(d.steps as u32),
            batch: n.batch.unwrap_or(d.batch as u32),
            rank: n.rank.unwrap_or(d.rank as u32),
            // `as` keeps a wrong number wrong (negative and NaN become 0), and the range check below refuses it.
            alpha_milli: (n.alpha.unwrap_or(f64::from(d.alpha)) * 1e3).round() as u64,
            lr_nano: (n.lr.unwrap_or(d.lr) * 1e9).round() as u64,
            max_seq: MAX_TRAIN_SEQ as u32,
            seed: d.seed,
            top_k: 0,
            text: None,
        };
        // The same rule that every provider applies, so an order that nobody could take is refused here.
        let trainer = LoraJobSettings {
            rank: settings.rank as usize,
            alpha: (settings.alpha_milli as f64 / 1e3) as f32,
            lr: settings.lr_nano as f64 / 1e9,
            steps: settings.steps as usize,
            batch: settings.batch as usize,
            max_seq: Some(settings.max_seq as usize),
            ..d
        };
        need(
            settings.ok(None) && trainer.validate().is_ok(),
            "bad_settings",
        )?;

        let model = ServedModel::find(models_dir, n.model.trim()).map_err(|_| "no_such_model")?;
        let file = std::fs::File::open(model.path()).map_err(|_| "model_unreadable")?;
        need(
            file.metadata().is_ok_and(|m| m.is_file()),
            "model_is_not_one_file",
        )?;
        let base = add_file(file, &mut NullSink).map_err(|_| "model_unreadable")?;

        let now = now_utc();
        let days = n.valid_days.unwrap_or(3);
        need((1..=30).contains(&days), "bad_valid_days")?;
        let end = unix_secs(&now).ok_or("bad_clock")? + i64::from(days) * 86_400;
        let job = LoraJob {
            base_cid: base.cid.to_string(),
            distil: None,
            data: Data {
                sha256: crate::nxu::sha256_hex(text.as_bytes()),
                bytes: text.len() as u64,
                rows,
                class,
                // The provider judges its own work by the last tenth of the rows, at most 100.
                heldout_rows: Some((rows / 10).clamp(1, 100)),
            },
            placement: n.placement,
            providers: if n.placement == Placement::Trusted {
                providers
            } else {
                vec![]
            },
            settings,
            needs: Needs {
                // The file and some room; a provider with less memory than the training wants trains layer by layer.
                ram_mb: (base.filesize >> 20) + 1024,
                vram_mb: 0,
                disk_mb: ((3 * text.len() as u64) >> 20) + 1,
                max_hours: n.max_hours.unwrap_or(4),
                min_score: None,
            },
            price_cap: n.price_cap.unwrap_or(0),
            expires_at: utc_text(end).ok_or("bad_clock")?,
        };
        job.check()?;

        self.folders()?;
        let (ed, _) = keys::load(&self.at("keys")?, false)?;
        let mut store = Store::open(&self.at("ledger")?, Policy::from_env())?;
        let cid = store.append(&Body::Job(job.clone()), &now, &ed, None)?;
        let o = Order {
            name: name.into(),
            model: n.model.trim().into(),
            data,
            heldout,
            created_at: now,
            job,
            sent: None,
            outcome: None,
        };
        self.save(&cid, &o)?;
        if let Err(e) = write_private(&self.out(&cid, ".json")?, &store.bytes(&cid)?) {
            // Without the file nobody can take the job, so it must not look as if it waited for offers.
            let _ = gone(&self.at("orders")?.join(format!("{cid}.json")));
            return Err(e);
        }
        Ok(cid)
    }

    /// The folders that came back for a job: one per provider, or the files directly.
    fn came_back(&self, job: &str) -> Result<Vec<PathBuf>, String> {
        let top = self.at("exchange")?.join("in").join(job);
        let Ok(list) = std::fs::read_dir(&top) else {
            return Ok(vec![]);
        };
        // SECURITY: real folders only, so a planted link cannot point the reader elsewhere (CWE-59).
        let real = |p: &PathBuf| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
        let mut all: Vec<PathBuf> = list
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(real)
            .collect();
        need(all.len() < MAX_FOLDERS, "too_many_claims")?;
        all.push(top);
        all.sort();
        Ok(all)
    }

    /// The folder with the complete answer to the released claim.
    fn answer(&self, job: &str, claim: &str) -> Option<PathBuf> {
        let complete = |d: &PathBuf| {
            let Ok(b) = read_record(&d.join("result.json")) else {
                return false;
            };
            match record::open(&b, Policy::from_env()).map(|e| e.body) {
                // The files of an adapter arrive after the record that names them.
                Ok(Body::Trained(r)) => {
                    let there = |n: &str| d.join(n).is_file();
                    r.claim_cid == claim
                        && (r.adapter_cid.is_none() || there("adapter.nxu") && there("adapter.nxr"))
                }
                _ => false,
            }
        };
        self.came_back(job).ok()?.into_iter().find(complete)
    }

    fn rules(&self) -> Result<Rules, String> {
        // The own earlier verdicts decide first among the providers.
        let believed = self.key(false)?.into_iter().collect();
        Ok(Rules {
            believed,
            ..Rules::default()
        })
    }

    /// Seals the data to the provider the person agreed to.
    ///
    /// # Errors
    /// `no_such_order`, `already_sent`, `choice_changed` (look again), and the codes of [`Offers::release`].
    ///
    /// # Security
    /// The moment data leaves (NIST AC-4): `claim` must be the choice that was shown, and the job's own rule is checked
    /// again. A second machine only gets it after the first one is out of time.
    pub fn release(&self, job: &str, claim: &str) -> Result<Value, String> {
        let _one = self.begin()?;
        let (cid, mut o) = self.find(job)?;
        let now = now_utc();
        let secs = unix_secs(&now).ok_or("bad_clock")?;
        need(o.outcome.is_none(), "already_checked")?;
        let waits = |s: &SentTo| secs <= s.late_after || self.answer(&cid, &s.claim_cid).is_some();
        need(!o.sent.as_ref().is_some_and(waits), "already_sent")?;
        let (package, to) = (self.out(&cid, ".nxl")?, self.out(&cid, ".claim")?);
        gone(&to)?;
        gone(&package)?;

        let policy = Policy::from_env();
        let (ed, _) = keys::load(&self.at("keys")?, false)?;
        let mut store = Store::open(&self.at("ledger")?, policy)?;
        let sent = Offers::load(&self.came_back(&cid)?, policy)?.release(
            &Parcel {
                job: &store.bytes(&cid)?,
                agreed: Some(claim),
                data: &o.data,
                out: &package,
            },
            &mut store,
            &self.rules()?,
            (&ed, None),
            &now,
            policy,
        )?;
        let held = store.ledger.held(&sent.pick.claim_cid);
        let until = held.and_then(|e| match &e.body {
            Body::Claim(c) => unix_secs(&c.valid_until),
            _ => None,
        });
        o.sent = Some(SentTo {
            claim_cid: sent.pick.claim_cid.clone(),
            provider: sent.pick.provider.clone(),
            at: now,
            late_after: until.unwrap_or(secs) + i64::from(o.job.needs.max_hours) * 3600,
        });
        // The note about whom the data went to comes before the file that lets it go.
        let done = self
            .save(&cid, &o)
            .and_then(|()| write_private(&to, sent.pick.claim_cid.as_bytes()));
        if let Err(e) = done {
            let _ = gone(&package);
            return Err(e);
        }
        Ok(json!({"job_cid": cid, "pick": sent.pick, "bytes": sent.receipt.bytes}))
    }

    /// Checks the returned adapter on this machine and keeps it, switched off, as a version of the model.
    ///
    /// * `stop` - asked between rows; a reason ends the check without a verdict.
    ///
    /// # Errors
    /// `no_such_order`, `not_sent`, `nothing_came_back`, `already_checked`, and the codes of [`accept`].
    ///
    /// # Security
    /// Nothing the provider says about its own work counts; see `lora_requester`. The person switches the adapter on.
    pub fn check(
        &self,
        job: &str,
        s: &CheckSettings,
        models_dir: &Path,
        limits: &GrowthLimits,
        stop: &dyn Fn() -> Option<&'static str>,
    ) -> Result<Value, String> {
        let _one = self.begin()?;
        let (cid, mut o) = self.find(job)?;
        need(o.outcome.is_none(), "already_checked")?;
        let claim = &o.sent.as_ref().ok_or("not_sent")?.claim_cid;
        let from = self.answer(&cid, claim).ok_or("nothing_came_back")?;
        let model = ServedModel::find(models_dir, &o.model).map_err(|_| "no_such_model")?;
        let out = self.at("adapters")?.join(format!("{cid}.nxu"));
        let ledger = self.at("ledger")?;

        let lock = || self.checking.lock().unwrap_or_else(PoisonError::into_inner);
        *lock() = Some(cid.clone());
        let now = now_utc();
        let report = accept(
            &Returned {
                job: &self.out(&cid, ".json")?,
                from: &from,
                model: model.path(),
                data: &o.data,
                heldout: &o.heldout,
                ledger: &ledger,
                keys: &self.at("keys")?,
                out: &out,
            },
            s,
            &now,
            stop,
        );
        *lock() = None;
        let r = report?;

        let mut v = serde_json::to_value(&r).map_err(|_| "encode_failed")?;
        // The place of the file is shown by nobody and stays in the folder's own layout.
        v["adapter"] = json!(r.adapter.is_some());
        v["at"] = json!(now);
        if r.adapter.is_some() {
            let at = crate::nxu::unix_now();
            match crate::lessons::store_generation(models_dir, model.path(), &out, limits, at) {
                Ok((name, id)) => v["generation"] = json!({"model": name, "update_id": id}),
                Err(e) => v["not_stored"] = json!(crate::lessons::public(&e)),
            }
        }
        o.outcome = Some(v.clone());
        self.save(&cid, &o)?;
        if let Some(verdict) = &r.verdict_cid {
            let bytes = Store::open(&ledger, Policy::from_env())?.bytes(verdict)?;
            write_private(&self.out(&cid, ".verdict.json")?, &bytes)?;
        }
        Ok(v)
    }

    /// Takes an order off the list, with its files in the exchange folder. Signed records, an accepted adapter, a signed
    /// verdict and the person's own data files stay.
    ///
    /// # Errors
    /// `no_such_order`, `not_removed`, `busy`.
    pub fn forget(&self, job: &str) -> Result<(), String> {
        let _one = self.begin()?;
        let (cid, _) = self.find(job)?;
        // The package goes first: when something fails, no data is left waiting to be carried.
        for ext in [".claim", ".nxl", ".json"] {
            gone(&self.out(&cid, ext)?)?;
        }
        let back = self.at("exchange")?.join("in").join(&cid);
        // Links inside are removed, not followed (CWE-59).
        match std::fs::remove_dir_all(back) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err("not_removed".into()),
            _ => {}
        }
        gone(&self.at("orders")?.join(format!("{cid}.json")))
    }

    /// One order in names, numbers and ids.
    fn view(&self, cid: &str, o: &Order, store: Option<&Store>, now: i64) -> Value {
        let j = &o.job;
        let mut v = json!({
            "job_cid": cid, "name": o.name, "model": o.model, "placement": j.placement, "created_at": o.created_at,
            "expires_at": j.expires_at, "rows": j.data.rows, "bytes": j.data.bytes, "steps": j.settings.steps,
            "max_hours": j.needs.max_hours, "price_cap": j.price_cap, "machines": j.providers.len(),
        });
        if let Some(s) = &o.sent {
            v["sent"] = json!({"provider": s.provider, "claim_cid": s.claim_cid, "at": s.at});
        }
        let expired = unix_secs(&j.expires_at).is_none_or(|t| now >= t);
        let checking = self.checking.lock().unwrap_or_else(PoisonError::into_inner);
        let state = match (&o.outcome, &o.sent) {
            (Some(done), _) => {
                v["outcome"] = done.clone();
                done["state"].as_str().unwrap_or("checked")
            }
            _ if checking.as_deref() == Some(cid) => "checking",
            (_, Some(s)) if self.answer(cid, &s.claim_cid).is_some() => "returned",
            (_, Some(s)) if now <= s.late_after => "sent",
            _ if expired => "expired",
            // Nobody has the data yet, or the machine that had it is out of time.
            _ => match store.map(|s| self.offers(cid, s, now)) {
                Some(Ok(offers)) => {
                    let some = !offers["pick"].is_null();
                    v["offers"] = offers;
                    if some {
                        "offers"
                    } else {
                        "waiting"
                    }
                }
                Some(Err(e)) => {
                    v["offers"] = json!({"none_because": e});
                    "waiting"
                }
                None => "waiting",
            },
        };
        v["state"] = json!(state);
        v
    }

    /// Who would get the data now, and why the others would not.
    fn offers(&self, cid: &str, store: &Store, now: i64) -> Result<Value, String> {
        let policy = Policy::from_env();
        let job = record::open(&store.bytes(cid)?, policy)?;
        job_of(&job)?;
        let offers = Offers::load(&self.came_back(cid)?, policy)?;
        let (chosen, refused) = offers.choose(&job, &store.ledger, &self.rules()?, now);
        Ok(match chosen {
            Ok(c) => json!({"pick": c.pick, "refused": refused}),
            Err(e) => json!({"pick": null, "none_because": e, "refused": refused}),
        })
    }

    /// What the window shows.
    pub fn status(&self) -> Value {
        let Some(dir) = &self.dir else {
            return json!({"ok": true, "available": false, "orders": []});
        };
        let now = crate::nxu::unix_now();
        let all = self.all().unwrap_or_default();
        // While a check runs the ledger is taken; the list is then shown without the offers.
        let store = (!all.is_empty())
            .then(|| Store::open(&dir.join("ledger"), Policy::from_env()).ok())
            .flatten();
        let mut orders: Vec<Value> = all
            .iter()
            .map(|(cid, o)| self.view(cid, o, store.as_ref(), now))
            .collect();
        orders.sort_by_key(|v| std::cmp::Reverse(v["created_at"].as_str().map(String::from)));
        json!({
            "ok": true, "available": true, "orders": orders, "busy": store.is_none() && !all.is_empty(),
            // The person gives this key to the owner of a machine they trust, and points the carrier at the folder.
            "own_key": self.key(false).ok().flatten(), "exchange": dir.join("exchange").display().to_string(),
        })
    }
}

/// `GET /v1/nexus/training/orders` (management token): the orders, their offers and outcomes.
pub async fn handle_get(State(state): State<Arc<crate::server::RuntimeAppState>>) -> Json<Value> {
    let v = tokio::task::spawn_blocking(move || state.lora_orders.status()).await;
    Json(v.unwrap_or_else(|_| json!({"ok": false, "error": "internal"})))
}

/// Body of `POST /v1/nexus/training/orders`.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    /// Makes the own key if there is none, and shows its public half. The braces make serde refuse unknown fields here too.
    Key {},
    /// Signs a job (a task: the model file is read once).
    Order(Box<NewOrder>),
    /// Seals the data to the provider behind `claim_cid`.
    Release {
        job_cid: String,
        claim_cid: String,
        /// The person's yes to this machine reading the data.
        #[serde(default)]
        confirmed: bool,
    },
    /// Checks what came back (a task).
    Check {
        job_cid: String,
        answers: Option<usize>,
        max_resident_mb: Option<u64>,
    },
    Forget {
        job_cid: String,
    },
}

/// `POST /v1/nexus/training/orders` (management token): one change to the orders.
///
/// # Security
/// A release needs `confirmed` besides the token, and is written to the security events (NIST AC-4, AU-2). Error texts
/// that could hold a path are replaced (CWE-209).
pub async fn handle_post(
    State(state): State<Arc<crate::server::RuntimeAppState>>,
    Json(req): Json<Change>,
) -> Response {
    let refuse = |e: &str| {
        let code = match e {
            "busy" | "ledger_in_use" | "training_already_running" => StatusCode::CONFLICT,
            _ => StatusCode::UNPROCESSABLE_ENTITY,
        };
        let e = crate::lessons::public(e);
        (code, Json(json!({"ok": false, "error": e}))).into_response()
    };
    let started = |r: Result<String, String>| match r {
        Ok(id) => (StatusCode::ACCEPTED, Json(json!({"ok": true, "task": id}))).into_response(),
        Err(e) => refuse(&e),
    };
    let orders = Arc::clone(&state.lora_orders);
    let dir = state.models_dir.clone();
    let work: Box<dyn FnOnce() -> Result<Value, String> + Send> = match req {
        Change::Order(n) => {
            return started(crate::desktop_tasks::start_blocking(
                "lora-order",
                move |_| {
                    let done = orders.order(&n, &dir);
                    done.map(|cid| json!({"job_cid": cid}))
                        .map_err(|e| crate::lessons::public(&e))
                },
            ));
        }
        Change::Check {
            job_cid,
            answers,
            max_resident_mb,
        } => {
            let limits = match state.growth_limits.read().await.clone() {
                Ok(l) => l,
                Err(_) => return refuse("growth_limits_invalid"),
            };
            let writes = state.safeguards.read().await.drive_write_config();
            let s = CheckSettings {
                answers: answers.unwrap_or(DEFAULT_ANSWERS).min(MAX_HELDOUT),
                max_new: ANSWER_TOKENS,
                max_resident_mb,
                pq: false,
            };
            return started(crate::desktop_tasks::start_blocking(
                "lora-check",
                move |ctx| {
                    // SECURITY: one training or check at a time in the whole server (CWE-400).
                    let _turn = state.passive.begin().ok_or("training_already_running")?;
                    let guard = nexus_ollama::write_guard::WriteGuard::new(writes)
                        .map_err(|_| "safeguards_invalid")?;
                    let _scope = nexus_ollama::write_guard::enter_scope(Arc::new(guard));
                    let stop = || ctx.cancelled().then_some("cancelled");
                    orders
                        .check(&job_cid, &s, &state.models_dir, &limits, &stop)
                        .map_err(|e| crate::lessons::public(&e))
                },
            ));
        }
        Change::Key {} => Box::new(move || Ok(json!({"own_key": orders.key(true)?}))),
        Change::Release {
            job_cid,
            claim_cid,
            confirmed,
        } => Box::new(move || {
            need(confirmed, "release_needs_yes")?;
            let v = orders.release(&job_cid, &claim_cid)?;
            crate::security_events::record(
                crate::security_events::EventKind::ExposureChange,
                "lora-orders",
                "data-released",
                v["pick"]["provider"].as_str().unwrap_or_default(),
            );
            Ok(v)
        }),
        Change::Forget { job_cid } => {
            Box::new(move || orders.forget(&job_cid).map(|()| json!({"forgotten": true})))
        }
    };
    match tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err("internal".into()))
    {
        Ok(mut v) => {
            v["ok"] = json!(true);
            Json(v).into_response()
        }
        Err(e) => refuse(&e),
    }
}
