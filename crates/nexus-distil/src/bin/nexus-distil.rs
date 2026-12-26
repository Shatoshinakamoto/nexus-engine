// =============================================================================
// File: crates/nexus-distil/src/bin/nexus-distil.rs
// Purpose: `nexus-distil`, the command line of autonomous distillation (plan rows DST-1..4, DST-6, DST-8, LTS-1, LTS-2,
//          LTS-4, LTS-5, LTS-7): list who should teach whom, sign the next plan, record results and checks, sign LoRA jobs, choose the
//          provider of a job and hand it the training data in encrypted form, let another machine repeat a job, prepare
//          an accepted adapter for the community hub, record what an adapter did to benchmark scores, and keep, merge and
//          audit the ledger.
//          The training itself is `nexus-runtime distil` and `nexus-runtime lora-provider`. Docs: docs/commands/nexus-distil.md.
// Inputs / trust boundaries: arguments and model list (the local person); benchmark and ledger records from anywhere
//          (UNTRUSTED until verified).
// Outputs: JSON on stdout, fixed error codes on stderr; exit 0 ok, 1 refused or failed, 2 usage.
// Security controls: CWE-400 (size and count caps before reading), CWE-59 (links refused), CWE-209 / CWE-532 (fixed
//          codes, no file contents, no key bytes), CWE-345 (records that fail verification are listed and never used),
//          CWE-732 (owner-only keys). No network access (CWE-918). NIST SI-10, AU-10, SC-12. Data hand-over: the
//          person's own yes (`--release-yes`) before data is sealed for another machine (NIST AC-4, CWE-200); the
//          rules and the encryption are in nexus_distil::handover. Sharing an adapter: a second yes (`--leak-yes`) when
//          its training data was not public; the rules are in nexus_distil::publish.
// Dependencies: nexus-distil, nexus-bench (registry), nexus-pq-sign (policy), nexus-share (clock).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use ring::signature::KeyPair;
use serde_json::{json, Value};

use nexus_bench::profile::AXES;
use nexus_bench::registry::Registry;
use nexus_distil::answers::rows_needed;
use nexus_distil::auto::{candidates, pilot_group, Candidate, ModelInfo, Options};
use nexus_distil::claim::MAX_CLAIMS;
use nexus_distil::effect::{self, audit_effect};
use nexus_distil::handover;
use nexus_distil::keys;
use nexus_distil::ledger::{read_record, Store};
use nexus_distil::offers::{job_folder, Offers, Parcel, Rules};
use nexus_distil::overlap::{overlapping, read_questions, Items};
use nexus_distil::priority::{best_pilot, default_ladder};
use nexus_distil::publish::{self, Listing, LEAK_WARNING};
use nexus_distil::record::{audit_plan, gate, Body, Check, Mode, Outcome, Plan, Reach, Run};
use nexus_distil::replay;
use nexus_distil::select::{self, findings, read_capped, Evidence, Finding, Verdict};
use nexus_distil::service::LoraJob;
use nexus_pq_sign::hybrid::Policy;
use nexus_share::publish::now_utc;

const USAGE: &str = "usage:
  nexus-distil pairs RESULT... --models FILE [--signature t2t] [--network] [--share-yes] [--demand AXIS=SHARE,...]
                     [--ledger DIR] [--believe HEX,...] [--require-pq]
  nexus-distil plan RESULT... --models FILE --ledger DIR --key-dir DIR [--student CID] [--teacher CID] [--axis AXIS]
                     [--mode logits|answers] [options of pairs] [--pq]
  nexus-distil pilot RUN...
  nexus-distil result --plan CID --run FILE --ledger DIR --key-dir DIR [--pq]
  nexus-distil check --result CID --run FILE --ledger DIR --key-dir DIR [--pq]
  nexus-distil effect RESULT... --result CID --ledger DIR --key-dir DIR [--axis AXIS] [--signature t2t] [--pq]
                     [--require-pq]
  nexus-distil audit RESULT... --plan CID --ledger DIR [--share-yes] [--require-pq]
  nexus-distil audit RESULT... --effect CID --ledger DIR [--signature t2t] [--require-pq]
  nexus-distil job SPEC --ledger DIR --key-dir DIR [--pq]
  nexus-distil claims JOB OFFER... --ledger DIR [--key-dir DIR] [--believe HEX,...] [--admitted HEX,...]
                     [--providers HEX,...] [--again] [--require-pq]
  nexus-distil release JOB OFFER... --data FILE --out FILE --ledger DIR --key-dir DIR --release-yes
                     [options of claims] [--pq]
  nexus-distil repeat RESULT-CID --ledger DIR --key-dir DIR [--share-permille N] [--pq] [--require-pq]
  nexus-distil share RESULT-CID --adapter FILE --title TEXT --base-name NAME --out DIR --ledger DIR --key-dir DIR
                     [--base-licence ID] [--licence-file FILE] [--leak-yes] [--share-yes] [--no-records] [--require-pq]
  nexus-distil show --ledger DIR [--admitted HEX,...] [--require-pq]
  nexus-distil lineage CID --ledger DIR [--require-pq]
  nexus-distil import RECORD... --ledger DIR [--require-pq]
  nexus-distil export --ledger DIR --out-dir DIR [--require-pq]
  nexus-distil overlap --items FILE --prompts FILE
  nexus-distil answer-rows --gain-percent N [--differ-percent N] [--power 80|90]
  nexus-distil data-key --key-dir DIR [--days N] [--new] [--pq] [--require-pq]
  nexus-distil data-seal JOB --data FILE --to STATEMENT --out FILE --key-dir DIR --release-yes [--pq] [--require-pq]
  nexus-distil data-open JOB --package FILE --out FILE --key-dir DIR [--max-mb N] [--require-pq]
  nexus-distil data-wipe JOB --file FILE [--require-pq]
JOB is a signed LoRA job record file (LEDGER/<job cid>.json); STATEMENT is a provider's distil-data-key.json;
OFFER is the folder a provider sent back for the job (claim, data key, benchmark proof).
RESULT is a signed nexus-bench result file or a folder of them; RUN is the --report of `nexus-runtime distil`.";

const SWITCHES: &[&str] = &[
    "--network",
    "--share-yes",
    "--pq",
    "--require-pq",
    "--new",
    "--release-yes",
    "--leak-yes",
    "--no-records",
    "--again",
];
/// Every option with a value; anything else is a usage error, so a mistyped safety flag never passes silently.
const VALUES: &[&str] = &[
    "--models",
    "--signature",
    "--demand",
    "--ledger",
    "--believe",
    "--key-dir",
    "--student",
    "--teacher",
    "--axis",
    "--mode",
    "--plan",
    "--result",
    "--run",
    "--admitted",
    "--out-dir",
    "--items",
    "--prompts",
    "--gain-percent",
    "--differ-percent",
    "--power",
    "--days",
    "--data",
    "--to",
    "--out",
    "--package",
    "--file",
    "--max-mb",
    "--providers",
    "--adapter",
    "--title",
    "--base-name",
    "--base-licence",
    "--licence-file",
    "--share-permille",
    "--effect",
];
/// Largest JSONL file `overlap` reads.
const MAX_JSONL: u64 = 512 << 20;
/// Teachers in one pilot (plan DST-D3).
const PILOTS: usize = 3;
/// Largest `--max-mb` of `data-open`: the job record's own limit of 64 GiB.
const MAX_OPEN_MB: u64 = 64 * 1024;

/// Shown with every package.
const DATA_WARNING: &str =
    "the provider that opens this package can read the data; deletion there is a promise";

enum Failed {
    Usage,
    Code(String),
}

impl<T: Into<String>> From<T> for Failed {
    fn from(c: T) -> Self {
        Failed::Code(c.into())
    }
}

type Out = Result<Value, Failed>;

struct Args {
    pos: Vec<String>,
    flags: BTreeMap<String, String>,
}

impl Args {
    fn parse(raw: impl Iterator<Item = String>) -> Result<Args, Failed> {
        let (mut pos, mut flags) = (Vec::new(), BTreeMap::new());
        let mut it = raw;
        while let Some(x) = it.next() {
            if SWITCHES.contains(&x.as_str()) {
                flags.insert(x, String::new());
            } else if VALUES.contains(&x.as_str()) {
                let v = it.next().ok_or(Failed::Usage)?;
                flags.insert(x, v);
            } else if x.starts_with("--") {
                return Err(Failed::Usage);
            } else {
                pos.push(x);
            }
        }
        Ok(Args { pos, flags })
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(String::as_str)
    }
    fn req(&self, k: &str) -> Result<&str, Failed> {
        self.get(k).ok_or(Failed::Usage)
    }
    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }
    fn policy(&self) -> Policy {
        let mut p = Policy::from_env();
        p.require_pq |= self.has("--require-pq");
        p
    }
    fn store(&self) -> Result<Store, Failed> {
        Ok(Store::open(
            Path::new(self.req("--ledger")?),
            self.policy(),
        )?)
    }
    /// Comma-separated Ed25519 keys.
    fn keys(&self, k: &str) -> Result<BTreeSet<String>, Failed> {
        let mut out = BTreeSet::new();
        for key in self
            .get(k)
            .unwrap_or("")
            .split(',')
            .filter(|s| !s.is_empty())
        {
            if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("bad_key".into());
            }
            out.insert(key.to_ascii_lowercase());
        }
        Ok(out)
    }
}

/// Reads and parses a small JSON file written by the person or by `nexus-runtime distil`.
fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, Failed> {
    let b = read_record(Path::new(path))?;
    Ok(serde_json::from_slice(&b).map_err(|_| "bad_json")?)
}

/// Benchmark results from the positional arguments. Bad ones are reported and left out.
fn load_results(a: &Args) -> Result<(Vec<Evidence>, Vec<Value>), Failed> {
    if a.pos.is_empty() {
        return Err(Failed::Usage);
    }
    let paths: Vec<PathBuf> = a.pos.iter().map(PathBuf::from).collect();
    let (ok, refused) = select::load_results(&paths, a.policy())?;
    let refused = refused
        .into_iter()
        .map(|(f, code)| json!({"file": f.display().to_string(), "reason": code}))
        .collect();
    Ok((ok, refused))
}

struct Choice {
    findings: Vec<Finding>,
    list: Vec<Candidate>,
    refused: Vec<Value>,
}

/// Evidence -> findings -> ordered candidates.
fn choose(a: &Args, store: Option<&Store>, own_key: Option<String>) -> Result<Choice, Failed> {
    let models: Vec<ModelInfo> = read_json(a.req("--models")?)?;
    let signature = a.get("--signature").unwrap_or("t2t");
    let reach = if a.has("--network") {
        Reach::Network
    } else {
        Reach::Local
    };
    let mut demand = BTreeMap::new();
    for part in a
        .get("--demand")
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.is_empty())
    {
        let (axis, share) = part.split_once('=').ok_or("bad_demand")?;
        if !AXES.contains(&axis) {
            return Err("bad_demand".into());
        }
        demand.insert(
            axis.to_string(),
            share.parse::<f64>().map_err(|_| "bad_demand")?,
        );
    }
    let (evidence, refused) = load_results(a)?;
    let findings = findings(&Registry::builtin(), signature, &evidence, &reach.rule())?;
    let mut believed = a.keys("--believe")?;
    believed.extend(own_key);
    let empty = Default::default();
    let list = candidates(
        signature,
        &findings,
        &models,
        store.map_or(&empty, |s| &s.ledger),
        &Options {
            reach,
            ladder: default_ladder(),
            demand,
            operator_ok: a.has("--share-yes"),
            believed,
        },
    )?;
    Ok(Choice {
        findings,
        list,
        refused,
    })
}

fn pairs(a: &Args) -> Out {
    let store = a.has("--ledger").then(|| a.store()).transpose()?;
    let c = choose(a, store.as_ref(), None)?;
    let undecided: Vec<&Finding> = c
        .findings
        .iter()
        .filter(|f| f.verdict != Verdict::Teaches)
        .collect();
    let pilot: Vec<_> = pilot_group(&c.list, PILOTS)
        .iter()
        .map(|c| json!({"teacher": c.plan.teacher.name, "teacher_cid": c.plan.teacher.cid}))
        .collect();
    Ok(json!({
        "order": c.list,
        "pilot": pilot,
        "undecided": undecided,
        "refused_records": c.refused,
    }))
}

fn plan(a: &Args) -> Out {
    let (ed, pq) = keys::load(Path::new(a.req("--key-dir")?), a.has("--pq"))?;
    let mut store = a.store()?;
    let own = hex::encode(ed.public_key().as_ref());
    let mut list = choose(a, Some(&store), Some(own))?.list;
    let want = |k: &str, v: &str| a.get(k).is_none_or(|w| w == v);
    list.retain(|c| {
        want("--student", &c.plan.student.cid)
            && want("--teacher", &c.plan.teacher.cid)
            && want("--axis", &c.plan.axis)
    });
    let first = list.into_iter().next().ok_or("nobody_is_proven_better")?;
    if let Some(why) = first.blocked {
        return Err(why.into());
    }
    let mut plan = first.plan;
    match a.get("--mode") {
        None => {}
        Some("answers") => plan.mode = Mode::Answers,
        Some("logits") => plan.mode = Mode::Logits,
        Some(_) => return Err(Failed::Usage),
    }
    let cid = store.append(&Body::Plan(plan.clone()), &now_utc(), &ed, pq.as_ref())?;
    Ok(json!({"plan_cid": cid, "plan": plan, "priority_micro": first.priority_micro}))
}

fn find_plan<'s>(store: &'s Store, cid: &str) -> Result<&'s Plan, Failed> {
    match store.ledger.get(cid).map(|e| &e.body) {
        Some(Body::Plan(p)) => Ok(p),
        _ => Err("plan_not_found".into()),
    }
}

/// Signs `body` with the local key and reports its CID.
fn append(a: &Args, store: &mut Store, body: &Body) -> Result<String, Failed> {
    let (ed, pq) = keys::load(Path::new(a.req("--key-dir")?), a.has("--pq"))?;
    Ok(store.append(body, &now_utc(), &ed, pq.as_ref())?)
}

fn result(a: &Args) -> Out {
    let mut store = a.store()?;
    let plan_cid = a.req("--plan")?.to_string();
    let run: Run = read_json(a.req("--run")?)?;
    find_plan(&store, &plan_cid)?.fits(&run)?;
    let kept = run.kept;
    let cid = append(a, &mut store, &Body::Result(Outcome { plan_cid, run }))?;
    Ok(json!({"result_cid": cid, "kept": kept}))
}

fn check(a: &Args) -> Out {
    let mut store = a.store()?;
    let result_cid = a.req("--result")?.to_string();
    let run: Run = read_json(a.req("--run")?)?;
    run.check()?;
    let Some(Body::Result(theirs)) = store.ledger.get(&result_cid).map(|e| &e.body) else {
        return Err("result_not_found".into());
    };
    // SECURITY: other rows, models or settings would measure something else (CWE-345).
    if !theirs.run.same_job(&run) {
        return Err("different_job".into());
    }
    let agrees = gate(
        run.loss_before_micro,
        run.loss_after_micro,
        run.answers.as_ref(),
    );
    let same = agrees == theirs.run.kept;
    let body = Body::Check(Check {
        result_cid,
        heldout_sha256: run.heldout_sha256,
        loss_before_micro: run.loss_before_micro,
        loss_after_micro: run.loss_after_micro,
        answers: run.answers,
        agrees,
        hardware: run.hardware,
    });
    let cid = append(a, &mut store, &body)?;
    Ok(json!({"check_cid": cid, "same_outcome": same}))
}

/// Records what an adapter did to the benchmark scores of its base model.
fn effect(a: &Args) -> Out {
    let result = a.req("--result")?;
    let mut store = a.store()?;
    let made = effect::made(&store.ledger, result)?;
    // The plan says what was taught; only a job without a plan needs the person's word.
    let axis = match (&made.axis, a.get("--axis")) {
        (Some(p), Some(x)) if p != x => return Err("other_axis".into()),
        (Some(x), _) => x.as_str(),
        (None, Some(x)) if AXES.contains(&x) => x,
        (None, Some(_)) => return Err("bad_axis".into()),
        (None, None) => return Err("axis_needed".into()),
    };
    let signature = made.signature.as_deref();
    let signature = signature.or(a.get("--signature")).unwrap_or("t2t");
    let (evidence, refused) = load_results(a)?;
    let reg = Registry::builtin();
    let x = effect::effect(&reg, signature, &evidence, result, &made, axis)?;
    let cid = append(a, &mut store, &Body::Effect(x.clone()))?;
    Ok(json!({"effect_cid": cid, "effect": x, "refused_records": refused}))
}

fn audit(a: &Args) -> Out {
    let store = a.store()?;
    if let Some(cid) = a.get("--effect") {
        let Some(Body::Effect(x)) = store.ledger.held(cid).map(|e| &e.body) else {
            return Err("effect_unknown".into());
        };
        let (evidence, refused) = load_results(a)?;
        let signature = a.get("--signature").unwrap_or("t2t");
        audit_effect(&Registry::builtin(), &store.ledger, x, &evidence, signature)?;
        return Ok(json!({"effect_holds": true, "refused_records": refused}));
    }
    let plan = find_plan(&store, a.req("--plan")?)?;
    let (evidence, refused) = load_results(a)?;
    audit_plan(&Registry::builtin(), plan, &evidence, a.has("--share-yes"))?;
    Ok(json!({"plan_holds": true, "refused_records": refused}))
}

/// Prepares an accepted adapter for `nexus-share pack` (LTS-5). Nothing is sent and nothing is signed.
fn share(a: &Args) -> Out {
    let [cid] = &a.pos[..] else {
        return Err(Failed::Usage);
    };
    let (adapter, out) = (a.req("--adapter")?, Path::new(a.req("--out")?));
    let (ed, _) = keys::load(Path::new(a.req("--key-dir")?), false)?;
    let l = Listing {
        title: a.req("--title")?,
        base_name: a.req("--base-name")?,
        base_licence: a.get("--base-licence"),
        leak_ok: a.has("--leak-yes"),
        operator_ok: a.has("--share-yes"),
    };
    let store = a.store()?;
    let f = publish::facts(&store.ledger, cid, &handover::key_hex(&ed), &l).inspect_err(|c| {
        if c == "leak_needs_yes" {
            // The person decides, so they get the reason in words, not only a code.
            eprintln!("{LEAK_WARNING}\nThe records do not say that the training data was public. Add --leak-yes to go on.");
        }
    })?;
    let records = !a.has("--no-records");
    let files = publish::write(
        &store,
        &f,
        Path::new(adapter),
        a.get("--licence-file").map(Path::new),
        records,
        out,
    )?;
    Ok(json!({
        "folder": out, "files": files, "adapter_cid": f.adapter_cid, "training_data": f.origin.word(),
        "licence": f.licence, "duties": f.duties, "warning": LEAK_WARNING, "pack_command": f.pack_command(out),
        // The records name the signers, which links the publisher's hub key to the ledger keys for anybody who looks.
        "records_show": if records { "ledger keys, hardware and training time" } else { "nothing" },
    }))
}

fn show(a: &Args) -> Out {
    let store = a.store()?;
    let admitted = a.keys("--admitted")?;
    let l = &store.ledger;
    let records: Vec<Value> = l
        .counted()
        .map(|e| {
            let mut v = json!({
                "cid": e.cid, "format": e.body.format(), "signer": e.key, "seq": e.chain.seq,
                "created_at": e.chain.created_at,
            });
            match &e.body {
                Body::Plan(p) => {
                    v["teacher"] = json!(p.teacher.name);
                    v["student"] = json!(p.student.name);
                    v["axis"] = json!(p.axis);
                    v["gain_micro"] = json!(p.gain_micro);
                }
                Body::Result(r) => {
                    v["plan_cid"] = json!(r.plan_cid);
                    v["kept"] = json!(r.run.kept);
                    v["reason"] = json!(r.run.reason);
                    v["loss_micro"] = json!([r.run.loss_before_micro, r.run.loss_after_micro]);
                    v["confirmation"] = json!(l.confirmation(&e.cid, &admitted));
                }
                Body::Check(c) => {
                    v["result_cid"] = json!(c.result_cid);
                    v["agrees"] = json!(c.agrees);
                }
                Body::Job(j) => {
                    v["base_cid"] = json!(j.base_cid);
                    v["placement"] = json!(j.placement);
                    v["data_class"] = json!(j.data.class);
                    v["expires_at"] = json!(j.expires_at);
                }
                Body::Claim(c) => {
                    v["job_cid"] = json!(c.job_cid);
                    v["valid_until"] = json!(c.valid_until);
                }
                Body::Trained(r) => {
                    v["job_cid"] = json!(r.job_cid);
                    v["claim_cid"] = json!(r.claim_cid);
                    v["kept"] = json!(r.kept);
                    v["reason"] = json!(r.reason);
                    v["loss_micro"] = json!(r.loss.map(|l| [l.before_micro, l.after_micro]));
                }
                Body::Verdict(d) => {
                    v["result_cid"] = json!(d.result_cid);
                    v["accepted"] = json!(d.accepted);
                    v["reason"] = json!(d.reason);
                }
                Body::Replay(r) => {
                    v["result_cid"] = json!(r.result_cid);
                    v["second_cid"] = json!(r.second_cid);
                    v["agrees"] = json!(r.agrees);
                    v["distance_micro"] = json!(r.distance_micro);
                }
                Body::Effect(x) => {
                    v["result_cid"] = json!(x.result_cid);
                    v["adapter_cid"] = json!(x.adapter_cid);
                    v["improved"] = json!(x.improved);
                }
            }
            v
        })
        .collect();
    Ok(json!({"signers": l.chains(), "records": records, "skipped_files": store.skipped}))
}

fn lineage(a: &Args) -> Out {
    let [cid] = &a.pos[..] else {
        return Err(Failed::Usage);
    };
    let store = a.store()?;
    let steps: Vec<Value> = store
        .ledger
        .lineage(cid)
        .iter()
        .map(|(e, p)| {
            json!({"plan_cid": e.cid, "teacher": p.teacher, "student": p.student, "axis": p.axis,
                   "duties": p.duties})
        })
        .collect();
    Ok(json!({"cid": cid, "generations": steps.len(), "steps": steps}))
}

fn import(a: &Args) -> Out {
    if a.pos.is_empty() {
        return Err(Failed::Usage);
    }
    let mut store = a.store()?;
    let (mut new, mut refused) = (0, Vec::new());
    let mut forks = Vec::new();
    for p in &a.pos {
        let got = read_record(Path::new(p)).and_then(|b| store.import(&b));
        match got {
            Ok((_, nexus_distil::ledger::Added::New)) => new += 1,
            Ok((_, nexus_distil::ledger::Added::Forked(f))) => forks.push(f),
            Ok(_) => {}
            Err(code) => refused.push(json!({"file": p, "reason": code})),
        }
    }
    Ok(json!({"new": new, "forks": forks, "refused": refused, "signers": store.ledger.chains()}))
}

fn export(a: &Args) -> Out {
    let store = a.store()?;
    let dir = Path::new(a.req("--out-dir")?);
    std::fs::create_dir_all(dir).map_err(|_| "out_unwritable")?;
    let mut n = 0;
    for e in store.ledger.counted() {
        let path = dir.join(format!("{}.json", e.cid));
        if path.exists() {
            continue; // the name is the content id, so an existing file is the same record
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut f| f.write_all(&store.bytes(&e.cid).unwrap_or_default()))
            .map_err(|_| "out_unwritable")?;
        n += 1;
    }
    Ok(json!({"written": n}))
}

fn job(a: &Args) -> Out {
    let [spec] = &a.pos[..] else {
        return Err(Failed::Usage);
    };
    let spec: LoraJob = read_json(spec)?;
    let mut store = a.store()?;
    let cid = append(a, &mut store, &Body::Job(spec))?;
    Ok(json!({"job_cid": cid}))
}

fn pilot(a: &Args) -> Out {
    if a.pos.is_empty() {
        return Err(Failed::Usage);
    }
    let mut runs = Vec::new();
    for p in &a.pos {
        let r: Run = read_json(p)?;
        r.check()?;
        runs.push(r);
    }
    let best = best_pilot(&runs)?;
    Ok(json!({
        "best": best.map(|i| &a.pos[i]),
        "teacher_base": best.map(|i| &runs[i].teacher_base),
    }))
}

fn questions(path: &str) -> Result<Vec<(usize, String)>, Failed> {
    let bytes = read_capped(Path::new(path), MAX_JSONL)?;
    let text = String::from_utf8(bytes).map_err(|_| "not_utf8")?;
    Ok(read_questions(&text)?)
}

fn overlap(a: &Args) -> Out {
    let mut items = Items::default();
    let bench = questions(a.req("--items")?)?;
    for (_, t) in &bench {
        items.add(t)?;
    }
    let rows = questions(a.req("--prompts")?)?;
    let hits = overlapping(&items, rows.iter().map(|(_, t)| t.as_str()))?;
    let lines: BTreeSet<usize> = hits.iter().map(|&i| rows[i].0).collect();
    if !lines.is_empty() {
        println!("{}", json!({"clean": false, "lines": lines}));
        return Err("training_repeats_benchmark".into());
    }
    Ok(json!({"clean": true, "items": bench.len(), "prompts": rows.len()}))
}

/// `answer-rows`: held-out rows a lesson's answer check needs before a true gain of `--gain-percent` points shows as
/// `better`. Decide the number before the lesson, then pass it as `--check-answers`.
///
/// Security: three small numbers from the command line, range-checked in `answers::rows_needed` (CWE-20). Reads and
/// writes nothing.
fn answer_rows(a: &Args) -> Out {
    let percent = |k: &str| -> Result<Option<u32>, Failed> {
        a.get(k)
            .map(|v| v.parse::<u32>().map_err(|_| Failed::Usage))
            .transpose()
    };
    let gain = percent("--gain-percent")?.ok_or(Failed::Usage)?;
    let power = percent("--power")?.unwrap_or(80);
    // Saturating: an absurd number is refused by the range check, not wrapped around.
    let rows = |differ: u32| rows_needed(gain.saturating_mul(10), differ.saturating_mul(10), power);
    let mut out = json!({
        "gain_percent": gain,
        "power_percent": power,
        "rule": "better = Wilson 95 % bound above one half on the changed answers, at least 6 of them, at least 100 rows, gain of at least 2 %",
    });
    match percent("--differ-percent")? {
        Some(differ) => {
            out["differ_percent"] = json!(differ);
            out["rows"] = json!(rows(differ)?);
        }
        // How many answers change is not known before the lesson: show the usual range and let the person choose.
        None => {
            let mut table = serde_json::Map::new();
            for differ in [15, 25, 35] {
                if differ >= gain {
                    table.insert(differ.to_string(), json!(rows(differ)?));
                }
            }
            if table.is_empty() {
                table.insert(gain.to_string(), json!(rows(gain)?));
            }
            out["rows_by_differ_percent"] = Value::Object(table);
        }
    }
    Ok(out)
}

/// A whole number option inside `range`; anything else is a usage error.
fn number(
    a: &Args,
    k: &str,
    default: u64,
    range: std::ops::RangeInclusive<u64>,
) -> Result<u64, Failed> {
    let n = match a.get(k) {
        Some(v) => v.parse::<u64>().map_err(|_| Failed::Usage)?,
        None => default,
    };
    range.contains(&n).then_some(n).ok_or(Failed::Usage)
}

/// The one positional argument of the data commands: the signed job record file.
fn job_record(a: &Args) -> Result<Vec<u8>, Failed> {
    let [job] = &a.pos[..] else {
        return Err(Failed::Usage);
    };
    Ok(read_record(Path::new(job))?)
}

/// Provider: shows this machine's data key statement, making the key on first use (`--new` replaces it).
fn data_key(a: &Args) -> Out {
    let dir = Path::new(a.req("--key-dir")?);
    let days = number(
        a,
        "--days",
        u64::from(handover::DEFAULT_KEY_DAYS),
        1..=u64::from(handover::MAX_KEY_DAYS),
    )?;
    let (ed, pq) = keys::load(dir, a.has("--pq"))?;
    let now = now_utc();
    let k = handover::local_key(
        dir,
        &ed,
        pq.as_ref(),
        &now,
        days as u32,
        a.has("--new"),
        a.policy(),
    )?;
    let valid = nexus_bench::decentral::unix_secs(&now).is_some_and(|t| k.statement.valid_at(t));
    // SECURITY: only public values are printed: ids, the signing key and a path (CWE-532).
    Ok(json!({
        "data_key": k.statement.cid,
        "signer": k.statement.signer,
        "statement": dir.join(handover::DATA_KEY_STATEMENT).display().to_string(),
        "created": k.created,
        "expires_at": k.statement.body.expires_at,
        "valid_now": valid,
    }))
}

/// Requester: seals the data of a job to one provider's data key.
fn data_seal(a: &Args) -> Out {
    let job = job_record(a)?;
    let (data, to, out) = (a.req("--data")?, a.req("--to")?, a.req("--out")?);
    let dir = Path::new(a.req("--key-dir")?);
    // SECURITY: data leaves this machine only on the person's own yes, given for this command (NIST AC-4, CWE-200).
    // The job record already names who may have it; this switch is the moment of release.
    if !a.has("--release-yes") {
        return Err("release_needs_yes".into());
    }
    let statement = read_record(Path::new(to))?;
    let (ed, pq) = keys::load(dir, a.has("--pq"))?;
    let r = handover::seal_file(
        &job,
        &statement,
        Path::new(data),
        Path::new(out),
        &ed,
        pq.as_ref(),
        &now_utc(),
        a.policy(),
    )?;
    let mut v = serde_json::to_value(r).map_err(|_| "encode_failed")?;
    v["package"] = json!(out);
    v["warning"] = json!(DATA_WARNING);
    Ok(v)
}

/// The job in the first argument, the claims of providers in the others, and the requester's rules.
struct Offered {
    job: Vec<u8>,
    offers: Offers,
    rules: Rules,
}

fn offered(a: &Args) -> Result<Offered, Failed> {
    let (job_file, folders) = a.pos.split_first().ok_or(Failed::Usage)?;
    if folders.is_empty() {
        return Err(Failed::Usage);
    }
    let job = read_record(Path::new(job_file))?;
    let mut believed = a.keys("--believe")?;
    if let Some(dir) = a.get("--key-dir") {
        believed.insert(handover::key_hex(&keys::load(Path::new(dir), false)?.0));
    }
    let rules = Rules {
        believed,
        measurers: a.keys("--admitted")?,
        providers: a
            .has("--providers")
            .then(|| a.keys("--providers"))
            .transpose()?,
        again: a.has("--again"),
    };
    // A record that is no job is refused with its own code when the choice is made.
    let job_cid = nexus_distil::record::open(&job, a.policy()).map_or(String::new(), |e| e.cid);
    let mut from: Vec<PathBuf> = Vec::new();
    for f in folders {
        // The name is what the person typed, on their own screen.
        if std::fs::symlink_metadata(f).is_err() {
            let why = format!("unreadable: {f} (a folder that a provider sent back)");
            return Err(why.into());
        }
        let dir = job_folder(Path::new(f), &job_cid);
        // `p2pai train fetch` makes one folder per claim, so a folder of such folders is read as well.
        // SECURITY: one level down, and no more folders than claims are judged (CWE-400).
        from.extend(
            std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .filter_map(|e| Some(e.ok()?.path()))
                .filter(|p| p.join("claim.json").is_file())
                .take(MAX_CLAIMS + 1),
        );
        from.push(dir);
    }
    Ok(Offered {
        job,
        offers: Offers::load(&from, a.policy())?,
        rules,
    })
}

/// Requester: who would get the data of a job, and why the others would not. Changes nothing.
fn claims(a: &Args) -> Out {
    let o = offered(a)?;
    let store = a.store()?;
    let entry = nexus_distil::record::open(&o.job, a.policy())?;
    let now = nexus_bench::decentral::unix_secs(&now_utc()).ok_or("bad_clock")?;
    let (chosen, refused) = o.offers.choose(&entry, &store.ledger, &o.rules, now);
    let (pick, why) = match chosen {
        Ok(c) => (Some(c.pick), None),
        Err(e) => (None, Some(e)),
    };
    Ok(json!({"pick": pick, "none_because": why, "refused": refused}))
}

/// Decides by a draw whether an accepted result is trained again on another machine, and signs that second job.
fn repeat(a: &Args) -> Out {
    let [cid] = &a.pos[..] else {
        return Err(Failed::Usage);
    };
    let share = a
        .get("--share-permille")
        .map(|s| s.parse::<u32>().ok().filter(|n| *n <= 1000))
        .map(|n| n.ok_or(Failed::Usage))
        .transpose()?;
    let (ed, _) = keys::load(Path::new(a.req("--key-dir")?), false)?;
    let mut store = a.store()?;
    let now = nexus_bench::decentral::unix_secs(&now_utc()).ok_or("bad_clock")?;
    let r = replay::repeat(&store.ledger, cid, &ed, share, now)?;
    let job_cid = r
        .job
        .map(|j| append(a, &mut store, &Body::Job(j)))
        .transpose()?;
    Ok(
        json!({"provider": r.provider, "share_permille": r.share_permille, "drawn": r.drawn, "job_cid": job_cid}),
    )
}

/// Requester: chooses the provider, seals the data to its key and keeps its claim in the ledger.
fn release(a: &Args) -> Out {
    let (data, out) = (a.req("--data")?, a.req("--out")?);
    let dir = Path::new(a.req("--key-dir")?);
    // SECURITY: the person's own yes, given for this command, is the moment of release (NIST AC-4, CWE-200).
    if !a.has("--release-yes") {
        return Err("release_needs_yes".into());
    }
    let o = offered(a)?;
    let (ed, pq) = keys::load(dir, a.has("--pq"))?;
    let sent = o.offers.release(
        &Parcel {
            job: &o.job,
            agreed: None,
            data: Path::new(data),
            out: Path::new(out),
        },
        &mut a.store()?,
        &o.rules,
        (&ed, pq.as_ref()),
        &now_utc(),
        a.policy(),
    )?;
    let mut v = serde_json::to_value(sent.receipt).map_err(|_| "encode_failed")?;
    v["package"] = json!(out);
    v["pick"] = json!(sent.pick);
    v["refused"] = json!(sent.refused);
    v["warning"] = json!(DATA_WARNING);
    Ok(v)
}

/// Provider: opens a package into a new owner-only file.
fn data_open(a: &Args) -> Out {
    let job = job_record(a)?;
    let (package, out) = (a.req("--package")?, a.req("--out")?);
    let dir = Path::new(a.req("--key-dir")?);
    let max_mb = number(
        a,
        "--max-mb",
        handover::DEFAULT_MAX_BYTES >> 20,
        1..=MAX_OPEN_MB,
    )?;
    let (ed, _) = keys::load(dir, false)?;
    let local = handover::load_local(dir, &ed, a.policy())?;
    let r = handover::open_file(
        &job,
        Path::new(package),
        &local,
        &handover::key_hex(&ed),
        Path::new(out),
        max_mb << 20,
        &now_utc(),
        a.policy(),
    )?;
    let mut v = serde_json::to_value(r).map_err(|_| "encode_failed")?;
    v["data"] = json!(out);
    Ok(v)
}

/// Provider, after the job: overwrites and removes the plain data of a job.
fn data_wipe(a: &Args) -> Out {
    let job = job_record(a)?;
    let n = handover::wipe_file(&job, Path::new(a.req("--file")?), a.policy())?;
    Ok(json!({
        "removed_bytes": n,
        "note": "best effort: copies in snapshots, backups or on flash storage can survive an overwrite",
    }))
}

fn main() {
    let mut raw = std::env::args().skip(1);
    let cmd = raw.next().unwrap_or_default();
    let done = Args::parse(raw).and_then(|a| match cmd.as_str() {
        "pairs" => pairs(&a),
        "plan" => plan(&a),
        "pilot" => pilot(&a),
        "result" => result(&a),
        "check" => check(&a),
        "effect" => effect(&a),
        "audit" => audit(&a),
        "job" => job(&a),
        "claims" => claims(&a),
        "release" => release(&a),
        "repeat" => repeat(&a),
        "share" => share(&a),
        "show" => show(&a),
        "lineage" => lineage(&a),
        "import" => import(&a),
        "export" => export(&a),
        "overlap" => overlap(&a),
        "answer-rows" => answer_rows(&a),
        "data-key" => data_key(&a),
        "data-seal" => data_seal(&a),
        "data-open" => data_open(&a),
        "data-wipe" => data_wipe(&a),
        _ => Err(Failed::Usage),
    });
    match done {
        Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
        Err(Failed::Usage) => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
        Err(Failed::Code(c)) => {
            // SECURITY: a fixed code, never file contents or key bytes (CWE-209, CWE-532).
            eprintln!("error: {c}");
            std::process::exit(1)
        }
    }
}
