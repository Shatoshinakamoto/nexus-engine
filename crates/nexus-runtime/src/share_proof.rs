//! File: crates/nexus-runtime/src/share_proof.rs
//!
//! Security summary: CWE-20, CWE-209, CWE-345, CWE-347, CWE-400, CWE-451, NIST SI-7, SI-10, AU-10 (details below).
//!
//! Purpose: what the signed records inside a community package say (community sharing hub plan row CSH-28). A `lora` or
//! `model` package may carry `evidence/*.json`: benchmark results, distillation records, and the result and verdict of a
//! LoRA training job (plan row LTS-5), all about exactly its file.
//! This module reads them with the verifier of the crate that owns each format (nexus-bench, nexus-distil), decides
//! which ones count for this item, and hands plain numbers to the desktop and the command line.
//! `nexus_share::proof` holds the format rule that every package has to meet; this module says what the records mean.
//!
//! Route (management token): `GET /v1/nexus/swarm/share/proof?cid=<manifest CID>`. `share_routes::pack_checked` calls
//! [`check_source`] so that nobody publishes a record that a reader will refuse.
//!
//! Inputs/outputs and trust boundaries: the records come from strangers inside a stranger's package (UNTRUSTED). The
//! output is JSON made here from checked numbers and cleaned texts; the publisher's own words are never part of it.
//!
//! Security controls:
//! - Integrity (CWE-345, CWE-347, NIST SI-7, AU-10): every file must have the size and SHA-256 of the publisher's signed
//!   file list, and every record its own valid signature under the signature policy of this computer. A record counts
//!   only when it names the package's own file and, for a training run, the base model that the adapter states.
//! - No false confirmation (CWE-345, CWE-451): keys are free, so a second key is not a second person. A check of the
//!   trainer's own key or of the publisher's key never counts, one key has one vote, a disagreement stands, and the
//!   answer says apart how many of the agreeing keys are on the person's own list (`bench_known_keys`).
//! - Input validation (CWE-20, NIST SI-10): the address is parsed, texts lose control and direction characters, error
//!   codes are plain words, and a record that cannot be used is listed with its reason, never dropped silently.
//! - Resource limits (CWE-400): number and size of the records are capped before anything is read.
//! - Information disclosure (CWE-209): refusals are fixed codes without paths.
//!
//! Dependencies: nexus-share (package format), nexus-bench and nexus-distil (record formats), nexus-swarm (settings).
//! No new third-party package.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_bench::host::HostResult;
use nexus_bench::registry::{MetricKind, Registry};
use nexus_distil::claim::{LoraResult, LoraVerdict, Loss};
use nexus_distil::record::{open, Answers, Body, Check, Entry, Mode, Model, Outcome, Plan};
use nexus_pq_sign::hybrid::Policy;
use nexus_share::kinds::Kind;
use nexus_share::manifest::{Manifest, Verified};
use nexus_share::proof::{self, Format, Record};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::share_installed::{item_cid, signed_manifest, ItemFiles};
use crate::share_routes::share_dir;
use crate::share_use::shown_text;

/// Who signed a record, as far as this computer can tell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signer {
    /// Ed25519 key, lowercase hex.
    pub key: String,
    /// The same key signed the package: the publisher measured their own item.
    pub publisher: bool,
    /// The key is on the person's own list (`bench_known_keys` in `swarm.json`).
    pub known: bool,
}

/// One benchmark result about a file of the package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Score {
    /// Path of the record in the package.
    pub file: String,
    /// Path of the file it is about.
    pub about: String,
    pub benchmark: String,
    /// Title and unit from the built-in registry; absent for a benchmark that this version does not know.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// True for error measures, where a smaller value is the better one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lower_is_better: Option<bool>,
    /// Measured value and its interval, in millionths of the unit.
    pub value_micro: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub low_micro: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high_micro: Option<i64>,
    pub items: u32,
    /// How it was run, because the same model scores differently with other settings: worked examples in the prompt,
    /// the thinking setting, whether the model could use tools, and the program that asked the questions.
    pub shots: u32,
    pub thinking: String,
    pub tools: bool,
    pub harness: String,
    /// Hardware as the signer names it.
    pub hardware: String,
    pub created_at: String,
    pub signer: Signer,
}

/// Right answers on the same rows before and after a lesson.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnswersRow {
    pub n: u32,
    pub before: u32,
    pub after: u32,
    /// `better`, `worse`, `no_clear_difference` or `counts_only` (nexus-distil's own rule).
    pub verdict: &'static str,
}

/// Another key that measured a training result again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckRow {
    pub file: String,
    pub agrees: bool,
    pub loss_before_micro: i64,
    pub loss_after_micro: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answers: Option<AnswersRow>,
    pub hardware: String,
    pub created_at: String,
    pub signer: Signer,
}

/// A model that a training plan names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelRow {
    pub name: String,
    /// Licence as the plan states it (a claim).
    pub licence: String,
}

/// One training run that made the package's adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Training {
    pub file: String,
    pub about: String,
    /// `logits` or `answers`.
    pub mode: Mode,
    /// From the plan of the run, when the package holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub teacher: Option<ModelRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub student: Option<ModelRow>,
    pub train_rows: u64,
    pub heldout_rows: u64,
    /// Mean loss on rows that were not trained on, in millionths of a nat; smaller is better.
    pub loss_before_micro: i64,
    pub loss_after_micro: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answers: Option<AnswersRow>,
    /// True when the training text was searched for benchmark questions.
    pub overlap_checked: bool,
    /// True when the adapter states the exact base file and the run used it; false when the adapter states none.
    pub base_checked: bool,
    pub hardware: String,
    pub created_at: String,
    pub signer: Signer,
    /// Other keys whose own measurement agrees; how many of those are on the person's list; and how many disagree.
    pub agree: usize,
    pub agree_known: usize,
    pub disagree: usize,
    pub checks: Vec<CheckRow>,
}

/// A requester's own measurement of a training job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerdictRow {
    pub file: String,
    pub accepted: bool,
    /// `accepted`, or a code that says why not.
    pub reason: String,
    pub heldout_rows: u64,
    /// Absent when the adapter was refused before anything was measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_before_micro: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_after_micro: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answers: Option<AnswersRow>,
    pub created_at: String,
    pub signer: Signer,
}

/// One training job on another machine that made the package's adapter.
///
/// The job itself is not in a package, because it names machines and data. So this record cannot say which base model
/// or which rows were used, and the reader is told only what the provider measured and signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Service {
    pub file: String,
    pub about: String,
    /// Mean loss on the job's held-out rows, in millionths of a nat; smaller is better.
    pub loss_before_micro: i64,
    pub loss_after_micro: i64,
    pub hardware: String,
    pub created_at: String,
    pub signer: Signer,
    /// Other keys that accepted the result, how many of those are on the person's list, and how many refused it.
    pub accepted: usize,
    pub accepted_known: usize,
    pub refused: usize,
    pub verdicts: Vec<VerdictRow>,
}

/// A record of the package that does not count, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotCounted {
    pub file: String,
    pub code: String,
}

/// What the records of one package say.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub scores: Vec<Score>,
    pub trainings: Vec<Training>,
    pub services: Vec<Service>,
    pub not_counted: Vec<NotCounted>,
}

/// A record that passed the verifier of the crate that owns its format.
enum Opened {
    Score(Box<HostResult>),
    Distil(Box<Entry>),
}

/// Checks a record with the verifier of its owner.
///
/// # Errors
/// The codes of `nexus_bench::record::verify_result` and `nexus_distil::record::open`.
///
/// # Security
/// The verifiers repeat the arithmetic of a record (a kept run must pass the gate, `agrees` must follow from the
/// numbers), so a signature over numbers that do not add up is refused (CWE-345).
fn open_record(format: Format, bytes: &[u8], policy: Policy) -> Result<Opened, String> {
    match format {
        Format::Benchmark => HostResult::verify(bytes, policy).map(|r| Opened::Score(Box::new(r))),
        Format::Plan
        | Format::Training
        | Format::Check
        | Format::ServiceResult
        | Format::ServiceVerdict => open(bytes, policy).map(|e| Opened::Distil(Box::new(e))),
    }
}

/// `code` as an answer may show it: a plain word (CWE-117, CWE-209).
fn plain_code(code: &str) -> String {
    let word = code.split(':').next().unwrap_or_default();
    if (1..=64).contains(&word.len())
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        word.to_string()
    } else {
        "record_refused".into()
    }
}

/// SHA-256 of the exact base file that a `lora` package states, if it states one.
fn stated_base(compat: Option<&Value>) -> Option<&str> {
    compat?.pointer("/base/sha256")?.as_str()
}

fn answers_row(a: Option<&Answers>) -> Option<AnswersRow> {
    a.map(|a| AnswersRow {
        n: a.n,
        before: a.before,
        after: a.after,
        verdict: a.verdict(),
    })
}

fn model_row(m: &Model) -> ModelRow {
    ModelRow {
        name: shown_text(&m.name, false),
        licence: shown_text(&m.licence, false),
    }
}

/// Reads the records of one package.
///
/// * `m`, `publisher` - the verified manifest and the key that signed it.
/// * `texts` - path and bytes of every record file, as the signed file list names them.
/// * `known` - keys on the person's own list.
/// * `policy` - signature policy of this computer; a record that does not meet it does not count.
///
/// The answer keeps the order of the paths. Every record is in it once: as a score, a training run, a check of a run,
/// or in `not_counted`. A plan is told by its training run and has no row of its own.
pub fn read(
    m: &Manifest,
    publisher: &str,
    texts: &[(String, Vec<u8>)],
    known: &BTreeSet<String>,
    policy: Policy,
) -> Report {
    let mut out = Report::default();
    let refuse = |out: &mut Report, file: &str, code: &str| {
        out.not_counted.push(NotCounted {
            file: shown_text(file, false),
            code: plain_code(code),
        });
    };
    let signer = |key: &str| Signer {
        key: key.to_string(),
        publisher: key == publisher,
        known: known.contains(key),
    };
    let reg = Registry::builtin();
    let mut plans: BTreeMap<String, (Record, Plan)> = BTreeMap::new();
    let mut runs: Vec<(Record, Entry, Outcome, String)> = Vec::new();
    let mut checks: Vec<(Record, Entry, Check)> = Vec::new();
    let mut jobs: Vec<(Record, Entry, LoraResult, Loss, String)> = Vec::new();
    let mut verdicts: Vec<(Record, Entry, LoraVerdict)> = Vec::new();
    for (path, bytes) in texts {
        let opened = proof::parse(path, bytes)
            .and_then(|r| open_record(r.format, bytes, policy).map(|o| (r, o)));
        let (r, o) = match opened {
            Ok(x) => x,
            Err(code) => {
                refuse(&mut out, path, &code);
                continue;
            }
        };
        // SECURITY: the file a record is about is found by its content id in the signed file list (CWE-345).
        let about = r
            .about
            .as_deref()
            .and_then(|c| proof::subject(m.kind, &m.files, c))
            .map(str::to_string);
        match o {
            Opened::Score(s) => {
                let Some(about) = about else {
                    refuse(&mut out, path, "proof_of_another_file");
                    continue;
                };
                let rec = &s.result.record;
                let b = reg.get(&rec.benchmark);
                // SECURITY: a share of right answers is never below 0 or above 1; the record's own check does not know
                // the benchmark's measure (CWE-20).
                if b.is_some_and(|b| b.metric == MetricKind::Accuracy)
                    && !(0..=1_000_000).contains(&rec.value_micro)
                {
                    refuse(&mut out, path, "bad_value");
                    continue;
                }
                out.scores.push(Score {
                    file: r.path,
                    about,
                    benchmark: rec.benchmark.clone(),
                    title: b.map(|b| b.title.clone()),
                    unit: b.map(|b| b.unit.clone()),
                    lower_is_better: b.map(|b| b.metric == MetricKind::Error),
                    value_micro: rec.value_micro,
                    low_micro: rec.ci_low_micro,
                    high_micro: rec.ci_high_micro,
                    items: rec.n_items,
                    shots: rec.config.shots,
                    thinking: shown_text(&rec.config.thinking, false),
                    tools: rec.config.tools,
                    harness: shown_text(&rec.config.harness, false),
                    hardware: shown_text(&rec.hardware, false),
                    created_at: rec.created_at.clone(),
                    signer: signer(&s.result.producer_key),
                });
            }
            Opened::Distil(e) => match e.body.clone() {
                Body::Plan(p) => {
                    plans.insert(r.id.clone(), (r, p));
                }
                Body::Result(res) => match about {
                    Some(about) if m.kind == Kind::Lora => runs.push((r, *e, res, about)),
                    _ => refuse(&mut out, path, "proof_of_another_file"),
                },
                Body::Check(c) => checks.push((r, *e, c)),
                // The verifier of the format lets a kept result pass only with its loss, so `None` is a refused one.
                Body::Trained(t) => match (about, t.loss) {
                    (Some(about), Some(loss)) if m.kind == Kind::Lora => {
                        jobs.push((r, *e, t, loss, about));
                    }
                    _ => refuse(&mut out, path, "proof_of_another_file"),
                },
                Body::Verdict(v) => verdicts.push((r, *e, v)),
                // SECURITY: `proof::parse` lets none of these through. The other records of a training board (jobs,
                // claims and replays) and the effect of a lesson are named here so that a new kind is a decision.
                Body::Job(_) | Body::Claim(_) | Body::Replay(_) | Body::Effect(_) => {
                    refuse(&mut out, path, "unknown_format")
                }
            },
        }
    }

    let base = stated_base(m.compat.as_ref());
    let mut told: BTreeSet<String> = BTreeSet::new();
    for (r, e, res, about) in runs {
        let run = &res.run;
        // SECURITY: the numbers were measured on another base model than the one this adapter is for (CWE-345).
        if base.is_some_and(|b| b != run.student_base) {
            refuse(&mut out, &r.path, "other_base");
            continue;
        }
        let plan = plans.get(&res.plan_cid);
        if plan.is_some() {
            told.insert(res.plan_cid.clone());
        }
        let (mut rows, mut votes) = (Vec::new(), BTreeMap::<String, bool>::new());
        checks.retain(|(cr, ce, c)| {
            if c.result_cid != r.id {
                return true;
            }
            // SECURITY: the same rule as `nexus_distil::ledger::Ledger::confirmation`: never the trainer's own vote,
            // and only a check on the same held-out rows. The publisher has an interest too, so theirs does not
            // count either (CWE-345).
            if ce.key == e.key || ce.key == publisher {
                refuse(&mut out, &cr.path, "own_check");
            } else if c.heldout_sha256 != run.heldout_sha256 {
                refuse(&mut out, &cr.path, "other_rows");
            } else {
                // One vote per key; a disagreement stands.
                votes
                    .entry(ce.key.clone())
                    .and_modify(|v| *v &= c.agrees)
                    .or_insert(c.agrees);
                rows.push(CheckRow {
                    file: cr.path.clone(),
                    agrees: c.agrees,
                    loss_before_micro: c.loss_before_micro,
                    loss_after_micro: c.loss_after_micro,
                    answers: answers_row(c.answers.as_ref()),
                    hardware: shown_text(&c.hardware, false),
                    created_at: ce.chain.created_at.clone(),
                    signer: signer(&ce.key),
                });
            }
            false
        });
        let agree = votes.values().filter(|v| **v).count();
        out.trainings.push(Training {
            file: r.path,
            about,
            mode: run.mode,
            teacher: plan.map(|(_, p)| model_row(&p.teacher)),
            student: plan.map(|(_, p)| model_row(&p.student)),
            train_rows: run.train_rows,
            heldout_rows: run.heldout_rows,
            loss_before_micro: run.loss_before_micro,
            loss_after_micro: run.loss_after_micro,
            answers: answers_row(run.answers.as_ref()),
            overlap_checked: run.overlap_checked,
            base_checked: base.is_some(),
            hardware: shown_text(&run.hardware, false),
            created_at: e.chain.created_at.clone(),
            signer: signer(&e.key),
            agree,
            agree_known: votes
                .iter()
                .filter(|(k, v)| **v && known.contains(*k))
                .count(),
            disagree: votes.len() - agree,
            checks: rows,
        });
    }
    for (r, e, job, loss, about) in jobs {
        let (mut rows, mut votes) = (Vec::new(), BTreeMap::<String, bool>::new());
        verdicts.retain(|(vr, ve, v)| {
            if v.result_cid != r.id {
                return true;
            }
            // SECURITY: the provider can't accept their own work, and the publisher, who is often the requester, has an
            // interest in a good verdict. Neither is a second opinion (CWE-345).
            if ve.key == e.key || ve.key == publisher {
                refuse(&mut out, &vr.path, "own_check");
                return false;
            }
            // One vote per key; a refusal stands.
            votes
                .entry(ve.key.clone())
                .and_modify(|a| *a &= v.accepted)
                .or_insert(v.accepted);
            rows.push(VerdictRow {
                file: vr.path.clone(),
                accepted: v.accepted,
                reason: plain_code(&v.reason),
                heldout_rows: v.heldout_rows,
                loss_before_micro: v.loss.map(|l| l.before_micro),
                loss_after_micro: v.loss.map(|l| l.after_micro),
                answers: answers_row(v.answers.as_ref()),
                created_at: ve.chain.created_at.clone(),
                signer: signer(&ve.key),
            });
            false
        });
        let accepted = votes.values().filter(|v| **v).count();
        out.services.push(Service {
            file: r.path,
            about,
            loss_before_micro: loss.before_micro,
            loss_after_micro: loss.after_micro,
            hardware: shown_text(&job.hardware, false),
            created_at: e.chain.created_at.clone(),
            signer: signer(&e.key),
            accepted,
            accepted_known: votes
                .iter()
                .filter(|(k, v)| **v && known.contains(*k))
                .count(),
            refused: votes.len() - accepted,
            verdicts: rows,
        });
    }
    // A check, a verdict or a plan whose training is not here, or does not count itself, says nothing about this adapter.
    for path in checks
        .iter()
        .map(|(r, _, _)| &r.path)
        .chain(verdicts.iter().map(|(r, _, _)| &r.path))
    {
        refuse(&mut out, path, "run_not_counted");
    }
    for (id, (r, _)) in &plans {
        if !told.contains(id) {
            refuse(&mut out, &r.path, "run_not_counted");
        }
    }
    out.not_counted.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

/// Path and bytes of every record file of a listed item; `None` when the item is neither installed nor held as blocks.
///
/// # Errors
/// `too_many_proofs`, `proofs_too_big`, `files_changed`.
///
/// # Security
/// Number and sizes come from the signed file list and are checked before anything is read (CWE-400); every file must
/// have the signed size and hash (CWE-345).
fn record_files(swarm_dir: &Path, v: &Verified) -> Result<Option<Vec<(String, Vec<u8>)>>, String> {
    let m = &v.manifest;
    let files: Vec<_> = m
        .files
        .iter()
        .filter(|f| proof::allowed(m.kind) && proof::path_ok(&f.path))
        .collect();
    if files.len() > proof::MAX_RECORDS {
        return Err("too_many_proofs".into());
    }
    let sum = files.iter().try_fold(0u64, |s, f| s.checked_add(f.bytes));
    if sum.is_none_or(|s| s > proof::MAX_TOTAL) || files.iter().any(|f| f.bytes > proof::MAX_RECORD)
    {
        return Err("proofs_too_big".into());
    }
    if files.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let from = ItemFiles::of(swarm_dir, &v.manifest_cid.to_string());
    files
        .iter()
        .map(|f| {
            let b = from.read(f, proof::MAX_RECORD)?;
            Ok(b.map(|b| (f.path.clone(), b)))
        })
        .collect()
}

/// Keys on the person's own list, from `swarm.json`. No readable list means no known key (fail closed, CWE-636).
fn known_keys() -> BTreeSet<String> {
    crate::swarm_api::default_settings_path()
        .and_then(|p| nexus_swarm::settings::load(&p).ok())
        .map(|s| s.bench_known_keys.into_iter().collect())
        .unwrap_or_default()
}

/// What the records of the item `cid` say, as the route answers it; `None` when the item is not listed here.
///
/// # Errors
/// `bad_cid`, and the codes of [`record_files`] and of the signed manifest.
pub fn report(
    swarm_dir: &Path,
    cid: &str,
    known: &BTreeSet<String>,
    policy: Policy,
) -> Result<Option<Value>, String> {
    let cid = item_cid(cid).ok_or("bad_cid")?;
    let Some(signed) = signed_manifest(swarm_dir, &cid)? else {
        return Ok(None);
    };
    let v = &signed.v;
    let texts = record_files(swarm_dir, v)?;
    let r = texts
        .as_deref()
        .map(|t| read(&v.manifest, &v.publisher_key, t, known, policy))
        .unwrap_or_default();
    Ok(Some(json!({
        "cid": cid,
        "listed": proof::count(v.manifest.kind, &v.manifest.files),
        // False: the records are in a package that is not on this computer yet.
        "read": texts.is_some(),
        "scores": r.scores,
        "trainings": r.trainings,
        "services": r.services,
        "not_counted": r.not_counted,
    })))
}

/// Checks the records in a folder that is about to be published, with the same rules as every reader.
///
/// Whether a record is about a file of the folder is checked when the package is made (`nexus_share::publish::stage`).
///
/// # Errors
/// The codes of `nexus_share::proof::read_folder`; `bad_proof:<path>:<code>`; `proof_of_another_base:<path>`.
pub(crate) fn check_source(kind: Kind, src: &Path) -> Result<(), String> {
    if !proof::allowed(kind) || !src.join(proof::DIR).is_dir() {
        return Ok(());
    }
    let rep = nexus_share::kinds::check_content(kind, src)?;
    let base = stated_base(rep.compat.as_ref());
    for r in &rep.proofs {
        let path = r.path.split('/').fold(src.to_path_buf(), |p, s| p.join(s));
        let bytes = std::fs::read(path).map_err(|_| "read_failed")?;
        // The default policy: a reader may be stricter, but a record without a post-quantum signature is still one.
        let opened = open_record(r.format, &bytes, Policy::default())
            .map_err(|c| format!("bad_proof:{}:{}", r.path, plain_code(&c)))?;
        if let Opened::Distil(e) = opened {
            if let Body::Result(res) = &e.body {
                if base.is_some_and(|b| b != res.run.student_base) {
                    return Err(format!("proof_of_another_base:{}", r.path));
                }
            }
        }
    }
    Ok(())
}

/// Query of `GET /v1/nexus/swarm/share/proof`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofParams {
    /// The item's manifest CID.
    pub cid: String,
}

/// `GET /v1/nexus/swarm/share/proof?cid=` (management token): what the signed records of one listed or installed item
/// say. Reads only.
pub async fn handle_proof(Query(p): Query<ProofParams>) -> Response {
    let fail = |code: StatusCode, e: &str| -> Response {
        (code, Json(json!({"ok": false, "error": e}))).into_response()
    };
    // SECURITY: checked before the settings folder or a file is touched (CWE-20, CWE-22).
    if item_cid(&p.cid).is_none() {
        return fail(StatusCode::UNPROCESSABLE_ENTITY, "bad_cid");
    }
    let Some(swarm_dir) = share_dir() else {
        return fail(StatusCode::CONFLICT, "no settings folder");
    };
    let r = tokio::task::spawn_blocking(move || {
        report(&swarm_dir, &p.cid, &known_keys(), Policy::from_env())
    })
    .await
    .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(Some(mut v)) => {
            v["ok"] = json!(true);
            Json(v).into_response()
        }
        Ok(None) => fail(StatusCode::NOT_FOUND, "not_listed"),
        Err(e) => match e.as_str() {
            "files_changed" => fail(StatusCode::CONFLICT, "files_changed"),
            "too_many_proofs" | "proofs_too_big" => fail(StatusCode::UNPROCESSABLE_ENTITY, &e),
            // SECURITY: a fixed code; index and file details stay in the runtime (CWE-209).
            _ => fail(StatusCode::INTERNAL_SERVER_ERROR, "listing_unavailable"),
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};
    use crate::share_installed::{installed_dir, keep_manifest, Signed};
    use crate::share_routes::share_root;
    use nexus_bench::record::{ResultRecord, RunConfig, RESULT_FORMAT};
    use nexus_distil::licence::{Duty, Scope};
    use nexus_distil::record::{seal, Cited, Link, Reach, Run, Settings, Text};
    use nexus_pq_sign::hybrid;
    use nexus_share::canonical::canonical;
    use nexus_share::cid::{Cid, CODEC_RAW};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const PUBLISHER: u8 = 1;
    const TRAINER: u8 = 2;
    const CHECKER: u8 = 3;
    const T: &str = "2026-12-22T09:00:00Z";

    fn key(n: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[n; 32]).unwrap()
    }

    fn hex_key(n: u8) -> String {
        hex::encode(key(n).public_key().as_ref())
    }

    /// Content id of a record or of a file of one block.
    fn id(b: &[u8]) -> String {
        Cid::of(CODEC_RAW, b).to_string()
    }

    fn base() -> String {
        "bb".repeat(32)
    }

    /// An adapter file that states its base model (header only: nothing here loads the weights).
    pub(crate) fn adapter(base: Option<&str>) -> Vec<u8> {
        let nxu = json!({"kind": "lora_delta", "alpha_milli": 16_000, "base": {"arch": "qwen2", "sha256": base}});
        let half = |h: &str, shape: [u32; 2]| {
            (
                format!("model.layers.0.self_attn.q_proj.lora_{h}.weight"),
                json!({"dtype": "F32", "shape": shape, "data_offsets": [0, 0]}),
            )
        };
        let mut head = serde_json::Map::from_iter([half("A", [4, 64]), half("B", [64, 4])]);
        head.insert("__metadata__".into(), json!({"nxu": nxu.to_string()}));
        let head = Value::Object(head).to_string();
        [&(head.len() as u64).to_le_bytes()[..], head.as_bytes()].concat()
    }

    fn sealed(b: Body, signer: u8) -> Vec<u8> {
        let first = Link {
            seq: 0,
            prev: None,
            created_at: T.into(),
        };
        seal(&b, first, &key(signer), None).unwrap()
    }

    fn plan() -> Vec<u8> {
        let model = |n: &str| Model {
            cid: id(n.as_bytes()),
            name: n.into(),
            licence: "Apache-2.0".into(),
        };
        let p = Plan {
            teacher: model("Big teacher"),
            student: model("Small student"),
            signature: "t2t".into(),
            axis: "math".into(),
            reach: Reach::Local,
            evidence: vec![Cited {
                benchmark: "gsm8k".into(),
                items: 400,
                teacher_result: id(b"t"),
                student_result: id(b"s"),
            }],
            wins: 150,
            losses: 30,
            items: 400,
            gain_micro: 300_000,
            scope: Scope::Shareable,
            duties: vec![Duty::KeepAttribution],
            mode: Mode::Answers,
            generation: 1,
        };
        sealed(Body::Plan(p), TRAINER)
    }

    /// The record of a run that followed `plan` and made `adapter` for the base model `base`.
    fn training(plan: &[u8], adapter: &[u8], base: &str) -> Vec<u8> {
        let run = Run {
            mode: Mode::Answers,
            teacher_base: "aa".repeat(32),
            student_base: base.into(),
            train_sha256: "cc".repeat(32),
            heldout_sha256: "dd".repeat(32),
            train_rows: 800,
            heldout_rows: 100,
            settings: Settings {
                steps: 200,
                batch: 4,
                rank: 4,
                alpha_milli: 16_000,
                lr_nano: 100_000,
                max_seq: 256,
                seed: 1,
                top_k: 0,
                text: Some(Text::Teacher),
            },
            loss_before_micro: 2_000_000,
            loss_after_micro: 1_500_000,
            answers: Some(Answers {
                n: 100,
                before: 50,
                after: 62,
                wins: Some(15),
                losses: Some(3),
            }),
            kept: true,
            reason: "kept".into(),
            adapter_cid: Some(id(adapter)),
            overlap_checked: true,
            rows_removed: 0,
            hardware: "test cpu".into(),
            wall_ms: 1000,
        };
        let plan_cid = id(plan);
        sealed(Body::Result(Outcome { plan_cid, run }), TRAINER)
    }

    /// `signer` measured the run again: `better` says whether they saw a lower loss too.
    fn check(run: &[u8], signer: u8, better: bool, rows: &str) -> Vec<u8> {
        let c = Check {
            result_cid: id(run),
            heldout_sha256: rows.repeat(32),
            loss_before_micro: 2_000_000,
            loss_after_micro: if better { 1_510_000 } else { 2_100_000 },
            answers: None,
            agrees: better,
            // A direction character that would show the rest of the line backwards.
            hardware: "other \u{202e}cpu".into(),
        };
        sealed(Body::Check(c), signer)
    }

    /// The record of a training job that made `adapter`, signed by the provider that trained.
    fn job_result(adapter: &[u8]) -> Vec<u8> {
        let r = LoraResult {
            job_cid: id(b"job"),
            claim_cid: id(b"claim"),
            loss: Some(Loss {
                before_micro: 2_000_000,
                after_micro: 1_500_000,
            }),
            kept: true,
            reason: "kept".into(),
            adapter_cid: Some(id(adapter)),
            receipt_cid: Some(id(b"receipt")),
            data_wiped: true,
            hardware: "test \u{202e}cpu".into(),
            wall_ms: 1000,
        };
        sealed(Body::Trained(r), TRAINER)
    }

    /// `signer` judged the job's result; a refusal is one without any measurement.
    fn verdict(result: &[u8], signer: u8, accepted: bool) -> Vec<u8> {
        let v = LoraVerdict {
            result_cid: id(result),
            heldout_rows: if accepted { 100 } else { 0 },
            loss: accepted.then_some(Loss {
                before_micro: 2_010_000,
                after_micro: 1_520_000,
            }),
            answers: None,
            accepted,
            reason: if accepted { "accepted" } else { "bad_adapter" }.into(),
        };
        sealed(Body::Verdict(v), signer)
    }

    fn score(file: &[u8], signer: u8, value_micro: i64) -> Vec<u8> {
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: id(file),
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
            value_micro,
            ci_low_micro: Some(value_micro - 30_000),
            ci_high_micro: Some(value_micro + 30_000),
            n_items: 1319,
            item_scores_micro: vec![],
            hardware: "cpu-avx2-32g".into(),
            created_at: T.into(),
            usage: None,
            sig: None,
        };
        r.sign(&key(signer), None).unwrap()
    }

    /// `record` with `edit` applied and signed again by hand. The crates that own the formats refuse to seal numbers
    /// that do not add up; a dishonest signer has no such scruples.
    fn forged(record: &[u8], signer: u8, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(record).unwrap();
        v.as_object_mut().unwrap().remove("sig");
        edit(&mut v);
        let format = v["format"].as_str().unwrap().to_string();
        let s = hybrid::sign(&format, &key(signer), None, &canonical(&v).unwrap()).unwrap();
        v["sig"] = json!({"public_key": s.public_key, "signature": s.signature});
        canonical(&v).unwrap()
    }

    fn named(records: &[(&str, &Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
        records
            .iter()
            .map(|(n, b)| (format!("evidence/{n}.json"), (*b).clone()))
            .collect()
    }

    /// An installed adapter without records; the tests below hand the records over themselves.
    fn bare(d: &Scratch, adapter: &[u8]) -> Signed {
        let files: &[(&str, &[u8])] = &[("sql.nxu", adapter)];
        install(d, "key", Kind::Lora, "sql", "1.0.0", files)
    }

    /// Reasons by file name, as `name=code`.
    fn reasons(r: &Report) -> Vec<String> {
        r.not_counted
            .iter()
            .map(|n| {
                let name = n.file.strip_prefix("evidence/").unwrap();
                format!("{}={}", name.strip_suffix(".json").unwrap(), n.code)
            })
            .collect()
    }

    #[test]
    fn the_records_of_an_item_say_who_measured_what_and_who_checked_it_again() {
        let d = Scratch::new("proof-report");
        let a = adapter(Some(&base()));
        let p = plan();
        let run = training(&p, &a, &base());
        let again = check(&run, CHECKER, true, "dd");
        let bench = score(&a, TRAINER, 480_000);
        let files: [(&str, &[u8]); 5] = [
            ("sql.nxu", &a),
            ("evidence/plan.json", &p),
            ("evidence/run.json", &run),
            ("evidence/check.json", &again),
            ("evidence/score.json", &bench),
        ];
        let item = install(&d, "key", Kind::Lora, "sql", "1.0.0", &files);
        let cid = item.v.manifest_cid.to_string();
        let ask = |known: &BTreeSet<String>| report(&d.0, &cid, known, Policy::default());
        assert_eq!(ask(&BTreeSet::new()), Ok(None), "not listed yet");
        keep_manifest(&d.0, &item.bytes).unwrap();

        let r = ask(&BTreeSet::new()).unwrap().unwrap();
        assert_eq!((&r["listed"], &r["read"]), (&json!(4), &json!(true)));
        assert_eq!(r["not_counted"], json!([]));
        let s = &r["scores"][0];
        assert_eq!(s["file"], "evidence/score.json");
        assert_eq!(s["about"], "sql.nxu");
        assert_eq!(
            (&s["value_micro"], &s["items"]),
            (&json!(480_000), &json!(1319))
        );
        assert_eq!((&s["shots"], &s["thinking"]), (&json!(5), &json!("off")));
        assert_eq!(
            (&s["unit"], &s["lower_is_better"]),
            (&json!("fraction"), &json!(false))
        );
        assert_eq!(
            s["signer"],
            json!({"key": hex_key(TRAINER), "publisher": false, "known": false})
        );
        let t = &r["trainings"][0];
        assert_eq!(
            t["teacher"],
            json!({"name": "Big teacher", "licence": "Apache-2.0"})
        );
        assert_eq!(t["student"]["name"], "Small student");
        assert_eq!(t["base_checked"], true);
        assert_eq!(
            t["answers"],
            json!({"n": 100, "before": 50, "after": 62, "verdict": "better"})
        );
        assert_eq!(
            (&t["agree"], &t["agree_known"], &t["disagree"]),
            (&json!(1), &json!(0), &json!(0))
        );
        // SECURITY: the signer's text cannot turn the line around (CWE-451).
        assert_eq!(t["checks"][0]["hardware"], "other cpu");
        // SECURITY: the name that the signer gave the model is not part of the answer (CWE-451): only the file counts.
        assert!(!r.to_string().contains("best model of all"));

        // A key that the person put on their own list is told apart.
        let r = ask(&BTreeSet::from([hex_key(CHECKER)])).unwrap().unwrap();
        let t = &r["trainings"][0];
        assert_eq!((&t["agree"], &t["agree_known"]), (&json!(1), &json!(1)));
        assert_eq!(t["checks"][0]["signer"]["known"], true);
        assert_eq!(t["signer"]["known"], false);
    }

    #[test]
    fn nobody_confirms_their_own_work() {
        let d = Scratch::new("proof-votes");
        let a = adapter(Some(&base()));
        let m = bare(&d, &a).v.manifest;
        let (p, publisher) = (plan(), hex_key(PUBLISHER));
        let run = training(&p, &a, &base());
        let told = |checks: &[(&str, &Vec<u8>)]| {
            let mut all = vec![("plan", &p), ("run", &run)];
            all.extend_from_slice(checks);
            let r = read(
                &m,
                &publisher,
                &named(&all),
                &BTreeSet::new(),
                Policy::default(),
            );
            let t = &r.trainings[0];
            (t.agree, t.disagree, t.checks.len(), reasons(&r))
        };
        let by = |signer: u8, better: bool| check(&run, signer, better, "dd");
        let none: Vec<String> = vec![];

        assert_eq!(told(&[]), (0, 0, 0, none.clone()));
        // Neither the trainer nor the publisher is another pair of eyes; other rows are another measurement.
        let (own, theirs) = (by(TRAINER, true), by(PUBLISHER, true));
        let rows = check(&run, CHECKER, true, "ee");
        assert_eq!(
            told(&[("own", &own), ("publisher", &theirs), ("rows", &rows)]),
            (
                0,
                0,
                0,
                vec![
                    "own=own_check".into(),
                    "publisher=own_check".into(),
                    "rows=other_rows".into()
                ]
            )
        );
        // One key has one vote, and its disagreement stands, whatever the order of the files.
        let (yes, no, other) = (by(CHECKER, true), by(CHECKER, false), by(4, true));
        assert_eq!(told(&[("a", &yes), ("b", &no)]), (0, 1, 2, none.clone()));
        assert_eq!(told(&[("a", &no), ("b", &yes)]), (0, 1, 2, none.clone()));
        assert_eq!(told(&[("a", &yes), ("b", &other)]), (2, 0, 2, none));
    }

    #[test]
    fn a_training_job_counts_and_only_another_key_accepts_it() {
        let d = Scratch::new("proof-job");
        let a = adapter(Some(&base()));
        let m = bare(&d, &a).v.manifest;
        let (job, publisher) = (job_result(&a), hex_key(PUBLISHER));
        let known = BTreeSet::from([hex_key(CHECKER)]);
        let tell = |records: &[(&str, &Vec<u8>)]| {
            read(&m, &publisher, &named(records), &known, Policy::default())
        };
        let by = |signer: u8, accepted: bool| verdict(&job, signer, accepted);

        let good = by(CHECKER, true);
        let r = tell(&[("job", &job), ("verdict", &good)]);
        assert_eq!((r.trainings.len(), reasons(&r)), (0, vec![]));
        let s = &r.services[0];
        assert_eq!(s.about, "sql.nxu");
        assert_eq!(
            (s.loss_before_micro, s.loss_after_micro),
            (2_000_000, 1_500_000)
        );
        assert_eq!((s.accepted, s.accepted_known, s.refused), (1, 1, 0));
        // SECURITY: the signer's text cannot turn the line around (CWE-451).
        assert_eq!(s.hardware, "test cpu");
        assert_eq!(s.verdicts[0].loss_after_micro, Some(1_520_000));
        // SECURITY: the ids of the job and of its claim are not told: they lead to the machines and the data (CWE-200).
        let told = serde_json::to_string(&r).unwrap();
        assert!(!told.contains(&id(b"job")) && !told.contains(&id(b"claim")));

        // Neither the provider nor the publisher, who is often the requester, is a second opinion.
        let (own, theirs) = (by(TRAINER, true), by(PUBLISHER, true));
        let r = tell(&[("job", &job), ("own", &own), ("publisher", &theirs)]);
        assert_eq!(
            (r.services[0].accepted, r.services[0].verdicts.len()),
            (0, 0)
        );
        assert_eq!(reasons(&r), ["own=own_check", "publisher=own_check"]);

        // One key has one vote, and its refusal stands, whatever the order of the files.
        let no = by(CHECKER, false);
        for order in [[("a", &good), ("b", &no)], [("a", &no), ("b", &good)]] {
            let r = tell(&[("job", &job), order[0], order[1]]);
            assert_eq!((r.services[0].accepted, r.services[0].refused), (0, 1));
        }

        // A verdict alone, the job of another adapter, and numbers that do not add up.
        let r = tell(&[("verdict", &good)]);
        assert_eq!(reasons(&r), ["verdict=run_not_counted"]);
        let other = job_result(b"another adapter");
        let r = tell(&[("job", &other)]);
        assert_eq!(reasons(&r), ["job=proof_of_another_file"]);
        let bad = forged(&job, TRAINER, |v| {
            v["body"]["loss"]["after_micro"] = json!(1_999_000);
        });
        let r = tell(&[("job", &bad)]);
        assert_eq!(
            (r.services.len(), reasons(&r)),
            (0, vec!["job=gate_not_passed".into()])
        );
    }

    #[test]
    fn records_that_do_not_hold_are_listed_with_their_reason() {
        let d = Scratch::new("proof-refused");
        let a = adapter(Some(&base()));
        let m = bare(&d, &a).v.manifest;
        let (p, publisher) = (plan(), hex_key(PUBLISHER));
        let good = training(&p, &a, &base());
        let tell = |records: &[(&str, &Vec<u8>)], policy: Policy| {
            let r = read(&m, &publisher, &named(records), &BTreeSet::new(), policy);
            (r.scores.len(), r.trainings.len(), reasons(&r))
        };
        let refused = |records: &[(&str, &Vec<u8>)]| {
            let (scores, trainings, why) = tell(records, Policy::default());
            assert_eq!((scores, trainings), (0, 0), "{why:?}");
            why
        };

        // A right signature over numbers that do not add up. Without the run its plan and its check say nothing.
        let bad = forged(&good, TRAINER, |v| {
            v["body"]["run"]["loss_after_micro"] = json!(1_999_000);
        });
        let of_bad = check(&bad, CHECKER, true, "dd");
        assert_eq!(
            refused(&[("check", &of_bad), ("plan", &p), ("run", &bad)]),
            [
                "check=run_not_counted",
                "plan=run_not_counted",
                "run=gate_not_passed"
            ]
        );
        // The numbers of a run on another base model than the one this adapter is for.
        let elsewhere = training(&p, &a, &"99".repeat(32));
        assert_eq!(refused(&[("run", &elsewhere)]), ["run=other_base"]);
        // Good results of something else; a share of right answers above all answers; text that is no record.
        let other = score(b"another file", TRAINER, 990_000);
        let much = score(&a, TRAINER, 1_500_000);
        let note = b"Beats every model.".to_vec();
        assert_eq!(
            refused(&[("much", &much), ("note", &note), ("other", &other)]),
            [
                "much=bad_value",
                "note=bad_json",
                "other=proof_of_another_file"
            ]
        );
        // A record keeps its place in the answer when this computer asks for post-quantum signatures.
        let strict = Policy { require_pq: true };
        let bench = score(&a, TRAINER, 480_000);
        assert_eq!(
            tell(&[("run", &good), ("score", &bench)], strict),
            (
                0,
                0,
                vec!["run=pq_required".into(), "score=pq_required".into()]
            )
        );
        assert_eq!(
            tell(&[("run", &good), ("score", &bench)], Policy::default()),
            (1, 1, vec![])
        );
    }

    #[test]
    fn an_adapter_that_states_no_base_says_so() {
        let d = Scratch::new("proof-no-base");
        let a = adapter(None);
        let m = bare(&d, &a).v.manifest;
        let run = training(&plan(), &a, &base());
        let r = read(
            &m,
            &hex_key(PUBLISHER),
            &named(&[("run", &run)]),
            &BTreeSet::new(),
            Policy::default(),
        );
        // The run counts, because it made exactly this file; the reader learns that the base was not compared.
        assert!(!r.trainings[0].base_checked);
        // Without the plan there is no name of the teacher to show.
        assert_eq!(r.trainings[0].teacher, None);
    }

    #[test]
    fn records_are_read_from_the_checked_files_only() {
        let d = Scratch::new("proof-files");
        let a = adapter(Some(&base()));
        let bench = score(&a, TRAINER, 480_000);
        let files: [(&str, &[u8]); 2] = [("sql.nxu", &a), ("evidence/score.json", &bench)];
        let item = install(&d, "key", Kind::Lora, "sql", "1.0.0", &files);
        let cid = item.v.manifest_cid.to_string();
        keep_manifest(&d.0, &item.bytes).unwrap();
        let ask = || report(&d.0, &cid, &BTreeSet::new(), Policy::default());
        assert_eq!(ask().unwrap().unwrap()["scores"][0]["about"], "sql.nxu");

        // SECURITY: a file that is no longer the signed one is not read, however good its own signature is (CWE-345).
        let dir = installed_dir(&share_root(&d.0), &cid);
        let better = score(&a, TRAINER, 990_000);
        std::fs::write(dir.join("evidence/score.json"), better).unwrap();
        assert_eq!(ask().unwrap_err(), "files_changed");

        // An item that is only listed: the number of records is known, what they say is not.
        std::fs::remove_dir_all(&dir).unwrap();
        let r = ask().unwrap().unwrap();
        assert_eq!((&r["listed"], &r["read"]), (&json!(1), &json!(false)));
        assert_eq!(r["scores"], json!([]));
        assert!(!crate::share_node::store_dir(&d.0).exists());

        // An item that this computer passes on is held as blocks, and its records can be read there.
        let package = std::fs::read_dir(&d.0)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.join("content.car").is_file())
            .unwrap();
        let store = crate::share_node::open_store(&d.0, 1 << 20).unwrap();
        crate::share_node::seed_package(store.as_ref(), &package).unwrap();
        drop(store);
        let r = ask().unwrap().unwrap();
        assert_eq!(r["read"], true);
        assert_eq!(r["scores"][0]["value_micro"], 480_000);

        for bad in ["", "..", "../x", &cid.to_uppercase()] {
            let r = report(&d.0, bad, &BTreeSet::new(), Policy::default());
            assert_eq!(r.unwrap_err(), "bad_cid", "{bad}");
        }
    }

    #[test]
    fn a_record_that_readers_refuse_is_not_published() {
        let d = Scratch::new("proof-source");
        let src = d.0.join("folder");
        let evidence = src.join("evidence");
        std::fs::create_dir_all(&evidence).unwrap();
        let a = adapter(Some(&base()));
        std::fs::write(src.join("sql.nxu"), &a).unwrap();
        let p = plan();
        let good = training(&p, &a, &base());
        let put = |b: &[u8]| std::fs::write(evidence.join("run.json"), b).unwrap();
        put(&good);
        std::fs::write(evidence.join("plan.json"), &p).unwrap();
        assert_eq!(check_source(Kind::Lora, &src), Ok(()));

        put(&training(&p, &a, &"99".repeat(32)));
        assert_eq!(
            check_source(Kind::Lora, &src).unwrap_err(),
            "proof_of_another_base:evidence/run.json"
        );
        put(&forged(&good, TRAINER, |v| {
            v["body"]["run"]["answers"]["after"] = json!(99);
        }));
        assert_eq!(
            check_source(Kind::Lora, &src).unwrap_err(),
            "bad_proof:evidence/run.json:bad_answers"
        );
        // The rules of the package format come first.
        put(b"{}");
        assert_eq!(
            check_source(Kind::Lora, &src).unwrap_err(),
            "bad_proof:evidence/run.json:unknown_format"
        );
        // Kinds without records, and folders without any, are left to the package checks.
        assert_eq!(check_source(Kind::Prompt, &src), Ok(()));
        std::fs::remove_dir_all(&evidence).unwrap();
        assert_eq!(check_source(Kind::Lora, &src), Ok(()));
    }
}
