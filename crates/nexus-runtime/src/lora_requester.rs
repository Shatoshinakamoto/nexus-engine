//! File: crates/nexus-runtime/src/lora_requester.rs
//!
//! Purpose: the requester side of the LoRA training service (plan row LTS-4, docs/roadmap/
//! AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md section 6.3): checks what a provider sent back for a job, measures the
//! adapter on rows the provider never saw, and accepts it only when it passes the same gate as an own lesson.
//! `nexus-runtime lora-accept` runs it.
//!
//! Inputs: the provider's outbox folder (UNTRUSTED), the own job record, base model, sent data and held-out rows.
//! Outputs: a signed verdict in the own ledger and, only when accepted, a copy of the adapter. It stays switched off.
//!
//! Security (CWE and NIST references):
//!  - CWE-345 / NIST SI-7: result, adapter and receipt must belong together by signature and content id, the adapter must
//!    fit the own base model and the ordered settings, and the provider's own numbers are never used.
//!  - Held-out rows that were in the sent data are refused, so a provider cannot be good at the check by knowing it.
//!  - CWE-20 / CWE-400: file sizes and rows are capped; the update goes through the runtime's verifier (sizes, shapes,
//!    finite values, largest change) before a tensor is used.
//!  - NIST AU-10: a refusal is signed as well; providers are later chosen by these verdicts.
//!
//! Dependencies: `nxu`, `replay_receipt`, `lora_train` (loss), `distil_job` (answers), `nexus-distil` (records).

use std::path::{Path, PathBuf};

use serde::Serialize;

use nexus_distil::claim::{
    job_of, passes, result_fits, split_rows, standing, LoraVerdict, Loss, Standing,
};
use nexus_distil::handover::key_hex;
use nexus_distil::keys;
use nexus_distil::ledger::{read_record, Store};
use nexus_distil::overlap::Items;
use nexus_distil::record::{self, Answers, Body};
use nexus_distil::select::read_capped;
use nexus_distil::service::LoraJob;
use nexus_pq_sign::hybrid::Policy;
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::distil_auto::same_file;
use crate::distil_job::{
    compare_answers, micro, parse_rows, read_rows, read_text, Row, MAX_HELDOUT,
};
use crate::distil_resume::Replay;
use crate::lora_job::{pick_mode, LoraJobSettings};
use crate::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
use crate::lora_train::{chat_example, LoraConfig, LoraTrainer, MAX_DATA_BYTES, MAX_DATA_ROWS};
use crate::nxu::{self, Manifest, Refusal, VerifyPolicy};
use crate::replay_receipt::{parse_and_check, MAX_RECEIPT_BYTES};
use crate::NexusEngine;

/// Files of one check.
#[derive(Debug, Clone, Copy)]
pub struct Returned<'a> {
    /// The own signed job record.
    pub job: &'a Path,
    /// The folder the provider sent back.
    pub from: &'a Path,
    /// The own copy of the base model.
    pub model: &'a Path,
    /// The training data that was sent.
    pub data: &'a Path,
    /// Rows `{"prompt", "answer"}` the provider never saw.
    pub heldout: &'a Path,
    pub ledger: &'a Path,
    pub keys: &'a Path,
    /// Where an accepted adapter goes (must not exist).
    pub out: &'a Path,
}

/// How to check.
#[derive(Debug, Clone, Copy)]
pub struct CheckSettings {
    /// Held-out rows answered with and without the adapter; 0 checks the loss only.
    pub answers: usize,
    /// Longest answer in tokens.
    pub max_new: usize,
    pub max_resident_mb: Option<u64>,
    /// Also sign with ML-DSA-65.
    pub pq: bool,
}

/// What the check found.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AcceptReport {
    /// `accepted`, `rejected`, or `not_trained` when the provider itself sent no adapter (then no verdict is signed).
    pub state: &'static str,
    pub reason: String,
    pub provider: String,
    pub result_cid: String,
    pub verdict_cid: Option<String>,
    pub loss: Option<Loss>,
    pub answers: Option<Answers>,
    /// What the answers prove: `better`, `worse` or `no_clear_difference`.
    pub answers_verdict: Option<&'static str>,
    /// Largest share by which the adapter changes one weight matrix.
    pub largest_change: Option<f64>,
    pub adapter: Option<PathBuf>,
    /// This provider's earlier and present jobs for this ledger's owner.
    pub standing: Standing,
}

/// Numbers of one measurement; the default is "refused before measuring".
#[derive(Default)]
struct Judged {
    rows: u64,
    loss: Option<Loss>,
    answers: Option<Answers>,
    largest_change: Option<f64>,
    reason: &'static str,
}

fn need(ok: bool, code: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| code.to_string())
}

/// Checks a returned adapter, signs the verdict and copies an accepted adapter to `out`.
///
/// * `now` - the current UTC time as in records.
/// * `stop` - asked between rows; a reason ends the check without a verdict.
///
/// # Errors
/// Problems that say nothing certain about the provider's work, so no verdict is signed: `not_your_job`,
/// `job_not_in_ledger`, `claim_not_released`, `already_judged`, `adapter_differs` or `receipt_differs` (fetch the files
/// again), `data_differs`, `heldout_was_sent`, `adapter_expired`, `out_exists`, and codes of records and files.
///
/// # Security
/// See the module header. Fails closed: the adapter is copied only after every check, and removed again when the verdict
/// cannot be signed.
pub fn accept(
    a: &Returned<'_>,
    s: &CheckSettings,
    now: &str,
    stop: &dyn Fn() -> Option<&'static str>,
) -> Result<AcceptReport, String> {
    need(std::fs::symlink_metadata(a.out).is_err(), "out_exists")?;
    let policy = Policy::from_env();
    let (ed, pq) = keys::load(a.keys, s.pq)?;
    let own = key_hex(&ed);
    let mut store = Store::open(a.ledger, policy)?;
    let job = record::open(&read_record(a.job)?, policy)?;
    let j = job_of(&job)?;
    need(job.key == own, "not_your_job")?;
    need(store.ledger.get(&job.cid).is_some(), "job_not_in_ledger")?;

    let from = nexus_distil::offers::job_folder(a.from, &job.cid);
    let bytes = read_record(&from.join("result.json"))?;
    let result = record::open(&bytes, policy)?;
    let claim_cid = match &result.body {
        Body::Trained(r) => &r.claim_cid,
        _ => return Err("not_a_result".into()),
    };
    // `nexus-distil release` put the claim of the chosen provider here.
    let claim = store.ledger.held(claim_cid).ok_or("claim_not_released")?;
    let r = result_fits(&job, claim, &result)?;
    store.import(&bytes)?;
    // SECURITY: a provider that signed two histories is worth nothing, whatever this adapter does (NIST AU-10).
    need(store.ledger.held(&result.cid).is_some(), "provider_forked")?;
    let judged_before = store
        .ledger
        .counted()
        .any(|e| e.key == own && matches!(&e.body, Body::Verdict(v) if v.result_cid == result.cid));
    need(!judged_before, "already_judged")?;
    let believed = [own].into();
    let report = AcceptReport {
        provider: result.key.clone(),
        result_cid: result.cid.clone(),
        ..AcceptReport::default()
    };
    let (Some(adapter_cid), Some(receipt_cid)) = (&r.adapter_cid, &r.receipt_cid) else {
        return Ok(AcceptReport {
            state: "not_trained",
            reason: r.reason.clone(),
            standing: standing(&store.ledger, &result.key, &believed),
            ..report
        });
    };

    // SECURITY: the signed result names the exact bytes; other bytes are a damaged copy, not the provider's work.
    let same = |b: &[u8], cid: &str| Cid::of(CODEC_RAW, b).to_string() == cid;
    let adapter = nxu::read_update_file(
        &from.join("adapter.nxu"),
        VerifyPolicy::at(0).max_update_bytes,
    )
    .map_err(|e| e.code())?;
    need(same(&adapter, adapter_cid), "adapter_differs")?;
    let receipt = read_capped(&from.join("adapter.nxr"), MAX_RECEIPT_BYTES)?;
    need(same(&receipt, receipt_cid), "receipt_differs")?;

    need(
        file_sha256(a.data).is_ok_and(|h| h == j.data.sha256),
        "data_differs",
    )?;
    let sent = read_text(a.data, MAX_DATA_BYTES)?;
    let held = unseen(&sent, a.heldout)?;
    same_file(a.model, &j.base_cid).map_err(|_| "model_differs")?;
    // Checked before the long measurement, not only when the adapter is written after it.
    nexus_ollama::write_guard::check_scope_floor(
        &crate::growth_limits::volume_probe_dir(a.out),
        adapter.len() as u64,
    )
    .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
    let found = judge(a, s, j, &adapter, &receipt, &sent, held, stop)?;

    let accepted = found.reason == "accepted";
    if accepted {
        nxu::write_update_file(a.out, &adapter)?;
    }
    let verdict = Body::Verdict(LoraVerdict {
        result_cid: result.cid.clone(),
        heldout_rows: found.rows,
        loss: found.loss,
        answers: found.answers.clone(),
        accepted,
        reason: found.reason.into(),
    });
    let signed = store.append(&verdict, now, &ed, pq.as_ref());
    if signed.is_err() && accepted {
        let _ = std::fs::remove_file(a.out);
    }
    Ok(AcceptReport {
        state: if accepted { "accepted" } else { "rejected" },
        reason: found.reason.into(),
        verdict_cid: Some(signed?),
        loss: found.loss,
        answers_verdict: found.answers.as_ref().map(Answers::verdict),
        answers: found.answers,
        largest_change: found.largest_change,
        adapter: accepted.then(|| a.out.into()),
        standing: standing(&store.ledger, &result.key, &believed),
        ..report
    })
}

/// The held-out rows, none of which may be in the data that was sent.
pub(crate) fn unseen(sent: &str, heldout: &Path) -> Result<Vec<Row>, String> {
    let held = read_rows(heldout, MAX_HELDOUT, true)?;
    let mut prompts = Items::default();
    for r in parse_rows(sent, MAX_DATA_ROWS, true)? {
        prompts.add(&r.prompt)?;
    }
    for r in &held {
        // SECURITY: a provider could train on a row it knows, and the check would measure memory (CWE-345).
        need(!prompts.same(&r.prompt)?, "heldout_was_sent")?;
    }
    Ok(held)
}

/// Whether the update was made with the settings and the data of the job, by its own signed manifest and receipt.
fn as_ordered(j: &LoraJob, m: &Manifest, receipt: &[u8], sent: &str) -> bool {
    let s = &j.settings;
    let held = j.data.heldout_rows.unwrap_or_default();
    let (Ok(text), Ok((train, _))) = (
        std::str::from_utf8(receipt),
        split_rows(sent, j.data.rows, held),
    ) else {
        return false;
    };
    // The receipt must be signed by the update's key and name this update (checked inside).
    let Ok(r) = parse_and_check(text, m) else {
        return false;
    };
    m.rank == u64::from(s.rank)
        && m.alpha_milli == s.alpha_milli
        && m.stats.steps == u64::from(s.steps)
        && (r.lr * 1e9).round() as u64 == s.lr_nano
        && r.batch == s.batch as usize
        && r.seed == s.seed
        && r.roles == LoraConfig::default().roles
        && r.data_sha256 == nxu::sha256_hex(train.as_bytes())
        // The rows are text only, so the digest over media files is that of nothing.
        && r.media_sha256 == nxu::sha256_hex(b"")
        && r.export_dtype == LoraJobSettings::default().export_dtype
}

/// Verifies the update against the own base and measures it.
///
/// # Errors
/// Problems of this machine or of time, not of the provider's work.
#[allow(clippy::too_many_arguments)] // files that `accept` has already checked
fn judge(
    a: &Returned<'_>,
    s: &CheckSettings,
    j: &LoraJob,
    adapter: &[u8],
    receipt: &[u8],
    sent: &str,
    mut held: Vec<Row>,
    stop: &dyn Fn() -> Option<&'static str>,
) -> Result<Judged, String> {
    let text = |e: crate::RuntimeError| e.to_string();
    let refused = |reason| {
        Ok(Judged {
            reason,
            ..Judged::default()
        })
    };
    let engine = NexusEngine::load(a.model, None).map_err(text)?;
    let policy = VerifyPolicy::at(nxu::unix_now());
    let base = NexusBase::new(engine.file(), file_sha256(a.model).map_err(text)?);
    let checked = nxu::parse_and_authenticate(adapter, &policy).and_then(|p| {
        let v = nxu::check_against_base(adapter, &p, &base, &policy)?;
        Ok((p, v))
    });
    let (parsed, verified) = match checked {
        Ok(x) => x,
        Err(Refusal::Expired | Refusal::NotYetValid) => return Err("adapter_expired".into()),
        Err(Refusal::BaseUnreadable) => return Err("model_unreadable".into()),
        Err(r) => return refused(r.code()),
    };
    if !as_ordered(j, &verified.manifest, receipt, sent) {
        return refused("not_as_ordered");
    }
    let tensors = nxu::update_tensors(adapter, &parsed)?;
    let alpha = (j.settings.alpha_milli as f64 / 1000.0) as f32;

    // Rows the trainer cannot hold are left out of both measurements.
    let mut examples = Vec::with_capacity(held.len());
    held.retain(|r| {
        chat_example(&engine, &r.prompt, r.answer.as_deref().unwrap_or_default())
            .map(|ex| examples.push(ex))
            .is_ok()
    });
    need(!held.is_empty(), "no_usable_heldout_rows")?;
    let mode = pick_mode(&engine, false, s.max_resident_mb)?;
    let config = LoraConfig {
        rank: j.settings.rank as usize,
        alpha,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::with_mode(&engine, config, mode).map_err(text)?;
    let measure = |tr: &LoraTrainer<'_>| -> Result<i64, String> {
        let mut sum = 0.0;
        for part in examples.chunks(32) {
            if let Some(why) = stop() {
                return Err(why.into());
            }
            sum += tr.eval_losses(part).map_err(text)?.iter().sum::<f64>();
        }
        let mean = sum / examples.len() as f64;
        need(mean.is_finite(), "loss_not_finite")?;
        Ok(micro(mean))
    };
    // A fresh adapter changes nothing, so this is the base model's own loss.
    let before_micro = measure(&tr)?;
    if tr.set_adapter_tensors(&tensors).is_err() {
        return refused("not_as_ordered");
    }
    let after_micro = measure(&tr)?;
    drop(tr);

    let mut found = Judged {
        rows: held.len() as u64,
        loss: Some(Loss {
            before_micro,
            after_micro,
        }),
        largest_change: verified.rel_norms.values().copied().reduce(f64::max),
        reason: "loss_gain_too_small",
        ..Judged::default()
    };
    // The answers take longest, so they are only asked when the loss passed.
    if passes(found.loss, None) {
        let n = s.answers.min(held.len());
        if n > 0 {
            let overlay =
                LoraOverlay::from_tensors(engine.file(), &tensors, alpha).map_err(text)?;
            let rows = &held[..n];
            found.answers = Some(compare_answers(
                &engine,
                &overlay,
                rows,
                s.max_new,
                stop,
                &mut Replay::off(),
                &|_| {},
            )?);
        }
        found.reason = if passes(found.loss, found.answers.as_ref()) {
            "accepted"
        } else {
            "answers_got_worse"
        };
    }
    Ok(found)
}
