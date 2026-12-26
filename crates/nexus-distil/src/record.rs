// =============================================================================
// File: crates/nexus-distil/src/record.rs
// Purpose: the signed records of distillation and LoRA jobs (plan section 5, row DST-4): a plan (why this teacher),
//          a result (what training did, kept or dropped), a check (another peer measured it again), a LoRA job, and what
//          follows a job: claim, result and verdict (`claim`), the comparison with a second provider (`replay`),
//          and what an adapter did to benchmark scores (`effect`).
//          Each record names the signer's previous one, so every signer has one hash chain (see `ledger`).
// Inputs / trust boundaries: record bytes from peers (UNTRUSTED). Nothing is used before size, canonical form,
//          shape and signature pass.
// Outputs: canonical signed bytes and verified entries; the record id is the CID of the signed bytes.
// Security controls: CWE-347 / NIST SI-7 (domain-separated Ed25519, optional ML-DSA-65, over one canonical text),
//          CWE-345 (`Plan::check` repeats the proof arithmetic and `audit_plan` recomputes the choice from the
//          evidence), CWE-20 / CWE-400 (caps and allow-lists), CWE-117 (no control characters), NIST AU-10.
// Dependencies: serde, ring, nexus-pq-sign, nexus-share (canonical JSON, CID), nexus-bench (signature fields, axes).
// =============================================================================

//! Signed distillation records.

use std::collections::BTreeSet;

use ring::signature::Ed25519KeyPair;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nexus_bench::decentral::unix_secs;
use nexus_bench::profile::AXES;
use nexus_bench::record::SigFields;
use nexus_bench::registry::{id_ok, Registry};
use nexus_pq_sign::hybrid::{self, Policy, Presented};

use crate::answers::clearly_more;
use crate::claim::{LoraClaim, LoraResult, LoraVerdict};
use crate::effect::Effect;
use nexus_pq_sign::mldsa::PqSigningKey;
use nexus_share::canonical::canonical;
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::licence::{decide, Duty, Scope, Side};
use crate::replay::LoraReplay;
use crate::select::{findings, proves, Evidence, Rule};
use crate::service::LoraJob;

/// Largest signed record. A plan with 64 evidence rows and a post-quantum signature stays below it.
pub const MAX_RECORD: usize = 64 * 1024;
/// Most benchmarks one plan may cite.
pub const MAX_EVIDENCE: usize = 64;
/// Most generations of models distilled from distilled models (plan 3.6).
pub const MAX_GENERATION: u32 = 3;
/// Smallest relative fall of the held-out loss that keeps an adapter, in permille (the passive trainer's 1 %).
pub const MIN_LOSS_GAIN_PERMILLE: i64 = 10;
/// Largest loss, in millionths of a nat (`ln` of a million-word vocabulary is about 14).
const MAX_LOSS_MICRO: i64 = 100_000_000;
const MAX_ROWS: u64 = 100_000_000;

/// Place in the signer's chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// 0 for the first record of a signer.
    pub seq: u64,
    /// CID of the signer's record before this one; absent only at 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    pub created_at: String,
}

/// A model in a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub cid: String,
    pub name: String,
    /// Licence id as published with the model (a claim).
    pub licence: String,
}

/// One benchmark that decided the pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cited {
    pub benchmark: String,
    pub items: u64,
    pub teacher_result: String,
    pub student_result: String,
}

/// Who may rely on a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// This machine; one benchmark producer is enough.
    Local,
    /// Other peers; every score confirmed by a second producer.
    Network,
}

impl Reach {
    /// The proof this reach needs.
    pub fn rule(self) -> Rule {
        match self {
            Reach::Local => Rule::LOCAL,
            Reach::Network => Rule::NETWORK,
        }
    }
}

/// How the teacher teaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// The student copies the teacher's word probabilities; both need the same vocabulary.
    Logits,
    /// The student trains on answers the teacher wrote; works across vocabularies.
    Answers,
}

/// `nexus-distil-plan-v1`: this model should teach that one, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub teacher: Model,
    pub student: Model,
    /// Type signature, for example `t2t`.
    pub signature: String,
    pub axis: String,
    pub reach: Reach,
    pub evidence: Vec<Cited>,
    /// Shared items the teacher scored higher on, and the student scored higher on.
    pub wins: u64,
    pub losses: u64,
    pub items: u64,
    pub gain_micro: i64,
    pub scope: Scope,
    pub duties: Vec<Duty>,
    pub mode: Mode,
    /// 1 when the teacher was not distilled itself.
    pub generation: u32,
}

/// Whose text the student learns from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Text {
    /// Answers the teacher wrote; checked against the row's own answer when it has one.
    Teacher,
    /// The row's own answer. Only in `logits` mode, where the teacher still supplies the word probabilities.
    Reference,
    /// The answer the student itself wrote before the lesson, right or wrong. Only in `logits` mode: the teacher's word
    /// probabilities along that text are what corrects it.
    Student,
}

/// Training settings that change the result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub steps: u32,
    /// Rows per step; 1 in `logits` mode.
    pub batch: u32,
    pub rank: u32,
    /// LoRA alpha times 1000.
    pub alpha_milli: u64,
    /// Learning rate times 1e9.
    pub lr_nano: u64,
    pub max_seq: u32,
    pub seed: u64,
    /// Teacher probabilities kept per position; 0 in `answers` mode.
    pub top_k: u32,
    /// Whose text; absent for plain LoRA training without a teacher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<Text>,
}

impl Settings {
    /// Range check shared by run and job records.
    pub fn ok(&self, mode: Option<Mode>) -> bool {
        (1..=1_000_000).contains(&self.steps)
            && (1..=1024).contains(&self.batch)
            && (1..=1024).contains(&self.rank)
            && (1..=1_024_000).contains(&self.alpha_milli)
            && (1..=1_000_000_000).contains(&self.lr_nano)
            && (2..=1 << 20).contains(&self.max_seq)
            && self.top_k <= 1024
            && (self.top_k > 0) == (mode == Some(Mode::Logits))
            && match mode {
                None => self.text.is_none(),
                // Any other text without the teacher's probabilities would be no distillation at all.
                Some(Mode::Answers) => self.text == Some(Text::Teacher),
                Some(Mode::Logits) => self.text.is_some(),
            }
    }
}

/// Checked answers on held-out rows, right out of `n`.
///
/// `wins` and `losses` say how the same rows changed: wrong before and right after, right before and wrong after.
/// Both are present or both are absent. Records made before they existed carry neither, and their bytes stay as
/// they were.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    pub n: u32,
    pub before: u32,
    pub after: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wins: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub losses: Option<u32>,
}

impl Answers {
    /// Row-by-row counts of two answer lists of the same rows (`true` = right).
    pub fn paired(before: &[bool], after: &[bool]) -> Answers {
        let count = |want_before: bool, want_after: bool| {
            before
                .iter()
                .zip(after)
                .filter(|(b, a)| **b == want_before && **a == want_after)
                .count() as u32
        };
        Answers {
            n: before.len().min(after.len()) as u32,
            before: count(true, true) + count(true, false),
            after: count(true, true) + count(false, true),
            wins: Some(count(false, true)),
            losses: Some(count(true, false)),
        }
    }

    /// `worse`, `better` or `no_clear_difference` (see `answers::verdict`); `counts_only` for a record without
    /// row-by-row counts, which cannot be judged that way.
    pub fn verdict(&self) -> &'static str {
        match (self.wins, self.losses) {
            (Some(w), Some(l)) => crate::answers::verdict(w, l, self.n),
            _ => "counts_only",
        }
    }
}

/// What one training run measured. `nexus-runtime distil` writes it; a result record carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub mode: Mode,
    /// SHA-256 identity of the weights the runtime loaded.
    pub teacher_base: String,
    pub student_base: String,
    pub train_sha256: String,
    pub heldout_sha256: String,
    pub train_rows: u64,
    pub heldout_rows: u64,
    pub settings: Settings,
    /// Mean held-out loss of the student, millionths of a nat: against the rows' own answers with `reference` text, else
    /// against text of the same kind as the lessons.
    pub loss_before_micro: i64,
    pub loss_after_micro: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Answers>,
    pub kept: bool,
    /// `kept`, or why the adapter was dropped.
    pub reason: String,
    /// CID (raw) of the signed `.nxu` file; only for a kept adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_cid: Option<String>,
    /// True when the training text was checked against benchmark items.
    pub overlap_checked: bool,
    /// Training rows left out because they repeat a benchmark item or a held-out row.
    pub rows_removed: u64,
    pub hardware: String,
    pub wall_ms: u64,
}

/// `nexus-distil-result-v1`: what training for a plan did, kept or not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub plan_cid: String,
    pub run: Run,
}

/// `nexus-distil-check-v1`: another peer measured a result again with its own copy of the models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub result_cid: String,
    pub heldout_sha256: String,
    pub loss_before_micro: i64,
    pub loss_after_micro: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Answers>,
    /// The checker's own gate decision on its own numbers.
    pub agrees: bool,
    pub hardware: String,
}

/// Every record kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Plan(Plan),
    Result(Outcome),
    Check(Check),
    Job(LoraJob),
    /// A provider takes a job.
    Claim(LoraClaim),
    /// What the provider's training did.
    Trained(LoraResult),
    /// The requester's own measurement of it.
    Verdict(LoraVerdict),
    /// The requester compared two providers' adapters for the same training.
    Replay(LoraReplay),
    /// Benchmark scores without and with an adapter.
    Effect(Effect),
}

/// Plan record format and signature domain.
pub const PLAN_FORMAT: &str = "nexus-distil-plan-v1";
/// Result record format and signature domain.
pub const RESULT_FORMAT: &str = "nexus-distil-result-v1";
/// Check record format and signature domain.
pub const CHECK_FORMAT: &str = "nexus-distil-check-v1";
/// LoRA job record format and signature domain.
pub const JOB_FORMAT: &str = "nexus-lora-job-v1";
/// LoRA claim record format and signature domain.
pub const CLAIM_FORMAT: &str = "nexus-lora-claim-v1";
/// LoRA result record format and signature domain.
pub const TRAINED_FORMAT: &str = "nexus-lora-result-v1";
/// LoRA verdict record format and signature domain.
pub const VERDICT_FORMAT: &str = "nexus-lora-verdict-v1";
/// LoRA replay record format and signature domain.
pub const REPLAY_FORMAT: &str = "nexus-lora-replay-v1";
/// Effect record format and signature domain.
pub const EFFECT_FORMAT: &str = "nexus-distil-effect-v1";

/// A record as written: `format`, `chain`, `body`, `sig`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: String,
    chain: Link,
    body: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<SigFields>,
}

/// A verified record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// CID of the signed canonical bytes.
    pub cid: String,
    /// Signer's Ed25519 key, lowercase hex.
    pub key: String,
    pub chain: Link,
    pub body: Body,
}

/// Keeps an adapter only when the held-out loss fell by at least 1 % and the checked answers did not get worse.
///
/// "Worse" depends on what the record holds. With row-by-row counts, the lesson is dropped when the lost answers are
/// more than chance explains (`answers::clearly_more`): one answer of twenty then decides nothing, and four lost with
/// none won still drops. With the two totals alone (older records), the total may not fall.
///
/// Security: integers only, so the Go reader and any auditor reach the same answer from the signed numbers (CWE-345).
pub fn gate(before_micro: i64, after_micro: i64, answers: Option<&Answers>) -> bool {
    before_micro > 0
        && after_micro >= 0
        // Integer form of (before - after) / before >= 1 %; i128 cannot overflow here.
        && (i128::from(before_micro) - i128::from(after_micro)) * 1000
            >= i128::from(before_micro) * i128::from(MIN_LOSS_GAIN_PERMILLE)
        && answers.is_none_or(|a| match (a.wins, a.losses) {
            (Some(wins), Some(losses)) => !clearly_more(losses.into(), wins.into()),
            _ => a.after >= a.before,
        })
}

pub(crate) fn cid_ok(c: &str) -> bool {
    Cid::parse(c).is_ok()
}

pub(crate) fn hex_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn text_ok(s: &str, max: usize) -> bool {
    // SECURITY: records are printed in terminals and logs: no control characters, bounded length (CWE-117, CWE-400).
    let n = s.chars().count();
    (1..=max).contains(&n) && s.trim() == s && !s.chars().any(char::is_control)
}

pub(crate) fn code_ok(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

pub(crate) fn ensure(ok: bool, code: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| code.to_string())
}

pub(crate) fn answers_ok(a: Option<&Answers>) -> bool {
    a.is_none_or(|a| {
        a.n > 0
            && a.before <= a.n
            && a.after <= a.n
            && match (a.wins, a.losses) {
                (None, None) => true,
                // SECURITY: the row-by-row counts must add up to the totals, or a signer could show a small loss
                // row by row and a large one in total (CWE-345). u64 sums of u32 values cannot overflow.
                (Some(wins), Some(losses)) => {
                    losses <= a.before
                        && wins <= a.n - a.before
                        && u64::from(a.before) + u64::from(wins)
                            == u64::from(a.after) + u64::from(losses)
                }
                _ => false,
            }
    })
}

pub(crate) fn loss_ok(v: i64) -> bool {
    (0..=MAX_LOSS_MICRO).contains(&v)
}

impl Model {
    fn check(&self) -> Result<(), String> {
        ensure(cid_ok(&self.cid), "bad_model_cid")?;
        ensure(text_ok(&self.name, 200), "bad_model_name")?;
        ensure(text_ok(&self.licence, 100), "bad_licence")
    }
}

impl Plan {
    /// Checks shape, proof arithmetic and internal consistency.
    ///
    /// # Errors
    /// A short code naming the first problem; `not_proven` when the counts don't support the choice.
    pub fn check(&self) -> Result<(), String> {
        self.teacher.check()?;
        self.student.check()?;
        ensure(self.teacher.cid != self.student.cid, "same_model")?;
        ensure(id_ok(&self.signature, 32), "bad_signature")?;
        ensure(AXES.contains(&self.axis.as_str()), "bad_axis")?;
        ensure(
            (1..=MAX_EVIDENCE).contains(&self.evidence.len()),
            "bad_evidence",
        )?;
        let mut seen = BTreeSet::new();
        let mut items = 0u64;
        for e in &self.evidence {
            // SECURITY: a benchmark named twice would count its items twice (CWE-345).
            ensure(
                id_ok(&e.benchmark, 64)
                    && seen.insert(e.benchmark.as_str())
                    && cid_ok(&e.teacher_result)
                    && cid_ok(&e.student_result)
                    && e.teacher_result != e.student_result,
                "bad_evidence",
            )?;
            items = items.checked_add(e.items).ok_or("bad_evidence")?;
        }
        ensure(items == self.items, "items_mismatch")?;
        ensure((0..=1_000_000).contains(&self.gain_micro), "bad_gain")?;
        ensure(
            proves(
                self.wins,
                self.losses,
                self.items,
                self.gain_micro,
                &self.reach.rule(),
            ),
            "not_proven",
        )?;
        ensure(self.scope != Scope::Refused, "licence_refused")?;
        // SECURITY: a plan other peers act on may not carry terms that keep the student on one machine.
        ensure(
            self.reach == Reach::Local || self.scope == Scope::Shareable,
            "licence_local_only",
        )?;
        ensure(self.duties.windows(2).all(|w| w[0] < w[1]), "bad_duties")?;
        ensure(
            (1..=MAX_GENERATION).contains(&self.generation),
            "too_many_generations",
        )
    }
}

impl Run {
    /// Checks every field. A kept run must pass the gate and name its adapter.
    ///
    /// # Errors
    /// A short code naming the first problem.
    pub fn check(&self) -> Result<(), String> {
        ensure(
            hex_ok(&self.teacher_base) && hex_ok(&self.student_base),
            "bad_base",
        )?;
        ensure(self.teacher_base != self.student_base, "same_model")?;
        ensure(
            hex_ok(&self.train_sha256) && hex_ok(&self.heldout_sha256),
            "bad_digest",
        )?;
        // SECURITY: judging on the training rows would let memorising pass as learning (CWE-345).
        ensure(self.train_sha256 != self.heldout_sha256, "same_rows")?;
        ensure(
            (1..=MAX_ROWS).contains(&self.train_rows)
                && (1..=MAX_ROWS).contains(&self.heldout_rows),
            "bad_rows",
        )?;
        ensure(self.settings.ok(Some(self.mode)), "bad_settings")?;
        ensure(
            loss_ok(self.loss_before_micro) && loss_ok(self.loss_after_micro),
            "bad_loss",
        )?;
        ensure(answers_ok(self.answers.as_ref()), "bad_answers")?;
        ensure(code_ok(&self.reason), "bad_reason")?;
        ensure(text_ok(&self.hardware, 200), "bad_hardware")?;
        // SECURITY: nobody can sign "kept" over numbers that fail the gate.
        ensure(
            !self.kept
                || gate(
                    self.loss_before_micro,
                    self.loss_after_micro,
                    self.answers.as_ref(),
                ),
            "gate_not_passed",
        )?;
        ensure(self.rows_removed <= MAX_ROWS, "bad_rows")?;
        ensure(
            self.adapter_cid.is_some() == self.kept && self.kept == (self.reason == "kept"),
            "bad_kept",
        )?;
        ensure(
            self.adapter_cid.as_deref().is_none_or(cid_ok),
            "bad_adapter_cid",
        )
    }
}

impl Check {
    /// Checks every field; `agrees` must follow from the numbers.
    ///
    /// # Errors
    /// A short code naming the first problem.
    pub fn check(&self) -> Result<(), String> {
        ensure(cid_ok(&self.result_cid), "bad_result_cid")?;
        ensure(hex_ok(&self.heldout_sha256), "bad_digest")?;
        ensure(
            loss_ok(self.loss_before_micro) && loss_ok(self.loss_after_micro),
            "bad_loss",
        )?;
        ensure(answers_ok(self.answers.as_ref()), "bad_answers")?;
        ensure(text_ok(&self.hardware, 200), "bad_hardware")?;
        ensure(
            self.agrees
                == gate(
                    self.loss_before_micro,
                    self.loss_after_micro,
                    self.answers.as_ref(),
                ),
            "bad_agrees",
        )
    }
}

fn value<T: Serialize>(v: &T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|_| "encode_failed".into())
}

fn typed<T: DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|_| "bad_json".into())
}

impl Body {
    /// Format id, which is also the signature domain.
    pub fn format(&self) -> &'static str {
        match self {
            Body::Plan(_) => PLAN_FORMAT,
            Body::Result(_) => RESULT_FORMAT,
            Body::Check(_) => CHECK_FORMAT,
            Body::Job(_) => JOB_FORMAT,
            Body::Claim(_) => CLAIM_FORMAT,
            Body::Trained(_) => TRAINED_FORMAT,
            Body::Verdict(_) => VERDICT_FORMAT,
            Body::Replay(_) => REPLAY_FORMAT,
            Body::Effect(_) => EFFECT_FORMAT,
        }
    }

    fn check(&self) -> Result<(), String> {
        match self {
            Body::Plan(b) => b.check(),
            Body::Result(b) => {
                ensure(cid_ok(&b.plan_cid), "bad_plan_cid")?;
                b.run.check()
            }
            Body::Check(b) => b.check(),
            Body::Job(b) => b.check(),
            Body::Claim(b) => b.check(),
            Body::Trained(b) => b.check(),
            Body::Verdict(b) => b.check(),
            Body::Replay(b) => b.check(),
            Body::Effect(b) => b.check(),
        }
    }

    fn to_value(&self) -> Result<Value, String> {
        match self {
            Body::Plan(b) => value(b),
            Body::Result(b) => value(b),
            Body::Check(b) => value(b),
            Body::Job(b) => value(b),
            Body::Claim(b) => value(b),
            Body::Trained(b) => value(b),
            Body::Verdict(b) => value(b),
            Body::Replay(b) => value(b),
            Body::Effect(b) => value(b),
        }
    }

    fn from_value(format: &str, v: Value) -> Result<Body, String> {
        match format {
            PLAN_FORMAT => typed(v).map(Body::Plan),
            RESULT_FORMAT => typed(v).map(Body::Result),
            CHECK_FORMAT => typed(v).map(Body::Check),
            JOB_FORMAT => typed(v).map(Body::Job),
            CLAIM_FORMAT => typed(v).map(Body::Claim),
            TRAINED_FORMAT => typed(v).map(Body::Trained),
            VERDICT_FORMAT => typed(v).map(Body::Verdict),
            REPLAY_FORMAT => typed(v).map(Body::Replay),
            EFFECT_FORMAT => typed(v).map(Body::Effect),
            _ => Err("unknown_format".into()),
        }
    }
}

impl Link {
    fn check(&self) -> Result<(), String> {
        // Integers above 2^53 don't survive every JSON reader.
        ensure(
            self.seq < 1 << 53 && (self.seq == 0) == self.prev.is_none(),
            "bad_chain",
        )?;
        ensure(self.prev.as_deref().is_none_or(cid_ok), "bad_chain")?;
        ensure(unix_secs(&self.created_at).is_some(), "bad_created_at")
    }
}

fn canonical_bytes(w: &Wire) -> Result<Vec<u8>, String> {
    canonical(&value(w)?).map_err(String::from)
}

/// Checks and signs a record; returns the canonical bytes.
///
/// # Errors
/// Check codes, `too_big`, signing errors.
pub fn seal(
    body: &Body,
    chain: Link,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
) -> Result<Vec<u8>, String> {
    chain.check()?;
    body.check()?;
    let mut w = Wire {
        format: body.format().into(),
        chain,
        body: body.to_value()?,
        sig: None,
    };
    let s = hybrid::sign(body.format(), ed, pq, &canonical_bytes(&w)?)?;
    w.sig = Some(SigFields {
        public_key: s.public_key,
        signature: s.signature,
        pq_alg: s.pq_alg,
        pq_public_key: s.pq_public_key,
        pq_signature: s.pq_signature,
    });
    let out = canonical_bytes(&w)?;
    ensure(out.len() <= MAX_RECORD, "too_big")?;
    Ok(out)
}

/// Parses and verifies record bytes of any kind.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, `unknown_format`, check codes, signature refusal codes.
pub fn open(bytes: &[u8], policy: Policy) -> Result<Entry, String> {
    // SECURITY: size before parsing (CWE-400).
    ensure(bytes.len() <= MAX_RECORD, "too_big")?;
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    // SECURITY: one accepted text per record, so one signature and one CID per meaning (CWE-347).
    ensure(
        canonical(&v).map_err(String::from)? == bytes,
        "not_canonical",
    )?;
    let mut w: Wire = typed(v)?;
    let sig = w.sig.take().ok_or("unsigned")?;
    let payload = canonical_bytes(&w)?;
    let body = Body::from_value(&w.format, w.body)?;
    w.chain.check()?;
    body.check()?;
    // SECURITY: the domain is the format, so a signature for one kind never passes as another (CWE-347).
    let checked = hybrid::verify(
        body.format(),
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &payload,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(Entry {
        cid: Cid::of(CODEC_RAW, bytes).to_string(),
        // Hex in either case names one key; one spelling keeps it one chain.
        key: checked.public_key.to_ascii_lowercase(),
        chain: w.chain,
        body,
    })
}

/// Recomputes a plan from the benchmark records it cites, so its signer needs no trust. `operator_ok` is the
/// reader's own yes to terms that travel with the student.
///
/// # Errors
/// `evidence_missing` (a cited record was not given), `evidence_says_otherwise`, `licence_differs`, and the codes of
/// [`Plan::check`].
pub fn audit_plan(
    reg: &Registry,
    plan: &Plan,
    evidence: &[Evidence],
    operator_ok: bool,
) -> Result<(), String> {
    plan.check()?;
    let have: BTreeSet<&str> = evidence.iter().map(|e| e.cid.as_str()).collect();
    ensure(
        plan.evidence.iter().all(|c| {
            have.contains(c.teacher_result.as_str()) && have.contains(c.student_result.as_str())
        }),
        "evidence_missing",
    )?;
    let pair: Vec<Evidence> = evidence
        .iter()
        .filter(|e| {
            let m = &e.result.record.model_cid;
            *m == plan.teacher.cid || *m == plan.student.cid
        })
        .cloned()
        .collect();
    let again = findings(reg, &plan.signature, &pair, &plan.reach.rule())?
        .into_iter()
        .find(|f| f.axis == plan.axis)
        .and_then(|f| Plan::proof(&f));
    ensure(
        again.is_some_and(|(cited, wins, losses, gain)| {
            cited == plan.evidence
                && (wins, losses, gain) == (plan.wins, plan.losses, plan.gain_micro)
                // Direction: the cited teacher record really belongs to the teacher.
                && evidence.iter().any(|e| {
                    e.cid == cited[0].teacher_result
                        && e.result.record.model_cid == plan.teacher.cid
                })
        }),
        "evidence_says_otherwise",
    )?;
    let d = decide(
        Side::weights(&plan.teacher.licence),
        Side::weights(&plan.student.licence),
        operator_ok,
    );
    ensure(
        plan.scope <= d.scope && plan.duties == d.duties,
        "licence_differs",
    )
}

impl Run {
    /// Whether two runs trained the same student from the same teacher on the same rows with the same settings.
    pub fn same_job(&self, o: &Run) -> bool {
        self.mode == o.mode
            && self.teacher_base == o.teacher_base
            && self.student_base == o.student_base
            && self.train_sha256 == o.train_sha256
            && self.heldout_sha256 == o.heldout_sha256
            && self.settings == o.settings
    }
}

/// Evidence, wins, losses and gain as the teacher sees them.
type Proof = (Vec<Cited>, u64, u64, i64);

impl Plan {
    /// Checks that `run` may be recorded as a result of this plan.
    ///
    /// # Errors
    /// Codes of [`Run::check`]; `other_mode`; `overlap_not_checked` when a kept network result was never compared
    /// with the benchmark items.
    pub fn fits(&self, run: &Run) -> Result<(), String> {
        run.check()?;
        ensure(run.mode == self.mode, "other_mode")?;
        // SECURITY: other peers would build on a student that may have seen the test (CWE-345).
        ensure(
            self.reach == Reach::Local || !run.kept || run.overlap_checked,
            "overlap_not_checked",
        )
    }

    /// The proof part of a plan from a finding, or `None` when the finding appoints nobody.
    pub fn proof(f: &crate::select::Finding) -> Option<Proof> {
        let a_teaches = *f.teacher.as_ref()? == f.a;
        let cited = f
            .shared
            .iter()
            .map(|s| {
                let (t, u) = if a_teaches {
                    (&s.a_result, &s.b_result)
                } else {
                    (&s.b_result, &s.a_result)
                };
                Cited {
                    benchmark: s.benchmark.clone(),
                    items: s.items,
                    teacher_result: t.clone(),
                    student_result: u.clone(),
                }
            })
            .collect();
        Some(if a_teaches {
            (cited, f.a_wins, f.b_wins, f.a_gain_micro)
        } else {
            (cited, f.b_wins, f.a_wins, -f.a_gain_micro)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::select::tests::{cid, key, run as bench};

    pub(crate) fn run() -> Run {
        Run {
            mode: Mode::Logits,
            teacher_base: "aa".repeat(32),
            student_base: "bb".repeat(32),
            train_sha256: "cc".repeat(32),
            heldout_sha256: "dd".repeat(32),
            train_rows: 100,
            heldout_rows: 20,
            settings: Settings {
                steps: 50,
                batch: 1,
                rank: 8,
                alpha_milli: 16_000,
                lr_nano: 100_000,
                max_seq: 256,
                seed: 1,
                top_k: 64,
                text: Some(Text::Reference),
            },
            loss_before_micro: 2_000_000,
            loss_after_micro: 1_500_000,
            // Totals only, as records made before the row-by-row counts: the Go reader's first vectors keep their bytes.
            answers: Some(Answers {
                n: 20,
                before: 5,
                after: 9,
                wins: None,
                losses: None,
            }),
            kept: true,
            reason: "kept".into(),
            adapter_cid: Some(cid("adapter")),
            overlap_checked: true,
            rows_removed: 0,
            hardware: "test cpu".into(),
            wall_ms: 1000,
        }
    }

    pub(crate) fn link(seq: u64, prev: Option<String>) -> Link {
        Link {
            seq,
            prev,
            created_at: "2026-12-22T09:00:00Z".into(),
        }
    }

    /// Evidence where "good" beats "weak" at maths, and the plan built from it.
    pub(crate) fn proven() -> (Vec<Evidence>, Plan) {
        let e = vec![
            bench("good", "gsm8k", 400, 1, |i| i % 10 < 7),
            bench("weak", "gsm8k", 400, 1, |i| i % 10 < 4),
        ];
        let f = findings(&Registry::builtin(), "t2t", &e, &Rule::LOCAL)
            .unwrap()
            .remove(0);
        let (evidence, wins, losses, gain_micro) = Plan::proof(&f).unwrap();
        let m = |n: &str| Model {
            cid: cid(n),
            name: n.into(),
            licence: "Apache-2.0".into(),
        };
        let p = Plan {
            teacher: m("good"),
            student: m("weak"),
            signature: "t2t".into(),
            axis: f.axis,
            reach: Reach::Local,
            evidence,
            wins,
            losses,
            items: f.items,
            gain_micro,
            scope: Scope::Shareable,
            duties: vec![Duty::KeepAttribution],
            mode: Mode::Logits,
            generation: 1,
        };
        (e, p)
    }

    #[test]
    fn records_round_trip_and_carry_their_kind_in_the_signature() {
        let (_, p) = proven();
        let bytes = seal(&Body::Plan(p.clone()), link(0, None), &key(9), None).unwrap();
        let e = open(&bytes, Policy::default()).unwrap();
        assert_eq!(e.body, Body::Plan(p));
        assert_eq!(e.cid, Cid::of(CODEC_RAW, &bytes).to_string());
        // Same text under another format name: the body no longer fits, or the signature fails.
        let s = String::from_utf8(bytes).unwrap();
        assert!(open(
            s.replace(PLAN_FORMAT, RESULT_FORMAT).as_bytes(),
            Policy::default()
        )
        .is_err());
    }

    /// The records the Go reader in nexus-p2p-network is tested with (`sharepkg/testdata/distil-*.json`).
    /// `NEXUS_DISTIL_VECTORS=<folder>` writes them there.
    #[test]
    fn vectors_for_the_go_reader() {
        use crate::service::{tests::job, DataClass, Placement};
        let pq = PqSigningKey::generate().unwrap();
        let (_, plan) = proven();
        let mut files: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut put = |name, body: Body, chain: Link, seed: u8, pq: Option<&PqSigningKey>| {
            let b = seal(&body, chain, &key(seed), pq).unwrap();
            let id = open(&b, Policy::default()).unwrap().cid;
            files.push((name, b));
            id
        };
        let p = put("plan", Body::Plan(plan.clone()), link(0, None), 9, None);
        let o = Outcome {
            plan_cid: p.clone(),
            run: run(),
        };
        let r = put("result", Body::Result(o), link(1, Some(p.clone())), 9, None);
        let c = Check {
            result_cid: r.clone(),
            heldout_sha256: run().heldout_sha256,
            loss_before_micro: 2_000_000,
            loss_after_micro: 1_510_000,
            answers: None,
            agrees: true,
            hardware: "second test cpu".into(),
        };
        put("check", Body::Check(c), link(0, None), 8, None);
        let mut open_job = job(DataClass::Public, Placement::Open);
        let j = put(
            "job-open",
            Body::Job(open_job.clone()),
            link(2, Some(r)),
            9,
            None,
        );
        // What follows a job (LTS-3, LTS-4): claimed and trained by key 5, judged by the requester's key 4.
        open_job.data.heldout_rows = Some(2);
        let asked = put("job-heldout", Body::Job(open_job), link(0, None), 4, None);
        let claimed = put(
            "claim",
            Body::Claim(LoraClaim {
                job_cid: asked.clone(),
                data_key: cid("data key"),
                valid_until: "2026-12-22T20:00:00Z".into(),
                host_card: None,
            }),
            link(0, None),
            5,
            None,
        );
        let loss = Some(crate::claim::Loss {
            before_micro: 2_000_000,
            after_micro: 1_500_000,
        });
        let trained = LoraResult {
            job_cid: asked.clone(),
            claim_cid: claimed.clone(),
            loss,
            kept: true,
            reason: "kept".into(),
            adapter_cid: Some(cid("adapter")),
            receipt_cid: Some(cid("receipt")),
            data_wiped: true,
            hardware: "test cpu".into(),
            wall_ms: 1000,
        };
        let did = put(
            "trained",
            Body::Trained(trained.clone()),
            link(1, Some(claimed)),
            5,
            None,
        );
        let failed = LoraResult {
            loss: None,
            kept: false,
            reason: "time_limit".into(),
            adapter_cid: None,
            receipt_cid: None,
            ..trained
        };
        put(
            "trained-failed",
            Body::Trained(failed),
            link(2, Some(did.clone())),
            5,
            None,
        );
        let verdict = LoraVerdict {
            result_cid: did.clone(),
            heldout_rows: 40,
            loss,
            answers: None,
            accepted: true,
            reason: "accepted".into(),
        };
        let word = put(
            "verdict",
            Body::Verdict(verdict),
            link(1, Some(asked)),
            4,
            None,
        );
        let local = job(DataClass::Private, Placement::Local);
        put("job-local", Body::Job(local), link(3, Some(j)), 9, None);
        put("plan-hybrid", Body::Plan(plan), link(0, None), 7, Some(&pq));
        // Row-by-row counts: two answers fewer in total, which chance explains, so the adapter may be kept.
        let mut paired = run();
        paired.answers = Some(Answers {
            n: 300,
            before: 150,
            after: 148,
            wins: Some(20),
            losses: Some(22),
        });
        let o = Outcome {
            plan_cid: p.clone(),
            run: paired,
        };
        let own = put("result-paired", Body::Result(o), link(0, None), 6, None);
        // Two machines did the same training (LTS-7); benchmarks without and with an adapter (DST-8).
        let replay = crate::replay::LoraReplay {
            result_cid: did,
            second_cid: cid("second result"),
            same_weights: false,
            distance_micro: 3_100,
            agrees: true,
        };
        put("replay", Body::Replay(replay), link(2, Some(word)), 4, None);
        put(
            "effect",
            Body::Effect(crate::effect::tests::sample()),
            link(1, Some(own)),
            6,
            None,
        );
        if let Some(dir) = std::env::var_os("NEXUS_DISTIL_VECTORS") {
            for (name, bytes) in files {
                std::fs::write(
                    std::path::Path::new(&dir).join(format!("distil-{name}.json")),
                    bytes,
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn row_by_row_answers_decide_the_gate() {
        let with = |n, before, wins, losses| {
            let mut r = run();
            r.answers = Some(Answers {
                n,
                before,
                after: before + wins - losses,
                wins: Some(wins),
                losses: Some(losses),
            });
            r
        };
        // One answer fewer of twenty is chance: the first real run would have been kept.
        let r = with(20, 12, 2, 3);
        r.check().unwrap();
        assert_eq!(r.answers.as_ref().unwrap().verdict(), "no_clear_difference");
        // The same totals without the row-by-row counts keep the old rule.
        let mut old = r.clone();
        (
            old.answers.as_mut().unwrap().wins,
            old.answers.as_mut().unwrap().losses,
        ) = (None, None);
        assert_eq!(old.check().unwrap_err(), "gate_not_passed");
        assert_eq!(old.answers.as_ref().unwrap().verdict(), "counts_only");
        // Four lost and none won is more than chance: nobody can sign "kept" over it.
        assert_eq!(with(20, 12, 0, 4).check().unwrap_err(), "gate_not_passed");
        assert_eq!(
            with(300, 150, 22, 38).check().unwrap_err(),
            "gate_not_passed"
        );
        with(300, 150, 23, 37).check().unwrap();
        assert_eq!(with(300, 150, 38, 22).answers.unwrap().verdict(), "better");
        // Counts that do not add up, or only one of the two.
        let bad: [fn(&mut Answers); 5] = [
            |a| a.after += 1,
            |a| a.wins = Some(9),
            |a| a.losses = Some(13),
            |a| a.wins = None,
            |a| a.losses = None,
        ];
        for edit in bad {
            let mut r = with(20, 12, 2, 3);
            edit(r.answers.as_mut().unwrap());
            assert_eq!(r.check().unwrap_err(), "bad_answers");
        }
        // Two answer lists of the same rows give the counts.
        let a = Answers::paired(
            &[true, true, false, false, true],
            &[true, false, true, false, true],
        );
        assert_eq!(
            (a.n, a.before, a.after, a.wins, a.losses),
            (5, 3, 3, Some(1), Some(1))
        );
        // Older records keep their exact bytes: absent counts are not written.
        let text = serde_json::to_string(&old.answers).unwrap();
        assert_eq!(text, r#"{"n":20,"before":12,"after":11}"#);
    }

    #[test]
    fn every_edited_byte_is_refused() {
        let (_, p) = proven();
        let bytes = seal(&Body::Plan(p), link(0, None), &key(9), None).unwrap();
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 1;
            assert!(open(&b, Policy::default()).is_err(), "byte {i}");
        }
        let mut spaced = bytes.clone();
        spaced.push(b' ');
        assert_eq!(
            open(&spaced, Policy::default()).unwrap_err(),
            "not_canonical"
        );
        assert_eq!(
            open(&vec![b'['; MAX_RECORD + 1], Policy::default()).unwrap_err(),
            "too_big"
        );
        assert!(open(&vec![b'['; MAX_RECORD], Policy::default()).is_err());
        let pq_only = Policy { require_pq: true };
        assert!(open(&bytes, pq_only).is_err());
    }

    #[test]
    fn a_plan_must_be_proven_by_its_own_numbers() {
        let (_, good) = proven();
        good.check().unwrap();
        let bad: [(&str, fn(&mut Plan)); 9] = [
            ("not_proven", |p| std::mem::swap(&mut p.wins, &mut p.losses)),
            ("not_proven", |p| p.gain_micro = 19_999),
            ("items_mismatch", |p| p.items += 1),
            ("bad_evidence", |p| p.evidence.push(p.evidence[0].clone())),
            ("bad_evidence", |p| p.evidence.clear()),
            ("same_model", |p| p.student.cid = p.teacher.cid.clone()),
            ("licence_refused", |p| p.scope = Scope::Refused),
            ("too_many_generations", |p| p.generation = 4),
            ("bad_model_name", |p| p.teacher.name = "a\u{1b}[2J".into()),
        ];
        for (code, edit) in bad {
            let mut p = good.clone();
            edit(&mut p);
            assert_eq!(p.check().unwrap_err(), code);
            assert!(seal(&Body::Plan(p), link(0, None), &key(9), None).is_err());
        }
        let mut p = good;
        p.reach = Reach::Network;
        p.scope = Scope::LocalOnly;
        assert_eq!(p.check().unwrap_err(), "licence_local_only");
    }

    #[test]
    fn an_audit_recomputes_the_choice() {
        let reg = Registry::builtin();
        let (e, plan) = proven();
        audit_plan(&reg, &plan, &e, false).unwrap();
        assert_eq!(
            audit_plan(&reg, &plan, &e[..1], false).unwrap_err(),
            "evidence_missing"
        );
        // Inflated but still "proven" counts.
        let mut p = plan.clone();
        p.wins += 10;
        assert_eq!(
            audit_plan(&reg, &p, &e, false).unwrap_err(),
            "evidence_says_otherwise"
        );
        // Teacher and student swapped, evidence unchanged.
        let mut p = plan.clone();
        std::mem::swap(&mut p.teacher, &mut p.student);
        assert!(audit_plan(&reg, &p, &e, false).is_err());
        // A network plan needs a second producer.
        let mut p = plan.clone();
        p.reach = Reach::Network;
        assert_eq!(
            audit_plan(&reg, &p, &e, false).unwrap_err(),
            "evidence_says_otherwise"
        );
        // A looser licence decision than the table gives.
        let mut p = plan;
        p.teacher.licence = "CC-BY-NC-4.0".into();
        assert_eq!(
            audit_plan(&reg, &p, &e, false).unwrap_err(),
            "licence_differs"
        );
    }

    #[test]
    fn kept_needs_a_passed_gate() {
        run().check().unwrap();
        let bad: [(&str, fn(&mut Run)); 10] = [
            ("gate_not_passed", |r| r.loss_after_micro = 1_990_000),
            ("gate_not_passed", |r| {
                r.answers.as_mut().unwrap().after = 4;
            }),
            ("bad_kept", |r| r.adapter_cid = None),
            ("bad_kept", |r| r.kept = false),
            ("bad_kept", |r| r.reason = "too_small".into()),
            ("same_rows", |r| r.heldout_sha256 = r.train_sha256.clone()),
            ("bad_settings", |r| r.settings.top_k = 0),
            ("bad_settings", |r| {
                (r.mode, r.settings.top_k) = (Mode::Answers, 0);
            }),
            ("bad_answers", |r| r.answers.as_mut().unwrap().after = 21),
            ("bad_loss", |r| r.loss_after_micro = -1),
        ];
        for (code, edit) in bad {
            let mut r = run();
            edit(&mut r);
            assert_eq!(r.check().unwrap_err(), code);
        }
        let mut dropped = run();
        (dropped.kept, dropped.adapter_cid) = (false, None);
        (dropped.reason, dropped.loss_after_micro) = ("loss_gain_too_small".into(), 1_999_000);
        dropped.check().unwrap();
        // Exactly one percent is enough.
        assert!(gate(1000, 990, None) && !gate(1000, 991, None) && !gate(0, 0, None));
    }

    #[test]
    fn a_check_cannot_contradict_its_numbers() {
        let mut c = Check {
            result_cid: cid("r"),
            heldout_sha256: "dd".repeat(32),
            loss_before_micro: 2_000_000,
            loss_after_micro: 1_500_000,
            answers: None,
            agrees: true,
            hardware: "other cpu".into(),
        };
        c.check().unwrap();
        c.loss_after_micro = 2_100_000;
        assert_eq!(c.check().unwrap_err(), "bad_agrees");
        c.agrees = false;
        c.check().unwrap();
    }

    #[test]
    fn chain_fields_are_checked() {
        let (_, p) = proven();
        let b = Body::Plan(p);
        for l in [
            link(0, Some(cid("x"))),
            link(1, None),
            link(1, Some("x".into())),
            link(1 << 53, Some(cid("x"))),
        ] {
            assert_eq!(seal(&b, l, &key(9), None).unwrap_err(), "bad_chain");
        }
        let mut l = link(0, None);
        l.created_at = "2026-02-30T00:00:00Z".into();
        assert_eq!(seal(&b, l, &key(9), None).unwrap_err(), "bad_created_at");
    }
}
