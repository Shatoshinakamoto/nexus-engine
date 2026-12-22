//! File: crates/nexus-runtime/src/decide_escalate.rs
//!
//! Security summary: CWE-636, CWE-345, CWE-367, CWE-400, CWE-835, CWE-20, CWE-117, NIST SI-7, SI-10, SI-17 (below).
//!
//! Purpose: `nexus-runtime decide --escalate-below T`: a small model answers every decision, and only the ones it is
//! unsure about are asked once more of a second model (network benchmark scoring plan row NBS-48, nexus-database row
//! NXDB-74). The person names the second model, or lets its own measured score choose it: the smallest installed model
//! that is larger than the first and meets a minimum on a named benchmark.
//!
//! No rule is copied here:
//! - "unsure" is crate `nxdb`'s: `escalate::Policy`, `confidence` and the stored `Temperatures`;
//! - "good enough" is `bench_pick` and crate `nexus-bench`: this computer's newest own signed result.
//!
//! Inputs/outputs and trust boundaries:
//! - Questions and options are UNTRUSTED text; they only become prompt tokens (`decision.rs` validates them).
//! - The temperatures file, the models, the models folder and the results folder are named by the person who runs the
//!   command. Result files stay untrusted until their signature is verified.
//! - Output: one [`Line`] per item in input order, plus short notes for the terminal (names from allow-lists, fixed
//!   reason codes, numbers; never question text).
//!
//! Security controls:
//! - Fail closed (CWE-636, NIST SI-17): an answer that could not be confirmed is marked `uncertain` with a reason,
//!   never `accept`. A model without a stored temperature is refused unless raw confidence was asked for. A confidence
//!   that is not a number counts as 0. A minimum nobody meets is not lowered.
//! - Integrity (CWE-345, NIST SI-7): a model chosen by score is known by the hash of its bytes and by a verified result
//!   signed by this computer's key. Its file is looked at again after loading (CWE-367).
//! - No loops (CWE-835): two passes by construction, so an item is answered at most twice.
//! - Resource limits (CWE-400): everything that can be checked is checked before a model is loaded; the first model is
//!   released before the second is loaded; nothing is hashed or loaded when no item needs it.
//!
//! Dependencies: nexus-nxdb (rule), nexus-bench and nexus-pq-sign (through `bench_pick`), serde. Nothing new.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use nexus_bench::registry::Registry;
use nexus_nxdb::escalate::{confidence, valid_model_name, Policy, Step, Temperatures};
use nexus_pq_sign::hybrid::Policy as SignaturePolicy;
use serde::Serialize;

use crate::bench_pick::{installed, load_results, pick, CidCache, Installed, PickParams, Settings};
use crate::decision::{self, DecisionKind, DecisionRequest, DecisionResult};
use crate::{Result, RuntimeError};

/// `reason`: the second answer is below the threshold too.
pub const BELOW_THRESHOLD: &str = "below_threshold";
/// `reason`: no installed model may be the second one.
pub const NO_NEXT_MODEL: &str = "no_next_model";
/// `reason`: the second model could not be loaded or could not answer.
pub const NEXT_MODEL_FAILED: &str = "next_model_failed";
/// Most refused models named in one note.
const MAX_NAMED: usize = 20;

/// One question: id (allow-listed by the caller), request, known answer.
pub type Item = (String, DecisionRequest, Option<usize>);

/// One loaded model, ready to answer. Dropping it releases the model.
pub type Decider = Box<dyn FnMut(&DecisionRequest) -> Result<DecisionResult>>;

/// How the confidence of an answer is read.
#[derive(Debug, Clone)]
pub enum Reading {
    /// The model's own probability. Small models are often too sure of themselves, so the person must ask for this.
    Raw,
    /// Through the temperature fitted for the model and kind (`nxdb escalate fit`).
    Stored(Temperatures),
}

impl Reading {
    /// True when the confidence of `model` can be read for every kind in `kinds`.
    fn covers(&self, model: &str, kinds: &BTreeSet<&'static str>) -> bool {
        match self {
            Reading::Raw => true,
            Reading::Stored(t) => kinds.iter().all(|k| t.get(model, k).is_some()),
        }
    }

    /// As [`Reading::covers`], with an error that says what to do.
    fn require(&self, model: &str, kinds: &BTreeSet<&'static str>) -> Result<()> {
        if self.covers(model, kinds) {
            return Ok(());
        }
        let kinds: Vec<&str> = kinds.iter().copied().collect();
        Err(bad(format!(
            "no stored temperature for model \"{model}\" and every kind asked ({}); fit it with `nxdb escalate fit`, \
             give the name it is stored under, or pass --raw-confidence",
            kinds.join(", ")
        )))
    }

    /// The confidence of `r` as an answer of `model`, and the temperature used (`None` = raw).
    ///
    /// Security: a value that is not a number, and a missing temperature (which the checks before loading rule out),
    /// both read as 0, so a fault can never pass for "sure" (CWE-636).
    fn read(&self, model: &str, r: &DecisionResult) -> (f64, Option<f64>) {
        let (c, t) = match self {
            Reading::Raw => (confidence(&r.logprobs, 1.0).1, None),
            Reading::Stored(s) => match s.get(model, kind_key(r.kind)) {
                Some(t) => (confidence(&r.logprobs, t).1, Some(t)),
                None => (0.0, None),
            },
        };
        (if c.is_finite() { c } else { 0.0 }, t)
    }
}

/// Where the second model comes from.
#[derive(Debug, Clone)]
pub enum Next {
    /// The person named it: path as for the first model, and its name in the temperatures file.
    Named { path: PathBuf, name: String },
    /// Its measured score chooses it.
    ByScore(ByScore),
}

/// "The smallest installed model that is larger than the first and is at least this good."
#[derive(Debug, Clone)]
pub struct ByScore {
    /// Folder with the installed models (single files directly in it).
    pub models_dir: PathBuf,
    /// This computer's result-signing key and its folder of signed results.
    pub who: Settings,
    /// Benchmark, minimum and limits: the same values as `GET /v1/nexus/bench/pick`.
    pub ask: PickParams,
    /// Which signatures count.
    pub signatures: SignaturePolicy,
    /// The current time in seconds since 1970, for the age limit.
    pub now: i64,
}

/// One escalating run.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The first model, as the person gave it.
    pub model: PathBuf,
    /// Its name in the temperatures file and in the output.
    pub name: String,
    /// The threshold.
    pub policy: Policy,
    pub reading: Reading,
    pub next: Next,
}

/// The first answer of an item that was asked twice.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct First {
    pub model: String,
    pub chosen: usize,
    pub confidence: f64,
    pub temperature: Option<f64>,
    pub total_ms: f64,
}

/// Why a model was allowed to be the second one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proof {
    /// Content id of the model file (what `nexus-share cid` prints).
    pub model_cid: String,
    /// Content id of the signed result that met the minimum.
    pub result_cid: String,
}

/// How the final answer of an item was reached.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Escalation {
    /// `accept` (sure enough) or `uncertain`.
    pub step: Step,
    /// How many models answered: 1 or 2.
    pub attempts: u8,
    /// The model that gave `result`.
    pub model: String,
    /// Its confidence, read through `temperature` (`null` = the raw probability).
    pub confidence: f64,
    pub temperature: Option<f64>,
    /// Why the item is `uncertain`: one of the constants of this module.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The first answer, when the item was answered twice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<First>,
    /// Why this second model, when its score chose it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<Proof>,
}

/// One output line. The first four fields are those of a plain `decide` line, so `nxdb decide-eval` reads both.
#[derive(Debug, Clone, Serialize)]
pub struct Line {
    pub id: String,
    pub answer: Option<usize>,
    /// The final answer.
    pub result: DecisionResult,
    /// Always `null`: `--compare-generate` is not offered together with escalation.
    pub generate: Option<()>,
    pub escalation: Escalation,
}

/// The outcome of [`run`].
#[derive(Debug, Clone)]
pub struct Report {
    /// One line per item, in input order.
    pub lines: Vec<Line>,
    /// Set when the second model failed. The lines are complete and honest, but the command must not end as a success.
    pub failed: Option<String>,
}

/// The second model of a run.
struct Chosen {
    path: PathBuf,
    name: String,
    /// Only when its score chose it: the proof, the file as it was when it was hashed, and the score in words.
    by_score: Option<(Proof, Installed, String)>,
}

/// The outcome of a search by score: the model found, and the larger ones that were not taken, with a fixed reason.
struct Search {
    next: Option<Chosen>,
    refused: Vec<(String, &'static str)>,
}

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}

/// The name of a decision kind in the temperatures file.
fn kind_key(k: DecisionKind) -> &'static str {
    match k {
        DecisionKind::Choice => "choice",
        DecisionKind::Score => "score",
        DecisionKind::YesNo => "yes_no",
    }
}

/// The name a model goes by unless the person gives one: a file's name without its extension, a folder's full name,
/// or the text itself for a reference such as `ollama:qwen2.5:0.5b`.
///
/// Returns `None` when that is not a name the temperatures file accepts (it is echoed, CWE-117).
pub fn default_name(model: &Path) -> Option<String> {
    let text = if model.is_file() {
        model.file_stem()?
    } else if model.is_dir() {
        model.file_name()?
    } else {
        model.as_os_str()
    };
    text.to_str()
        .filter(|t| valid_model_name(t))
        .map(str::to_string)
}

impl ByScore {
    /// Checks what can be checked before a model is loaded.
    fn check(&self, first: &Path) -> Result<()> {
        let ask = self.ask.to_min().map_err(|_| {
            bad(
                "a value of the minimum is out of range (items 1..=10000000, days 1..=3650, benchmark 1..=64 \
                 characters, hardware 1..=200 characters)",
            )
        })?;
        if Registry::builtin().get(ask.benchmark).is_none() {
            return Err(bad(
                "unknown benchmark; `nexus-bench registry` lists the known ones",
            ));
        }
        if !self.models_dir.is_dir() {
            return Err(bad("the folder of installed models can't be read"));
        }
        if !self.who.results.is_dir() {
            return Err(bad(
                "the folder of this computer's signed results can't be read",
            ));
        }
        if !first.is_file() {
            return Err(bad(
                "choosing by score compares file sizes, so the first model must be one file; name the second model \
                 instead",
            ));
        }
        Ok(())
    }

    /// Finds the second model.
    ///
    /// `usable` says whether a model's confidence can be read (a stored temperature for every kind that is asked).
    ///
    /// # Errors
    /// A fixed code when the search itself is not possible.
    ///
    /// Security: the cheap checks (size, temperature, licence) come before any file is hashed (CWE-400).
    fn search(
        &self,
        first: &Path,
        usable: impl Fn(&str) -> bool,
    ) -> std::result::Result<Search, &'static str> {
        let above = std::fs::metadata(first)
            .map_err(|_| "first_model_unreadable")?
            .len();
        let (mut fit, mut refused) = (Vec::new(), Vec::new());
        // Strictly larger: the same file, a copy of it or a smaller model would not settle a doubt.
        for m in installed(&self.models_dir) {
            if m.bytes <= above {
                continue;
            }
            if !usable(&m.name) {
                refused.push((m.name, "not_calibrated"));
            } else if crate::licence_gate::enforce(&m.path).is_err() {
                // SECURITY: nobody named this file, so the operator's opt-in licence rule applies (LIC-6, NIST AC-3).
                refused.push((m.name, "licence"));
            } else {
                fit.push(m);
            }
        }
        let ask = self.ask.to_min()?;
        let (results, _) = load_results(&self.who.results, self.signatures);
        let out = pick(
            &Registry::builtin(),
            &fit,
            &results,
            (&self.who.key, self.ask.hardware.as_deref()),
            &ask,
            self.now,
            &mut CidCache::default(),
        )?;
        refused.extend(out.refused);
        let next = match (out.pick, out.path) {
            (Some((name, model_cid, _, met)), Some(path)) => {
                let words = format!(
                    "{} {} on {} items, at least {} asked",
                    ask.benchmark,
                    met.value_micro as f64 / 1e6,
                    met.n_items,
                    ask.limit_micro as f64 / 1e6
                );
                let proof = Proof {
                    model_cid,
                    result_cid: met.result_cid,
                };
                fit.into_iter().find(|m| m.path == path).map(|file| Chosen {
                    path,
                    name,
                    by_score: Some((proof, file, words)),
                })
            }
            _ => None,
        };
        Ok(Search { next, refused })
    }
}

impl Plan {
    /// Checks everything that can be checked before a model is loaded.
    ///
    /// Security: a bad item, a missing temperature or a wrong setting stops the command at once instead of after an
    /// hour of answers (CWE-400), and nothing is answered under a rule that can't be applied (CWE-636).
    fn check(&self, items: &[Item]) -> Result<()> {
        let mut kinds = BTreeSet::new();
        for (id, req, _) in items {
            decision::validate(req).map_err(|e| in_item(id, &e))?;
            kinds.insert(kind_key(req.kind));
        }
        self.reading.require(&self.name, &kinds)?;
        match &self.next {
            Next::Named { path, name } => {
                if same_model(&self.model, path) {
                    return Err(bad(
                        "the second model is the first model; it would give the same answer again",
                    ));
                }
                self.reading.require(name, &kinds)
            }
            Next::ByScore(s) => s.check(&self.model),
        }
    }

    /// The second model for items of these kinds, or `None` when no installed model may be it. Says what it found.
    fn second(
        &self,
        kinds: &BTreeSet<&'static str>,
        note: &mut impl FnMut(&str),
    ) -> std::result::Result<Option<Chosen>, &'static str> {
        let by_score = match &self.next {
            Next::Named { path, name } => {
                return Ok(Some(Chosen {
                    path: path.clone(),
                    name: name.clone(),
                    by_score: None,
                }))
            }
            Next::ByScore(s) => s,
        };
        let found = by_score.search(&self.model, |name| self.reading.covers(name, kinds))?;
        match &found.next {
            Some(n) => {
                let words = n.by_score.as_ref().map_or("", |b| b.2.as_str());
                note(&format!(
                    "second model: {}, the smallest larger model here that is good enough ({words})",
                    n.name
                ));
            }
            None => note("no larger model here is good enough; the unsure items stay uncertain"),
        }
        if !found.refused.is_empty() {
            let mut names: Vec<String> = found
                .refused
                .iter()
                .take(MAX_NAMED)
                .map(|(n, why)| format!("{n} ({why})"))
                .collect();
            if found.refused.len() > MAX_NAMED {
                names.push(format!("and {} more", found.refused.len() - MAX_NAMED));
            }
            note(&format!("not taken: {}", names.join(", ")));
        }
        Ok(found.next)
    }
}

/// An error that names the item it belongs to (ids are allow-listed by the caller).
fn in_item(id: &str, e: &RuntimeError) -> RuntimeError {
    bad(format!("item {id}: {e}"))
}

/// True when both paths name the same file or folder, or are the same reference.
fn same_model(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// One untimed answer before a longer pass, as plain `decide` does, so the first timed item does not pay for paging
/// the weights in. A failure shows up again in the timed call.
fn warm_up(ask: &mut Decider, first: &DecisionRequest, items: usize) {
    if items > 1 {
        let _ = ask(first);
    }
}

/// Answers every item with the first model, then asks a second model once about the ones the first was unsure about.
///
/// * `load` - opens a model; it is called at most twice, and the first model is dropped before the second call.
/// * `note` - gets short lines for the terminal while the run goes on.
///
/// # Errors
/// A failed check, or a first model that can't be loaded or can't answer an item: nothing is returned then. A second
/// model that fails is not an error here: the first answers are kept, marked `uncertain`, and `Report::failed` is set.
///
/// Security: see the file header. `Step::Accept` is the only step that is read as "sure"; anything else is
/// `uncertain`, whatever the rule may return in the future (CWE-636).
pub fn run(
    plan: &Plan,
    items: &[Item],
    mut load: impl FnMut(&Path) -> Result<Decider>,
    mut note: impl FnMut(&str),
) -> Result<Report> {
    plan.check(items)?;
    let mut report = Report {
        lines: Vec::with_capacity(items.len()),
        failed: None,
    };
    let Some((_, req, _)) = items.first() else {
        return Ok(report);
    };
    let mut ask = load(&plan.model)?;
    warm_up(&mut ask, req, items.len());
    let mut unsure = Vec::new();
    for (i, (id, req, answer)) in items.iter().enumerate() {
        let result = ask(req).map_err(|e| in_item(id, &e))?;
        let (confidence, temperature) = plan.reading.read(&plan.name, &result);
        let sure = plan.policy.step(confidence, 0) == Step::Accept;
        if !sure {
            unsure.push(i);
        }
        report.lines.push(Line {
            id: id.clone(),
            answer: *answer,
            result,
            generate: None,
            escalation: Escalation {
                step: if sure { Step::Accept } else { Step::Uncertain },
                attempts: 1,
                model: plan.name.clone(),
                confidence,
                temperature,
                // Stays unless a second model answers.
                reason: (!sure).then_some(NO_NEXT_MODEL),
                first: None,
                proof: None,
            },
        });
    }
    // The first model is released before another one is opened, so both are never in memory together (CWE-400).
    drop(ask);
    note(&format!(
        "{} sure about {} of {} items; {} below {}",
        plan.name,
        items.len() - unsure.len(),
        items.len(),
        unsure.len(),
        plan.policy.threshold
    ));
    if !unsure.is_empty() {
        let kinds = unsure.iter().map(|&i| kind_key(items[i].1.kind)).collect();
        match plan.second(&kinds, &mut note) {
            Ok(Some(next)) => ask_again(plan, items, &unsure, &next, &mut load, &mut report),
            Ok(None) => {}
            Err(code) => {
                report.failed = Some(format!("no second model could be looked for: {code}"))
            }
        }
        let accepted = |i: &&usize| report.lines[**i].escalation.step == Step::Accept;
        let sure_now = unsure.iter().filter(accepted).count();
        note(&format!(
            "after asking again: {sure_now} accepted, {} uncertain",
            unsure.len() - sure_now
        ));
        note_right_answers(&plan.name, &report.lines, &mut note);
    }
    Ok(report)
}

/// The second pass: loads `next` and puts its answers in place of the unsure ones.
fn ask_again(
    plan: &Plan,
    items: &[Item],
    unsure: &[usize],
    next: &Chosen,
    load: &mut impl FnMut(&Path) -> Result<Decider>,
    report: &mut Report,
) {
    // SECURITY: the file that was hashed and proven must still be the file that was opened (CWE-367).
    let same_file = || {
        next.by_score
            .as_ref()
            .is_none_or(|(_, file, _)| file.unchanged())
    };
    let opened = load(&next.path).and_then(|ask| {
        same_file()
            .then_some(ask)
            .ok_or_else(|| bad("the model file changed after its score was checked"))
    });
    let mut ask = match opened {
        Ok(a) => a,
        Err(e) => {
            for &i in unsure {
                report.lines[i].escalation.reason = Some(NEXT_MODEL_FAILED);
            }
            report.failed = Some(format!(
                "the second model {} could not be opened: {e}",
                next.name
            ));
            return;
        }
    };
    warm_up(&mut ask, &items[unsure[0]].1, unsure.len());
    for &i in unsure {
        let (id, req, _) = &items[i];
        let line = &mut report.lines[i];
        let result = match ask(req) {
            Ok(r) => r,
            Err(e) => {
                // One item it can't answer (for example a text too long for it) does not cost the others theirs.
                line.escalation.reason = Some(NEXT_MODEL_FAILED);
                report.failed.get_or_insert_with(|| {
                    format!("the second model {}: {}", next.name, in_item(id, &e))
                });
                continue;
            }
        };
        let (confidence, temperature) = plan.reading.read(&next.name, &result);
        let sure = plan.policy.step(confidence, 1) == Step::Accept;
        let first = First {
            model: line.escalation.model.clone(),
            chosen: line.result.chosen,
            confidence: line.escalation.confidence,
            temperature: line.escalation.temperature,
            total_ms: line.result.total_ms,
        };
        line.result = result;
        line.escalation = Escalation {
            step: if sure { Step::Accept } else { Step::Uncertain },
            attempts: 2,
            model: next.name.clone(),
            confidence,
            temperature,
            reason: (!sure).then_some(BELOW_THRESHOLD),
            first: Some(first),
            proof: next.by_score.as_ref().map(|(p, ..)| p.clone()),
        };
    }
}

/// When right answers are known, says how many the first model alone had and how many there are now.
fn note_right_answers(first_name: &str, lines: &[Line], note: &mut impl FnMut(&str)) {
    let known: Vec<(&Line, usize)> = lines.iter().filter_map(|l| Some((l, l.answer?))).collect();
    if known.is_empty() {
        return;
    }
    let first = known.iter().filter(|(l, a)| {
        let chosen = l
            .escalation
            .first
            .as_ref()
            .map_or(l.result.chosen, |f| f.chosen);
        chosen == *a
    });
    let now = known.iter().filter(|(l, a)| l.result.chosen == *a);
    note(&format!(
        "right answers: {} of {} by {first_name} alone, {} after asking again",
        first.count(),
        known.len(),
        now.count()
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_pick::tests::{hexkey, model, result, scratch, AT, NOW};
    use crate::decision::ScoringMode;
    use nexus_nxdb::escalate::{TempEntry, KINDS};
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    /// A yes/no question whose id is its text.
    fn item(q: &str, answer: Option<usize>) -> Item {
        let req = DecisionRequest {
            kind: DecisionKind::YesNo,
            question: q.into(),
            options: Vec::new(),
            mode: None,
            chat: true,
        };
        (q.into(), req, answer)
    }

    /// Made-up models: `(file name, question, probability of "yes")`. A file without a row can't be loaded, a
    /// question without a row can't be answered.
    #[derive(Clone, Default)]
    struct Fakes {
        rows: Rc<Vec<(&'static str, &'static str, f64)>>,
        loaded: Rc<RefCell<Vec<String>>>,
        asked: Rc<RefCell<Vec<String>>>,
        in_memory: Rc<Cell<usize>>,
    }

    /// Counts a made-up model as in memory until it is dropped.
    struct InMemory(Rc<Cell<usize>>);
    impl Drop for InMemory {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    impl Fakes {
        fn new(rows: &[(&'static str, &'static str, f64)]) -> Fakes {
            Fakes {
                rows: Rc::new(rows.to_vec()),
                ..Fakes::default()
            }
        }
        fn load(&self, path: &Path) -> Result<Decider> {
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            // SECURITY: two models in memory together would double the need (CWE-400).
            assert_eq!(self.in_memory.get(), 0, "another model is still loaded");
            self.loaded.borrow_mut().push(name.clone());
            if !self.rows.iter().any(|r| r.0 == name) {
                return Err(bad("made-up load failure"));
            }
            self.in_memory.set(1);
            let guard = InMemory(self.in_memory.clone());
            let (rows, asked) = (self.rows.clone(), self.asked.clone());
            Ok(Box::new(move |req| {
                let _ = &guard;
                asked.borrow_mut().push(format!("{name} {}", req.question));
                let p = rows.iter().find(|r| r.0 == name && r.1 == req.question);
                let p = p.ok_or_else(|| bad("made-up answer failure"))?.2;
                Ok(DecisionResult {
                    kind: req.kind,
                    mode: ScoringMode::Label,
                    options: vec!["yes".into(), "no".into()],
                    probs: vec![p, 1.0 - p],
                    logprobs: vec![p.ln(), (1.0 - p).ln()],
                    chosen: usize::from(p < 0.5),
                    confidence: p.max(1.0 - p),
                    label_mass: Some(1.0),
                    expected_level: None,
                    prompt_tokens: 1,
                    option_tokens: 0,
                    prefill_ms: 1.0,
                    total_ms: 2.0,
                })
            }))
        }
    }

    fn named(reading: Reading) -> Plan {
        Plan {
            model: "/m/small.gguf".into(),
            name: "small".into(),
            policy: Policy::new(0.8).unwrap(),
            reading,
            next: Next::Named {
                path: "/m/large.gguf".into(),
                name: "large".into(),
            },
        }
    }
    fn temps(entries: &[(&str, f64)]) -> Reading {
        let mut t = Temperatures::default();
        for (model, temperature) in entries {
            t.upsert(TempEntry {
                model: (*model).into(),
                kind: "yes_no".into(),
                temperature: *temperature,
                fitted_on: 20,
                nll_raw: 1.0,
                nll_tempered: 1.0,
            })
            .unwrap();
        }
        Reading::Stored(t)
    }
    fn go(plan: &Plan, items: &[Item], f: &Fakes) -> (Result<Report>, Vec<String>) {
        let mut notes = Vec::new();
        let r = run(plan, items, |p| f.load(p), |n| notes.push(n.to_string()));
        assert_eq!(f.in_memory.get(), 0, "a model was not released");
        (r, notes)
    }

    #[test]
    fn sure_answers_load_no_second_model() {
        let f = Fakes::new(&[("small.gguf", "a", 0.95), ("small.gguf", "b", 0.1)]);
        let (r, notes) = go(
            &named(Reading::Raw),
            &[item("a", Some(0)), item("b", None)],
            &f,
        );
        let r = r.unwrap();
        assert_eq!(*f.loaded.borrow(), ["small.gguf"]);
        assert!(r.failed.is_none() && r.lines.len() == 2);
        for l in &r.lines {
            let e = &l.escalation;
            assert_eq!((e.step, e.attempts, e.reason), (Step::Accept, 1, None));
            assert!(e.first.is_none() && e.proof.is_none() && e.temperature.is_none());
        }
        assert_eq!(notes, ["small sure about 2 of 2 items; 0 below 0.8"]);
        // Nothing to do: nothing is loaded at all.
        let f = Fakes::default();
        assert!(go(&named(Reading::Raw), &[], &f)
            .0
            .unwrap()
            .lines
            .is_empty());
        assert!(f.loaded.borrow().is_empty());
    }

    #[test]
    fn only_unsure_items_are_asked_again_and_only_once() {
        let f = Fakes::new(&[
            ("small.gguf", "a", 0.95),
            ("small.gguf", "b", 0.6),
            ("small.gguf", "c", 0.05),
            ("small.gguf", "d", 0.45),
            ("large.gguf", "b", 0.02), // sure, and it changes the answer
            ("large.gguf", "d", 0.7),  // still not sure
        ]);
        let items = [
            item("a", Some(0)),
            item("b", Some(1)),
            item("c", Some(1)),
            item("d", Some(1)),
        ];
        let (r, notes) = go(&named(Reading::Raw), &items, &f);
        let r = r.unwrap();
        assert!(r.failed.is_none());
        let ids: Vec<&str> = r.lines.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c", "d"]); // input order, although b and d were answered last
        let asked = f.asked.borrow();
        let large: Vec<&String> = asked
            .iter()
            .filter(|a| a.starts_with("large.gguf"))
            .collect();
        // One untimed warm-up, then each unsure item once. SECURITY: never a third round (CWE-835).
        assert_eq!(large, ["large.gguf b", "large.gguf b", "large.gguf d"]);
        assert_eq!(*f.loaded.borrow(), ["small.gguf", "large.gguf"]);

        let b = &r.lines[1].escalation;
        assert_eq!((b.step, b.attempts, b.reason), (Step::Accept, 2, None));
        assert_eq!((b.model.as_str(), r.lines[1].result.chosen), ("large", 1));
        let first = b.first.as_ref().unwrap();
        assert_eq!((first.model.as_str(), first.chosen), ("small", 0));
        assert!((first.confidence - 0.6).abs() < 1e-12 && (b.confidence - 0.98).abs() < 1e-12);

        // SECURITY: a second doubt is said out loud, with the second model's answer (CWE-636).
        let d = &r.lines[3].escalation;
        assert_eq!(
            (d.step, d.attempts, d.reason),
            (Step::Uncertain, 2, Some(BELOW_THRESHOLD))
        );
        assert_eq!(r.lines[3].result.chosen, 0);
        assert!(b.proof.is_none()); // the person named this model, no score chose it
        assert_eq!(
            notes,
            [
                "small sure about 2 of 4 items; 2 below 0.8",
                "after asking again: 1 accepted, 1 uncertain",
                // d was right with the small model ("no") and is wrong with the large one: shown, not hidden.
                "right answers: 3 of 4 by small alone, 3 after asking again",
            ]
        );
    }

    #[test]
    fn a_stored_temperature_decides_who_is_sure() {
        let f = Fakes::new(&[("small.gguf", "a", 0.9), ("large.gguf", "a", 0.9)]);
        let items = [item("a", None)];
        // Raw, 0.9 is above 0.8: accepted at once.
        assert_eq!(
            go(&named(Reading::Raw), &items, &f).0.unwrap().lines[0]
                .escalation
                .attempts,
            1
        );
        // This model is known to be far too sure (temperature 4): 0.9 reads as 0.634, so it is asked again. The
        // large model's 0.9 is worth what it says (temperature 1).
        let (r, _) = go(&named(temps(&[("small", 4.0), ("large", 1.0)])), &items, &f);
        let r = r.unwrap();
        let e = &r.lines[0].escalation;
        assert_eq!(
            (e.step, e.attempts, e.temperature),
            (Step::Accept, 2, Some(1.0))
        );
        let first = e.first.as_ref().unwrap();
        assert_eq!(first.temperature, Some(4.0));
        assert!(
            (first.confidence - 0.634).abs() < 1e-3,
            "{}",
            first.confidence
        );
    }

    #[test]
    fn what_can_be_checked_is_checked_before_a_model_is_loaded() {
        let f = Fakes::new(&[("small.gguf", "a", 0.6), ("large.gguf", "a", 0.9)]);
        let items = [item("a", None)];
        let refused = |plan: &Plan, items: &[Item], needle: &str| {
            let e = go(plan, items, &f).0.unwrap_err().to_string();
            assert!(e.contains(needle), "{e}");
        };
        // SECURITY: a model whose confidence can't be read is refused, not read raw (CWE-636, NIST SI-17).
        refused(&named(temps(&[("large", 1.0)])), &items, "model \"small\"");
        refused(&named(temps(&[("small", 1.0)])), &items, "model \"large\"");
        // A temperature for another kind of question does not count.
        let mut choice = items[0].clone();
        choice.1.kind = DecisionKind::Choice;
        choice.1.options = vec!["x".into(), "y".into()];
        let both = named(temps(&[("small", 1.0), ("large", 1.0)]));
        refused(&both, &[items[0].clone(), choice], "choice, yes_no");
        // The item that is wrong is named; the good one before it is not answered first.
        refused(&both, &[items[0].clone(), item(" ", None)], "item  :");
        let mut same = both.clone();
        same.next = Next::Named {
            path: same.model.clone(),
            name: "small".into(),
        };
        refused(&same, &items, "the second model is the first model");

        let d = scratch("decide-check");
        model(&d, "small.gguf", 1_000, 1);
        let good = by_score(&d, 0.5, Reading::Raw);
        let change = |f: &dyn Fn(&mut ByScore)| {
            let mut p = good.clone();
            if let Next::ByScore(s) = &mut p.next {
                f(s);
            }
            p
        };
        refused(&change(&|s| s.ask.min = f64::NAN), &items, "out of range");
        refused(
            &change(&|s| s.ask.min_items = Some(0)),
            &items,
            "out of range",
        );
        refused(
            &change(&|s| s.ask.benchmark = "no-such".into()),
            &items,
            "unknown benchmark",
        );
        refused(
            &change(&|s| s.models_dir = "/no/such/folder".into()),
            &items,
            "installed models",
        );
        refused(
            &change(&|s| s.who.results = "/no/such/folder".into()),
            &items,
            "signed results",
        );
        let mut folder = good.clone();
        folder.model = d.join("models");
        refused(&folder, &items, "must be one file");
        assert!(f.loaded.borrow().is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A plan that starts with `small.gguf` in `d/models` and lets the gsm8k score choose what comes next.
    fn by_score(d: &Path, min: f64, reading: Reading) -> Plan {
        Plan {
            model: d.join("models/small.gguf"),
            next: Next::ByScore(ByScore {
                models_dir: d.join("models"),
                who: Settings {
                    key: hexkey(1),
                    results: d.join("rec"),
                },
                ask: PickParams {
                    benchmark: "gsm8k".into(),
                    min,
                    min_items: None,
                    max_age_days: None,
                    confident: None,
                    hardware: None,
                },
                signatures: SignaturePolicy::default(),
                now: NOW,
            }),
            ..named(reading)
        }
    }

    #[test]
    fn a_score_chooses_the_smallest_larger_model_that_is_good_enough() {
        let d = scratch("decide-score");
        let tiny = model(&d, "tiny.gguf", 500, 9);
        let small = model(&d, "small.gguf", 1_000, 1);
        let copy = model(&d, "copy.gguf", 1_000, 1);
        let middle = model(&d, "middle.gguf", 300 * 1024, 2);
        let large = model(&d, "large.gguf", 600 * 1024, 3);
        assert_eq!(small, copy);
        result(&d, "t.json", 1, &tiny, 99, AT);
        result(&d, "s.json", 1, &small, 95, AT);
        result(&d, "m.json", 1, &middle, 70, AT);
        result(&d, "l.json", 1, &large, 90, AT);
        result(&d, "x.json", 2, &middle, 99, AT); // another computer's better run of the middle model
        let f = Fakes::new(&[
            ("small.gguf", "a", 0.6),
            ("middle.gguf", "a", 0.9),
            ("large.gguf", "a", 0.99),
        ]);
        let items = [item("a", Some(0))];
        let ask = |min: f64, reading: Reading| go(&by_score(&d, min, reading), &items, &f);

        // The tiny model, the first model and its copy all score higher, but none of them is larger than the first.
        let (r, notes) = ask(0.65, Reading::Raw);
        let r = r.unwrap();
        let e = &r.lines[0].escalation;
        assert_eq!((e.model.as_str(), e.step), ("middle", Step::Accept));
        let proof = e.proof.as_ref().unwrap();
        assert_eq!(proof.model_cid, middle);
        assert!(proof.result_cid.starts_with("baf") && proof.result_cid != middle);
        assert_eq!(
            notes[1],
            "second model: middle, the smallest larger model here that is good enough \
             (gsm8k 0.7 on 100 items, at least 0.65 asked)"
        );

        // SECURITY: only this computer's own results count (CWE-345), so 0.8 needs the large model.
        let (r, notes) = ask(0.8, Reading::Raw);
        assert_eq!(r.unwrap().lines[0].escalation.model, "large");
        assert_eq!(notes[2], "not taken: middle (below_minimum)");

        // A model without a stored temperature can't be judged, so the next larger one is taken.
        let t = temps(&[("small", 1.0), ("large", 1.0)]);
        let (r, notes) = ask(0.65, t);
        assert_eq!(r.unwrap().lines[0].escalation.model, "large");
        assert_eq!(notes[2], "not taken: middle (not_calibrated)");

        // SECURITY: nobody is good enough: the minimum is not lowered, the doubt is said, nothing is loaded.
        f.loaded.borrow_mut().clear();
        let (r, notes) = ask(0.95, Reading::Raw);
        let r = r.unwrap();
        let e = &r.lines[0].escalation;
        assert_eq!(
            (e.step, e.attempts, e.reason, e.model.as_str()),
            (Step::Uncertain, 1, Some(NO_NEXT_MODEL), "small")
        );
        assert!(r.failed.is_none()); // an answer of the rule, not a fault
        assert_eq!(*f.loaded.borrow(), ["small.gguf"]);
        assert!(notes[1].starts_with("no larger model here is good enough"));
        assert_eq!(
            notes[2],
            "not taken: middle (below_minimum), large (below_minimum)"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_second_model_that_fails_keeps_the_first_answers_and_fails_the_command() {
        let items = [item("a", None), item("b", None), item("c", None)];
        // It can't be opened.
        let f = Fakes::new(&[
            ("small.gguf", "a", 0.6),
            ("small.gguf", "b", 0.95),
            ("small.gguf", "c", 0.7),
        ]);
        let r = go(&named(Reading::Raw), &items, &f).0.unwrap();
        assert!(r.failed.unwrap().contains("could not be opened"));
        let reasons: Vec<_> = r.lines.iter().map(|l| l.escalation.reason).collect();
        assert_eq!(
            reasons,
            [Some(NEXT_MODEL_FAILED), None, Some(NEXT_MODEL_FAILED)]
        );
        assert!(r.lines.iter().all(|l| l.escalation.attempts == 1));
        // It can't answer one of them: the other one still gets its answer.
        let mut rows = f.rows.as_ref().clone();
        rows.push(("large.gguf", "c", 0.99));
        let r = go(&named(Reading::Raw), &items, &Fakes::new(&rows))
            .0
            .unwrap();
        assert!(r.failed.unwrap().contains("item a"));
        let e: Vec<_> = r
            .lines
            .iter()
            .map(|l| (l.escalation.attempts, l.escalation.reason))
            .collect();
        assert_eq!(e, [(1, Some(NEXT_MODEL_FAILED)), (1, None), (2, None)]);
        // The first model can't answer: nothing is returned, and the item is named.
        let f = Fakes::new(&[("small.gguf", "a", 0.6)]);
        let e = go(&named(Reading::Raw), &items, &f).0.unwrap_err();
        assert!(e.to_string().contains("item b"), "{e}");
    }

    #[test]
    fn a_file_swapped_after_its_score_was_checked_is_not_used() {
        let d = scratch("decide-swap");
        model(&d, "small.gguf", 1_000, 1);
        let large = model(&d, "large.gguf", 2_000, 3);
        result(&d, "l.json", 1, &large, 90, AT);
        let f = Fakes::new(&[("small.gguf", "a", 0.6), ("large.gguf", "a", 0.99)]);
        let plan = by_score(&d, 0.8, Reading::Raw);
        let swap = |p: &Path| {
            if p.ends_with("large.gguf") {
                std::fs::write(p, vec![7u8; 2_001]).unwrap(); // between the check and the load
            }
            f.load(p)
        };
        let r = run(&plan, &[item("a", None)], swap, |_| {}).unwrap();
        // SECURITY: what was proven is not what was opened (CWE-367).
        assert!(r.failed.unwrap().contains("changed after its score"));
        assert_eq!(r.lines[0].escalation.reason, Some(NEXT_MODEL_FAILED));
        assert_eq!(*f.asked.borrow(), ["small.gguf a"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_number_fault_never_reads_as_sure() {
        let f = Fakes::new(&[("small.gguf", "a", f64::NAN), ("large.gguf", "a", f64::NAN)]);
        let r = go(&named(Reading::Raw), &[item("a", None)], &f).0.unwrap();
        let e = &r.lines[0].escalation;
        assert_eq!(
            (e.step, e.attempts, e.confidence),
            (Step::Uncertain, 2, 0.0)
        );
        assert_eq!(e.first.as_ref().unwrap().confidence, 0.0);
    }

    #[test]
    fn names_and_lines_fit_the_nxdb_tools() {
        // The kind names are the ones the temperatures file uses and the ones a result is written with.
        for k in [
            DecisionKind::Choice,
            DecisionKind::Score,
            DecisionKind::YesNo,
        ] {
            assert!(KINDS.contains(&kind_key(k)));
            assert_eq!(serde_json::to_value(k).unwrap(), kind_key(k));
        }
        let f = Fakes::new(&[("small.gguf", "a", 0.6), ("large.gguf", "a", 0.9)]);
        let r = go(&named(Reading::Raw), &[item("a", Some(0))], &f)
            .0
            .unwrap();
        let line = serde_json::to_string(&r.lines[0]).unwrap();
        let (records, unparsed) = nexus_nxdb::decision::parse_jsonl(&line);
        assert_eq!((records.len(), unparsed), (1, 0));
        assert!(nexus_nxdb::decision::is_valid(&records[0]));
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["escalation"]["step"], "accept");
        assert!(v["generate"].is_null() && v["escalation"].get("reason").is_none());

        let d = scratch("decide-names");
        model(&d, "Qwen2.5-1.5B.q4.gguf", 10, 1);
        std::fs::create_dir(d.join("models/Qwen2.5-0.5B")).unwrap();
        model(&d, "not a name.gguf", 10, 1);
        let name = |p: &str| default_name(&d.join("models").join(p));
        assert_eq!(name("Qwen2.5-1.5B.q4.gguf").unwrap(), "Qwen2.5-1.5B.q4");
        assert_eq!(name("Qwen2.5-0.5B").unwrap(), "Qwen2.5-0.5B"); // a folder's dots are part of its name
        assert_eq!(name("not a name.gguf"), None); // SECURITY: names are echoed (CWE-117)
        assert_eq!(
            default_name(Path::new("ollama:qwen2.5:0.5b")).unwrap(),
            "ollama:qwen2.5:0.5b"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
