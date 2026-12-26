//! File: crates/nexus-runtime/src/distil_job.rs
//!
//! Purpose: real distillation of one language model into another (plan row DST-5, docs/roadmap/
//! AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md): a teacher prepares lessons, the student trains a LoRA adapter on
//! them, and the adapter is signed and written only when the student got measurably better on held-out rows. Used by
//! `nexus-runtime distil`; the run report goes into the ledger of `nexus-distil`.
//!
//! Inputs: two model files and up to three JSONL files chosen by the local person (row text is UNTRUSTED).
//! Outputs: a [`Run`] with measured numbers and, for a kept adapter, a signed `.nxu` file.
//!
//! Security (CWE and NIST references):
//!  - CWE-20 / CWE-400: settings, file sizes, row counts and the teacher cache are bounded before any weight is read.
//!  - CWE-345: rows that repeat benchmark items or held-out prompts are removed, so a better score means learning and
//!    not memory; a failed gate writes no adapter.
//!  - CWE-59: input links refused, the output is never overwritten. NIST SI-7: signed and self-verified update.
//!  - CWE-209 / CWE-532: errors name line numbers and fixed texts, never row content.
//!  - NIST SC-5: the stop hook is polled between lessons and steps. CPU only; no GPU device is created.
//!  - CWE-693: the question and the text of every lesson pass the content check of the chat routes. A refused row is
//!    left out and counted, so the student never learns from it.
//!
//! Dependencies: `lora_train` (trainer), `lora_overlay`, `nxu` (sign, verify, write), `nexus-distil` (gate, overlap).

use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use nexus_distil::overlap::{read_questions, Items};
use nexus_distil::record::{gate, Answers, Mode, Run, Settings, Text};
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::distil_resume::{Checkpoint, Replay, BAD_PART};
use crate::engine::BatchToken;
use crate::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
use crate::lora_train::{
    auto_resident_budget_bytes, chat_example, resident_bytes_estimate, LoraConfig, LoraTrainer,
    TrainExample, TrainMode, MAX_DATA_BYTES, MAX_DATA_ROWS, MAX_FIELD_BYTES, MAX_TRAIN_SEQ,
    MAX_TRAIN_STEPS,
};
use crate::media_stream_gate::LocalTextGate;
use crate::nxu;
use crate::sampler::GenParams;
use crate::tokenizer::ChatMessageInput;
use crate::NexusEngine;

/// Largest memory the teacher's stored probabilities may take: 2 GiB.
const MAX_TEACHER_CACHE: usize = 2 << 30;
/// Most held-out rows (each is read twice and may be answered twice).
pub const MAX_HELDOUT: usize = 2_000;
/// Held-out rows a lesson is checked on when nobody says otherwise: the fewest that can show a gain (`Rule::LOCAL`).
/// The first kept lesson that a benchmark judged had a 14 % lower loss and 13 of 100 fewer right answers, so the loss
/// alone keeps no lesson (DST-16).
pub const DEFAULT_CHECK_ANSWERS: usize = 100;
/// Fewest rows, and most times, between two looks at the answers ([`compare_answers`]).
const ANSWER_BLOCK: usize = 20;
const ANSWER_LOOKS: usize = 5;
/// Largest saved lesson: its text, and probabilities for the longest one at the largest `top_k`.
const MAX_LESSON_BYTES: usize = 64 * MAX_FIELD_BYTES + MAX_TRAIN_SEQ * 1024 * 8;
/// Held-out rows whose loss is measured when a model writes the text; writing takes seconds per row.
const LOSS_ROWS: usize = 50;
/// Steps between two saves of the training state.
const SAVE_EVERY: usize = 25;
/// Largest benchmark item file for the overlap check.
const MAX_BENCHMARK_BYTES: u64 = 256 << 20;

/// Settings of one distillation run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DistilSettings {
    /// `None` picks `logits` when both models have the same vocabulary, else `answers`.
    pub mode: Option<Mode>,
    pub text: Text,
    pub steps: usize,
    /// Rows per step in `answers` mode (`logits` always takes one).
    pub batch: usize,
    pub rank: usize,
    pub alpha: f32,
    pub lr: f64,
    pub seed: u64,
    /// Teacher probabilities kept per position in `logits` mode.
    pub top_k: usize,
    /// Longest lesson in tokens, prompt included; longer rows are skipped.
    pub max_seq: usize,
    /// Longest answer of teacher and student in tokens.
    pub max_new: usize,
    /// Held-out rows the student answers before and after training; 0 checks the loss only. The same rows are
    /// compared one by one: a lesson is dropped when the lost answers are more than chance explains, and it counts
    /// as better only with at least 100 rows (`nexus-distil answer-rows` says how many a gain of a given size needs).
    pub check_answers: usize,
    pub lifetime_hours: i64,
}

impl Default for DistilSettings {
    fn default() -> Self {
        Self {
            mode: None,
            text: Text::Teacher,
            steps: 100,
            batch: 1,
            rank: 8,
            alpha: 16.0,
            lr: 2e-4,
            seed: 1,
            top_k: 64,
            max_seq: 512,
            max_new: 384,
            check_answers: DEFAULT_CHECK_ANSWERS,
            lifetime_hours: 168,
        }
    }
}

impl DistilSettings {
    /// Range checks, no file access (CWE-20, CWE-400).
    ///
    /// # Errors
    /// A fixed code naming the setting.
    pub fn validate(&self) -> Result<(), &'static str> {
        let checks = [
            (
                (1..=MAX_TRAIN_STEPS).contains(&self.steps),
                "steps out of range",
            ),
            ((1..=64).contains(&self.batch), "batch must be 1..=64"),
            ((1..=64).contains(&self.rank), "rank must be 1..=64"),
            (
                self.alpha > 0.0 && self.alpha <= 1024.0,
                "alpha must be above 0 and at most 1024",
            ),
            (
                // Below 1e-9 the rate would be recorded as zero.
                self.lr >= 1e-9 && self.lr <= 1.0,
                "learning rate must be 1e-9..=1",
            ),
            ((1..=1024).contains(&self.top_k), "top-k must be 1..=1024"),
            (
                (2..=MAX_TRAIN_SEQ).contains(&self.max_seq),
                "longest lesson out of range",
            ),
            (
                (1..=MAX_TRAIN_SEQ).contains(&self.max_new),
                "longest answer out of range",
            ),
            (
                self.check_answers <= MAX_HELDOUT,
                "too many answers to check",
            ),
            (
                (1..=720).contains(&self.lifetime_hours),
                "lifetime must be 1..=720 hours",
            ),
            (
                self.mode != Some(Mode::Answers) || self.text == Text::Teacher,
                "answers mode learns from the teacher's text only",
            ),
        ];
        // NaN fails every range test above.
        checks
            .iter()
            .find(|(ok, _)| !ok)
            .map_or(Ok(()), |(_, code)| Err(code))
    }
}

/// Files of one distillation run.
#[derive(Debug, Clone, Copy)]
pub struct DistilJob<'a> {
    pub student: &'a Path,
    pub teacher: &'a Path,
    /// JSONL rows `{"prompt", "answer"?}`; an answer lets the teacher's text be checked.
    pub train: &'a Path,
    /// JSONL rows `{"prompt", "answer"}` the student never trains on.
    pub heldout: &'a Path,
    /// JSONL benchmark items the training rows must not repeat.
    pub benchmark: Option<&'a Path>,
    /// The `.nxu` file (must not exist).
    pub out: &'a Path,
    pub key: &'a Path,
    /// Folder that lets the same job go on after it was cut off ([`crate::distil_resume`]).
    pub checkpoint: Option<&'a Path>,
}

/// What a run measured, plus facts that are useful here but not part of the signed record.
#[derive(Debug, Clone, Serialize)]
pub struct DistilReport {
    pub run: Run,
    pub update_id: Option<String>,
    /// Written answers left out: the teacher's when they failed the row's check, anybody's when they did not finish.
    pub answers_dropped: u64,
    /// Rows left out because they were longer than `max_seq`.
    pub too_long: u64,
    /// Rows left out because the content check refused the question or the text to learn.
    pub refused: u64,
    pub first_loss: f64,
    pub last_loss: f64,
    pub teacher_seconds: f64,
    pub train_seconds: f64,
    /// Part of the run's time that was spent before it was cut off and went on; 0 for a run in one piece.
    pub earlier_seconds: f64,
    /// What the checked answers prove: `better`, `worse` or `no_clear_difference`; absent when none were checked.
    pub answers_verdict: Option<&'static str>,
    /// Largest share by which the adapter changes one weight matrix (the verifier allows 0.05). Absent when the
    /// loss gate already dropped the lesson.
    pub largest_change: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    pub(crate) prompt: String,
    #[serde(default)]
    pub(crate) answer: Option<String>,
}

/// Reads JSONL rows.
///
/// # Security
/// Links refused, size and row caps, exact fields; an error names the line, never its text (CWE-59, CWE-400, CWE-209).
pub(crate) fn read_rows(path: &Path, max: usize, need_answer: bool) -> Result<Vec<Row>, String> {
    parse_rows(&read_text(path, MAX_DATA_BYTES)?, max, need_answer)
}

/// [`read_rows`] on text that is already in memory.
pub(crate) fn parse_rows(text: &str, max: usize, need_answer: bool) -> Result<Vec<Row>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let bad = || format!("line {} is not a usable prompt/answer row", i + 1);
        let r: Row = serde_json::from_str(line).map_err(|_| bad())?;
        let long = |s: &str| s.trim().is_empty() || s.len() > MAX_FIELD_BYTES;
        if long(&r.prompt)
            || r.answer.as_deref().is_some_and(long)
            || (need_answer && r.answer.is_none())
        {
            return Err(bad());
        }
        out.push(r);
        if out.len() > max {
            return Err(format!("the file holds more than {max} rows"));
        }
    }
    if out.is_empty() {
        return Err("a data file has no rows".into());
    }
    Ok(out)
}

pub(crate) fn read_text(path: &Path, max: u64) -> Result<String, String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| "a data file cannot be read")?;
    if !m.is_file() || m.len() > max {
        return Err("a data file is a link, not a file, or too large".into());
    }
    std::fs::read_to_string(path).map_err(|_| "a data file cannot be read as text".into())
}

/// The last number of a text: thousands separators are read over, a minus counts only directly before the digits and
/// not between two values ("5-3" ends in 3).
fn last_number(s: &str) -> Option<f64> {
    let c: Vec<char> = s.chars().collect();
    let digit = |i: usize| c.get(i).is_some_and(char::is_ascii_digit);
    let (mut i, mut found) = (0, None);
    while i < c.len() {
        if !digit(i) {
            i += 1;
            continue;
        }
        let neg =
            i > 0 && matches!(c[i - 1], '-' | '\u{2212}') && !(i > 1 && c[i - 2].is_alphanumeric());
        let mut n = String::from(if neg { "-" } else { "" });
        while digit(i) || (matches!(c.get(i), Some(',' | '.')) && digit(i + 1)) {
            // A second dot ends the number ("1.2.3" is not one value).
            if c[i] == '.' && n.contains('.') {
                break;
            }
            if c[i] != ',' {
                n.push(c[i]);
            }
            i += 1;
        }
        found = n.parse().ok().or(found);
        // Step over a dot that ended the loop above.
        i += 1;
    }
    found
}

/// Whether `text` gives the reference answer: the last numbers agree when the reference's last line holds one, else the
/// reference's last line appears in the text (case, punctuation and spacing ignored).
fn right(reference: &str, text: &str) -> bool {
    let last = reference
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    if let Some(want) = last_number(last) {
        return last_number(text).is_some_and(|got| (got - want).abs() < 1e-6);
    }
    let plain = |s: &str| {
        let s: String = s
            .to_lowercase()
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { ' ' })
            .collect();
        format!(" {} ", s.split_whitespace().collect::<Vec<_>>().join(" "))
    };
    let want = plain(last);
    !want.trim().is_empty() && plain(text).contains(&want)
}

/// The `k` most likely next tokens and their probabilities, summing to 1.
fn top_k_probs(logits: &[f32], k: usize) -> (Vec<u32>, Vec<f32>) {
    let mut order: Vec<usize> = (0..logits.len()).collect();
    order.select_nth_unstable_by(k - 1, |a, b| logits[*b].total_cmp(&logits[*a]));
    order.truncate(k);
    let max = order
        .iter()
        .map(|&i| logits[i])
        .fold(f32::NEG_INFINITY, f32::max);
    let w: Vec<f64> = order
        .iter()
        .map(|&i| f64::from(logits[i] - max).exp())
        .collect();
    let total: f64 = w.iter().sum();
    (
        order.iter().map(|&i| i as u32).collect(),
        w.iter().map(|v| (v / total) as f32).collect(),
    )
}

/// One prepared training row.
struct Lesson {
    ex: TrainExample,
    /// Teacher probabilities for the positions that predict an answer token; empty in `answers` mode.
    rows: Vec<(Vec<u32>, Vec<f32>)>,
}

impl Lesson {
    /// First position whose next token belongs to the answer.
    fn first(&self) -> usize {
        self.ex.target.iter().take_while(|t| !**t).count() - 1
    }

    /// One teacher row per position. Positions inside the prompt get weight zero: the student should learn to answer,
    /// not to write the question.
    fn teacher(&self, k: usize) -> Vec<(Vec<u32>, Vec<f32>)> {
        let mut out = vec![(vec![0; k], vec![0.0; k]); self.first()];
        out.extend(self.rows.iter().cloned());
        out.resize(self.ex.ids.len(), (vec![0; k], vec![0.0; k]));
        out
    }

    /// The trainer averages a loss over all positions; this is the mean over the taught ones.
    fn per_word(&self, loss: f64) -> f64 {
        loss * self.ex.ids.len() as f64 / self.rows.len() as f64
    }
}

/// The teacher's probabilities for every answer token of `ex`.
fn teacher_rows(
    teacher: &NexusEngine,
    ex: &TrainExample,
    vocab: usize,
    k: usize,
) -> Result<Vec<(Vec<u32>, Vec<f32>)>, String> {
    let first = ex.target.iter().take_while(|t| !**t).count() - 1;
    let mut state = teacher.new_state().map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(ex.ids.len() - first);
    // The last token (end of answer) predicts nothing that is trained.
    let items: Vec<BatchToken> = ex.ids[..ex.ids.len() - 1]
        .iter()
        .enumerate()
        .map(|(pos, &token)| BatchToken {
            state: 0,
            token,
            pos,
            want_logits: pos >= first,
        })
        .collect();
    for chunk in items.chunks(crate::MAX_BATCH_ITEMS) {
        let got = teacher
            .forward_batch(&mut [&mut state], chunk)
            .map_err(|e| e.to_string())?;
        // SECURITY: ids the student does not have are cut off before the choice, never clamped (CWE-125).
        out.extend(
            got.into_iter()
                .flatten()
                .map(|l| top_k_probs(&l[..vocab.min(l.len())], k)),
        );
    }
    Ok(out)
}

/// Greedy answer of `engine`; `None` when it did not finish within `max_new` tokens.
fn answer(engine: &NexusEngine, prompt: &str, max_new: usize) -> Result<Option<String>, String> {
    let msgs = [ChatMessageInput {
        role: "user".into(),
        content: prompt.into(),
    }];
    let params = GenParams {
        max_tokens: max_new,
        temperature: 0.0,
        ..GenParams::default()
    };
    let r = engine
        .generate_chat(&msgs, &params, |_, _| true)
        .map_err(|e| e.to_string())?;
    Ok((r.finish_reason != "length" && !r.text.trim().is_empty()).then_some(r.text))
}

/// Whether `engine` answers each of `rows` right, row by row, in the rows' order.
fn rows_right(
    engine: &NexusEngine,
    rows: &[Row],
    max_new: usize,
    stop: &dyn Fn() -> Option<&'static str>,
    kept: &mut Replay,
) -> Result<Vec<bool>, String> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        if let Some(why) = stop() {
            return Err(why.into());
        }
        let want = r.answer.as_deref().unwrap_or_default();
        let is_right = kept.next(1, || {
            let text = answer(engine, &r.prompt, max_new)?;
            Ok(vec![u8::from(text.is_some_and(|t| right(want, &t)))])
        })?;
        out.push(is_right == [1]);
    }
    Ok(out)
}

/// Compares answers without and with an adapter in blocks, at most [`ANSWER_LOOKS`] of them, and asks no further block
/// once clearly more answers are lost than won (DST-16): the gate drops such a lesson whatever follows, and answers are
/// the longest part of a lesson. `n` in the result is the number of rows that were asked.
///
/// Looking more than once makes a drop by chance more likely: 7 instead of 3 of 100 lessons that change nothing, and 2
/// instead of less than 1 of 100 that win 5 answers in 100. A lesson as harmful as the measured pilot (6 won, 19 lost of
/// 100) ends after 61 rows on average. An early look never keeps a lesson.
///
/// * `ask` - answers a range of rows, `true` = with the adapter; one entry per row, `true` = right.
fn in_blocks(
    rows: usize,
    ask: &mut dyn FnMut(std::ops::Range<usize>, bool) -> Result<Vec<bool>, String>,
) -> Result<Answers, String> {
    let block = rows.div_ceil(ANSWER_LOOKS).max(ANSWER_BLOCK);
    let (mut before, mut after) = (Vec::new(), Vec::new());
    let mut found = Answers::paired(&before, &after);
    for at in (0..rows).step_by(block) {
        let part = at..rows.min(at + block);
        before.extend(ask(part.clone(), false)?);
        after.extend(ask(part, true)?);
        found = Answers::paired(&before, &after);
        if found.verdict() == "worse" {
            break;
        }
    }
    Ok(found)
}

/// Lets `engine` answer `rows` without and with the adapter and compares the answers row by row (DST-14, DST-16; when it
/// ends early: [`in_blocks`]).
///
/// * `kept` - answers of an earlier run of the same job, and where new ones are saved.
/// * `progress` - called after each block with the number of rows done.
///
/// # Errors
/// The reason of `stop`, or a runtime error. The engine carries no adapter afterwards, whatever happened.
pub(crate) fn compare_answers(
    engine: &NexusEngine,
    adapter: &LoraOverlay,
    rows: &[Row],
    max_new: usize,
    stop: &dyn Fn() -> Option<&'static str>,
    kept: &mut Replay,
    progress: &dyn Fn(usize),
) -> Result<Answers, String> {
    in_blocks(rows.len(), &mut |part, with| {
        engine.set_adapter(with.then(|| adapter.clone()));
        let end = part.end;
        let got = rows_right(engine, &rows[part], max_new, stop, kept);
        // SECURITY: taken off before an error leaves, so no caller goes on with an adapter nobody accepted.
        engine.set_adapter(None);
        if with {
            progress(end);
        }
        got
    })
}

/// Whether token id `n` means the same text in both models: one list of tokens starts with the other.
fn same_vocabulary(a: &NexusEngine, b: &NexusEngine) -> bool {
    let (a, b) = (&a.manifest().tokenizer.vocab, &b.manifest().tokenizer.vocab);
    let n = a.len().min(b.len());
    n > 0 && a[..n] == b[..n]
}

pub(crate) fn micro(v: f64) -> i64 {
    // Float to integer casts saturate; the caller has checked that the loss is finite.
    (v * 1e6).round() as i64
}

/// The hardware line of a signed result: enough to compare times, nothing that names the machine (CWE-200).
pub(crate) fn hardware() -> String {
    format!(
        "{} cpu, {} threads",
        std::env::consts::ARCH,
        std::thread::available_parallelism().map_or(1, usize::from)
    )
}

/// Leaves out rows that repeat a benchmark item or a held-out prompt.
///
/// # Errors
/// `text_too_large`, `too_many_items`, or held-out rows that repeat the benchmark.
fn clean(
    train: &mut Vec<Row>,
    held: &[Row],
    benchmark: Option<&[(usize, String)]>,
) -> Result<u64, String> {
    let mut items = Items::default();
    for (_, q) in benchmark.unwrap_or_default() {
        items.add(q)?;
    }
    let mut prompts = Items::default();
    for r in held {
        // SECURITY: an adapter chosen by its result on benchmark items would score too high on them (CWE-345).
        if items.hit(&r.prompt)? {
            return Err(
                "the held-out rows repeat benchmark items; choose other held-out rows".into(),
            );
        }
        prompts.add(&r.prompt)?;
    }
    let before = train.len();
    let mut failed = None;
    train.retain(|r| {
        let hit = items
            .hit(&r.prompt)
            // Whole prompts only: rows of one task share their instruction text.
            .and_then(|h| Ok(h || prompts.same(&r.prompt)?))
            .and_then(|h| Ok(h || items.hit(r.answer.as_deref().unwrap_or_default())?));
        match hit {
            Ok(h) => !h,
            Err(e) => {
                failed = Some(e);
                false
            }
        }
    });
    failed.map_or(Ok((before - train.len()) as u64), Err)
}

/// What the teacher phase produced.
struct Lessons {
    list: Vec<Lesson>,
    answers_dropped: u64,
    too_long: u64,
    refused: u64,
}

/// The saved work of a row whose question the content check refused; a lesson starts with 1.
const REFUSED: u8 = 2;

/// Positions of `ex` whose next token belongs to the answer.
fn taught(ex: &TrainExample) -> usize {
    ex.target.iter().skip_while(|t| !**t).count()
}

/// Finds the text of one lesson and the teacher's probabilities for it, as bytes for [`Replay`]: one byte 1, the length of
/// the text (4 bytes), the text, then per taught position the token ids (4 bytes each) and their probabilities (f32 bits).
/// Empty when there is no usable text. A text that is too long to train on carries no probabilities.
fn make_lesson(
    teacher: &NexusEngine,
    student: &NexusEngine,
    r: &Row,
    vocab: usize,
    mode: Mode,
    s: &DistilSettings,
) -> Result<Vec<u8>, String> {
    let text = match (s.text, &r.answer) {
        (Text::Reference, Some(a)) => Some(a.clone()),
        (Text::Reference, None) => {
            return Err("reference text needs an answer in every training row".into())
        }
        // Nothing is checked here: a wrong answer is a lesson too, because the teacher's probabilities say where.
        (Text::Student, _) => answer(student, &r.prompt, s.max_new)?,
        // A row without an answer cannot be checked; the teacher's text is taken as it is.
        (Text::Teacher, reference) => answer(teacher, &r.prompt, s.max_new)?
            .filter(|t| reference.as_deref().is_none_or(|a| right(a, t))),
    };
    let Some(text) = text else {
        return Ok(Vec::new());
    };
    let mut out = vec![1];
    out.extend((text.len() as u32).to_le_bytes());
    out.extend(text.as_bytes());
    if mode == Mode::Logits {
        match chat_example(student, &r.prompt, &text) {
            Ok(ex) if ex.ids.len() <= s.max_seq => {
                for (ids, probs) in teacher_rows(teacher, &ex, vocab, s.top_k)? {
                    out.extend(ids.iter().flat_map(|v| v.to_le_bytes()));
                    out.extend(probs.iter().flat_map(|v| v.to_le_bytes()));
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Reads the bytes of [`make_lesson`]; `None` when there was no usable text.
///
/// # Errors
/// [`BAD_PART`]. SECURITY: ids and probabilities are checked although a hash covered them, because an id outside the
/// vocabulary would be an index later (CWE-125).
#[allow(clippy::type_complexity)]
fn read_lesson(
    b: &[u8],
    k: usize,
    vocab: usize,
) -> Result<Option<(String, Vec<(Vec<u32>, Vec<f32>)>)>, String> {
    if b.is_empty() {
        return Ok(None);
    }
    let read = || {
        let len = u32::from_le_bytes(b.get(1..5)?.try_into().ok()?) as usize;
        let (text, rest) = b[5..].split_at_checked(len)?;
        let text = std::str::from_utf8(text).ok()?.to_string();
        let words = |b: &[u8]| -> Vec<[u8; 4]> { b.as_chunks().0.to_vec() };
        if !rest.len().is_multiple_of(k * 8) {
            return None;
        }
        let rows: Vec<_> = rest
            .chunks_exact(k * 8)
            .map(|r| {
                let (ids, probs) = r.split_at(k * 4);
                let ids: Vec<u32> = words(ids).into_iter().map(u32::from_le_bytes).collect();
                let probs: Vec<f32> = words(probs).into_iter().map(f32::from_le_bytes).collect();
                (ids, probs)
            })
            .collect();
        let good = rows.iter().all(|(ids, p)| {
            ids.iter().all(|i| (*i as usize) < vocab) && p.iter().all(|p| (0.0..=1.0).contains(p))
        });
        good.then_some((text, rows))
    };
    read().map(Some).ok_or_else(|| BAD_PART.into())
}

/// Lets the teacher prepare up to `want` lessons in file order.
#[allow(clippy::too_many_arguments)] // one internal caller; the arguments are the parts of one job
fn prepare(
    teacher: &NexusEngine,
    student: &NexusEngine,
    rows: &[Row],
    want: usize,
    mode: Mode,
    s: &DistilSettings,
    text_gate: &LocalTextGate,
    stop: &dyn Fn() -> Option<&'static str>,
    kept: &mut Replay,
    progress: &dyn Fn(&str, usize, usize),
) -> Result<Lessons, String> {
    let vocab = student.manifest().architecture.vocab_size;
    if mode == Mode::Logits && vocab.min(teacher.manifest().architecture.vocab_size) < s.top_k {
        return Err("top-k is larger than the vocabulary".into());
    }
    let mut out = Lessons {
        list: Vec::new(),
        answers_dropped: 0,
        too_long: 0,
        refused: 0,
    };
    let mut cache = 0;
    for r in rows {
        if out.list.len() == want {
            break;
        }
        if let Some(why) = stop() {
            return Err(why.into());
        }
        // SECURITY: before the teacher sees it (CWE-693). The place of the row in the saved work is used up all the same, so
        // that the next row does not get this row's text after a restart. The checks also run on saved work.
        let refused = text_gate.check_prompt(&r.prompt).is_err();
        let made = kept.next(MAX_LESSON_BYTES, || {
            if refused {
                return Ok(vec![REFUSED]);
            }
            make_lesson(teacher, student, r, vocab, mode, s)
        })?;
        if refused || made == [REFUSED] {
            out.refused += 1;
            continue;
        }
        let Some((text, rows)) = read_lesson(&made, s.top_k, vocab)? else {
            out.answers_dropped += 1;
            continue;
        };
        // SECURITY: the text to learn, from the teacher, the student or the file.
        if text_gate.check_output(&text).is_err() {
            out.refused += 1;
            continue;
        }
        let ex = match chat_example(student, &r.prompt, &text) {
            Ok(ex) if ex.ids.len() <= s.max_seq => ex,
            _ => {
                out.too_long += 1;
                continue;
            }
        };
        let wanted = if mode == Mode::Logits { taught(&ex) } else { 0 };
        if rows.len() != wanted {
            return Err(BAD_PART.into());
        }
        // SECURITY: the stored probabilities are capped, so many long rows cannot exhaust memory (CWE-770).
        cache += rows.len() * s.top_k * 8;
        if cache > MAX_TEACHER_CACHE {
            return Err("the teacher's probabilities need more than 2 GiB; use fewer steps or a smaller top-k".into());
        }
        out.list.push(Lesson { ex, rows });
        progress("teacher", out.list.len(), want);
    }
    if out.list.is_empty() {
        return Err("the teacher prepared no usable row".into());
    }
    Ok(out)
}

/// Runs one distillation job: clean the rows, let the teacher prepare lessons, train the student's adapter, measure on
/// held-out rows, and sign and write the adapter only when the gate passes.
///
/// * `max_resident_mb` - memory the student's weights may take; refused before they are loaded when larger.
/// * `stop` - polled between lessons, steps and answers; `Some(code)` ends the job with that code.
/// * `progress` - called with the phase (`teacher`, `train`, `answers`), the position and the total.
///
/// A run whose adapter is dropped is a normal result (`kept: false` with the reason), not an error.
///
/// # Errors
/// Short texts without row content.
///
/// # Security
/// See the module header. Preconditions: the caller chose the paths; the row text is untrusted.
pub fn distil_job(
    job: &DistilJob<'_>,
    s: &DistilSettings,
    max_resident_mb: Option<u64>,
    stop: &dyn Fn() -> Option<&'static str>,
    progress: &dyn Fn(&str, usize, usize),
) -> Result<DistilReport, String> {
    let t0 = Instant::now();
    s.validate()?;
    // SECURITY: never overwrite; checked before hours of work, and the writer refuses too (CWE-59).
    if std::fs::symlink_metadata(job.out).is_ok() {
        return Err("the output file already exists".into());
    }
    let mut train = read_rows(job.train, MAX_DATA_ROWS, s.text == Text::Reference)?;
    let mut held = read_rows(job.heldout, MAX_HELDOUT, true)?;
    let sha = |p: &Path| file_sha256(p).map_err(|e| e.to_string());
    let (train_sha256, heldout_sha256) = (sha(job.train)?, sha(job.heldout)?);
    if train_sha256 == heldout_sha256 {
        return Err("training and held-out rows are the same file".into());
    }
    let benchmark = match job.benchmark {
        Some(p) => Some(read_questions(&read_text(p, MAX_BENCHMARK_BYTES)?)?),
        None => None,
    };
    let rows_removed = clean(&mut train, &held, benchmark.as_deref())?;
    if train.is_empty() {
        return Err("no training row is left after removing repeated ones".into());
    }
    let signing = nxu::load_update_key(job.key)
        .map_err(|_| "the signing key could not be loaded or created")?;
    let load = |p: &Path| NexusEngine::load(p, None).map_err(|e| e.to_string());
    let student = load(job.student)?;
    let (teacher_base, student_base) = (sha(job.teacher)?, sha(job.student)?);
    if teacher_base == student_base {
        return Err("teacher and student are the same model".into());
    }

    let teacher = load(job.teacher)?;
    let same = same_vocabulary(&teacher, &student);
    let mode = match s.mode {
        // Probabilities are per token id; with other ids they would teach nonsense.
        Some(Mode::Logits) if !same => {
            return Err("logits mode needs two models with the same vocabulary; use answers mode".into())
        }
        Some(m) => m,
        None if same => Mode::Logits,
        None if s.text != Text::Teacher => {
            return Err("these models have different vocabularies, so only answers mode with the teacher's text works".into())
        }
        None => Mode::Answers,
    };
    // `step_distill` takes one sequence per step.
    let batch = if mode == Mode::Logits { 1 } else { s.batch };
    // SECURITY: the memory check comes before the hours the teacher takes (CWE-400, CWE-770).
    let budget = max_resident_mb
        .map(|mb| mb.saturating_mul(1 << 20))
        .or_else(auto_resident_budget_bytes);
    let need = resident_bytes_estimate(&student);
    if budget.is_some_and(|b| need > b) {
        return Err(format!(
            "training this student needs about {} MiB for its weights, above the memory budget",
            need >> 20
        ));
    }
    // SECURITY: a drive without room for the adapter is refused now, not when hours of training are to be saved
    // (CWE-400). BF16, two bytes per value, and room for names and signatures.
    nexus_ollama::write_guard::check_scope_floor(
        &crate::growth_limits::volume_probe_dir(job.out),
        crate::distil_auto::adapter_bound(&student, s.rank) * 2 + (1 << 20),
    )
    .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
    // Everything a result depends on. Another program version may calculate differently, so it is part of the name.
    let name = serde_json::to_vec(&(
        (
            "nexus-distil-checkpoint-1",
            env!("CARGO_PKG_VERSION"),
            mode,
            s,
        ),
        (&train_sha256, &heldout_sha256, &teacher_base, &student_base),
        job.benchmark.map(sha).transpose()?,
    ))
    .map_err(|_| "the job could not be named")?;
    let saved = Checkpoint::open(job.checkpoint, Sha256::digest(name).into())?;
    // For the lessons and for the rows of the loss check: both are text that a model writes in this command.
    let text_gate = LocalTextGate::for_command(job.teacher, "distil");
    let mut kept = saved.log("lessons.log")?;
    let lessons = prepare(
        &teacher,
        &student,
        &train,
        s.steps.saturating_mul(batch),
        mode,
        s,
        &text_gate,
        stop,
        &mut kept,
        progress,
    )?;
    let mut earlier_ms = kept.earlier_ms;
    // The loss has to ask what the lesson teaches: a student that learns to write a model's long answers can get further
    // away from the short ones in the rows (DST-16). So unseen rows get the same kind of text as the lessons.
    let unseen = if s.text == Text::Reference {
        None
    } else {
        let mut kept = saved.log("unseen.log")?;
        let made = prepare(
            &teacher,
            &student,
            &held,
            LOSS_ROWS.min(held.len()),
            mode,
            s,
            &text_gate,
            stop,
            &mut kept,
            progress,
        )?;
        earlier_ms += kept.earlier_ms;
        Some(made.list)
    };
    // The teacher's memory is needed for training.
    drop(teacher);
    let teacher_seconds = t0.elapsed().as_secs_f64() + earlier_ms as f64 / 1e3;

    let checked = s.check_answers.min(held.len());
    let cfg = LoraConfig {
        rank: s.rank,
        alpha: s.alpha,
        lr: s.lr,
        seed: s.seed,
        ..LoraConfig::default()
    };
    let mut tr =
        LoraTrainer::with_mode(&student, cfg, TrainMode::Resident).map_err(|e| e.to_string())?;
    // Held-out rows too long for the trainer are left out of the loss, before and after alike.
    let mut held_ex = Vec::with_capacity(held.len());
    held.retain(|r| {
        match chat_example(&student, &r.prompt, r.answer.as_deref().unwrap_or_default()) {
            Ok(ex) => {
                held_ex.push(ex);
                true
            }
            Err(_) => false,
        }
    });
    if held.len() < checked.max(1) {
        return Err("too many held-out rows are longer than the trainer allows".into());
    }
    let loss = |tr: &LoraTrainer<'_>, kept: &mut Replay| -> Result<i64, String> {
        let n = unseen.as_ref().map_or(held_ex.len(), Vec::len);
        let mut sum = 0.0;
        for i in 0..n {
            if let Some(why) = stop() {
                return Err(why.into());
            }
            let one = kept.next(8, || {
                let l = match &unseen {
                    None => tr.eval_loss(&held_ex[i]),
                    Some(u) if mode == Mode::Answers => tr.eval_loss(&u[i].ex),
                    Some(u) => tr
                        .eval_distill(&u[i].ex.ids, &u[i].teacher(s.top_k))
                        .map(|l| u[i].per_word(l)),
                };
                Ok(l.map_err(|e| e.to_string())?.to_le_bytes().to_vec())
            })?;
            sum += f64::from_le_bytes(one.try_into().map_err(|_| BAD_PART)?);
        }
        let mean = sum / n as f64;
        mean.is_finite()
            .then(|| micro(mean))
            .ok_or_else(|| "the held-out loss is not a finite number".into())
    };
    let mut kept = saved.log("loss-before.log")?;
    let loss_before_micro = loss(&tr, &mut kept)?;
    earlier_ms += kept.earlier_ms;

    let t1 = Instant::now();
    let (mut first_loss, mut last_loss, mut train_ms) = (0.0, 0.0, 0);
    // The saved state: first loss, last loss, milliseconds, then the trainer's own state.
    if let Some((_, state)) = saved.load(24 + tr.state_bytes())? {
        let number = |at: usize| -> Option<[u8; 8]> { state.get(at..at + 8)?.try_into().ok() };
        let (Some(a), Some(b), Some(c)) = (number(0), number(8), number(16)) else {
            return Err(BAD_PART.into());
        };
        tr.restore(&state[24..]).map_err(|_| BAD_PART)?;
        (first_loss, last_loss) = (f64::from_le_bytes(a), f64::from_le_bytes(b));
        train_ms = u64::from_le_bytes(c);
    }
    earlier_ms += train_ms;
    let done = tr.steps() as usize;
    for step in done..s.steps {
        if let Some(why) = stop() {
            return Err(why.into());
        }
        let at = |i: usize| &lessons.list[(step * batch + i) % lessons.list.len()];
        let l = if mode == Mode::Logits {
            let lesson = at(0);
            tr.step_distill(&lesson.ex.ids, &lesson.teacher(s.top_k))
                .map(|l| lesson.per_word(l))
        } else {
            tr.step(&(0..batch).map(|i| at(i).ex.clone()).collect::<Vec<_>>())
        }
        .map_err(|e| e.to_string())?;
        if step == 0 {
            first_loss = l;
        }
        last_loss = l;
        if job.checkpoint.is_some() && ((step + 1) % SAVE_EVERY == 0 || step + 1 == s.steps) {
            let ms = train_ms + t1.elapsed().as_millis() as u64;
            let mut state = Vec::with_capacity(24 + tr.state_bytes());
            state.extend(first_loss.to_le_bytes());
            state.extend(last_loss.to_le_bytes());
            state.extend(ms.to_le_bytes());
            state.extend(tr.state().map_err(|e| e.to_string())?);
            saved.save(tr.steps(), &state)?;
        }
        progress("train", step + 1, s.steps);
    }
    let train_seconds = t1.elapsed().as_secs_f64() + train_ms as f64 / 1e3;

    let mut kept = saved.log("loss-after.log")?;
    let loss_after_micro = loss(&tr, &mut kept)?;
    earlier_ms += kept.earlier_ms;
    let tensors = tr
        .adapter_tensors_as(crate::native_io::Dt::Bf16)
        .map_err(|e| e.to_string())?;
    let (steps, rows) = (tr.steps(), tr.rows());
    drop(tr);

    // SECURITY: the gate decides alone; a dropped adapter is never written (fail closed). The cheap checks come
    // first: the loss, then this node's own verifier, and only an adapter that passed both is worth the answer
    // check, which takes the longest (two answers per held-out row).
    let mut reason = "kept".to_string();
    let mut signed = None;
    let mut answers = None;
    let mut largest_change = None;
    if !gate(loss_before_micro, loss_after_micro, None) {
        reason = "loss_gain_too_small".into();
    } else {
        let base = NexusBase::new(student.file(), student_base.clone());
        let req = nxu::SignRequest {
            base: nxu::BaseRef {
                sha256: student_base.clone(),
                arch: base.arch_id().to_string(),
                params: base.param_count(),
            },
            alpha_milli: (f64::from(s.alpha) * 1000.0).round() as u64,
            parent: None,
            stats: nxu::Stats {
                rows,
                steps,
                dp_epsilon_milli: None,
                clip_norm_milli: 0,
            },
            issued_at: nxu::unix_now(),
            lifetime_s: s.lifetime_hours * 3600,
        };
        let bytes = nxu::build_update(&signing, &tensors, &req)?;
        let largest = |v: &nxu::VerifiedUpdate| v.rel_norms.values().copied().fold(0.0, f64::max);
        // SECURITY: the adapter must pass this node's own verifier before it is written (CWE-345).
        let policy = nxu::VerifyPolicy::at(nxu::unix_now());
        let verified = match nxu::verify(&bytes, &base, &policy) {
            Ok(v) => {
                largest_change = Some(largest(&v));
                Some(v)
            }
            Err(r) => {
                reason = r.code().to_string();
                if matches!(r, nxu::Refusal::NormTooLarge) {
                    // Only to say by how much: the same check without the size limit. Nothing is kept from it.
                    let measure = nxu::VerifyPolicy {
                        max_rel_norm: f64::MAX,
                        ..policy.clone()
                    };
                    largest_change = nxu::verify(&bytes, &base, &measure)
                        .ok()
                        .map(|v| largest(&v));
                }
                None
            }
        };
        if let Some(v) = verified {
            if checked > 0 {
                // Training left the student itself unchanged, so "without the adapter" can be asked now.
                let overlay = LoraOverlay::from_tensors(student.file(), &tensors, s.alpha)
                    .map_err(|e| e.to_string())?;
                let rows = &held[..checked];
                let mut kept = saved.log("answers.log")?;
                answers = Some(compare_answers(
                    &student,
                    &overlay,
                    rows,
                    s.max_new,
                    stop,
                    &mut kept,
                    &|n| progress("answers", n, checked),
                )?);
                earlier_ms += kept.earlier_ms;
            }
            if gate(loss_before_micro, loss_after_micro, answers.as_ref()) {
                nxu::write_update_file(job.out, &bytes)?;
                signed = Some((v.update_id, Cid::of(CODEC_RAW, &bytes).to_string()));
            } else {
                reason = "answers_got_worse".into();
            }
        }
    }
    let (update_id, adapter_cid) = signed.unzip();
    let run = Run {
        mode,
        teacher_base,
        student_base,
        train_sha256,
        heldout_sha256,
        train_rows: lessons.list.len() as u64,
        heldout_rows: held.len() as u64,
        settings: Settings {
            steps: s.steps as u32,
            batch: batch as u32,
            rank: s.rank as u32,
            alpha_milli: (f64::from(s.alpha) * 1000.0).round() as u64,
            lr_nano: (s.lr * 1e9).round() as u64,
            max_seq: s.max_seq as u32,
            seed: s.seed,
            top_k: if mode == Mode::Logits {
                s.top_k as u32
            } else {
                0
            },
            text: Some(s.text),
        },
        loss_before_micro,
        loss_after_micro,
        answers,
        kept: adapter_cid.is_some(),
        reason,
        adapter_cid,
        overlap_checked: benchmark.is_some(),
        rows_removed,
        hardware: hardware(),
        wall_ms: t0.elapsed().as_millis() as u64 + earlier_ms,
    };
    // A report the ledger would refuse is a bug here, not something to hand on.
    run.check()?;
    Ok(DistilReport {
        answers_verdict: run.answers.as_ref().map(|a| a.verdict()),
        largest_change,
        run,
        update_id,
        answers_dropped: lessons.answers_dropped,
        too_long: lessons.too_long,
        refused: lessons.refused,
        first_loss,
        last_loss,
        teacher_seconds,
        train_seconds,
        earlier_seconds: earlier_ms as f64 / 1e3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_numbers_are_read_like_a_person_would() {
        for (t, want) in [
            ("48/2 = 24 clips.\n#### 72", Some(72.0)),
            ("It costs $1,234.50.", Some(1234.5)),
            ("5-3", Some(3.0)),
            ("x = -3", Some(-3.0)),
            ("version 1.2.3", Some(3.0)),
            ("none", None),
            ("", None),
        ] {
            assert_eq!(last_number(t), want, "{t}");
        }
    }

    #[test]
    fn answers_are_checked_against_the_last_line() {
        assert!(right("half is 24\n#### 72\n", "so she sold **72**"));
        assert!(!right("#### 72", "72 at first, then 73"));
        assert!(right("The capital.\nParis", "It is paris, of course."));
        assert!(!right("Paris", "Parish"));
        // A reference without any letter or digit matches nothing.
        assert!(!right("...", "anything"));
    }

    #[test]
    fn the_answers_end_early_only_when_the_lesson_did_harm() {
        // `lost` and `won` say for a row whether the lesson changes its answer.
        let run = |rows, lost: fn(usize) -> bool, won: fn(usize) -> bool| {
            let mut asked = [0, 0];
            let a = in_blocks(rows, &mut |part, with| {
                asked[usize::from(with)] += part.len();
                Ok(part
                    .map(|i| if with { !lost(i) } else { !won(i) })
                    .collect())
            })
            .unwrap();
            // Every row was asked as often without as with the adapter.
            assert_eq!(asked, [a.n as usize; 2]);
            (a.n, a.wins.unwrap(), a.losses.unwrap(), a.verdict())
        };
        let (every, no): (fn(usize) -> bool, fn(usize) -> bool) = (|i| i % 4 == 0, |_| false);
        // 5 lost and none won in the first block of 20 is clear.
        assert_eq!(run(100, every, no), (20, 0, 5, "worse"));
        // A longer check has larger blocks, so it does not look more often.
        assert_eq!(run(1000, every, no), (200, 0, 50, "worse"));
        // As many won as lost, or clearly more won: every row is asked before a word is said.
        assert_eq!(
            run(100, every, |i| i % 4 == 1),
            (100, 25, 25, "no_clear_difference")
        );
        assert_eq!(run(100, no, every), (100, 25, 0, "better"));
        assert_eq!(run(7, no, every), (7, 2, 0, "no_clear_difference"));
        assert_eq!(run(0, no, no), (0, 0, 0, "no_clear_difference"));
        assert_eq!(
            in_blocks(5, &mut |_, _| Err("stopped".into())).unwrap_err(),
            "stopped"
        );
    }

    #[test]
    fn top_k_keeps_the_likeliest_and_sums_to_one() {
        let (ids, p) = top_k_probs(&[0.0, 3.0, 1.0, 2.0], 2);
        let mut ids2 = ids.clone();
        ids2.sort_unstable();
        assert_eq!(ids2, [1, 3]);
        assert!((p.iter().sum::<f32>() - 1.0).abs() < 1e-6);
        assert!(p[ids.iter().position(|i| *i == 1).unwrap()] > 0.7);
    }

    #[test]
    fn a_saved_lesson_is_read_back_exactly_or_refused() {
        let part = |text: &str, ids: [u32; 4], p: [f32; 4]| {
            let mut b = vec![1];
            b.extend((text.len() as u32).to_le_bytes());
            b.extend(text.as_bytes());
            for at in [0, 2] {
                b.extend(ids[at..at + 2].iter().flat_map(|v| v.to_le_bytes()));
                b.extend(p[at..at + 2].iter().flat_map(|v| v.to_le_bytes()));
            }
            b
        };
        let good = part("a é", [1, 2, 3, 4], [0.1, 0.9, 1.0, 0.0]);
        let (text, rows) = read_lesson(&good, 2, 5).unwrap().unwrap();
        assert_eq!(text, "a é");
        assert_eq!(
            rows,
            [(vec![1, 2], vec![0.1, 0.9]), (vec![3, 4], vec![1.0, 0.0])]
        );
        assert!(read_lesson(&[], 2, 5).unwrap().is_none());
        // SECURITY: an id outside the vocabulary, impossible probabilities, and every shorter part.
        assert!(read_lesson(&good, 2, 4).is_err());
        for p in [f32::NAN, -0.1, 1.1] {
            assert!(read_lesson(&part("a", [0; 4], [p; 4]), 2, 5).is_err());
        }
        // The first 9 bytes end the text; whole rows of 16 bytes may follow.
        for n in (1..good.len()).filter(|n| *n < 9 || !(n - 9).is_multiple_of(16)) {
            assert!(read_lesson(&good[..n], 2, 5).is_err(), "{n}");
        }
    }

    #[test]
    fn prompt_positions_carry_no_weight() {
        let l = Lesson {
            ex: TrainExample::prompt_answer(&[1, 2, 3], &[4, 5]),
            rows: vec![(vec![4], vec![1.0]), (vec![5], vec![1.0])],
        };
        let t = l.teacher(1);
        let w: Vec<f32> = t.iter().map(|r| r.1[0]).collect();
        // Token 3 predicts 4 and token 4 predicts 5.
        assert_eq!(w, [0.0, 0.0, 1.0, 1.0, 0.0]);
    }

    #[test]
    fn settings_out_of_range_are_refused() {
        DistilSettings::default().validate().unwrap();
        let bad: [fn(&mut DistilSettings); 13] = [
            |s| s.steps = 0,
            |s| s.steps = MAX_TRAIN_STEPS + 1,
            |s| s.batch = 0,
            |s| s.rank = 65,
            |s| s.alpha = f32::NAN,
            |s| s.lr = 0.0,
            |s| s.lr = f64::NAN,
            |s| s.top_k = 0,
            |s| s.max_seq = MAX_TRAIN_SEQ + 1,
            |s| s.check_answers = MAX_HELDOUT + 1,
            |s| s.lifetime_hours = 721,
            |s| (s.mode, s.text) = (Some(Mode::Answers), Text::Reference),
            |s| (s.mode, s.text) = (Some(Mode::Answers), Text::Student),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut s = DistilSettings::default();
            f(&mut s);
            assert!(s.validate().is_err(), "case {i}");
        }
    }

    fn row(p: &str, a: &str) -> Row {
        Row {
            prompt: p.into(),
            answer: Some(a.into()),
        }
    }

    #[test]
    fn rows_that_repeat_the_test_are_left_out() {
        const Q: &str = "A baker sells forty loaves on Monday and half as many again on Tuesday, how many in all?";
        let held = [row("Solve this. What is two plus two?", "4")];
        let mut train = vec![
            row(&format!("Solve this. {Q}"), "100"),
            row("Solve this. What is TWO plus two", "4"),
            row("Solve this. What is two plus three?", "5"),
            row("Solve this. Copy the text.", Q),
        ];
        let bench = [(1, Q.to_string())];
        assert_eq!(clean(&mut train, &held, Some(&bench)).unwrap(), 3);
        assert_eq!(train[0].answer.as_deref(), Some("5"));
        // Without a benchmark only the held-out prompt is compared.
        let mut train = vec![row(Q, "100"), row("solve this what is two plus two", "4")];
        assert_eq!(clean(&mut train, &held, None).unwrap(), 1);
        let held = [row(Q, "100")];
        assert!(clean(&mut train, &held, Some(&bench)).is_err());
    }

    #[test]
    fn hostile_row_files_are_refused_without_quoting_them() {
        let dir = std::env::temp_dir().join(format!("distil-rows-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("rows.jsonl");
        let long = format!(
            r#"{{"prompt":"{}","answer":"a"}}"#,
            "x".repeat(MAX_FIELD_BYTES + 1)
        );
        for text in [
            "",
            "secret",
            r#"{"prompt":"secret"}"#,
            r#"{"prompt":" ","answer":"secret"}"#,
            r#"{"prompt":"p","answer":"secret","system":"x"}"#,
            long.as_str(),
        ] {
            std::fs::write(&f, text).unwrap();
            let e = read_rows(&f, 10, true).err().expect("refused");
            assert!(!e.contains("secret"), "{e}");
        }
        std::fs::write(&f, r#"{"prompt":"p"}"#).unwrap();
        assert_eq!(read_rows(&f, 10, false).unwrap().len(), 1);
        std::fs::write(&f, "{\"prompt\":\"p\"}\n".repeat(11)).unwrap();
        assert!(read_rows(&f, 10, false).is_err());
        #[cfg(unix)]
        {
            let l = dir.join("link.jsonl");
            std::os::unix::fs::symlink(&f, &l).unwrap();
            assert!(read_rows(&l, 100, false).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
