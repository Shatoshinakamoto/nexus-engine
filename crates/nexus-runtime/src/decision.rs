// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-125, CWE-682, CWE-532, CWE-117, CWE-150 (cited in the comments below).
//
// File: crates/nexus-runtime/src/decision.rs
// Purpose: Decision primitives from one prefill (NXDB row NXDB-27, nexus-database plan). A decision model such as
//          TypeSafe's Jev answers "which of these options", "how much on this scale" or "yes or no" with calibrated
//          probabilities instead of writing text. Any local causal model can do the same: prefill the question once,
//          then read the probability of each option from the next-token distribution (label mode), or score each
//          option's text as a continuation of the shared prefill (sequence mode). No decode loop, no answer parsing.
//          Used by the router (pick partitions), guards (does this belong to category X) and agents (pick an action).
// Inputs:  a loaded NexusEngine (trusted, operator-chosen) and a DecisionRequest whose question and options are
//          UNTRUSTED text (end users, tools, web pages).
// Outputs: DecisionResult: one probability per option (renormalised over the options), the raw log-probability of
//          each option, the label mass (how much of the model's next-token probability fell on the labels at all),
//          timings and token counts. JSON-serialisable.
// Trust boundary: question and option text only become prompt tokens; they never select code paths, files or tools.
// Security controls:
//   - Size caps before tokenising: question 64 KiB, 2..=255 options of 1..=1 KiB each, at most 64 tokens per option
//     in sequence mode, options distinct; control characters other than newline/tab refused (CWE-20, CWE-400).
//   - Prompt length is checked against the engine's prompt cap by `chat_prompt_token_ids` / `prompt_token_ids`
//     (CWE-400); the engine bounds-checks positions (CWE-125).
//   - Arithmetic on log-probabilities stays finite: log-sum-exp with max subtraction; non-finite logits fail closed
//     (CWE-682).
//   - The prompt is not logged or stored by this module (CWE-532).
// Dependencies: crate engine and tokenizer only; serde for the JSON shapes. No new dependency.
// =============================================================================

use crate::engine::NexusEngine;
use crate::tokenizer::ChatMessageInput;
use crate::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Most options in one decision (TypeSafe Jev's documented limit).
pub const MAX_OPTIONS: usize = 255;
/// Longest option text in bytes.
pub const MAX_OPTION_BYTES: usize = 1024;
/// Longest question in bytes.
pub const MAX_QUESTION_BYTES: usize = 64 * 1024;
/// Most tokens one option may take in sequence mode.
pub const MAX_OPTION_TOKENS: usize = 64;
/// Most levels on a score scale.
pub const MAX_SCORE_LEVELS: usize = 11;
/// Option labels used in label mode (one per option, at most 26 options).
const LETTERS: &[u8; 26] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// What kind of decision is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// One of the options (unordered).
    Choice,
    /// One level of an ordered scale; the result also carries the expected level.
    Score,
    /// Yes or no; options must be empty (they are fixed to `["yes", "no"]`).
    YesNo,
}

/// How option probabilities are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoringMode {
    /// Options are listed with letter labels (or the words yes/no); one prefill, then the next-token probability of
    /// each label. Up to 26 options.
    Label,
    /// Each option's text is scored as the answer: one shared prefill, then the option tokens on a copy of the
    /// prefill state. Up to 255 options; costs one extra forward step per option token.
    Sequence,
}

/// One decision request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    pub kind: DecisionKind,
    pub question: String,
    #[serde(default)]
    pub options: Vec<String>,
    /// Defaults to `label` for up to 26 options, else `sequence`.
    #[serde(default)]
    pub mode: Option<ScoringMode>,
    /// Wrap the prompt in the model's chat template (default true).
    #[serde(default = "default_true")]
    pub chat: bool,
}

fn default_true() -> bool {
    true
}

/// The outcome of one decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionResult {
    pub kind: DecisionKind,
    pub mode: ScoringMode,
    pub options: Vec<String>,
    /// Probability of each option, renormalised over the options (sums to 1).
    pub probs: Vec<f64>,
    /// Raw natural-log probability of each option under the model (label: summed over label spellings; sequence:
    /// summed over the option's tokens). Kept so callers can recalibrate (temperature scaling).
    pub logprobs: Vec<f64>,
    /// Index of the most probable option.
    pub chosen: usize,
    /// Its probability.
    pub confidence: f64,
    /// Label mode: total next-token probability that fell on any label (low = the model wanted to say something
    /// else, so treat the decision with care). Sequence mode: None.
    pub label_mass: Option<f64>,
    /// Score kind: expected level index (0-based) under `probs`.
    pub expected_level: Option<f64>,
    pub prompt_tokens: usize,
    /// Extra tokens run after the prefill (sequence mode), 0 in label mode.
    pub option_tokens: usize,
    pub prefill_ms: f64,
    pub total_ms: f64,
}

/// Checks the request and returns the effective option list and mode.
///
/// Security: every size cap is applied before any tokenising (CWE-400); control characters other than newline and
/// tab are refused so option text cannot carry terminal escapes into logs or UIs (CWE-117, CWE-150).
pub fn validate(req: &DecisionRequest) -> Result<(Vec<String>, ScoringMode)> {
    let bad = |m: &str| Err(RuntimeError::InvalidInput(format!("decision: {m}")));
    if req.question.trim().is_empty() || req.question.len() > MAX_QUESTION_BYTES {
        return bad("question must be 1 byte to 64 KiB");
    }
    let clean = |s: &str| !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t');
    if !clean(&req.question) {
        return bad("question holds control characters");
    }
    let options: Vec<String> = match req.kind {
        DecisionKind::YesNo => {
            if !req.options.is_empty() {
                return bad("yes_no takes no options");
            }
            vec!["yes".into(), "no".into()]
        }
        _ => req.options.clone(),
    };
    let max = if req.kind == DecisionKind::Score {
        MAX_SCORE_LEVELS
    } else {
        MAX_OPTIONS
    };
    if options.len() < 2 || options.len() > max {
        return bad(&format!("needs 2..={max} options"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for o in &options {
        if o.trim().is_empty() || o.len() > MAX_OPTION_BYTES || !clean(o) || o.contains('\n') {
            return bad(
                "each option must be one line of 1..=1024 bytes without control characters",
            );
        }
        if !seen.insert(o.trim().to_lowercase()) {
            return bad("options must be distinct");
        }
    }
    let mode = match (req.mode, req.kind) {
        (_, DecisionKind::YesNo) => ScoringMode::Label,
        (Some(ScoringMode::Label), _) if options.len() > LETTERS.len() => {
            return bad("label mode supports at most 26 options; use sequence mode");
        }
        (Some(m), _) => m,
        (None, _) if options.len() <= LETTERS.len() => ScoringMode::Label,
        (None, _) => ScoringMode::Sequence,
    };
    Ok((options, mode))
}

/// The user-message text for a request (what the model reads).
pub fn render_question(
    kind: DecisionKind,
    mode: ScoringMode,
    question: &str,
    options: &[String],
) -> String {
    let mut s = String::with_capacity(
        question.len() + options.iter().map(|o| o.len() + 8).sum::<usize>() + 96,
    );
    s.push_str(question.trim());
    match (kind, mode) {
        (DecisionKind::YesNo, _) => s.push_str("\n\nAnswer with yes or no only."),
        (_, ScoringMode::Label) => {
            s.push_str(if kind == DecisionKind::Score {
                "\n\nScale:\n"
            } else {
                "\n\nOptions:\n"
            });
            for (i, o) in options.iter().enumerate() {
                s.push(LETTERS[i] as char);
                s.push_str(". ");
                s.push_str(o.trim());
                s.push('\n');
            }
            s.push_str("\nAnswer with the letter of the best option only.");
        }
        (_, ScoringMode::Sequence) => {
            s.push_str(if kind == DecisionKind::Score {
                "\n\nScale:\n"
            } else {
                "\n\nOptions:\n"
            });
            for o in options {
                s.push_str("- ");
                s.push_str(o.trim());
                s.push('\n');
            }
            s.push_str("\nAnswer with the exact text of the best option only.");
        }
    }
    s
}

/// Spellings whose single token counts as choosing option `i` in label mode.
pub fn label_spellings(kind: DecisionKind, i: usize, option: &str) -> Vec<String> {
    let base: Vec<String> = if kind == DecisionKind::YesNo {
        let w = option.to_string();
        let mut cap = w.clone();
        if let Some(f) = cap.get_mut(0..1) {
            f.make_ascii_uppercase();
        }
        vec![w, cap]
    } else {
        vec![(LETTERS[i] as char).to_string()]
    };
    let mut out = Vec::with_capacity(base.len() * 2);
    for b in base {
        out.push(format!(" {b}"));
        out.push(b);
    }
    out
}

/// Numerically safe log-softmax of a logit row. Errors on a non-finite logit (fail closed).
pub fn log_softmax(logits: &[f32]) -> Result<Vec<f64>> {
    if logits.is_empty() || logits.iter().any(|x| !x.is_finite()) {
        return Err(RuntimeError::InvalidInput(
            "decision: model produced a non-finite logit".into(),
        ));
    }
    let m = logits.iter().fold(f32::NEG_INFINITY, |a, &b| a.max(b)) as f64;
    let lse = m + logits
        .iter()
        .map(|&x| (x as f64 - m).exp())
        .sum::<f64>()
        .ln();
    Ok(logits.iter().map(|&x| x as f64 - lse).collect())
}

/// log(sum(exp(xs))) without overflow; -inf for an empty slice.
pub fn log_sum_exp(xs: &[f64]) -> f64 {
    let m = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if !m.is_finite() {
        return m;
    }
    m + xs.iter().map(|x| (x - m).exp()).sum::<f64>().ln()
}

/// Renormalises option log-probabilities into probabilities that sum to 1.
pub fn normalise(logprobs: &[f64]) -> Vec<f64> {
    let z = log_sum_exp(logprobs);
    logprobs.iter().map(|l| (l - z).exp()).collect()
}

/// Parses a generated answer back to an option index (for comparison with generation): label mode reads the first
/// standalone letter / yes / no; sequence mode matches the option text case-insensitively.
pub fn parse_generated(
    kind: DecisionKind,
    mode: ScoringMode,
    text: &str,
    options: &[String],
) -> Option<usize> {
    let t = text.trim();
    if kind == DecisionKind::YesNo {
        let w: String = t
            .chars()
            .take_while(|c| c.is_alphabetic())
            .collect::<String>()
            .to_lowercase();
        return options.iter().position(|o| *o == w);
    }
    match mode {
        ScoringMode::Label => {
            let first = t
                .split(|c: char| !c.is_ascii_alphanumeric())
                .find(|w| !w.is_empty())?;
            if first.len() == 1 {
                let c = first.chars().next()?;
                let i = LETTERS.iter().position(|&l| l as char == c)?;
                (i < options.len()).then_some(i)
            } else {
                None
            }
        }
        ScoringMode::Sequence => {
            let lt = t.to_lowercase();
            options
                .iter()
                .position(|o| lt.starts_with(&o.trim().to_lowercase()))
        }
    }
}

/// Prompt token ids for a request (chat template or plain text with an "Answer:" cue).
pub fn prompt_ids(
    engine: &NexusEngine,
    req: &DecisionRequest,
    options: &[String],
    mode: ScoringMode,
) -> Result<Vec<u32>> {
    let text = render_question(req.kind, mode, &req.question, options);
    if req.chat {
        engine.chat_prompt_token_ids(&[ChatMessageInput {
            role: "user".into(),
            content: text,
        }])
    } else {
        engine.prompt_token_ids(&format!("{text}\nAnswer:"))
    }
}

/// Generates the answer the ordinary way (same prompt as [`decide`], greedy, stops at a newline), for comparing
/// speed and agreement with the decision. Returns the parsed option (if any), generated tokens and total ms.
pub fn generate_for_comparison(
    engine: &NexusEngine,
    req: &DecisionRequest,
    max_tokens: usize,
) -> Result<(Option<usize>, usize, f64)> {
    let (options, mode) = validate(req)?;
    let text = render_question(req.kind, mode, &req.question, &options);
    let params = crate::GenParams {
        max_tokens,
        temperature: 0.0,
        top_k: 1,
        top_p: 1.0,
        repetition_penalty: 1.0,
        seed: 42,
        stop_sequences: vec!["\n".into()],
    };
    let g = if req.chat {
        engine.generate_chat(
            &[ChatMessageInput {
                role: "user".into(),
                content: text,
            }],
            &params,
            |_, _| true,
        )?
    } else {
        engine.generate(&format!("{text}\nAnswer:"), &params, |_, _| true)?
    };
    Ok((
        parse_generated(req.kind, mode, &g.text, &options),
        g.generated_tokens,
        g.total_ms,
    ))
}

/// Runs one decision on `engine`: one prefill of the question, then label probabilities (label mode) or option
/// continuations on copies of the prefill state (sequence mode).
///
/// Errors: invalid request (see [`validate`]), a label spelling set that is empty or shared between options, an
/// option longer than 64 tokens, prompt over the engine's cap, or an engine error.
pub fn decide(engine: &NexusEngine, req: &DecisionRequest) -> Result<DecisionResult> {
    let (options, mode) = validate(req)?;
    let t0 = Instant::now();
    let ids = prompt_ids(engine, req, &options, mode)?;
    let tok = engine.tokenizer();
    let mut state = engine.new_state()?;
    let last = engine
        .forward_chain(&ids, 0, &mut state, false)?
        .pop()
        .ok_or_else(|| RuntimeError::InvalidInput("decision: empty prompt".into()))?;
    let prefill_ms = t0.elapsed().as_secs_f64() * 1e3;
    let first = log_softmax(&last)?;
    let mut option_tokens = 0usize;
    let (logprobs, label_mass) = match mode {
        ScoringMode::Label => {
            // Each option's spellings that are a single token; spellings must not be shared between options.
            let mut used = std::collections::BTreeSet::new();
            let mut lps = Vec::with_capacity(options.len());
            for (i, o) in options.iter().enumerate() {
                let mut ids_i: Vec<u32> = label_spellings(req.kind, i, o)
                    .iter()
                    .filter_map(|s| match tok.encode(s, false).as_slice() {
                        [one] => Some(*one),
                        _ => None,
                    })
                    .collect();
                ids_i.sort_unstable();
                ids_i.dedup();
                if ids_i.is_empty()
                    || ids_i
                        .iter()
                        .any(|t| !used.insert(*t) || *t as usize >= first.len())
                {
                    return Err(RuntimeError::InvalidInput(
                        "decision: this tokenizer has no unique single-token label for an option; use sequence mode"
                            .into(),
                    ));
                }
                let per: Vec<f64> = ids_i.iter().map(|&t| first[t as usize]).collect();
                lps.push(log_sum_exp(&per));
            }
            let mass = log_sum_exp(&lps).exp();
            (lps, Some(mass))
        }
        ScoringMode::Sequence => {
            let mut lps = Vec::with_capacity(options.len());
            for o in &options {
                let oi = tok.encode(o.trim(), false);
                if oi.is_empty() || oi.len() > MAX_OPTION_TOKENS {
                    return Err(RuntimeError::InvalidInput(
                        "decision: option must be 1..=64 tokens".into(),
                    ));
                }
                let mut lp = *first.get(oi[0] as usize).ok_or_else(|| {
                    RuntimeError::InvalidInput("decision: token outside the vocabulary".into())
                })?;
                if oi.len() > 1 {
                    // SECURITY/perf: the KV pages are shared by reference until written, so the copy is cheap and
                    // each option sees exactly the same prefill state.
                    let mut s = state.clone();
                    let rows =
                        engine.forward_chain(&oi[..oi.len() - 1], ids.len(), &mut s, true)?;
                    for (row, next) in rows.iter().zip(&oi[1..]) {
                        let ls = log_softmax(row)?;
                        lp += ls.get(*next as usize).copied().unwrap_or(f64::NEG_INFINITY);
                    }
                    option_tokens += oi.len() - 1;
                }
                lps.push(lp);
            }
            (lps, None)
        }
    };
    let probs = normalise(&logprobs);
    let (chosen, confidence) =
        probs
            .iter()
            .copied()
            .enumerate()
            .fold(
                (0, f64::NEG_INFINITY),
                |a, (i, p)| if p > a.1 { (i, p) } else { a },
            );
    let expected_level = (req.kind == DecisionKind::Score)
        .then(|| probs.iter().enumerate().map(|(i, p)| i as f64 * p).sum());
    Ok(DecisionResult {
        kind: req.kind,
        mode,
        options,
        probs,
        logprobs,
        chosen,
        confidence,
        label_mass,
        expected_level,
        prompt_tokens: ids.len(),
        option_tokens,
        prefill_ms,
        total_ms: t0.elapsed().as_secs_f64() * 1e3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(kind: DecisionKind, options: &[&str]) -> DecisionRequest {
        DecisionRequest {
            kind,
            question: "Which?".into(),
            options: options.iter().map(|s| s.to_string()).collect(),
            mode: None,
            chat: true,
        }
    }

    #[test]
    fn validation_caps_and_modes() {
        assert_eq!(
            validate(&req(DecisionKind::Choice, &["a", "b"])).unwrap().1,
            ScoringMode::Label
        );
        let many: Vec<String> = (0..30).map(|i| format!("opt {i}")).collect();
        let r = DecisionRequest {
            options: many.clone(),
            ..req(DecisionKind::Choice, &[])
        };
        assert_eq!(validate(&r).unwrap().1, ScoringMode::Sequence);
        let r = DecisionRequest {
            options: many,
            mode: Some(ScoringMode::Label),
            ..req(DecisionKind::Choice, &[])
        };
        assert!(validate(&r).is_err(), "label mode over 26 options");
        let r = DecisionRequest {
            options: (0..256).map(|i| format!("o{i}")).collect(),
            ..req(DecisionKind::Choice, &[])
        };
        assert!(validate(&r).is_err(), "over 255 options");
        assert!(
            validate(&req(DecisionKind::Choice, &["a"])).is_err(),
            "one option"
        );
        assert!(
            validate(&req(DecisionKind::Choice, &["a", "A "])).is_err(),
            "duplicates"
        );
        assert!(
            validate(&req(DecisionKind::Choice, &["a", "b\u{1b}[2J"])).is_err(),
            "escape"
        );
        assert!(
            validate(&req(DecisionKind::Choice, &["a", "two\nlines"])).is_err(),
            "newline"
        );
        assert!(
            validate(&req(DecisionKind::Choice, &["a", &"x".repeat(1025)])).is_err(),
            "long option"
        );
        assert!(
            validate(&req(DecisionKind::YesNo, &["a", "b"])).is_err(),
            "yes_no takes no options"
        );
        assert_eq!(
            validate(&req(DecisionKind::YesNo, &[])).unwrap().0,
            vec!["yes", "no"]
        );
        let r = DecisionRequest {
            options: (0..12).map(|i| format!("l{i}")).collect(),
            ..req(DecisionKind::Score, &[])
        };
        assert!(validate(&r).is_err(), "score over 11 levels");
        let r = DecisionRequest {
            question: "x".repeat(MAX_QUESTION_BYTES + 1),
            ..req(DecisionKind::YesNo, &[])
        };
        assert!(validate(&r).is_err(), "huge question");
    }

    #[test]
    fn rendering_and_labels() {
        let o: Vec<String> = vec!["red".into(), "blue".into()];
        let s = render_question(DecisionKind::Choice, ScoringMode::Label, "Sky colour?", &o);
        assert!(s.contains("A. red\nB. blue\n") && s.ends_with("letter of the best option only."));
        assert_eq!(
            label_spellings(DecisionKind::Choice, 1, "blue"),
            vec![" B", "B"]
        );
        assert_eq!(
            label_spellings(DecisionKind::YesNo, 0, "yes"),
            vec![" yes", "yes", " Yes", "Yes"]
        );
        let s = render_question(DecisionKind::Score, ScoringMode::Sequence, "How sure?", &o);
        assert!(s.contains("Scale:\n- red\n- blue\n"));
    }

    #[test]
    fn softmax_math_is_stable_and_fails_closed() {
        let ls = log_softmax(&[1000.0, 1000.0]).unwrap();
        assert!((ls[0] - (0.5f64).ln()).abs() < 1e-12);
        assert!(log_softmax(&[1.0, f32::NAN]).is_err());
        assert!(log_softmax(&[]).is_err());
        let p = normalise(&[(0.2f64).ln(), (0.6f64).ln()]);
        assert!((p[0] - 0.25).abs() < 1e-12 && (p[1] - 0.75).abs() < 1e-12);
        assert_eq!(log_sum_exp(&[]), f64::NEG_INFINITY);
    }

    #[test]
    fn generated_answers_parse_back() {
        let o: Vec<String> = vec!["red".into(), "blue".into(), "green".into()];
        assert_eq!(
            parse_generated(DecisionKind::Choice, ScoringMode::Label, " B. blue", &o),
            Some(1)
        );
        assert_eq!(
            parse_generated(
                DecisionKind::Choice,
                ScoringMode::Label,
                "The answer is C",
                &o
            ),
            None
        );
        assert_eq!(
            parse_generated(DecisionKind::Choice, ScoringMode::Label, "D", &o),
            None
        );
        assert_eq!(
            parse_generated(
                DecisionKind::Choice,
                ScoringMode::Sequence,
                "Green, because",
                &o
            ),
            Some(2)
        );
        let yn: Vec<String> = vec!["yes".into(), "no".into()];
        assert_eq!(
            parse_generated(DecisionKind::YesNo, ScoringMode::Label, "No.", &yn),
            Some(1)
        );
        assert_eq!(
            parse_generated(DecisionKind::YesNo, ScoringMode::Label, "Maybe", &yn),
            None
        );
    }

    /// Real model check (ignored by default): the label-mode probabilities equal a softmax over the prefill logits
    /// at the label ids, the result sums to 1, and sequence mode on single-token options agrees with label mode's
    /// ranking on an easy question. Needs `NEXUS_DECISION_GGUF` (for example Qwen2.5-0.5B-Instruct Q8_0).
    #[test]
    #[ignore = "needs NEXUS_DECISION_GGUF (a real chat GGUF)"]
    fn real_model_decisions() {
        let Ok(path) = std::env::var("NEXUS_DECISION_GGUF") else {
            return;
        };
        let engine = NexusEngine::load(std::path::Path::new(&path), None).unwrap();
        let q = DecisionRequest {
            kind: DecisionKind::Choice,
            question: "What is the capital of France?".into(),
            options: vec!["Berlin".into(), "Paris".into(), "Madrid".into()],
            mode: None,
            chat: true,
        };
        let r = decide(&engine, &q).unwrap();
        assert_eq!(r.chosen, 1, "{r:?}");
        assert!((r.probs.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!(r.label_mass.unwrap() > 0.5, "{r:?}");
        let s = decide(
            &engine,
            &DecisionRequest {
                mode: Some(ScoringMode::Sequence),
                ..q
            },
        )
        .unwrap();
        assert_eq!(s.chosen, 1, "{s:?}");
        let yn = DecisionRequest {
            kind: DecisionKind::YesNo,
            question: "Is water wet?".into(),
            options: vec![],
            mode: None,
            chat: true,
        };
        let y = decide(&engine, &yn).unwrap();
        assert_eq!(y.chosen, 0, "{y:?}");
    }
}
