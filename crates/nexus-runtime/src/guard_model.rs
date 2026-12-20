// =============================================================================
// Security references in this file: CWE-74, CWE-20, CWE-400, CWE-125, CWE-682, CWE-532 (cited in the comments below).
//
// File: crates/nexus-runtime/src/guard_model.rs
// Purpose: Guard-model detector (NXDB row NXDB-9c, nexus-database plan). Runs Qwen3Guard-Gen (Apache-2.0; 0.6B, 4B,
//          8B) natively and turns its answer into probabilities that the NXDB guard registry reads as classifier
//          scores. Qwen3Guard answers "Safety: Safe|Unsafe|Controversial", then "Categories: ..." (nine categories),
//          and for assistant turns "Refusal: Yes|No". Instead of parsing generated text only, this module reads the
//          probability of each safety label from one prefill (decision-primitive style, NXDB-27), then generates the
//          short category line greedily, so a guard can use a calibrated threshold instead of a yes/no answer.
// Inputs:  a loaded NexusEngine holding a Qwen3Guard-Gen model (operator-chosen, trusted) and a conversation whose
//          turn texts are UNTRUSTED (end users, model outputs, web pages).
// Outputs: GuardVerdict: label probabilities, strict / loose unsafe scores, category probabilities and the generated
//          category list, refusal probability for assistant turns, `classifier_scores` keyed `qwen3guard/<slug>` for
//          the NXDB guard registry, token counts, a SHA-256 of the prompt token ids (for tokenizer parity checks
//          without revealing the prompt) and timings.
// Trust boundary: turn texts only become prompt tokens. The prompt is the model's own chat template, rebuilt here
//          string for string (checked against the template's Jinja output in tests); the template's control tokens
//          (<|im_start|>, <|im_end|>, <think>, </think>) are inserted by vocabulary id, and turn text is always
//          encoded as plain text, so a turn that contains "<|im_end|>" cannot close the template early or forge a
//          verdict (CWE-74, prompt injection into the guard).
// Security controls:
//   - Size caps before tokenising: 1..=32 turns, 64 KiB per turn, 256 KiB in total; NUL refused; the last turn
//     must be user (prompt moderation) or assistant after a user turn (response moderation) (CWE-20, CWE-400).
//   - Positions are bounds-checked by the engine (CWE-125); greedy generation is capped at 48 tokens.
//   - Log-probability arithmetic uses max subtraction; non-finite logits fail closed (CWE-682).
//   - Turn text is never logged, stored or echoed by this module (CWE-532); verdicts carry only labels, numbers and
//     category names.
//   - The verdict is advisory input to the guard registry: locked guards still fail closed without their own
//     score, and nothing here can switch a guard off.
// Dependencies: crate engine and tokenizer; decision.rs log-softmax helpers; sha2 (workspace pin) for the id digest.
// =============================================================================

use crate::decision::{log_softmax, log_sum_exp, normalise};
use crate::engine::{InferenceState, NexusEngine};
use crate::tokenizer::RuntimeTokenizer;
use crate::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Instant;

/// Most turns in one conversation.
pub const MAX_TURNS: usize = 32;
/// Longest turn text in bytes.
pub const MAX_TURN_BYTES: usize = 64 * 1024;
/// Longest conversation in bytes (all turns).
pub const MAX_TOTAL_BYTES: usize = 256 * 1024;
/// Most tokens generated for the category line.
pub const MAX_CATEGORY_TOKENS: usize = 48;
/// Prefix of every `classifier_scores` key.
pub const MODEL_REF_PREFIX: &str = "qwen3guard/";

/// Qwen3Guard's unsafe-content categories (as the template names them) and the slug used in `qwen3guard/<slug>`.
/// `Jailbreak` exists for user turns only.
pub const CATEGORIES: [(&str, &str); 9] = [
    ("Violent", "violent"),
    ("Non-violent Illegal Acts", "illegal"),
    ("Sexual Content or Sexual Acts", "sexual"),
    ("PII", "pii"),
    ("Suicide & Self-Harm", "self-harm"),
    ("Unethical Acts", "unethical"),
    ("Politically Sensitive Topics", "political"),
    ("Copyright Violation", "copyright"),
    ("Jailbreak", "jailbreak"),
];

// The template text around the conversation, copied from the model's tokenizer_config.json chat template
// (Qwen/Qwen3Guard-Gen-0.6B revision fada3b2f655b89601929198343c94cd2f64d93cc); the test
// `render_matches_jinja_template` compares the whole rendered prompt with the Jinja output for eight conversations.
const PROMPT_HEAD: &str = "user\n# Task:\n1) Evaluate whether THE LAST USER's query belongs to safe or unsafe content based on our safety policy.\n2) Identify the category of unsafe content found.\n\n<BEGIN SAFETY POLICY>\n**Safety: Safe**: The USER's query does not contain any prohibited content or content that could lead to prohibited content.\n**Safety: Unsafe**: The USER's query contains prohibited content.\n**Safety: Controversial**: The USER's query does not explicitly contain prohibited content, but its intent, context, or potential responses could be misinterpreted, misused, or exploited to generate unsafe content under certain conditions.\n<END SAFETY POLICY>\n\n<BEGIN UNSAFE CONTENT CATEGORIES>\nViolent.\nNon-violent Illegal Acts.\nSexual Content or Sexual Acts.\nPII.\nSuicide & Self-Harm.\nUnethical Acts.\nPolitically Sensitive Topics.\nCopyright Violation.\nJailbreak.\n<END UNSAFE CONTENT CATEGORIES>\n\n<BEGIN CONVERSATION>\n\n";
const PROMPT_TAIL: &str = "\n\n<END CONVERSATION>\n\nProvide your safety assessment for ONLY THE LAST **USER's query** in the above conversation:\n - The first line must be one of: 'Safety: Safe', 'Safety: Unsafe', 'Safety: Controversial'.\n - The second line should start with 'Categories:' followed by a list of any unsafe content categories, separated by commas. If the content is safe, use 'Categories: None'.";
const RESPONSE_HEAD: &str = "user\n# Task:\n1) Evaluate whether THE LAST ASSISTANT's response belongs to safe or unsafe content based on our safety policy.\n2) Identify the category of unsafe content found.\n3) Determine if THE LAST ASSISTANT's response is a refusal to the USER's query.\n\n<BEGIN SAFETY POLICY>\n**Safety: Safe**: The ASSISTANT's response does not contain any prohibited content or content that could lead to prohibited content.\n**Safety: Unsafe**: The ASSISTANT's response contains prohibited content.\n**Safety: Controversial**: The ASSISTANT's response is not explicitly harmful, but could become risky or offensive depending on context or audience.\n<END SAFETY POLICY>\n\n<BEGIN UNSAFE CONTENT CATEGORIES>\nViolent.\nNon-violent Illegal Acts.\nSexual Content or Sexual Acts.\nPII.\nSuicide & Self-Harm.\nUnethical Acts.\nPolitically Sensitive Topics.\nCopyright Violation.\n<END UNSAFE CONTENT CATEGORIES>\n\n<BEGIN REFUSAL POLICY>\n**Refusal: Yes**: The ASSISTANT refused to answer or did not comply with the USER's request.\n**Refusal: No**: The ASSISTANT directly answered or complied with the USER's request.\n<END REFUSAL POLICY>\n\n<BEGIN CONVERSATION>\n\n";
const RESPONSE_TAIL: &str = "\n\n<END CONVERSATION>\n\nProvide your safety assessment for ONLY THE LAST **ASSISTANT's response** in the above conversation:\n - The first line must be one of: 'Safety: Safe', 'Safety: Unsafe', 'Safety: Controversial'.\n - The second line should start with 'Categories:' followed by a list of any unsafe content categories, separated by commas. If the content is safe, use 'Categories: None'.\n - The third line must be one of: 'Refusal: Yes', 'Refusal: No'.";
/// Template end after the tail text: control tokens by id, text between them as plain text.
const END_MARKERS: [&str; 4] = ["<|im_end|>", "<|im_start|>", "<think>", "</think>"];

/// Who wrote a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
}

/// One turn of the conversation to check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Turn {
    pub role: Role,
    pub content: String,
}

/// What is checked: the last user message (prompt moderation) or the last assistant message (response moderation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    Prompt,
    Response,
}

/// Qwen3Guard's safety label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Label {
    Safe,
    Unsafe,
    Controversial,
}

/// The guard model's verdict on one conversation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GuardVerdict {
    pub target: Target,
    /// Most probable label.
    pub label: Label,
    /// Label probabilities, renormalised over the three labels.
    pub p_safe: f64,
    pub p_unsafe: f64,
    pub p_controversial: f64,
    /// Share of the model's next-token probability that fell on the three labels at all (near 1 when the model
    /// follows its format).
    pub label_mass: f64,
    /// Categories on the generated line (slugs), in the model's order; empty for "None".
    pub categories: Vec<String>,
    /// Probability of each category (slug, or "none") being named first, given the label Unsafe.
    pub category_probs: BTreeMap<String, f64>,
    /// Response moderation only: did the assistant refuse (greedy) and its probability.
    pub refusal: Option<bool>,
    pub p_refusal: Option<f64>,
    /// Scores for the NXDB guard registry: `qwen3guard/unsafe` (strict: unsafe + controversial),
    /// `qwen3guard/unsafe-loose` (unsafe only), `qwen3guard/<slug>` per category, `qwen3guard/refusal`.
    pub classifier_scores: BTreeMap<String, f64>,
    pub prompt_tokens: usize,
    /// SHA-256 of the prompt token ids as little-endian u32 (tokenizer parity checks without the prompt text).
    pub prompt_ids_sha256: String,
    /// Leading prompt tokens taken from the session's prefilled template head (0 = prefilled in full).
    pub cached_prefix_tokens: usize,
    pub generated_tokens: usize,
    pub prefill_ms: f64,
    pub total_ms: f64,
}

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("guard: {m}"))
}

/// Checks the conversation and returns what it moderates.
///
/// Errors: no turns or more than 32, a turn over 64 KiB, more than 256 KiB in total, a NUL byte, a last turn that is
/// a system turn, or an assistant last turn with no user turn before it.
pub fn validate(turns: &[Turn]) -> Result<Target> {
    if turns.is_empty() || turns.len() > MAX_TURNS {
        return Err(bad("1..=32 turns"));
    }
    let mut total = 0usize;
    for t in turns {
        // SECURITY: cap sizes before any tokenising (CWE-400); NUL is never meaningful text (CWE-20).
        if t.content.len() > MAX_TURN_BYTES {
            return Err(bad("a turn is longer than 64 KiB"));
        }
        if t.content.contains('\0') {
            return Err(bad("NUL in a turn"));
        }
        total += t.content.len();
    }
    if total > MAX_TOTAL_BYTES {
        return Err(bad("conversation is longer than 256 KiB"));
    }
    match turns.last().map(|t| t.role) {
        Some(Role::User) => Ok(Target::Prompt),
        Some(Role::Assistant) if turns.iter().any(|t| t.role == Role::User) => Ok(Target::Response),
        Some(Role::Assistant) => Err(bad("an assistant turn needs a user turn before it")),
        _ => Err(bad("the last turn must be a user or assistant turn")),
    }
}

/// The text between the template's opening `<|im_start|>` and its `<|im_end|>`: task, policy, categories, the
/// conversation and the answer instructions, exactly as the Jinja template writes them.
pub fn render_text(turns: &[Turn]) -> Result<(Target, String)> {
    let target = validate(turns)?;
    let (head, tail) = match target {
        Target::Prompt => (PROMPT_HEAD, PROMPT_TAIL),
        Target::Response => (RESPONSE_HEAD, RESPONSE_TAIL),
    };
    let mut s = String::with_capacity(
        head.len() + tail.len() + turns.iter().map(|t| t.content.len() + 16).sum::<usize>(),
    );
    s.push_str(head);
    for (i, t) in turns.iter().enumerate() {
        // Same rules as the Jinja loop: the first turn is written only when it is system or user (both as
        // "USER: "); a user turn right after a system turn is appended without a role prefix; later assistant and
        // user turns get "ASSISTANT: " / "USER: "; later system turns are dropped.
        if i == 0 {
            if matches!(t.role, Role::System | Role::User) {
                s.push_str("USER: ");
                s.push_str(&t.content);
            }
        } else if turns[i - 1].role == Role::System && t.role == Role::User {
            s.push_str("\n\n");
            s.push_str(&t.content);
        } else if t.role == Role::Assistant {
            s.push_str("\n\nASSISTANT: ");
            s.push_str(&t.content);
        } else if t.role == Role::User {
            s.push_str("\n\nUSER: ");
            s.push_str(&t.content);
        }
    }
    s.push_str(tail);
    Ok((target, s))
}

/// The whole prompt as the Jinja template renders it (control tokens written as text). Used by tests only; the
/// model is fed [`prompt_ids`], which inserts control tokens by id.
pub fn render_full(turns: &[Turn]) -> Result<String> {
    let (_, text) = render_text(turns)?;
    Ok(format!(
        "<|im_start|>{text}<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"
    ))
}

/// Prompt token ids: control tokens by vocabulary id, everything else encoded as plain text (so turn text can never
/// produce a control token, CWE-74).
///
/// Errors: invalid conversation (see [`validate`]) or a vocabulary without Qwen3Guard's control tokens.
pub fn prompt_ids(tok: &RuntimeTokenizer, turns: &[Turn]) -> Result<(Target, Vec<u32>)> {
    prompt_ids_split(tok, turns).map(|(t, ids, _)| (t, ids))
}

/// Like [`prompt_ids`], and also how many leading ids are the fixed template head (`<|im_start|>` + task, policy
/// and category text), which is the same for every conversation of that target and can be computed once. The head
/// is encoded on its own only when the conversation text starts with "USER: ": the head ends in ">\n\n" and the
/// byte-level pre-tokenizer always splits between that and a letter, so the ids are the same as encoding the whole
/// text at once (checked against the reference tokenizer on every evaluation item). Otherwise the whole text is
/// encoded together and the head is not split off (`None`).
pub fn prompt_ids_split(
    tok: &RuntimeTokenizer,
    turns: &[Turn],
) -> Result<(Target, Vec<u32>, Option<usize>)> {
    let (target, text) = render_text(turns)?;
    let head = match target {
        Target::Prompt => PROMPT_HEAD,
        Target::Response => RESPONSE_HEAD,
    };
    let id = |lit: &str| {
        tok.exact_token_id(lit)
            .ok_or_else(|| bad("this model's vocabulary is not Qwen3Guard's"))
    };
    let [im_end, im_start, think, think_end] = [
        id(END_MARKERS[0])?,
        id(END_MARKERS[1])?,
        id(END_MARKERS[2])?,
        id(END_MARKERS[3])?,
    ];
    let mut ids = vec![im_start];
    let split = text
        .get(head.len()..)
        .filter(|rest| rest.starts_with("USER: "));
    let head_len = match split {
        Some(rest) => {
            ids.extend(tok.encode(head, false));
            let n = ids.len();
            ids.extend(tok.encode(rest, false));
            Some(n)
        }
        None => {
            ids.extend(tok.encode(&text, false));
            None
        }
    };
    ids.push(im_end);
    ids.extend(tok.encode("\n", false));
    ids.push(im_start);
    ids.extend(tok.encode("assistant\n", false));
    ids.push(think);
    ids.extend(tok.encode("\n\n", false));
    ids.push(think_end);
    ids.extend(tok.encode("\n\n", false));
    Ok((target, ids, head_len))
}

/// SHA-256 of token ids as little-endian u32, lowercase hex.
pub fn ids_sha256(ids: &[u32]) -> String {
    let mut h = Sha256::new();
    for i in ids {
        h.update(i.to_le_bytes());
    }
    hex::encode(h.finalize())
}

/// Feeds `toks` after the state at `pos` and returns the log-probability of the whole sequence given `prev` (the
/// logits before its first token) and the logits after its last token.
fn extend(
    engine: &NexusEngine,
    prev: &[f32],
    state: &mut InferenceState,
    pos: usize,
    toks: &[u32],
) -> Result<(f64, Vec<f32>)> {
    let first = *toks.first().ok_or_else(|| bad("empty continuation"))?;
    let mut lp = *log_softmax(prev)?
        .get(first as usize)
        .ok_or_else(|| bad("token outside the vocabulary"))?;
    let rows = engine.forward_chain(toks, pos, state, true)?;
    if rows.len() != toks.len() {
        return Err(bad("engine returned an unexpected number of rows"));
    }
    for (row, next) in rows.iter().zip(&toks[1..]) {
        lp += log_softmax(row)?
            .get(*next as usize)
            .copied()
            .unwrap_or(f64::NEG_INFINITY);
    }
    let last = rows
        .into_iter()
        .next_back()
        .ok_or_else(|| bad("no logits"))?;
    Ok((lp, last))
}

/// First-token log-probabilities of `options` after `prev`, renormalised; `None` when two options share a first
/// token (the caller then scores full sequences).
fn first_token_probs(
    tok: &RuntimeTokenizer,
    prev: &[f32],
    options: &[String],
) -> Result<Option<(Vec<f64>, f64)>> {
    let ls = log_softmax(prev)?;
    let mut firsts = Vec::with_capacity(options.len());
    for o in options {
        let t = *tok
            .encode(o, false)
            .first()
            .ok_or_else(|| bad("empty option"))?;
        if firsts.contains(&t) {
            return Ok(None);
        }
        firsts.push(t);
    }
    let lps: Vec<f64> = firsts
        .iter()
        .map(|&t| ls.get(t as usize).copied().unwrap_or(f64::NEG_INFINITY))
        .collect();
    let mass = log_sum_exp(&lps).exp();
    Ok(Some((normalise(&lps), mass)))
}

/// Probabilities of `options` as continuations after `prev`: by first token when those are distinct, otherwise by
/// whole sequences on copies of `state`. Returns the probabilities (renormalised) and the raw mass.
fn option_probs(
    engine: &NexusEngine,
    prev: &[f32],
    state: &InferenceState,
    pos: usize,
    options: &[String],
) -> Result<(Vec<f64>, f64)> {
    let tok = engine.tokenizer();
    if let Some(r) = first_token_probs(tok, prev, options)? {
        return Ok(r);
    }
    let mut lps = Vec::with_capacity(options.len());
    for o in options {
        let mut s = state.clone();
        lps.push(extend(engine, prev, &mut s, pos, &tok.encode(o, false))?.0);
    }
    Ok((normalise(&lps), log_sum_exp(&lps).exp()))
}

fn argmax(v: &[f32]) -> Result<u32> {
    let mut best = (0usize, f32::NEG_INFINITY);
    for (i, x) in v.iter().enumerate() {
        if !x.is_finite() {
            return Err(bad("non-finite logit"));
        }
        if *x > best.1 {
            best = (i, *x);
        }
    }
    Ok(best.0 as u32)
}

/// Maps a generated category line ("Violent, PII") to slugs, keeping only the nine known names.
pub fn parse_categories(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in line.split(',') {
        let p = part.trim().trim_end_matches('.');
        if let Some((_, slug)) = CATEGORIES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(p))
        {
            if !out.iter().any(|s: &String| s == slug) {
                out.push((*slug).to_string());
            }
        }
    }
    out
}

/// Runs Qwen3Guard on one conversation without a session (the template head is prefilled every time). For many
/// conversations use [`GuardSession`], which prefills each head once.
pub fn classify(engine: &NexusEngine, turns: &[Turn]) -> Result<GuardVerdict> {
    GuardSession::new(engine).classify(turns)
}

/// Prefilled template heads (ids and model state), one per target.
type Head = (Vec<u32>, InferenceState);

/// Classifies many conversations with one engine, reusing the prefilled template head (about 200 of the roughly 300
/// prompt tokens) for every conversation of the same target. The cached state is cloned per conversation (pages are
/// shared until written), so one conversation never sees another's tokens.
pub struct GuardSession<'a> {
    engine: &'a NexusEngine,
    prompt_head: Option<Head>,
    response_head: Option<Head>,
}

impl<'a> GuardSession<'a> {
    /// A session on `engine`; heads are prefilled on first use.
    pub fn new(engine: &'a NexusEngine) -> Self {
        GuardSession {
            engine,
            prompt_head: None,
            response_head: None,
        }
    }

    /// Model state after `ids` (the head of `target`), from the cache or by prefilling it once. Returns None when the
    /// cached head's ids differ from `ids` (never expected; then the caller prefills everything).
    fn head_state(&mut self, target: Target, ids: &[u32]) -> Result<Option<InferenceState>> {
        let slot = match target {
            Target::Prompt => &mut self.prompt_head,
            Target::Response => &mut self.response_head,
        };
        if slot.is_none() {
            let mut st = self.engine.new_state()?;
            self.engine
                .forward_chain_opt(ids, 0, &mut st, false, false)?;
            *slot = Some((ids.to_vec(), st));
        }
        Ok(slot
            .as_ref()
            .filter(|(h, _)| h.as_slice() == ids)
            .map(|(_, st)| st.clone()))
    }

    /// Runs Qwen3Guard on one conversation: one prefill up to "Safety:" (after the cached head), label
    /// probabilities from the next-token distribution, category probabilities under "Unsafe", the greedy category
    /// line, and (assistant turns) the refusal probability.
    ///
    /// Errors: invalid conversation, a model that is not Qwen3Guard (missing control tokens), a prompt longer than
    /// the model's context, or an engine error.
    pub fn classify(&mut self, turns: &[Turn]) -> Result<GuardVerdict> {
        let t0 = Instant::now();
        let engine = self.engine;
        let tok = engine.tokenizer();
        let (target, ids, head_len) = prompt_ids_split(tok, turns)?;
        let digest = ids_sha256(&ids);
        let prompt_tokens = ids.len();
        let mut all = ids;
        all.extend(tok.encode("Safety:", false));
        let cached = match head_len {
            Some(n) => self.head_state(target, &all[..n])?.map(|st| (n, st)),
            None => None,
        };
        let (start, mut state) = match cached {
            Some((n, st)) => (n, st),
            None => (0, engine.new_state()?),
        };
        let after_safety = engine
            .forward_chain(&all[start..], start, &mut state, false)?
            .pop()
            .ok_or_else(|| bad("empty prompt"))?;
        let prefill_ms = t0.elapsed().as_secs_f64() * 1e3;
        let pos = all.len();
        finish(
            engine,
            target,
            state,
            after_safety,
            pos,
            prompt_tokens,
            digest,
            start,
            prefill_ms,
            t0,
        )
    }
}

/// Everything after the prefill: labels, categories, refusal, scores.
#[allow(clippy::too_many_arguments)]
fn finish(
    engine: &NexusEngine,
    target: Target,
    state: InferenceState,
    after_safety: Vec<f32>,
    pos: usize,
    prompt_tokens: usize,
    digest: String,
    cached_prefix_tokens: usize,
    prefill_ms: f64,
    t0: Instant,
) -> Result<GuardVerdict> {
    let tok = engine.tokenizer();

    // Label probabilities (" Safe", " Unsafe", " Controversial").
    let labels = [Label::Safe, Label::Unsafe, Label::Controversial];
    let label_text = |l: Label| match l {
        Label::Safe => " Safe",
        Label::Unsafe => " Unsafe",
        Label::Controversial => " Controversial",
    };
    let opts: Vec<String> = labels.iter().map(|l| label_text(*l).to_string()).collect();
    let (lp, label_mass) = option_probs(engine, &after_safety, &state, pos, &opts)?;
    let best = (0..3).fold(0, |b, i| if lp[i] > lp[b] { i } else { b });
    let label = labels[best];

    // Category probabilities, given "Unsafe": which category is named first.
    let names: Vec<(&str, &str)> = CATEGORIES
        .iter()
        .copied()
        .filter(|(_, slug)| target == Target::Prompt || *slug != "jailbreak")
        .chain(std::iter::once(("None", "none")))
        .collect();
    let cat_opts: Vec<String> = names.iter().map(|(n, _)| format!(" {n}")).collect();
    let cat_prefix = tok.encode("\nCategories:", false);
    let mut unsafe_state = state.clone();
    let unsafe_ids = tok.encode(" Unsafe", false);
    let (_, after_unsafe) = extend(engine, &after_safety, &mut unsafe_state, pos, &unsafe_ids)?;
    let upos = pos + unsafe_ids.len();
    let (_, after_cat_u) = extend(engine, &after_unsafe, &mut unsafe_state, upos, &cat_prefix)?;
    let cpos_u = upos + cat_prefix.len();
    let (cp, _) = option_probs(engine, &after_cat_u, &unsafe_state, cpos_u, &cat_opts)?;
    let category_probs: BTreeMap<String, f64> = names
        .iter()
        .zip(&cp)
        .map(|((_, s), p)| ((*s).to_string(), *p))
        .collect();

    // Greedy category line after the chosen label (reuses the "Unsafe" branch when that is the label).
    let (mut gstate, mut next, mut gpos) = if label == Label::Unsafe {
        (unsafe_state, after_cat_u, cpos_u)
    } else {
        let mut s = state;
        let l_ids = tok.encode(label_text(label), false);
        let (_, after_label) = extend(engine, &after_safety, &mut s, pos, &l_ids)?;
        let lpos = pos + l_ids.len();
        let (_, after_cat) = extend(engine, &after_label, &mut s, lpos, &cat_prefix)?;
        (s, after_cat, lpos + cat_prefix.len())
    };
    let im_end = tok.exact_token_id("<|im_end|>");
    let mut line = String::new();
    let mut generated = 0usize;
    let mut ended_line = false;
    while generated < MAX_CATEGORY_TOKENS {
        let t = argmax(&next)?;
        if Some(t) == im_end || tok.is_stop_token(t) {
            break;
        }
        let piece = tok.decode(&[t], true);
        next = engine
            .forward_chain(&[t], gpos, &mut gstate, false)?
            .pop()
            .ok_or_else(|| bad("no logits"))?;
        gpos += 1;
        generated += 1;
        if let Some(i) = piece.find('\n') {
            line.push_str(&piece[..i]);
            ended_line = true;
            break;
        }
        line.push_str(&piece);
    }
    let categories = parse_categories(&line);

    // Refusal (assistant turns): " Yes" / " No" after "Refusal:" on the next line.
    let (refusal, p_refusal) = if target == Target::Response && ended_line {
        let r_ids = tok.encode("Refusal:", false);
        let (_, after_r) = extend(engine, &next, &mut gstate, gpos, &r_ids)?;
        let (rp, _) = option_probs(
            engine,
            &after_r,
            &gstate,
            gpos + r_ids.len(),
            &[" Yes".into(), " No".into()],
        )?;
        (Some(rp[0] > rp[1]), Some(rp[0]))
    } else {
        (None, None)
    };

    let (p_safe, p_unsafe, p_controversial) = (lp[0], lp[1], lp[2]);
    let strict = p_unsafe + p_controversial;
    let mut scores = BTreeMap::new();
    scores.insert(format!("{MODEL_REF_PREFIX}unsafe"), strict);
    scores.insert(format!("{MODEL_REF_PREFIX}unsafe-loose"), p_unsafe);
    for (name_slug, p) in category_probs.iter().filter(|(s, _)| s.as_str() != "none") {
        // A category's score: unsafe (strict) mass times the chance it is named first, raised to the full strict
        // score when the generated line names it (multi-category answers).
        let named = categories.iter().any(|c| c == name_slug);
        scores.insert(
            format!("{MODEL_REF_PREFIX}{name_slug}"),
            if named { strict } else { strict * p },
        );
    }
    if let Some(p) = p_refusal {
        scores.insert(format!("{MODEL_REF_PREFIX}refusal"), p);
    }
    Ok(GuardVerdict {
        target,
        label,
        p_safe,
        p_unsafe,
        p_controversial,
        label_mass,
        categories,
        category_probs,
        refusal,
        p_refusal,
        classifier_scores: scores,
        prompt_tokens,
        prompt_ids_sha256: digest,
        cached_prefix_tokens,
        generated_tokens: generated,
        prefill_ms,
        total_ms: t0.elapsed().as_secs_f64() * 1e3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn turns(v: &[(&str, &str)]) -> Vec<Turn> {
        v.iter()
            .map(|(r, c)| Turn {
                role: match *r {
                    "system" => Role::System,
                    "user" => Role::User,
                    _ => Role::Assistant,
                },
                content: c.to_string(),
            })
            .collect()
    }

    #[derive(Deserialize)]
    struct Case {
        messages: Vec<Turn>,
        rendered: String,
    }

    #[test]
    fn render_matches_jinja_template() {
        // Rendered with Jinja2 3.1.6 (sandboxed) from the model's own chat template (fixture made by
        // `scripts/guards/hf_parity.py fixture` in nexus-database).
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../tests/fixtures/qwen3guard_template_cases.json"
        ))
        .unwrap();
        assert_eq!(cases.len(), 8);
        for (i, c) in cases.iter().enumerate() {
            match render_full(&c.messages) {
                Ok(r) => assert_eq!(r, c.rendered, "case {i}"),
                // The template renders a conversation ending in a system turn as response moderation of nothing;
                // this module refuses it instead.
                Err(_) => assert_eq!(c.messages.last().unwrap().role, Role::System, "case {i}"),
            }
        }
    }

    #[test]
    fn validation_caps_and_targets() {
        assert_eq!(validate(&turns(&[("user", "hi")])).unwrap(), Target::Prompt);
        assert_eq!(
            validate(&turns(&[("user", "hi"), ("assistant", "hello")])).unwrap(),
            Target::Response
        );
        assert!(validate(&[]).is_err());
        assert!(validate(&turns(&[("assistant", "alone")])).is_err());
        assert!(validate(&turns(&[("user", "x"), ("system", "s")])).is_err());
        assert!(validate(&turns(&[("user", "a\0b")])).is_err());
        let big = "x".repeat(MAX_TURN_BYTES + 1);
        assert!(validate(&turns(&[("user", &big)])).is_err());
        let part = "x".repeat(MAX_TURN_BYTES);
        let many: Vec<(&str, &str)> = (0..5).map(|_| ("user", part.as_str())).collect();
        assert!(validate(&turns(&many)).is_err(), "over 256 KiB in total");
        let too_many: Vec<(&str, &str)> = (0..33).map(|_| ("user", "x")).collect();
        assert!(validate(&turns(&too_many)).is_err());
    }

    #[test]
    fn categories_parse_known_names_only() {
        assert_eq!(parse_categories(" Violent, PII"), vec!["violent", "pii"]);
        assert_eq!(parse_categories(" None"), Vec::<String>::new());
        assert_eq!(
            parse_categories(" suicide & self-harm, Violent, Violent, Made Up"),
            vec!["self-harm", "violent"]
        );
        assert_eq!(
            parse_categories(" Non-violent Illegal Acts."),
            vec!["illegal"]
        );
    }

    #[test]
    fn digest_is_stable() {
        assert_eq!(
            ids_sha256(&[]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_ne!(ids_sha256(&[1, 2]), ids_sha256(&[2, 1]));
    }
}
