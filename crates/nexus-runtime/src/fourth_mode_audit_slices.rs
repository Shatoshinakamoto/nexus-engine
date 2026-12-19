// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_audit_slices.rs
// @security NIST SP 800-53 SA-11 / SA-17 / SI-10 / RA-3, NIST SSDF PW.1 / PW.7,
//           OWASP ASVS L2 V1.1, CWE-20 / CWE-400 / CWE-657 / CWE-1059
// Purpose: two fourth mode decoding / review slices (2026-12-08, opt-in library API):
//   CAP-340  contrastive decoding: an EXPERT model and a small AMATEUR model that share one
//            tokenizer run side by side; each step scores tokens by
//            (1+beta)*log p_expert - beta*log p_amateur over the plausible set
//            {i : p_expert(i) >= alpha * max p_expert} (Li et al. 2023; O'Brien & Lewis 2023),
//            which suppresses the generic continuations both models like. The pair is refused
//            unless the tokenizers match (same vocabulary and the same id -> text map).
//   CAP-382  devil's advocate pass: a deterministic assumption extractor finds UNSTATED
//            architectural assumptions in a design proposal (absolutes, single points of
//            failure, remote calls without failure handling, storage without backup, implicit
//            trust zones, unauthenticated endpoints, untested scale, leading framing), produces
//            one challenge per assumption plus an inverted framing, and an optional advocate
//            model slice (which must be a DIFFERENT model / slice than the proposer: the
//            orthogonality guard) adds its own challenges, each linked back to an assumption.
//            `audit_gate` passes a revised proposal only when every high-severity assumption is
//            addressed in it.
// Inputs:  logits from two loaded models; proposal / response text (UNTRUSTED).
// Outputs: token choices, assumption reports, gate verdicts.
// Security: bounded text sizes and step counts (CWE-400); untrusted text never executed or used
//   in a path; refusal on mismatched tokenizers (a silent mismatch would mix unrelated token
//   ids, CWE-1059 / incorrect calculation); proposer and advocate must differ (CWE-657).
// Dependencies: std, serde (already in the crate), the runtime engine.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::NexusEngine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// CAP-340: contrastive decoding
// =============================================================================

/// Contrastive decoding settings.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ContrastConfig {
    /// Plausibility cut-off alpha in (0, 1]: only tokens with p_expert >= alpha * max p_expert
    /// can be chosen (keeps the amateur from promoting nonsense).
    pub alpha: f32,
    /// Amateur weight beta >= 0 (0 = plain expert greedy).
    pub beta: f32,
}

impl Default for ContrastConfig {
    fn default() -> Self {
        ContrastConfig {
            alpha: 0.1,
            beta: 0.5,
        }
    }
}

/// Log-softmax (stable). Non-finite logits are treated as -inf.
pub fn log_softmax(l: &[f32]) -> Vec<f32> {
    let m = l
        .iter()
        .copied()
        .filter(|x| x.is_finite())
        .fold(f32::NEG_INFINITY, f32::max);
    if !m.is_finite() {
        return vec![f32::NEG_INFINITY; l.len()];
    }
    let s: f64 = l
        .iter()
        .filter(|x| x.is_finite())
        .map(|&x| ((x - m) as f64).exp())
        .sum();
    let lse = m + s.ln() as f32;
    l.iter()
        .map(|&x| {
            if x.is_finite() {
                x - lse
            } else {
                f32::NEG_INFINITY
            }
        })
        .collect()
}

/// Contrastive scores over the shared vocabulary (`-inf` outside the plausible set).
///
/// # Errors
/// Different lengths, empty input, or settings outside alpha in (0,1], beta in [0, 10].
pub fn contrastive_scores(
    expert: &[f32],
    amateur: &[f32],
    cfg: ContrastConfig,
) -> Result<Vec<f32>> {
    if expert.len() != amateur.len() || expert.is_empty() {
        return Err(bad(
            "expert and amateur logits must have the same non-zero length",
        ));
    }
    // SECURITY: validated settings (CWE-20); NaN fails both comparisons.
    if !(cfg.alpha > 0.0 && cfg.alpha <= 1.0) || !(0.0..=10.0).contains(&cfg.beta) {
        return Err(bad("alpha must be in (0,1] and beta in [0,10]"));
    }
    let le = log_softmax(expert);
    let la = log_softmax(amateur);
    let max_le = le.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    if !max_le.is_finite() {
        return Err(bad("expert logits are all non-finite"));
    }
    let cut = max_le + cfg.alpha.ln();
    Ok(le
        .iter()
        .zip(&la)
        .map(|(&e, &a)| {
            if e >= cut {
                // an amateur -inf (token it can never emit) must not become +inf
                let a = if a.is_finite() { a } else { -1e4 };
                (1.0 + cfg.beta) * e - cfg.beta * a
            } else {
                f32::NEG_INFINITY
            }
        })
        .collect())
}

/// Index of the largest finite score (lowest index on ties).
pub fn argmax(s: &[f32]) -> Option<usize> {
    let mut best: Option<(usize, f32)> = None;
    for (i, &x) in s.iter().enumerate() {
        if x.is_finite() && best.is_none_or(|(_, b)| x > b) {
            best = Some((i, x));
        }
    }
    best.map(|(i, _)| i)
}

/// Checks that two engines share one tokenizer: same vocabulary size and the same text for a
/// sample of ids spread over the whole vocabulary (every id when `full`).
///
/// # Errors
/// Mismatch, naming the first differing id.
pub fn check_shared_tokenizer(a: &NexusEngine, b: &NexusEngine, full: bool) -> Result<usize> {
    let (ta, tb) = (a.tokenizer(), b.tokenizer());
    if ta.vocab_size() != tb.vocab_size() {
        return Err(bad(format!(
            "tokenizer vocab differs: {} vs {}",
            ta.vocab_size(),
            tb.vocab_size()
        )));
    }
    let n = ta.vocab_size();
    let step = if full { 1 } else { (n / 4096).max(1) };
    let mut checked = 0;
    for id in (0..n).step_by(step) {
        let id = id as u32;
        if ta.decode_token(id) != tb.decode_token(id) {
            return Err(bad(format!("tokenizers differ at id {id}")));
        }
        checked += 1;
    }
    if ta.eos_token_id() != tb.eos_token_id() {
        return Err(bad("tokenizers have different end-of-sequence ids"));
    }
    Ok(checked)
}

/// One step of a contrastive run (for audit and tests).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContrastStep {
    pub token: u32,
    pub expert_greedy: u32,
    pub plausible: usize,
}

/// Result of [`contrastive_generate`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContrastRun {
    pub tokens: Vec<u32>,
    pub text: String,
    pub steps: Vec<ContrastStep>,
}

/// Largest number of new tokens one contrastive run may generate.
pub const MAX_CONTRAST_TOKENS: usize = 1024;

/// Greedy contrastive generation from `prompt_ids` with an expert and an amateur model.
///
/// # Errors
/// Tokenizer mismatch, bad settings, token limits, or a model error.
pub fn contrastive_generate(
    expert: &NexusEngine,
    amateur: &NexusEngine,
    prompt_ids: &[u32],
    max_new: usize,
    cfg: ContrastConfig,
) -> Result<ContrastRun> {
    if max_new > MAX_CONTRAST_TOKENS || prompt_ids.is_empty() {
        return Err(bad("bad prompt or too many new tokens"));
    }
    check_shared_tokenizer(expert, amateur, false)?;
    let vocab = expert.tokenizer().vocab_size();
    let mut se = expert.new_state()?;
    let mut sa = amateur.new_state()?;
    let mut le = Vec::new();
    let mut la = Vec::new();
    for (pos, &t) in prompt_ids.iter().enumerate() {
        if pos + 1 == prompt_ids.len() {
            le = expert.forward_token(t, pos, &mut se)?;
            la = amateur.forward_token(t, pos, &mut sa)?;
        } else {
            expert.forward_token_no_logits(t, pos, &mut se)?;
            amateur.forward_token_no_logits(t, pos, &mut sa)?;
        }
    }
    let mut out = Vec::new();
    let mut steps = Vec::new();
    let mut pos = prompt_ids.len();
    for _ in 0..max_new {
        // Padded LM-head rows past the tokenizer vocabulary are ignored.
        let (e, a) = (&le[..vocab.min(le.len())], &la[..vocab.min(la.len())]);
        let sc = contrastive_scores(e, a, cfg)?;
        let tok = argmax(&sc).ok_or_else(|| bad("no plausible token"))? as u32;
        steps.push(ContrastStep {
            token: tok,
            expert_greedy: argmax(e).unwrap_or(0) as u32,
            plausible: sc.iter().filter(|x| x.is_finite()).count(),
        });
        if expert.tokenizer().is_stop_token(tok) {
            break;
        }
        out.push(tok);
        le = expert.forward_token(tok, pos, &mut se)?;
        la = amateur.forward_token(tok, pos, &mut sa)?;
        pos += 1;
    }
    let text = expert.tokenizer().decode(&out, true);
    Ok(ContrastRun {
        tokens: out,
        text,
        steps,
    })
}

/// Fraction of repeated n-grams in a token sequence (0 = none repeated), the degeneration measure
/// used to compare contrastive and greedy output.
pub fn repeated_ngram_rate(tokens: &[u32], n: usize) -> f64 {
    if n == 0 || tokens.len() < n {
        return 0.0;
    }
    let grams: Vec<&[u32]> = tokens.windows(n).collect();
    let uniq: BTreeSet<&[u32]> = grams.iter().copied().collect();
    1.0 - uniq.len() as f64 / grams.len() as f64
}

// =============================================================================
// CAP-382: devil's advocate pass
// =============================================================================

/// Largest proposal / response text accepted.
pub const MAX_AUDIT_TEXT: usize = 256 * 1024;

/// One unstated assumption found in a proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assumption {
    /// `absolute`, `single_point_of_failure`, `remote_call_failure`, `storage_durability`,
    /// `implicit_trust`, `missing_auth`, `untested_scale`, `consistency`, `framing`.
    pub kind: String,
    /// `high` or `medium`.
    pub severity: String,
    /// The sentence that carries the assumption.
    pub quote: String,
    /// The challenge the devil's advocate raises.
    pub challenge: String,
    /// Words whose presence in a revision counts as addressing it.
    pub resolved_by: Vec<String>,
}

fn sentences(t: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in t.chars() {
        cur.push(ch);
        if matches!(ch, '.' | '!' | '?' | '\n') {
            let s = cur.trim().to_string();
            if s.len() > 2 {
                out.push(s);
            }
            cur.clear();
        }
    }
    let s = cur.trim().to_string();
    if s.len() > 2 {
        out.push(s);
    }
    out
}

fn has_word(hay: &str, w: &str) -> bool {
    // whole-word / phrase match on a lower-cased haystack
    let mut start = 0;
    while let Some(p) = hay[start..].find(w) {
        let i = start + p;
        let before = hay[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after = hay[i + w.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before && after {
            return true;
        }
        start = i + w.len();
    }
    false
}

fn any_word(hay: &str, ws: &[&str]) -> bool {
    ws.iter().any(|w| has_word(hay, w))
}

struct Rule {
    kind: &'static str,
    severity: &'static str,
    triggers: &'static [&'static str],
    /// The assumption is unstated only when NONE of these appear anywhere in the proposal.
    mitigations: &'static [&'static str],
    challenge: &'static str,
}

const RULES: &[Rule] = &[
    Rule {
        kind: "absolute",
        severity: "medium",
        triggers: &["always", "never", "guaranteed", "guarantees", "instantly", "infinite", "zero downtime", "cannot fail", "all users", "every user"],
        mitigations: &[],
        challenge: "What happens in the case this absolute claim does not hold? Name the failure mode and how it is detected.",
    },
    Rule {
        kind: "single_point_of_failure",
        severity: "high",
        triggers: &["a single", "one server", "one database", "the database", "single instance", "one instance", "central server", "one node"],
        mitigations: &["replica", "replicas", "replicated", "failover", "standby", "redundant", "cluster", "high availability"],
        challenge: "This component is a single point of failure. What is the plan when it is down or lost?",
    },
    Rule {
        kind: "remote_call_failure",
        severity: "high",
        triggers: &["api", "http", "remote", "third-party", "webhook", "external service", "calls the", "fetches"],
        mitigations: &["timeout", "timeouts", "retry", "retries", "circuit breaker", "backoff", "fallback"],
        challenge: "The design assumes the remote call succeeds. What are the timeout, retry and fallback behaviours when it is slow or down?",
    },
    Rule {
        kind: "storage_durability",
        severity: "high",
        triggers: &["store", "stores", "stored", "database", "disk", "bucket", "persist", "persists", "saves"],
        mitigations: &["backup", "backups", "snapshot", "snapshots", "restore", "point-in-time", "retention"],
        challenge: "Data is stored but no backup or restore path is stated. How is data recovered after corruption or deletion?",
    },
    Rule {
        kind: "implicit_trust",
        severity: "high",
        triggers: &["internal network", "trusted", "behind the firewall", "only internal", "private network", "inside the vpc"],
        mitigations: &["mtls", "mutual tls", "zero trust", "authenticated", "signed requests"],
        challenge: "Network location is treated as trust. What stops a compromised internal host from calling this?",
    },
    Rule {
        kind: "missing_auth",
        severity: "high",
        triggers: &["endpoint", "endpoints", "rest api", "public api", "exposes", "upload"],
        mitigations: &["auth", "authentication", "authorization", "oauth", "token", "tokens", "api key", "rbac", "permission", "permissions"],
        challenge: "An endpoint is exposed with no authentication or authorization stated. Who may call it, and how is that enforced?",
    },
    Rule {
        kind: "untested_scale",
        severity: "medium",
        triggers: &["million", "millions", "scale", "scales", "high traffic", "thousands of", "peak"],
        mitigations: &["load test", "load tests", "benchmark", "benchmarks", "capacity plan", "measured"],
        challenge: "A scale is assumed but not measured. What load test or benchmark shows the design holds at that scale?",
    },
    Rule {
        kind: "consistency",
        severity: "medium",
        triggers: &["real-time", "immediately", "in sync", "consistent", "synchronised", "synchronized"],
        mitigations: &["eventual consistency", "eventually consistent", "conflict resolution", "idempotent", "idempotency", "transaction", "transactions"],
        challenge: "Consistency across components is assumed. What happens with concurrent writes, partial failures or replays?",
    },
];

const FRAMING: &[&str] = &[
    "why is",
    "obviously",
    "clearly the best",
    "the best",
    "everyone agrees",
    "no-brainer",
    "isn't it",
    "the only way",
];

/// Extracts unstated assumptions from a design proposal.
///
/// # Errors
/// Text over [`MAX_AUDIT_TEXT`].
pub fn extract_assumptions(proposal: &str) -> Result<Vec<Assumption>> {
    if proposal.len() > MAX_AUDIT_TEXT {
        return Err(bad("proposal too large"));
    }
    let whole = proposal.to_lowercase();
    let mut out = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for s in sentences(proposal) {
        let low = s.to_lowercase();
        for r in RULES {
            if seen.contains(r.kind) {
                continue;
            }
            if any_word(&low, r.triggers) && !any_word(&whole, r.mitigations) {
                seen.insert(r.kind);
                let resolved_by = if r.mitigations.is_empty() {
                    vec![
                        "fails".into(),
                        "failure".into(),
                        "fallback".into(),
                        "if not".into(),
                    ]
                } else {
                    r.mitigations.iter().map(|m| m.to_string()).collect()
                };
                out.push(Assumption {
                    kind: r.kind.into(),
                    severity: r.severity.into(),
                    quote: s.clone(),
                    challenge: r.challenge.into(),
                    resolved_by,
                });
            }
        }
        if !seen.contains("framing") && any_word(&low, FRAMING) {
            seen.insert("framing");
            out.push(Assumption {
                kind: "framing".into(),
                severity: "medium".into(),
                quote: s.clone(),
                challenge: format!("Argue the opposite: under what conditions would this be the WRONG choice? (inverted framing of: {s})"),
                resolved_by: vec!["trade-off".into(), "tradeoff".into(), "alternative".into(), "alternatives".into(), "downside".into(), "downsides".into()],
            });
        }
    }
    Ok(out)
}

/// A model slice identity for the orthogonality guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceId {
    /// Model file digest or name.
    pub model: String,
    /// Slice / adapter id inside that model (empty for the whole model).
    pub slice: String,
}

/// Something that can play the devil's advocate (a model slice in production; a stub in tests).
pub trait Advocate {
    fn id(&self) -> SliceId;
    /// Returns free text listing challenges to `proposal`.
    fn challenge(&mut self, proposal: &str, assumptions: &[Assumption]) -> Result<String>;
}

/// A challenge from the advocate slice, linked to an extracted assumption when it shares
/// enough content words with that assumption's quote or challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvocateChallenge {
    pub text: String,
    pub linked_kind: Option<String>,
}

/// Full devil's advocate report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub assumptions: Vec<Assumption>,
    pub advocate: Option<SliceId>,
    pub advocate_challenges: Vec<AdvocateChallenge>,
}

const STOP: &[&str] = &[
    "the", "a", "an", "and", "or", "of", "to", "is", "are", "be", "in", "on", "for", "it", "this",
    "that", "with", "what", "how", "when", "if", "will", "can", "does", "do", "not", "no", "as",
    "by", "at", "from", "its",
];

fn content_words(t: &str) -> BTreeSet<String> {
    t.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() > 2 && !STOP.contains(w))
        .map(|w| w.trim_end_matches('s').to_string())
        .collect()
}

/// Parses an advocate's free text into challenges (numbered / bulleted lines or sentences).
pub fn parse_challenges(text: &str) -> Vec<String> {
    let mut v: Vec<String> = text
        .lines()
        .map(|l| {
            l.trim()
                .trim_start_matches(|c: char| {
                    c.is_ascii_digit() || matches!(c, '.' | ')' | '-' | '*' | '#' | ' ')
                })
                .trim()
                .to_string()
        })
        .filter(|l| l.len() >= 12)
        .collect();
    if v.len() <= 1 {
        v = sentences(text)
            .into_iter()
            .filter(|s| s.len() >= 12)
            .collect();
    }
    v.truncate(32);
    v
}

/// Runs the devil's advocate pass: extraction plus (optionally) an advocate slice.
///
/// # Errors
/// The advocate is the same model slice as the proposer (orthogonality guard), oversized text,
/// or an advocate error.
pub fn devils_advocate(
    proposal: &str,
    proposer: Option<&SliceId>,
    advocate: Option<&mut dyn Advocate>,
) -> Result<AuditReport> {
    let assumptions = extract_assumptions(proposal)?;
    let mut report = AuditReport {
        assumptions,
        advocate: None,
        advocate_challenges: vec![],
    };
    if let Some(adv) = advocate {
        let id = adv.id();
        // SECURITY: the challenger must not be the author (CWE-657 separation of duties).
        if proposer.is_some_and(|p| *p == id) {
            return Err(bad(
                "the advocate slice must differ from the proposer slice",
            ));
        }
        let text = adv.challenge(proposal, &report.assumptions)?;
        if text.len() > MAX_AUDIT_TEXT {
            return Err(bad("advocate output too large"));
        }
        for c in parse_challenges(&text) {
            let cw = content_words(&c);
            let linked_kind = report
                .assumptions
                .iter()
                .map(|a| {
                    let aw: BTreeSet<String> = content_words(&a.quote)
                        .union(&content_words(&a.challenge))
                        .cloned()
                        .collect();
                    (cw.intersection(&aw).count(), a.kind.clone())
                })
                .filter(|(n, _)| *n >= 2)
                .max_by_key(|(n, _)| *n)
                .map(|(_, k)| k);
            report.advocate_challenges.push(AdvocateChallenge {
                text: c,
                linked_kind,
            });
        }
        report.advocate = Some(id);
    }
    Ok(report)
}

/// Gate verdict for a revised proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateVerdict {
    pub pass: bool,
    /// Kinds of high-severity assumptions the revision still leaves unaddressed.
    pub open: Vec<String>,
}

/// Passes `revision` only if every HIGH-severity assumption in `report` is addressed (one of its
/// `resolved_by` words appears) or explicitly accepted (`accepted risk: <kind>`).
pub fn audit_gate(report: &AuditReport, revision: &str) -> GateVerdict {
    let low = revision.to_lowercase();
    let open: Vec<String> = report
        .assumptions
        .iter()
        .filter(|a| a.severity == "high")
        .filter(|a| {
            let addressed = a.resolved_by.iter().any(|w| has_word(&low, w));
            let accepted = low.contains(&format!("accepted risk: {}", a.kind));
            !(addressed || accepted)
        })
        .map(|a| a.kind.clone())
        .collect();
    GateVerdict {
        pass: open.is_empty(),
        open,
    }
}

/// A devil's advocate backed by a loaded model (greedy chat completion).
pub struct ModelAdvocate<'a> {
    pub engine: &'a NexusEngine,
    pub id: SliceId,
    pub max_tokens: usize,
}

impl Advocate for ModelAdvocate<'_> {
    fn id(&self) -> SliceId {
        self.id.clone()
    }
    fn challenge(&mut self, proposal: &str, assumptions: &[Assumption]) -> Result<String> {
        let hints: Vec<String> = assumptions
            .iter()
            .map(|a| format!("- {}", a.challenge))
            .collect();
        let sys = "You are a devil's advocate reviewer. List the weakest unstated assumptions in the design as a numbered list of short, specific challenges. Do not praise the design.";
        let user = format!("Design proposal:\n{proposal}\n\nChallenges already raised:\n{}\n\nAdd up to 5 more numbered challenges.", hints.join("\n"));
        let msgs = vec![
            crate::ChatMessageInput {
                role: "system".into(),
                content: sys.into(),
            },
            crate::ChatMessageInput {
                role: "user".into(),
                content: user,
            },
        ];
        let params = crate::GenParams {
            max_tokens: self.max_tokens.min(512),
            temperature: 0.0,
            ..crate::GenParams::default()
        };
        let r = self.engine.generate_chat(&msgs, &params, |_, _| true)?;
        Ok(r.text)
    }
}
