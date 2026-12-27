// =============================================================================
// File: crates/nexus-runtime/src/cogentic.rs
// Purpose: Cogentic-style multi-agent orchestration kernel for automated proof
//          discovery (`CG-01`, 2026-11-26), after Cai et al., "Cogentic:
//          Multi-Agent Orchestration for Automated Proof Discovery"
//          (arXiv:2609.40324, Google Research, 2026). This crate implements the
//          deterministic *harness* the paper describes — directions, rounds,
//          prove/verify consensus, the attempt record, the verified ledger with
//          auditor promotion, and process-level advisor notes — NOT the
//          mathematics: provers and verifiers are the operator's own agents,
//          which submit attempts and verdicts through the route. Nothing here
//          calls a model, so the whole loop works while Offline Mode is on.
// Inputs:  Problem statement, directions, prover attempts, verifier verdicts
//          (individual + cross-draft), fragment verdicts for ledger promotion.
// Outputs: Round plans with per-prover briefings, verification outcomes,
//          ledger promotions with receipts (`cgl_...`), advisor notes,
//          budget-bounded session state.
// Trust boundary: All inputs are untrusted agent output. Bounded lengths and
//                 counts everywhere (CWE-400); ids are validated; error
//                 messages are fixed (CWE-209); receipts are content-derived.
// Security controls:
//   - CWE-400: caps on rounds, directions, attempts per round, statement and
//     fragment lengths, ledger/record/advisor sizes, and live sessions.
//   - CWE-345: acceptance requires BOTH the individual verdict and the
//     cross-draft verdict (the paper's adversarial dual verification); the
//     kernel never marks anything verified on a prover's claim alone.
//   - Ledger entries carry the source attempt id and a content receipt, so a
//     promoted lemma can always be traced back to the attempt that produced it
//     and re-checked (no silent trust, `UNX-SR-09` spirit).
// Attribution: design from the Cogentic paper (Cai, Gupta, Jiang, Liaw,
//          Mehta, Velegkas, Wang; arXiv:2609.40324, https://arxiv.org/abs/2609.40324).
//          Its papers: https://github.com/google-research/google-research/tree/master/cogentic_research_papers
//          (Apache-2.0). No code copied. See CREDITS.md section 2.
//   - NTI-51 (2026-12-12): a verdict may carry a machine checker receipt
//     (the Lean kernel checker, claude_rust_core::lean_check, `nexus lean
//     check --cogentic-attempt`). A refusing receipt can never be overruled
//     by an agent's pass; with `require_checker` no draft is accepted without
//     a passing receipt bound to the attempt's `proof_sha256` (and to the
//     problem's `challenge_sha256` when set); the accepted proof enters the
//     ledger as a `CheckedProof` entry whose `verified_by` names the checker
//     and receipt (CWE-345, NIST SI-7). A receipt is a machine verdict, never
//     a human review.
// Dependencies: serde, serde_json, sha2, hex.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Most rounds one session may run (the paper's budget discipline).
pub const COGENTIC_MAX_ROUNDS: u32 = 64;
/// Most directions one session may carry.
pub const COGENTIC_MAX_DIRECTIONS: usize = 16;
/// Most attempts one round may hold.
pub const COGENTIC_MAX_ATTEMPTS_PER_ROUND: usize = 16;
/// Most characters in a problem statement.
pub const COGENTIC_MAX_STATEMENT_CHARS: usize = 4000;
/// Most characters in one lemma/fragment statement.
pub const COGENTIC_MAX_FRAGMENT_CHARS: usize = 500;
/// Most claimed fragments one attempt may carry.
pub const COGENTIC_MAX_FRAGMENTS_PER_ATTEMPT: usize = 8;
/// Most ledger entries one session may accumulate.
pub const COGENTIC_MAX_LEDGER: usize = 1024;
/// Most record entries one session may accumulate.
pub const COGENTIC_MAX_RECORD: usize = 4096;
/// Most advisor notes one session may accumulate.
pub const COGENTIC_MAX_NOTES: usize = 256;
/// Most characters in an id (session, direction, attempt).
pub const COGENTIC_MAX_ID_CHARS: usize = 64;

/// The problem under study (`CG-01`). Bounds are enforced at session creation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticProblem {
    /// The open problem, stated in one self-contained paragraph.
    pub statement: String,
    /// Round budget; the session stops honestly at `BudgetExhausted`.
    #[serde(default = "default_max_rounds")]
    pub max_rounds: u32,
    /// Prover slots per round.
    #[serde(default = "default_attempts_per_round")]
    pub max_attempts_per_round: u32,
    /// NTI-51: SHA-256 (lowercase hex) of the frozen challenge (e.g. the Lean
    /// `Challenge.lean`). When set, checker receipts must name this challenge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_sha256: Option<String>,
    /// NTI-51: accept a draft only with a passing machine checker receipt.
    #[serde(default)]
    pub require_checker: bool,
}

fn default_max_rounds() -> u32 {
    8
}

fn default_attempts_per_round() -> u32 {
    4
}

impl CogenticProblem {
    pub fn validate(&self) -> Result<(), String> {
        let s = self.statement.trim();
        if s.is_empty() {
            return Err("problem statement is empty".to_string());
        }
        if self.statement.chars().count() > COGENTIC_MAX_STATEMENT_CHARS {
            return Err(format!(
                "problem statement exceeds {COGENTIC_MAX_STATEMENT_CHARS} characters"
            ));
        }
        if self.max_rounds == 0 || self.max_rounds > COGENTIC_MAX_ROUNDS {
            return Err(format!("max_rounds must be 1..={COGENTIC_MAX_ROUNDS}"));
        }
        if self.max_attempts_per_round == 0
            || self.max_attempts_per_round as usize > COGENTIC_MAX_ATTEMPTS_PER_ROUND
        {
            return Err(format!(
                "max_attempts_per_round must be 1..={COGENTIC_MAX_ATTEMPTS_PER_ROUND}"
            ));
        }
        if let Some(h) = &self.challenge_sha256 {
            if !is_sha256_hex(h) {
                return Err("challenge_sha256 must be 64 lowercase hex characters".to_string());
            }
        }
        Ok(())
    }
}

/// One research direction: a specific claim the orchestrator assigns prover
/// slots to (a bound, a constant, a construction, a counterexample search, or
/// the repair of a promising earlier proof — paper §2.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticDirection {
    pub id: String,
    /// The specific claim this direction pursues.
    pub claim: String,
}

/// One prover attempt (`CG-01`). The proof itself lives at `proof_ref` (a path
/// in the shared workspace, mirroring the paper's "longer documents are given
/// as paths rather than quoted in full"); only the summary and method enter
/// the session state, keeping bounded memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticAttempt {
    pub id: String,
    pub direction_id: String,
    /// The method this attempt took (free text, bounded).
    #[serde(default)]
    pub method: String,
    /// One-paragraph summary of the approach.
    #[serde(default)]
    pub summary: String,
    /// Workspace path of the full draft.
    pub proof_ref: String,
    /// Self-contained lemma statements the prover claims as by-products; the
    /// auditor promotes survivors to the ledger (paper §2.3).
    #[serde(default)]
    pub claimed_fragments: Vec<CogenticFragmentClaim>,
    /// NTI-51: SHA-256 (lowercase hex) of the proof file at `proof_ref`, so a
    /// checker receipt can be bound to exactly this draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_sha256: Option<String>,
}

/// A fragment a prover claims to have established as a by-product.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticFragmentClaim {
    pub statement: String,
}

/// One verifier's per-draft verdict (paper §2.2: adversarial — every step is
/// wrong until justified). `individual_pass` alone never accepts a draft.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticVerdict {
    pub attempt_id: String,
    pub individual_pass: bool,
    /// Objections; the first one becomes the attempt's `failed_on` in the record.
    #[serde(default)]
    pub objections: Vec<CogenticObjection>,
    /// Fragment isolation verdicts (paper §2.3): the auditor re-verifies each
    /// claimed fragment in isolation; survivors are promoted to the ledger.
    #[serde(default)]
    pub fragment_verdicts: Vec<CogenticFragmentVerdict>,
    /// NTI-51: a machine checker's receipt for this draft (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checker: Option<CogenticCheckerReceipt>,
}

/// NTI-51: what a machine checker (e.g. `nexus-lean-check/2`) said about one
/// draft, with the hashes that bind it to the draft and the challenge. The
/// kernel stores and cross-checks it; anyone can re-run the checker on the
/// same files and compare the receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticCheckerReceipt {
    /// Checker id and rule version, e.g. `nexus-lean-check/2`.
    pub checker: String,
    /// The checker's receipt id (e.g. `lnr_<24 hex>`).
    pub receipt: String,
    pub passed: bool,
    pub challenge_sha256: String,
    pub solution_sha256: String,
}

/// True for 64 lowercase hex characters.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl CogenticCheckerReceipt {
    /// `checker:receipt`, the ledger's `verified_by` value.
    pub fn verified_by(&self) -> String {
        format!("{}:{}", self.checker, self.receipt)
    }

    fn validate(&self) -> Result<(), String> {
        let id_ok = |s: &str| {
            !s.is_empty()
                && s.chars().count() <= COGENTIC_MAX_ID_CHARS
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-' | b'/')
                })
        };
        if !id_ok(&self.checker) || !id_ok(&self.receipt) {
            return Err("checker and receipt must be bounded ids".to_string());
        }
        if !is_sha256_hex(&self.challenge_sha256) || !is_sha256_hex(&self.solution_sha256) {
            return Err("checker hashes must be 64 lowercase hex characters".to_string());
        }
        Ok(())
    }
}

/// One adversarial objection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticObjection {
    /// Which verifier component raised it (complementary scopes, paper §2.2).
    pub verifier: String,
    /// Proof step the objection lands on, when known.
    #[serde(default)]
    pub step: Option<u32>,
    /// The objection, stated as one sentence (bounded).
    pub text: String,
}

/// Isolation verdict for one claimed fragment (`CG-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticFragmentVerdict {
    /// Must match a claimed fragment statement verbatim.
    pub statement: String,
    pub accepted: bool,
    /// For exclusions: what the verified counterexample rules out, so later
    /// rounds do not revisit the dead end (paper §2.3).
    #[serde(default)]
    pub excludes: Option<String>,
}

/// The round's side-by-side verdict (paper §2.2: a separate verifier reads all
/// drafts together to spot shared blind spots). Acceptance needs BOTH this and
/// the individual pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticCrossDraftVerdict {
    pub accepted_attempt_ids: Vec<String>,
    /// Blind spots visible only when the drafts are read together.
    #[serde(default)]
    pub shared_blind_spots: Vec<String>,
}

/// Verified ledger entry (`CG-01`): a lemma reusable without re-proof, or an
/// exclusion recording a verified dead end.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CogenticLedgerKind {
    Lemma,
    Exclusion,
    /// NTI-51: a whole draft a machine checker accepted (see `verified_by`).
    CheckedProof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticLedgerEntry {
    pub kind: CogenticLedgerKind,
    pub statement: String,
    /// Attempt the fragment came from (traceability; never silently trusted).
    pub source_attempt_id: String,
    pub verified_in_round: u32,
    /// `cgl_<24 hex>` over session, attempt, statement and round.
    pub receipt: String,
    /// For exclusions: what the counterexample rules out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excludes: Option<String>,
    /// NTI-51: `checker:receipt` when a machine checker verified it; `None`
    /// means verified by the operator's agents only (a claim, not a check).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_by: Option<String>,
}

/// Attempt record entry (`CG-01` §2.3): what was tried, by which method, and
/// the objection it failed on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticRecordEntry {
    pub round: u32,
    pub attempt_id: String,
    pub direction_id: String,
    pub method: String,
    /// First objection text when the attempt was rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_on: Option<String>,
    pub accepted: bool,
    /// NTI-51: `checker:receipt` of the passing checker, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_by: Option<String>,
}

/// Deterministic process-advisor note (paper §2.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CogenticNoteKind {
    /// The same objection keeps coming back across rounds.
    RepeatedMistake,
    /// A blind spot only the cross-draft verifier (or a later round) caught.
    BlindSpot,
    /// Allocation guidance: a direction keeps failing without producing survivors.
    Allocation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticAdvisorNote {
    pub round: u32,
    pub kind: CogenticNoteKind,
    pub text: String,
}

/// Per-prover briefing the orchestrator/summarizer stage writes (paper §2.1):
/// the direction, what already failed for it, and the ledger state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticBriefing {
    pub prover_slot: u32,
    pub direction_id: String,
    /// Earlier attempts for this direction and why they failed.
    pub prior_failures: Vec<String>,
    /// Ledger entries available for reuse without re-proof.
    pub ledger_available: usize,
    /// Exclusions this direction must not revisit.
    pub exclusions: Vec<String>,
}

/// The orchestrator's round plan (`CG-01` §2.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticRoundPlan {
    pub round: u32,
    /// Slot -> direction assignment (round-robin in direction order).
    pub slots: Vec<(u32, String)>,
    pub briefings: Vec<CogenticBriefing>,
}

/// Outcome of submitting the round's verdicts (`CG-01` §2.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticVerificationOutcome {
    pub accepted_attempt_id: Option<String>,
    /// How many attempts the dual verification rejected.
    pub rejected: usize,
    /// Fragments the round's verdicts accepted in isolation (promoted on advance).
    pub fragments_accepted: usize,
}

/// Summary of one closed round (`CG-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticRoundSummary {
    pub closed_round: u32,
    pub accepted_attempt_id: Option<String>,
    pub ledger_promoted: usize,
    pub exclusions_recorded: usize,
    pub advisor_notes: usize,
    /// False when the budget stopped the session honestly.
    pub next_round_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CogenticStatus {
    Open,
    /// A draft cleared both verifiers; consolidation is the operator's next step.
    DraftAccepted,
    /// The round budget ran out without an accepted draft.
    BudgetExhausted,
}

/// The full session state (`CG-01`): everything the paper's record, ledger,
/// advisor log and orchestrator state hold, in one bounded structure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CogenticSession {
    pub session_id: String,
    pub problem: CogenticProblem,
    pub directions: Vec<CogenticDirection>,
    pub status: CogenticStatus,
    /// Current round (1-based; the first `plan_round` opens round 1).
    pub round: u32,
    pub record: Vec<CogenticRecordEntry>,
    pub ledger: Vec<CogenticLedgerEntry>,
    pub advisor_notes: Vec<CogenticAdvisorNote>,
    pub last_plan: Option<CogenticRoundPlan>,
    pub last_outcome: Option<CogenticVerificationOutcome>,
    pub accepted_attempt_id: Option<String>,
    /// Attempts submitted for the current round, not yet closed.
    pending_attempts: Vec<CogenticAttempt>,
    /// Individual verdicts for the current round.
    pending_verdicts: Vec<CogenticVerdict>,
    /// Cross-draft verdict for the current round, when submitted.
    cross_verdict: Option<CogenticCrossDraftVerdict>,
    /// Order of creation in this process; the server drops the lowest one when it holds too many sessions.
    #[serde(skip)]
    created_seq: u64,
}

/// Validates a caller-supplied id: bounded, and restricted to the characters
/// the route surface accepts (`[A-Za-z0-9._:-]`), so ids cannot smuggle
/// formatting or control characters (CWE-20).
fn validate_id(id: &str, what: &str) -> Result<(), String> {
    if id.is_empty() || id.chars().count() > COGENTIC_MAX_ID_CHARS {
        return Err(format!(
            "{what} must be 1..={COGENTIC_MAX_ID_CHARS} characters"
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(format!(
            "{what} may only contain letters, digits, '.', '_', ':' and '-'"
        ));
    }
    Ok(())
}

fn receipt(session_id: &str, attempt_id: &str, statement: &str, round: u32) -> String {
    let mut h = Sha256::new();
    h.update(b"NEXUS_COGENTIC_LEDGER_V1:");
    h.update(session_id.as_bytes());
    h.update(b":");
    h.update(attempt_id.as_bytes());
    h.update(b":");
    h.update(statement.trim().to_lowercase().as_bytes());
    h.update(b":");
    h.update(round.to_le_bytes());
    format!("cgl_{}", &hex::encode(h.finalize())[..24])
}

/// Normalises a statement for ledger deduplication: trimmed, lowercased,
/// whitespace-collapsed. Two fragments that normalise the same are the same
/// claim and are only promoted once.
fn normalize_statement(s: &str) -> String {
    s.trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The next [`CogenticSession::created_seq`]; starts at 1, so a session read back from a file (0) counts as oldest.
static NEXT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl CogenticSession {
    /// Order of creation in this process: a lower number is an older session.
    pub fn created_seq(&self) -> u64 {
        self.created_seq
    }

    /// Creates a session (`CG-01`). Fails closed on invalid ids, bounds or
    /// direction tables (duplicate ids, empty claims, too many directions).
    pub fn new(
        session_id: &str,
        problem: CogenticProblem,
        directions: Vec<CogenticDirection>,
    ) -> Result<Self, String> {
        validate_id(session_id, "session_id")?;
        problem.validate()?;
        if directions.is_empty() {
            return Err("at least one direction is required".to_string());
        }
        if directions.len() > COGENTIC_MAX_DIRECTIONS {
            return Err(format!(
                "directions exceed {COGENTIC_MAX_DIRECTIONS}; split the problem"
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for d in &directions {
            validate_id(&d.id, "direction id")?;
            if !seen.insert(d.id.clone()) {
                return Err(format!("duplicate direction id '{}'", d.id));
            }
            if d.claim.trim().is_empty() {
                return Err(format!("direction '{}' has an empty claim", d.id));
            }
            if d.claim.chars().count() > COGENTIC_MAX_STATEMENT_CHARS {
                return Err(format!(
                    "direction '{}' claim exceeds {COGENTIC_MAX_STATEMENT_CHARS} characters",
                    d.id
                ));
            }
        }
        Ok(Self {
            session_id: session_id.to_string(),
            problem,
            directions,
            status: CogenticStatus::Open,
            round: 0,
            record: Vec::new(),
            ledger: Vec::new(),
            advisor_notes: Vec::new(),
            last_plan: None,
            last_outcome: None,
            accepted_attempt_id: None,
            pending_attempts: Vec::new(),
            pending_verdicts: Vec::new(),
            cross_verdict: None,
            created_seq: NEXT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        })
    }

    /// Plans the round (`CG-01` §2.1): assigns every slot a direction
    /// (round-robin in direction order) and writes each prover a briefing from
    /// the record and the ledger. The advisor's allocation notes feed nothing
    /// secret — this is deterministic bookkeeping, not mathematics.
    pub fn plan_round(&mut self) -> Result<CogenticRoundPlan, String> {
        match self.status {
            CogenticStatus::Open => {}
            CogenticStatus::DraftAccepted => {
                return Err("a draft already cleared verification; consolidate it".to_string())
            }
            CogenticStatus::BudgetExhausted => {
                return Err("round budget exhausted; start a new session".to_string())
            }
        }
        if self.round >= self.problem.max_rounds {
            self.status = CogenticStatus::BudgetExhausted;
            return Err("round budget exhausted; start a new session".to_string());
        }
        self.round += 1;
        self.pending_attempts.clear();
        self.pending_verdicts.clear();
        self.cross_verdict = None;

        let slots = self.problem.max_attempts_per_round as usize;
        let mut assignment: Vec<(u32, String)> = Vec::with_capacity(slots);
        for slot in 0..slots {
            let d = &self.directions[slot % self.directions.len()];
            assignment.push((slot as u32, d.id.clone()));
        }
        let briefings = assignment
            .iter()
            .map(|(slot, dir_id)| {
                let mut prior_failures: Vec<String> = self
                    .record
                    .iter()
                    .filter(|r| r.direction_id == *dir_id && !r.accepted)
                    .map(|r| match &r.failed_on {
                        Some(obj) => {
                            format!("round {}: {} — failed on: {}", r.round, r.method, obj)
                        }
                        None => format!("round {}: {}", r.round, r.method),
                    })
                    .collect();
                // Most recent first, capped so a briefing stays small.
                prior_failures.reverse();
                prior_failures.truncate(4);
                CogenticBriefing {
                    prover_slot: *slot,
                    direction_id: dir_id.clone(),
                    prior_failures,
                    ledger_available: self
                        .ledger
                        .iter()
                        .filter(|e| matches!(e.kind, CogenticLedgerKind::Lemma))
                        .count(),
                    exclusions: self
                        .ledger
                        .iter()
                        .filter(|e| matches!(e.kind, CogenticLedgerKind::Exclusion))
                        .map(|e| match &e.excludes {
                            Some(x) => format!("{} (excludes: {})", e.statement, x),
                            None => e.statement.clone(),
                        })
                        .collect(),
                }
            })
            .collect();
        let plan = CogenticRoundPlan {
            round: self.round,
            slots: assignment,
            briefings,
        };
        self.last_plan = Some(plan.clone());
        Ok(plan)
    }

    /// Records a prover attempt for the current round (`CG-01` §2.1).
    pub fn submit_attempt(&mut self, attempt: CogenticAttempt) -> Result<(), String> {
        if self.status != CogenticStatus::Open {
            return Err("session is not open for attempts".to_string());
        }
        if self.last_plan.is_none() {
            return Err("plan the round before submitting attempts".to_string());
        }
        validate_id(&attempt.id, "attempt id")?;
        if !self.directions.iter().any(|d| d.id == attempt.direction_id) {
            return Err(format!("unknown direction '{}'", attempt.direction_id));
        }
        if self.pending_attempts.iter().any(|a| a.id == attempt.id)
            || self.record.iter().any(|r| r.attempt_id == attempt.id)
        {
            return Err(format!("duplicate attempt id '{}'", attempt.id));
        }
        if attempt.summary.chars().count() > COGENTIC_MAX_STATEMENT_CHARS {
            return Err(format!(
                "summary exceeds {COGENTIC_MAX_STATEMENT_CHARS} characters"
            ));
        }
        if attempt.method.chars().count() > COGENTIC_MAX_FRAGMENT_CHARS {
            return Err(format!(
                "method exceeds {COGENTIC_MAX_FRAGMENT_CHARS} characters"
            ));
        }
        if attempt.proof_ref.is_empty()
            || attempt.proof_ref.chars().count() > COGENTIC_MAX_STATEMENT_CHARS
        {
            return Err("proof_ref must be a non-empty bounded path".to_string());
        }
        if let Some(h) = &attempt.proof_sha256 {
            if !is_sha256_hex(h) {
                return Err("proof_sha256 must be 64 lowercase hex characters".to_string());
            }
        }
        if attempt.claimed_fragments.len() > COGENTIC_MAX_FRAGMENTS_PER_ATTEMPT {
            return Err(format!(
                "claimed_fragments exceed {COGENTIC_MAX_FRAGMENTS_PER_ATTEMPT}"
            ));
        }
        for f in &attempt.claimed_fragments {
            if f.statement.trim().is_empty()
                || f.statement.chars().count() > COGENTIC_MAX_FRAGMENT_CHARS
            {
                return Err(format!(
                    "fragment statements must be 1..={COGENTIC_MAX_FRAGMENT_CHARS} characters"
                ));
            }
        }
        self.pending_attempts.push(attempt);
        Ok(())
    }

    /// Submits the round's verification results (`CG-01` §2.2/§2.3): per-draft
    /// adversarial verdicts plus the side-by-side cross-draft verdict, and the
    /// isolation verdicts for claimed fragments. A draft is accepted only when
    /// BOTH its individual verdict passes and the cross-draft verdict accepts it.
    pub fn submit_verdicts(
        &mut self,
        individual: Vec<CogenticVerdict>,
        cross: CogenticCrossDraftVerdict,
    ) -> Result<CogenticVerificationOutcome, String> {
        if self.status != CogenticStatus::Open {
            return Err("session is not open for verdicts".to_string());
        }
        if self.pending_attempts.is_empty() {
            return Err("no attempts to verify this round".to_string());
        }
        if individual.len() != self.pending_attempts.len() {
            return Err(format!(
                "expected {} individual verdicts, got {}",
                self.pending_attempts.len(),
                individual.len()
            ));
        }
        for v in &individual {
            if !self.pending_attempts.iter().any(|a| a.id == v.attempt_id) {
                return Err(format!("verdict for unknown attempt '{}'", v.attempt_id));
            }
            if v.objections.len() > COGENTIC_MAX_ATTEMPTS_PER_ROUND {
                return Err("too many objections on one verdict".to_string());
            }
            for o in &v.objections {
                if o.text.trim().is_empty() || o.text.chars().count() > COGENTIC_MAX_FRAGMENT_CHARS
                {
                    return Err(format!(
                        "objection text must be 1..={COGENTIC_MAX_FRAGMENT_CHARS} characters"
                    ));
                }
                if o.verifier.is_empty() || o.verifier.chars().count() > COGENTIC_MAX_ID_CHARS {
                    return Err("objection.verifier must be a bounded id".to_string());
                }
            }
            if v.fragment_verdicts.len() > COGENTIC_MAX_FRAGMENTS_PER_ATTEMPT {
                return Err(format!(
                    "fragment_verdicts exceed {COGENTIC_MAX_FRAGMENTS_PER_ATTEMPT}"
                ));
            }
            // NTI-51: a receipt must be bound to this draft and this challenge.
            if let Some(c) = &v.checker {
                c.validate()?;
                let a = self
                    .pending_attempts
                    .iter()
                    .find(|a| a.id == v.attempt_id)
                    .ok_or_else(|| "verdict for unknown attempt".to_string())?;
                if a.proof_sha256.as_deref() != Some(c.solution_sha256.as_str()) {
                    return Err(format!(
                        "checker receipt for '{}' does not match the attempt's proof_sha256",
                        v.attempt_id
                    ));
                }
                if let Some(ch) = &self.problem.challenge_sha256 {
                    if *ch != c.challenge_sha256 {
                        return Err(format!(
                            "checker receipt for '{}' names a different challenge",
                            v.attempt_id
                        ));
                    }
                }
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for id in &cross.accepted_attempt_ids {
            if !self.pending_attempts.iter().any(|a| a.id == *id) {
                return Err(format!(
                    "cross-draft verdict accepts unknown attempt '{id}'"
                ));
            }
            if !seen.insert(id.clone()) {
                return Err(format!("cross-draft verdict lists '{id}' twice"));
            }
        }

        // Dual verification consensus (paper §2.2): accepted only when the
        // individual verifier passes AND the cross-draft verifier accepts.
        let mut accepted: Option<String> = None;
        let mut rejected = 0usize;
        let mut fragments_accepted = 0usize;
        let mut round_record: Vec<CogenticRecordEntry> = Vec::new();
        for a in &self.pending_attempts {
            let v = individual
                .iter()
                .find(|v| v.attempt_id == a.id)
                .ok_or_else(|| format!("missing verdict for attempt '{}'", a.id))?;
            let cross_ok = cross.accepted_attempt_ids.contains(&a.id);
            // NTI-51: a refusing checker always wins over an agent's pass; with
            // `require_checker` a passing receipt is needed too.
            let checker_pass = v.checker.as_ref().map(|c| c.passed);
            let checker_ok = match checker_pass {
                Some(p) => p,
                None => !self.problem.require_checker,
            };
            let ok = v.individual_pass && cross_ok && checker_ok;
            let checker_note = match (&v.checker, checker_pass) {
                (Some(c), Some(false)) => Some(format!(
                    "the machine checker refused it ({})",
                    c.verified_by()
                )),
                (None, _) if self.problem.require_checker => {
                    Some("no machine checker receipt (this session requires one)".to_string())
                }
                _ => None,
            };
            if ok {
                accepted = Some(a.id.clone());
            } else {
                rejected += 1;
            }
            round_record.push(CogenticRecordEntry {
                round: self.round,
                attempt_id: a.id.clone(),
                direction_id: a.direction_id.clone(),
                method: a.method.clone(),
                failed_on: if ok {
                    None
                } else {
                    checker_note.or_else(|| v.objections.first().map(|o| o.text.clone()))
                },
                accepted: ok,
                verified_by: v
                    .checker
                    .as_ref()
                    .filter(|c| c.passed && ok)
                    .map(|c| c.verified_by()),
            });
            fragments_accepted += v.fragment_verdicts.iter().filter(|f| f.accepted).count();
        }
        self.record.extend(round_record);
        if self.record.len() > COGENTIC_MAX_RECORD {
            self.record.truncate(COGENTIC_MAX_RECORD);
        }

        // Hold verdicts for the advance stage (auditor promotion + advisor).
        self.pending_verdicts = individual;
        self.cross_verdict = Some(cross);
        self.last_outcome = Some(CogenticVerificationOutcome {
            accepted_attempt_id: accepted.clone(),
            rejected,
            fragments_accepted,
        });
        if let Some(id) = accepted.clone() {
            self.status = CogenticStatus::DraftAccepted;
            self.accepted_attempt_id = Some(id);
        }
        Ok(CogenticVerificationOutcome {
            accepted_attempt_id: accepted,
            rejected,
            fragments_accepted,
        })
    }

    /// Closes the round (`CG-01` §2.3/§2.4): the auditor promotes isolated-
    /// verified fragments to the ledger (deduplicated, receipted), records
    /// exclusions, and the process advisor writes bounded notes from the run's
    /// verification history. Returns the round summary and whether another
    /// round may open.
    pub fn advance_round(&mut self) -> Result<CogenticRoundSummary, String> {
        if self.status == CogenticStatus::BudgetExhausted {
            return Err("round budget exhausted; start a new session".to_string());
        }
        if self.last_outcome.is_none() {
            return Err("submit verdicts before closing the round".to_string());
        }
        let accepted_attempt_id = self
            .last_outcome
            .clone()
            .and_then(|o| o.accepted_attempt_id);

        // --- Auditor: promote isolated-verified fragments (paper §2.3) --------
        let mut promoted = 0usize;
        let mut exclusions = 0usize;
        let round = self.round;
        let session_id = self.session_id.clone();
        let verdicts = std::mem::take(&mut self.pending_verdicts);
        for v in &verdicts {
            for f in &v.fragment_verdicts {
                if !f.accepted {
                    continue;
                }
                let norm = normalize_statement(&f.statement);
                if norm.is_empty() {
                    continue;
                }
                // Ledger dedup: the same claim is only promoted once.
                if self
                    .ledger
                    .iter()
                    .any(|e| normalize_statement(&e.statement) == norm)
                {
                    continue;
                }
                if self.ledger.len() >= COGENTIC_MAX_LEDGER {
                    break;
                }
                let is_exclusion = f.excludes.is_some();
                self.ledger.push(CogenticLedgerEntry {
                    kind: if is_exclusion {
                        exclusions += 1;
                        CogenticLedgerKind::Exclusion
                    } else {
                        promoted += 1;
                        CogenticLedgerKind::Lemma
                    },
                    statement: f.statement.trim().to_string(),
                    source_attempt_id: v.attempt_id.clone(),
                    verified_in_round: round,
                    receipt: receipt(&session_id, &v.attempt_id, &f.statement, round),
                    excludes: f.excludes.clone(),
                    verified_by: None,
                });
            }
        }
        // NTI-51: the accepted draft enters the ledger with its checker receipt.
        if let Some(acc) = &accepted_attempt_id {
            if let Some(c) = verdicts
                .iter()
                .find(|v| &v.attempt_id == acc)
                .and_then(|v| v.checker.as_ref())
                .filter(|c| c.passed)
            {
                if self.ledger.len() < COGENTIC_MAX_LEDGER {
                    let statement = format!(
                        "challenge {} proved by attempt {} (proof sha256 {})",
                        c.challenge_sha256, acc, c.solution_sha256
                    );
                    self.ledger.push(CogenticLedgerEntry {
                        kind: CogenticLedgerKind::CheckedProof,
                        receipt: receipt(&session_id, acc, &statement, round),
                        statement,
                        source_attempt_id: acc.clone(),
                        verified_in_round: round,
                        excludes: None,
                        verified_by: Some(c.verified_by()),
                    });
                }
            }
        }

        // --- Process advisor (paper §2.4): bounded deterministic notes --------
        let mut notes = 0usize;
        // RepeatedMistake: the same normalised objection text seen in two or
        // more distinct rounds.
        let mut by_text: std::collections::BTreeMap<String, std::collections::BTreeSet<u32>> =
            std::collections::BTreeMap::new();
        for r in &self.record {
            if let Some(obj) = &r.failed_on {
                by_text
                    .entry(normalize_statement(obj))
                    .or_default()
                    .insert(r.round);
            }
        }
        for (text, rounds) in &by_text {
            if rounds.len() >= 2 && self.advisor_notes.len() + notes < COGENTIC_MAX_NOTES {
                let first = rounds.iter().min().unwrap_or(&0);
                self.advisor_notes.push(CogenticAdvisorNote {
                    round,
                    kind: CogenticNoteKind::RepeatedMistake,
                    text: format!(
                        "the objection \"{text}\" recurred in rounds {first}..{round}; add a standing instruction against it"
                    ),
                });
                notes += 1;
            }
        }
        // BlindSpot: shared blind spots named by the cross-draft verdict.
        if let Some(cross) = &self.cross_verdict {
            for bs in &cross.shared_blind_spots {
                if bs.trim().is_empty() {
                    continue;
                }
                if self.advisor_notes.len() + notes < COGENTIC_MAX_NOTES {
                    self.advisor_notes.push(CogenticAdvisorNote {
                        round,
                        kind: CogenticNoteKind::BlindSpot,
                        text: format!("shared blind spot this round: {bs}"),
                    });
                    notes += 1;
                }
            }
        }
        // Allocation: a direction with >= 3 failures and no surviving fragments
        // should be narrowed or replaced (the paper's allocation control).
        for d in &self.directions {
            let failures = self
                .record
                .iter()
                .filter(|r| r.direction_id == d.id && !r.accepted)
                .count();
            let survivors = self.ledger.iter().any(|e| {
                self.record
                    .iter()
                    .any(|r| r.attempt_id == e.source_attempt_id && r.direction_id == d.id)
            });
            if failures >= 3 && !survivors && self.advisor_notes.len() + notes < COGENTIC_MAX_NOTES
            {
                self.advisor_notes.push(CogenticAdvisorNote {
                    round,
                    kind: CogenticNoteKind::Allocation,
                    text: format!(
                        "direction '{}' has {failures} failed attempts and no verified fragments; consider narrowing or replacing it",
                        d.id
                    ),
                });
                notes += 1;
            }
        }

        self.pending_attempts.clear();
        self.pending_verdicts = verdicts; // kept for inspection until next plan
        let next_round_open = accepted_attempt_id.is_none() && self.round < self.problem.max_rounds;
        let summary = CogenticRoundSummary {
            closed_round: self.round,
            accepted_attempt_id,
            ledger_promoted: promoted,
            exclusions_recorded: exclusions,
            advisor_notes: notes,
            next_round_open,
        };
        if !summary.next_round_open && self.status == CogenticStatus::Open {
            self.status = CogenticStatus::BudgetExhausted;
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem() -> CogenticProblem {
        CogenticProblem {
            statement: "Show that every finite abelian group has a completereduced residue system."
                .into(),
            max_rounds: 4,
            max_attempts_per_round: 3,
            challenge_sha256: None,
            require_checker: false,
        }
    }

    fn directions() -> Vec<CogenticDirection> {
        vec![
            CogenticDirection {
                id: "dir-bound".into(),
                claim: "A polynomial bound exists".into(),
            },
            CogenticDirection {
                id: "dir-counter".into(),
                claim: "A counterexample to the bound exists".into(),
            },
            CogenticDirection {
                id: "dir-repair".into(),
                claim: "Repair the lemma path".into(),
            },
        ]
    }

    fn attempt(id: &str, dir: &str, fragments: Vec<&str>) -> CogenticAttempt {
        CogenticAttempt {
            proof_sha256: None,
            id: id.into(),
            direction_id: dir.into(),
            method: "algebraic".into(),
            summary: "attempt".into(),
            proof_ref: format!("workspace/{id}.md"),
            claimed_fragments: fragments
                .into_iter()
                .map(|s| CogenticFragmentClaim {
                    statement: s.into(),
                })
                .collect(),
        }
    }

    #[test]
    fn creation_fails_closed_on_bad_ids_bounds_and_directions() {
        assert!(CogenticSession::new("", problem(), directions()).is_err());
        assert!(CogenticSession::new("s; rm -rf", problem(), directions()).is_err());
        let mut p = problem();
        p.max_rounds = COGENTIC_MAX_ROUNDS + 1;
        assert!(CogenticSession::new("s1", p, directions()).is_err());
        let mut p2 = problem();
        p2.statement = " ".into();
        assert!(CogenticSession::new("s1", p2, directions()).is_err());
        assert!(CogenticSession::new("s1", problem(), vec![]).is_err());
        let dup = vec![
            CogenticDirection {
                id: "d".into(),
                claim: "a".into(),
            },
            CogenticDirection {
                id: "d".into(),
                claim: "b".into(),
            },
        ];
        assert!(CogenticSession::new("s1", problem(), dup).is_err());
        let many: Vec<CogenticDirection> = (0..=COGENTIC_MAX_DIRECTIONS)
            .map(|i| CogenticDirection {
                id: format!("d{i}"),
                claim: "c".into(),
            })
            .collect();
        assert!(CogenticSession::new("s1", problem(), many).is_err());
    }

    #[test]
    fn plan_round_assigns_all_slots_and_writes_briefings() {
        let mut s = CogenticSession::new("sess", problem(), directions()).unwrap();
        let plan = s.plan_round().unwrap();
        assert_eq!(plan.round, 1);
        assert_eq!(plan.slots.len(), 3);
        assert_eq!(plan.briefings.len(), 3);
        // Round-robin in direction order.
        assert_eq!(plan.slots[0].1, "dir-bound");
        assert_eq!(plan.slots[1].1, "dir-counter");
        assert_eq!(plan.slots[2].1, "dir-repair");
        // Budget stop: 4 rounds of plan+advance then refuse.
        let mut s = CogenticSession::new("sess-budget", problem(), directions()).unwrap();
        for i in 0..4 {
            s.plan_round().unwrap();
            s.submit_attempt(attempt(&format!("r{i}"), "dir-bound", vec![]))
                .unwrap();
            let out = s
                .submit_verdicts(
                    vec![CogenticVerdict {
                        checker: None,
                        attempt_id: format!("r{i}"),
                        individual_pass: false,
                        objections: vec![CogenticObjection {
                            verifier: "v1".into(),
                            step: Some(2),
                            text: "step 2 is unjustified".into(),
                        }],
                        fragment_verdicts: vec![],
                    }],
                    CogenticCrossDraftVerdict {
                        accepted_attempt_ids: vec![],
                        shared_blind_spots: vec![],
                    },
                )
                .unwrap();
            assert_eq!(out.accepted_attempt_id, None);
            s.advance_round().unwrap();
        }
        assert_eq!(s.status, CogenticStatus::BudgetExhausted);
        assert!(s.plan_round().is_err());
    }

    #[test]
    fn acceptance_requires_both_individual_and_cross_draft_verdicts() {
        let mut s = CogenticSession::new("sess2", problem(), directions()).unwrap();
        s.plan_round().unwrap();
        s.submit_attempt(attempt("a1", "dir-bound", vec![]))
            .unwrap();
        // Individual pass but cross-draft rejects: not accepted.
        let out = s
            .submit_verdicts(
                vec![CogenticVerdict {
                    checker: None,
                    attempt_id: "a1".into(),
                    individual_pass: true,
                    objections: vec![],
                    fragment_verdicts: vec![],
                }],
                CogenticCrossDraftVerdict {
                    accepted_attempt_ids: vec![],
                    shared_blind_spots: vec![],
                },
            )
            .unwrap();
        assert_eq!(out.accepted_attempt_id, None);
        assert_eq!(s.status, CogenticStatus::Open);
        assert_eq!(
            s.record.last().unwrap().failed_on,
            None,
            "no objection recorded when only the cross stage rejected"
        );

        s.advance_round().unwrap();
        s.plan_round().unwrap();
        s.submit_attempt(attempt("a2", "dir-bound", vec![]))
            .unwrap();
        // Individual fails but cross-draft accepts: still not accepted.
        let out2 = s
            .submit_verdicts(
                vec![CogenticVerdict {
                    checker: None,
                    attempt_id: "a2".into(),
                    individual_pass: false,
                    objections: vec![],
                    fragment_verdicts: vec![],
                }],
                CogenticCrossDraftVerdict {
                    accepted_attempt_ids: vec!["a2".into()],
                    shared_blind_spots: vec![],
                },
            )
            .unwrap();
        assert_eq!(out2.accepted_attempt_id, None);

        s.advance_round().unwrap();
        s.plan_round().unwrap();
        s.submit_attempt(attempt("a3", "dir-bound", vec![]))
            .unwrap();
        let out3 = s
            .submit_verdicts(
                vec![CogenticVerdict {
                    checker: None,
                    attempt_id: "a3".into(),
                    individual_pass: true,
                    objections: vec![],
                    fragment_verdicts: vec![],
                }],
                CogenticCrossDraftVerdict {
                    accepted_attempt_ids: vec!["a3".into()],
                    shared_blind_spots: vec![],
                },
            )
            .unwrap();
        assert_eq!(out3.accepted_attempt_id.as_deref(), Some("a3"));
        assert_eq!(s.status, CogenticStatus::DraftAccepted);
        assert!(
            s.plan_round().is_err(),
            "a settled session plans no further rounds"
        );
    }

    #[test]
    fn auditor_promotes_fragments_deduplicated_and_receipted() {
        let mut s = CogenticSession::new("sess3", problem(), directions()).unwrap();
        s.plan_round().unwrap();
        s.submit_attempt(attempt(
            "a1",
            "dir-bound",
            vec![
                "Every finite abelian group is solvable",
                "Subgroups inherit solvability",
            ],
        ))
        .unwrap();
        s.submit_verdicts(
            vec![CogenticVerdict {
                checker: None,
                attempt_id: "a1".into(),
                individual_pass: false,
                objections: vec![CogenticObjection {
                    verifier: "v1".into(),
                    step: None,
                    text: "the main lemma is circular".into(),
                }],
                fragment_verdicts: vec![
                    CogenticFragmentVerdict {
                        statement: "Every finite abelian group is solvable".into(),
                        accepted: true,
                        excludes: None,
                    },
                    CogenticFragmentVerdict {
                        statement: "Subgroups inherit solvability".into(),
                        accepted: false,
                        excludes: None,
                    },
                ],
            }],
            CogenticCrossDraftVerdict {
                accepted_attempt_ids: vec![],
                shared_blind_spots: vec![],
            },
        )
        .unwrap();
        let sum = s.advance_round().unwrap();
        assert_eq!(sum.ledger_promoted, 1);
        assert_eq!(s.ledger.len(), 1);
        assert!(s.ledger[0].receipt.starts_with("cgl_"));
        assert_eq!(s.ledger[0].source_attempt_id, "a1");

        // Same claim (different spacing/case) is deduplicated, not re-promoted.
        s.plan_round().unwrap();
        s.submit_attempt(attempt(
            "a2",
            "dir-counter",
            vec!["every   FINITE abelian group is solvable"],
        ))
        .unwrap();
        s.submit_verdicts(
            vec![CogenticVerdict {
                checker: None,
                attempt_id: "a2".into(),
                individual_pass: false,
                objections: vec![],
                fragment_verdicts: vec![CogenticFragmentVerdict {
                    statement: "every   FINITE abelian group is solvable".into(),
                    accepted: true,
                    excludes: None,
                }],
            }],
            CogenticCrossDraftVerdict {
                accepted_attempt_ids: vec![],
                shared_blind_spots: vec![],
            },
        )
        .unwrap();
        let sum2 = s.advance_round().unwrap();
        assert_eq!(
            sum2.ledger_promoted, 0,
            "duplicate claim must not be promoted twice"
        );
        assert_eq!(s.ledger.len(), 1);
    }

    #[test]
    fn exclusions_are_ledger_entries_that_later_briefings_carry() {
        let mut s = CogenticSession::new("sess4", problem(), directions()).unwrap();
        s.plan_round().unwrap();
        s.submit_attempt(attempt(
            "a1",
            "dir-counter",
            vec!["No bound below 2^2^n survives; excluded by construction"],
        ))
        .unwrap();
        s.submit_verdicts(
            vec![CogenticVerdict {
                checker: None,
                attempt_id: "a1".into(),
                individual_pass: false,
                objections: vec![],
                fragment_verdicts: vec![CogenticFragmentVerdict {
                    statement: "No bound below 2^2^n survives; excluded by construction".into(),
                    accepted: true,
                    excludes: Some("all subquadratic bounds".into()),
                }],
            }],
            CogenticCrossDraftVerdict {
                accepted_attempt_ids: vec![],
                shared_blind_spots: vec![],
            },
        )
        .unwrap();
        let sum = s.advance_round().unwrap();
        assert_eq!(sum.exclusions_recorded, 1);
        s.plan_round().unwrap();
        let briefing = &s.last_plan.as_ref().unwrap().briefings[0];
        assert!(
            briefing
                .exclusions
                .iter()
                .any(|e| e.contains("excludes: all subquadratic bounds")),
            "briefings must carry exclusions so dead ends are not revisited"
        );
    }

    #[test]
    fn advisor_flags_repeated_objections_and_stalled_directions() {
        let mut s = CogenticSession::new("sess5", problem(), directions()).unwrap();
        // Round 1: fail with objection "step 2 assumes the claim".
        s.plan_round().unwrap();
        s.submit_attempt(attempt("a1", "dir-bound", vec![]))
            .unwrap();
        s.submit_verdicts(
            vec![CogenticVerdict {
                checker: None,
                attempt_id: "a1".into(),
                individual_pass: false,
                objections: vec![CogenticObjection {
                    verifier: "v1".into(),
                    step: Some(2),
                    text: "Step 2 assumes the claim".into(),
                }],
                fragment_verdicts: vec![],
            }],
            CogenticCrossDraftVerdict {
                accepted_attempt_ids: vec![],
                shared_blind_spots: vec!["all drafts cite the same unproved lemma".into()],
            },
        )
        .unwrap();
        let sum1 = s.advance_round().unwrap();
        assert_eq!(
            sum1.advisor_notes, 1,
            "round 1 has only the blind-spot note"
        );

        // Round 2: same objection again -> RepeatedMistake appears.
        s.plan_round().unwrap();
        s.submit_attempt(attempt("a2", "dir-bound", vec![]))
            .unwrap();
        s.submit_verdicts(
            vec![CogenticVerdict {
                checker: None,
                attempt_id: "a2".into(),
                individual_pass: false,
                objections: vec![CogenticObjection {
                    verifier: "v2".into(),
                    step: Some(2),
                    text: "step 2 ASSUMES the claim".into(),
                }],
                fragment_verdicts: vec![],
            }],
            CogenticCrossDraftVerdict {
                accepted_attempt_ids: vec![],
                shared_blind_spots: vec![],
            },
        )
        .unwrap();
        let sum2 = s.advance_round().unwrap();
        assert!(sum2.advisor_notes >= 1);
        assert!(s
            .advisor_notes
            .iter()
            .any(|n| matches!(n.kind, CogenticNoteKind::RepeatedMistake)));
    }

    #[test]
    fn attempt_validation_rejects_duplicates_unknown_directions_and_fragments() {
        let mut s = CogenticSession::new("sess6", problem(), directions()).unwrap();
        assert!(
            s.submit_attempt(attempt("a1", "dir-bound", vec![]))
                .is_err(),
            "must plan first"
        );
        s.plan_round().unwrap();
        assert!(
            s.submit_attempt(attempt("a1", "nope", vec![])).is_err(),
            "unknown direction"
        );
        s.submit_attempt(attempt("a1", "dir-bound", vec![]))
            .unwrap();
        assert!(
            s.submit_attempt(attempt("a1", "dir-bound", vec![]))
                .is_err(),
            "duplicate id"
        );
        assert!(
            s.submit_attempt(attempt(
                "a2",
                "dir-bound",
                vec!["x".repeat(COGENTIC_MAX_FRAGMENT_CHARS + 1).as_str()]
            ))
            .is_err(),
            "oversized fragment"
        );
        let big: Vec<CogenticFragmentClaim> = (0..=COGENTIC_MAX_FRAGMENTS_PER_ATTEMPT)
            .map(|i| CogenticFragmentClaim {
                statement: format!("f{i}"),
            })
            .collect();
        assert!(
            s.submit_attempt(CogenticAttempt {
                proof_sha256: None,
                id: "a3".into(),
                direction_id: "dir-bound".into(),
                method: "m".into(),
                summary: "s".into(),
                proof_ref: "p".into(),
                claimed_fragments: big,
            })
            .is_err(),
            "too many fragments"
        );
    }

    // NTI-51: Lean checker receipts in the Cogentic loop.
    fn checked_problem() -> CogenticProblem {
        CogenticProblem {
            challenge_sha256: Some("c".repeat(64)),
            require_checker: true,
            ..problem()
        }
    }

    fn receipt_for(passed: bool, sol: &str) -> CogenticCheckerReceipt {
        CogenticCheckerReceipt {
            checker: "nexus-lean-check/1".into(),
            receipt: if passed {
                "lnr_aaaaaaaaaaaaaaaaaaaaaaaa".into()
            } else {
                "lnr_bbbbbbbbbbbbbbbbbbbbbbbb".into()
            },
            passed,
            challenge_sha256: "c".repeat(64),
            solution_sha256: sol.repeat(64),
        }
    }

    fn verdict_with(
        id: &str,
        pass: bool,
        checker: Option<CogenticCheckerReceipt>,
    ) -> CogenticVerdict {
        CogenticVerdict {
            attempt_id: id.into(),
            individual_pass: pass,
            objections: vec![],
            fragment_verdicts: vec![],
            checker,
        }
    }

    fn cross(ids: &[&str]) -> CogenticCrossDraftVerdict {
        CogenticCrossDraftVerdict {
            accepted_attempt_ids: ids.iter().map(|s| s.to_string()).collect(),
            shared_blind_spots: vec![],
        }
    }

    #[test]
    fn nti51_a_refusing_checker_beats_agent_passes() {
        let mut s = CogenticSession::new("lean1", checked_problem(), directions()).unwrap();
        s.plan_round().unwrap();
        let mut a = attempt("a1", "dir-bound", vec![]);
        a.proof_sha256 = Some("1".repeat(64));
        s.submit_attempt(a).unwrap();
        // Both agents pass it, the Lean kernel refused (a `sorry` or an extra axiom): not accepted.
        let out = s
            .submit_verdicts(
                vec![verdict_with("a1", true, Some(receipt_for(false, "1")))],
                cross(&["a1"]),
            )
            .unwrap();
        assert_eq!(out.accepted_attempt_id, None);
        let r = s.record.last().unwrap();
        assert!(r
            .failed_on
            .as_deref()
            .unwrap()
            .contains("machine checker refused"));
        assert!(r.verified_by.is_none());
        s.advance_round().unwrap();
        assert!(s
            .ledger
            .iter()
            .all(|e| e.kind != CogenticLedgerKind::CheckedProof));
    }

    #[test]
    fn nti51_require_checker_refuses_drafts_without_a_receipt() {
        let mut s = CogenticSession::new("lean2", checked_problem(), directions()).unwrap();
        s.plan_round().unwrap();
        s.submit_attempt(attempt("a1", "dir-bound", vec![]))
            .unwrap();
        let out = s
            .submit_verdicts(vec![verdict_with("a1", true, None)], cross(&["a1"]))
            .unwrap();
        assert_eq!(out.accepted_attempt_id, None);
        assert!(s
            .record
            .last()
            .unwrap()
            .failed_on
            .as_deref()
            .unwrap()
            .contains("requires one"));
    }

    #[test]
    fn nti51_receipts_must_bind_to_the_draft_and_the_challenge() {
        let mut s = CogenticSession::new("lean3", checked_problem(), directions()).unwrap();
        s.plan_round().unwrap();
        let mut a = attempt("a1", "dir-bound", vec![]);
        a.proof_sha256 = Some("1".repeat(64));
        s.submit_attempt(a).unwrap();
        // A receipt for another proof file.
        let e = s.submit_verdicts(
            vec![verdict_with("a1", true, Some(receipt_for(true, "2")))],
            cross(&["a1"]),
        );
        assert!(e.unwrap_err().contains("proof_sha256"));
        // A receipt for another challenge.
        let mut other = receipt_for(true, "1");
        other.challenge_sha256 = "d".repeat(64);
        let e = s.submit_verdicts(vec![verdict_with("a1", true, Some(other))], cross(&["a1"]));
        assert!(e.unwrap_err().contains("different challenge"));
        // Malformed hashes.
        let mut bad = receipt_for(true, "1");
        bad.solution_sha256 = "XYZ".into();
        assert!(s
            .submit_verdicts(vec![verdict_with("a1", true, Some(bad))], cross(&["a1"]))
            .is_err());
    }

    #[test]
    fn nti51_a_passing_receipt_lands_in_the_ledger() {
        let mut s = CogenticSession::new("lean4", checked_problem(), directions()).unwrap();
        s.plan_round().unwrap();
        let mut a = attempt("a1", "dir-bound", vec![]);
        a.proof_sha256 = Some("1".repeat(64));
        s.submit_attempt(a).unwrap();
        let out = s
            .submit_verdicts(
                vec![verdict_with("a1", true, Some(receipt_for(true, "1")))],
                cross(&["a1"]),
            )
            .unwrap();
        assert_eq!(out.accepted_attempt_id.as_deref(), Some("a1"));
        assert_eq!(
            s.record.last().unwrap().verified_by.as_deref(),
            Some("nexus-lean-check/1:lnr_aaaaaaaaaaaaaaaaaaaaaaaa")
        );
        s.advance_round().unwrap();
        let e = s
            .ledger
            .iter()
            .find(|e| e.kind == CogenticLedgerKind::CheckedProof)
            .unwrap();
        assert_eq!(
            e.verified_by.as_deref(),
            Some("nexus-lean-check/1:lnr_aaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(e.receipt.starts_with("cgl_") && e.source_attempt_id == "a1");
        // The serialised session carries the receipt (what the route's `inspect` returns).
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains("CheckedProof") && j.contains("lnr_aaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn nti51_old_sessions_without_checkers_behave_as_before() {
        // No challenge hash, no requirement: an agent-only acceptance still works (and says so: verified_by None).
        let mut s = CogenticSession::new("lean5", problem(), directions()).unwrap();
        s.plan_round().unwrap();
        s.submit_attempt(attempt("a1", "dir-bound", vec![]))
            .unwrap();
        let out = s
            .submit_verdicts(vec![verdict_with("a1", true, None)], cross(&["a1"]))
            .unwrap();
        assert_eq!(out.accepted_attempt_id.as_deref(), Some("a1"));
        assert!(s.record.last().unwrap().verified_by.is_none());
        let bad = CogenticProblem {
            challenge_sha256: Some("nothex".into()),
            ..problem()
        };
        assert!(CogenticSession::new("lean6", bad, directions()).is_err());
    }
}
