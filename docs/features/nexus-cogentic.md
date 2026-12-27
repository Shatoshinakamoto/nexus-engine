# Feature Specification: Cogentic-Style Proof-Discovery Harness (`CG-01`)

- **Document Path**: `docs/features/nexus-cogentic.md`
- **Task Id**: `CG-01` (2026-11-26)
- **Source**: Cai, Gupta, Jiang, Liaw, Mehta, Velegkas, Wang — *Cogentic: Multi-Agent Orchestration for Automated Proof Discovery* ([arXiv:2609.40324](https://arxiv.org/abs/2609.40324), Google Research, 2026). The upstream [`cogentic_research_papers`](https://github.com/google-research/google-research/tree/master/cogentic_research_papers) directory publishes the papers the harness produced (Apache 2.0), not the harness itself; this implementation is built from the paper's architecture description (§2), independently. Cite it with the `cai2026cogentic` entry in [`references/references.bib`](../references/references.bib); credits in [`CREDITS.md`](../../CREDITS.md).

## Overview

`CG-01` brings the paper's harness shape into NEXUS as a deterministic **orchestration kernel**: an orchestrator plans rounds of prover slots across research directions, adversarial verifiers check every draft twice (individually and side-by-side against the round's other drafts), an auditor promotes isolated-verified fragments into a persistent **verified ledger**, dead ends are recorded as **exclusions**, and a process advisor writes bounded notes from the run's verification history (repeated objections, shared blind spots, stalled directions).

What this deliberately is **not**: a mathematician. The kernel performs no derivations and makes no model calls — provers and verifiers are the operator's own agents, which submit attempts and verdicts through `POST /v1/nexus/cogentic`. The paper's results came from frontier models at `O(100)`–`O(1000)` calls per problem; NEXUS supplies the part that is mechanisable honestly: the state machine, the ledger discipline, and the receipts.

The kernel lives in `crates/nexus-runtime/src/cogentic.rs` with unit tests; the browser preview mirrors the same rules in `claude-ui/src/bridge/mock.ts` so the **Research** view works offline.

## How it works

1. **Create** a session: a bounded problem statement, a round budget (`1..=64`), prover slots per round (`1..=16`), and `1..=16` research directions (specific claims: a bound, a constant, a construction, a counterexample search, or repairing a promising earlier proof — paper §2.1).
2. **Plan** a round: slots are assigned round-robin across directions, and each prover receives a briefing — the most recent failures for its direction with the objections they failed on, the count of reusable ledger lemmas, and the exclusions it must not revisit. Mirrors the paper's summarizer briefings (§2.1).
3. **Record attempts**: each prover attempt carries a method, a summary, a `proof_ref` (workspace path — the paper keeps long documents as paths, not quoted text, §2.1), and claimed fragments (self-contained lemmas produced as by-products).
4. **Verify** (`CG-01` §2.2 of the paper): one adversarial verdict per draft plus a side-by-side cross-draft verdict naming shared blind spots. **A draft is accepted only when both stages pass.** Nothing is ever verified on a prover's claim alone.
5. **Close the round** (paper §2.3/§2.4): the auditor re-checks each claimed fragment in isolation — only fragments whose isolation verdict accepted them are promoted, deduplicated by normalised statement, each with a `cgl_<24 hex>` receipt binding session, attempt, statement and round. Verified counterexamples are recorded as **exclusions** so later rounds do not revisit them. The advisor then flags repeated objections (same normalised objection in ≥ 2 rounds), shared blind spots, and directions with ≥ 3 failures and no surviving fragments.
6. Rounds continue until a draft clears both verification stages (status `draft_accepted`) or the budget runs out (status `budget_exhausted` — stated, not hidden).

## How it is secure

- **Bounded memory** (`CWE-400`): at most 8 live sessions (deterministic eviction), and per-session caps on rounds, directions, attempts, statement/fragment lengths, ledger (`1024`), record (`4096`) and advisor notes (`256`).
- **Fail-closed validation** (`CWE-20`): ids are restricted to `[A-Za-z0-9._:-]`; empty statements, duplicate direction/attempt ids, verdict counts that do not match the round's attempts, oversized fragments and unknown cross-draft acceptances are refused with fixed messages (`CWE-209`).
- **No silent trust** (`CWE-345`, `UNX-SR-09` spirit): acceptance is the conjunction of two independent adversarial verdicts; every ledger entry names its source attempt and carries a content-derived receipt, so a promoted lemma can always be traced and re-checked.
- **Offline by construction** (NIST SP 800-53 SC-7): the route makes no outbound calls and reads no weights; the whole prove/verify loop works while Offline Mode is on.
- **Fixed messages** (`CWE-209`): payload parse errors surface only a bounded location, never the payload.

## How to use it

Open **Research** in the desktop interface (Engine group), or drive the route directly:

```bash
J='Content-Type: application/json'   # the runtime answers 415 to a JSON body sent without this header

# 1. Create a session
curl -s http://127.0.0.1:11436/v1/nexus/cogentic -H "$J" -d '{
  "action": "create",
  "session": {
    "session_id": "proof-demo-1",
    "problem": {"statement": "Show that ...", "max_rounds": 8, "max_attempts_per_round": 4},
    "directions": [{"id": "dir-main", "claim": "The main bound holds"},
                    {"id": "dir-counter", "claim": "A counterexample exists"}]
  }}'

# 2. Plan round 1 (returns slots + briefings), 3. record attempts, 4. submit verdicts, 5. close the round
curl -s http://127.0.0.1:11436/v1/nexus/cogentic -H "$J" -d '{"action":"plan","session_id":"proof-demo-1"}'
curl -s http://127.0.0.1:11436/v1/nexus/cogentic -H "$J" -d '{"action":"attempt","session_id":"proof-demo-1","attempt":{"id":"a1","direction_id":"dir-main","method":"algebraic","summary":"...","proof_ref":"workspace/a1.md","claimed_fragments":[{"statement":"Lemma A holds"}]}}'
curl -s http://127.0.0.1:11436/v1/nexus/cogentic -H "$J" -d '{"action":"verdicts","session_id":"proof-demo-1","individual":[{"attempt_id":"a1","individual_pass":false,"objections":[{"verifier":"v1","step":2,"text":"step 2 is unjustified"}],"fragment_verdicts":[{"statement":"Lemma A holds","accepted":true}]}],"cross":{"accepted_attempt_ids":[],"shared_blind_spots":["all drafts cite the same unproved lemma"]}}'
curl -s http://127.0.0.1:11436/v1/nexus/cogentic -H "$J" -d '{"action":"advance","session_id":"proof-demo-1"}'
curl -s http://127.0.0.1:11436/v1/nexus/cogentic -H "$J" -d '{"action":"inspect","session_id":"proof-demo-1"}'
```

The **Research** view walks the same loop with badges for session state, round, ledger and record sizes, briefing cards, the attempt-record table, the verified ledger with receipts, and the advisor notes.

## Dependencies

- `crates/nexus-runtime` (the kernel and the route); `serde`, `serde_json`, `sha2`, `hex` (already pinned).
- `claude-ui` Research view (`claude-ui/src/views/Research.tsx`) and the browser-preview kernel mirror (`claude-ui/src/bridge/mock.ts`).
- `claude-rust/core` bridge method `cogenticAct` (`methods.rs`, `endpoints.ts` mapping in `claude-ui/src/shared/endpoints.ts`).
- No new crate dependencies; no model weights; no network.

## Limitations

- The kernel orchestrates; it does **not** prove anything. The quality of a run is entirely the quality of the operator's prover/verifier agents, exactly as the paper's results depended on its base models.
- Sessions are in-memory: restarting the runtime drops them (the ledger is session-scoped by design; cross-restart persistence is future work).
- Fragment "isolation verification" is whatever the operator's verifier returns for a fragment verdict — the kernel enforces the *process* (promote only isolated-verified, deduplicated, receipted claims), not the truth of mathematics.
- When there are too many sessions, the one created first is removed, however recently it was used.
- The paper's consolidation stage (formatting and auditing a final manuscript) is out of scope here; an accepted draft is surfaced as `draft_accepted` for the operator to consolidate.

## Troubleshooting

- **"plan the round before submitting attempts"** — attempts belong to a planned round; call `plan` first (this mirrors the paper: the orchestrator opens every round).
- **"expected N individual verdicts, got M"** — every attempt of the round needs exactly one individual verdict, plus one cross-draft verdict for the round.
- **"session is closed"** — the session accepted a draft or exhausted its budget; inspect it and start a new session.
- **The Research view shows "Budget exhausted"** — raise `max_rounds` when creating the next session; the count is honest, not an error.
- **A lemma appears twice in my own notes but not in the ledger** — promotion deduplicates by normalised statement; the first isolated-verified instance wins, and its receipt names the source attempt.

## Test evidence

- The kernel's unit tests in `crates/nexus-runtime/src/cogentic.rs` (7 `#[test]` cases) pin the deterministic orchestration: the plan-then-attempt round structure, the adversarial dual verification, the receipted verified ledger, the bounded budget and the per-round verdict accounting (the `CG-01` proof-discovery harness).
- The bounded `POST /v1/nexus/cogentic` route (83 cataloged endpoints) and the desktop Research view are the surfaces the tests drive; the kernel orchestrates and verifies, it does not itself prove a theorem - the receipt records what was verified and by which draft.
