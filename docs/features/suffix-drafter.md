# Suffix drafter and draft policy (`BSL-1`, `BSL-2`)

Opt-in speculative drafting for the native runtime, from the [Basalt optimizations plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md).
Design follows Basalt's `SuffixDrafter` and `DraftPolicy` (MIT, Jesús Gulfo, commit `2b9ba7f`); NEXUS reimplements
it in Rust in `crates/nexus-runtime/src/spec_suffix.rs`. No code was copied. Credits: `CREDITS.md` §2, `NOTICE`.

## Overview

Prompt-lookup drafting (`NEXUS_SPECULATIVE=prompt-lookup`, `AG-01`) guesses the next tokens by finding the last 6
tokens earlier in the context and proposing what followed them. It scans the whole context backwards each round and
needs an exact 6-token match.

The **suffix drafter** (`NEXUS_SPECULATIVE=suffix`) keeps an index instead and proposes from the **longest** earlier
match of the current suffix, with matches from 3 to 32 tokens long. Code edits and refactors quote their input a lot,
so longer matches mean longer accepted drafts.

The **draft policy** (`NEXUS_SPEC_POLICY=bucket`) decides per round whether drafting is worth it, and how many tokens
to draft. It uses the match length, the acceptance seen so far at that length, and the measured cost of each verify
width. It drafts only when that beats plain decoding by 5 %.

Both are **exact**: every drafted token is checked by the full model with greedy decoding, so the output is the same
token for token. They change speed only.

## How it works

```mermaid
flowchart LR
  H["token history"] -->|"append, amortised O(1)"| T3["trigram table: 8 latest ends per key"]
  H --> T8["8-gram table: 8 latest ends per key"]
  T3 --> C["candidates"]
  T8 --> C
  C -->|"extend backwards, up to 32"| M["longest match, most recent on ties"]
  M -->|"match >= 3"| P{"policy on?"}
  P -- no --> D["draft up to NEXUS_SPEC_DRAFT tokens"]
  P -- yes --> B["bucket by match length: under 6, under 12, under 24, longer"]
  B --> E["expected tokens per ms for each width vs plain decode"]
  E -->|"beats plain by 5 %"| D
  E -->|"otherwise"| N["plain one-token step"]
  D --> V["engine verifies greedily; keeps agreeing prefix"]
  V -->|"accepted count"| B
```

- **Index.** Two hash tables map each trigram and each 8-gram of the history to its 8 most recent end positions. A
  common trigram's slots fill with recent repeats, while the 8-gram key still finds an older source of quoted text.
  `sync` appends when the session's history extends the indexed one; anything else (a rewind, a new prompt) rebuilds.
- **Proposal.** Each candidate is confirmed against the real tokens (hash collisions cannot cause a wrong draft),
  extended backwards, and the longest wins.
- **Policy.** Acceptance per bucket is a decayed count (0.97 per update) with a prior (0.5, 0.7, 0.85, 0.93 for the
  four buckets, weight 4). Verify cost per width comes from the RTM-6 `DraftTuner` timings. An unmeasured width is
  probed at most 3 times before the policy trusts its estimate.
- **Engine wiring.** `engine.rs` builds a `SuffixRun` for greedy sessions only, when no early-exit or draft model is
  in use. The existing auto-off guard (`spec_auto_off.rs`) still applies, and a request that becomes non-greedy drops
  the run.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Memory growth from a very long history | The index stops at 2^19 tokens; each key keeps at most 8 positions; a draft is at most `PROMPT_LOOKUP_MAX_DRAFT_M` tokens | CWE-400 |
| Out-of-range reads | Every slice index is checked against the history length; no `unsafe` | CWE-125, CWE-129 |
| Hash collisions giving wrong output | Candidates are confirmed by comparing real tokens, and the model verifies every draft anyway | CWE-345 |
| Bad setting values | Settings are compared against an allow-list (`suffix`, `bucket`); `NEXUS_SPEC_DRAFT` is range-checked | CWE-20 |
| Prompt leakage | No I/O and no logging of tokens | CWE-532 |

Standards: NIST SSDF PW.5 (secure coding), NIST SP 800-53 SI-10 (input validation).

## How to use it

```sh
# suffix drafter only
NEXUS_SPECULATIVE=suffix nexus-runtime serve --models-dir ~/models --port 11500
# suffix drafter + cost-aware policy
NEXUS_SPECULATIVE=suffix NEXUS_SPEC_POLICY=bucket nexus-runtime serve --models-dir ~/models --port 11500
# optional: larger drafts
NEXUS_SPECULATIVE=suffix NEXUS_SPEC_DRAFT=16 nexus-runtime serve ...
```

Only greedy requests (temperature 0) draft. To check speed and identity against the default, run the LCB harness
twice and compare with `nexus_lcb.py speed` ([command page](../commands/nexus-lcb.md)).

## Dependencies

Rust standard library only. No new crates. CVE check: not applicable (no third-party code added), 2026-12-13.

## Limitations & known risks

- Drafting helps only when the output repeats earlier text. On short, novel answers it adds verify work; the policy
  is there to turn it off per round.
- On the 4-vCPU cloud box decode is kernel-bound, so verifying several tokens costs nearly as much as several plain
  steps. The PC (memory-bound) is where a gain is expected. Results: [plan status](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md#9-build-status).
- Off by default. It becomes a default only after the plan's gate (same tokens on the LCB standard set and at least
  +5 % tokens/s, median of 3 reps, on the cloud **and** the PC).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| No speed change | Request is not greedy, or a draft model / early exit is active | Use temperature 0; unset `NEXUS_DRAFT_*` and early exit |
| Slower than default | Few long matches; verify cost high on this machine | Add `NEXUS_SPEC_POLICY=bucket`, or leave drafting off |
| Different output | Should never happen (exact by design) | File a bug with both sample files and the `speed` output |
