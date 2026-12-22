# Autonomous distillation and LoRA jobs

> Plan: [AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md)
> (rows DST-1..7, LTS-1). Commands: [nexus-distil](../commands/nexus-distil.md), [distil](../commands/distil.md),
> [distil-auto](../commands/distil-auto.md). Records: [distil-record-formats](../files/distil-record-formats.md).

## Overview

A stronger model teaches a weaker one. NEXUS works out from signed benchmark results which model is better at which skill,
trains the weaker one, keeps the result only when it helped, and signs a record of every step. Nothing is chosen at random
and no server keeps the history.

The same records describe LoRA training requests, so that another machine can do the training later.

## How it works

```mermaid
flowchart LR
  B[Signed benchmark results] --> S[Compare the same questions,<br/>one by one, per skill]
  S -->|not enough| M[List of missing benchmarks]
  S -->|proven better| L{Licence allows it?}
  L -->|yes| P[Signed plan]
  P --> T[Short trial of up to 3 teachers]
  T --> D[Train a LoRA adapter]
  D --> G{Better on rows<br/>it never saw?}
  G -->|yes| K[Signed adapter, switched off]
  G -->|no| X[Dropped]
  K --> R[Signed result]
  X --> R
  R --> C[Checked again by other machines]
```

| Part | Code |
|---|---|
| Who is better, per skill | `crates/nexus-distil/src/select.rs` |
| Licence decision and duties | `licence.rs` |
| Training order from the tier maths (ADR-052), pilot choice | `priority.rs`, `auto.rs` |
| Records, chains, forks, confirmation, lineage | `record.rs`, `ledger.rs` |
| Training text that repeats a benchmark | `overlap.rs` |
| LoRA job record and data rule | `service.rs` |
| Training and the keep-or-drop gate | `crates/nexus-runtime/src/distil_job.rs` |
| One autonomous step | `crates/nexus-runtime/src/distil_auto.rs` |

**Proof.** Both models must have answered the same questions under the same settings. The teacher must win clearly more
questions than it loses (at least 6 questions decided differently, Wilson 95 % lower bound above one half), gain at least
2 %, and share at least 100 questions for a local plan or 300 for a network plan, where a second producer must agree as
well.

**Order.** Pairs are sorted by the climbing cost they save: a small model that finishes more tasks alone saves the calls to
bigger ones.

**Ledger.** Every signer keeps one chain of records. Machines exchange records in any order and end with the same state.
Two records at the same place in a chain prove that a signer rewrote history; that signer stops counting.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Forged or changed scores and records | Ed25519, optional ML-DSA-65; canonical bytes only | CWE-347, NIST SI-7 |
| Rewritten history | Chain per signer, fork proof, content ids | CWE-345, NIST AU-10 |
| Claiming a gain that was not measured | A `kept` result whose numbers fail the gate is not a valid record; others can measure again | CWE-345 |
| Learning the test | Rows that repeat benchmark items or held-out prompts are removed; `distil-auto` cannot run without this check | CWE-345 |
| A swapped model file | `distil-auto` compares the content id with the benchmarked one | CWE-345 |
| Forbidden teachers | Unknown licences and closed API models never teach | fail closed, CWE-636 |
| Hostile files | Size caps, exact fields, links refused, errors without file content | CWE-20, CWE-400, CWE-59, CWE-209 |
| Using up the machine | Off by default; mains power, daily minutes, parameter, storage and free-space limits; no GPU use | NIST SC-5, AC-3 |
| Leaking training data | A LoRA job with `private` data is only valid for the own machine | CWE-200, NIST AC-4 |

Formal compliance with a named standard needs an assessment.

## How to use it

1. Benchmark your models with [`nexus-bench`](../commands/nexus-bench.md) on the same items.
2. `nexus-distil pairs scores/ --models models.json` shows who may teach whom, or what is missing.
3. By hand: `nexus-distil plan`, `nexus-runtime distil`, `nexus-distil result` ([example](../commands/nexus-distil.md#example)).
4. Alone: write the [configuration](../commands/distil-auto.md#configuration), start with `"level": "suggest"`, then
   `"local"` and `nexus-runtime distil-auto --config auto.json --every-minutes 60`.
5. Use a kept adapter: `nexus-runtime run small.gguf --chat --prompt "..." --adapter small.nxu`.

## Measured

First run with real models, 2026-12-22, 4 cloud CPU cores, no GPU
([run](../../HistoryTest/runs/2026-12-22_095101Z_distil_6387e08/RUN.md),
[signed scores and records](../../HistoryTest/runs/2026-12-22_101330Z_distil_6387e08/RUN.md)):

| Step | Result |
|---|---|
| Signed scores, the same 100 GSM8K questions | Qwen2.5-1.5B-Instruct 72 right, Qwen2.5-0.5B-Instruct 51 right |
| Proof | The 1.5B wins 29 questions and loses 8: proven better at maths |
| Choice | `distil-auto` named the 1.5B as teacher from the scores alone and signed the plan |
| Lesson | 60 steps in `logits` mode on 60 rows, 20.0 minutes, about 10 GB of memory |
| Loss on 60 rows the student never saw | 0.8418 before, 0.7159 after (15 % lower) |
| 20 answers the student wrote itself | 12 right before, 11 right after |
| Decision | **Dropped**, reason `answers_got_worse`. No adapter file was written; the result is signed all the same |
| Afterwards | The same scores start no second lesson; a second ledger accepted both records and refused a changed one |

What this shows and what it does not:

- The chain works alone from signed scores to a signed result, and it says no by itself.
- **No accuracy gain is shown yet.** A 20-minute lesson on a CPU lowers the loss and leaves the answers where they were.
  One answer of 20 is within chance, so this run proves neither harm nor help. A gain in answers needs far longer lessons,
  which is a run for a PC with a GPU (plan section 13).
- Size does not choose the teacher. Qwen2.5-Coder-1.5B, three times the size of the 0.5B, had 24 of its first 57 answers
  right where the 0.5B had 30. That measurement was stopped early, is not signed and decided nothing.

## Dependencies

No new third-party package. `ring` 0.17 (signatures), `sha2`, `serde`, `serde_json` and `hex` were already in the lock file.

## Limitations

- Runs on one machine. Exchanging records over the network (DST-9) and letting other machines train (LTS-2..6) are open.
- **A machine that trains for you can read your training data.** The plan (section 6.2) says what each placement protects.
- The answer check compares two counts. With 20 answers, one answer more or less decides, and that can be chance (it
  happened in the first real run). Check more answers with `check_answers`; a rule that compares the same answers pairwise
  is plan row DST-14.
- A 0.5B student with a 1.5B teacher needs about 10 GB of memory while it trains.
- An adapter for a model that is loaded straight from a GGUF file works with `run --adapter` and inside `distil`.
  `update verify`, the adapter library of `serve` and `generations` need a `.nexus` model.
- The held-out loss is measured against the rows' own answers. In `answers` mode a student can become more accurate in the
  teacher's style and still be dropped; `--check-answers` shows it but does not override the loss rule.
- A result names the SHA-256 of the model files, the plan their content ids. `distil-auto` checks both; a report handed in
  by hand is only as honest as its signer until somebody checks it.
- Reworded copies of benchmark questions are not found, only copies.
- One signing key on two machines makes a fork. Give each machine its own.
- Only plain accuracy benchmarks count. Ratings and error rates need their own rule.

## Troubleshooting

| You see | Do |
|---|---|
| `nobody_is_proven_better` | Run the benchmarks listed under `undecided` / `missing` |
| `already_tried` | Expected: new benchmark results of the teacher open the pair again |
| `ledger_in_use` | Another program has had the ledger folder open for more than half a second. Wait for its step to end; two steps never run at once |
| `own_chain_forked` | The key was used on two machines. Start a new key and ledger; the old records stay as evidence |
| `dropped`, `norm_too_large` | The adapter would change a weight by more than 5 %. Lower `lr`, `steps` or `alpha` |
| `dropped`, `loss_gain_too_small` | More steps or rows, or another teacher |

## Test evidence

| Run | What |
|---|---|
| [2026-12-22_091428Z_distil_3229993](../../HistoryTest/runs/2026-12-22_091428Z_distil_3229993/RUN.md) | 52 tests: choice, licence rule, overlap, hostile records, chains, LoRA job data rule |
| [2026-12-22_091430Z_distil_3229993](../../HistoryTest/runs/2026-12-22_091430Z_distil_3229993/RUN.md) | 5 tests with small synthetic models: training, gate, and the whole autonomous step |
| [2026-12-22_091436Z_distil_3229993](../../HistoryTest/runs/2026-12-22_091436Z_distil_3229993/RUN.md) | 9 unit tests in the runtime |
| [2026-12-22_091444Z_distil_3229993](../../HistoryTest/runs/2026-12-22_091444Z_distil_3229993/RUN.md) | Format and lint |
| [2026-12-22_095101Z_distil_6387e08](../../HistoryTest/runs/2026-12-22_095101Z_distil_6387e08/RUN.md) | Gate `dst_distil_real.sh` with Qwen2.5 0.5B and 1.5B: all checks held, adapter dropped |
| [2026-12-22_101330Z_distil_6387e08](../../HistoryTest/runs/2026-12-22_101330Z_distil_6387e08/RUN.md) | The signed scores, the teacher's benchmark answers and the two ledger records of that run |
| [2026-12-22_102111Z_distil_b815739](../../HistoryTest/runs/2026-12-22_102111Z_distil_b815739/RUN.md) | **Failed** after merging main: 1 of the 5 training tests got `ledger_in_use`. Cause and fix are in the run's note |
| [2026-12-22_104314Z_distil_f327219](../../HistoryTest/runs/2026-12-22_104314Z_distil_f327219/RUN.md) | 53 tests after the lock fix (one new: a lock held for an instant) |
| [2026-12-22_104318Z_distil_f327219](../../HistoryTest/runs/2026-12-22_104318Z_distil_f327219/RUN.md) | Format and lint after the lock fix |
| [2026-12-22_104458Z_distil_f327219](../../HistoryTest/runs/2026-12-22_104458Z_distil_f327219/RUN.md) | The 5 training tests 200 times side by side after the lock fix: no failure |
| [2026-12-22_102700Z_distil_b815739](../../HistoryTest/runs/2026-12-22_102700Z_distil_b815739/RUN.md) | 9 unit tests in the runtime on the merge of main |
