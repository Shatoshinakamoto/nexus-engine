# Autonomous distillation and LoRA jobs

> Plan: [AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md)
> (rows DST-1..8, LTS-1). Commands: [nexus-distil](../commands/nexus-distil.md), [distil](../commands/distil.md),
> [distil-auto](../commands/distil-auto.md). Training for others:
> [lora-training-service](lora-training-service.md). Records: [distil-record-formats](../files/distil-record-formats.md).

## Overview

A stronger model teaches a weaker one. NEXUS works out from signed benchmark results which model is better at which skill,
trains the weaker one, keeps the result only when it helped, and signs a record of every step. Nothing is chosen at random
and no server keeps the history.

The same ledger holds LoRA training requests, so that [another machine](lora-training-service.md) can do the training.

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
  R --> E[Public benchmarks without<br/>and with the adapter]
```

| Part | Code |
|---|---|
| Who is better, per skill | `crates/nexus-distil/src/select.rs` |
| Licence decision and duties | `licence.rs` |
| Training order from the tier maths (ADR-052), pilot choice | `priority.rs`, `auto.rs` |
| Records, chains, forks, confirmation, lineage | `record.rs`, `ledger.rs` |
| Training text that repeats a benchmark | `overlap.rs` |
| Answers compared row by row; how many rows a gain needs | `answers.rs` |
| Benchmark scores without and with the adapter | `effect.rs` |
| LoRA job record and data rule | `service.rs` |
| Training and the keep-or-drop gate | `crates/nexus-runtime/src/distil_job.rs` |
| Going on after a restart | `distil_resume.rs`, `adamw.rs` in the same crate |
| One autonomous step | `crates/nexus-runtime/src/distil_auto.rs` |
| Steps inside the server, routes | `crates/nexus-runtime/src/lessons.rs` |
| Records between machines | `swarm.rs`, `crates/nexus-runtime/src/distil_swarm.rs` ([page](training-record-swarm.md)) |
| Desktop card | `claude-ui/src/components/Lessons.tsx` |

**Proof.** Both models must have answered the same questions under the same settings. The teacher must win clearly more
questions than it loses (at least 6 questions decided differently, Wilson 95 % lower bound above one half), gain at least
2 %, and share at least 100 questions for a local plan or 300 for a network plan, where a second producer must agree as
well.

**Order.** Pairs are sorted by the climbing cost they save: a small model that finishes more tasks alone saves the calls to
bigger ones.

**Keep or drop.** An adapter is kept when three checks hold, the cheap ones first. The student's loss on rows it never saw
falls by at least 1 %, measured on the kind of text the lesson teaches. The adapter passes this node's own verifier, which allows no weight matrix to change by more than
5 %. And the student's own answers are not clearly worse: the same held-out questions (100 unless you change it) are asked
without and with the adapter, only answers that changed count, and the lesson is dropped when the lost answers are clearly
more than the gained ones (the Wilson 95 % bound of the proof above, in whole numbers). One answer more or less never
decides. The questions come in up to five blocks and the check ends as soon as harm is clear. The report also says whether the answers are proven `better`, by the rule that chooses a teacher. **Kept is not
proven better:** with few questions most lessons end as `no_clear_difference`.

**Before and after.** A lower loss on unseen rows is not yet a better model. `nexus-distil effect` compares public
benchmarks, the same questions without and with the adapter, on the taught skill and on at least one other, and signs
`better`, `worse` or `no_clear_difference` for each. The runs with the adapter carry the adapter's own content id as their
model, so a lesson can never raise the score of the plain model, and the choice of teachers keeps comparing plain models.

**Alone.** `nexus-runtime serve` takes these steps by itself while nobody asks it anything, and lets a lesson wait while it
answers. NEXUS Desktop shows what it does ([inside the server](../commands/distil-auto.md#inside-the-server)).

**Ledger.** Every signer keeps one chain of records. Machines exchange records in any order and end with the same state,
[by themselves](training-record-swarm.md) when you turn that on.
Two records at the same place in a chain prove that a signer rewrote history; that signer stops counting.
A machine that joined later sees only one version. For that case `p2pwitness` of nexus-p2p-network can put the newest records of
all chains into a public log that only grows (their SHA-256 only); a chain written anew afterwards no longer fits the proof.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Forged or changed scores and records | Ed25519, optional ML-DSA-65; canonical bytes only | CWE-347, NIST SI-7 |
| Rewritten history | Chain per signer, fork proof, content ids | CWE-345, NIST AU-10 |
| Claiming a gain that was not measured | A `kept` result whose numbers fail the gate is not a valid record; the answer counts must add up and are judged in whole numbers, alike in Rust and Go; others can measure again | CWE-345, CWE-190 |
| A score with an adapter that passes for the plain model's | Runs with an adapter name the adapter as their model; `effect` refuses other runs, and `audit --effect` recomputes every count | CWE-345 |
| Choosing the number of checked answers after the result | `dst_long_lesson.py` takes the number and the pass rule before training; `nexus-distil answer-rows` names the number | CWE-345 |
| Learning the test | Rows that repeat benchmark items or held-out prompts are removed; `distil-auto` cannot run without this check | CWE-345 |
| A swapped model file | `distil-auto` compares the content id with the benchmarked one | CWE-345 |
| Forbidden teachers | Unknown licences and closed API models never teach | fail closed, CWE-636 |
| Hostile files | Size caps, exact fields, links refused, errors without file content | CWE-20, CWE-400, CWE-59, CWE-209 |
| Using up the machine | Off by default; mains power, daily minutes and a free-space floor (10 GiB unless you change it); parameter and storage limits apply only when you set them ([growth limits](growth-limits.md)); no GPU use. The daily minutes count every lesson from its start, model loading included, also one that was stopped, failed or killed ([details](../commands/distil-auto.md#limits)) | NIST SC-5, AC-3 |
| A window or web page that starts training or changes its limits | Changing needs the management token, and in NEXUS Desktop a system dialog. HTTP can change the level and ask for one step; models, folders and limits are in the file only | CWE-862, CWE-915, NIST AC-3, AC-6 |
| A server that trains when it should answer | A lesson waits between two training steps while requests run; one training at a time; after an error no new try on the same day | CWE-400, NIST SC-5 |
| Work of another job, or a damaged file, in the folder of a run that goes on after a restart | The folder names its job by SHA-256 and every part carries a hash; the folder is private to the user ([details](../commands/distil.md#going-on-after-a-restart)) | CWE-345, CWE-354, CWE-732 |
| Leaking training data | A LoRA job with `private` data is only valid for the own machine | CWE-200, NIST AC-4 |

Formal compliance with a named standard needs an assessment.

## How to use it

1. Benchmark your models with [`nexus-bench`](../commands/nexus-bench.md) on the same items.
2. `nexus-distil pairs scores/ --models models.json` shows who may teach whom, or what is missing.
3. By hand: `nexus-distil plan`, `nexus-runtime distil`, `nexus-distil result` ([example](../commands/nexus-distil.md#example)).
4. Alone: write the [configuration](../commands/distil-auto.md#configuration), start with `"level": "suggest"`, then
   `"local"` and `nexus-runtime distil-auto --config auto.json --every-minutes 60`. A running `nexus-runtime serve` does it
   without the command when the file is in its [settings folder](../commands/distil-auto.md#inside-the-server); the card
   **Lessons between your models** (NEXUS Desktop, Model Workshop › Passive training) shows and changes the level.
5. Use a kept adapter: `nexus-runtime run small.gguf --chat --prompt "..." --adapter small.nxu`.
6. Ask whether a lesson really helps: `nexus-distil answer-rows --gain-percent 5` names the number of held-out questions,
   [`dst_rows_gsm8k.py`](../commands/dst-rows-gsm8k.md) writes the rows, and
   [`dst_long_lesson.py`](../commands/dst-long-lesson.md) runs the lesson and judges it by a rule fixed beforehand.

7. See what public benchmarks say: [`nexus-distil effect`](../commands/nexus-distil.md#before-and-after).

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
| Decision | **Dropped**, reason `answers_got_worse`, by the rule of that run: any lower total. No adapter file was written; the result is signed all the same |
| Afterwards | The same scores start no second lesson; a second ledger accepted both records and refused a changed one |

What this shows and what it does not:

- The chain works alone from signed scores to a signed result, and it says no by itself.
- **No accuracy gain is shown yet.** A 20-minute lesson on a CPU lowers the loss and leaves the answers where they were.
  One answer of 20 is within chance, so this run proves neither harm nor help.
- Size does not choose the teacher. Qwen2.5-Coder-1.5B, three times the size of the 0.5B, had 24 of its first 57 answers
  right where the 0.5B had 30. That measurement was stopped early, is not signed and decided nothing.

Second run the same day, same models, rows and settings, with the answers compared row by row
([run](../../HistoryTest/runs/2026-12-22_112026Z_distil_13f62b8/RUN.md)):

| Step | Result |
|---|---|
| Lesson | The same 60 steps, 20.3 minutes |
| Loss on the 60 held-out rows | 0.8418 before, 0.7159 after, as in the first run |
| Size of the adapter | The largest change of a weight matrix is 2.1 %; the verifier allows 5 % |
| The same 20 questions without and with the adapter | 12 right before, 11 after: 1 answer lost, none gained, 19 unchanged |
| Verdict on the answers | `no_clear_difference` |
| Decision | **Kept**, signed, stored switched off. Not proven better |

- One changed answer of 20 no longer drops a lesson. It is not called an improvement either: this lesson changed almost
  nothing in what the student answers.
- **60 steps already use 43 % of the size a lesson may have.** At this learning rate the size cap ends a lesson long before
  time does, so a long lesson needs a lower learning rate. How much a student can learn under the cap is the open question.
- Whether a lesson makes the student answer better is still not shown. That takes a long lesson and enough questions to
  tell: 1,000 held-out questions show a gain of 5 points in four of five runs as long as no more than 31 % of the
  answers change. The number is fixed before the run; [`dst_long_lesson.py`](../commands/dst-long-lesson.md) is the
  runner (plan section 13).

Third run, a pilot for the long lesson ([run](../../HistoryTest/runs/2026-12-22_125605Z_distil_a4f105a/RUN.md)): the same two models and
rows, five times as many steps at a quarter of the learning rate, with
[`dst_long_lesson.py`](../commands/dst-long-lesson.md). Its pass rule, fixed beforehand, was only "kept".

| Step | Result |
|---|---|
| Lesson | 300 steps at learning rate 0.00005 on 300 rows: 34.5 minutes for the teacher's part, 24.9 minutes of training, 70.5 minutes in all on 4 CPU cores |
| Memory | Under 4 GB while the teacher wrote its lessons, then 9 to 13 GB from the start of the training to the end (peak 12.1 GiB) |
| Loss on the 60 held-out rows | 0.8418 before, 0.7226 after: 14 % lower |
| Size of the adapter | The largest change of a weight matrix is 1.3 %, a quarter of the 5 % the verifier allows |
| The same 20 questions without and with the adapter | 12 right before, 13 after: 3 answers gained, 2 lost, 15 unchanged |
| Verdict on the answers | `no_clear_difference` |
| Decision | **Kept**. Not proven better |

- A lower learning rate with more steps learns about as much (the loss falls 14 %; 15 % in the 60-step lessons) and uses
  less of the size cap: 26 % after 300 steps where the 60-step lesson used 43 %.
- This lesson changed 5 of 20 answers, the 60-step lesson 1 of 20. Three gained and two lost say nothing about a gain;
  20 questions cannot.
- **The long lesson is fixed from this**: 1,000 steps at learning rate 0.00005, judged on 1,000 held-out questions (plan
  section 13). Even if the adapter kept growing in proportion to the steps, 1,000 steps would end at 4.4 %, under the cap;
  growing as it did so far it ends between 2 and 3 %. It was started twice on the owner's PC (check DST-PC-1), was cut off
  both times by a restart, and is not run again, because this kind of text made the student worse (next table).

What public benchmarks say about this kept adapter, 2026-12-26, with [`dst_effect_real.sh`](../commands/dst-effect-real.md)
([run](../../HistoryTest/runs/2026-12-26_164220Z_distil-effect_64beeaf/RUN.md)):

| Benchmark | Right before | Right after | Gained, lost | Verdict |
|---|---|---|---|---|
| GSM8K, 100 questions (the taught skill) | 51 | 38 | 6, 19 | **`worse`** |
| BIG-Bench Hard, 100 questions | 26 | 26 | 9, 9 | `no_clear_difference` |

- **This lesson was kept, lowered the loss by 14 %, and made the student worse at what it was taught.** The 20 answers of the
  lesson's own check could not show it; 100 benchmark questions did. A lower loss is not a better student.
- What the answers show: they became 17 % shorter (247 tokens instead of 299 on average), steps are left out, and the numbers
  go wrong. One of the 19 lost answers only ended with another number, the other 18 are mistakes.
- The likely cause, not proven yet: this lesson used `--text reference`. The student then learns the short wording of the rows,
  with the teacher's word probabilities along that wording, and not how the teacher itself works a question out. No harm was
  seen with the two other texts (next table). Look at
  [`nexus-distil effect`](../commands/nexus-distil.md#before-and-after) before you switch an adapter on.

**Which text helps?** (row DST-16). The pilot was repeated with other lesson texts, with the same models, steps, learning
rate and held-out rows. Fixed beforehand: a text does harm when the job's own answer check says `worse`.

| Lesson text | Rows used | Held-out loss | Right before, after (of 100) | Gained, lost | Verdict |
|---|---|---|---|---|---|
| The rows' own short answers (`reference`, the pilot; judged by GSM8K, table above) | 300 | 14 % lower | 51, 38 | 6, 19 | **`worse`** |
| The student's own answers (`student`, [run](../../HistoryTest/runs/2026-12-26_215600Z_distil_2ba04ca/RUN.md)) | 140, most of them twice | 7 % lower | 48, 49 | 13, 12 | `no_clear_difference` |
| The teacher's own worked answers, only those with the right result ([run](../../HistoryTest/runs/2026-12-26_224200Z_distil_2ba04ca/RUN.md)) | 142, most of them twice | 8 % lower | 48, 48 | 13, 13 | `no_clear_difference` |

- **No harm is seen with either text, and no gain either.** The default, `--text teacher`, stays. That the short wording of the
  rows made the pilot's student worse is the likely reason, not a proof: that lesson also had more rows.
- The loss fell in all three lessons, while the answers went down, up by one and nowhere. The loss does not tell them apart; the
  answer check does.
- Limits: one pair of small models, one skill, 300 steps, 100 questions. With about 26 changed answers a difference shows only
  from about 10 points on, so a smaller harm or gain would not have been seen. The first line was judged on benchmark questions
  and the other two on held-out rows of the same kind: compare before and after within a line, not the lines with each other.
- Whether more steps on more rows help is what the long lesson on the PC asks (DST-PC-2, plan section 13).

## Dependencies

No new third-party package. `ring` 0.17 (signatures), `sha2`, `serde`, `serde_json` and `hex` were already in the lock file.

## Limitations

- A lesson runs on one machine. Machines share the [records](training-record-swarm.md) of their lessons, and other machines can
  train [LoRA jobs](lora-training-service.md) for you.
- **A machine that trains for you can read your training data.** The plan (section 6.2) says what each placement protects.
- **Kept is not proven better.** The answer check drops a lesson only on a clear loss. With 20 checked answers no lesson
  can be proven better (the rule needs 100), and showing a gain of 5 points takes about 500 to 1,100 held-out questions
  ([how many](../commands/nexus-distil.md#how-many-answers-to-check)). A small loss of accuracy that chance could explain
  passes; the signed counts let anyone ask for more.
- A lesson may change no weight matrix by more than 5 %. How much a student can learn under that cap is not measured yet.
  Lessons do not build on each other either: each starts from the plain student, and a kept adapter stays switched off
  (plan row DST-15).
- **A kept adapter can be worse.** The one lesson that public benchmarks have judged so far lost 13 points at the taught skill
  ([numbers](#measured)). `effect` is run by hand after a lesson; `distil-auto` does not start benchmarks by itself. Kept
  adapters stay switched off until a person decides.
- Records without `wins` and `losses` are judged by the older strict rule, a lower total fails.
- A 0.5B student with a 1.5B teacher needs 9 to 14 GB of memory from the start of the training on. The longest text of a
  lesson decides: the rows' own short answers peaked at 12.1 GiB, a model's worked answers at 13.8 GB. Use `--checkpoint`,
  then a run that the system ends for lack of memory goes on from its last saved step.
- An adapter for a model that is loaded straight from a GGUF file works with `run --adapter`, inside `distil` and, since
  2026-12-22 (CSH-60), with the adapter library of `serve` and with `generations`. `update verify` still reads only a
  `.nexus` model or a single `.safetensors` file as the base.
- Losses are only comparable between lessons with the same `text`: with `reference` the held-out loss is measured against the
  rows' own answers, otherwise against text of the same kind as the lesson (since 2026-12-26; before, a student that learned
  the teacher's longer answers could be dropped for moving away from the rows' short ones).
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
| `dropped`, `answers_got_worse` | The lesson lost clearly more held-out answers than it gained. Fewer steps, a lower `lr`, or another teacher |
| `kept`, answers `no_clear_difference` | Not proven better. Check more answers: `nexus-distil answer-rows` names the number for the gain you expect |
| `bad_answers` | The answer counts of a record do not add up, or only one of `wins` and `losses` is there |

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
| [2026-12-22_112026Z_distil_13f62b8](../../HistoryTest/runs/2026-12-22_112026Z_distil_13f62b8/RUN.md) | Gate `dst_distil_real.sh` again with the row-by-row answer check: all checks held, adapter kept, answers `no_clear_difference` |
| [2026-12-22_121103Z_distil_ddfbf45](../../HistoryTest/runs/2026-12-22_121103Z_distil_ddfbf45/RUN.md) | DST-14 on merged main: lock, format, lint, 54 + 6 crate tests (with the simulation of the rule), 5 training tests, 9 runtime unit tests, 6 tests of the runner scripts, roadmap checks |
| [2026-12-22_120023Z_distil_990db3c](../../HistoryTest/runs/2026-12-22_120023Z_distil_990db3c/RUN.md) | The same steps without stop-on-error; see its note |
| [2026-12-22_121416Z_distil_efb8e73](../../HistoryTest/runs/2026-12-22_121416Z_distil_efb8e73/RUN.md) | The same steps after merging main once more. The run before it, [2026-12-22_121326Z_distil_b4b6af2](../../HistoryTest/runs/2026-12-22_121326Z_distil_b4b6af2/RUN.md), **failed** at a format difference in a file of another change on main; see its note |
| [2026-12-22_122519Z_distil_458e75c](../../HistoryTest/runs/2026-12-22_122519Z_distil_458e75c/RUN.md) | The same steps on the newest main, with the format check of the whole tree. The link check of main still names three pages of the sites work; this change adds none |
| [2026-12-22_125605Z_distil_a4f105a](../../HistoryTest/runs/2026-12-22_125605Z_distil_a4f105a/RUN.md) | Pilot for the long lesson with `dst_long_lesson.py`: 300 steps at learning rate 0.00005, adapter kept, largest change 1.3 %, 13 of 20 answers right after and 12 before, `no_clear_difference` |
| [2026-12-22_141026Z_distil_19c040e](../../HistoryTest/runs/2026-12-22_141026Z_distil_19c040e/RUN.md) | Docs and records change after the pilot (no code): lock, format, 54 + 6 crate tests, 6 runner tests, roadmap checks |
| [2026-12-22_104318Z_distil_f327219](../../HistoryTest/runs/2026-12-22_104318Z_distil_f327219/RUN.md) | Format and lint after the lock fix |
| [2026-12-22_104458Z_distil_f327219](../../HistoryTest/runs/2026-12-22_104458Z_distil_f327219/RUN.md) | The 5 training tests 200 times side by side after the lock fix: no failure |
| [2026-12-22_102700Z_distil_b815739](../../HistoryTest/runs/2026-12-22_102700Z_distil_b815739/RUN.md) | 9 unit tests in the runtime on the merge of main |
| [2026-12-22_164448Z_runtime_2b99292](../../HistoryTest/runs/2026-12-22_164448Z_runtime_2b99292/RUN.md) | The minutes of a day: an unfinished lesson counts, the file survives a killed program, a damaged file stops the step |
| [2026-12-22_184833Z_runtime_9126202](../../HistoryTest/runs/2026-12-22_184833Z_runtime_9126202/RUN.md) | The minutes again: counted while a model loads, kept for eight days, a damaged file uses up one day only |
| [2026-12-26_172244Z_lora-service_e98924c](../../HistoryTest/runs/2026-12-26_172244Z_lora-service_e98924c/RUN.md) | 1,878 runtime tests with lessons inside the server (DST-7) and `distil-effect` (DST-8), on merged main |
| [2026-12-26_171343Z_distil_e98924c](../../HistoryTest/runs/2026-12-26_171343Z_distil_e98924c/RUN.md) | 103 crate tests with the effect records and the one rule for "clearly better" |
| [2026-12-26_171615Z_desktop_e98924c](../../HistoryTest/runs/2026-12-26_171615Z_desktop_e98924c/RUN.md) | The desktop card for lessons: core, page and parity tests |
| [2026-12-26_164220Z_distil-effect_64beeaf](../../HistoryTest/runs/2026-12-26_164220Z_distil-effect_64beeaf/RUN.md) | Two public benchmarks without and with the adapter of the pilot lesson: worse at maths, no clear difference elsewhere |
| [2026-12-26_181328Z_lora-service_64beeaf](../../HistoryTest/runs/2026-12-26_181328Z_lora-service_64beeaf/RUN.md) | 1,881 runtime tests, now with the order of lessons by a gateway's demand |
| [2026-12-26_180808Z_distil_64beeaf](../../HistoryTest/runs/2026-12-26_180808Z_distil_64beeaf/RUN.md) | 105 crate tests with the demand file |
