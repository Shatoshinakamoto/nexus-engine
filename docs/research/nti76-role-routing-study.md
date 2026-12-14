# NTI-76 study: can role routing reach 80% top-1 on a held-out set?

Date: 2026-12-12. Plan row: `NTI-76` in [`NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md)
(§5.8, follow-up of `NTI-12`). Script: [`scripts/research/nti76_llm_picker.py`](../../scripts/research/nti76_llm_picker.py).
Held-out set and its authoring notes:
[`crates/nexus-catdb/tests/fixtures/nti76/`](../../crates/nexus-catdb/tests/fixtures/nti76/AUTHORING.md).
Evidence: [HistoryTest run 2026-12-12_221749Z_nti76-routing_1dd1e7a](../../HistoryTest/runs/2026-12-12_221749Z_nti76-routing_1dd1e7a/RUN.md) (verdict fail: gate not met).

## Question

`NTI-12` built `nexus-catdb roles pick`, which suggests specialists from the 283-agent roster for a task. It chose
the expected division 64% of the time on a 50-task set written by the picker's author. The gate for **automatic**
role assignment is at least 80% top-1 division on a held-out set of 150 or more tasks written by someone else,
with no drop on the 50-task set. Does any picker reach it?

## Method

- **Held-out set.** 184 tasks over all 18 divisions, written by a separate subagent that never saw the picker
  code, its test data, the 50-task set, the study scripts or this plan. Its method, relabels and drops are in
  `AUTHORING.md`. The file was committed (sha256 `6bd36e82…`) before any picker was scored on it.
- **Pickers declared first.** `DECLARED.md` lists every variant and was committed before any variant was scored on the
  held-out set. Variants were developed on the 50-task set only, and each one was scored on the held-out set once,
  with no re-tuning afterwards.
  - Baseline: the shipped Rust picker (`roles pick`, search k=5).
  - L1: BM25 over name, description, vibe and persona, with a top-5 1/rank vote.
  - L2: L1 plus a division-description pass (the plan's "per-division priors from `divisions.json`" and
    "division-description pass").
  - L3: L1 plus a prior on the short fields.
  - M1: a small local LLM picks one of 18 division ids from a catalogue (label plus member agent names).
  - M2: L1 shortlists 3 divisions and the LLM picks among them.
- **Model.** Phi-4-mini-instruct Q4_K_M on the native `nexus-runtime serve` (CPU, cloud box), greedy, one answer per
  task. The catalogue is a shared prompt prefix resumed from the KV of the previous call (`nexus_resume`), so each
  call prefills only the task. 357 calls in 1,286 s on the held-out set.
- **Why not LiveCodeBench.** LiveCodeBench-style scoring is the project's main method for model quality on code.
  This row measures a routing classifier (task → division), so the score is exact-match top-1 against the labels.

## Results

| Picker | Held-out (184) top-1 | 50-task set top-1 |
|---|---|---|
| Baseline (shipped, search k=5) | 123 (66.8%) | 32 (64%) |
| L1 BM25 + vote | 125 (67.9%) | 36 (72%) |
| L2 L1 + division pass | 124 (67.4%) | 34 (68%) |
| L3 L1 + short-field prior | **127 (69.0%)** | 35 (70%) |
| M1 Phi-4-mini alone | 85 (46.2%) | 34 (68%) |
| M2 L1 top-3 → Phi-4-mini | 122 (66.3%) | 39 (78%) |
| Any of the five right (oracle) | 173 (94.0%) | |

By division (held-out, correct / n):

| Division | n | L1 | L3 | M1 | M2 |
|---|---|---|---|---|---|
| academic | 10 | 7 | 7 | 6 | 5 |
| design | 11 | 6 | 5 | 8 | 8 |
| engineering | 14 | 11 | 10 | 7 | 13 |
| finance | 10 | 5 | 5 | 8 | 9 |
| game-development | 10 | 9 | 9 | 4 | 9 |
| gis | 11 | 9 | 7 | 9 | 8 |
| healthcare | 7 | 6 | 7 | 6 | 4 |
| marketing | 11 | 11 | 10 | 11 | 11 |
| paid-media | 10 | 8 | 8 | 0 | 5 |
| product | 10 | 5 | 6 | 0 | 3 |
| project-management | 11 | 5 | 6 | 4 | 5 |
| research | 8 | 1 | 3 | 0 | 3 |
| sales | 10 | 4 | 7 | 2 | 6 |
| security | 11 | 9 | 9 | 7 | 10 |
| spatial-computing | 9 | 9 | 8 | 0 | 8 |
| specialized | 13 | 13 | 12 | 1 | 4 |
| support | 8 | 3 | 3 | 2 | 5 |
| testing | 10 | 4 | 5 | 10 | 6 |

## Analysis

- **Gate not met.** The best picker (L3) is 69.0%, 11 points short of 80%. Its gain over the shipped picker is 4
  tasks of 184, which is within the noise of a set this size. By the owner's rule (build only what measures
  better), the shipped picker is not replaced.
- **The small LLM is worse on held-out tasks.** M1 is 68% on the 50-task set but 46% on the held-out set. The 50
  tasks were written from the division names, the same words the catalogue shows the model. Held-out tasks use
  everyday wording. Phi-4-mini overuses `testing`, `marketing`, `engineering` and `design` (22, 20, 16 and 15 wrong
  picks), never picks `paid-media`, `product`, `research` or `spatial-computing` correctly, and gave no usable id 6
  times. The hybrid (M2) recovers most of that but does not beat lexical L1 on the held-out set. It scores best on
  the 50-task set (78%), but the same gap shows there: the 50-task set flatters any picker that sees division names.
- **Where the errors come from.** Weak divisions are the ones whose work overlaps others in the upstream roster:
  product vs project-management, support vs specialized, and research (one agent). The pickers disagree a lot: at
  least one is right on 94% of tasks. A bigger model or a learned combiner might close the gap, but that is a new
  study and needs a larger labelled set to avoid overfitting.

## Decision

- Role picks stay **suggestions** a person chooses from (as `NTI-12` shipped). No automatic role assignment is built.
- The held-out set stays in the repo as the fixed yardstick for any later picker. A new picker is built only if it
  reaches 80% top-1 there with no drop on the 50-task set.
- Not built: L1/L2/L3 in Rust (no real gain), the LLM picker (worse, and it adds a model to the path).
- Accuracy retest 2026-12-13 (ACC-6, owner's Speed/Accuracy/Usage rule): paired against the shipped picker on the
  same 184 tasks, L3 wins 25 and loses 21 (+2.17 points, 95% CI -4.9 .. +9.2, McNemar p 0.66). No accuracy gain is
  shown, so the decision stands ([retest](accuracy-retest-dropped-items.md)).

## Reproduce

```bash
nexus-catdb --db /tmp/roles.catdb roles import --from third_party/agency-agents --out /tmp/roster.json
target/release/nexus-runtime serve --models-dir DIR --port 11577     # DIR holds Phi-4-mini-instruct-Q4_K_M.gguf
python3 -I scripts/research/nti76_llm_picker.py --roster /tmp/roster.json \
  --divisions third_party/agency-agents/divisions.json \
  --tasks crates/nexus-catdb/tests/fixtures/nti76/heldout_tasks.jsonl \
  --pickers L1,L2,L3,M1,M2 --endpoint http://127.0.0.1:11577 --model Phi-4-mini-instruct-Q4_K_M --out heldout.json
```
