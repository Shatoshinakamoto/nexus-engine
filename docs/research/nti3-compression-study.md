# NTI-3 study: LLMLingua-2 prompt compression on NEXUS's local model

Date: 2026-12-12. Plan row: `NTI-3` (and `NTI-4`, which depends on it) in
[`NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) section 5.3.
Script: [`scripts/research/nti3_compression_study.py`](../../scripts/research/nti3_compression_study.py).
Evidence: the HistoryTest run named in the plan row (scores, ids and question hashes only; see "Licence" below).

## Question

NEXUS already removes most token waste by structure: the Airlock replaces tool dumps with a concept map and the
Packer budgets working memory. What is left is prose: retrieved passages, catdb routed context and long documents.
LLMLingua-2 is a small encoder that labels each token keep or drop. Does compressing that prose let a local model
answer as well with far fewer prompt tokens?

**Pass rule (set before the run):** at least 30% fewer prompt tokens with at most 1 point accuracy loss on every
set. Owner rule for study rows: build the native version (`NTI-4`) only if the measurement shows a real gain.

## Method

- **Model and runtime.** Qwen2.5-1.5B-Instruct Q4_K_M on the native `nexus-runtime serve` (CPU, 4 vCPU cloud box),
  through `/v1/chat/completions`. Greedy decoding (temperature 0), one sample per item, at most 32 answer tokens: the
  same single-sample discipline as the LiveCodeBench method.
- **Compressor.** `microsoft/llmlingua-2-xlm-roberta-large-meetingbank` (revision `ebaba9b0`), `llmlingua` 0.2.2,
  torch 2.15 CPU, in a throwaway virtualenv with telemetry and network off (`HF_HUB_OFFLINE=1`). Only the context is
  compressed. The question and the instructions are never compressed (the plan's rule for `NTI-4`).
- **Conditions.** `full` (context as it is), `ll2-large-2x` (rate 0.5), `ll2-large-4x` (rate 0.25).
- **Sets** (60 items each, seed 0, built by the script's `prepare` step from pinned parquet files):
  - `hotpot`: HotpotQA distractor validation. Ten paragraphs per question, 2 relevant and 8 distractors, like catdb
    routed context. Parquet SHA-256 `c20b638c...c7c6` (dataset revision `1908d6af`).
  - `squad-long`: SQuAD v1.1 validation. Questions asked against the whole article, cut at 1,200 words (about 1.6k
    tokens), not the single paragraph. Parquet SHA-256 `8c6646d3...69f7` (dataset revision `7b6d24c4`).
- **Scoring.** SQuAD exact match and F1 against all gold answers. The change against `full` is a paired mean with a
  95% paired bootstrap interval (10,000 resamples).
- **Refusals.** Some requests got HTTP 400 from the runtime's locked child-safety rule on benign Wikipedia text
  (21 of 360 requests). That rule is locked by owner decision D10 and was not changed for the study. An item refused
  in any condition is left out of every condition, so a refusal cannot help or hurt one side. The
  "errors as wrong" numbers next to them count each refusal as a wrong answer.

## Results

| Set | Condition | Items | EM | F1 | F1 change (95% interval) | Prompt tokens | Fewer tokens | Answer s | Compress s | End to end s |
|---|---|---:|---:|---:|---|---:|---:|---:|---:|---:|
| hotpot | full | 53 | 20.75 | 34.09 | — | 1,409 | — | 56.0 | 0 | 56.0 |
| hotpot | 2x | 53 | 22.64 | 36.03 | +1.95 (-9.21 to +13.38) | 556 | 60.5% | 21.1 | 21.2 | 42.2 |
| hotpot | 4x | 53 | 20.75 | 31.74 | -2.35 (-13.44 to +8.41) | 287 | 79.6% | 7.8 | 36.6 | 44.4 |
| squad-long | full | 55 | 49.09 | 68.19 | — | 1,628 | — | 63.2 | 0 | 63.2 |
| squad-long | 2x | 55 | 29.09 | 37.95 | **-30.24 (-44.53 to -15.12)** | 633 | 61.1% | 23.4 | 25.3 | 48.7 |
| squad-long | 4x | 55 | 18.18 | 25.29 | **-42.90 (-55.41 to -29.83)** | 314 | 80.7% | 11.6 | 36.5 | 48.1 |

With refusals counted as wrong (60 items per set): hotpot 2x +1.72 (-8.04 to +11.53), 4x -0.41; squad-long 2x
-27.44 (-40.91 to -13.81), 4x -37.51. Same picture.

Refusals by condition (child-safety false positives on benign text): `full` 12, `2x` 6, `4x` 3. Shorter prompts were
refused less often, which is a finding about the guard, not about compression.

## Verdict: gate not met; `NTI-4` is not built

- **Long documents lose badly.** On `squad-long` compression costs 30 F1 points at 2x and 43 at 4x, and the whole
  95% interval is far below the 1-point limit. The answer is usually one phrase in a long article; dropping 50-75% of
  the tokens drops that phrase too often.
- **Distractor-heavy retrieval is a tie.** On `hotpot` (8 of 10 paragraphs are distractors) the change is within
  noise at both rates. The interval is wide (about ±11 points at 53 items), so it neither proves a gain nor meets the
  "at most 1 point loss" bar.
- **Speed is not a win on CPU either.** Answers get 2.6-7x faster because the prompt is shorter, but the
  compressor itself (xlm-roberta-large, PyTorch on CPU) takes 21-37 s per item, so end to end is only 13-25% faster.
  A native encoder would be faster, but the quality loss on long documents is the blocker, not speed.

The gate needs every set to pass, so the failed long-document set decides it: no native compressor (`NTI-4`). The
catdb/dbrt sets from arena-nexus-engine and the CLI agent set in the plan were not run, because no result on them
could change that verdict.

## What would change the answer

- A compressor that keeps sentences that match the question (question-aware selection) instead of a
  question-blind token classifier. That is a retrieval problem the catdb router already works on, so it belongs in
  `NXDB`/catdb work, not in a new compressor.
- A larger answering model that tolerates broken prose better. Re-run with the 7B model on the PC if a later plan
  needs compression; the script and item sets are reproducible.

## Licence

HotpotQA and SQuAD are CC BY-SA 4.0. The evidence archive keeps item ids, SHA-256 hashes of the questions, per-item
scores, token counts and timings (the script's `export` step), never question, context, gold answer or model
answer text.

## Reproduce

```bash
# Study virtualenv (throwaway, never shipped): pyarrow, llmlingua==0.2.2, torch CPU, transformers.
S=scripts/research/nti3_compression_study.py
python3 -I $S prepare --hotpot HOTPOT.parquet --squad SQUAD.parquet --n 60 --seed 0 --out items.jsonl
HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 python3 -I $S compress --items items.jsonl --model-path LLMLINGUA2_DIR \
  --rate 0.5 --condition ll2-large-2x --out comp_l50.jsonl
HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 python3 -I $S compress --items items.jsonl --model-path LLMLINGUA2_DIR \
  --rate 0.25 --condition ll2-large-4x --out comp_l25.jsonl
target/release/nexus-runtime serve --models-dir MODELS --port 11510 &
python3 -I $S gen --items items.jsonl --compressed comp_l50.jsonl --compressed comp_l25.jsonl \
  --endpoint http://127.0.0.1:11510 --model qwen2.5-1.5b-instruct-q4_k_m --out answers.jsonl
python3 -I $S score --items items.jsonl --answers answers.jsonl > score.json
python3 -I $S export --items items.jsonl --answers answers.jsonl --out numbers.jsonl
```
