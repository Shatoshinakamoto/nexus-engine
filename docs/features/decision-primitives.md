# Decision primitives (`nexus-runtime decide`, NXDB-27)

## 1. Overview

Many questions a NEXUS node asks a model are decisions, not writing: which partition to read, which of these tools to
call, does this text belong to a guard category, how severe is this on a scale. A decision model such as TypeSafe's
Jev answers those with one probability per option instead of text. `nexus-runtime decide` gives any local causal
model the same three primitives:

* **choice**: one of 2..255 options;
* **score**: one level of an ordered scale of 2..11 levels, plus the expected level;
* **yes_no**: a yes/no probability.

It needs no decode loop and no answer parsing, it never "fails to answer", and it returns probabilities that can be
measured and calibrated. Row NXDB-27 of the nexus-database plan; the calibration report is `nxdb decide-eval` in that
repository.

## 2. How it works

```mermaid
flowchart LR
  Q[question + options] --> R[render: chat template, lettered options]
  R --> P[one prefill]
  P -->|label mode| L[next-token log-probs of A, B, ... or yes / no]
  P -->|sequence mode| S[copy prefill state per option, score option tokens]
  L --> N[renormalise over options]
  S --> N
  N --> O[probs, chosen, confidence, label_mass]
```

* **Label mode** (default up to 26 options; always for yes/no): the options are listed as `A. ...`, `B. ...` and the
  model is asked for the letter. After one prefill, the probability of each option is the summed probability of its
  single-token spellings (`A` and ` A`; `yes`, ` yes`, `Yes`, ` Yes`). `label_mass` is the total probability that fell
  on any label; the option probabilities are renormalised over the options.
* **Sequence mode** (default above 26 options): each option's text is scored as the answer. The prefill runs once;
  each option continues from a copy of the prefill state (KV pages are shared by reference until written), so an
  option costs only its own tokens.
* `logprobs` (raw, before renormalising) are returned so the caller can apply a fitted temperature.

Code: `crates/nexus-runtime/src/decision.rs` (library) and the `decide` arm in `src/main.rs`.

### Asking a second model when the first is unsure (NBS-48, NXDB-74)

A small model is fast and often right, and its probabilities say when it is not sure. With `--escalate-below T` the small
model answers everything, and only the unsure items are asked once more of a larger model. You name the larger model, or
its own benchmark score chooses it: the smallest installed model that is larger than the first and reaches a minimum on a
named benchmark, as measured and signed on this computer.

```mermaid
flowchart TD
  C[check items, names, temperatures, folders, limits] --> A[first model answers every item]
  A --> S{confidence of the item >= T?}
  S -->|yes| OK[accept]
  S -->|no| R[release the first model]
  R --> N{second model}
  N -->|named| B[second model answers the unsure items once]
  N -->|smallest larger file with a good enough signed score| B
  N -->|nobody is good enough| U[uncertain: no_next_model]
  B --> S2{confidence >= T?}
  S2 -->|yes| OK
  S2 -->|no| U2[uncertain: below_threshold]
```

- "Unsure" is the rule of crate `nxdb` (nexus-database): `escalate::Policy`, `confidence` and the stored `Temperatures`.
  A temperature is fitted per model and kind of decision with `nxdb escalate fit`, so one threshold means the same for
  both models.
- "Good enough" is the rule of `GET /v1/nexus/bench/pick` ([network benchmark scoring](network-benchmark-scoring.md)):
  the newest own result, enough questions, not too old, on the exact file (known by its hash).
- Both rules are called, not copied. Code: `crates/nexus-runtime/src/decide_escalate.rs`.

This works on one computer without any gateway: the models, the signed results and the key are all local.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge or hostile question/option text | 64 KiB question, 2..255 options (score 2..11) of 1..1024 bytes, one line, distinct, no control characters except newline/tab; 64 tokens per option in sequence mode; engine prompt cap | CWE-20, CWE-400 |
| Terminal / log injection through option text | control characters refused; question text not echoed in output | CWE-117, CWE-150 |
| Items file abuse | 64 MiB, 100,000 lines, ids allow-listed, unknown fields refused | CWE-400, CWE-20 |
| Numeric failure turning into a confident answer | log-sum-exp with max subtraction; a non-finite logit fails the decision | CWE-682 |
| A model's opinion used as a safety control | guards that read classifier scores still fail closed when a score is missing (nexus-database `guards.rs`) | NIST SI-17 |
| Escalation: an unsure or failed answer that looks confirmed | only the rule's `accept` counts as sure; everything else is `uncertain` with a reason; a confidence that is not a number counts as 0; a failed second model ends with exit code 1 | CWE-636, NIST SI-17 |
| Escalation: a model that only claims a good score | only verified results signed by this computer's key count; the model is known by the hash of its bytes; each line names the hash of the model and of the result | CWE-345, NIST SI-7 |
| Escalation: the model file is swapped after it was checked | size and change time are compared again after loading; a changed file is not used | CWE-367 |
| Escalation: endless or needless work | two passes by construction, at most two answers per item; wrong settings stop before a model is loaded; the first model is released before the second is opened | CWE-835, CWE-400 |
| Escalation: a model the operator does not allow | the opt-in licence rule applies to a model that nobody named | CWE-863, NIST AC-3 |

The prompt is not logged or stored by this module (CWE-532).

## 4. How to use it

See [commands/decide.md](../commands/decide.md) for every flag. Examples:

```sh
nexus-runtime decide model.gguf --question "What is the capital of France?" --option Berlin --option Paris --option Madrid
nexus-runtime decide model.gguf --question "Is water wet?" --kind yes-no
nexus-runtime decide model.gguf --items arc-easy.jsonl --compare-generate 8 > out.jsonl && nxdb decide-eval out.jsonl
nexus-runtime decide small.gguf --items items.jsonl --escalate-below 0.8 --temps temps.json --next-model large.gguf
```

Item files for the measurement: `python3 -I scripts/decision/prepare_sets.py --out DIR` (ARC-Easy and BoolQ samples,
stdlib only).

## 5. Dependencies

None added. Uses the runtime's engine, tokenizer and serde; escalation also uses the workspace crates `nexus-nxdb` (the
rule), `nexus-bench` and `nexus-pq-sign` (signed scores). `scripts/decision/prepare_sets.py` and
`compare_escalation.py` use the Python standard library only.

## 6. Limitations and known risks

* Label mode needs every label to be one token in the model's vocabulary; if not, the call fails and asks for
  sequence mode.
* Thinking models (TwIL-8B, Qwen3 with thinking on) put `<think>` first, so label mode reads the wrong position.
  Use them with thinking off (follow-up TWL-4c adds a per-request switch).
* Sequence mode favours short options (a joint probability over more tokens is smaller); keep options of similar
  length or use label mode.
* Speed gain over generation is small for models that answer in a few tokens (1.3x measured, below); it grows with
  the length of the answer a model would otherwise write.
* Probabilities are only as good as the model; measure with `nxdb decide-eval` before trusting a threshold.
* Escalation helps only when the second model is clearly better on this kind of question. Its benchmark score is a hint,
  not a proof: a model can be good at `gsm8k` and weak at your questions. Measure on your own items with
  [`compare_escalation.py`](../commands/compare-escalation.md); section 8 has an example with two real models.
* Escalation can also replace a right answer by a wrong one. The first answer stays in the line (`first`).
* Choosing by score works on the command line, for models that lie directly in one folder: single weight files and model
  folders in the NXDB format. The runtime's HTTP routes do not escalate yet.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `this tokenizer has no unique single-token label for an option; use sequence mode` | add `--mode sequence` |
| `label mode supports at most 26 options` | drop `--mode label` (sequence is chosen automatically) |
| `options must be distinct` | two options differ only by case or spaces |
| `option must be 1..=64 tokens` | shorten the option text |
| `no stored temperature for model "X"` | fit it (`nxdb escalate fit ... --model X`), or give the name it is stored under with `--model-name` / `--next-model-name` |
| `no larger model here is good enough` | see the `not taken:` note: `below_minimum`, `no_result` (measure it first), `result_too_old`, `not_calibrated` (fit a temperature), `licence` |
| `the second model X could not be opened` | the file is damaged, was removed or changed; the answers of the first model are printed |

## 8. Test evidence

* Unit tests in `decision.rs`: `validation_caps_and_modes`, `rendering_and_labels`,
  `softmax_math_is_stable_and_fails_closed`, `generated_answers_parse_back`; ignored real-model test
  `real_model_decisions` (`NEXUS_DECISION_GGUF`).
* Measurement run: see the HistoryTest run linked in the CHANGELOG entry of 2026-12-12 (NXDB-27).
* Escalation: 9 unit tests in `decide_escalate.rs`, 2 command-line tests in `main.rs`, and the gate
  [`nbs_decide_escalate_check.sh`](../commands/nbs-decide-escalate-check.md) with the real binaries:
  [`2026-12-22_162340Z_bench_1a699c7`](../../HistoryTest/runs/2026-12-22_162340Z_bench_1a699c7/RUN.md).

### Escalation measured with two real models (2026-12-22)

Qwen2.5-0.5B-Instruct (491 MB) asks Qwen2.5-1.5B-Instruct (1.1 GB), both Q4_K_M GGUF, on the CPU of a cloud computer.
300 test questions, 200 from ARC-Easy (multiple choice) and 100 from BoolQ (yes/no); the temperatures were fitted on
150 other questions. Alone, the small model gets 198 right (66.0 %) and the large one 250 (83.3 %). Run:
[`2026-12-22_163135Z_bench_1a699c7`](../../HistoryTest/runs/2026-12-22_163135Z_bench_1a699c7/RUN.md), with the right or wrong answer and the confidence of every question.

| Threshold | Asked twice | Right with both | Same number of questions picked at random |
|---|---|---|---|
| 0.5 | 43 (14.3 %) | 216 (72.0 %) | 205.5 |
| 0.6 | 104 (34.7 %) | 227 (75.7 %) | 216.0 |
| 0.7 | 150 (50.0 %) | 236 (78.7 %) | 224.0 |
| 0.8 | 196 (65.3 %) | 246 (82.0 %) | 232.0 |
| 0.9 | 238 (79.3 %) | 247 (82.3 %) | 239.3 |

What this says, and what it does not say:

* At every threshold the small model's confidence picks better than chance which questions to ask again (chance of a
  result this good at random: 2 % at 0.9, under 1 % at the others).
* It is a trade, not a free gain. At 0.8 the pair is about as good as the large model alone (246 against 250; the
  difference could be chance, p 0.29) while the large model answers two thirds of the questions. It is not better than
  the large model alone.
* The gain is in the multiple-choice questions (0.8: 170 of 200, random 156.8). On the yes/no questions the two models
  are close (69 and 75 of 100), and no gain is proven (76, random 73.5).
* Time saved on this computer is small, because the small model answers everything first. In the timed gate run
  (36 questions, computer otherwise idle) the large model alone took 174 s and the pair 152 s, model loading included,
  both with 31 right; the small model alone took 45 s with 25 right. A larger gap between the two models, or a higher
  share of easy questions, saves more.
* 0.8 was the example in this page before these answers existed; it was not chosen because of them. These are two models
  of one family on two question sets: measure your own with
  [`compare_escalation.py`](../commands/compare-escalation.md).
