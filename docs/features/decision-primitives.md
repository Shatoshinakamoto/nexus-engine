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

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge or hostile question/option text | 64 KiB question, 2..255 options (score 2..11) of 1..1024 bytes, one line, distinct, no control characters except newline/tab; 64 tokens per option in sequence mode; engine prompt cap | CWE-20, CWE-400 |
| Terminal / log injection through option text | control characters refused; question text not echoed in output | CWE-117, CWE-150 |
| Items file abuse | 64 MiB, 100,000 lines, ids allow-listed, unknown fields refused | CWE-400, CWE-20 |
| Numeric failure turning into a confident answer | log-sum-exp with max subtraction; a non-finite logit fails the decision | CWE-682 |
| A model's opinion used as a safety control | guards that read classifier scores still fail closed when a score is missing (nexus-database `guards.rs`) | NIST SI-17 |

The prompt is not logged or stored by this module (CWE-532).

## 4. How to use it

See [commands/decide.md](../commands/decide.md) for every flag. Examples:

```sh
nexus-runtime decide model.gguf --question "What is the capital of France?" --option Berlin --option Paris --option Madrid
nexus-runtime decide model.gguf --question "Is water wet?" --kind yes-no
nexus-runtime decide model.gguf --items arc-easy.jsonl --compare-generate 8 > out.jsonl && nxdb decide-eval out.jsonl
```

Item files for the measurement: `python3 -I scripts/decision/prepare_sets.py --out DIR` (ARC-Easy and BoolQ samples,
stdlib only).

## 5. Dependencies

None added. Uses the runtime's engine, tokenizer and serde. `scripts/decision/prepare_sets.py` uses the Python
standard library only.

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

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `this tokenizer has no unique single-token label for an option; use sequence mode` | add `--mode sequence` |
| `label mode supports at most 26 options` | drop `--mode label` (sequence is chosen automatically) |
| `options must be distinct` | two options differ only by case or spaces |
| `option must be 1..=64 tokens` | shorten the option text |

## 8. Test evidence

* Unit tests in `decision.rs`: `validation_caps_and_modes`, `rendering_and_labels`,
  `softmax_math_is_stable_and_fails_closed`, `generated_answers_parse_back`; ignored real-model test
  `real_model_decisions` (`NEXUS_DECISION_GGUF`).
* Measurement run: see the HistoryTest run linked in the CHANGELOG entry of 2026-12-12 (NXDB-27).
