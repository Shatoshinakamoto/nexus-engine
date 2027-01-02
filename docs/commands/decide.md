# `nexus-runtime decide`

**Purpose:** decision primitives (NXDB-27): give one probability per option for a multiple-choice, score or yes/no
question from one prefill, without generating text. With `--escalate-below`, a second, larger model is asked once about
the items the first model is unsure of. Feature page: [decision-primitives.md](../features/decision-primitives.md).

**Synopsis:**

```text
nexus-runtime decide <MODEL> (--question TEXT [--option TEXT ...] [--kind choice|score|yes-no] [--mode label|sequence] [--no-chat]
                              | --items FILE.jsonl [--limit N])
                             [--compare-generate N] [--ram-budget-mb MB]
                             [--escalate-below T (--temps FILE | --raw-confidence) [--model-name NAME]
                              (--next-model MODEL [--next-model-name NAME]
                               | --next-models-dir DIR --next-benchmark ID --next-min VALUE [--next-min-items N]
                                 [--next-max-age-days DAYS] [--next-confident] [--next-hardware TEXT]
                                 [--next-key HEX --next-results DIR])]
```

**Privileges:** normal user. Reads the model and the items file (with escalation also the second model, the temperatures
file, and the names and signed results of the installed models); writes only to stdout and stderr. No network.

## Arguments and flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `<MODEL>` | path or reference | required | GGUF, `.nexus`/`.nxm`, safetensors folder, `ollama:`/`lmstudio:` | The model |
| `--question TEXT` | string | none | 1 byte..64 KiB, no control characters except newline/tab | One question (instead of `--items`) |
| `--option TEXT` | string, repeatable | none | 2..255 options (score: 2..11), one line, 1..1024 bytes, distinct | The options, in order |
| `--kind K` | word | `choice` | `choice`, `score`, `yes-no` | `yes-no` takes no options (they are fixed to yes/no); `score` treats options as an ordered scale and also reports the expected level |
| `--mode M` | word | label up to 26 options, else sequence | `label`, `sequence` | `label`: options get letters A..Z and the next-token probability of each letter is read; `sequence`: each option's text is scored as the answer (one extra forward step per option token, at most 64 tokens per option) |
| `--no-chat` | switch | off | | Plain prompt ending in `Answer:` instead of the model's chat template |
| `--items FILE` | path | none | <= 64 MiB, <= 100,000 lines | JSONL: one `{"id", "kind", "question", "options", "answer"?, "mode"?, "chat"?}` per line; `id` 1..128 of `[A-Za-z0-9._:-]`; `answer` is the correct option index, kept for scoring only |
| `--limit N` | integer | all | >= 0 | Stop after N items |
| `--compare-generate N` | integer | off | 1..64 | Also generate the answer greedily (at most N tokens, stops at a newline) before each decision, parse it back to an option and time it |
| `--ram-budget-mb MB` | integer | none | | Memory the layer plan counts with (same as `run`); a planning value, no limit |

The whole list is checked before the first answer. A bad item stops the command at once and is named by its id.

Before the timed items, one untimed decision (and generation) runs on the first item so weight paging is not
counted.

### Asking a second model when the first is unsure

Row NBS-48 of the [benchmark scoring plan](../roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md), row NXDB-74 of the
nexus-database plan. A small model answers everything. Only the items it is unsure about go to a larger model, once.

| Flag | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--escalate-below T` | number | off | between 0 and 1, both excluded | Turns escalation on. An item is unsure when the confidence of its answer is below `T` | A confidence that is not a number counts as 0, so a fault never reads as "sure" (CWE-636) |
| `--temps FILE` | path | none | an `nxdb-temperatures-v1` file, at most 1 MiB | Reads the confidence of both models through the temperatures fitted with `nxdb escalate fit` (nexus-database). Recommended | A model without a stored temperature for a kind that is asked is refused, not read raw |
| `--raw-confidence` | switch | off | not together with `--temps` | Uses the models' own probabilities | Small models are often too sure of themselves: fewer items escalate than should. For tests, or for models known to be calibrated |
| `--model-name NAME` | text | the file name without its extension | 1..128 of `[A-Za-z0-9._:/-]` | Name of the first model in the temperatures file and in the output | Other characters are refused and not echoed (CWE-117) |
| `--next-model MODEL` | path or reference | none | as `<MODEL>` | The second model, named by you | Must not be the first model |
| `--next-model-name NAME` | text | as `--model-name` | as `--model-name` | Name of the second model | as `--model-name` |
| `--next-models-dir DIR` | path | none | a folder; not together with `--next-model` | Instead of naming the second model: takes the smallest model directly in this folder (a single weight file, or a model folder in the NXDB format) that is **larger than the first** and good enough by its own signed score | Links are not followed (CWE-59). Every model is known by the hash of its bytes, not by its file name (CWE-345) |
| `--next-benchmark ID` | text | required with `--next-models-dir` | an id from `nexus-bench registry` | The benchmark that says how good a model is, for example `gsm8k` | An unknown id stops the command |
| `--next-min VALUE` | number | required with `--next-models-dir` | -1e9..1e9 | Worst accepted value in the benchmark's own unit (`0.75` = 75 %; for an error rate a higher value is worse) | Never lowered: when no model reaches it, nobody is asked |
| `--next-min-items N` | integer | 100 | 1..10,000,000 | Results on fewer questions do not count | A lucky short run is not a proof |
| `--next-max-age-days DAYS` | integer | 30 | 1..3650 | Older results do not count | |
| `--next-confident` | switch | off | | The lower end of the 95 % interval must reach `--next-min`, not only the measured value | Stricter; use it when the choice matters |
| `--next-hardware TEXT` | text | any | 1..200 characters | Only results measured on this hardware text count | The text is what the signer wrote |
| `--next-key HEX` | text | `NEXUS_BENCH_PICK_KEY` | 64 hex characters | Public key that signed this computer's results | Results signed by any other key never count (CWE-345). Not a secret; never give the private key |
| `--next-results DIR` | absolute path | `NEXUS_BENCH_PICK_RESULTS` | a folder with signed `nexus-bench` results | Where those results are | A relative path is refused (CWE-73); a file that does not verify is skipped |

`--escalate-below` needs one way to read confidence (`--temps` or `--raw-confidence`) and one way to find the second
model (`--next-model` or `--next-models-dir`). Every option of this table is refused without it. `--compare-generate`
measures one model and is refused together with it.

What happens, in this order:

1. Everything that can be checked is checked before a model is loaded: every item, the names, the temperatures, the
   folders, the benchmark and the limits.
2. The first model answers every item. Then it is released, so both models are never in memory together.
3. When every answer is sure enough, the command ends here. No second model is looked for or opened.
4. The second model is found. By score, the larger files are looked at from small to large: one without a stored
   temperature is skipped (`not_calibrated`), then one that the operator's licence rule refuses (`licence`, see
   [`NEXUS_LICENCE_ACCEPTED`](../configuration/environment-variables.md)), then each is hashed and its newest own
   result is checked. The search stops at the first one that is good enough.
5. The second model answers the unsure items once. An answer that is sure enough now is `accept`. One that is still
   below `T` is kept and marked `uncertain`. Nothing is asked a third time.

Short notes about this go to stderr (`decide: ...`): how many items were sure, which model was chosen and its score,
which larger models were not taken and why, and, when the items carry answers, how many are right before and after.

Choosing the numbers:

- Set `--next-min` above the first model's own score on the same benchmark. A larger file is not always a better model,
  and the first model's score is not looked at for you.
- Fit the temperatures and choose `T` on items that you do not use for the final measurement. `nxdb escalate eval`
  (nexus-database) shows how many wrong answers each threshold would catch.
- Fit temperatures only on the output of a plain `decide` run. An escalated output holds the answers of two models, so
  `nxdb escalate fit` must not be run on it.
- The gain depends on both models. When the second model is not clearly better, escalation only costs time.

**Output:** one JSON line per decision on stdout:
`{"id", "answer", "result": {kind, mode, options, probs, logprobs, chosen, confidence, label_mass, expected_level,
prompt_tokens, option_tokens, prefill_ms, total_ms}, "generate": {choice, generated_tokens, total_ms} | null}`.
The question text is not echoed. Score the output with `nxdb decide-eval` (nexus-database repository).

With `--escalate-below` the lines come after the last answer, in input order. `result` is the final answer (from the
second model when it was asked), `generate` is always `null`, and each line has one more object, `escalation`:

| Field | Meaning |
|---|---|
| `step` | `accept`: sure enough. `uncertain`: not confirmed; do not act on it without another check |
| `attempts` | 1 or 2: how many models answered this item |
| `model`, `confidence`, `temperature` | the model that gave `result`, its confidence, and the temperature it was read through (`null` with `--raw-confidence`) |
| `reason` | only when `uncertain`: `below_threshold` (the second model is unsure too), `no_next_model` (no installed model may be the second one), `next_model_failed` (it could not be opened or could not answer) |
| `first` | only when two models answered: `model`, `chosen`, `confidence`, `temperature` and `total_ms` of the first answer |
| `proof` | only when a score chose the second model: `model_cid` (what `nexus-share cid` prints for the file) and `result_cid` (the signed result that met the minimum) |

**Environment variables:** the runtime's usual ones (kernel and cache switches). For `--next-models-dir` also
`NEXUS_BENCH_PICK_KEY` and `NEXUS_BENCH_PICK_RESULTS` (used when `--next-key` / `--next-results` are not given),
`NEXUS_REQUIRE_PQ` (only results with the post-quantum half of the signature count) and the licence rule
`NEXUS_LICENCE_ACCEPTED` / `NEXUS_LICENCE_ALLOW_UNKNOWN` (it decides which models a score may choose; it does not stop a
model that you name for `decide` yourself, while `nexus-runtime run` does follow it); all in
[environment-variables.md](../configuration/environment-variables.md).

**Exit codes:** 0 ok; 1 on any error (invalid item, model error, a setting that can't be used), with a one-line message
on stderr; 2 when options are missing or contradict each other. When the second model fails, every line is still
printed (the unsure ones marked `next_model_failed`) and the exit code is 1. "No model is good enough" is an answer, not
an error: exit code 0, with the unsure items marked `no_next_model`.

**Security implications:** question and option text are untrusted and only become prompt tokens. The items file
and every field are size-capped before use. `label_mass` below about 0.5 means the model wanted to answer something
other than a label; treat such a decision as uncertain. A decision is a model's opinion, not a safety control on its
own: guards that use it still fail closed (nexus-database `guards.rs`).
With escalation: `accept` says that a model was sure, not that it is right. The output is not signed; `proof` names the
signed result, so a reader can check it. The chosen file is looked at again after it was loaded, and a file that changed
in between is not used (CWE-367); someone who can write to the models folder and set file times is not stopped by that.

## Examples

```sh
# basic
nexus-runtime decide model.gguf --question "What is the capital of France?" --option Berlin --option Paris --option Madrid
# yes / no
nexus-runtime decide model.gguf --question "Is this message about billing? 'my card was charged twice'" --kind yes-no
# many options: sequence mode scores each option's text
nexus-runtime decide model.gguf --question "Which folder holds this file?" --option src/net --option src/db --option docs --mode sequence
# measurement: items file, compare against generating the answer, then score
nexus-runtime decide model.gguf --items arc-easy.jsonl --compare-generate 8 > out.jsonl
nxdb decide-eval out.jsonl
# a second opinion from a model you name, on the model's own probabilities
nexus-runtime decide small.gguf --items items.jsonl --escalate-below 0.8 --raw-confidence --next-model large.gguf
# calibrated: fit one temperature per model and kind on other items first (nexus-database)
nexus-runtime decide small.gguf --items fit.jsonl > small-fit.jsonl
nxdb escalate fit small-fit.jsonl --model small --temps temps.json
nexus-runtime decide large.gguf --items fit.jsonl > large-fit.jsonl
nxdb escalate fit large-fit.jsonl --model large --temps temps.json
nexus-runtime decide small.gguf --items items.jsonl --escalate-below 0.8 --temps temps.json --next-model large.gguf
# the smallest larger model here with at least 60 % on gsm8k, by this computer's own signed results
nexus-runtime decide models/small.gguf --items items.jsonl --escalate-below 0.8 --temps temps.json \
  --next-models-dir models --next-benchmark gsm8k --next-min 0.6 --next-key "$MY_PUBLIC_KEY" --next-results "$PWD/results"
```

Whether a second model is worth asking on your questions, and at which threshold:
[compare-escalation.md](compare-escalation.md). Checks: `scripts/real/nbs_decide_escalate_check.sh`, see
[nbs-decide-escalate-check.md](nbs-decide-escalate-check.md).
