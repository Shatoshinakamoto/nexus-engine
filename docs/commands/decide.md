# `nexus-runtime decide`

**Purpose:** decision primitives (NXDB-27): give one probability per option for a multiple-choice, score or yes/no
question from one prefill, without generating text. Feature page: [decision-primitives.md](../features/decision-primitives.md).

**Synopsis:**

```text
nexus-runtime decide <MODEL> (--question TEXT [--option TEXT ...] [--kind choice|score|yes-no] [--mode label|sequence] [--no-chat]
                              | --items FILE.jsonl [--limit N])
                             [--compare-generate N] [--ram-budget-mb MB]
```

**Privileges:** normal user. Reads the model and the items file; writes only to stdout. No network.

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
| `--ram-budget-mb MB` | integer | none | | RAM budget for layer tiering (same as `run`) |

Before the timed items, one untimed decision (and generation) runs on the first item so weight paging is not
counted.

**Output:** one JSON line per decision on stdout:
`{"id", "answer", "result": {kind, mode, options, probs, logprobs, chosen, confidence, label_mass, expected_level,
prompt_tokens, option_tokens, prefill_ms, total_ms}, "generate": {choice, generated_tokens, total_ms} | null}`.
The question text is not echoed. Score the output with `nxdb decide-eval` (nexus-database repository).

**Environment variables:** the runtime's usual ones (kernel and cache switches); none specific to `decide`.
**Exit codes:** 0 ok; 1 on any error (invalid item, model error), with a one-line message on stderr.

**Security implications:** question and option text are untrusted and only become prompt tokens. The items file
and every field are size-capped before use. `label_mass` below about 0.5 means the model wanted to answer something
other than a label; treat such a decision as uncertain. A decision is a model's opinion, not a safety control on its
own: guards that use it still fail closed (nexus-database `guards.rs`).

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
```
