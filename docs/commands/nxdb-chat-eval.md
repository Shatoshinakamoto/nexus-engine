# `tests/real/runtime/nxdb_chat_eval.py` (NXDB-39 chat eval)

**Purpose:** measures the [NXDB chat context](../features/nxdb-chat-context.md) end to end. It starts one
`nexus-runtime serve` with one GGUF model in a fresh private models folder, registers a catdb file and an NXDB store
built from the same corpus, and asks the nexus-database fact-eval items ("What is X? Choose the best description."
with four lettered options) through `POST /v1/chat/completions` three times each: with no context, with
`nexus_catdb` and with `nexus_nxdb`. It scores the option chosen, whether the answer cites a passage `[n]`, and for
NXDB whether the item's gold document was in the context and whether a cited `[n]` is that document.

**Synopsis:**

```text
python3 -I tests/real/runtime/nxdb_chat_eval.py --runtime BIN --nxdb BIN --model FILE.gguf --store DIR \
  --catdb FILE --items items-nocontext.jsonl --gold gold.jsonl [--limit N] [--max-tokens N] [--budget N] [--raw F] [--free-form] [--conds LIST]
```

**Privileges:** normal user. It binds 127.0.0.1 only, hard-links (or copies) the model and catdb file into a new
0700 temp folder, and removes that folder at the end. No network beyond loopback.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--runtime BIN` | path | required | a `nexus-runtime` binary | The runtime under test |
| `--nxdb BIN` | path | required | an `nxdb` binary with `compose --chat` (NXDB-39 or later) | Passed to the runtime as an absolute `NEXUS_NXDB_BIN` |
| `--model FILE` | path | required | GGUF file | The chat model (served as model `m`) |
| `--store DIR` | path | required | NXDB store folder | Registered as store `bench` in `nxdb.json` |
| `--catdb FILE` | path | required | catdb file of the same corpus | Registered as `bench.catdb` (catdb on) |
| `--items F` | path | required | `items-nocontext.jsonl` from nexus-database `scripts/bench/prepare_fact_eval.py` | The questions and options |
| `--gold F` | path | required | `gold.jsonl` from the same script | Each item's gold document id |
| `--limit N` | int | 200 | 1..10,000 | Items asked (the first N) |
| `--max-tokens N` | int | 24 | 1..512 | Answer length per request (temperature 0) |
| `--budget N` | int | 1024 | 64..8,192 | NXDB context budget (`budget_tokens`) |
| `--raw F` | path | off | new or existing file | Raw answers, one JSON line per request. **Scratch only, never commit**: answers quote DBpedia text |
| `--conds LIST` | text | `none,catdb,nxdb` | comma list of `none`, `catdb`, `nxdb`, each at most once | Conditions asked (for example only `nxdb` to re-ask items after an NXDB-side change; items whose context is unchanged give the same answer at temperature 0) |
| `--free-form` | switch | off | - | Send only the question ("What is X?"), no options and no answer format; an answer counts as right when every word of the gold option appears in it. Measures whether the model cites the `[n]` sources when nothing else is asked of it. The report has `"free_form": true` |

**Output:** one JSON report on stdout: per condition `items`, `accuracy`, `answered`, `http_errors`, `cites_any`,
`seconds_p50`, `prompt_tokens_mean`, and for NXDB `with_context`, `gold_in_context`, `cites_valid`, `cites_gold`,
`compose_ms_p50`, `turns_with_passages_left_out` (turns where the runtime's content gate left passages out); then
per-item booleans and numbers (no prompts, contexts or answers). A refused request carries `error`: the runtime's
error text cut to 80 characters of `[A-Za-z0-9 _:.,/-]` (other characters become `?`), for example
`Security violation: content-blocked:ms-child-safety-block:child-safety-prompt`.

**Environment variables:** reads none itself; it sets `NEXUS_NXDB_BIN` for the runtime it starts.

**Exit codes:** 0 when the run finished (the scores are in the report); non-zero on bad arguments or a crash.

**Security implications:**

* The runtime listens on loopback only and is stopped at the end (terminate, then kill after 30 s).
* Every HTTP call has a timeout (900 s per chat, 2 s per health probe); no shell is used (argv lists).
* The helper path is absolute (CWE-426); the temp folder is private and removed.
* `--raw` writes model answers that quote the corpus: keep it out of the repository.

## Examples

```sh
# basic: 100 items with the 1.5B coder model
python3 -I tests/real/runtime/nxdb_chat_eval.py --runtime target/release/nexus-runtime \
  --nxdb ~/nexus-database/target/release/nxdb --model ~/models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf \
  --store ~/stores/dbpedia --catdb ~/stores/full.catdb \
  --items ~/fact-eval/items-nocontext.jsonl --gold ~/fact-eval/gold.jsonl --limit 100 --max-tokens 48 > eval.json
# common: smoke test of the whole chain (5 items)
python3 -I tests/real/runtime/nxdb_chat_eval.py ... --limit 5
# free form: do answers cite the NXDB passages when the model is not told to answer with a letter?
python3 -I tests/real/runtime/nxdb_chat_eval.py ... --limit 20 --max-tokens 96 --free-form > eval-free.json

# advanced: smaller NXDB budget, raw answers kept in scratch for reading
python3 -I tests/real/runtime/nxdb_chat_eval.py ... --budget 512 --raw /tmp/nxdb-eval-raw.jsonl
```

Results: [features/nxdb-chat-context.md](../features/nxdb-chat-context.md) section 8.
