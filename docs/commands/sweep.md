# `nexus-runtime sweep`

Answer a question over a text file with a native model by sweeping its slices in cycles. Feature page:
[`features/sweep-modes.md`](../features/sweep-modes.md); settings file:
[`configuration/retrieval-settings.md`](../configuration/retrieval-settings.md).

```
nexus-runtime sweep --model FILE --question TEXT (--file TEXT_FILE | --slices-json FILE) [options]
```

**Privileges.** An ordinary user; it reads the model and input files and writes only `--state-out`. Do not run it as
root or Administrator.

## Options

Every option that is not given falls back to the runtime settings file, then the model's own defaults, then the
built-in default (shown in the table).

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `--model` | path, required | Native model (`.nexus`, or `.nxm` with compiled weights). | Weights verified against the payload digest on load (CWE-345). |
| `--question` | text, required | The question (1..4096 bytes). | Passed to the model as the question; bounded. |
| `--file` | path | UTF-8 text file to cut into slices (at most 8 MiB). | Regular files only (CWE-59). |
| `--slices-json` | path | Pre-cut slices `[{"id": "...", "text": "..."}]` (at most 4096, 32 KiB each). | Unknown keys and duplicate ids refused (CWE-20). |
| `--slice-chars` | integer, 1500 | Slice size for `--file` (200..16000); cuts at paragraph, line or sentence ends. | |
| `--mode` | `full`, `cycles`, `until-answered` (default), `incremental` | Sweep mode. | |
| `--order` | `ranked` (default), `sequential`, `stratified` | Slice visiting order; `ranked` is BM25 against the question. | |
| `--schedule` | `fixed` (default), `doubling` | Slices per cycle: fixed, or 1, 2, 4 … up to `--slices-per-cycle`. | |
| `--slices-per-cycle` | 1..64, default 4 | Window size. | Bounded (CWE-400). |
| `--cycles` | 1..256 | Cycle count; required for `--mode cycles`. | |
| `--max-cycles` | 1..256, default 32 | Upper bound for `until-answered` and `incremental`. | |
| `--max-new-tokens` | 16..1024, default 160 | Reply tokens per cycle. | |
| `--confirm` | flag | Re-ask with only the quoted slice before accepting an answer. | Doubles the cost of the answering cycle. |
| `--no-notes` | flag | Do not carry `NOTE:` lines between cycles. | |
| `--max-prompt-tokens` | 256..1048576 | Prompt-token cap per cycle (below the model context). | |
| `--state` | path | Continue from the `state` of an earlier report. | Bound to the question and slices by SHA-256; tampering refused (CWE-345). |
| `--state-out` | path | Write the next state here. | Must not exist (CWE-73). |
| `--settings` | path | Retrieval settings file (default: `NEXUS_RETRIEVAL_SETTINGS_FILE` or the per-user file). | Broken file is an error (fail closed). |
| `--no-settings` | flag | Ignore the settings file (benchmarks). | |

**Environment.** `NEXUS_RETRIEVAL_SETTINGS_FILE`; `NEXUS_PREFIX_CACHE=<entries>` reuses the rules + question prefix
between cycles on attention models (faster, same output); `NEXUS_VERIFY_WEIGHTS`.

**Output.** JSON on stdout: `report` (status, answer with evidence and slice id, unverified candidate, cycles with
outcome, tokens and time, coverage, state) and `resolved` (final options, the level that set each one, whether model
defaults were used). **Exit codes:** 0 when the sweep ran (whatever its status), non-zero with a message on stderr
for bad input, a refused state or a model error.

## Examples

```bash
# Basic: sweep till answered
nexus-runtime sweep --model phi4mini.nexus --question "Who built the bridge?" --file town-notes.txt

# Common: fixed budget of 2 cycles, 3 slices each, in document order
nexus-runtime sweep --model phi4mini.nexus --question "..." --file notes.txt --mode cycles --cycles 2 --order sequential --slices-per-cycle 3

# Advanced: incremental with confirmation and prefix reuse, resumed twice
export NEXUS_PREFIX_CACHE=4
nexus-runtime sweep --model m.nexus --question "..." --file notes.txt --mode incremental --confirm --state-out s1.json
nexus-runtime sweep --model m.nexus --question "..." --file notes.txt --mode incremental --confirm --state s1.json --state-out s2.json
```
