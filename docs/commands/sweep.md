# `nexus-runtime sweep`

Answer a question over a text file with a native model by sweeping its slices in cycles. Feature page:
[`features/sweep-modes.md`](../features/sweep-modes.md); settings file:
[`configuration/retrieval-settings.md`](../configuration/retrieval-settings.md).

```
nexus-runtime sweep --model FILE --question TEXT (--file TEXT_FILE | --folder DIR | --slices-json FILE) [--extras FILE] [options]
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
| `--folder` | path | SWP-16 (2026-12-07): codebase folder; one slice per top-level definition, ids `relative/path:line`; `--slice-chars` is the largest slice. Skips `.git`, `target`, `node_modules`, `dist`, `build`, virtualenvs, hidden folders and non-text extensions. | Links never followed (CWE-59); files above 512 KiB, more than 2,000 files or 50,000 entries skipped or stopped (CWE-400). The CLI reads any folder you name; the server only reads under `NEXUS_SWEEP_ROOTS`. |
| `--extras` | path | 2026-12-07: opt-in extras JSON (at most 64 KiB): `policy`, `auto`, `expand` (`"hyde"`), `embedding_model` (a model **file path** here), `two_level {group}`, `votes {k, temperature}`, `min_confidence`, `parallel {shards}` (shards run on `--model`). See the feature page §9. | Strict keys and ranges (CWE-20); votes and floor only remove answers. |
| `--slices-json` | path | Pre-cut slices `[{"id": "...", "text": "..."}]` (at most 4096, 32 KiB each). | Unknown keys and duplicate ids refused (CWE-20). |
| `--slice-chars` | integer, 1500 | Slice size for `--file` and `--folder` (200..16000); cuts at paragraph, line or sentence ends. Without this option a `--file` that would make more than 4,096 slices gets larger ones (about 3,100 characters for 8 MiB). | |
| `--mode` | `full`, `cycles`, `until-answered` (default), `incremental` | Sweep mode. `full` reads every slice but stops after 256 cycles: with the default 4 slices of 1,500 characters that is about 1.5 million characters. The report then holds `stopped_early`. | |
| `--order` | `ranked` (default), `sequential`, `stratified`, `random`, `hotspot`, `antithetic` | Slice visiting order; `ranked` is BM25 against the question; `random` / `hotspot` are seeded from the question and slices (same input, same order); `antithetic` goes 0, n-1, 1, n-2, ... (SWP-18). | |
| `--schedule` | `fixed` (default), `doubling` | Slices per cycle: fixed, or 1, 2, 4 … up to `--slices-per-cycle`. | |
| `--slices-per-cycle` | 1..64, default 4 | Window size. | Bounded (CWE-400). |
| `--cycles` | 1..256 | Cycle count; required for `--mode cycles`. | |
| `--max-cycles` | 1..256, default 32 | Upper bound for `until-answered` and `incremental`. | |
| `--max-new-tokens` | 16..1024, default 160 | Reply tokens per cycle. | |
| `--confirm` | flag | Re-ask with only the quoted slice before accepting an answer. | Doubles the cost of the answering cycle. |
| `--no-notes` | flag | Do not carry `NOTE:` lines between cycles. | |
| `--max-prompt-tokens` | 256..1048576 | Prompt-token cap per cycle (below the model context). | |
| `--carry-state` | flag | `SWP-R5`: keep the model state of the slices it has read, so every cycle also sees the earlier ones and reads only the new slices. Replaces the notes. | More RAM for the kept states (at most four). |
| `--state` | path | Continue from the `state` of an earlier report. | Bound to the question and slices by SHA-256; tampering refused (CWE-345). |
| `--state-out` | path | Write the next state here. | Must not exist (CWE-73). Checked before the sweep starts. |
| `--settings` | path | Retrieval settings file (default: `NEXUS_RETRIEVAL_SETTINGS_FILE` or the per-user file). | Broken file is an error (fail closed). |
| `--no-settings` | flag | Ignore the settings file (benchmarks). | |

**Environment.** `NEXUS_RETRIEVAL_SETTINGS_FILE`; `NEXUS_CHILD_SAFETY_BROAD_SCREEN`; `NEXUS_PREFIX_CACHE=<entries>` reuses the rules + question prefix
between cycles on attention models (faster, same output); `NEXUS_VERIFY_WEIGHTS`.

**Content check.** The question, every slice and every text of the model pass the same check as in the server
([child-safety-broad-screen](../features/child-safety-broad-screen.md)). A refused text ends the command with
`content-blocked:...` on stderr; `NEXUS_CHILD_SAFETY_BROAD_SCREEN=off` switches the broad part off.

**Output.** JSON on stdout: `report` (status, answer with evidence and slice id, unverified candidate, cycles with
outcome, tokens and time, coverage, state) and `resolved` (final options, the level that set each one, whether model
defaults were used), plus `extras` (what the extras did), `router` (rule router / policy reasons) and `folder` (files
read and skipped). With `parallel` the output has `map_merge` instead of `report`. A `.nxm` v2.1 composite's
`defaults.composite.retrieval` is used before its manifest's block (SWP-C3). **Exit codes:** 0 when the sweep ran (whatever its status), non-zero with a message on stderr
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

# 2026-12-07: a codebase folder with the rule router, and HyDE ranking with 3 votes on a text file
echo '{"auto": true}' > auto.json
nexus-runtime sweep --model m.nexus --question "Where is the retry limit set?" --folder ./src --extras auto.json
echo '{"expand": "hyde", "votes": {"k": 3, "temperature": 0.7}}' > hyde.json
nexus-runtime sweep --model m.nexus --question "Which hue was chosen for the entrance?" --file notes.txt --extras hyde.json
```
