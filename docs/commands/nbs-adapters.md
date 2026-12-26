# `scripts/bench/nbs_adapters.py` - network benchmark adapters (NBS-4)

> Feature: [network-benchmark-scoring](../features/network-benchmark-scoring.md). Formats:
> [bench-record-formats](../files/bench-record-formats.md). Security: CWE-494 (pinned downloads), CWE-1333 (no
> backtracking patterns on model output), CWE-532 (keys only from the environment), NIST SI-7 (pack verified first).

**Purpose.** Turns a public benchmark into a NEXUS benchmark pack and runs it against an OpenAI-compatible endpoint
(the native `nexus-runtime serve` first). The output is per-item scores plus an unsigned `nexus-bench-result-v1`
record that `nexus-bench sign-result` signs. This is the provider-side harness of plan section 8.3.
**Privileges:** normal user; no code from the model is executed by these adapters.
**Dependencies:** Python 3.11+ standard library; the `nexus-bench` binary.

**Synopsis.**

```
python3 -I scripts/bench/nbs_adapters.py fetch ADAPTER --out-dir DIR
python3 -I scripts/bench/nbs_adapters.py items ADAPTER --src DIR --out-dir DIR
python3 -I scripts/bench/nbs_adapters.py run --adapter ADAPTER --pack DIR --endpoint URL --model NAME --model-cid CID
                                             --out-dir DIR [--model-name TEXT] [--limit N] [--seed S] [--hardware ID]
                                             [--max-tokens N] [--request-timeout SEC] [--api-key-env VAR]
                                             [--nexus-bench BIN]
```

## Adapters

| Adapter | Source (pinned) | Licence | Items | Prompt and scoring |
|---|---|---|---|---|
| `gsm8k` | openai/grade-school-math `test.jsonl` @ 3101c7d5 | MIT | 1,319 | Step by step, final `#### <number>`; number after the last `####`, else the last number; numeric match |
| `math-500` | openai/prm800k `math_splits/test.jsonl` @ 7ecc7947 | MIT | 500 | Answer in `\boxed{}`; last boxed answer, `nexus-math-v1` normalisation (text wrappers, `\left`/`\right`, `dfrac`, degrees, `x =`, `10.0`), string or numeric match |
| `bbh` | suzgunmirac/BIG-Bench-Hard, 27 task files @ 9ee07bd4 | MIT | 6,511 | Zero-shot chain of thought ending "So the answer is ..."; the answer after the last "answer is" or "answer:" (or a `\boxed{}`), `nexus-bbh-v1` normalisation (case, markup, period, `(A)` -> `a`) |
| `mmlu-pro` | TIGER-Lab/MMLU-Pro test via the datasets-server JSON pages (rev b189ec76; the assembled JSONL is pinned by SHA-256) | MIT | 12,032 | MMLU-Pro's own chain-of-thought prompt with options A-J; last "the answer is (X)", else "Answer: X" |
| `ifeval` | google/IFEval `ifeval_input_data.jsonl` @ 966cd895 | Apache-2.0 | 541 | The prompt as written; prompt-level **loose** accuracy from `scripts/bench/ifeval_checks.py` (all 25 instruction types; strict result kept per sample). Language checks use `nexus-lang-v1` (script + stop words) instead of langdetect, and sentence counts use the reference's regex splitter instead of nltk punkt |

Every pack spec pins lm-evaluation-harness v0.4.13 (commit ddd67220) as the reference definition the prompts and
metrics follow. Results are recorded with `harness = nexus-bench-adapters`, `harness_version = 2`, zero-shot, chain of
thought on, greedy (temperature 0). Numbers are therefore close to, but not the same as, lm-eval's own few-shot
configurations; they are comparable between NEXUS runs.

## Measured results (2026-12-21)

Qwen2.5-0.5B-Instruct Q4_K_M on native `nexus-runtime serve`, cloud CPU, seed 1, greedy:

| Adapter | Items | Correct | Accuracy (Wilson 95 %) | No answer | Tokens/s | Tokens per solved item |
|---|---|---|---|---|---|---|
| gsm8k | 100 | 51 | 0.51 (0.41-0.61) | 0 | 36.3 | 586 |
| math-500 | 60 | 17 | 0.28 (0.19-0.41) | 10 | 37.0 | 1844 |
| bbh | 135 | 29 | 0.21 (0.15-0.29) | 12 | 30.0 | 1052 |
| ifeval (loose) | 60 | 22 | 0.37 (0.26-0.49) | 0 | 27.9 | 1115 |
| mmlu-pro | 60 | 7 | 0.12 (0.06-0.22) | 12 | 27.2 | 3853 |

Qwen's own report gives 49.6 % for GSM8K, inside our interval. Evidence:
`HistoryTest/runs/2026-12-21_113259Z_bench_f6e33f8/`. Small samples: treat these as a pipeline check, not a ranking.

## Options

| Subcommand | Option | Type | Default | What it does |
|---|---|---|---|---|
| fetch, items | `ADAPTER` | name | required | `gsm8k`, `math-500`, `bbh`, `ifeval`, `mmlu-pro` |
| fetch | `--print-digest` | switch | off | Print each downloaded file's SHA-256 and keep a mismatching download as `<name>.unpinned` (for setting a new pin; `items` never reads it) |
| fetch | `--out-dir` | folder | required | Where the source files go; a file already there with the right SHA-256 is kept |
| items | `--src` | folder | required | The `fetch` folder; every file is re-checked against its pin |
| items | `--out-dir` | folder | required | Gets `items.jsonl` and `spec.json` (input of `nexus-bench pack build`) |
| run | `--adapter` | name | required | `gsm8k`, `math-500`, `bbh`, `ifeval`, `mmlu-pro` |
| run | `--pack` | folder | required | A pack folder; `nexus-bench pack verify` must pass before any item is read |
| run | `--endpoint` | URL | required | OpenAI-compatible server (`/v1/chat/completions` is appended); http or https |
| run | `--model` | text | required | Model id the server knows |
| run | `--model-cid` | CID | required | CID of the exact model artefact (`nexus-share cid FILE`); goes into the record |
| run | `--model-name` | text | `--model` | Display name for the record |
| run | `--out-dir` | folder | required | Gets `samples.jsonl` (resumable; stored completions are re-scored with the current adapter version), `summary.json`, `result.unsigned.json` |
| run | `--limit` | int | 0 = all | Seeded subset size (SHA-256(seed:id) order); the record's `n_items` says how many ran |
| run | `--shard`, `--shards` | int | 0, 1 | Run part `--shard` (from 0) of `--shards` equal parts (1-256) of the chosen items. Parts never overlap and together are the whole choice, so `--limit` is the size of the whole job, not of a part. A part without items is refused (`shard_has_no_items`). Not with `--selection` |
| run | `--seed` | int | 0 | Subset seed and the request seed |
| run | `--selection` | file | none | NBS-14 Quick tier: run exactly the items an `nexus-bench irt select` file names (positions in its base item set, rebuilt with the same seeded selection); the record's `config.seed` becomes the selection's seed. Not with `--limit`/`--seed`; the file is size-capped and type-checked |
| run | `--hardware` | id | `cpu-generic` | Hardware class written into the record (`[a-z0-9-]`, ≤ 48) |
| run | `--max-tokens` | int | per adapter (512, or 1024 for MATH-500, IFEval and MMLU-Pro) | Completion cap |
| run | `--request-timeout` | seconds | 1800 | Per request |
| run | `--api-key-env` | name | none | Environment variable holding a bearer key (remote APIs only; never printed or stored) |
| run | `--nexus-bench` | path | `target/debug/nexus-bench` | The verifier binary |

**Environment variables.** Only the one named by `--api-key-env`. **Exit codes:** 0 ok, 1 error (`error: <code>` on
stderr: `sha256_mismatch`, `pack_refused`, `pack_is_for_another_benchmark`, `adapter_not_runnable`, ...), 2 usage.
**Output:** JSON summary on stdout; progress on stderr.

## The files have the same bytes on every system

A question set is named by the SHA-256 of `items.jsonl`, so that file must not depend on the computer that wrote
it. All text files of this script (`items.jsonl`, `spec.json`, `samples.jsonl`, `result.unsigned.json`,
`summary.json`) are UTF-8 with LF line ends on Windows, Linux and macOS.

- Before 2026-12-22 `items` wrote CRLF line ends on Windows. The GSM8K file then had the SHA-256 `eb03d298...`
  instead of `65ec5cf4...`. Run `items` again on that computer to get the right file; nothing has to be downloaded
  again. Checked on a Windows PC the same day: the rebuilt file has the right SHA-256
  ([run](../../HistoryTest/runs/2026-12-22_162619Z_distill-items-pc_87f2796/RUN.md)).
- Signed scores never had the fault. `nexus-bench pack build` puts every line into one normal form before it takes
  the digest a record names, so both files give the same pack.
- `tests/test_bench_line_endings.py` keeps it that way. It runs the scripts with Python's Windows defaults switched
  on, so it finds the fault on Linux too, and it refuses a benchmark script that writes a text file without naming
  the line end: `python3 -I -m unittest discover -s tests -p "test_bench_line_endings.py"`.

## Judge driver (`scripts/bench/nbs_judge_run.py`, NBS-13)

`python3 -I scripts/bench/nbs_judge_run.py --bench PATH --items GSM8K_ITEMS --n N --endpoint URL --model ID
--judge-cid CID --judge-family F --key-dir DIR --out DIR [--timeout S]` builds an answer-correctness calibration set
(even items carry the reference answer, odd items a wrong number), asks the judge through `/v1/chat/completions`
(greedy, 160 tokens), and writes `<item>.commit.json`, `<item>.reveal.json` (calibration), `<item>.secret.json`
(owner-only), `gold.jsonl`, `replies/` and `summary.json`. A reply without a `Score: N` line is counted as `no_grade`,
never guessed. `--n` is even, 2-200 (default 20); `--endpoint` must be https or loopback http (CWE-918); `--out`
must not exist. Needs a non-root account only. Exit 0 ok, 2 bad arguments, 1 on any failure. The texts under
`replies/` are written byte for byte, because the signed commit holds the SHA-256 of the graded answer: judges on
Windows and on Linux grade the same prompt and name the same answer (since 2026-12-22).

## Security notes

- Source files are accepted only with their pinned SHA-256; a changed upstream file stops `fetch` and `items`.
- `run` verifies the pack (signature, licence gate, digests) first, so edited items never reach a model or a record.
- Model output is untrusted text: capped at 64 KiB, searched only with linear scans or simple patterns, never run.
  Where the IFEval reference uses a pattern that is quadratic on hostile text (`\[.*?\]`, `<<[^\n]+>>`, a leading
  `\s*`), `ifeval_checks.py` uses a linear scan with the same result; a unit test times hostile input.
- `--api-key-env` keeps keys off the command line (CWE-214) and out of every output file (CWE-532).

## Examples

```sh
# Build the GSM8K pack
python3 -I scripts/bench/nbs_adapters.py fetch gsm8k --out-dir src/gsm8k
python3 -I scripts/bench/nbs_adapters.py items gsm8k --src src/gsm8k --out-dir items/gsm8k
nexus-bench pack build items/gsm8k/spec.json --items items/gsm8k/items.jsonl --out-dir packs/gsm8k --key-dir ~/.config/nexus/bench --pq
# Run 100 seeded items on the native runtime, sign and score
nexus-runtime serve --models-dir ~/models --host 127.0.0.1 --port 11520 &
python3 -I scripts/bench/nbs_adapters.py run --adapter gsm8k --pack packs/gsm8k --endpoint http://127.0.0.1:11520 \
  --model qwen2.5-0.5b-instruct-q4_k_m --model-cid "$(nexus-share cid ~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf | jq -r .cid)" \
  --out-dir runs/gsm8k --limit 100 --seed 1 --hardware cpu-avx2-16g
nexus-bench sign-result runs/gsm8k/result.unsigned.json --key-dir ~/.config/nexus/bench --out records/gsm8k.json --pq
nexus-bench score records/
# Full gate (unit tests, four adapters, tampered pack refused, signed and scored)
NBS_ENDPOINT=http://127.0.0.1:11520 NBS_MODEL=qwen2.5-0.5b-instruct-q4_k_m NBS_MODEL_FILE=~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf \
  NBS_LIMIT=3 bash scripts/real/nbs_adapters_real.sh
```
