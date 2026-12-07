# `scripts/bench_archive.py`: the benchmark archive

Purpose: keep every benchmark in `HistoryTest/benchmarks/<run id>/` with a full plain-English report (`REPORT.md`),
its numbers (`metrics.json`) and its raw data compressed (`raw.zip`), linked to the recorded test run that produced
it. Rules and layout of the archive: [HistoryTest/benchmarks/README.md](../../HistoryTest/benchmarks/README.md);
feature page: [features/benchmark-archive.md](../features/benchmark-archive.md).

```
python3 scripts/bench_archive.py candidates
python3 scripts/bench_archive.py add --from-run <run id> --category <category> [--metrics FILE] [--raw PATH ...]
                                     [--analysis TEXT] [--energy TEXT] [--redact WORD ...] [--no-run-files] [--force]
                                     [--provenance measured|simulated|imported]
python3 scripts/bench_archive.py backfill [--sources CSV]
python3 scripts/bench_archive.py index
python3 scripts/bench_archive.py verify [<entry id> ...] [--quiet]
```

Privileges: an ordinary user. It reads `HistoryTest/runs/` and the files you name, and writes only inside
`HistoryTest/benchmarks/`. No network, no shell, no git calls. Standard library only (Python 3.9+); run it with
`python3 -I` so nothing is imported from the current folder.

## Subcommands

| Subcommand | What it does |
|---|---|
| `candidates` | Prints `run_id,kind,title` for recorded runs that look like benchmarks (not unit, scan or build runs, and their `RUN.md` mentions tok/s, GiB/s, ms/token, first token, speed, benchmark, throughput or latency). Use it to extend `sources.csv`. |
| `add` | Makes one entry from a recorded run, then regenerates the index. Fails if the entry exists (append-only) unless `--force`. |
| `backfill` | Makes an entry for every run in `sources.csv` that has none yet; existing entries are skipped. Regenerates the index. |
| `index` | Regenerates `INDEX.md` and `INDEX.csv` from the entry folders (newest first). |
| `verify` | Checks every entry (or the ids given): manifest SHA-256 of every file, no missing or extra files, the source run's manifest unchanged, `raw.zip` CRCs, member names, symlink members, inflate cap and a secret scan of every report and ZIP member; then that the index files match. Exit 1 on any problem. |

## Standard metrics file (BENCH-4)

Harnesses write one machine-readable file the archive reads directly (no `--metrics` needed). Writers:
`crates/nexus-ollama/src/bench_metrics.rs` and its Python twin `scripts/bench_metrics.py`.

```json
{"schema": "nexus-bench-metrics/1", "harness": "serve_bench",
 "metrics": [{"name": "total_tokens_per_s", "value": 41.2, "unit": "tok/s", "context": "served, 4 sessions x 64 tokens"}]}
```

| Harness | How to get the file |
|---|---|
| `nexus-ollama slice-run` | `--metrics-out FILE` |
| `serve_bench`, `cube_bench` (nexus-runtime examples) | `NEXUS_BENCH_METRICS=FILE cargo run --release -p nexus-runtime --example serve_bench -- ...` |
| `scripts/benchmark-native.py` | `--metrics-out FILE` |
| `tests/real/runtime/sweep_bench.py` | always writes `metrics.json` in its `--out` folder |
| `nexus-ollama energy-measure` | `--out FILE` (its own report; the archive reads `energy_j`, `avg_power_w`, `joules_per_token`) |

Standard names (use them when the harness measures the thing): `tokens_in`, `tokens_out`, `ttft_ms`,
`decode_tokens_per_s`, `total_tokens_per_s`, `itl_ms_p50`, `itl_ms_p95`, `peak_ram_bytes`, `bytes_read`,
`read_gib_per_s`, `wall_s`, `energy_j`, `joules_per_token`. Rules: names and units are 1-48 characters of
`[A-Za-z0-9_./%-]`, context is printable text up to 160 characters, at most 500 rows, finite numbers only; the file is
always created new. The archive re-checks every row when it reads one (CWE-20, CWE-117). Put the file in the run's
`results/` folder (record the harness with `history_test.py run --results FILE`) so `add --from-run` finds it.

## Options of `add`

| Option | Type / values | Default | What it does |
|---|---|---|---|
| `--from-run` | HistoryTest run id (`YYYY-MM-DD_HHMMSSZ_area_commit`) | required | The recorded run; also the entry's id |
| `--category` | `token-speed`, `prefill-latency`, `disk-throughput`, `sweep`, `quality-speed`, `memory`, `media-speed`, `gpu`, `other` | required | Grouping in the index |
| `--metrics` | JSON file | none | Extra numbers: a list (or `{"metrics": [...]}`) of `{name, value, unit, context}`; non-numeric rows are ignored, text is redacted |
| `--raw` | file or folder, repeatable | none | Extra raw data for `raw.zip`. Text is redacted with the HistoryTest rules; secret-looking files (`.env`, keys, credentials) and model weights are skipped; binary files over 1 MiB and any file over 8 MiB are skipped and listed in the report |
| `--analysis` | text | empty | Written into the report under "Analysis given when the entry was made" |
| `--energy` | text | "not measured" | How energy was measured (meter, RAPL) or why it was not |
| `--redact` | word, repeatable | none | Extra word to blank everywhere (for example a machine name) |
| `--no-run-files` | switch | off | Do not copy the source run's own files into `raw.zip` (they stay in the run folder) |
| `--force` | switch | off | Replace an existing entry. **Breaks the append-only rule**; use only to repair an entry made in the same change, never an older one |
| `--provenance` | `measured`, `simulated`, `imported` | `measured` | AR-11 label shown in REPORT.md, metrics.json and the index, so a number from a model, replay or another tool is never read as a measurement of this engine. Entries made before 2026-12-07 show `unlabelled`. Allow-listed (CWE-20) |

`backfill --sources` takes another CSV (default `HistoryTest/benchmarks/sources.csv`): `run_id,category,reason`,
`#` comment lines allowed.

## Output

- `REPORT.md`: sections Summary in plain words, What was measured and why, Setup (environment, commands), Key
  measurements (up to 80 rows; the rest in `metrics.json`), Efficiency review, Failures and caveats, Raw data (each
  ZIP member with bytes and SHA-256 prefix), How to reproduce.
- `metrics.json`: `{schema, entry, headline, energy_measured, metrics: [{name, value, unit, context, source}]}`.
- `raw.zip`: DEFLATE level 9, fixed 2020-01-01 timestamps, sorted members, mode 0644; absent when over 6 MiB.
- `manifest.json`: `{schema, algorithm: sha256, bench_id, source_run_manifest_sha256, files: {name: {bytes, sha256}}}`.

Exit codes: 0 success; 1 `verify` found problems; 2 bad input (unknown run, bad id, existing entry, bad metrics file,
refused ZIP member name).

Environment variables: none.

## Security

| Concern | Control |
|---|---|
| Path traversal / zip-slip (CWE-22, CWE-73) | Entry ids must match the HistoryTest id pattern; every output path is checked to stay inside the archive; ZIP member names are allow-listed (no absolute paths, drive letters, `..`), and `verify` re-checks them and rejects symlink members (CWE-59) |
| Secrets and personal data (CWE-532, CWE-200, CWE-312) | `--raw` text and every report are redacted with the HistoryTest rules; secret files and weights are never zipped; `verify` re-scans reports and ZIP members |
| Zip bombs and large inputs (CWE-409, CWE-400) | 8 MiB per read file, 6 MiB per `raw.zip`, 256 MiB inflate cap in `verify`; bounded regexes (CWE-1333) |
| Integrity (NIST AU-9, AU-10) | SHA-256 of every file; the source run's manifest hash is pinned; deterministic ZIP bytes |
| Command injection (CWE-78) | No shell and no subprocess |

`gitleaks` is not run by this tool; run `gitleaks detect --no-git --source HistoryTest/benchmarks/<id>` before a
commit, as for test runs.

## Examples

Basic, an entry from a recorded benchmark run:

```
python3 -I scripts/bench_archive.py add --from-run 2026-12-01_153100Z_runtime-cube_a179ac3 --category token-speed
```

Common, with the raw JSON report and an analysis:

```
python3 -I scripts/bench_archive.py add --from-run <id> --category disk-throughput \
    --raw A-drive-copy/slice-run-report.json \
    --analysis "Throughput fell from 2.4 to 0.9 GiB/s after 6 minutes; the drive reached 74 C" \
    --energy "not measured" --redact <machine name>
```

Advanced, after adding rows to `sources.csv`:

```
python3 -I scripts/bench_archive.py candidates > /tmp/candidates.csv   # review, copy the benchmark rows
python3 -I scripts/bench_archive.py backfill
python3 -I scripts/bench_archive.py verify --quiet
```

## Tests

`python3 -I scripts/test_bench_archive.py` (standard library only, works on temporary copies).

## Troubleshooting

| Message | Fix |
|---|---|
| `entry exists (append-only)` | The entry is already archived. Add a dated `NOTES.md` in its folder instead of remaking it |
| `run not found or has no manifest` | Record the run first with `scripts/history_test.py run` or `add` |
| `FAIL ... the source run's manifest changed` | The run folder was changed after the entry was made; HistoryTest runs are append-only, so find out why (`history_test.py verify`) |
| `FAIL INDEX.csv or INDEX.md does not match` | Run `bench_archive.py index` and commit the result |
| `No raw.zip` in a report | The compressed raw data was over 6 MiB; it stays in the source run folder |
