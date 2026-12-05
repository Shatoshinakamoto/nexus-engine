# HistoryTest/benchmarks: the benchmark archive

Every benchmark made on this project gets one folder here with a full report in plain English, its numbers in a
machine-readable file and its raw data compressed in a ZIP file. The goal is a record that can be reviewed later
with full context to decide efficiency work: energy use, token speed, output speed, time to first token, disk
read throughput and drive wear, RAM use.

This folder extends the test-run archive next to it (`../runs/`). A benchmark entry always points at the recorded
run that produced it, so the run stays the single source of truth and the entry adds the benchmark view: the
numbers pulled out into one table, the efficiency questions to answer, and the raw data in one compressed file.

**This is a development record, not a product feature.** Nothing shipped reads it; the root `.dockerignore`
excludes `HistoryTest/`. The same rules as `../README.md` apply: append-only, redacted, checksummed.

## Where to start

- [INDEX.md](INDEX.md): every entry, newest first, with category, machine, verdict and a one-line headline.
  `INDEX.csv` holds the same list for spreadsheets and scripts. Both are generated; never edit them by hand.
- [REVIEW-2026-12-02.md](REVIEW-2026-12-02.md): the first cross-benchmark review (what the 50 backfilled
  benchmarks say about speed, disk and energy, and what to improve first).
- [sources.csv](sources.csv): which recorded runs were backfilled as benchmarks, and why.

## What is in an entry

`<run id>/` (the same id as the recorded run in `../runs/`):

| File | What it is |
|---|---|
| `REPORT.md` | Full report: summary in plain words, what was measured and why, setup and environment, commands, key measurements table, efficiency review questions, failures and caveats, raw data list with SHA-256, how to reproduce |
| `metrics.json` | Every number found in the run's text, results and logs: `{name, value, unit, context, source}` rows, plus the entry facts, a headline and whether energy was measured |
| `raw.zip` | The raw data, compressed (DEFLATE level 9). For a backfilled entry: the source run's `RUN.md`, `command.txt`, `environment.md`, `results/`, `logs/` and `artifacts/`. For a new entry: those plus any raw files given with `--raw` (redacted first). Fixed timestamps, so the same input gives the same bytes |
| `manifest.json` | SHA-256 and size of every file above, and the SHA-256 of the source run's manifest (so a later change to the source run is visible) |
| `NOTES.md` | Optional, dated review notes and answers to the efficiency questions; added to, never rewritten |

An entry has no `raw.zip` only when the compressed raw data would be over 6 MiB; the report then says the raw data
stays in the source run.

Categories: `token-speed`, `prefill-latency`, `disk-throughput`, `sweep`, `quality-speed`, `memory`, `media-speed`,
`gpu`, `other`.

## How to add a benchmark

1. Record the run as usual with `scripts/history_test.py` (use `--kind bench` for a pure benchmark).
2. Make the entry from it:

```
python3 scripts/bench_archive.py add --from-run <run id> --category token-speed \
    --raw path/to/report.json --raw path/to/logs/ \
    --analysis "What bounds the speed and what to try next" \
    --energy "Wall meter, 230 V, average 182 W over 312 s" --redact <machine name>
```

3. Check it and commit both folders together:

```
python3 scripts/bench_archive.py verify
python3 scripts/history_test.py verify
gitleaks detect --no-git --source HistoryTest/benchmarks/<run id>
```

`--metrics file.json` adds numbers the run printed in a form the extractor cannot read (a list of
`{name, value, unit, context}`). Full reference: [docs/commands/bench-archive.md](../../docs/commands/bench-archive.md).

## How to read the numbers

The key measurements table is extracted automatically from the run's own words and files. Each row shows where it
came from and the line it came from, because a bare number can mislead: `0.02 tok/s` on a 671B model read from
disk and `46 tok/s` on a 1B model in RAM measure different things. A row is what the run reported, not a verified
claim; the source run's verdict and its "Failures and analysis" section say how far to trust it.

Energy is the gap in this archive: no backfilled benchmark measured power. The opt-in diagnostics plan
([docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md](../../docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md), `DIAG-*`) adds
CPU energy counters where the OS exposes them and a field for a wall meter reading.

## Security

- Member names in `raw.zip` are allow-listed and checked by `verify` (no absolute paths, drive letters, `..` or
  symlinks: zip-slip, CWE-22); `verify` refuses to inflate more than 256 MiB (zip bomb, CWE-409).
- Raw files given with `--raw` are redacted with the HistoryTest rules before they are zipped; secret files and
  model weights are never archived (CWE-532, CWE-312). `verify` re-scans every report and ZIP member.
- `manifest.json` checksums (SHA-256, NIST AU-9 / AU-10) make an accidental or partial change visible; like the
  run archive, the records are not signed.
