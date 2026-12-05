# Benchmark archive (`HistoryTest/benchmarks/`)

## 1. Overview

The owner asked (2026-12-02) for a benchmark folder where every benchmark is kept in full detail, with a readable
Markdown report like the run summaries in the project threads and its raw data in compressed ZIP files, so that the
results can later be reviewed with full context to decide efficiency work: energy, token speed, output speed, disk
use, faster token handling.

Before this, benchmark numbers were scattered over about 1,080 test-run folders, the changelog, report pages and
thread messages, and some never reached a file at all (the Q4_0 AVX2 kernel speed-up of 2026-11-28 lived only in a
thread and a QA page). The archive collects them in one place, one folder per benchmark, with an index.

## 2. How it works

```mermaid
flowchart LR
  R["HistoryTest/runs/&lt;id&gt;/ (RUN.md, logs, results)"] -->|bench_archive.py add / backfill| B["HistoryTest/benchmarks/&lt;id&gt;/"]
  X["--raw files, --metrics JSON"] -->|redacted| B
  B --> REP[REPORT.md]
  B --> MET[metrics.json]
  B --> ZIP["raw.zip (DEFLATE 9)"]
  B --> MAN[manifest.json]
  B -->|index| IDX["INDEX.md / INDEX.csv"]
```

- The recorded run (`scripts/history_test.py`) stays the source of truth. A benchmark entry has the same id and
  pins the run's manifest hash.
- `bench_archive.py` reads the run's `RUN.md` sections, `environment.md`, `command.txt`, and every result and log
  file, and pulls out numbers: units in prose (`tok/s`, `GiB/s`, `ms/token`, `s to first token`, speed-ups, power
  and energy next to the words that name them) and `key=value` / JSON fields whose names say what they measure
  (`tokens_per_second`, `ttft_ms`, `gib_per_s`, `wall_s`, `prefill_s`, `joules` ...). Each number keeps the line it
  came from, because a bare number misleads.
- `REPORT.md` puts it together in fixed sections, ending with efficiency review questions (energy, what bounds the
  speed, disk re-reads, memory, reproducibility). Answers go in a dated `NOTES.md` next to it.
- `raw.zip` holds the run's files (and any `--raw` files) compressed and deterministic.
- `INDEX.md` lists entries newest first with a one-line headline (best tok/s, best GiB/s, first-token time).

Backfill on 2026-12-02: 81 entries. 78 from recorded runs listed in
[`sources.csv`](../../HistoryTest/benchmarks/sources.csv) (50 in the first pass, 28 more when the owner asked for
everything possible), and 3 results that existed only in reports and thread messages, recorded first as
"reported" HistoryTest runs: the 2026-11-20 and 2026-11-21 Windows validation bundles (before HistoryTest existed)
and the W1 Q4_0 AVX2 kernel measurement. The first cross-benchmark review is
[`REVIEW-2026-12-02.md`](../../HistoryTest/benchmarks/REVIEW-2026-12-02.md).

New kind: `history_test.py --kind bench` marks a pure benchmark run.

## 3. How it is secure

Threats: secrets or personal data in raw logs (the archive is committed), a ZIP that writes outside its folder on
extraction or explodes in size, silent edits to past results, misleading numbers.

| Control | Standard |
|---|---|
| Raw files and reports pass the HistoryTest redaction rules; secret files and weights are never zipped; `verify` re-scans | CWE-532, CWE-200, CWE-312, NIST AU-9 |
| Allow-listed ids and ZIP member names, output confinement, symlink members rejected | CWE-22, CWE-73, CWE-59 |
| Size caps (8 MiB per file, 6 MiB per ZIP, 256 MiB inflate in `verify`), bounded regexes | CWE-400, CWE-409, CWE-1333 |
| SHA-256 manifest per entry, pinned source-run manifest, append-only (no overwrite without `--force`) | NIST AU-9, AU-10, SC-13 |
| Each number shown with its source line; reports say a row is "what the run reported, not a verified claim" | CLAUDE.md s8 (accuracy) |
| Development record only: nothing shipped reads it; `.dockerignore` excludes `HistoryTest/` | NIST CM-7 |

## 4. How to use it

See [commands/bench-archive.md](../commands/bench-archive.md) for every option. Typical flow:

```
python3 -I scripts/history_test.py run --area runtime-cube --kind bench --title "..." -- <benchmark command>
python3 -I scripts/bench_archive.py add --from-run <id printed above> --category token-speed \
    --raw path/to/report.json --analysis "..." --energy "not measured"
python3 -I scripts/bench_archive.py verify && python3 -I scripts/history_test.py verify
```

## 5. Dependencies

Python 3.9+ standard library only (`zipfile`, `hashlib`, `json`, `csv`, `re`), and `scripts/history_test.py` for
redaction and the id rules. No third-party packages, so there is nothing to CVE-check beyond the Python
interpreter itself (checked 2026-12-02: no new package added).

## 6. Limitations and known risks

- Metric extraction is pattern-based: it can miss a number written in an unusual way and can pick up a number in
  an unrelated sentence. Each row shows its context; read it before relying on it. `--metrics` adds exact numbers.
- No backfilled benchmark measured energy. Energy needs the opt-in diagnostics plan (`DIAG-3` in
  [roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md](../roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md)).
- `raw.zip` duplicates the source run's files (compressed, 2.8 MB for 81 entries). Kept because the owner asked
  for self-contained zipped records; the 6 MiB cap bounds the growth.
- Records are checksummed, not signed (as for HistoryTest runs).
- Thread histories were checked through the documents the threads wrote and one sampled thread; results that a
  thread mentioned only in chat and never wrote down anywhere else may still be missing.

## 7. Troubleshooting

See the table in [commands/bench-archive.md](../commands/bench-archive.md#troubleshooting).

## 8. Test evidence

`scripts/test_bench_archive.py` (18 tests: zip-slip names, symlink members, zip bomb cap, secrets, tampered
entries, deterministic ZIP bytes, the metric false positives fixed during the backfill):
[`2026-12-02_063731Z_bench-archive_5f4d4bd`](../../HistoryTest/runs/2026-12-02_063731Z_bench-archive_5f4d4bd/RUN.md).
`bench_archive.py verify` of all 81 entries:
[`2026-12-02_063732Z_bench-archive_5f4d4bd`](../../HistoryTest/runs/2026-12-02_063732Z_bench-archive_5f4d4bd/RUN.md).
