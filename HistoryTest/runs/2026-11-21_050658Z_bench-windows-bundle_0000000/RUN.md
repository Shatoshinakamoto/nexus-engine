# 2026-11-21_050658Z_bench-windows-bundle_0000000 — Windows validation follow-up bundle: CPU native chat speed and disk use (backfilled from the 2026-11-21 report)

- **Date (UTC) / duration:** 2026-11-21T05:06:58Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives (backfill)
- **Commit / branch / PR:** 0000000 / not recorded
- **Area / components under test:** bench-windows-bundle (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Second Windows bundle before HistoryTest existed; compared with the first bundle.

## How it was run

Same bundle scripts and models as 2026-11-20.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Output-token/total rates: Llama about 0.160 to 1.565 tokens/s (first sample 4.50 to 6.25 s); Codestral 0.037 to 0.309 (49.56 to 81.45 s); Qwen 0.066 to 0.720 (10.38 to 15.15 s). Free disk 625.79 GB at start against 696.00 GB in the previous bundle (70.21 GB less, retained converted files). Gemma's converted file SHA-256 changed with equal size and source digest.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Single examples across different prompts; raw bundle not committed.

## Verdict: partial

Partial: reported numbers only.

## How to reproduce

Run the Windows bundle in scripts/windows/README.md.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/src.AXgq/20261121-050658-validation-followup.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-21_050658Z_bench-windows-bundle_0000000`
