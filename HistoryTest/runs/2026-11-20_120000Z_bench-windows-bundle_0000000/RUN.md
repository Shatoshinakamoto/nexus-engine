# 2026-11-20_120000Z_bench-windows-bundle_0000000 — Windows validation bundles: CPU native chat speed of four models (backfilled from the 2026-11-20 reports)

- **Date (UTC) / duration:** 2026-11-20T12:00:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives (backfill)
- **Commit / branch / PR:** 0000000 / not recorded
- **Area / components under test:** bench-windows-bundle (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Owner's Windows PC validation bundles run before HistoryTest existed. Native CPU chat on Llama, Codestral, Qwen and Gemma .nexus conversions; the reports were written from the bundles' logs.

## How it was run

Windows 11 bundle scripts (scripts/windows), native chat CLI, one run per model with different prompts and lengths; RX 7900 XT and RX 580 present but GPU not used.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Internal output-token/total rates: Llama about 0.159 to 1.556 tokens/s (first sample 4.50 to 6.41 s); Codestral about 0.038 to 0.313 tokens/s (49.36 to 80.18 s); Qwen about 0.067 to 0.715 tokens/s (10.47 to 15.02 s); Gemma no native timing. Rates divide output tokens by a prefill-inclusive total and exclude load and tokenization.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not a fair ranking: single runs, different prompts and output lengths, timing definitions not user-visible TTFT. Raw bundle logs were not committed (privacy); only the written reports exist.

## Verdict: partial

Partial: reported numbers only, no matched protocol.

## How to reproduce

Run the Windows bundle in scripts/windows/README.md on the same models.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/src.1lfw/20261120-full-log-gpu-format-review.md`: result file
- `results/src.1lfw/20261120-gpu-timing-source-addendum.md`: result file
- `results/src.1lfw/20261120-validation-audit.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-20_120000Z_bench-windows-bundle_0000000`
