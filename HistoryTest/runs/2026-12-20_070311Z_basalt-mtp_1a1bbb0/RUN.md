# 2026-12-20_070311Z_basalt-mtp_1a1bbb0 — BSL-PC-5: Qwen3.5-0.8B drafting rows, verify cost, batched prefill

- **Date (UTC) / duration:** 2026-12-20T07:03:11Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a1bbb08ab956a744ee538b150cc2daf032a9734 / not recorded
- **Area / components under test:** basalt-mtp (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

11 drafting rows vs base, 20 easy LCB problems, 3 reps; bsl4_verify_cost; NEXUS_BATCHED_FORWARD 0/1.

## How it was run

nexus_lcb.py gen and speed; fresh loopback runtime per row.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

660 of 660 completions identical. Medians vs base: mtp1 1.05, mtp1+32k 1.18, mtp2 1.06, mtp2+32k 1.25, mtp3 1.06, mtp3+32k 1.26, suffix+bucket+recurrent 1.08, chance3 0.98, chance3+32k 1.32, chance6 1.03, chance6+32k 1.37. Batched prefill 3.4-3.5x. Verify width 2/3/4 = 1.28/1.66/1.90x one token.

passed 14, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Measured on the owner's PC.

## How to reproduce

Check out commit `1a1bbb08ab95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bsl-pc-5.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_070311Z_basalt-mtp_1a1bbb0`
