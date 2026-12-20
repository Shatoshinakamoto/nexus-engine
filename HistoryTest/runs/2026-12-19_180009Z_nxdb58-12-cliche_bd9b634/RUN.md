# 2026-12-19_180009Z_nxdb58-12-cliche_bd9b634 — NXDB-58.12 cliche library retest on fitting tasks (accuracy rule)

- **Date (UTC) / duration:** 2026-12-19T18:00:09Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bd9b634a7a76726342e4e86f55540d398cf505d6 (plus uncommitted changes) / not recorded (test harness at bd9b634a7)
- **Area / components under test:** nxdb58-12-cliche (eval test)
- **Machine:** cloud container

## What was tested and why

Retest of EMB-12 / NXDB-58.12 (cliche edit library) only on cliche-shaped tasks, as the row asks, under the owner's 2026-12-13 accuracy rule: is a switchable cliche mode (pattern first, free rewrite when the test fails) more accurate than free rewriting with the same number of calls?

## How it was run

scripts/research/emb12_study.py (24 tasks, 16 cliche-shaped, selfcheck 24/24) against native nexus-runtime serve (Dec 12 build, NEXUS_MATVEC_POOL=rayon), Qwen2.5-Coder-1.5B-Instruct Q4_K_M, greedy; gated arms computed per task from the report: cliche-then-free (2 calls) vs free + one T=0.8 sample (2 calls).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Reproduces the 2026-12-09 study exactly: fitting tasks free 14/16, cliche 15/16, best3 15/16; gated cliche-then-free 16/16 vs free + one sample 15/16 (+1 task of 16, within noise); other tasks cliche 0/8 vs free 8/8, the model never answered none (0/24), so a cliche mode cannot tell by itself when a task fits.

passed 1, failed 0, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bd9b634a7a76` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/r15.json`: result file
- `results/res/r15.log`: result file
- `results/res/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_180009Z_nxdb58-12-cliche_bd9b634`
