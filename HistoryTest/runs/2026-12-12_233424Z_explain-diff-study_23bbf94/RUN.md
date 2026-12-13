# 2026-12-12_233424Z_explain-diff-study_23bbf94 — NTI-53 explain outline: mutation check of checked/assumed/unexplained marks (NTI-84 diff fa5f6c72)

- **Date (UTC) / duration:** 2026-12-12T23:34:24Z / 972.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 23bbf94f82d82453aa6fd11d5a497039e8f2540a / not recorded
- **Area / components under test:** explain-diff-study (eval test)
- **Machine:** cloud container

## What was tested and why

Outline marks of the nti53_explain_diff prototype on the real NTI-84/46 commit; one panic mutant per sampled changed Rust function (all checked + 10 seeded others) in nexus-catdb/nexus-redact; does any test fail, and is the named test among the failures

## How it was run

throw-away git worktree at fa5f6c72; cargo test -p nexus-catdb -p nexus-redact --no-fail-fast per mutant; file restored after each

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 972.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `23bbf94f82d8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/fa5f6c72.json`: other evidence
- `artifacts/fa5f6c72.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/mut-fa5f6c72.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_233424Z_explain-diff-study_23bbf94`
