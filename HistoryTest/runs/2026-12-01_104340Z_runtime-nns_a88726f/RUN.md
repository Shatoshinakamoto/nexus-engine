# 2026-12-01_104340Z_runtime-nns_a88726f — NNS-5 tests on the merged head of PR #414

- **Date (UTC) / duration:** 2026-12-01T10:43:40Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** a88726f550c0b10d8edb17f0e253c133aaea94a8 / 414
- **Area / components under test:** runtime-nns (integration test)
- **Machine:** cloud container

## What was tested and why

Post-merge check of the exact merged code (main moved several times during the merge; the last merge of main into the branch was only compile-checked before merging).

## How it was run

cargo test --release -p nexus-runtime --lib --test nns_gate --test nns_server --test nns_moe --test nns_nxn --test nns_recover --test runtime_integration --test cube_moe_batch

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

907 passed, 0 failed.

passed 907, failed 0, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a88726f550c0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nns5-postmerge.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_104340Z_runtime-nns_a88726f`
