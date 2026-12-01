# 2026-12-01_103155Z_runtime-nns_cad580d — NNS-5 runtime tests on main with PR #415 (batched gated FFN)

- **Date (UTC) / duration:** 2026-12-01T10:31:55Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** cad580d3c6cb3167f1b4cd9857a05975b81d1d0f / 414
- **Area / components under test:** runtime-nns (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check after main gained PR #415, which routes gated batched prefill through run_dense_mlp_block (now including pred/lpred).

## How it was run

cargo test --release -p nexus-runtime --lib --test nns_gate --test nns_server --test nns_moe --test nns_nxn --test nns_recover --test runtime_integration --test cube_moe_batch

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

901 passed, 6 ignored, 0 failed.

passed 901, failed 0, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `cad580d3c6cb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nns5-merge3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_103155Z_runtime-nns_cad580d`
