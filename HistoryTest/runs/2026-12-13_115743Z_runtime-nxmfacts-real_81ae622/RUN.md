# 2026-12-13_115743Z_runtime-nxmfacts-real_81ae622 — PRC-39b real SmolLM2-135M .nxm vs .nexus fit facts

- **Date (UTC) / duration:** 2026-12-13T11:57:43Z / 0.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 81ae622d3b14684d0c3fc772e445a1251aaab424 / not recorded
- **Area / components under test:** runtime-nxmfacts-real (integration test)
- **Machine:** cloud container

## What was tested and why

SmolLM2-135M-Instruct BF16 safetensors compiled with compile-nxm --policy q8_0 (no card); nexus-fit facts of the .nxm must equal those of smol-q8.nexus, whose resident bytes equal the engine after a real load (run 2026-12-12_130957Z). Model files not committed.

## How it was run

nexus-fit --json --bw-gbs 30 smol-q8.nexus smol-q8.nxm; compare resident, active, kv, params

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `81ae622d3b14` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_115743Z_runtime-nxmfacts-real_81ae622`
