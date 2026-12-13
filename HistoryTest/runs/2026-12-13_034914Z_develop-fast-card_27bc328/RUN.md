# 2026-12-13_034914Z_develop-fast-card_27bc328 — Speed up card real flow with the agent's cargo check (fast_kit::AGENT_CHECK)

- **Date (UTC) / duration:** 2026-12-13T03:49:14Z / 26.2 s
- **Requested by / task or thread:** NTI-44
- **Commit / branch / PR:** 27bc3285250467a16cddc125fd793ca8126bca6b (plus uncommitted changes) / not recorded
- **Area / components under test:** develop-fast-card (e2e test)
- **Machine:** cloud container

## What was tested and why

NTI-41 real flow after the card started passing --check [cargo,check,--offline] to the agent (NTI-44 finding): scan, port (MOCK scripted model), sandboxed check, verify, enable declined/allowed, disable.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 26.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `27bc32852504` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_034914Z_develop-fast-card_27bc328`
