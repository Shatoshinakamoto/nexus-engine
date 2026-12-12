# 2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79 — RTM-4 .nxm card CLI end to end

- **Date (UTC) / duration:** 2026-12-12T13:26:34Z / 0.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 3b0ff79b72a0cdd460a39fb87fd59d2000ac0250 / not recorded
- **Area / components under test:** runtime-nxmcard-cli (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-ollama synth -> nexus-fit --card model -> compile-nxm --fit-card -> nexus-fit --verify-card on .nxm; no-card and non-card refusals

## How it was run

tests/real/runtime/rtm4_nxm_card_cli.sh target/release (release builds of this commit)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3b0ff79b72a0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79`
