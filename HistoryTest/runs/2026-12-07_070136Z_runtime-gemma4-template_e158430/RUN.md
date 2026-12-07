# 2026-12-07_070136Z_runtime-gemma4-template_e158430 — Gemma 4: tokenizer unit tests + real E2B native test after the template-following chat prompt

- **Date (UTC) / duration:** 2026-12-07T07:01:36Z / 5.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e158430b253700ea4969bb769ee0df44abef6395 / not recorded
- **Area / components under test:** runtime-gemma4-template (integration test)
- **Machine:** cloud container

## What was tested and why

tokenizer unit tests (new gemma4_turns_follow_a_template_without_an_empty_thought_channel) and the real Gemma 4 E2B GGUF test (completion + chat answer) with the reply opened as the GGUF's own template writes it

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 5.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e158430b2537` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070136Z_runtime-gemma4-template_e158430`
