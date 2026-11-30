# 2026-11-30_204346Z_credits_f957aba — Credits, NOTICE, CITATION.cff and references.bib checks

- **Date (UTC) / duration:** 2026-11-30T20:43:46Z / 0.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f957aba7ad16e532cd772dc9565aa9aeb305f650 / not recorded
- **Area / components under test:** credits (manual test)
- **Machine:** cloud container

## What was tested and why

Checks the new credit and citation files: CITATION.cff against the official CFF 1.2.0 JSON schema, references.bib keys and braces, local links in CREDITS.md and docs, the third_party llama.cpp licence byte-identical to upstream, Attribution headers present in 7 source files, ggml copyright in NOTICE.

## How it was run

python3 -I check_credits.py with the CFF schema and the upstream llama.cpp LICENSE fetched 2026-11-30

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f957aba7ad16` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/check_credits.py`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_204346Z_credits_f957aba`
