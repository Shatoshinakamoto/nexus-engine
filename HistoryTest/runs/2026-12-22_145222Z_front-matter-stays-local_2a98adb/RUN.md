# 2026-12-22_145222Z_front-matter-stays-local_2a98adb — Front matter: document text never reaches a proxy or a redirect target

- **Date (UTC) / duration:** 2026-12-22T14:52:22Z / 0.9 s
- **Requested by / task or thread:** NTI-152 thread
- **Commit / branch / PR:** 2a98adbb87e899b3f7d8570fb90bd73854b820bb / not recorded
- **Area / components under test:** front-matter-stays-local (integration test)
- **Machine:** cloud container

## What was tested and why

Privacy regression test after the finding that nexus-docconv --front-matter obeyed proxy variables and followed redirects. Both cases were first confirmed on the converter built before the fix, and two of the three tests fail on the old code.

## How it was run

The real nexus-docconv runs as a child process with all proxy variables set and NO_PROXY removed, or against an endpoint that answers 302, 307 and 308. Loopback listeners record every byte.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0; exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2a98adbb87e8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_145222Z_front-matter-stays-local_2a98adb`
