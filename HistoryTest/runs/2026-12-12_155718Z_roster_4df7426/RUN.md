# 2026-12-12_155718Z_roster_4df7426 — NTI-12: agency_agents_sync.py refusal tests and manifest verify of the pinned roster

- **Date (UTC) / duration:** 2026-12-12T15:57:18Z / 0.3 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-12)
- **Commit / branch / PR:** 4df7426ccc42379833059a49aba9d701874b4464 / not recorded
- **Area / components under test:** roster (unit test)
- **Machine:** cloud container

## What was tested and why

The roster sync tool's controls: allow-listed files only (installers, scripts, README, integrations never copied), whole-sync refusal on bidi-override or Unicode tag characters, links, .. paths, over-cap files, unsafe division names, a missing divisions.json, and bad --ref values (9 unit tests, in-memory archives, no network). Then verify re-hashes the 285 vendored files against third_party/agency-agents.UPSTREAM.json.

## How it was run

Python 3 standard library only, isolated mode (-I), bytecode writing off. No network: the bad-ref tests return before any git call.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I -m unittest discover -s scripts/vendor -p 'test_*.py' -v; python3 -I scripts/vendor/agency_agents_sync.py verify

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_155718Z_roster_4df7426`
