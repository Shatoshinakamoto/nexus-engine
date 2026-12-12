# 2026-12-12_121256Z_nti-link-check_ddef509 — NTI-0: all GitHub repos in the owner's tool list exist

- **Date (UTC) / duration:** 2026-12-12T12:12:56Z / 5.3 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** ddef5092c28ce77b3bbd335dca93e2763644005d / not recorded
- **Area / components under test:** nti-link-check (scan test)
- **Machine:** cloud container

## What was tested and why

Checks that each of the 158 GitHub repositories named in the owner's Additionals.txt tool list (docs/research/data/nti-repo-list.txt) exists and is public, before the NTI plan relies on them.

## How it was run

git ls-remote https://github.com/<owner>/<repo> HEAD per repo, no credentials (GIT_TERMINAL_PROMPT=0), 12 workers, 30 s timeout each. Method sanity-checked beforehand: two made-up repo names fail as expected.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti_link_check.py docs/research/data/nti-repo-list.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_121256Z_nti-link-check_ddef509`
