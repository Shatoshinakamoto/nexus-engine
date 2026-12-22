# 2026-12-22_114210Z_site_2399a3a — Site and docs checks after generating the proxy route list on the home page

- **Date (UTC) / duration:** 2026-12-22T11:42:10Z / 48.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2399a3a0836ed99f9144e61439c7da23a375d001 / PR-528
- **Area / components under test:** site (integration test)
- **Machine:** cloud container

## What was tested and why

The checks that the CI jobs 'TypeScript build & tests' (scope coverage audit) and 'E2E suite validation' (Python unit tests, including the master roadmap inventory) run on docs and the site, plus the site's own checks, after the home page's proxy route list became a generator block and main was merged.

## How it was run

Cloud container, branch claude/project-thread-y2fgpw. One shell command chain; each tool exits non-zero on a problem.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 173, failed 0, skipped 6 (tests); exit code 0; duration 48.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the command in command.txt from the repository root after node site/tools/build.mjs.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114210Z_site_2399a3a`
