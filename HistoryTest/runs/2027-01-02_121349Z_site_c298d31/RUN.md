# 2027-01-02_121349Z_site_c298d31 — Whole engine site on main of 2027-01-02

- **Date (UTC) / duration:** 2027-01-02T12:13:49Z / 289.9 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** c298d315573f3d0b51b1a1ee22be95a7e12d7f53 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Tool tests, links, page rules, labs, links to the other sites, coverage, and every page in Chromium at desktop and phone size.

## How it was run

Built site served locally with its production headers; Chromium.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 68, failed 0, skipped 0 (tests); exit code 0; duration 289.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c298d315573f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_121349Z_site_c298d31`
