# 2026-12-12_215730Z_skills-import_1dd1e7a — NTI-26 skill import gate: 4 real collections at pinned commits

- **Date (UTC) / duration:** 2026-12-12T21:57:30Z / 16.6 s
- **Requested by / task or thread:** Finish agent roster follow-ups
- **Commit / branch / PR:** 1dd1e7a6a756ca88563cd277f88385200b806c66 / not recorded
- **Area / components under test:** skills-import (integration test)
- **Machine:** cloud container

## What was tested and why

Every SKILL.md of anthropics/skills, vercel-labs/agent-skills, kepano/obsidian-skills and K-Dense-AI/claude-scientific-skills imports with nexus-catdb skills import (gate: 100%, no per-file errors).

## How it was run

scripts/research/nti26_skill_import_gate.sh OUT (clones at pinned commits, imports into scratch catdb)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 16.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1dd1e7a6a756` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/output/anthropics.json`: finished project after the run
- `projects/output/obsidian.json`: finished project after the run
- `projects/output/scientific.json`: finished project after the run
- `projects/output/summary.tsv`: finished project after the run
- `projects/output/vercel.json`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215730Z_skills-import_1dd1e7a`
