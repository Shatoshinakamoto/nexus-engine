# 2026-12-12_173719Z_guard-model_81e6453 — NXDB-9c guard_model unit tests (Qwen3Guard template, category parse, caps, digest)

- **Date (UTC) / duration:** 2026-12-12T17:37:19Z / 0.0 s
- **Requested by / task or thread:** Design the new database LLM architecture (NXDB-9c)
- **Commit / branch / PR:** 81e645326d3867b2b2e5354a395d7ea564dfff95 (plus uncommitted changes) / not recorded
- **Area / components under test:** guard-model (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of crates/nexus-runtime/src/guard_model.rs: the Qwen3Guard prompt renderer matches the model's Jinja chat template on 10 fixture cases (tests/fixtures/qwen3guard_template_cases.json, rendered by jinja2 3.1.6 in a sandbox), category names parse from an allow-list only, input caps and target-turn rules refuse bad requests, the request digest is stable.

## How it was run

Release test binary built from the tree committed as 81e645326 (no source change since), filtered to guard_model::tests.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `81e645326d38` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_173719Z_guard-model_81e6453`
