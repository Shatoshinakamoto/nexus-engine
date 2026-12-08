# 2026-12-08_040726Z_fourth-mode-caps_34f9a78 — FM-V evidence: Domains IX-X base ids 340/376/382/399 and 114 profile rows, all TEST_FILES

- **Date (UTC) / duration:** 2026-12-08T04:07:26Z / 1140.4 s
- **Requested by / task or thread:** Claude (fourth mode IX-X thread)
- **Commit / branch / PR:** 34f9a78aff438c34c75c310633a08765d1eb3ca9 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth mode contract test file in scripts/fourth_mode_cap_evidence.py TEST_FILES, including the new IX-X hoare, slices, profiles and real-model files (real models: Qwen2.5-Coder-1.5B / Qwen2.5-0.5B GGUF Q8_0, nli-MiniLM2-L6-H768, pinned in scripts/real/models.lock.json)

## How it was run

cargo test per file, one thread each; the real-model file in --release with NEXUS_REAL_MODELS

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 623, failed 1, skipped 0 (tests); exit code 101; duration 1140.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

fetch the pinned models with scripts/real/fetch_models.py, then run command.txt from the repository root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_040726Z_fourth-mode-caps_34f9a78`
