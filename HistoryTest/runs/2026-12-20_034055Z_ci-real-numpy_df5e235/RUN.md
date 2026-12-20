# 2026-12-20_034055Z_ci-real-numpy_df5e235 — CAP-376 real-model test with the hash-locked numpy venv (CI fix)

- **Date (UTC) / duration:** 2026-12-20T03:40:55Z / not recorded
- **Requested by / task or thread:** Sync repos and fix CI with local runs
- **Commit / branch / PR:** df5e235fbe446afb407c04fc5e082be9d1a7dc0b (plus uncommitted changes) / not recorded
- **Area / components under test:** ci-real-numpy (integration test)
- **Machine:** cloud container

## What was tested and why

GitHub Rust job on df5e235f failed only in fourth_mode_ix_x_real CAP-376 (ModuleNotFoundError: numpy on the runner). Checks the fix: venv from scripts/real/requirements-ci.lock.txt passed as NEXUS_PYTHON.

## How it was run

python3 -m venv /tmp/real-py; pip install --require-hashes -r scripts/real/requirements-ci.lock.txt; NEXUS_PYTHON=/tmp/real-py/bin/python NEXUS_REAL_MODELS=<models dir with nli-minilm2-l6-h768 from fetch_models.py> cargo test --release -p nexus-runtime --test fourth_mode_ix_x_real cap376

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed, 0 failed (38.6 s). ci.yml parses as YAML.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the replay script in artifacts/ after fetching the NLI model.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cap376-replay.sh`: other evidence
- `artifacts/real-py-freeze.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cap376-run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_034055Z_ci-real-numpy_df5e235`
