# 2026-12-02_012731Z_runtime_47ba8a6 — nexus-runtime + nexus-ollama regression after SmolVLM and Qwen2-VL

- **Date (UTC) / duration:** 2026-12-02T01:27:31Z / 132.5 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-5)
- **Commit / branch / PR:** 47ba8a6907025ac86e5e30c4235e7e94f6ccdb5e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Full release test suites of nexus-runtime and nexus-ollama after the NRT-5 vision changes (projector allow-list, per-picture token counts, M-RoPE, rope_shift in InferenceState, new chat renderers). SmolVLM real test included; Qwen2-VL real tests are archived separately.

## How it was run

cargo test --release on 4 vCPU; real-model tests without their env vars skip.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1032, failed 2, skipped 4 (tests); exit code 101; duration 132.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `47ba8a690702` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_012731Z_runtime_47ba8a6`
