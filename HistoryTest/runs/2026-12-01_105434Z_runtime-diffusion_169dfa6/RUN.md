# 2026-12-01_105434Z_runtime-diffusion_169dfa6 — NRT-7 multi-step diffusion through the image pipeline (unit + real SD 2.1-base)

- **Date (UTC) / duration:** 2026-12-01T10:54:34Z / 462.6 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-7)
- **Commit / branch / PR:** 169dfa6eec269629c4e61c29182da2a2dc9dae4a (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-diffusion (integration test)
- **Machine:** cloud container

## What was tested and why

The image routes now pick the multi-step SD 2 backend when a request asks for more than 8 steps, guidance, a negative prompt or a sampler; checks the backend choice, the named limits, and one real guided 12-step DDIM render through consent, prompt gate, output gate, mark and storage.

## How it was run

NEXUS_REAL_SD2_DIR=<models>/real/sd21-base; a test-only allow-all image classifier stands in for the classifier model (not installed in the cloud box); everything else is the real pipeline.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 462.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `169dfa6eec26` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105434Z_runtime-diffusion_169dfa6`
