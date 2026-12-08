# 2026-12-08_083806Z_unx-sec08-c2pa-live_a084491 — SEC-08 C2PA on real picture, clip and speech + independent verifier (7/7)

- **Date (UTC) / duration:** 2026-12-08T08:38:06Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** a084491e8d795f6b6993753990bd2682bae2e51a / not recorded
- **Area / components under test:** unx-sec08-c2pa-live (e2e test)
- **Machine:** cloud container

## What was tested and why

A -F c2pa runtime stores a real SD 2.1 picture (PNG), a Text2Video-Zero clip (GIF) and a VITS speech clip (WAV) with signed C2PA manifests; our reader and an independent implementation (encypher-c2pa, offline) validate them; one flipped media byte breaks the binding; bad/unknown ids refused; key 0600.

## How it was run

tests/real/production/live_c2pa_outputs.py with target/release/nexus-runtime (-F c2pa) and scripts/real/c2pa_verify (encypher-c2pa =1.10.0, default features off).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7/7. All three: validation Valid, only status signingCredential.untrusted (local identity, expected), c2pa.created + trainedAlgorithmicMedia, NEXUS assertion present, ES256. Independent: integrity valid, signature valid, hard_binding match for PNG/GIF/WAV; tampered copies: hard_binding mismatch, Invalid. Traversal id 400, unknown 404, key mode 0600.

passed 7, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Every check passed; trust is untrusted by design (local certificate).

## How to reproduce

cargo build --release -p nexus-runtime -F c2pa; (cd scripts/real/c2pa_verify && cargo build --release); python3 -I tests/real/production/live_c2pa_outputs.py --bin target/release/nexus-runtime --image-models <sd21-base + safety> --speech-models <vits + safety> --verifier <nexus-c2pa-verify> --work <dir>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/c2_run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/c2_summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_083806Z_unx-sec08-c2pa-live_a084491`
