# 2026-12-08_103500Z_unx-det03-fixtures_03f9700 — DET-03 real-file fixtures for vocoder + audio codec; nexus-detect tests and verifiers

- **Date (UTC) / duration:** 2026-12-08T10:35:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 03f97000f9d88c944947289bc04846cbf7cef835 / not recorded
- **Area / components under test:** unx-det03-fixtures (unit test)
- **Machine:** cloud container

## What was tested and why

The last two page-04 section-5 families (HiFi-GAN-style vocoder, neural audio codec) were only table-confirmed. Real safetensors headers were fetched header-only at pinned revisions (BigVGAN ryota-komatsu/bigvgan@67f33817, MIT; DAC descript/dac_16khz@7c2fc5e7) and wired into the fingerprint and rule-pack tests.

## How it was run

python3 -I scripts/unx-fetch-headers.py --only <id>; cargo test -p nexus-detect; scripts/verify-det03-requirements.py; scripts/unx-qa02-evaluate.py (Python mirror gained vocoder/codec).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-detect: 198 tests passed, 0 failed (fingerprints, rule pack v1 with 32 fixtures). Both new fixtures fire exactly their fingerprint: vocoder mel_bins 80, codec 12 codebooks. verify-det03 35/35. QA-02 mirror: task 16/16, role 32/32, modality 32/32, compat 6/6, 0 confident wrong.

passed 200, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-detect && python3 -I scripts/verify-det03-requirements.py && python3 -I scripts/unx-qa02-evaluate.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/all.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_103500Z_unx-det03-fixtures_03f9700`
