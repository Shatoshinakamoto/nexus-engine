# 2026-12-26_125700Z_runtime-ltx-sana_1c78f1d — LTX-E31 step 1 and LTX-E33: native Sana-Sprint engine against the authors' code, the job planner, and the whole workflow

- **Date (UTC) / duration:** 2026-12-26T12:57:00Z / 6600.0 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-E31 step 1, LTX-E33)
- **Commit / branch / PR:** 1c78f1da6ad6d345a35e5431c3037e4217b82a52 (plus uncommitted changes) / claude/project-thread-uc50h4
- **Area / components under test:** runtime-ltx-sana (bench test)
- **Machine:** cloud container

## What was tested and why

Whether the native Sana-Sprint engine paints the same picture as the authors' reference code in less time, whether the media job planner predicts its memory, whether faster packing of 8-bit and 4-bit weights keeps every byte, whether SentencePiece word lists of Hugging Face folders are split as Hugging Face does it, and whether the rest of the engine still passes the steps of ci.yml.

## How it was run

4 cores (Xeon, AVX-512, AMX), 15 GiB, no graphics card, CPU only. Models: sana-sprint-0.6b, vit-nsfw-image, qwen2.5-0.5b-instruct, gemma-2-2b-it (pinned in scripts/real/models.lock.json where listed there). Reference: diffusers 0.43.0, transformers 5.27.1, tokenizers 0.23.3, torch 2.16.0 (CPU), numpy 2.5.5, safetensors 0.8.0. Timing runs had the machine for themselves; sana-evidence.sh and sana-grid.sh (artifacts) hold the exact order. Then the steps of the workflow: format, lint, release build, real-model test, all tests (the runtime's in seven parts because the disk is small), the JavaScript, desktop, script and schema steps, the four end-to-end tiers and the live gateway test.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1,024 px, two steps: 26.2 s against 40.5 s for the reference (medians, reference with bf16 text) and 24.0 against 38.5 s (exact text); 512 px: 8.1 against 12.3 s and 7.0 against 14.3 s. From the same text states and noise 290 of 3,145,728 and 556 of 786,432 colour values differ, by 1. Memory 5.9 GiB loaded, 7.4 GiB at the peak. Planner law: at most 0.3 % off in memory and 0.4 to 13 % off in time for three pictures it was not fitted to. Converting Qwen 2.5 0.5B: q8_0 7.8 to 3.9 s, q4_0 7.7 to 4.8 s, same weights (convert-payload.jsonl; whole files differ in the similarity figures of the header). Server test 25 of 25. Word lists: 812 texts, 0 split differently. Workflow: 3,674 tests of the runtime, 2,507 of the other crates, 730 of the desktop core, 14 of the old desktop crates, 5 real-model tests, 341 script tests, 234 end-to-end checks; the JavaScript steps are listed without counts.

passed 7531, failed 0, skipped 172; duration 6600.0 s.

## Failures and analysis

Seven tests failed in the first pass and passed when run again alone: five stopped at the runtime's own free-disk floor (the disk of this container was nearly full), two are timing limits measured while a release build ran beside them (cap1352 p99, cap424 yield). No product fault. A script test asks that the roadmap census is up to date; it failed until the census was made again after the plan was updated, then all 341 passed. The picture from the prompt alone differs in details from the exact model, because the text model runs in 8 bits (32 dB at 1,024 px).

## Verdict: pass

Every check passes; the engine is faster than the reference at both sizes and equal to it from the same inputs.

## How to reproduce

docs/features/native-sana.md sections 4 and 8; scripts/research/ltx_e31_sana_reference.py, the example sana_sprint_probe, tests/real/production/live_media_sana.py. The workflow's steps: .github/workflows/ci.yml.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/boat-1024.png`: other evidence
- `artifacts/boat-512.png`: other evidence
- `artifacts/cat-1024x640.png`: other evidence
- `artifacts/sana-evidence.sh`: other evidence
- `artifacts/sana-fit.py`: other evidence
- `artifacts/sana-grid.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy.log`: log of the run
- `logs/dep-desktop-rust.log`: log of the run
- `logs/dep-nexus-desktop.log`: log of the run
- `logs/desktop-core.log`: log of the run
- `logs/doc.log`: log of the run
- `logs/e2e-tier1.log`: log of the run
- `logs/e2e-tier2.log`: log of the run
- `logs/e2e-tier3.log`: log of the run
- `logs/e2e-tier4.log`: log of the run
- `logs/gateway-proxy.log`: log of the run
- `logs/js-desktop-scripts-summary.txt`: log of the run
- `logs/lib.log`: log of the run
- `logs/real-model.log`: log of the run
- `logs/release-build.log`: log of the run
- `logs/rerun.log`: log of the run
- `logs/runtime-clippy.log`: log of the run
- `logs/runtime-summary.txt`: log of the run
- `logs/script-tests-after-census.log`: log of the run
- `logs/tests-0.log`: log of the run
- `logs/tests-120.log`: log of the run
- `logs/tests-160.log`: log of the run
- `logs/tests-200.log`: log of the run
- `logs/tests-40.log`: log of the run
- `logs/tests-80.log`: log of the run
- `logs/tests-other-crates.log`: log of the run
- `logs/wasi-timing-alone.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/chat-after.json`: result file
- `results/chat-before.json`: result file
- `results/compare.jsonl`: result file
- `results/convert-payload.jsonl`: result file
- `results/convert.jsonl`: result file
- `results/live-server.jsonl`: result file
- `results/paint.jsonl`: result file
- `results/plan-cells.jsonl`: result file
- `results/plan-fit.txt`: result file
- `results/reference.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/word-lists.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125700Z_runtime-ltx-sana_1c78f1d`
