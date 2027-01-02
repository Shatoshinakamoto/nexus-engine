# 2026-12-26_174500Z_runtime-ltx-studio_465aee1 — LTX batch 2: media recipes, the assistant's queue, Studio's gallery and stored files, room before a refusal, licence lis

- **Date (UTC) / duration:** 2026-12-26T17:45:00Z / 6600.0 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-E6, E7, E12, E13, E14, E15, E26, E34, D1, D2, X3, X4, X6)
- **Commit / branch / PR:** 465aee1825e15bddbd49a928ddd96323004c428d / claude/project-thread-uc50h4
- **Area / components under test:** runtime-ltx-studio (e2e test)
- **Machine:** cloud container

## What was tested and why

Whether media recipes, the assistant's queue and the Studio gallery make real pictures; whether dropping idle engines lets a large picture be made that was refused before; whether words from a chat model behind a short prompt help (E13); whether the licence list also holds for media models; whether stored files can be seen, opened and used again; whether an update waits for running work; and whether everything else still passes the steps of ci.yml.

## How it was run

4 cores (Xeon, AVX-512, AMX), 15.7 GiB, no graphics card, CPU only, loopback only. Models: sd-turbo, sana-sprint-0.6b, vit-nsfw-image, gemma-2-2b-it, qwen2.5-coder-1.5b-instruct q8_0. (1) e6-run.py: the program before the change and the new one, each with the hook on, asked for an SD-Turbo picture and then a 1,024 px Sana picture twice; a second scenario has a chat model and 2 GiB of ballast in the way. (2) E13: 48 prompts, each as typed, with details from Gemma 2 2B, and with three fixed words; SD-Turbo 512 px, two steps, seed 1; CLIP ViT-B/32 against the typed prompt. (3) nexus --media with the 1.5B model, seven requests (assistant-*.txt), every tool call answered with y by the script. (4) The window's code in Chromium with a stand-in for the desktop shell that passes calls to the real runtime (click.mts, steps*.mts). (5) The steps of ci.yml, the runtime's tests in seven parts because the disk is small. (6) The stored files card the same way, against a runtime with ten pictures from (3) and (4) (files-steps.mts). (1) and (2) ran on earlier commits of the same branch, before main's #602 was merged; (3), (4) and the whole of (5) on e3f193838; on the commit named here, which adds LTX-D2, X3, X4, X6 and main’s #606 and #592: format, clippy, release build, every JavaScript, window, script, shell-core and end-to-end step, the runtime's inner tests, the tests that failed before for lack of disk, and the tests #606 changed.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

(1) Before: the Sana picture is refused twice (503, 9.7 GiB free). Now: made in 64.2 s with loading, then 26.9 s; 6.5 GiB held. With a chat model in the way it is still refused, and with NEXUS_MEDIA_PLAN_FREE_MODELS=1 made in 56.9 s, then 28.7 s. (2) CLIP score typed 0.318, details 0.310 (difference -0.007, 95% interval -0.013 to -0.002, better 18, worse 30), fixed words 0.312 (-0.006, -0.011 to -0.002, better 22, worse 26): left out. (3) 7 of 7 requests ended in a fitting picture job in four steps. (4) A 512 px and a 1,024 px picture made from the gallery, the second 70 s after the question about tight memory; no console errors, no axe findings (WCAG 2.1 A and AA). (6) Ten of ten small pictures; one opened, handed to a recipe and to Chat; nothing fetched twice; no console errors, no axe findings. (5) Passed: runtime 3740; other crates 2567; desktop core 874; old desktop crates 14; real models 5; window and script packages (node) 1133; Python scripts 365; end-to-end 234; window smoke test 353. Repeated on the commit named here: inner runtime tests 1828, the nine test programs 122, nexus-distil 105, none failed. Format, clippy with -D warnings, release build, schema, coverage, language and marker checks: exit 0.

passed 9295, failed 0, skipped 176; duration 6600.0 s.

## Failures and analysis

Two stages. The whole workflow ran on commit e3f193838 (the batch on main's #602). While its runtime tests ran, stored files (LTX-D2), waiting updates (LTX-X6), two guide pages and main's #606 were added (commit 7b95aed5d), and the checks that these changes touch ran on it again (files merged-*.log and merged-summary.txt). Main's #592 came last (the commit of this run; no file of the runtime): format, clippy and tests of nexus-federation, all window, script and end-to-end steps ran once more.
On e3f193838, 10 of the runtime's tests failed: three in desktop_routes, one each in desktop_tasks_server, fuse_native, lora_native, native_backends and passive_server, and two in runtime_integration. This computer had 5 to 16 GiB of free disk at that time, because the test programs themselves need about 6 GiB; the runtime refuses jobs that would leave less than 10 GiB, and conversions below 16 GiB. Six messages name the free-space floor; four show only the refusal (422 or a failed job). With 25 GiB free all of these test programs passed on 7b95aed5d: see merged-failed.log. Nothing was changed for them.
In the first run of the Studio's stored files, "Ask about this" added the picture to Chat twice. Fixed before the run that is archived here.
The first GitHub run of the pull request (51963995672, an older commit) failed in one end-to-end job: two checks installed the pinned Rust release at the same moment. ci.yml now installs it before the checks start. That step itself has not run on GitHub yet.

## Verdict: pass

Every check passes, the three measurements decide what is on, and the feature that did not help is not in the code.

## How to reproduce

docs/features/media-recipes.md, media-assistant-queue.md, studio-recipes.md and docs/roadmap/LTX-CONCEPTS-PLAN.md section 6.6; the scripts in artifacts/. The workflow's steps: .github/workflows/ci.yml.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/assistant-run.py`: other evidence
- `artifacts/click.mts`: other evidence
- `artifacts/e13-filt.py`: other evidence
- `artifacts/e13-paint.py`: other evidence
- `artifacts/e13-prompts.txt`: other evidence
- `artifacts/e13-rewrite.py`: other evidence
- `artifacts/e13-score.py`: other evidence
- `artifacts/e13-sheet.jpg`: other evidence
- `artifacts/e6-run.py`: other evidence
- `artifacts/files-1-list.jpg`: other evidence
- `artifacts/files-2-open.jpg`: other evidence
- `artifacts/files-3-change.jpg`: other evidence
- `artifacts/files-4-chat.jpg`: other evidence
- `artifacts/files-steps.mts`: other evidence
- `artifacts/steps.mts`: other evidence
- `artifacts/steps2.mts`: other evidence
- `artifacts/studio-1-gallery.jpg`: other evidence
- `artifacts/studio-2-form.jpg`: other evidence
- `artifacts/studio-3-queued.jpg`: other evidence
- `artifacts/studio-4-result.jpg`: other evidence
- `artifacts/studio-5-large.jpg`: other evidence
- `artifacts/studio-6-question.jpg`: other evidence
- `artifacts/studio-7-large-result.jpg`: other evidence
- `artifacts/updates-switches.jpg`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/assistant-1.txt`: log of the run
- `logs/assistant-2.txt`: log of the run
- `logs/assistant-3.txt`: log of the run
- `logs/assistant-4.txt`: log of the run
- `logs/assistant-5.txt`: log of the run
- `logs/assistant-6.txt`: log of the run
- `logs/assistant-7.txt`: log of the run
- `logs/dep-desktop-rust.log`: log of the run
- `logs/dep-nexus-desktop.log`: log of the run
- `logs/desktop-core.log`: log of the run
- `logs/e2e-tier1.log`: log of the run
- `logs/e2e-tier2.log`: log of the run
- `logs/e2e-tier3.log`: log of the run
- `logs/e2e-tier4.log`: log of the run
- `logs/e6-new-chat-allowed.log`: log of the run
- `logs/e6-new-chat.log`: log of the run
- `logs/e6-new-engine.log`: log of the run
- `logs/e6-old-engine.log`: log of the run
- `logs/files-click.log`: log of the run
- `logs/gateway-proxy.log`: log of the run
- `logs/js-desktop-scripts-summary.txt`: log of the run
- `logs/merged-clippy.log`: log of the run
- `logs/merged-distil.log`: log of the run
- `logs/merged-failed.log`: log of the run
- `logs/merged-federation.log`: log of the run
- `logs/merged-lib.log`: log of the run
- `logs/merged-release.log`: log of the run
- `logs/merged-summary.txt`: log of the run
- `logs/other-crates.log`: log of the run
- `logs/real-models.log`: log of the run
- `logs/runtime-doc.log`: log of the run
- `logs/runtime-lib.log`: log of the run
- `logs/runtime-summary.txt`: log of the run
- `logs/runtime-tests-0.log`: log of the run
- `logs/runtime-tests-120.log`: log of the run
- `logs/runtime-tests-160.log`: log of the run
- `logs/runtime-tests-200.log`: log of the run
- `logs/runtime-tests-40.log`: log of the run
- `logs/runtime-tests-80.log`: log of the run
- `logs/studio-click.log`: log of the run
- `logs/studio-runtime.log`: log of the run
- `logs/ui-smoke.log`: log of the run
- `logs/ui-tests.log`: log of the run
- `logs/workspace-summary.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/assistant-runs.txt`: result file
- `results/e13-details.jsonl`: result file
- `results/e13-free.jsonl`: result file
- `results/e13-pairs.json`: result file
- `results/e13-scores.json`: result file
- `results/e6-rows.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174500Z_runtime-ltx-studio_465aee1`
