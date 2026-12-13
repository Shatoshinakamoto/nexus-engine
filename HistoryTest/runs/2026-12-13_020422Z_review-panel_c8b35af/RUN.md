# 2026-12-13_020422Z_review-panel_c8b35af — NTI-80 (resume): the 176 calls lost to the OOM kill, incl. all of arm (c) panel + second model

- **Date (UTC) / duration:** 2026-12-13T02:04:22Z / 6032.9 s
- **Requested by / task or thread:** NTI-80 review-panel study
- **Commit / branch / PR:** c8b35af5 / not recorded (test harness at 9f1508a8)
- **Area / components under test:** review-panel (eval test)
- **Machine:** cloud container

## What was tested and why

Completes run 2026-12-12_215335Z_review-panel_c8b35af, whose model server was OOM-killed at 01:57:55Z (see its note). Same items, same models, same runtime binary (sha256 prefix 3ce33f3b882cbd0d), same prompts and settings; the 784 answers that run got before the kill are reused unchanged (copied from its artifact answers.jsonl, errored lines removed), and only the 176 missing calls are made: 4 7B same-model merges and the 160 cross-model merges of arm (c). Then the whole study is scored again. Gate as before: panel >= +10 points found and <= +5 points false alarms vs one read on both sizes, found-gain 95% CI above 0, no missing answers.

## How it was run

nti80_review_panel.py run --phase panel (7B; resumes the 4 missing merge_same calls), run --phase merge --model 7B --panel-model 1.5B, run --phase merge --model 1.5B --panel-model 7B, then score. Greedy, temperature 0, seed 0, max_tokens 64, loopback runtime on port 11532.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 6032.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Copy items.jsonl + answers.jsonl (minus error lines) of the first run into a new folder, start nexus-runtime serve --models-dir DIR_WITH_BOTH_GGUFS --port 11532, then run the four commands in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run2/answers.jsonl`: other evidence
- `artifacts/run2/build_summary.json`: other evidence
- `artifacts/run2/items.jsonl`: other evidence
- `artifacts/run2/score.json`: other evidence
- `artifacts/run2/score.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_020422Z_review-panel_c8b35af`
