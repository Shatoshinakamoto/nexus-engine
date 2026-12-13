# 2026-12-12_215335Z_review-panel_c8b35af — NTI-80: review panel vs one read on 40 planted bugs + 40 controls (Qwen2.5-Coder 1.5B and 7B, native runtime)

- **Date (UTC) / duration:** 2026-12-12T21:53:35Z / 14649.4 s
- **Requested by / task or thread:** NTI-80 review-panel study
- **Commit / branch / PR:** c8b35af5 / not recorded (test harness at 9f1508a8)
- **Area / components under test:** review-panel (eval test)
- **Machine:** cloud container

## What was tested and why

Does a review panel (three focused passes + merge, gstack idea) find more planted bugs than one plain read, at no more than 5 points more false alarms, with small local models on the NEXUS native runtime? Gate from docs/research/nti-items/09 section 3: panel >= +10 points found, <= +5 points false alarms, on both sizes (plus: the found gain's 95% paired-bootstrap interval must exclude 0, and no missing answers).

## How it was run

Items: HumanEval (MIT, sha256 b796127e...) reference solutions; functions with >= 6 code lines; one planted bug per function from five operators (off-by-one, flipped comparison, wrong variable, dropped guard, swapped arguments), kept only when the problem's own tests FAIL in the sandbox (unshare -rn, python3 -I, empty env, rlimits); controls are the same functions unchanged and pass their tests. Code shown with line numbers after ast.unparse (control and mutant formatted the same). Models: Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF q8_0 (rev f86cb2c1, sha256 507de590...) and Qwen/Qwen2.5-Coder-7B-Instruct-GGUF q4_k_m (rev 13fb94bf, sha256 509287f7...), Apache-2.0, served by nexus-runtime (release binary built from the c8b35af5 tree, sha256 prefix 3ce33f3b882cbd0d; later runtime changes before HEAD are Gemma 3n and the SPM tokenizer fix, which Qwen's BPE path does not use) on loopback port 11532, prefix cache on (server default). One greedy sample per call (temperature 0, seed 0, max_tokens 64); answer line first. Arms: (a) one read; (b) three focused passes + merge by the same model; (c) the same passes merged by the other coder size. Found = final answer names the planted line +-1; exact = the planted line itself; false alarm = any line claimed on a control. Chance floor = share of code lines within +-1 of the bug.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 14649.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Start: nexus-runtime serve --models-dir DIR_WITH_BOTH_GGUFS --port 11532. Then: python3 -I scripts/research/nti80_review_panel.py all --humaneval HumanEval.jsonl.gz --out NEWDIR --n 40 --seed 80 --endpoint http://127.0.0.1:11532 --small qwen2.5-coder-1.5b-instruct-q8_0 --large qwen2.5-coder-7b-instruct-q4_k_m

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run1/answers.jsonl`: other evidence
- `artifacts/run1/build_summary.json`: other evidence
- `artifacts/run1/items.jsonl`: other evidence
- `artifacts/run1/score.json`: other evidence
- `artifacts/run1/score.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215335Z_review-panel_c8b35af`
