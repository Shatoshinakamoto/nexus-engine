# 2026-12-13_024400Z_front-matter_d274c8b — NTI-105 final gate: grounded front matter, Qwen2.5-7B, fresh 40-document set 2

- **Date (UTC) / duration:** 2026-12-13T02:44:00Z / 2100.0 s
- **Requested by / task or thread:** NTI-105 (thread Finish document and catdb follow-ups)
- **Commit / branch / PR:** d274c8bd / not recorded
- **Area / components under test:** front-matter (eval test)
- **Machine:** cloud container

## What was tested and why

Plan row NTI-105 gate: at least 90% field accuracy on at least 40 held-out converter outputs with zero ungrounded values, documents never leave the machine. Set 2 (tests/fixtures/nti105/heldout2.py, b01..b40) was written after the set-1 runs and never used for prompt changes; this is the gate.

## How it was run

nexus-docconv --front-matter (prompt v2 + first-heading title fallback, commit d274c8bd) on 40 documents rendered by pandoc/LibreOffice (14 docx, 8 odt, 9 pdf, 9 html) in 9 languages; model qwen2.5-7b-instruct-q4_k_m (sha256 65b8fcd9...1423, Apache-2.0) served by nexus-runtime on loopback; temperature 0. Gate script scripts/research/nti105_front_matter_gate.py --set 2 scores six fields against gold, checks every kept value against the document independently, and checks four non-loopback endpoints are refused.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Overall 86.67% (title 87.5, authors 65.0, date 90.0, type 90.0, organisation 87.5, language 100). Ungrounded values 0. Values dropped by grounding 4. Non-loopback endpoints refused 4/4 (exit 64). Mean 52.4 s per document on 4 CPU cores (the mutation check of NTI-108 ran beside it).

passed 0, failed 1, skipped not counted; duration 2100.0 s.

## Failures and analysis

Gate (a) NOT met: 86.7% < 90%. Authors is the weak field (13 of 40 wrong): the model leaves out the signer of press releases and memos (8 empty lists), keeps honorifics (Dr., Arch.), and once merges a name with the company. Some misses are strict scoring ("Dr. Irene Vasquez" vs "Irene Vasquez"). Not tuned on this set (it would stop being held out).

## Verdict: fail

Gate (a) failed, (b) and (c) passed.

## How to reproduce

Build: cargo build --release -p nexus-runtime --features docconv --bin nexus-docconv --bin nexus-runtime; serve the model: nexus-runtime serve --models-dir DIR --port P, POST /v1/nexus/offline {offline_mode:false}; run: python3 scripts/research/nti105_front_matter_gate.py --set 2 --docconv target/release/nexus-docconv --model qwen2.5-7b-instruct-q4_k_m --endpoint http://127.0.0.1:P --work NEWDIR --out OUT.json

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-7b-v2-set2.json`: result file
- `results/summary-set2.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_024400Z_front-matter_d274c8b`
