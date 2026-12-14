# 2026-12-14_051151Z_hf-mirror-nti126_4889e70 — NTI-126: nexus get and search through a Hugging Face mirror

- **Date (UTC) / duration:** 2026-12-14T05:11:51Z / 5.9 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 4889e70223e35f8fa7b3bca8989cddf89b6854fe (plus uncommitted changes) / not recorded
- **Area / components under test:** hf-mirror-nti126 (e2e test)
- **Machine:** cloud container

## What was tested and why

HF_ENDPOINT=https://hf-mirror.com: download of a real GGUF with the SHA-256 checked against huggingface.co's own LFS oid, word search through the mirror, and refused mirror values (IP literal, LM Studio proxy, http).

## How it was run

scripts/research/nti126_mirror_gate.py with the debug nexus binary, throwaway HOME, no terminal.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --bin nexus (claude-rust); python3 -I scripts/research/nti126_mirror_gate.py --out OUT

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/out/1-mirror-get.log`: other evidence
- `artifacts/out/2-mirror-search.log`: other evidence
- `artifacts/out/3-http.log`: other evidence
- `artifacts/out/3-ip.log`: other evidence
- `artifacts/out/3-lmstudio.log`: other evidence
- `artifacts/out/summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_051151Z_hf-mirror-nti126_4889e70`
