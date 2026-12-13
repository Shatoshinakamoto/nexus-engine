# 2026-12-13_040459Z_client-matrix-nti99_9a2f6a5 — NTI-99 chat cell, attempt 2: Gemini CLI through router9 to the native 1.5B, model named directly, 25-minute timeout

- **Date (UTC) / duration:** 2026-12-13T04:04:59Z / 266.3 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 9a2f6a504d0286ad9db027ca361a4dcbcce7a775 (plus uncommitted changes) / not recorded
- **Area / components under test:** client-matrix-nti99 (e2e test)
- **Machine:** cloud container

## What was tested and why

Second attempt of the direct-name chat cell of run 2026-12-13_034541Z_client-matrix-nti99_9a2f6a5, which timed out after 480 s. Gemini CLI 0.73.0 sends about 49 KB per request for a non-Gemini model name (30k-character system prompt + 15 tool declarations, roughly 12k tokens); this checks whether the native 1.5B on 4 vCPUs answers at all when given enough time. Pass = the CLI printed an answer and exited 0. The alias cell is not repeated: it is refused by the locked child-safety check (see that run's note).

## How it was run

Same router9 (127.0.0.1:20201, provider rt = nexus-runtime 127.0.0.1:11532, max_output_tokens 4096) and runtime as attempt 1; nti28_client_matrix.py --clients gemini-cli --cells chat --timeout 1500.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 266.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

As run 2026-12-13_034541Z_client-matrix-nti99_9a2f6a5, then cell.sh OUTDIR (in the artifact).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/arch/logs-direct-name/gemini-cli-router9-runtime-direct-chat.log`: other evidence
- `artifacts/arch/matrix.jsonl`: other evidence
- `artifacts/arch/router9.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_040459Z_client-matrix-nti99_9a2f6a5`
