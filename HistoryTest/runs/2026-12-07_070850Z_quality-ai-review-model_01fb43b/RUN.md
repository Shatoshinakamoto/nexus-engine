# 2026-12-07_070850Z_quality-ai-review-model_01fb43b — AI security review prompt on a real native model (Gemma 4 E2B Q4_0, nexus-runtime, cloud CPU)

- **Date (UTC) / duration:** 2026-12-07T07:08:50Z / 391.0 s
- **Requested by / task or thread:** QAH-13
- **Commit / branch / PR:** 01fb43bcc53eaf7c6a4bff7237e204faf4ad541b (plus uncommitted changes) / not recorded
- **Area / components under test:** quality-ai-review-model (eval test)
- **Machine:** cloud container

## What was tested and why

QAH-13: the Develop Quality 'Start AI review' prompt (nexus-develop audit prompt --kind=security on a small Python demo with real gitleaks/semgrep/bandit SARIF findings appended exactly as DevelopQuality.tsx does) sent to a real model through the native NEXUS runtime (no Ollama/llama.cpp). Checks: the model answers in the asked format, uses only the given findings, does not invent CVE ids, proposes re-running the tools as checks.

## How it was run

nexus-runtime run gemma-4-E2B-it-Q4_0.gguf (sha256 8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52, fetch id gemma-4-e2b-it-gguf, apache-2.0) --chat --temp 0 --seed 7 --max-tokens 900 --json. Prompt 1117 tokens. The fake GitHub token in the demo is redacted to ghp_REDACTED in the prompt sent and in the archive.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Answered in the asked structure: what was / was not looked at (lists SQL, tar/zip, verify=False, weak hashes, dependency audit as not covered), a 5-row findings table (CWE-798, CWE-78, CWE-502 x2, CWE-259; file:line and fixes match the SARIF), then ordered next steps each with a confirming re-run of gitleaks/semgrep/bandit. No CVE ids invented. TTFT 200 s (prefill token by token), 2.31 tok/s, stopped at the 900-token limit inside step 3. Mistakes: CWE-798 mapped to OWASP A04 (A07:2021 lists CWE-798); bandit B403/B301 rows merged; severity labels are the model's own.

passed not counted, failed not counted, skipped not counted; duration 391.0 s.

## Failures and analysis

none blocking; answer cut at max-tokens (finish_reason length)

## Verdict: pass

No reason recorded.

## How to reproduce

cargo build --release -p nexus-runtime; cd claude-rust && cargo build --bin nexus-develop; target/debug/nexus-develop audit prompt --root=DEMO --kind=security plus audit findings --json lines; bash artifacts/run_model.sh MODEL prompt.txt 900

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run_model.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/qah13_err.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/diff.patch`: unified diff from the test project (input) to the finished project (output)
- `projects/input/qah13_findings.json`: test project as it was given to the test
- `projects/input/qah13_prompt.txt`: test project as it was given to the test
- `projects/output/qah13_answer.md`: finished project after the run
- `projects/output/qah13_out.json`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070850Z_quality-ai-review-model_01fb43b`
