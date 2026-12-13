# 2026-12-13_023242Z_client-matrix-nti99_277c4ab — NTI-99 protocol cells: Gemini CLI 0.73.0 through router9's Gemini surface

- **Date (UTC) / duration:** 2026-12-13T02:32:42Z / 2.7 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations)
- **Commit / branch / PR:** 277c4ab05cf44622da075d017f5b2ec23cccae6b / not recorded
- **Area / components under test:** client-matrix-nti99 (e2e test)
- **Machine:** cloud container

## What was tested and why

The real Gemini CLI 0.73.0 (npm @google/gemini-cli, --ignore-scripts, telemetry and usage statistics off, throw-away HOME, --yolo inside a fresh temporary work folder) asked to create hello.py, against nexus-router9 (debug build of 277c4ab) whose only provider is the NTI-28 scripted OpenAI upstream (toolbot). Two cells: the model named bot/script directly, and gemini-2.5-flash through a router alias. Pass = hello.py written with the expected content (wire compatibility of streaming + function calls + function responses, not model quality)

## How it was run

toolbot on 127.0.0.1:18998, router9 on 127.0.0.1:20199 with router9.json (in artifacts), then scripts/research/nti28_client_matrix.py --clients gemini-cli --cells task

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm install --ignore-scripts @google/gemini-cli@0.73.0 in a scratch folder; python3 -I scripts/research/nti28_toolbot.py --port 18998 --log toolbot.jsonl &; target/debug/nexus-router9 --port 20199 --config router9.json &; python3 -I scripts/research/nti28_client_matrix.py --endpoint-name router9-protocol --gemini-base http://127.0.0.1:20199 --model bot/script --clients gemini-cli --cells task --npx-bin NODE_MODULES/.bin --out matrix.jsonl --logs logs

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/arch1/logs-alias/gemini-cli-router9-protocol-alias-task.log`: other evidence
- `artifacts/arch1/logs-direct-name/gemini-cli-router9-protocol-task.log`: other evidence
- `artifacts/arch1/matrix.jsonl`: other evidence
- `artifacts/arch1/router9.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_023242Z_client-matrix-nti99_277c4ab`
