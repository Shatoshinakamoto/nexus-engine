# 2026-12-22_184833Z_runtime_9126202 — P2P-AI profile keeps the owner's databases and its reply limit; daily minutes hold while a model loads

- **Date (UTC) / duration:** 2026-12-22T18:48:33Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 9126202c640cec9fdfe39c7a880e9ba0419b0322 / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Follow-up faults found while checking the category database context, the daily minutes of automatic distillation and the P2P-AI profile: the profile ignored its reply limit on the runtime, remote callers could name or trigger the owner's databases, minutes stopped counting while a model loaded, and a damaged minutes file stopped training for good.

## How it was run

Unit and integration tests of the four crates on the merged tree, clippy with warnings as errors, and a real check with two programs: nexus-proxy with the P2P-AI profile in front of a nexus-runtime without it that has an automatic private database, with a small synthetic GGUF. The word count of the prompt shows whether text of the database was added. The logs named earlier are from the same code before main was merged; the crates nexus-catdb, nexus-p2p-profile and nexus-proxy are unchanged since.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Runtime 1,767 passed and 13 ignored; nexus-catdb and nexus-p2p-profile 122 passed; nexus-proxy 177 passed; clippy clean. Real check: the owner's own chat grows from 46 to 285 prompt tokens with the database. Through the proxy the prompt has 1,475 tokens without the profile and 1,244 with it, on both chat routes, also when the caller asks for the automatic context. A named database, 65 tokens with a limit of 64, and -1 tokens are answered with 400.

passed 2066, failed 0, skipped 13.

## Failures and analysis

None.

## Verdict: pass

All tests passed and the real check shows no text of the database for remote callers.

## How to reproduce

Run the commands above at the commit; the script of the real check is in logs/.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/evB/build.log`: log of the run
- `logs/evB/clippy.log`: log of the run
- `logs/evB/crates-earlier.log`: log of the run
- `logs/evB/p2p-proxy-real.sh`: log of the run
- `logs/evB/proxy-earlier.log`: log of the run
- `logs/evB/real.log`: log of the run
- `logs/evB/runtime-earlier.log`: log of the run
- `logs/evB/runtime.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_184833Z_runtime_9126202`
