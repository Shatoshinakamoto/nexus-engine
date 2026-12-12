# 2026-12-12_213225Z_fast-anything-mcp_9d3d124 — NTI-42 gate: fast-anything MCP from the catalog behind the real gateway; fast_enable held for approval

- **Date (UTC) / duration:** 2026-12-12T21:32:25Z / 1.2 s
- **Requested by / task or thread:** Integrate fast-anything into NEXUS
- **Commit / branch / PR:** 9d3d124931486abfd5aa5e32c4176841e6d2b71e / not recorded
- **Area / components under test:** fast-anything-mcp (integration test)
- **Machine:** cloud container

## What was tested and why

NTI-42: the registry entry for fast-anything, turned into gateway settings like nexus-cli tools add --preset, runs the real pinned fast-anything mcp behind the real NEXUS MCP gateway service. Gate: fast_enable held for approval.

## How it was run

cargo build --release --locked --manifest-path third_party/fast-anything/Cargo.toml; npm ci; npm run build in packages/mcp-gateway; node --test scripts/fast-anything-gateway.test.mjs (NTI42_SHOW=1 prints the enable answer)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 1.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9d3d12493148` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_213225Z_fast-anything-mcp_9d3d124`
