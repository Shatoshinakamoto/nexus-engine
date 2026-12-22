# 2026-12-22_175351Z_runtime_45dc2be — Runtime with community items in use: the whole library and 29 server and program tests (CSH-46, CSH-48, CSH-60)

- **Date (UTC) / duration:** 2026-12-22T17:53:51Z / 131.7 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

The library tests of nexus-runtime as a whole, and the test programs whose code this change touches: converting and binding adapters, adapter generations, use / stop / remove of shared items against a real server, the hub and peer flows, loading of model files, network training, update files, passive mode, Ollama and LM Studio routes.

## How it was run

cargo test --locked -p nexus-runtime --lib and 29 named test programs, compiler 1.100.1, debug build, small made-up models, loopback only, NEXUS_GROWTH_MIN_FREE_GIB=0 because the cloud disk is small.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the log. Ignored tests need a real model file, a GPU or Windows.

passed 1848, failed 8, skipped 15 (tests); exit code 101; duration 131.7 s.

## Failures and analysis

See the log; the run is marked fail when any test fails.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --locked -p nexus-runtime --lib --test adapter_bind --test adapter_generations_http --test desktop_routes --test direct_load --test unified_loader --test library_dirs --test network_training_desktop_contract --test network_training_lab --test network_training_relay_lab --test network_training_sybil_lab --test nrt11_adapter_export --test nxu_cli --test passive_cli --test passive_server --test share_community_lab --test share_hub_lab --test share_ipfs_lab --test share_use_http --test swarm_routes --test tag_routes --test load_singleflight --test native_backends --test lora_native --test runtime_integration --test cube_adapters --test dbrt_load --test ollama_direct_compat --test nti14_lmstudio_api --test api_ollama_durations_http

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_175351Z_runtime_45dc2be`
