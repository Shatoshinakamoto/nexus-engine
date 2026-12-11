# 2026-12-11_033802Z_runtime_a7ce4ed — MDC-6 device inventory: read-only listing + route tests

- **Date (UTC) / duration:** 2026-12-11T03:38:02Z / 1.2 s
- **Requested by / task or thread:** assistant MDC-6
- **Commit / branch / PR:** a7ce4ed210e2475dcb196b45cc06e50475152097 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** CI runner

## What was tested and why

MDC-6 device enumeration and inventory: verify the new nexus-runtime device_inventory module and the GET /v1/nexus/gpu/inventory route. build_inventory walks every compiled-in backend (nexus_gpu_backends::BackendKind::ALL) with list_devices (no device created) plus the wgpu vendor/device ids, and always returns the CPU baseline row. Three unit tests: the inventory builds without a GPU/driver, the ?backend= filter allow-lists backend names, and a bogus backend name degrades gracefully (empty list, not a 404).

## How it was run

cargo build -p nexus-runtime; cargo test -p nexus-runtime --lib device_inventory (3/3); cargo build --release --workspace EXIT 0 (the first release attempt hit a flaky wasmi auto-dispatch STATUS_ACCESS_VIOLATION in rustc, a known Windows issue documented in Cargo.toml; a re-run of the same build succeeded clean).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 passed; 0 failed; 0 ignored (device_inventory)

passed 3, failed 0, skipped 0; exit code 0; duration 1.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd /d/Github/nexus-engine && cargo test -p nexus-runtime --lib device_inventory

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_033802Z_runtime_a7ce4ed`
