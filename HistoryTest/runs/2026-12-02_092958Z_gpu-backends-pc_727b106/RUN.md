# 2026-12-02_092958Z_gpu-backends-pc_727b106 — GPU trial on the owner's PC: RX 7900 XT pass, RX 580 device lost (panic), DX12 skipped

- **Date (UTC) / duration:** 2026-12-02T09:29:58Z / not recorded
- **Requested by / task or thread:** thread: Plan multi-GPU and alternative language runtimes
- **Commit / branch / PR:** 727b1069459cfd1b38dd1713e0899e48c86f4ade / 457
- **Area / components under test:** gpu-backends-pc (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

MDC-19 CubeCL trial: Q8_0 matvec (4 shapes) and decode attention on wgpu (WGSL, wgpu 0.20) and cubecl-wgpu (wgpu 30), parity vs CPU and timing, per GPU.

## How it was run

nexus-gpu-bench run --yes-use-gpu --backend wgpu,cubecl-wgpu --device-name 7900 / 580 --preset standard --iterations 20 (release, --features cubecl-wgpu); then System event log check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7900 XT: 10 of 10 cases pass (max rel err <= 1.7e-6). cubecl-wgpu 1.8-2.4x faster than WGSL on 3 of 4 shapes, 1.8x slower on 32000x4096. RX 580: wgpu 0.20 reported 'Parent device is lost' at pipeline creation and its default handler panicked the process (exit 101); nothing measured. No display-driver events.

passed 10, failed 1, skipped 1.

## Failures and analysis

RX 580 device lost is a GPU/driver fault on that card (it also failed strict parity on 2026-12-01). The panic is a product fault in nexus-gpu-backends (WGSL path not guarded); fixed in the next commit (guarded(), lost device dropped, bench stops the backend).

## Verdict: partial

One GPU passes, one fails; DX12 path not run.

## How to reproduce

Check out commit `727b1069459c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-gpu-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_092958Z_gpu-backends-pc_727b106`
