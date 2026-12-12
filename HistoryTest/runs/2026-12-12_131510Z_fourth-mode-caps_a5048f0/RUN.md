# 2026-12-12_131510Z_fourth-mode-caps_a5048f0 — Domain XII DMA-BUF import + shader fix: llvmpipe self-check, naga WGSL validation, XII/XIII suites (GPU tests ignored)

- **Date (UTC) / duration:** 2026-12-12T13:15:10Z / 170.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5048f0859112356aa02d33603e2634a1debc10c / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

fourth_mode_dmabuf (Vulkan DMA-BUF import + compute on llvmpipe, dev self-check, not evidence), WGSL naga validation for the WebGPU texture shader (the 'patch' keyword bug), and the XII/XIII profile + deep suites with all GPU/DMA-BUF tests ignored

## How it was run

bash /tmp/xii_run3.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 93, failed 0, skipped 42 (tests); exit code 0; duration 170.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt; llvmpipe from mesa-vulkan-drivers

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131510Z_fourth-mode-caps_a5048f0`
