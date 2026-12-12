# 2026-12-12_214530Z_claude-ui-develop-preview_c53961a — NTI-41 click-through: Develop › Quality › Speed up in the browser preview (demo bridge)

- **Date (UTC) / duration:** 2026-12-12T21:45:30Z / 12.7 s
- **Requested by / task or thread:** Integrate fast-anything into NEXUS
- **Commit / branch / PR:** c53961a97e11561a391c8fc9ce3730954e341921 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Overview card opens Speed up; 5-step pipeline; scan -> ranked list (worth first, why-not shown) -> port -> verify -> switch on (only after verify) -> disable. Demo bridge runs nothing; native dialogs are proven by the bridge tests.

## How it was run

npm run build; npm run preview (127.0.0.1:4173); node shoot.mjs <out> (Playwright chromium)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 12.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c53961a97e11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/output/01-speed-up-empty.png`: finished project after the run
- `projects/output/02-ranked.png`: finished project after the run
- `projects/output/03-port-verified.png`: finished project after the run
- `projects/output/04-switched-on.png`: finished project after the run
- `projects/output/results.json`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_214530Z_claude-ui-develop-preview_c53961a`
