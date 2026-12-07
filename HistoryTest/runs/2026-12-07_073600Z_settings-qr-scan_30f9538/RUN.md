# 2026-12-07_073600Z_settings-qr-scan_30f9538 — QR codes of settings codes decode back to the same code (zxing-cpp)

- **Date (UTC) / duration:** 2026-12-07T07:36:00Z / 0.3 s
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** 30f95389099d086182f61bc6dcd3a58d317bb0d9 / not recorded
- **Area / components under test:** settings-qr-scan (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-settings code --qr: the printed QR is redrawn as an image and decoded with zxing-cpp (an independent reader); the decoded text must equal the offline code.

## How it was run

Release nexus-settings at this commit; Python venv with zxing-cpp + pillow; samples S0 and S1 (inputs).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I check.py target/release/nexus-settings S0.json S1.json (venv with zxing-cpp, pillow)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/S0.json`: test project as it was given to the test
- `projects/input/S1.json`: test project as it was given to the test
- `projects/input/S2v.json`: test project as it was given to the test
- `projects/input/S3.json`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073600Z_settings-qr-scan_30f9538`
