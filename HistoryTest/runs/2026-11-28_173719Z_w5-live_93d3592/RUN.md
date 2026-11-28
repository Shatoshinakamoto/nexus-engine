# 2026-11-28_173719Z_w5-live_93d3592 — Text-to-music live run

- **Date (UTC) / duration:** 2026-11-28T17:37:19Z / 125.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 93d3592eaa562014de6489a1acd2a14cf93aebe2 / not recorded
- **Area / components under test:** w5-live (e2e test)
- **Machine:** cloud container

## What was tested and why

Real MusicGen small text-to-audio with the content gate: a real 32 kHz WAV, spectral sanity, seed and prompt change the sound, signed mark, prompt gate, consent quarantine, hostile parameters

## How it was run

live_media_audio.py against the release runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 125.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `93d3592eaa56` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_173719Z_w5-live_93d3592`
