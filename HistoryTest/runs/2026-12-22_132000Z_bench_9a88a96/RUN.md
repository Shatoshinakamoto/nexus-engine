# 2026-12-22_132000Z_bench_9a88a96 — Gate: nexus-bench evidence and evidence-check with the real binaries (NBS-48)

- **Date (UTC) / duration:** 2026-12-22T13:20:00Z / 8.4 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** 9a88a96e61e6a187e8b600ad040c56c06d26a5a7 / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_evidence_check.sh against the built nexus-bench and nexus-share of this commit. It checks that the shared vector file comes out of the real binary byte for byte; that the reference reader accepts the good lines and refuses every refused line with its stated code; that for fresh records signed with throwaway keys every field of the line equals a value worked out without the binary (SHA-256 with Python's hashlib, a hand-built raw content id, the time, the settings hash as the format page states it); that a model file's plain SHA-256 is printed only for the record's own model (another file, a record of another model in the same call, a link, a folder and a missing file are refused); that a changed, unsigned, non-canonical or foreign record (host card, signed import) gets no line and stops the whole call with nothing printed, also before the model file is opened; the limits (1,000 files, 100,000 lines, 4 KiB); and that an option the commands do not take stops them with exit code 2.

## How it was run

bash scripts/real/nbs_evidence_check.sh with NEXUS_BENCH_BIN=target/debug/nexus-bench and NEXUS_SHARE_BIN=target/debug/nexus-share (both built from this commit, debug profile). Everything in a temporary folder that is removed at the end; no network, no GPU, no model.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/nbs_evidence_check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_132000Z_bench_9a88a96`
