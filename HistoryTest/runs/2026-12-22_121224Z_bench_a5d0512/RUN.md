# 2026-12-22_121224Z_bench_a5d0512 — Gate nbs_queue_decentral_check.sh after the key-list change: an upper-case key is still excluded (NBS-32/33)

- **Date (UTC) / duration:** 2026-12-22T12:12:24Z / 1.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5d0512806f3139c91fdbe6f8f09dc9aeed3dd32 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

The decentralized queue gate with the real nexus-bench binary (order by witnesses, claim winner by rendezvous rank, verify role excludes the primary, tampered record refused, signed draw), plus the new check that --exclude with the key typed in upper case excludes the same key.

## How it was run

bash scripts/real/nbs_queue_decentral_check.sh in the cloud container (it builds nexus-bench itself). Throwaway keys in a temporary folder, no network. Uncommitted working tree on top of the named commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

The tested files are in the commit that added this run folder: git log -1 -- HistoryTest/runs/<this folder>. Check that commit out and run the command in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121224Z_bench_a5d0512`
