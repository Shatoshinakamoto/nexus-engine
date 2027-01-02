# 2026-12-26_181012Z_runtime_ca4e856 — Signals of helper programs stay inside; a too long chat gets its reason

- **Date (UTC) / duration:** 2026-12-26T18:10:12Z / not recorded
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** ca4e8561c855620777bfe542e9c3556c87b80250 / claude/engine-pc-records-1798302412
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

PRC-75: helpers in the ReadOnly, StoreWriter, GpuHelper and CpuParser start profile cannot signal the runtime, and can end a program that they started. RRB-039: the proxy names the reason when a chat is longer than the model's context.

## How it was run

Linux cloud container, kernel 6.18 with Landlock version 7, debug builds. The refusal tests start this test program as a child in each sandbox and let it try real system calls. The control without a sandbox shows that the same calls work there. The proxy tests use a stand-in for the runtime that answers with the runtime's own error text; no real model ran.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

sandbox_refusals 10, helper tests of nexus-runtime 140 (1 ignored), proxy chat and injection tests 36. clippy with -D warnings: no warning in either crate.

passed 186, failed 0, skipped 1.

## Failures and analysis

None. Not tested: a kernel before Linux 6.12, where the rule does not exist and signals_stay_inside is false.

## Verdict: pass

Every test passed.

## How to reproduce

Run the commands on the commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ch.log`: log of the run
- `logs/chc.log`: log of the run
- `logs/sr.log`: log of the run
- `logs/sr2.log`: log of the run
- `logs/sr3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_181012Z_runtime_ca4e856`
