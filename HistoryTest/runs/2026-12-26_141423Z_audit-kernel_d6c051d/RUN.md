# 2026-12-26_141423Z_audit-kernel_d6c051d — Kernel patch laboratory: a planted heap overflow and its repair on Linux 6.18.71

- **Date (UTC) / duration:** 2026-12-26T14:14:23Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d6c051d046372e8986081203d6dfa44a5af2db33 / claude/project-thread-8ifzon
- **Area / components under test:** audit-kernel (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-audit applies a patch, builds the kernel with KASAN, boots it in QEMU with a test program and compares with a run without the patch.

## How it was run

Ignored test of crates/nexus-audit with the unpacked Linux 6.18.71 source, QEMU TCG, no network in the virtual machine.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Patch with the fault: BUG: KASAN: slab-out-of-bounds in write_null, absent without the patch. Repaired patch: no error. 363.65 s.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d6c051d04637` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/kernel.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/ev/patch-bad/boot.txt`: result file
- `results/ev/patch-bad/checkpatch.txt`: result file
- `results/ev/patch-bad/config.txt`: result file
- `results/ev/patch-bad/control-boot.txt`: result file
- `results/ev/patch-bad/control-build.txt`: result file
- `results/ev/patch-bad/control-unpatch-0001.txt`: result file
- `results/ev/patch-bad/copy.txt`: result file
- `results/ev/patch-bad/kernel-config.txt`: result file
- `results/ev/patch-bad/olddefconfig.txt`: result file
- `results/ev/patch-bad/patch-0001.txt`: result file
- `results/ev/patch-bad/record.jsonl`: result file
- `results/ev/patch-bad/report.json`: result file
- `results/ev/patch-bad/report.md`: result file
- `results/ev/patch-bad/vm-init.txt`: result file
- `results/ev/patch-bad/vm-test-00.txt`: result file
- `results/ev/patch-bad/warnings.txt`: result file
- `results/ev/patch-good/boot.txt`: result file
- `results/ev/patch-good/checkpatch.txt`: result file
- `results/ev/patch-good/config.txt`: result file
- `results/ev/patch-good/copy.txt`: result file
- `results/ev/patch-good/kernel-config.txt`: result file
- `results/ev/patch-good/olddefconfig.txt`: result file
- `results/ev/patch-good/patch-0001.txt`: result file
- `results/ev/patch-good/record.jsonl`: result file
- `results/ev/patch-good/report.json`: result file
- `results/ev/patch-good/report.md`: result file
- `results/ev/patch-good/vm-init.txt`: result file
- `results/ev/patch-good/vm-test-00.txt`: result file
- `results/ev/patch-good/warnings.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141423Z_audit-kernel_d6c051d`
