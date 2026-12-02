# 2026-12-02_074343Z_runtime-nns_ae959ee — Windows page release: Linux tests plus a Windows-target compile check

- **Date (UTC) / duration:** 2026-12-02T07:43:43Z / 600.0 s
- **Requested by / task or thread:** Neuro-Synaptic runtime (NNS-9 Windows page release)
- **Commit / branch / PR:** ae959eea8c920f7877010c110eac064d5fb7ee21 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

release_range gained a Windows branch (VirtualUnlock). Checks that Linux behaviour is unchanged and that the Windows code compiles against windows-sys 0.61.2.

## How it was run

cargo test --release -p nexus-runtime --lib neuro_elastic and --test nns_moe on Linux. The full crate cannot be checked for x86_64-pc-windows-gnu here (ring needs a MinGW C compiler), so the release_range function was copied into a scratch crate with only windows-sys (Win32_Foundation, Win32_System_Memory, Win32_System_SystemInformation) and checked with cargo check --target x86_64-pc-windows-gnu; a deliberate type error was then added to prove the check really compiled the code.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Linux: neuro_elastic 6 passed, nns_moe 9 passed. Windows-target check of release_range: compiled; the deliberate error was caught (E0308), so the check is real. Not yet run on Windows itself.

passed 16, failed 0, skipped not counted; duration 600.0 s.

## Failures and analysis

None. Runtime behaviour on Windows is unverified until a PC run.

## Verdict: partial

Compiles for Windows and Linux tests pass; the Windows effect still needs a PC run.

## How to reproduce

cargo test --release -p nexus-runtime --lib neuro_elastic; cargo test --release -p nexus-runtime --test nns_moe; rustup target add x86_64-pc-windows-gnu and cargo check the copied function (artifacts/wincheck_lib.rs)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/wincheck_lib.rs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/win_lib.txt`: log of the run
- `logs/win_moe.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_074343Z_runtime-nns_ae959ee`
