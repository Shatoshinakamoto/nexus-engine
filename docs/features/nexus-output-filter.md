# Shorter command output and `RECALL` in the `nexus` agent (TWF-03 to TWF-05, TWF-07)

**Off by default.** Turn it on with `NEXUS_OUTPUT_FILTER=1 nexus ...`.

## Overview
Test runs, searches and file lists fill a model's context with lines it does not need, and keeping only the last 4 KiB
cuts away lines it does need. With the switch on, the output of known commands is shortened by rules for each program,
and the model can read the original again. This covers both `RUN` and a failing `--check`.

## How it works
- `claude-rust/core/src/output_filter.rs` filters `git status|log|diff|show|ls-files|grep`, `grep`/`rg` with line
  numbers, `find`, `ls -l`, `cargo`, `go test` (also `-json`), `pytest` and package managers. Anything else, `cat`
  included, is not changed.
- What is still longer than 4 KiB is shown as the error lines of the cut part plus the end.
- A shortened result ends with `RECALL: o-...`. `RECALL: <id>`, `RECALL: <id> <text>` and `RECALL: <id> 10-60` return
  the original, the matching lines or a line range, at most 8 KiB.

**Repeated reads (TWF-07).** With the same switch, a `READ` whose exact result is still in a recent step is answered
with "unchanged since your step N". It is never done twice in a row, not for results under 400 bytes, and not after the
history was compacted. How often a real model reads a file again is not measured.

## How it is secure
- Command output is untrusted data: one pass per line, no regular expressions (CWE-1333), 512 KiB filter limit.
- A filter's result is used only if it is shorter and every error and warning line is still there word for word.
- Originals are kept in memory only (32 outputs, 4 MiB): no file, no other session, gone when the run ends (CWE-400).
- Recalled text passes the log redactor, so secret tokens and home folder names are masked there (CWE-200, CWE-532).
- The filter changes nothing about which commands run or what needs your yes.

## Measured (2027-01-02, Linux, characters, not tokens)
Scored with the monorepo's `benchmarks/command-output/score.py` on 98 outputs, 29 of them held back:

| What the model would get | Smaller, all | Smaller, held back | Error lines lost |
|---|---|---|---|
| Last 4 KiB (the switch off) | 61 % | 21 % | 0 |
| Filtered, then at most 4 KiB | 72 % | 42 % | 0 |
| Filtered, whole | 38 % | 32 % | 0 |

The scorer compares exact text. Grouped `grep` and file lists write a folder or file name once, so it counts three
listed facts as missing although they are there.

**Not measured:** whether a model solves as many tasks with the switch on. It stays off until that is measured.

## Dependencies
`serde_json`, `sha2`, `nexus-redact`, all already in the workspace. No new package; no vulnerability scan was run for
this change. Ideas follow HKUDS/TokenWise (MIT); no code was copied.

## Limits
- Saved sessions do not keep originals: after `--resume`, run the command again.
- Windows output was not measured, and PowerShell has no filter (the agent refuses shells).

## Tests
`cargo test -p claude-rust-core` (849 library tests passed on 2027-01-02 before TWF-07; the 41 agent and filter tests after it; Linux).
