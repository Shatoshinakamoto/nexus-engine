# Test rail: `nexus rail` and the "Test rail" panel (SHP-8)

Plan row SHP-8 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26. The idea is Sheprd's
(CREDITS.md); no code was copied. nexus-p2p-ide has its own rail with the same behaviour.
Command reference: [commands/nexus.md](../commands/nexus.md#nexus-rail-shp-8).

## 1. Overview

Put `nexus rail run --` in front of the test command you type anyway. The command runs unchanged, its output appears as
always, and its exit code comes back. Beside it you get the tests one by one: a summary in the terminal, and a live list
in the desktop with failures and their reasons first. The last 20 runs stay readable.

## 2. How it works

```mermaid
flowchart LR
  P[You in a terminal] --> R[nexus rail run]
  R -->|starts, no shell| C[your test command]
  C -->|stdout, stderr| R
  R -->|same bytes| T[terminal]
  R -->|cleaned lines| X[readers per runner]
  X -->|redacted, capped, at most 4 times a second| F["rail/r_….json in the data folder"]
  F --> D[Develop chat: Test rail panel]
```

- Read today: `cargo test`, `go test` (plain, `-v`, `-json`), pytest (letters, `-v`, xdist), `node --test` (TAP and spec),
  vitest, jest. The format comes from the command; for `npm test` or `make test` from the output. Other commands run too:
  the panel then shows their last lines.
- Rail lines and the summary go to stderr, so `nexus rail run -- X > file` keeps the command's own output clean.
- **The exit code decides** passed or failed. The counts are what the runner printed. When the two disagree, the summary
  says so.
- Some runners give numbers, not names (pytest's dots, vitest's passing files). These appear as one line, such as
  "(passed) ×7".
- Each run has its own state file, so rails can run side by side. While the command runs, the file is renewed at least
  every 2 seconds; a "running" file older than 15 seconds is shown as "Ended without a result".

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| An agent uses the rail to run something without a question | `nexus rail` is refused as an agent's command and in Bypass (`develop::program_refusal`), and `nexus rail run` refuses when `NEXUS_AGENT_RUN` is set, which every command of an agent gets | CWE-862, NIST AC-6, OWASP LLM06 |
| Shell injection | Argument list, no shell | CWE-78, ASVS V5 |
| Test output that moves the cursor, hides text or poses as the app | The state file and rail lines hold cleaned text: no escape sequences, control or direction characters; the desktop shows text only | CWE-150, CWE-117, CWE-1007, CWE-79 |
| Keys printed by a test end up on disk | Command, names, reasons and last lines are redacted before saving; files are owner-only in the data folder, never in the project | CWE-532, CWE-276, NIST SC-28 |
| Endless output | Line, test, text and file limits; linear-time patterns; 20 runs | CWE-400, CWE-770, CWE-1333 |
| A run id used as a path; links in the data folder | Id format checked; atomic writes that follow no link | CWE-22, CWE-59 |
| A command that keeps running after the rail | Signals are handed on; if the rail is killed, Linux ends the command and Windows ends everything in its Job Object | CWE-404 |
| A model reads test output through the window | `railGet` is refused for the model actor; the window can only read, not start | NIST AC-3 |

## 4. How to use it

```bash
nexus rail run -- cargo test -p my-crate
nexus rail run -- go test -json ./...              # a readable line per test on stderr
nexus rail run --lines failures -- npm test        # only failed tests while it runs
nexus rail list
nexus rail show                                     # the newest run with all its tests
```

In the desktop open a chat in **Develop** and turn on the side panel **Test rail**. It shows a new run by itself.

## 5. Dependencies

None added (regex, serde_json, tokio and libc were in the crate already).

## 6. Limitations and known risks

- The command sees a pipe instead of a terminal. Many runners then drop colours and live progress. Its keyboard input
  still works.
- `cargo test` prints its "Running" lines and the results on two channels. Under heavy load a test can appear under the
  neighbouring test program. The counts stay right.
- `cargo test` shows a running test only with `--test-threads=1`.
- If the rail is killed with SIGKILL, Linux ends the command itself, not programs it started. On macOS a killed rail
  does not end the command. On Windows, programs the command left in the background end with the rail.
- `NEXUS_AGENT_RUN` stops mistakes and simple tricks. A script that an agent may run anyway could remove the variable; it
  gains nothing by that, since it can run commands already.
- Redaction knows common key formats, not every secret. Do not print secrets in tests.
- After an update of a runner its output can change. Then tests may be missing from the list; the exit code still holds.

## 7. Troubleshooting

| You see | Do |
|---|---|
| "no test results recognised in the output" | Name the runner with `--format`, or use its normal reporter |
| "only the person starts a test rail" | You are inside a command that an agent started; run the test command itself |
| Exit code 127 | The program was not found; the message names it |
| The panel stays empty | The terminal and the desktop use different data folders; pass `--nexus-data-dir=` |

## 8. Test evidence

`claude-rust/core/src/rail_tests.rs`, `claude-rust/core/tests/shp8_rail.rs`, `claude-ui/tests/test-rail.test.ts`; run
`HistoryTest/runs/2026-12-26_144404Z_engine-lease-rail-turns_ce6bca4`. Real output of go, pytest 9.1, Node 22, vitest 5.1 and jest was read by hand on Linux the same day.
Windows is not tested yet (SHP-PC-E8).
