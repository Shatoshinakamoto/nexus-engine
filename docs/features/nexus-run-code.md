# `nexus run-code`: run a chat code block in the sandbox after a yes

Plan row: `NTI-64` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), done
2026-12-12 (CLI). Idea from LibreChat's code interpreter; no LibreChat code used. Command reference:
[commands/nexus.md](../commands/nexus.md#nexus-run-code-nti-64). Desktop "Run in sandbox" button: `NTI-89`, done the same day (section 4).

## 1. Overview

Chat answers often contain a small script. `nexus run-code` finds the runnable fenced blocks in a saved answer (or
takes a source file), shows the one you pick, asks "Run this code block in the sandbox?", and runs it in a fresh
empty folder inside the `nexus` sandbox with no network.

## 2. How it works

1. Parse fenced blocks (```` ``` ```` or `~~~`, longer fences allowed) and keep those tagged python, js/javascript,
   sh/bash/shell. `--block N` picks one; with several and no `--block`, it lists them.
2. Refuse empty blocks and blocks over 256 KiB **before** asking.
3. Check the sandbox is available (`--sandbox on` refuses without one). In the Windows sandbox, also look for the
   installed Python or Node before asking, so a missing one is reported at once. On Linux and macOS a missing `python3`
   or `node` shows only when the block runs.
4. Ask on the terminal (or accept `--yes`); with no terminal and no `--yes` it does not run.
5. Write `main.py` / `main.mjs` / `main.sh` into a private temp folder `nexus-run-<hex>`, run
   `python3 -I` / `node` / `sh` there through the jail with a cleared environment, keep the last 16 KiB of output, and
   delete the folder.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Code from a model is hostile | runs only after the person's yes; sandbox on by default | AC-3, CWE-94 |
| Code writes outside its folder, into home, into `/usr` | jail: only the temp folder is writable | SC-39, CWE-269 |
| Code calls out (exfiltration) | no network unless `--allow-net` | SC-7, CWE-918 |
| Environment leaks keys | environment cleared to PATH/HOME/LANG/TEMP | CWE-526 |
| Runaway code | timeout 1..3600 s (default 60), output tail 16 KiB | CWE-400 |

## 4. How to use it

```bash
nexus run-code answer.md                 # lists blocks if more than one
nexus run-code answer.md --block 2       # shows block 2, asks, runs
cat snippet.py | nexus run-code - --lang python --yes --timeout 10
```

Exit: 0 passed, 1 failed, 2 not run.

**In NEXUS Desktop (`NTI-89`).** In Chat, a finished answer's Python, JavaScript and shell blocks show a **Run in
sandbox** button (other languages, help pages and answers still streaming show none). A click calls the bridge method
`code.run {lang, code, allowNet?}` (`claude-rust/core/src/usage_run_bridge.rs`): the shell shows the **native**
approval dialog with the language, network setting and the whole code (default Cancel, audited); only "Run" continues.
Where the block cannot be sandboxed (Linux without bubblewrap, a shell block on Windows) the button refuses before any
dialog. A block that does not fit the dialog (8 pages of 12 lines) is refused, never shortened. The
window has no field to skip the dialog. The block then runs exactly like `nexus run-code --sandbox on`: no sandbox
means no run, no network, 60 s, output tail 16 KiB shown as plain text under the block.

## 5. Dependencies

None new. Needs `python3`, `node` or `sh` on the machine, and bubblewrap on Linux. On Windows it needs Python 3 or
Node.js; the sandbox there is part of Windows (AppContainer and Job Object, `claude-rust/core/src/win_sandbox.rs`).

## 6. Limitations and known risks

- `--sandbox off` gives no isolation: only for code you would run yourself. The question then says "WITHOUT a
  sandbox" and that nothing blocks the network, also when `--allow-net` is not given (since 2026-12-22; it said
  "network off" before).
- **Refusals are logged (2026-12-13):** a desktop Run in sandbox refused before the dialog (for example a shell block on Windows) writes an Activity entry `code.run` / `failed` / "Refused before asking: ..." without the code (NIST AU-2). Test `bridge::tests::code_run_asks_first_and_runs_only_in_the_sandbox`, run `HistoryTest/runs/2026-12-13_133309Z_cs-gate-and-run-log_3f5767b`.
- **Windows: Python and JavaScript blocks run in an AppContainer (since 2026-12-25).** `nexus run-code` with
  `--sandbox on` or `auto` and the desktop **Run in sandbox** button (always on) start the block, after your yes, in
  an AppContainer plus a Job Object (`win_sandbox::app_container`):
  - *A new container for every run (since 2026-12-26):* the AppContainer profile gets a random name
    (`nexus.code.<process id>-<random>`), and it is deleted with its folder when the run ends, also after an error or a
    timeout. So a file of one block is not there for the next one. A profile that stayed behind after a crash is
    removed at the first run after the next start. Before this, every block used one profile that was never deleted,
    and Windows gives such a profile a temporary folder of its own that could carry files from one block to the next.
  - *Files:* it can write only to its own temporary folder, and read that folder and the copy of the interpreter that
    NEXUS keeps for it in `%LOCALAPPDATA%\NEXUS Desktop\sandbox-bin` (Python without `site-packages`, or `node.exe`).
    That copy is readable, not writable, for all app containers on the computer; it holds only program files.
    Like every Store app it can also read what Windows opens to all app packages, such as the Windows and program
    folders. Your own folders are not opened to it.
  - *Network:* none; with `--allow-net` it may connect out to the internet.
  - *Limits:* one process, 1 GiB of memory, the time limit of the run.
  - *Shell blocks* are refused: they need a POSIX `sh`.
- **The Windows sandbox has no archived test run yet.** Two tests check it from inside a block.
  `code_runner::tests::windows_appcontainer_runs_and_blocks_escapes` checks that a block cannot read a file in your
  user folder, cannot write outside its own folder or into the copied interpreter, cannot connect to a program on the
  same computer and cannot start another program. `windows_appcontainer_keeps_nothing_between_runs` checks that a file
  of one block is not there for the next one. They run only on Windows, need Python 3 (the first one also Node.js),
  fail when the sandbox cannot be made, and no CI job runs them. Treat the sandbox as unproven until a run is
  archived: read the code before you say yes.
- **From 2026-12-13 to 2026-12-25 Windows refused every block under `--sandbox on`.** The PC check `NTI-PC-64` (at
  `a9935428f`, 5 passed, 4 failed) had shown that a Job Object alone only caps processes: a block wrote and read files
  outside its folder and opened a network connection while the question said "network off". A Job Object alone is still
  refused; this now concerns Lean solutions ([lean-checker.md](lean-checker.md)).
- On Windows, the Python that is copied (or, with `--sandbox off`, started) is the first one that answers a 10-second
  probe, in the order `py -3 -I`, `python -I`, `python3 -I`. The probe asks for the version, and for the sandbox copy
  also for the place of the program (NTI-PC-64b, 2026-12-13: the PC's `py -3` picked a registered Python 3.15 in a deleted temp folder
  and exited 101; `python3` is often the Microsoft Store alias, exit 9009). The probe is a fixed program and fixed
  arguments, no shell and no block text.
- macOS Seatbelt path untested here.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| a sandbox error before the question | install bubblewrap (Linux), or `--sandbox auto` for code you would run yourself |
| `shell blocks need a POSIX sh, which Windows does not have` | ask for the script in Python or JavaScript, or run it inside WSL |
| `NEXUS has no sandbox for this program on Windows ...` | shown for Lean solutions, not for code blocks; see [lean-checker.md](lean-checker.md) |
| `with code on standard input there is no terminal to ask` | read the block, then add `--yes` |
| `N runnable blocks found; pick one with --block 1..N` | pass `--block` |
| `no working Python 3 was found (tried py -3, python, python3)` (Windows) | install Python from python.org, or run `py --list` and remove the broken entry |

## 8. Test evidence

- `HistoryTest/runs/2026-12-13_113657Z_pc-findings-3_50531c4` (pass): `code_runner::preflight` runs before the desktop dialog; the refusal text no longer mentions `--sandbox off`.

- `HistoryTest/runs/2026-12-13_100205Z_claude-rust_f9ffbf9`: `a_broken_py_launcher_falls_back_to_the_next_python` (NTI-PC-64b; the Windows probe itself is PC check
  `NTI-PC-64b`).

- `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`: runs after `--yes`, not run without a terminal, sandboxed
  block cannot write outside its folder.
- `HistoryTest/runs/2026-12-12_222942Z_claude-rust_4844f5e`: `code_run_asks_first_and_runs_only_in_the_sandbox` (refused input asks nothing; declined dialog runs nothing; allowed block runs under bubblewrap; it cannot write into the data folder); `..._223047Z_claude-ui_4844f5e`: Run button only on runnable blocks.
- `HistoryTest/runs/2026-12-12_215959Z_claude-rust_8967f79`: `code_runner::tests::sandboxed_blocks_cannot_escape`
  (outside write, home write, `/usr` write and network all fail under bubblewrap) and parser tests.
