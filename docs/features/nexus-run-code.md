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
3. Check the sandbox is available (`--sandbox on` refuses without one).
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
approval dialog (on Windows the button refuses before any dialog, see section 6) with the language, network setting and the whole code (default Cancel, audited); only "Run" continues. A block that does not fit the dialog (8 pages of 12 lines) is refused, never shortened. The
window has no field to skip the dialog. The block then runs exactly like `nexus run-code --sandbox on`: no sandbox
means no run, no network, 60 s, output tail 16 KiB shown as plain text under the block.

## 5. Dependencies

None new. Needs `python3`, `node` or `sh` on the machine, and bubblewrap on Linux.

## 6. Limitations and known risks

- `--sandbox off` gives no isolation: only for code you would run yourself. The question then says "WITHOUT a
  sandbox" and that nothing blocks the network, also when `--allow-net` is not given (since 2026-12-22; it said
  "network off" before).
- **Refusals are logged (2026-12-13):** a desktop Run in sandbox refused before the dialog (for example on Windows) writes an Activity entry `code.run` / `failed` / "Refused before asking: ..." without the code (NIST AU-2). Test `bridge::tests::code_run_asks_first_and_runs_only_in_the_sandbox`, run `HistoryTest/runs/2026-12-13_133309Z_cs-gate-and-run-log_3f5767b`.
- **Windows: refused under `--sandbox on` (fail closed, 2026-12-13).** The PC check `NTI-PC-64` (at `a9935428f`,
  5 passed, 4 failed) showed the Windows Job Object only caps processes: a block wrote and read files outside its
  folder and opened a network connection while the question said "network off". Since then, on Windows,
  `nexus run-code` and the desktop **Run in sandbox** button refuse with `--sandbox on` (the desktop always uses
  on), and nothing is asked. `--sandbox off` still runs, with **no isolation**, for code you would run yourself.
  Real isolation (AppContainer, or a restricted token plus a firewall rule) is row `NTI-109`.
- On Windows, Python blocks start with the first interpreter that answers a 10-second probe
  (`-c "import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)"`): `py -3 -I`, then `python -I`, then
  `python3 -I` (NTI-PC-64b, 2026-12-13: the PC's `py -3` picked a registered Python 3.15 in a deleted temp folder
  and exited 101; `python3` is often the Microsoft Store alias, exit 9009). The probe is a fixed program and fixed
  arguments, no shell and no block text. Shell blocks are refused (no `sh`).
- macOS Seatbelt path untested here.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| a sandbox error before the question | install bubblewrap (Linux), or `--sandbox auto` for code you would run yourself |
| `this computer has no sandbox that keeps untrusted code away from your files and the network` (Windows) | expected until `NTI-109`. The desktop **Run in sandbox** button now says this before any dialog (PC check 2026-12-13: the dialog used to promise a sandbox and then refuse). In the terminal, `--sandbox off` is documented above for code you wrote yourself; the message no longer suggests it |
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
