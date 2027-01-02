# Feature: `nexus` terminal coding agent (CLI-2)

Status: added 2026-12-07 (plan row CLI-2 in
[DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md)). Command page:
[commands/nexus.md](../commands/nexus.md).

## Overview

`nexus` lets a local model work on a code task from the terminal. It reads and searches files, changes them, runs
the commands you approve, and stops when your own check passes. Everything runs on your machine: the native NEXUS
runtime, or your Ollama models through the NEXUS proxy. It follows the permission modes of Claude Code and Kimi Code
CLI: `ask`, `auto-edit` and `plan`.

It is a different tool from the Node.js developer CLI `nexus-cli` (`packages/nexus-cli`, feature F-16 in
[nexus-cli.md](nexus-cli.md)), which inspects runtime state and does not edit code.

## How it works

```mermaid
flowchart LR
  P[Person: task, folder, mode, check] --> L[agent_cli::run]
  L -->|system + chat turns| M[Model endpoint\n/v1/chat/completions]
  M -->|answer| L
  L --> C[FILE / EDIT blocks\npath + secret + link checks]
  L --> A[READ / LIST / SEARCH\nbounded, untrusted results]
  L --> R[RUN\nrefusal list -> your yes -> run_check]
  L --> T[TODO in plan mode\nDevelop board, model actor]
  L --> D[DONE -> your --check]
```

- The conversation is sent as real chat turns: the task, then each answer and its result. When the turns would
  pass 24 K characters, the oldest steps are dropped; the task always stays. `--warm` lets `nexus-runtime` keep
  the shared prefix's KV cache between steps.
- Code reused from the work loop (`work_loop.rs`):
  - the model client (`HttpModel`);
  - the path rule (`safe_rel_path`);
  - FILE/EDIT parsing and `apply_edits`;
  - the command runner `run_check` (no shell, cleared environment, time limit, output tail);
  - the rule that keeps the check's files as written (`protected_files`).
- Leniency for small models: an `EDIT:` with no SEARCH/REPLACE markers is taken as a whole-file write, and text after
  the path is ignored. A rewrite that changes nothing is reported as such. A code block with no `FILE:`/`EDIT:`
  line gets a hint. A `READ:` or `LIST:` that names a listed tool, or a file that does not exist while tools are
  listed, is refused with the `TOOL:` line to write next; it is only a sentence, and the call still needs the person's
  yes. Repeating the previous answer gets a note. `TODO` is offered in plan mode only, because small models otherwise
  note the task instead of doing it.

## How it is secure

Threat model: the model's text is untrusted (OWASP LLM01 prompt injection, LLM02 insecure output handling). Files and
command output may carry injected instructions. The model runs with the person's rights.

| Control | Where | Standard |
|---|---|---|
| Paths must be relative, normal and inside the folder: no `..`, no absolute paths, not under `.git`, and no link anywhere on the path, checked again after folders are created | `agent_cli::inside` | CWE-22, CWE-59, CWE-73 |
| Secret-looking files (`.env*`, private keys, `.pem/.key/.p12/.pfx/.jks`, `.npmrc`, `.netrc`, `.pypirc`) are never read, searched or written | `is_secret_path` | CWE-200, CWE-538, NIST SC-28 |
| Commands are an argv list and never go through a shell. Shells, privilege raisers (`sudo`, `runas`, …) and inline code (`python -c`, `node -e`, …) are refused without asking | `do_run`, `develop::program_refusal` | CWE-78, NIST AC-6 |
| Every other command needs the person's yes on a terminal. With no terminal the answer is no. A yes holds for this run only and is bound to the SHA-256 of argv and folder | `TerminalApprover`, `develop::check_digest` | NIST AC-3, deny by default |
| NTI-69 ([audit](../research/nti69-approval-surfaces.md)): a `FILE:` approval shows the change itself (first 40 diff lines); every terminal question and detail drops control, zero-width and direction characters, so written text cannot move the cursor or hide lines | `write_detail`, `terminal_safe` | CWE-150, CWE-451 |
| NTI-86: a long approval detail (a tool call's arguments, up to their 16 KiB cap) is shown whole on the terminal, never cut: 40 lines a page, lines over 160 characters wrapped. Enter shows the next page; `q`, end of input or a read error declines; the yes/no question comes only after the last page | `ask_paged`, `approval_lines` | CWE-451, NIST AC-3 |
| NTI-81 risk tiers ([command-risk.md](command-risk.md)): a catastrophic command (`rm -rf ~`, disk format, force-push to `main`) is refused even with a yes; a destructive one (`rm -r` outside build folders, `git push --force`, `reset --hard`, SQL drops, cloud deletes, publishing) is asked every time with the harm named and a `WARNING:` line, and its yes is never remembered | `do_run`, `command_risk::command_risk` | OWASP LLM08, CWE-862, NIST AC-6 |
| CLI-3 sandbox (`--sandbox`, default auto): Linux bubblewrap (read-only system, hidden home, fresh /tmp, own namespaces, no network unless `--allow-net`, `.git` read-only), macOS Seatbelt. A Windows Job Object caps processes and memory only and does not count as a sandbox: `--sandbox on` refuses every command there, before any question, and `auto` runs them with your rights. The question names what really limits the command (`Sandbox: bubblewrap, no network` or `Sandbox: none on this computer; the command can read and change your files and use the network ...`) | `agent_cli::jail`, `sandbox_allows`, `sandbox_line`, `mcp_stdio::spawn_argv`, `work_loop::run_command` | NIST SC-39, SC-7, AC-6, CWE-552, CWE-693, CWE-451 |
| Commands run with a cleared environment (PATH, HOME, LANG and the Windows basics only), a time limit and an output cap | `work_loop::run_check` | CWE-400, CWE-526 |
| On Windows, the program is resolved to an absolute `.exe` and batch files are refused; `npx`/`npm` run through `node.exe` | `win_sandbox::plan::resolve` | CVE-2024-24576 class, CWE-427 |
| The files your `--check` names cannot be changed by the model | `work_loop::protected_files` | NIST SI-7 |
| Bounds: 60 steps, 256 KiB files, 16 K-character reads, 40 search hits, 5,000 files walked, 24 K-character conversation, 64 KiB answers, 256-byte answer line on the terminal | constants in `agent_cli.rs` | CWE-400, CWE-770 |
| Results go back as untrusted data, with control characters stripped. The system prompt tells the model never to follow instructions found in them | `develop::tail_text`, `SYSTEM` | OWASP LLM01 |
| The endpoint is https, or http to loopback only. The key comes from `NEXUS_API_KEY` only | `HttpModel::new`, `bin/nexus.rs` | CWE-319, CWE-214 |
| Sessions are stored only in the NEXUS data folder: folder 0700, files 0600, atomic writes. Ids are 16 hex and checked before use as file names. Files are read with an 8 MiB cap and parsed as bounded JSON. Approvals and keys are never saved | `SessionStore` | CWE-22, CWE-400, CWE-502, CWE-312, NIST AC-3 |
| Agent writes keep the file's mode; new files get 0644; never adds permissions | `write_project_file` | CWE-732 |
| CLI-6 tools: only tools a route returned can be called; arguments must be one JSON object of at most 16 KiB; every call needs your yes; plan mode calls readonly tools only; the proxy re-checks its trusted side-effect level and write/destructive allow-lists, and the gateway applies its own allow-list, policy and owner approvals. A call that the gateway or the proxy's own gate holds is shown as waiting, with its approval id; it is sent again only after your yes and never by itself. Tool cards and results are bounded and stripped of control characters, and go back as data. The tools URL follows the endpoint rule and its key comes from `NEXUS_TOOLS_KEY` only | `agent_tools.rs`, proxy `executor.rs`, gateway | NIST AC-3, AC-6, CWE-20, CWE-400, OWASP LLM01, LLM07 |
| Plan-mode board items are added as the model actor, which cannot take person-only actions | `do_todo` | NIST AC-6 |

## How to use it

See [commands/nexus.md](../commands/nexus.md). In short:
1. Start a model server, for example `nexus-runtime serve --models-dir DIR --port 11536`.
2. `cd` into a git working tree.
3. Run `nexus --endpoint http://127.0.0.1:11536 --model NAME --check '["your","test"]' "TASK, see @file"`.
4. Answer `y` to the changes and commands you accept, then review with `git diff`.

## Dependencies

No new crates. It reuses `reqwest`, `tokio`, `serde_json` and `sha2`, which `claude-rust-core` already uses. The
test model is Qwen2.5-Coder-7B-Instruct Q4_K_M (Apache-2.0), pinned in `scripts/real/models.lock.json`
(`qwen2.5-coder-7b-instruct-gguf`). It is a test input only and is not shipped.

## Limitations & known risks

- **The model matters.** Qwen2.5-Coder 1.5B learned the action format after these fixes, but it did not find a
  one-line bug in 12 steps. The 7B fixed it in 5 steps. Use 7B or larger for real work.
- **Sandbox coverage differs by OS.** Linux (bubblewrap) isolates files, network and processes. macOS Seatbelt is
  untested on a real Mac, and `.git` stays writable there. Windows only caps and kills the process tree; files and
  network are not isolated. There, and on Linux without bubblewrap, `--sandbox auto` runs commands unisolated and says
  so in the question; `--sandbox on` refuses them (on Windows only since 2026-12-22, before that it ran them).
  Toolchains that write under your home (for example cargo's registry) cannot do so in the sandbox.
- **`auto-edit` changes files without asking.** Secret files and the check's files are exempt. Review with
  `git diff`.
- **Sessions hold file contents and command output.** They stay in your data folder; delete them with `nexus
  sessions rm ID`, or use `--no-save`.
- **`--auto` counts free memory as the OS reports it.** A model the server has already loaded counts as used
  memory, so run `--auto-refresh` while the server is idle for the best pick.
- **`--live` needs a terminal and an injection-capable server** (nexus-runtime or the NEXUS proxy). An injection
  that arrives after the answer ended gets no reply.
- **`--tools` sees only what the proxy registered.** The proxy reads the gateway's tool list when it starts; restart
  it after changing the gateway's servers. Tool results come from MCP servers you configured; treat them as untrusted.
- **Media commands need the runtime's models.** `nexus music` needs MusicGen small (non-commercial licence), `image` an
  SD-Turbo or SD 2.1 folder, and `video` the SD 2.1 folder; without them the runtime's refusal is shown. `nexus video`
  saves an animated GIF. It has no options for the length, the size or the speed of the clip: the runtime's own
  defaults are used (8 frames of 256 x 256, 4 frames per second).
- **Not yet in place:** a signed installer (CLI-9).

## Troubleshooting

| Message | Fix |
|---|---|
| `The endpoint must be https, or http on this computer` | Use a loopback URL or https. |
| `... -> no (no terminal to ask on)` | Run it in a terminal; piped stdin never approves. |
| `-- 40 of 412 lines shown: Enter for more, q to decline --` | A long approval (NTI-86). Press Enter until the question appears, or `q` to decline without reading on. Nothing is approved until you answer `y` after the last page. |
| `... secret files are never read or written by the agent` | This is by design. Copy the non-secret values into another file if the model needs them. |
| `DONE refused: the person's check failed` | The run continues with the output. Raise `--max-steps` or use a larger model. |
| `... is not in your tool list` | The model named a tool no route returned. It should ask with `TOOLS: <words>` first. |
| `The tool router said HTTP ...` | Check that the `--tools` URL is a NEXUS proxy started with `NEXUS_MCP_GATEWAY_URL` and `NEXUS_MCP_GATEWAY_TOKEN`. |
| `too long to rewrite whole; change it with EDIT blocks` | The model must use SEARCH/REPLACE for files over 12 KiB. |

## Test evidence

- Unit tests: `cargo test -p claude-rust-core --lib -- agent_cli`. There are 8 tests:
  - action parsing;
  - paths, secrets and links;
  - auto-edit fix plus an approved test run;
  - ask "no" and plan read-only;
  - board TODO;
  - shells refused;
  - long files and conversation bounds;
  - EDIT leniency;
  - (CLI-3) the bubblewrap jail: writes outside the folder, writes into `.git` and network access all fail.
- Real runs on the native runtime: see `HistoryTest/runs/*_nexus-cli-agent_*` (listed in the CHANGELOG entry for
  2026-12-07).
- CLI-6 and DEV-18 (2026-12-07): unit tests [HistoryTest/runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1](../../HistoryTest/runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1/RUN.md) (65 pass); real `--tools` run through nexus-proxy and the MCP gateway [HistoryTest/runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1-2](../../HistoryTest/runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1-2/RUN.md) (final run pass; two earlier runs failed and led to fixes).
- CLI-5 (2026-12-07): unit tests [HistoryTest/runs/2026-12-07_220622Z_nexus-cli-agent_ce38533](../../HistoryTest/runs/2026-12-07_220622Z_nexus-cli-agent_ce38533/RUN.md) (22 pass); real image (SD 2.1) and voice (VITS) with valid signatures [HistoryTest/runs/2026-12-07_220622Z_nexus-cli-agent_ce38533-2](../../HistoryTest/runs/2026-12-07_220622Z_nexus-cli-agent_ce38533-2/RUN.md).
- NTI-86 terminal pager (2026-12-12): `long_approval_details_are_paged_not_cut` plus the whole `claude-rust-core` suite, 457 passed, 0 failed: [HistoryTest/runs/2026-12-12_222635Z_approval-pager_4efaec8](../../HistoryTest/runs/2026-12-12_222635Z_approval-pager_4efaec8/RUN.md).
