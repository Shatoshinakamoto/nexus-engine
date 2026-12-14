# NTI-62: external coding CLIs as coordinator workers (design and one measured run)

Date: 2026-12-13. Row: NTI-62 in [the native tools plan](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Gate: a written design plus one measured run that respects each tool's terms. **Result: met.** Aider 0.86.2 ran
as a worker on 10 LiveCodeBench problems against the native runtime. The run showed three things the design has to
handle: the reply-length default, the tool's own lint loop, and open advisories.

## 1. Idea

oh-my-claudecode's team mode starts other coding CLIs (Codex, Gemini CLI, and so on) as workers in tmux panes.
fast-anything's `--agent` takes "any command that reads a prompt on stdin". NEXUS coordinator threads (CWF,
`coord_runner.rs`) already run worker turns on a local model. This row asks whether a worker can instead be an
external CLI the person already uses, with the coordinator keeping control of the task, the checks and the record.

## 2. Design

```mermaid
flowchart LR
  C[Coordinator thread] -->|task folder: TASK.md + files| W[Worker CLI<br/>agent spec]
  W -->|OpenAI-style calls| R[Counting relay<br/>127.0.0.1 only]
  R --> M[Model endpoint<br/>nexus-runtime or router9]
  W -->|edits files in the task folder| F[(Task folder)]
  C -->|grades in sandbox, records tokens| F
```

- **Agent spec.** One command line with placeholders `{task}` (task file), `{dir}` (task folder), `{base}` (relay URL)
  and `{model}`. It is split into argv and run without a shell. A worker is any CLI that can take a message file or
  stdin and edit files in its working folder (Aider `--message-file`, Codex `exec`, Gemini CLI `-p`, Qwen Code `-p`).
- **Task folder.** It is a fresh scratch folder holding only the task file and the files to edit. The worker never sees
  the coordinator's store, other tasks, or the hidden checks.
- **Coordinator checks.** The coordinator grades the result itself, with the hidden tests and a sandbox. A worker's
  own "done" is never trusted (the existing CWF rule: a done without passing checks goes to review).
- **Counting relay.** A loopback relay forwards only `POST …/chat/completions` and counts `usage`. Every worker is
  then measured the same way, whatever it prints. It also lets the coordinator enforce a token budget per task (a
  later step).
- **Environment.** Each worker gets a minimal environment: HOME inside the scratch folder, a placeholder API key
  (the real key stays with the relay or router9), and telemetry and update checks off (NTI-59).
- **Terms.** Each CLI runs only under its own licence and terms, with the person's own accounts when it talks to a
  vendor. NEXUS starts the tool and does not impersonate it. Key-pooling across accounts stays out (standing rule).
  Per-tool notes belong in the tool catalog (NTI-22).
- **Where it lands.** In product form this is a CWF worker kind "external CLI" next to "local model". The Develop
  board shows it as a subthread whose turns are the CLI's runs. The harness below is the reference implementation.

## 3. Measured run

Harness: [`scripts/research/nti62_cli_workers.py`](../../scripts/research/nti62_cli_workers.py). Problems: the first 10 of
the NTI-7 set (LCB v6 easy, seed 1). Model: Qwen2.5-Coder-1.5B Q4_K_M on `nexus-runtime serve`.

Aider flags used: `--no-git --no-auto-commits --analytics-disable --no-check-update --no-suggest-shell-commands
--no-detect-urls --no-stream --yes-always --edit-format whole --map-tokens 0`. A model-settings file supplies
`max_tokens 2000, temperature 0`.

| Worker | Solved | Tokens | Model calls | Wall time |
|---|---|---|---|---|
| Direct single call (NTI-7 normal arm, same 10) | 1/10 | 5,055 | 10 | — |
| Aider, default (auto-lint on) | 1/10 | 49,531 | 30 | 899 s |
| Aider, `--no-auto-lint` | 1/10 | 11,185 | 10 | 216 s |

Findings:

1. **Reply length.** Without a model-settings file, Aider sends no `max_tokens`, and the runtime's 32-token default
   cut every answer. This confirms row NTI-100. Until NTI-100 changes the default, a worker spec must set a
   real limit.
2. **Lint loop.** Aider's auto-lint flags `List` (F821) in LeetCode-style code, where the grader supplies the typing
   import, and spends up to 3 reflections per problem. That is 4.4 times the tokens for no extra pass. A worker spec
   should switch off the tool's own checks when the coordinator runs the real ones.
3. **Overhead.** Even without lint, Aider's prompt costs 2.2 times a direct call. The worker shape pays off only
   when the CLI brings something the coordinator lacks, such as a strong vendor model on the person's account or
   multi-file editing. It does not pay off for a single-function task on a local model.
4. **Containment.** Each worker wrote only `solution.py` plus its own `.aider.chat.history.md`.
5. The equal pass counts are the 1.5B model's floor (see NTI-7), not a property of the worker shape.

## 4. Security

- Aider 0.86.2, the latest release on 2026-12-13, has two open advisories, both disclosed against 0.86.3.dev with
  ≤ 0.86.2 marked affected:
  - CVE-2026-10175 / GHSA-7w7m-v5vp-w699: code injection in architect mode's editor coder;
  - CVE-2026-10177 / GHSA-hchg-qm84-cj9p: SSRF in a URL fetch path.

  Both are CVSS 3.1 `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L`, EPSS about 0.002, and neither is in CISA KEV (catalog
  2026.12.11). No fixed release exists. This run kept to a scratch folder with no secrets, did not use architect
  mode, turned off URL detection (`--no-detect-urls`) and shell suggestions, and offered the model only the loopback
  relay. Recorded as an accepted study risk in [SECURITY-LOG](../SECURITY-LOG.md). Do not ship an Aider worker preset
  until a fixed release exists.
- The relay listens on 127.0.0.1 only, forwards only the chat route (no open proxy, CWE-441), caps bodies
  (CWE-400), and never logs request text.

## 5. Next

- New row **NTI-112**: CWF worker kind "external CLI" with agent spec, relay and token budget. It ships after
  NTI-100 fixes the reply-length default. Presets come per tool, each with its terms note and advisory check.
- PC check **NTI-PC-62**: the same run with a 7B or larger model and a second CLI (Qwen Code or Codex through
  router9). This shows whether the worker shape changes pass rates once the model is off the floor.

## Evidence

- [`2026-12-13_010046Z_cli-worker-nti62_45d0607`](../../HistoryTest/runs/2026-12-13_010046Z_cli-worker-nti62_45d0607/RUN.md)
  (per-problem rows, summaries, the agent spec and model settings, log).
