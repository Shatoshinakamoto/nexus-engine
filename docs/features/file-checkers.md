# File checkers for agents

Row OMS-E6 of the [omasheet concepts plan](../roadmap/OMASHEET-CONCEPTS-PLAN.md). Code:
`claude-rust/core/src/checkers.rs` and the finish rule in `claude-rust/core/src/agent_cli.rs`.

## 1. Overview

An agent that edits a structured file can leave it broken and still say "done". Each structured NEXUS file now has one
registered checker. The `nexus` agent runs it on every such file it writes, shows the model all problems at once, and
does not accept DONE while one of those files has a problem. People and scripts get the same answer from `nexus check`.

## 2. How it works

```mermaid
flowchart LR
  W[agent writes a file] --> K{checker for this file?}
  K -->|no| N[nothing changes]
  K -->|yes| C[check the text]
  C -->|problems| M[lines and hints go back to the model]
  M --> W
  D[agent says DONE] --> G{all written files clean?}
  G -->|no| M
  G -->|yes| E[done]
```

| Checker | Files | What it checks |
|---|---|---|
| `sheet` | `.nxs` | Units, formulas and every cell: all that `nexus-sheet lint` finds |
| `model-file` | `.nxm`, `.gguf`, `.safetensors`, `.nexus` | A model file is binary, so text written under such a name is always a mistake |
| `sweep-settings` | `retrieval-settings.json` | Sweep mode, order and limits |
| `json` | other `.json` | Syntax, and the licence pool in it when there is one |
| `yaml` | `.yaml`, `.yml` | Syntax and nesting |

`nexus check --list` prints the table of the program you have. A file that was already broken before the agent touched
it is told to the model, but does not block DONE.

## 3. How it is secure

File text is untrusted: a model wrote it or it came with a project.

| Threat | Control | Standard |
|---|---|---|
| A checked file runs something | Text is parsed only; no checker starts a program, opens another file or uses the network | CWE-78, CWE-918, OWASP ASVS V5 |
| Huge or deeply nested files, YAML alias bombs | 4 MiB, 1,000 files, 64 levels, event parser that never expands an alias | CWE-400, CWE-674, CWE-776 |
| File text forges terminal or log lines | Control characters removed, messages shortened | CWE-117, CWE-150 |
| Broken settings reach a running program | DONE is refused until the file is clean | NIST SI-10, SSDF PW.8 |

## 4. How to use it

Nothing to turn on in the agent. By hand:

```sh
nexus check results.nxs settings.json
nexus check --json *.nxs      # for other programs
nexus check --list
```

[Command](../commands/nexus.md#nexus-check-oms-e6), [result format](../files/checker-results.md).

## 5. Dependencies

`nexus-sheet` (this repository), `serde_json` and `yaml-rust2` (both already locked). No new outside crate except the
four `num-*` crates that `nexus-sheet` uses; OSV.dev asked 2026-12-26: no advisories.

## 6. Limitations and known risks

- A checker finds a broken file, not a wrong one: numbers that are well formed but false pass.
- Measured 2026-12-27 and 2027-01-02, the checkers mostly change what the agent claims, not how often it succeeds (below).
  The set is not the LiveCodeBench-style set the plan row names, and one small model says nothing about larger ones.

### Measured: with and without the checkers

12 file-editing tasks (`.nxs`, JSON, retrieval settings, YAML), each in three wordings, with Qwen2.5-Coder 1.5B (Q8_0)
on a 4-core cloud machine, `--mode auto-edit --max-steps 8`. "Without" is a local test build that skips the check.

| 36 runs each | With checkers | Without |
|---|---|---|
| File broken at the end | 5 | 6 |
| Agent said DONE with a broken file | **0** | **6** |
| Task done correctly | 22 | 22 |
| Mean time per run | 40.5 s | 16.6 s |

The checker repaired one broken file and turned the other five false "done" answers into runs that stop at the step
limit, which the person sees. It costs the time of the extra steps. Repeating a run with the same wording gave
byte-identical files three times out of three, so repeats were not counted as further samples.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `no checker for this file` | The type has none; nothing was checked |
| The agent repeats that a file has problems | Read the listed lines; run `nexus check FILE` for the full list |

## 8. Test evidence

[HistoryTest run](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md): checker tests with hostile input, and the agent that is held
back until its file is clean. [The measurement](../../HistoryTest/runs/2027-01-02_123851Z_sheets_c280d49/RUN.md): every run, the scripts and the files they left.
