# Plan files: a run that survives a context reset (`nexus --plan-files`, `NTI-49`)

Status: **Built** (2026-12-12). Plan row: [`NTI-49`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).

## 1. Overview

Long `nexus` runs lose detail: after three quarters of the 24 K-character window the earlier steps are compacted into
a short summary, and `--resume` after a crash starts from what the session saved. The planning-with-files pattern
keeps the plan on disk instead. With `--plan-files`, the run keeps three Markdown files in the project folder and shows
them to the model at the top of **every** step:

| File | Written by | What it holds |
|---|---|---|
| `.nexus-plan/plan.md` | the model (EDIT/FILE) | the checklist: `- [ ] step`, done ones `- [x] step` |
| `.nexus-plan/findings.md` | the model | facts learned: file names, causes, decisions |
| `.nexus-plan/progress.md` | NEXUS | one line per step: the action and its outcome |

## 2. How it works

```mermaid
flowchart LR
  T[task] --> P[prompt of step N]
  F[.nexus-plan/*.md read fresh] --> P
  S[summary of compacted steps] --> P
  P --> M[model answer]
  M -->|EDIT plan.md / findings.md, no question| F
  M -->|action result| L[progress.md line by NEXUS]
  L --> F
```

- `claude-rust/core/src/plan_files.rs`: `init` creates the folder and any missing file (existing files are kept, so a
  resumed run continues), `snapshot` builds the labelled block, `log_progress` appends NEXUS's line, `is_plan_file`
  names the three files.
- `agent_cli::run_state_tools` puts the snapshot right under the task in the first user turn (the part that is never
  dropped), adds a short system note, and writes the progress line after each step.
- `--resume` turns plan files on by itself when the folder has `.nexus-plan/`.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The model writes outside the plan files without asking | Only the three exact names `.nexus-plan/{plan,progress,findings}.md` skip the question; every other path follows the mode (ask / auto-edit / plan) | NIST AC-6, OWASP LLM06 |
| A link swaps a plan file for a file elsewhere | Every access goes through `agent_cli::inside` (no link anywhere on the path); a `.nexus-plan` that is a link or not a folder stops the run | CWE-22, CWE-59, CWE-73 |
| The notes grow without bound | Each file shown up to 8 KiB per step (newest part); `progress.md` kept under 32 KiB by dropping its oldest lines | CWE-400 |
| Terminal escapes or injected "instructions" in notes | Control characters removed before the prompt; the block is labelled as the model's own notes, data rather than the person's instructions | CWE-150, OWASP LLM01 |

Writing the code to these controls does not by itself make it compliant with any standard; that needs an assessment.

## 4. How to use it

```bash
nexus --endpoint http://127.0.0.1:11436 --model qwen2.5-coder-7b --plan-files --mode auto-edit \
  "move the config loader to the new settings API and keep the tests green"
# stopped at the step limit or Ctrl-C? the files are still there:
nexus --resume <id>          # plan files come back on automatically
```

Add `.nexus-plan/` to your `.gitignore` if you do not want the notes committed.

## 5. Dependencies

None new: `crate::agent_cli`, `crate::develop::tail_text`, `crate::fsutil`.

## 6. Limitations & known risks

- The gate is a behaviour test with a scripted model (the files reach the prompt after compaction and after a fresh
  state). How much a real small model gains from the notes was not measured; a LiveCodeBench-style multi-step task
  set would be the way to measure it.
- In plan mode the model can write these two notes files (by design); review them like any model output.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `.nexus-plan exists and is not a folder` | a file or link with that name | rename it |
| the model never updates `plan.md` | small models skip notes | the progress log is still written by NEXUS; try a larger model |

## 8. Test evidence

- `claude-rust/core/src/agent_cli.rs` test `plan_files_survive_compaction_and_resume` and `plan_files.rs` unit tests:
  `HistoryTest/runs/2026-12-12_215757Z_roster-followups_1dd1e7a` (pass).
