# NEXUS Desktop: your own agents, and tasks that run once

*Added 2026-12-26 (row `UIX-18` of the [plan](../roadmap/EASY-USE-INTERFACE-PLAN.md), `PAR-D4`). Code:
`claude-ui/src/components/{MyAgents,ScheduledTasks}.tsx`, `claude-ui/src/lib/{ownAgents,schedules}.ts`,
`claude-rust/core/src/{own_agents,own_agents_bridge,schedule,schedule_bridge}.rs`. Controls: NIST SP 800-53 AC-3, AC-6, AU-2,
SI-10, OWASP LLM06, CWE-862, CWE-367.*

## 1. Overview

An agent is a name, a purpose, and instructions that you write once. It also keeps your usual choices: the model, what it may
do, the folder and the most steps. Workflows › **My agents** makes one from a starting point or from nothing. You can then give
it a task, chat with it, or use it in the terminal.

Workflows › **Scheduled** can now do a task only once, besides every hour, day or week.

## 2. How it works

```mermaid
flowchart LR
  A[My agents: form] --> B[own-agents.json]
  B --> C[Give it a task] --> D[System dialog: task and all instructions] --> E[schedules.json, with a copy of the instructions]
  E --> F[Run: instructions, then the NEXUS rules, then the task]
  B --> G[Chat: a project with the instructions]
  B --> H[nexus --agent my-NAME]
```

| Bridge method | What it does |
|---|---|
| `ownAgents.list` | All agents |
| `ownAgents.save` | Adds one, or replaces the one with its `slug` |
| `ownAgents.remove` | Removes one |
| `schedules.add` | Also takes `agent` (a `slug`) and `every: "once"` |

`<NEXUS data>/roles/own-agents.json` holds at most 100 agents:

| Key | Type | Default | Allowed | Security |
|---|---|---|---|---|
| `slug` | text | made from the first name | `my-` and a-z, 0-9, `-`; stays when the agent is renamed | Never a path, never the id of an imported agent |
| `name` | text, required | | 1 to 60 characters, used once | Shown as text only |
| `description` | text | empty | at most 300 characters | |
| `instructions` | text, required | | 1 to 8,000 characters | Words for the model. They grant nothing |
| `model` | text | empty: your usual model | at most 200 characters | Runs on this computer's runtime |
| `mode` | text, required | `plan` in the form | `plan` (only reads), `auto-edit` (may change files in the folder) | Keep `plan` unless it must write (AC-6) |
| `maxSteps` | number | 20 | 1 to 60 | Limits a run (CWE-400) |
| `folder` | text | empty: choose for each task | at most 4,096 characters | Checked when a task is added (CWE-22) |

Change it on the screen. The file is read again each time, so nothing needs a restart. It holds no secrets, and none belong in
the instructions.

- A task that runs once is paused before its run starts, so a crash does not start it again. **Run again** does.
- **Chat** makes a [chat project](chat-projects-photos-and-memory-limit.md) with the agent's name. Opening it again brings the
  present instructions; texts and a store that you added stay.

## 3. How it is secure

| Threat | Control |
|---|---|
| Instructions try to allow commands or more tools (OWASP LLM01, LLM06) | They stand in front of the system prompt as text that grants nothing, and the NEXUS rules follow. Mode, sandbox and refused questions come from the task (AC-6) |
| A flaw in the window starts an agent (CWE-862) | Saving runs nothing. Every task asks in the system's dialog, which shows the task, folder, model, mode and all instructions (AC-3) |
| An agent is changed after you allowed its task (CWE-367) | The task keeps the instructions you were shown |
| A damaged task runs without its instructions (CWE-636) | It is left out |
| Hostile fields or paths (CWE-20, CWE-22, CWE-915) | Type, length and characters of each field are checked in the page and the shell; unknown fields refuse the request; the path is fixed and links are refused |
| Other people read the file (CWE-732) | Only its owner can read it. On Windows it has the rights of the data folder |
| No trace of a change (AU-2) | Saving and removing are in the activity log with the id, never the text |

## 4. How to use it

1. Workflows › My agents, choose **Document checker**, change what you like, **Save agent**.
2. **Give it a task**: write the task, pick the folder, **Start it**, and read the dialog. The report appears below the form.
3. To repeat it, choose **Every day** under "How often?".
4. In the terminal: `nexus --agent my-document-checker --mode plan "check docs/"`. `nexus agents own` lists your agents.

## 5. Dependencies

None added, so there was nothing new to check for CVEs.

## 6. Limitations and known risks

- A model may not follow the instructions. Use "Only read and report", or a folder under version control.
- During a task nobody is asked: commands are refused and listed. Work that needs commands belongs in Develop.
- In the terminal only the instructions are used; model, mode and folder come from the command.
- An agent has no choice of tools yet, and [imported agents](agent-roster.md) stay in Develop › Agents library.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "This request is too long to show in full" | Shorten the instructions or the task; everything must fit the dialog |
| "The file with your agents is damaged" | Repair or remove `own-agents.json`. It is never overwritten |
| A task keeps old instructions | Remove it and give the task again |

## 8. Test evidence

`own-agents`, `views-bridge` and `text-box-gate` in `claude-ui/tests`; `own_agents`, `schedule`, `schedule_bridge` and `bridge` in
`claude-rust/core`. `claude-rust/parity/schedule-example.json` holds the shell, the demo and the screen to the same names.
Runs: [interface tests](../../HistoryTest/runs/2026-12-26_175500Z_claude-ui_a6430bb/RUN.md), [browser test, four parts](../../HistoryTest/runs/2026-12-26_175540Z_claude-ui_a6430bb/RUN.md), [desktop CI job](../../HistoryTest/runs/2026-12-26_175658Z_claude-rust_a6430bb/RUN.md), [runtime and proxy (six tests stopped for lack of disk)](../../HistoryTest/runs/2026-12-26_173715Z_runtime_b398c9f/RUN.md), [those three files again, all passed (1)](../../HistoryTest/runs/2026-12-26_175914Z_runtime_a6430bb/RUN.md), [(2)](../../HistoryTest/runs/2026-12-26_180152Z_runtime_a6430bb/RUN.md), [end-to-end tiers](../../HistoryTest/runs/2026-12-26_175747Z_e2e_a6430bb/RUN.md).
