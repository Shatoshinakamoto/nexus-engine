# Task budgets (SHP-14)

**Status:** Experimental. Plan row: [SHP-14](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{task_budget,guards_cli,guards_bridge}.rs`, `claude-ui/src/components/develop/DevelopGuards.tsx`.

## 1. Overview

A budget says how much a piece of agent work may spend: turns (model calls), tokens and seconds of model time. When it
is used up the run stops well: the session is saved, and the message says how to give it more and go on. Everything the
run starts spends from the same budget, so an agent cannot get more by starting another agent.

## 2. How it works

1. Before a model call the program reserves one turn, the tokens the call may need, and time. It does this in one step
   under an operating-system lock, so two processes can never both take the last turn.
2. The call is sent, with what is left of the time as its limit (at most 15 minutes for one call).
3. After the call the reservation is replaced by what was really used.

| How the call ended | What is counted |
|---|---|
| an answer with a token count from the server | one turn, those tokens, the time |
| an answer without a token count | one turn, our estimate; it is shown as "estimated" |
| no connection, or the server refused it (HTTP 4xx) | nothing, the turn is given back |
| HTTP 5xx, a broken connection, the time limit | one turn and the whole reservation, because the model may have worked |
| the process was killed | the same, one minute after the call's time limit |

If calls that are running hold the rest of the budget, the next call waits for them. Pause, extend and close work at once
for a call that waits.

| Program | What is paid |
|---|---|
| `nexus` | each step and each compaction, also with `--live`; `nexus sessions compact` of a session that has a budget |
| `nexus-develop work` | the plan, each worker, each extra candidate |
| `nexus-develop runner` | each turn; it is reserved before the messages are taken, so no message is lost |

**Children.** A budgeted run puts the budget's id in `NEXUS_BUDGET_ID` for the programs it starts. A `nexus`, `work` or
`runner` that finds it there spends from that budget. It refuses `--budget` with another id and the options that make a
new one. If it cannot reach the ledger it calls no model. Commands that no budget counts (`schedule`, `draft-ui`, `a2a`,
`explain --summarize`, image, music, voice and video) are refused there.

### Files

| File in `<NEXUS data folder>/develop/` | What it holds |
|---|---|
| `budgets.json` | `rev` and `budgets`: id, label, project, state, limits, used, calls in flight, and who spent what |
| `budgets.lock` | present while a program changes the ledger |
| `budgets.audit.jsonl` | one line for each create, pause, resume, extend and close, and for each lost call |

At most 200 budgets are kept; the oldest closed one makes room for a new one.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An agent in a loop spends without end | hard limit of model calls, checked before each one | OWASP LLM10, CWE-770, NIST SC-5 |
| Two processes take the last turn together | reserve under one lock, atomic save; tested with four processes | CWE-362, CWE-367 |
| A child asks for a budget of its own | the inherited id wins, everything else is refused | CWE-862, NIST AC-6 |
| An agent extends or resumes its own budget | there is no tool for it; the commands refuse inside a budgeted run; the window asks in a native dialog | NIST AC-3, CWE-1021 |
| A damaged, missing or locked ledger | no model call; the file is never reset by itself | CWE-636 (fail closed) |
| Hostile numbers or ids | allow-listed ids, bounded numbers, additions that cannot overflow | CWE-20, CWE-190 |
| A server that reports too few tokens | the turn limit does not depend on the server | CWE-345 |
| Who gave more | audit log, without task text | NIST AU-2, CWE-532 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

```bash
# a new budget for this run
nexus --endpoint http://127.0.0.1:11436 --model coder --budget-turns 40 --budget-tokens 200000 "fix the parser"

# when it stops
nexus-develop budget extend bg_0123456789abcdef --turns 20
nexus --resume 0123456789abcdef            # the session remembers its budget

# one budget for several runs
nexus-develop budget create --turns 200 --seconds 7200 --label "week 52"
nexus --budget bg_0123456789abcdef ... "task"
nexus-develop work --budget bg_0123456789abcdef ...
nexus-develop runner --budget bg_0123456789abcdef ...

nexus-develop budget show
nexus-develop budget pause bg_0123456789abcdef
```

In the window: **Develop, Coordinator, Budgets** shows used and limit with Pause, Resume budget and Extend. Resume and Extend
ask in the app's own dialog. Budgets are made in a terminal.

All options: [nexus-develop](../commands/nexus-develop.md#budget-what-agents-may-spend-shp-14),
[nexus](../commands/nexus.md#options).

## 5. Dependencies

No new ones. `serde`, `serde_json` and `getrandom` (ids) were in the crate already.

## 6. Limitations and known risks

* Turns are exact. **Tokens can end a little over the limit**, because a call is let through on an estimate (a third of
  the prompt's bytes and the longest allowed answer). The ledger shows the overrun and gives no further call.
* A call is not started when less than its estimate is left, so some tokens may stay unused.
* Seconds are model time. Your checks, commands and the time you take to answer a question are not counted.
* This limits NEXUS programs. A command that you approve can call a model by itself, or clear `NEXUS_BUDGET_ID`.
* A child finds the ledger only when it uses the same NEXUS data folder. If the run was started with
  `--nexus-data-dir`, the child needs it too; without it, or in a sandbox that hides the folder, it calls no model.
* `--auto` cannot be combined with a budget, because its measuring calls are not counted. `nexus schedule` runs have no
  budget yet. Chats in the window are not counted either.
* Not tried on Windows yet (SHP-PC-E14).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `Budget ... is used up: ...` | run the printed `budget extend`, then the printed `nexus --resume` |
| `waiting for other calls to end` | another run holds the rest; it goes on by itself. After a killed run this takes up to 16 minutes; extend the budget to go on at once |
| `... tokens left and the next call may need ...` | extend the tokens, or use a smaller `--max-tokens` |
| `The budget ledger is damaged` | look at `budgets.json`; move it away to start with an empty one |
| `This run was started inside budget ...` | a child spends from its parent's budget; leave the budget options out |

## 8. Test evidence

Run [`2026-12-26_142219Z_claude-rust_cd9490f`](../../HistoryTest/runs/2026-12-26_142219Z_claude-rust_cd9490f/RUN.md) (Linux, pass): the unit tests of
`task_budget`, `guards_cli`, `agent_cli` and the bridge, and `core/tests/guard_rails_cli.rs`, which starts the real
programs against a fake model server: stop, extend and resume; a nested run that asks for its own budget; four
processes on one budget of seven turns; refused, broken and killed calls; a time limit; `work` and `runner`.
