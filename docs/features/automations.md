# Automations with limits (SHP-20)

Plan row SHP-20 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26. The idea is Sheprd's
(CREDITS.md); no code was copied.
Command reference: [commands/nexus-develop.md](../commands/nexus-develop.md#automation-steps-with-limits-shp-20).

## 1. Overview

An automation is a short list of steps for one project folder: pull the newest commits, run a check, start an agent with
a prompt. You write it as JSON. It is not a script: these three steps are all there is. Every automation has a token
limit and a time limit, and it runs only when you approved exactly this text.

## 2. How it works

```mermaid
flowchart TD
  D["Definition (JSON)"] --> A["You approve its SHA-256"]
  A --> R{"Started by you or by your plan"}
  N["Nudge, missed run"] --> Q["A question for you"] --> R
  R --> B["Budget for this run: tokens and seconds"]
  B --> S["Steps in order; the first that fails ends the run"]
  S --> L["Record: last 50 runs, redacted log"]
```

| Field | Needed | Meaning |
|---|---|---|
| `version` | yes | `1` |
| `name` | yes | 1 to 100 characters |
| `project` | yes | The Develop project (`pj_…`) |
| `folder` | yes | Absolute path of the folder the steps work in |
| `steps` | yes | 1 to 16 of `{"pull": {}}`, `{"check": "ck_…"}`, `{"agent": {…}}` |
| `caps.tokens` | yes | 1,000 to 50,000,000 tokens for the whole run |
| `caps.seconds` | yes | 10 to 86,400 seconds for the whole run, waiting included |
| `every` | no | `30m`, `2h`, `1d` (5 minutes to 30 days); without it only you start it |
| `resource` | no | A shared resource (`rs_…`) to hold during the run |

An agent step has `prompt`, `endpoint`, `model`, and optionally `mode` (`plan`, the default, only reads; `auto-edit`
changes files without asking) and `maxSteps` (1 to 60, default 20).

- **Pull** fetches the checked-out branch from `origin` and moves it forward. It never merges, rebases or discards.
- **Check** runs a check of the board. The check needs its own approval of its exact command.
- **Agent** runs like `nexus` with nobody at the terminal: every question is answered no, and it runs no command.
- With a **resource**, the run waits in its queue as class automation, behind people and agents
  ([coordinator](coordinator-workflows.md)).
- A **plan** (`every`) needs a timer that calls `nexus-develop automation run-due`: cron, a systemd timer or Task
  Scheduler. A time that was missed by a whole interval is not made up for; you are asked once for it.
- A **nudge** (`nexus-develop automation nudge ID TEXT`), also from an agent, leaves a question for you. It never starts
  anything.
- **Pause** also ends a run that is on its way: no further model call and no further step.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The text changes after you read it | The approval is the SHA-256 of the definition; a change takes it away; the hash is compared again under the lock when the run starts | CWE-367, CWE-345, NIST CM-5 |
| An agent approves or starts work | Every change except a nudge is refused inside an agent's run and over MCP. Approving needs a typed yes in a terminal or the native dialog, which lists all steps | CWE-862, NIST AC-3, AC-6, OWASP LLM06 |
| Endless or expensive runs | Both limits are required. Each run has a [budget](task-budgets.md) of its own and a clock; a check that calls `nexus` pays from the same budget | CWE-770, CWE-400, OWASP LLM10 |
| Hostile project folder or remote | Hardened git without hooks, filters or config of the project that starts programs; https and ssh only; fast-forward only | CWE-94, CWE-88, NIST SC-7 |
| Secrets in the record | A definition with a key in it is refused; logs are redacted before they are cut and stored; the endpoint's key comes only from `NEXUS_API_KEY` | CWE-312, CWE-532 |
| Two programs at once | Store lock with atomic replace; one run at a time per automation, with a lock of the operating system that a crash frees | CWE-362 |

## 4. How to use it

```bash
nexus-develop automation example > nightly.json   # then edit it
nexus-develop automation add nightly.json         # prints au_…
nexus-develop automation approve au_…             # shows every step, asks for a typed yes
nexus-develop automation run au_…
nexus-develop automation log au_…
```

In the desktop: **Develop › Agents & swarm › Automations**. "Run now" starts a program of its own that goes on when the
window closes.

## 5. Dependencies

None added. Pull needs `git` on PATH.

## 6. Limitations and known risks

- The desktop does not call `run-due` by itself; without a timer a plan does nothing.
- Pull uses no sign-in helper. Private https remotes fail; use ssh with a running agent.
- A check is a program that you approved. It is stopped at the time limit, but nothing else confines it here.
- The refusal for agents rests on two environment variables. A command that you let an agent run without a sandbox could
  remove them; approving still needs a terminal.
- When the program is killed, its last call counts in full, and the open turn is held for review
  ([durable turns](durable-turns.md)). The budget of such a run stays open until you close it.
- "Done" of an agent step is the agent's own word. Put a check after it.

## 7. Troubleshooting

| You see | Do |
|---|---|
| "Approve this automation first" | Its text is new or was changed: look at it and approve it |
| "The check … is not approved" | Approve the check in Develop › Checks |
| Result "Limit reached" (`capped`) | Raise `caps` and approve again, or make the prompt smaller |
| "Your branch and origin went apart" | Merge or rebase by hand |
| "This automation is running" | Wait, or pause it |

## 8. Test evidence

`claude-rust/core/src/automations_tests.rs`, `claude-rust/core/tests/shp20_automations.rs` (the real program, eight at
once, and a fake model server), `claude-ui/tests/automations.test.ts`; run [`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md). Windows is not tested yet (SHP-PC-E20).
