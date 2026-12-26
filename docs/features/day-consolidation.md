# Sum up the day (SHP-25)

**Status:** Experimental. Plan row: [SHP-25](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{dream,coord,mind_bridge}.rs`, `claude-ui/src/components/develop/DevelopDream.tsx`.

## 1. Overview

Threads write messages, decisions and lessons all day, and most of it is forgotten. This picks what may help later and
proposes it as short notes for the [project memory](coordinator-workflows.md). You accept or decline each note.

## 2. How it works

```mermaid
flowchart LR
  M[Messages and answered decisions of the day] --> R{Model named?}
  R -->|no| F[Fixed rules]
  R -->|yes| L[Model on this computer]
  L -->|no answer| F
  F --> P[Proposals in Project memory]
  L --> P
  P -->|you accept| N[Memory note that threads see]
```

* **Fixed rules** give at most three notes a day: decisions with their answer, lines that begin with a word such as `Lesson:`,
  `Learned:`, `Remember:`, `Gotcha:` or `Root cause:`, and hand-offs.
* **A model**, when you name one, gets the newest 24,000 characters of the day and writes at most four notes. The call can be
  paid from a [budget](../commands/nexus-develop.md).
* It runs when you press the button or use the command. After the opt-in it runs once a day from the time you set, while the
  Coordinator page is open or when a timer calls `nexus-develop dream run-due`. A missed day is made up for, at most 48 hours back.
* A second run replaces its own waiting proposals of the same name, and nothing else.

Settings are in `<NEXUS data folder>/develop/dreams.json`. The event file gets one line for a run that had something to propose.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A model writes into the memory that steers all threads | proposals only; accepting is the person's and names the text that was shown | OWASP LLM06, CWE-367 |
| A message tells the summing model what to do | the day is one fenced block, named as data; the answer can only become proposals | OWASP LLM01 |
| Project notes leave the computer | only `http` on this computer; no key is kept | CWE-200 |
| Keys in notes | masked before the model reads them; a proposal with one is refused | CWE-312 |
| Endless or repeated runs | one call with a time and token limit, the budget, and the time of a run is saved before it starts | CWE-770, CWE-362 |
| An agent starts it or changes its settings | refused, in the window and in the terminal | NIST AC-6, CWE-862 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

In the window: **Develop**, **Coordinator**, card **Sum up the day**; then look at **Project memory** below it. In a terminal:

```bash
nexus-develop dream run --project ID
nexus-develop dream set --project ID --endpoint http://127.0.0.1:11435 --model NAME
```

All options: [nexus-develop dream](../commands/nexus-develop.md#dream-sum-up-the-day-shp-25).

## 5. Dependencies

None new.

## 6. Limitations and known risks

* The rules find lessons only in lines that begin with one of the words above. Write them that way.
* A small model can state something wrong in good words. Read a note before you accept it.
* Status lines and the chats themselves are not read.
* NEXUS installs no timer. With the window closed and no timer, the daily run waits.
* The time is kept in UTC, so it moves by an hour when the clocks change.
* Not tried on Windows yet (SHP-PC-E25).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `The model must run on this computer` | use the address of a local server, such as `http://127.0.0.1:11435` |
| `The model was not used: ...` | start that server, check the name, or look at the budget; the rules were used |
| `another note of that name waits for you` | accept or decline that one first |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `dream` and the bridge, `core/tests/develop_channel_cli.rs` and
`claude-ui/tests/develop-mind.test.ts`.

The idea is from Sheprd ([CREDITS.md](../../CREDITS.md)); no code was copied.
