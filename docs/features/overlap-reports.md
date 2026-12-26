# Overlap reports (SHP-4)

**Status:** Experimental. Plan row: [SHP-4](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{overlap,trees_cli,trees_bridge}.rs`, `claude-ui/src/components/develop/DevelopOverlap.tsx`.

## 1. Overview

Agents in separate [worktrees](agent-worktrees.md) do not touch each other's files, but their work meets when you merge it.
Overlap reports show this early: each agent, and you, announce the paths they plan to change, and everybody in the same
repository can see where two plans meet. Before a commit you can check whether somebody else plans to change the files
that you staged.

**This is a hint. It never stops a change or a commit, and nothing may rely on it for permission.**

## 2. How it works

| Who announces | When |
|---|---|
| `nexus` runs, `nexus schedule`, `nexus-develop work` | by themselves, for each file they change |
| Models on `nexus-develop --thread=ID mcp` | with the tool `overlap`, and with each path they claim in [path locks](agent-path-locks.md) |
| You | in the window, or with `nexus-develop overlap announce` |

* Two plans meet when their paths are the same or one is a folder above the other (`src` and `src/a.rs`, not `src/foo` and
  `src/foobar`), or when both name the same symbol, such as `Parser::next`.
* All worktrees of a repository share the plans. All `nexus` runs in one checkout count as one announcer.
* The staged check compares the staged files with the plans in *other* checkouts. Plans in the same one are left out,
  because the staged changes are most likely what they announced.
* A plan ends 4 hours after it was last announced, or when it is withdrawn or dropped.

```mermaid
flowchart LR
  A[agent in worktree 1] -->|announce| S[(plans of the repository)]
  B[agent in worktree 2] -->|announce| S
  S --> R[report: where plans meet]
  C[your staged files] --> K[staged check] --> S
```

**Files.** `<NEXUS data folder>/develop/overlap-plans/<repository key>/<announcer key>.json`, one for each holder and
checkout: `holder`, `tree` (the checkout), `plans` (path, symbol, time). Limits: 256 plans for one announcer, 128
announcers, 200 overlaps in a report.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Text from a model carries paths outside the project, markup or control characters | allow-lists for paths and symbols when they are written and again when they are read; the window renders plain text | CWE-20, CWE-22, CWE-79 |
| A planted file hides or replaces plans | each file counts only under the name of its own holder and checkout; one bad entry and the whole file is ignored | CWE-345 |
| Two programs lose each other's plans | change under one lock file, saved in one step | CWE-362 |
| A model acts as another thread, or looks at another project | the holder is the `--thread` of the program; only folders of that thread's project; a model cannot drop the plans of others | CWE-639, NIST AC-3, AC-6 |
| A model learns your folder names | the tool names a checkout by its last folder only | CWE-200 |
| Floods | the limits above | CWE-400 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

In the window: **Develop, Plan, Plans of agents**. In a terminal:

```bash
cd ~/my-project
nexus-develop overlap announce src/parser.rs --symbol Parser::next
nexus-develop overlap report
nexus-develop overlap staged          # before a commit
nexus-develop overlap withdraw
```

All options: [nexus-develop](../commands/nexus-develop.md#overlap-who-plans-to-change-what-shp-4).

## 5. Dependencies

Git, which must be installed. No new packages.

## 6. Limitations and known risks

* One computer. Plans on other machines (over `nexus-swarm`) are not reported yet.
* A path that meets does not prove a conflict, and a common name such as `new` meets by chance.
* The staged check compares paths, not symbols.
* Any program of your user can write or delete plans.
* A `nexus` run announces what it changes, at the moment of the change; it is not told about overlaps itself.
* Not tried on Windows and macOS yet (SHP-PC-E4).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `not a safe relative path inside the project` | use a path below the current folder, without `..` |
| `Too many plans.` | announce a folder instead of many files |
| An agent that is gone is still listed | **Drop plans**, or `nexus-develop overlap clear KEY`, or wait 4 hours |
| `This folder is not a git repository.` | overlap reports need git |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `overlap` and the bridge, `core/tests/trees_cli.rs` (eight processes that announce at the same time, a
run in a worktree that the staged check finds), `core/tests/{merge_queue_cli,develop_channel_cli}.rs` (the MCP tool, also
read-only) and `claude-ui/tests/develop-trees.test.ts`.
