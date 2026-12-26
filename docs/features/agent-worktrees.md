# Agent worktrees (SHP-3)

**Status:** Experimental. Plan row: [SHP-3](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{agent_worktrees,trees_cli,trees_bridge}.rs`,
`claude-ui/src/components/develop/DevelopWorktrees.tsx`, `claude-ui/src/lib/threadFolder.ts`.

## 1. Overview

Two agents in one folder change the same files. An agent worktree gives an agent a checkout of its own: a second folder of the
same repository, on a branch of its own. You make it, let the agent work there, merge the branch when you like the
result, and remove the folder. [Path locks](agent-path-locks.md) are for several agents in one folder.

## 2. How it works

| Step | What happens |
|---|---|
| New | `git worktree add` makes the folder in the NEXUS data folder, on the new branch `agent/<name>`, at your current commit. Changes that you did not commit are not carried over |
| Own | A Develop thread can own one worktree of a repository. Its path locks, its merge queue offers and, when you attach the folder, its chat in the window then work there |
| Run | `nexus --worktree ID` runs an agent there. ID is the worktree's id or the thread that owns it |
| Finish | A report says what removing the folder would delete. Nothing is changed |
| Remove | Asks you, then deletes the folder. The branch and its commits stay unless you ask for more |

```mermaid
flowchart LR
  P[person: new] --> G[folder + branch agent/name]
  G --> A[agent works there]
  A --> F[finish: report of what would be lost]
  F -->|yes to this report| D[folder removed, branch kept]
  A -->|merge or merge queue| M[your branch]
```

**Where they are.** `<NEXUS data folder>/develop/agent-worktrees/<repository key>/<id>/`, with the record `<id>.json`
beside it. They are ordinary git worktrees: `git worktree list` shows them.

**The report** counts changed and new files that are in no commit, files that git ignores (such as `.env` or build
output), commits on no branch at all, and commits that are only on this branch. It shows up to 50 of each, with the total.

**States.** *Ready*; *gone* (somebody deleted the folder; removing it tidies up); *something else now* (another repository or a
link is in its place; NEXUS does not touch it); *partly removed* (a removal was interrupted; the report lists the files that are
left).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Work is lost | removal needs a report and a yes to that report. When a file, a commit or a state changed since, it is refused | CWE-367, NIST CP-9 |
| Deleting a folder that NEXUS did not make | the folder is computed from a checked id, must not be a link and must be a worktree of this repository, checked in both directions | CWE-22, CWE-59, CWE-73 |
| An agent still works there | the removal takes the whole folder in the path lock table; an agent that holds a path there stops it | CWE-362 |
| An agent removes a worktree | there is no tool for it; commands that an agent run starts are refused; the window asks in a native dialog | CWE-862, NIST AC-3, AC-6 |
| A repository runs programs through hooks or filters | git runs with both off, and the repository's settings are checked first | CWE-94, CWE-829 |
| A thread uses the worktree of another project | only repositories that are attached to the thread's own project count | CWE-639 |
| Names as options or paths | allow-list for branches, ids and slugs | CWE-88, CWE-20 |
| Filling the disk | 32 worktrees for each repository | CWE-400 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

In the window: **Develop, Plan, Agent worktrees**. Type a name, choose a thread if you like, **New worktree**, then **Attach
folder**. In a terminal:

```bash
cd ~/my-project
nexus worktree new builder
nexus --worktree builder-0a1b2c3d --endpoint http://127.0.0.1:11434 --model NAME "add the retry limit"
nexus worktree finish builder-0a1b2c3d          # what would be lost, and how to merge
git merge agent/builder
nexus worktree remove builder-0a1b2c3d --delete-branch
```

All options: [nexus](../commands/nexus.md#nexus-worktree-shp-3).

## 5. Dependencies

Git, which must be installed. No new packages.

## 6. Limitations and known risks

* NEXUS does not merge for you. Use `git merge`, or offer the commit to the [merge queue](merge-queue.md).
* Files that git ignores, such as `node_modules` or `.env`, are not copied into a new worktree.
* Git LFS files are small pointer files there until you run `git lfs pull`.
* Edits hidden with `git update-index --assume-unchanged` or `--skip-worktree` are not in the report.
* A worktree with submodules of its own cannot be removed by NEXUS; use your own git.
* When git fails in the middle of making one, for example because the disk is full, the new branch can stay behind.
* A model that is not told so does not know that it works in a worktree. A thread on MCP sees its folder in the answer of
  `path_locks` with `op: list`.
* An editor that is open on the folder is noticed only on Windows, where the removal then stops.
* Not tried on Windows and macOS yet (SHP-PC-E3).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `The branch agent/... exists already.` | choose another name or `--branch` |
| `Something changed there since you looked.` | read the new report, then say yes again |
| `An agent is working there` | wait, or take its lock away with `nexus-develop locks unlock` |
| `That folder is no longer the worktree NEXUS made` | look at the folder and remove it yourself |
| `git could not remove the worktree. It may be locked` | `git worktree unlock FOLDER` |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `agent_worktrees` and the bridge, `core/tests/trees_cli.rs` (an agent run in a worktree, twelve processes
that make worktrees at the same time, refused removals), `core/tests/merge_queue_cli.rs` (a thread's own worktree) and
`claude-ui/tests/develop-trees.test.ts`.
