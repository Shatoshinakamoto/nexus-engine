# Turn checkpoints (SHP-2)

**Status:** Experimental. Plan row: [SHP-2](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{checkpoints,trees_cli,trees_bridge}.rs`,
`claude-ui/src/components/develop/DevelopCheckpoints.tsx`.

## 1. Overview

A checkpoint is a copy of the files of a git checkout as they are now: the tracked files with your unsaved-to-git
changes, and new files that git does not ignore. You can see what changed since, and put the files back. With one
switch, `nexus` takes a checkpoint before and after every agent turn, so that you can undo a turn as a whole.

Checkpoints are kept beside your branch. They are in no history, `git log` does not show them, and an ordinary
`git push` does not send them.

## 2. How it works

| Step | What happens |
|---|---|
| Take | NEXUS copies your git index to a private file, adds changed and new files there, and writes one commit object that no branch points to. Your own index, your files and your staged changes stay as they are |
| Name | The commit gets the hidden name `refs/nexus/checkpoints/<branch key>/<time>-<random>`. The branch key is the start of the SHA-256 of the branch name |
| Compare | Git compares two checkpoints, or a checkpoint and the files now |
| Restore | NEXUS first takes a checkpoint of the state now. Then the branch goes back to the commit of the checkpoint, and only files that differ are written or removed |
| Tidy | 50 checkpoints are kept for each branch. The oldest automatic ones go first |

```mermaid
flowchart LR
  F[files on disk] --> P[private copy of the index]
  P --> C[(commit under refs/nexus/checkpoints)]
  C -->|diff| V[changed lines]
  C -->|restore: the state now is saved first| F
```

**Before a message in a Develop chat.** With the same switch on, each message you send there takes one, so that
[rewind](rewind-and-fork.md) can put the files back.

**Around agent turns.** `nexus checkpoint auto on` (or the switch in the window) is for one repository, with its
worktrees. After that `nexus`, `nexus schedule` and `nexus-develop work` take a checkpoint at the start and at the end
of each run. When nothing changed, no second one is made. A checkpoint that cannot be made never stops the run; the
reason is printed.

**What is left out**

* Ignored files (`.gitignore`, and your own global ignore file).
* New files whose names look like secrets, such as `.env`, `*.pem`, `id_ed25519` or `credentials.json`. They are named,
  and you can include one by hand. The name decides, not the content. A secret in a file that git already tracks is saved
  like the rest of that file.
* Submodules and other repositories inside the folder.

**The IDE.** The record is the one that the checkpoints of NEXUS P2P IDE use. NEXUS lists and restores the
checkpoints that the IDE made (`refs/p2p-ide/checkpoints/`), marked "from the IDE". It never deletes them. The IDE does not list
the ones that NEXUS made yet; that needs a change there.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A repository makes git run a program (hooks, filters, external diff) | git runs with hooks, filters, text conversion and network off, and the repository's settings are checked first | CWE-94, CWE-829 |
| Secrets are copied into git objects | new files with such names are left out before git reads them; saving one needs `--include` or a native dialog | CWE-538, CWE-312 |
| A restore destroys work | the state now is saved first; a file that this saved state does not hold is never written over or removed; refused during a merge or rebase, on another branch, and while an agent holds a path lock | NIST CP-9, CP-10, CWE-367 |
| File names in git objects lead outside the folder | only plain paths below the checkout, with no link on the way | CWE-22, CWE-59 |
| A planted ref looks like a checkpoint | id, branch key, parent and record must all fit, or the ref is ignored | CWE-20, CWE-345 |
| An agent restores by itself | there is no tool for it; the command needs a typed word or `--yes`; the window asks in a native dialog and refuses a model | CWE-862, NIST AC-3, AC-6 |
| A huge folder fills the disk | 20,000 new files, 50 MiB for one, 512 MiB together, 50 checkpoints for each branch | CWE-400 |
| Labels carry control characters or keys | labels are cleaned and known key shapes masked | CWE-117, CWE-532 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

In the window: attach the project's folder (Chat, Workspace), then **Develop, Plan, Checkpoints**. In a terminal:

```bash
cd ~/my-project
nexus checkpoint auto on                 # before and after every agent turn in this repository
nexus checkpoint take "before the refactor"
nexus checkpoint list
nexus checkpoint diff 1800000000000-0a1b2c3d
nexus checkpoint restore 1800000000000-0a1b2c3d
```

All options: [nexus](../commands/nexus.md#nexus-checkpoint-shp-2).

## 5. Dependencies

Git, which must be installed. No new packages.

## 6. Limitations and known risks

* A checkpoint is a copy in the same `.git` folder, not a backup against a broken disk.
* After a restore nothing is staged. The files are right, but what you had staged is not staged again.
* Commits that the restore moves the branch away from stay reachable through the checkpoint of the state before, as
  long as that is kept.
* Files that you marked with `git update-index --assume-unchanged` count as unchanged.
* Git LFS files are saved as they are on disk, in ordinary git objects.
* Folders with file names that are not UTF-8 cannot be saved.
* A run that is killed has a checkpoint at the start and none at the end.
* Deleted checkpoints free their space only when git next tidies the repository (`git gc`).
* `git push --mirror` sends every ref, so it would send checkpoints too.
* Not tried on Windows and macOS yet (SHP-PC-E2).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `Finish or abort the merge, rebase, cherry-pick or revert first.` | do that, then try again |
| `This repository has no commit yet.` | make a first commit |
| `That checkpoint was taken on another branch` | switch to that branch |
| `An agent is working here` | wait for it, or take its lock away with `nexus-develop locks unlock` |
| `Too many or too large new files` | add build output to `.gitignore` |
| `NEXUS does not run git here: .git/config sets ...` | that setting can start a program; remove it if you do not need it |
| `A file could not be removed; it may be open in another program.` | close the program and restore again; the message names the checkpoint of the state before |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `checkpoints` and the bridge, `core/tests/trees_cli.rs` with the real programs (an agent run with
the switch off and on, eight processes that take checkpoints at the same time, hostile input), and
`claude-ui/tests/develop-trees.test.ts`.
