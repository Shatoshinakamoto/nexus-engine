# Local merge queue for many threads (`SHP-24`)

Status: **Built** for the engine (2026-12-26); not yet tried on Windows or macOS. Plan row:
[`SHP-24`](../roadmap/SHEPRD-CONCEPTS-PLAN.md). Uses [Develop events](develop-events.md) and the checks of the
[Develop tab](develop-tab.md).

## 1. Overview

Several threads finish work on one repository at the same time. Instead of pushing, each **offers** an exact commit. NEXUS
merges the offers in private, runs the check you approved **once for the whole group**, and sends back only the offer that
breaks it. You **land** the rest on your local branch. Nothing is ever pushed: you get the command. This serves the owner's
rule "prove CI locally before any push".

| State | Meaning |
|---|---|
| waiting | in the queue for the next run |
| testing | a run is working on it |
| ready | passed together with the offers before it; you can land it |
| landed | on your local target branch |
| returned | conflict (with the file list), check failed (with the end of the output), or it cannot be merged or written safely |
| withdrawn | taken back by its thread or by you |

## 2. How it works

```mermaid
sequenceDiagram
  participant T as Thread
  participant Q as Queue
  participant P as Person
  T->>Q: offer (commit id is fixed now)
  P->>Q: Run
  Q->>Q: merge waiting offers in order (git objects only)
  Q->>Q: approved check once for the group
  alt it passes
    Q-->>T: message: ready
  else it fails
    Q->>Q: halve the group until one offer is found
    Q-->>T: message: returned
    Q->>Q: go on with the rest
  end
  P->>Q: Land
  Q-->>T: message: landed
  Q-->>P: push command (not run)
```

- **Files:** `<data>/develop/queues/<key>/` holds `queue.json`, two lock files, a private git folder that reads your
  objects without copying them, and the files of the commit under test. All worktrees of a repository share one queue.
- **Order:** first offered, first merged. An offer that conflicts is held; if the offer it conflicts with goes back, it gets
  another try in the same run.
- **Halving:** a group of 32 needs at most 5 more checks to find one breaker. A run uses at most 16 checks (`--max-checks`,
  up to 64). When the limit is reached, nobody is blamed and the rest waits.
- **The branch itself fails:** NEXUS tests it before it blames the first offer. If it fails alone, no offer is returned.
- **The branch moves** during or after a run: the result is dropped and the offers are tested again on the new branch.
- **Land** moves the branch only if it is still the commit the test started from. If the branch is checked out, the
  checkout must be clean and git moves it forward; untracked files in the way stop it.
- **Telling the threads:** a coordinator message with ids and fixed words, and an event of the store `queue`.

Code: `claude-rust/core/src/merge_queue.rs` (queue), `git_run.rs` (git with pinned settings), `merge_queue_cli.rs` (terminal
and MCP tool), `queue_bridge.rs` (window), `claude-ui/src/components/develop/DevelopMergeQueue.tsx` (card).

## 3. How it is secure

Offered commits, their file names and their output are untrusted. The person's checkout, home folder and branch are the
assets.

| Threat | Control | Reference |
|---|---|---|
| Offered code runs with too many rights | it runs only inside the check you approved (exact command, asked again before every run), with a short list of environment variables, in the sandbox without network (bubblewrap, Seatbelt) | CWE-862, CWE-526, NIST SC-39, SC-7 |
| No sandbox on this computer (Windows) | the card and the dialog say so; the window asks before every run; `--sandbox on` refuses | CWE-693, CWE-451 |
| Merge drivers, filters, hooks, submodules start a program | merges use git objects only; hooks, drivers, filters and every transport are off; the repository's config must pass an allow-list; submodules are never opened | CWE-94, CWE-829 |
| File names that reach `.git` or a parent folder; links | such an offer goes back before its files are written; the check's folder must stay inside | CWE-22, CWE-59 |
| Giant trees, endless checks, long output, many offers | caps on files, bytes, time, output, offers (200 open, 20 per thread), group (32) and checks; the whole process group is stopped | CWE-400, CWE-409, CWE-770 |
| A model lands or runs, or touches another thread's offer | the tool has only offer, list and withdraw, for its own offers, from repositories that the person attached to its project; a model can no longer change a project's folders | CWE-639, NIST AC-3, AC-6 |
| Land after something changed | compare and swap on the branch; the window's dialog is tied to the commit it showed | CWE-367 |
| Two runners, or a crash | a lock that the system frees when the program ends; the next run cleans up | CWE-362 |
| Text in an offer steers another model | messages to threads carry ids and fixed words only; the output is shown to the offering thread as data | OWASP LLM01 |
| Control characters in names | replaced before they are stored | CWE-150 |

These controls follow the named standards; that is not a formal compliance claim.

## 4. How to use it

1. In Develop, open the project and set its folder (Settings). Add a check and approve it.
2. Threads offer. A bound model uses the MCP tool: `merge_queue {"action":"offer","commit":"HEAD","title":"..."}`. In a
   terminal:

```sh
nexus-develop queue offer --project pj_0123456789abcdef --repo . --commit my-branch --title "Retry limit"
nexus-develop queue list
nexus-develop queue run --repo . --check ck_0123456789abcdef
nexus-develop queue land --repo .        # prints the push command
nexus-develop queue withdraw of_0123456789abcdef
```

3. Or use **Develop > Plan > Merge queue**: choose the check, press **Run**, then **Land**. Land asks in a window of the
   system. The first offer of a repository comes from a thread or a terminal.

All options: [command page](../commands/nexus-develop.md#queue-local-merge-queue-shp-24).

## 5. Dependencies

git 2.38 or newer (for `git merge-tree --write-tree`); tested with git 2.43. No new library, so no new advisory check.

## 6. Limitations and known risks

- Every check starts from a fresh folder. That keeps offers apart but makes the first build slow. The folder has no `.git`,
  so a check that needs git history fails.
- Git LFS files stay small pointer files in the test. Land refuses when the target branch is checked out and its files use
  git filters; check out another branch first.
- Refused: shallow clones, a submodule as the repository, and repositories whose `.git/config` has keys NEXUS does not know.
- A flaky check can blame the wrong offer. Offer the same commit again.
- Without a sandbox, stopping a run with Ctrl+C can leave the check's program running without a time
  limit; end it yourself. The window has no Stop button; a check ends at its own time limit.
- Merge commits have the neutral author "NEXUS merge queue" and are not signed.
- git may delete a commit that no branch holds after some weeks. An offer of such a commit goes back.
- One computer only. Other machines as runners is `SHP-N14`.
- Windows and macOS are not tested yet (SHP-PC-14).

## 7. Troubleshooting

| You see | Do |
|---|---|
| "Approve this check in Develop before the queue runs it." | open Quality, Checks and approve it; a changed command needs a new approval |
| "Another run is working on this queue." | wait for it; the lock is free as soon as that program ends |
| "... moved since the test, so nothing was landed." | run the queue again |
| "... is checked out with uncommitted changes." | commit or stash them, then land |
| "This is a shallow clone ..." | `git fetch --unshallow` |
| "That folder is not a checkout of a repository attached to this project." | the person sets the folder in the project's Settings |
| "The check fails on main itself" | fix the branch or the check first |

## 8. Test evidence

[`2026-12-26_142517Z_develop-queue_4d7f852`](../../HistoryTest/runs/2026-12-26_142517Z_develop-queue_4d7f852/RUN.md) (pass: 769 Rust and 737 UI tests, 0 failed); the run before it, [`2026-12-26_142143Z_develop-queue_1d5e9c3`](../../HistoryTest/runs/2026-12-26_142143Z_develop-queue_1d5e9c3/RUN.md), failed on a short lock clash, since fixed. Unit tests in `merge_queue_tests.rs` and `git_run.rs` use real temporary repositories;
`core/tests/merge_queue_cli.rs` uses real processes: three offers (one conflicts, one breaks the check), two processes that
offer at once, two runners, and a run that is killed.
