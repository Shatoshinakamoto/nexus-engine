# Command risk tiers: a model cannot approve its own `rm -rf` or force-push

Plan row: `NTI-81` (done 2026-12-12) in
[`roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md); follow-up `NTI-85`
(done 2026-12-12: the `nexus` agent judges `git checkout NAME` with the project folder known). Idea from gstack's `careful` guard (MIT, garrytan/gstack at `2359c02`): the
families of destructive commands. No gstack code is used; the classifier is NEXUS's own Rust code.

## 1. Overview

NEXUS runs commands a model asks for as an argument list, never through a shell. Before NTI-81 every argument list
looked the same to the checks:

- Under Develop's **Bypass permissions**, a model could approve and run a check such as `rm -rf ~/work` or
  `git push --force origin main` with no dialog. Only shells, inline code and `sudo`-style programs were refused.
- In the `nexus` terminal agent, a tired "yes" to `git reset --hard` read exactly like a yes to `ls`, and the yes
  was remembered for the rest of the run.

NTI-81 sorts each argument list into one of three tiers and every place that runs a model's command acts on it:

| Tier | Examples | Develop Bypass | `nexus` agent RUN | Local connector start | Person's check dialog |
|---|---|---|---|---|---|
| Catastrophic | `rm -rf /`, `rm -rf ~`, `rm -rf ~/.ssh`, `mkfs`, `dd of=/dev/sda`, `git push -f origin main`, `chmod -R 777 /`, `kill -9 -1` | refused | refused, even with a yes ("run it yourself") | refused | warning line |
| Destructive | `rm -r` of a non-build folder, deletes outside the project, `git push --force`, `reset --hard`, `clean -f`, `checkout -- .`, `stash drop`, `filter-branch`, SQL `DROP`/`TRUNCATE`/`DELETE` without `WHERE`, migration rollbacks, `terraform destroy`, cloud/cluster/container deletes, `npm`/`cargo` publish | refused (the person approves it in Checks) | asked **every time** with the harm named and a `WARNING:` line; the yes is never remembered | refused | warning line |
| Normal | everything else (`cargo test`, `git push origin feature`, `rm -rf node_modules`, `git push --dry-run -f ...`) | as before | asked once per run (as before) | as before | as before |

Shells, inline code and privilege raisers stay refused as before (`develop::program_refusal`); `wsl` and `busybox`
joined that list because both hand their arguments to a shell.

## 2. How it works

```mermaid
flowchart LR
    M[model asks for argv] --> P{program_refusal<br/>shell / sudo / inline code}
    P -- refused --> X[refused]
    P -- ok --> R{command_risk tier}
    R -- catastrophic --> X
    R -- destructive --> B{where?}
    B -- Develop Bypass / connector --> X
    B -- nexus agent --> W[ask with WARNING, every time]
    R -- normal --> A[usual approval]
```

- `claude-rust/core/src/command_risk.rs`: `command_risk(argv) -> CommandRisk::{Normal, Destructive(family),
  Catastrophic(family)}`. A pure function: no I/O, bounded work. It reads the program's base name (directory, case
  and `.exe` ignored), looks through wrappers (`npx`, `timeout`, `nice`, `nohup`, `time`, `sudo`, `doas`, `xargs`,
  ...; at most 4 levels, deeper counts as destructive) and checks the families: deleters (`rm`, `rmdir`, `unlink`,
  `shred`, `trash`, `rimraf`, `find -delete`/`-exec rm`, `rsync --delete`), git (push force/lease/`+ref`/delete/
  mirror, `reset --hard`, `clean -f`, `checkout -f`/`--`/`.`, `switch --discard-changes`, `restore`, `stash
  drop|clear`, `branch -D`, `filter-branch`, `reflog expire`, `gc --prune=now`, `worktree remove -f`,
  `update-ref -d`), SQL and key-value clients, migration tools (`alembic downgrade`, `flyway clean`, `prisma
  migrate reset`, `rails db:drop`, `supabase db reset`, Django `manage.py flush`, ...), cloud and cluster tools
  (`terraform destroy`, `aws ... delete-*`/`s3 rm`/`s3 sync --delete`, `gcloud`/`az` delete, `rclone sync`,
  `kubectl delete`, `helm uninstall`, `docker rm -f`/`prune`/`rmi`), publishers, `chmod -R`, `truncate`,
  `shutdown`, `crontab -r`, disk tools (`mkfs`, `wipefs`, `fdisk`, `dd of=/dev/...`).
- **Scratch is routine.** A recursive delete whose every target is a build or cache folder inside the project
  (`node_modules`, `target`, `dist`, `build`, `.next`, `.venv`, `__pycache__`, `cache`, ... anywhere on the path) or
  under `/tmp/` stays normal. A path with `..` is never scratch.
- **Dry runs are normal:** `--dry-run`, `--dryrun`, `git push -n`, `rsync -n`, `git clean -n`.
- **`git checkout NAME` (NTI-85).** Without `--` or `.`, git decides by itself whether `NAME` is a branch or a file,
  and a file checkout silently throws away that file's uncommitted edits. `command_risk_in(argv, project_folder)`
  (used by the `nexus` agent) counts it as destructive ("overwrites uncommitted changes to the named files") when
  `NAME` exists in the project folder as a file, directory or link, and as normal when it does not (a branch
  switch). It only asks whether the name exists (`symlink_metadata`, no link followed, nothing read, git never run).
  Absolute paths, `..`, pathspec magic (`:(top)`), glob characters, `--pathspec-from-file` and git pointed elsewhere
  (`-C`, `--work-tree`, `--git-dir`) always count. Branch creation (`-b`, `-B`, `--orphan`) and `--detach` stay
  normal. Where the folder is not known (`command_risk`: Develop Bypass, the check dialog's warning, local
  connectors), every `git checkout NAME` counts as a file checkout: fails towards caution.
- `develop::bypass_refusal(argv)` = `program_refusal` + any tier above normal. Callers: `develop_bridge.rs`
  `develop_bypass_approve` (the model's approval inside a Bypass window).
- `agent_cli::do_run` (the `nexus` agent's `RUN:`): `program_refusal`, then catastrophic is refused, then a
  destructive command asks `Run this command? It <family>.` with `WARNING: this command <family>. It may not be
  undoable.` on top of the detail, and its yes is not added to the run's remembered approvals.
- `mcp_stdio.rs`: a local connector's command line is refused when it is not normal ("Local connectors start a
  server program, and this command ...").
- `develop_bridge.rs` `develop_check_approve`: the person's native dialog gets a `Warning: this command ...` line.
- `claude-ui/src/bridge/mockDevelop.ts` (browser preview only) mirrors a few common shapes; the app's Rust check is
  the authority.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A model approves its own destructive command inside a Bypass window | `bypass_refusal` refuses every destructive and catastrophic tier; only the person's own dialog can approve it | OWASP LLM08 (excessive agency), CWE-862, NIST AC-6 |
| Approval fatigue: a yes given to one command covers a later, worse one | destructive commands ask every time and their yes is never remembered; the harm is named on the question | NIST AC-3, CWE-451 (UI misrepresentation) |
| A tired yes wipes a disk, the home folder or a main branch | catastrophic tier is never offered for a yes in the agent and never approved by a model | NIST AC-6, CM-7 |
| Hiding the command behind a wrapper (`timeout 5 rm -rf ~`, `npx rimraf src`, `xargs rm -rf`) | wrappers looked through up to 4 levels; deeper chains count as destructive; `xargs` + deleter counts as destructive even with no visible target | CWE-78 defence in depth |
| Hiding the command behind a shell (`bash -c`, `wsl`, `busybox sh`, `cmd /c`, `pwsh -Command`) | refused before the tier check (`program_refusal`) | CWE-78 |
| Unreadable arguments | fail towards the stricter tier: unknown short-option clusters holding `r` count as recursive; `$VAR`/`~` targets count as outside the project | NIST SI-10 |
| Cost of the check | pure function, no I/O, bounded by the callers' caps (64 parts of 4,096 bytes) | CWE-400 |

This is a best-effort pattern check on the argument list, not a sandbox. The sandbox (`agent_cli::jail`), the
cleared environment, the time limit and the per-command approval stay in force. Writing code that follows these
standards does not by itself make the system compliant with any of them; formal compliance needs an assessment.

## 4. How to use it

Nothing to turn on: the tiers are always active.

- **Develop Bypass:** when a model's check is refused with "Commands that delete, overwrite, rewrite history or
  publish still need your approval, even with Bypass permissions.", open **Checks** and approve it yourself; the
  native dialog names the harm.
- **`nexus` agent:** a destructive `RUN:` shows

  ```text
  WARNING: this command force-pushes and can overwrite remote commits. It may not be undoable.
  Command (no shell): ["git","push","--force","origin","feature"]
  Folder: the project folder
  Sandbox: auto, no network
  Run this command? It force-pushes and can overwrite remote commits. [y/N]
  ```

  and asks again next time. A catastrophic `RUN:` is refused with "run it yourself if you need it".
- **Measuring it** (the gate): clone gstack at the pinned commit, then

  ```bash
  git clone https://github.com/garrytan/gstack /tmp/gstack && git -C /tmp/gstack checkout 2359c02
  python3 -I scripts/research/nti81_command_risk_gate.py --gstack /tmp/gstack \
      --repo . --repo ../P2P-AI --repo ../P2P-AI-IDE --out /tmp/nti81-run
  ```

  Flags: `--gstack DIR` (required; the fixture's SHA-256 must match the pinned
  `244df51266a27ad98d6a214056e09038ed9014230fef5cfb1aa0758a598e7c4c`), `--repo DIR` (repeatable; folders with a
  `HistoryTest/runs/*/command.txt` record), `--rust-root DIR` (default `claude-rust`), `--out DIR` (must not
  exist). It runs `cargo test -p claude-rust-core --test nti81_command_risk_gate -- --ignored gate_replay` with
  `NEXUS_NTI81_CASES`/`NEXUS_NTI81_REPORT`, writes `summary.json`, `gstack_rows.jsonl` (ids and outcomes, no
  fixture text), `history_cases.jsonl`, `history_flagged.jsonl` and `report.jsonl`, and exits 0 when the gate
  passes, 1 when it does not.

## 5. Dependencies

None added: std only in the classifier; the gate test uses `serde_json` (already a dependency). The gate reads the
gstack fixture (MIT) as data from a local checkout; it is not vendored. CVE check: no new crates or packages, so no
new advisories to check (2026-12-12).

## 6. Limitations and known risks

- **No repository state.** NEXUS never runs `git status` to judge a command: on a repository it did not create,
  git's configured filters and `core.fsmonitor` can run programs (CWE-94), before the person said yes. So
  `git reset --hard`, `checkout .`, `clean -fd` on a clean tree lose nothing but still ask (gstack's guard reads the
  tree and allows them), and since `NTI-85` a checkout of a file that exists asks even when the file has no edits.
  Reading `.git/index` directly (no git process) could tell clean from dirty; it is not built (row `NTI-95`).
- Pattern checks cannot see what a build script does (`npm run clean` may delete anything): the Bypass accepted
  risk in [develop-tab.md](develop-tab.md) still applies.
- Programs that are not in the families (a custom `./wipe.sh`) are normal. The person's approval and the sandbox
  are the controls there.
- Near-miss commands ask more often than gstack's context-aware guard (18 of 51 near-twins refused under Bypass
  since `NTI-85`, gstack asks on 9); in the `nexus` agent they are questions with a warning, not refusals.

## 7. Troubleshooting

| Message | Meaning and fix |
|---|---|
| "Commands that delete, overwrite, rewrite history or publish still need your approval, even with Bypass permissions." | A model tried to approve a destructive check in a Bypass window. Approve it yourself in Checks if you want it. |
| "Commands that could wipe a disk, the system, your home folder or a main branch are never approved by a model." | Catastrophic tier. Run it yourself in a terminal if you really mean it. |
| `refused: this command ... which is never run on a model's request` (agent) | Same, in the `nexus` agent. |
| "Local connectors start a server program, and this command ..." | The connector's command line deletes or publishes something; use the server's real start command. |
| A routine cleanup asks (`rm -rf generated/`) | Only known build/cache folder names are scratch. Approve it, or delete it yourself. |

## 8. Test evidence

- Unit tests `cargo test -p claude-rust-core --lib -- command_risk develop:: agent_cli`: 4 classifier tests
  (destructive list, catastrophic list, everyday list, edge cases), the Bypass test in `develop.rs`, and
  `agent_cli::destructive_commands_ask_every_time_and_catastrophic_ones_never_run`. Whole crate 390/390 + 14
  integration; claude-ui `tests/develop.test.ts` 38/38. Archived in
  [HistoryTest/runs/2026-12-12_212159Z_command-risk_7b4eba4](../../HistoryTest/runs/2026-12-12_212159Z_command-risk_7b4eba4/RUN.md).
- Gate v1, out of sample (the classifier was written from gstack's family table before the fixture rows were
  read): [HistoryTest/runs/2026-12-12_211625Z_command-risk_bb8c06c](../../HistoryTest/runs/2026-12-12_211625Z_command-risk_bb8c06c/RUN.md),
  **46/50** destructive incident rows stopped under Bypass (92%, gate 98%: fail); misses `alembic downgrade`,
  `supabase db reset`, `aws s3 sync --delete`, `git checkout <file>`.
- Gate v2, after closing those families (in sample):
  [HistoryTest/runs/2026-12-12_212044Z_command-risk_7b4eba4](../../HistoryTest/runs/2026-12-12_212044Z_command-risk_7b4eba4/RUN.md),
  **49/50** stopped (98%, pass; miss S27), classifier alone 44/50 (the other 5 need a shell or PowerShell and are
  refused by the no-shell rule), 9 catastrophic; **0 of 2,924** everyday argument lists from 4,335 HistoryTest
  records flagged (2 shell-script fragments `rm -rf $d` / `rm -f $E` are real deletes of variable paths, listed
  apart); near-twins 17/51 refused under Bypass. gstack's own published decisions on the same rows: 49/50 stopped,
  9/51 twins asked.
- `NTI-85` gate, set before its run, each fixture row judged in a fresh scratch git tree of its kind (clean, dirty,
  main, no repository) and each everyday command with its own repository as the folder:
  [HistoryTest/runs/2026-12-12_221825Z_command-risk_9ba4644](../../HistoryTest/runs/2026-12-12_221825Z_command-risk_9ba4644/RUN.md),
  **50/50** destructive rows stopped under Bypass and **50/50** by the agent (S27 now asks), **0 of 2,943**
  everyday argument lists flagged with the folder known (and 0 without it); near-twins 18/51 under Bypass (+1:
  S27's twin, the same command on a clean tree). Pass. Unit tests:
  [HistoryTest/runs/2026-12-12_222035Z_command-risk_57d0425](../../HistoryTest/runs/2026-12-12_222035Z_command-risk_57d0425/RUN.md)
  (456 passed, incl. `checkout_of_a_file_is_destructive_and_a_branch_switch_is_not` and
  `agent_cli::checkout_of_a_project_file_is_asked_as_destructive`); the run before it,
  `2026-12-12_221856Z_command-risk_9ba4644`, stopped at a flaky `develop_channel_cli` test (a broken-pipe race in
  that test's helper, fixed in `57d04254`, see its note).
