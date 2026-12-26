# `nexus schedule`: scheduled agent tasks, local only

Plan row: `NTI-63` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), done
2026-12-12. Idea from AnythingLLM / Odysseus scheduled agents ([item 06](../research/nti-items/06-video-list.md)).
Command reference: [commands/nexus.md](../commands/nexus.md#nexus-schedule-nti-63).

## 1. Overview

Run a saved `nexus` task (for example "list the TODO comments of this project in REPORT.md") every few hours or
days, on your own machine, with the same approvals and budgets as a manual run. Nobody is at the keyboard during a
scheduled run, so anything that would ask (a command, a file change in ask mode) is answered **no** and listed for
you to answer later.

## 2. How it works

- `nexus schedule add --every 2h --endpoint URL --model NAME [--root DIR] [--mode ask|auto-edit|plan]
  [--max-steps N] [--check JSON] [--now] "TASK"` saves a schedule (12-hex id) to
  `<NEXUS data>/cli/schedules.json`.
- `nexus schedule run-due` runs every due, unpaused schedule once. Call it from cron, a systemd timer or Windows
  Task Scheduler; or keep `nexus schedule loop` running (checks every minute).
- Each run is a normal `nexus` session (saved; resumable with `nexus --resume SESSION`) with an **unattended
  approver**. The run record keeps time, session id, finished, steps, the questions answered no (≤ 50), and errors;
  the last 50 runs are kept.
  Since 2026-12-26 it also keeps the agent's closing sentence (at most 1,000 characters).
- The next run time moves forward by whole intervals: missed runs are not stacked.
- `list`, `log ID`, `pause ID`, `resume ID`, `rm ID`.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A scheduled run does something nobody approved | unattended approver answers no to every question; command tiers (NTI-81) and the sandbox still apply | AC-3, CWE-862 |
| Endless runs | step budget, one run per schedule per call, interval 5 min..30 days, ≤ 64 schedules | CWE-400 |
| Key stored on disk | `NEXUS_API_KEY` is read from the environment at run time, never saved | IA-5, CWE-312 |
| Schedule file tampered by other users | private folder (0700) and file (0600), atomic writes; a damaged file is an error, never guessed. Windows (NTI-PC-63, 2026-12-13): after each write and before each read the file's DACL is replaced by one owner-only entry (protected from inheritance), and a file owned by another standard account is refused | AC-6, CWE-732, CWE-345 |
| Lost audit trail | every run recorded with its session, refused questions, and commands refused by rule without a question (shells such as `cmd /c`, privilege raisers, inline code, catastrophic commands), shown as `Refused by rule: [argv] (why)` | AU-2, AU-3 |

Local only: there is no remote trigger and no network listener.

## 4. How to use it

```bash
nexus schedule add --every 1d --endpoint http://127.0.0.1:11434 --model qwen2.5-coder \
  --root ~/projects/site --mode auto-edit "list the TODO comments of this project in REPORT.md"
crontab -e   # */10 * * * * nexus schedule run-due
nexus schedule log 3f9a1c2b7d4e   # see refused questions, then: nexus --resume <session>
```

Choose the mode for what the task has to do. `auto-edit` may change files in the project folder. `plan` changes no
files, so it cannot write a report. No mode runs a command that the model asks for while you are away. The command that
you give with `--check` does run, in every mode, each time the model says that it is done.

On Windows, make a task in Task Scheduler for your own account. It needs no administrator rights. As its action, start
the program `conhost` with the arguments `--headless nexus schedule run-due`, so that no window opens. This way was
checked on a Windows PC (section 8).

## 5. Dependencies

None new.

## 6. Limitations and known risks

- `plan` and `ask` modes produce little without a person; `auto-edit` still cannot run commands unattended.
- Two callers can run the same task at the same time. The next run time is saved only after a run ends, and there is no
  lock, so a second `run-due` or `loop` that starts meanwhile runs the task again. Use one caller only, and let it call
  less often than the longest run takes. On Linux, `flock -n FILE nexus schedule run-due` skips a call while another one
  still runs.
- Windows: only `schedules.json` is locked, not the whole CLI folder (locking a folder rewrites the ACL of
  everything under it). Between the atomic rename and the ACL change there is a short window in which the file has
  the folder's ACL; a replacement in that window is owned by the other account and refused on the next load. Keep
  `--nexus-data-dir` on a drive only you can write to.
- `--endpoint` is the server's address without `/v1`; the agent adds the path itself.
- NEXUS Desktop shows and starts the same schedules under Workflows › Scheduled
  ([page](studio-gallery-and-schedules.md)). A task added there can run once or for one of [your agents](my-agents.md);
  `list` and `log` show it too. There only the runtime of this computer is used.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `cannot tell where the NEXUS data folder is` | pass `--nexus-data-dir=PATH` |
| `the schedules file is damaged` | restore it or remove it (all schedules are lost) |
| nothing runs | check `nexus schedule list` for `paused` and `nextAt` |
| `the schedules file belongs to another account; it was not used` (Windows) | someone else wrote it: read it, then remove it and add your schedules again |
| `the schedules file could not be made private` (Windows) | the drive does not support ACLs (FAT/exFAT) or you lack WRITE_DAC: use an NTFS folder you own |

## 8. Test evidence

- `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`: run recorded with its session and 2 refused questions,
  nothing changed on disk, paused schedule does not run.
- `HistoryTest/runs/2026-12-12_215959Z_claude-rust_8967f79`: `schedule::tests` (3).
- `HistoryTest/runs/2026-12-13_100205Z_claude-rust_f9ffbf9`: `commands_refused_by_rule_are_recorded_as_unanswered` (cmd /c and sh -c listed, node still asked); 33
  schedule/agent_cli/code_runner tests pass. The Windows ACL code was type-checked with
  `cargo clippy --target x86_64-pc-windows-gnu -- -D warnings` in a scratch crate (clean).
- `HistoryTest/runs/2026-12-13_095203Z_schedule_a9075ed`: Windows Task Scheduler on a Windows PC with a scripted model
  server, 8 of 8 checks. A task without administrator rights ran the due schedule, the question was answered no and
  listed, nothing changed in the project, and a second start ran nothing. The run also found that the schedule file could
  be changed by other accounts of the PC. The owner-only access list in section 3 was added after this run.
- `HistoryTest/runs/2026-12-26_150906Z_claude-rust_dd4477c`: the four `schedule::tests` passed on a Windows PC, with that
  access list in place. They write and read the file, but they do not read its access list back. No archived run does.
  The run as a whole is marked partial, because tests of other parts failed.


- **Security Standards:** Enforces input/resource bounds (CWE-20, CWE-400) and least-privilege loopback execution (NIST SP 800-53 SI-10, OWASP ASVS L2).
