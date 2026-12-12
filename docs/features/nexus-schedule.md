# `nexus schedule`: scheduled agent tasks, local only

Plan row: `NTI-63` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), done
2026-12-12. Idea from AnythingLLM / Odysseus scheduled agents ([item 06](../research/nti-items/06-video-list.md)).
Command reference: [commands/nexus.md](../commands/nexus.md#nexus-schedule-nti-63).

## 1. Overview

Run a saved `nexus` task (for example "check the dependency advisories and write a report") every few hours or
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
- The next run time moves forward by whole intervals: missed runs are not stacked.
- `list`, `log ID`, `pause ID`, `resume ID`, `rm ID`.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A scheduled run does something nobody approved | unattended approver answers no to every question; command tiers (NTI-81) and the sandbox still apply | AC-3, CWE-862 |
| Endless or overlapping runs | step budget, one run per schedule per call, interval 5 min..30 days, ≤ 64 schedules | CWE-400 |
| Key stored on disk | `NEXUS_API_KEY` is read from the environment at run time, never saved | IA-5, CWE-312 |
| Schedule file tampered by other users | private folder (0700) and file (0600), atomic writes; a damaged file is an error, never guessed | AC-6, CWE-732 |
| Lost audit trail | every run recorded with its session and refused questions | AU-2, AU-3 |

Local only: there is no remote trigger and no network listener.

## 4. How to use it

```bash
nexus schedule add --every 1d --endpoint http://127.0.0.1:11434/v1 --model qwen2.5-coder \
  --root ~/projects/site --mode plan "list outdated dependencies and their advisories in REPORT.md"
crontab -e   # */10 * * * * nexus schedule run-due
nexus schedule log 3f9a1c2b7d4e   # see refused questions, then: nexus --resume <session>
```

## 5. Dependencies

None new.

## 6. Limitations and known risks

- `plan` and `ask` modes produce little without a person; `auto-edit` still cannot run commands unattended.
- Windows Task Scheduler setup is documented, not tested (PC check `NTI-PC-63`).
- No desktop panel yet (Develop tab follow-up with `NTI-88`).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `cannot tell where the NEXUS data folder is` | pass `--nexus-data-dir=PATH` |
| `the schedules file is damaged` | restore it or remove it (all schedules are lost) |
| nothing runs | check `nexus schedule list` for `paused` and `nextAt` |

## 8. Test evidence

- `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`: run recorded with its session and 2 refused questions,
  nothing changed on disk, paused schedule does not run.
- `HistoryTest/runs/2026-12-12_215959Z_claude-rust_8967f79`: `schedule::tests` (3).
