# Runbook team templates: deploy a playbook as a Develop plan (`nexus team`, `NTI-55`)

Status: **Built** (2026-12-12). Plan row: [`NTI-55`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).

## 1. Overview

The pinned agency-agents copy (`third_party/agency-agents/`) ships four scenario runbooks under `strategy/runbooks/`
(startup MVP, enterprise feature, incident response, marketing campaign) and a machine list `strategy/runbooks.json`
that names each runbook's core and optional agents. A runbook says which specialist does what, in which order, and
which quality gate must pass before the next stage. `nexus team` turns one runbook into a **team template**
(`nexus-team-v1`) and, on request, into ordered `plan` items on a Develop board project, so a person can run the
playbook with NEXUS agents instead of reading it by hand.

## 2. How it works

```mermaid
flowchart LR
  J[strategy/runbooks.json] --> B[runbook::build]
  D[strategy/runbooks/SLUG.md] --> B
  R[roster.json optional] --> B
  B --> T[team template nexus-team-v1]
  T -->|team show| O[outline: members, stages, gates]
  T -->|team deploy| P[Develop board: one plan item per stage, dependsOn the stage before]
```

- `claude-rust/core/src/runbook.rs`:
  - `load` reads `runbooks.json` and the runbook document (the path must be exactly `strategy/runbooks/<slug>.md`).
  - `parse_stages` reads `### Week …`, `### Phase …` and `### Step …` sections, their `Agent → task` lines and their
    gate lines (`Quality Gate`, `Gate:`).
  - `parse_prompts` and `parse_card_templates` keep the activation prompts and handoff card templates as reference
    text.
  - `build` joins the members with the roster (slug, division, colour) and lists agents a stage names that are not
    in the team (`outside_team`).
  - `board_items` makes one `plan` item per stage. Its checklist is the stage's tasks plus its gates and the gate
    rule: **three tries, then escalate to the person** (`GATE_MAX_ATTEMPTS = 3`).
- `claude-rust/core/src/bin/nexus.rs`: `team list | show | deploy` (see [`nexus`](../commands/nexus.md)).
- Deploy uses the Develop board's normal `itemAdd` with the model actor, so the items appear in the board like any
  other model-proposed plan; the person still approves the work.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A crafted slug reads files outside the playbook folder | Slug allow-list (lower-case letters, digits, `-`); the document path is built, never taken from the JSON | CWE-22, CWE-20 |
| A link swaps a runbook for another file | Every path part is checked with `symlink_metadata` and links are refused; 1 MiB cap per file, caps on runbooks, stages, lines and members | CWE-59, CWE-400 |
| Runbook text tells the model to skip approvals | Runbook and prompt text are data in board items; deploy writes as the model actor, so the board's approval rules apply; nothing runs on deploy | NIST AC-6, OWASP LLM01/LLM06 |
| Endless retry loops on a failing gate | Gate rule written into each item: three tries, then the person decides | NIST SI-17 (fail-safe), CWE-835 |
| Upstream text changes silently | Playbook files are part of the pinned vendor copy with SHA-256 manifest (`agency-agents.UPSTREAM.json`, 308 files) | SLSA, NIST SR-4 |

Writing the code to these controls does not by itself make it compliant with any standard; that needs an assessment.

## 4. How to use it

```bash
nexus team list                                  # the four runbooks
nexus team show startup-mvp                      # members, stages in order, gates
nexus team show startup-mvp --format json        # the nexus-team-v1 template
nexus team deploy startup-mvp --project pj_0123456789abcdef --nexus-data-dir=/path/to/data
```

Sub-commands come first; global flags such as `--nexus-data-dir=` go after them.

## 5. Dependencies

None new: `serde_json` (already pinned), `crate::roster`. The playbook text comes from the
pinned agency-agents copy (MIT, commit `dca2ec4`), synced with
[`agency_agents_sync.py`](../commands/agency-agents-sync.md).

## 6. Limitations & known risks

- The upstream runbooks are not fully consistent with `runbooks.json`: the startup-MVP scenario names agents
  (Trend Researcher, Executive Summary Generator, Support Responder, Feedback Synthesizer, Experiment Tracker) that
  are not in its team list. `team show` lists them under "named in stages but not in the team" instead of guessing.
- The gate on `startup-mvp` reproduced the outline in order with the Reality Checker gate before launch and 6 of
  the 7 agents in the upstream example; UX Researcher is in the example but not in the runbook's team list.
- Deploy writes plan items only; running the stages with agents is the normal Develop flow, not automatic.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `team` is read as a task | a global flag came before `team` | put `team …` first |
| `no runbook SLUG` | slug not in `runbooks.json` | run `nexus team list` |
| members show no division | no roster file | make one with `nexus-catdb roles import --out` or pass `--roster` |

## 8. Test evidence

- `claude-rust/core/tests/nti55_runbook.rs` (gate report + all four runbooks build with real slugs) and
  `runbook.rs` unit tests: [HistoryTest run 2026-12-12_215757Z_roster-followups_1dd1e7a](../../HistoryTest/runs/2026-12-12_215757Z_roster-followups_1dd1e7a/RUN.md) (pass).
