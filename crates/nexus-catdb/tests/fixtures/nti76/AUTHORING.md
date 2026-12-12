# Held-out agent-role-picker evaluation set: how it was written

- **File:** `heldout_tasks.jsonl` (184 tasks, one `{"task", "division"}` object per line, ASCII only)
- **Author:** an independent subagent, 2026-12-12. It never opened the picker code (`crates/nexus-catdb/`), the picker's test data or the earlier 50-task set, the nti12 research scripts, `docs/features/agent-roster.md`, `HistoryTest/`, `docs/research/nti-items/05*`, or the native-tools plan. It did not read git history. No picker or search tool was built or run, so no task was tuned against one.

## Method
1. **Draft (blind to agent files).** I wrote 159 tasks using only the 18 division ids and labels in `divisions.json` and general knowledge of what people ask for. I varied length and tone, and none of the wording comes from the agent files.
2. **Label check.** I skimmed the front matter (`name`, `description`) of every agent file in each division. I kept a label only when that division's agents in this roster actually cover the task. Tasks that were ambiguous between divisions were rewritten to be clear or dropped. I then added tasks for the thin divisions (healthcare, research, spatial-computing, support). The added tasks were checked against the roster as they were written.

## Per-division counts
academic 10, design 11, engineering 14, finance 10, game-development 10, gis 11, healthcare 7, marketing 11, paid-media 10, product 10, project-management 11, research 8, sales 10, security 11, spatial-computing 9, specialized 13, support 8, testing 10. **Total 184.**

## Step-2 relabels, rewrites and drops
Relabelled:
- The thesis literature review on urban heat islands moved from academic to **research**, because the Research Synthesist covers literature review and the academic agents do not.
- The prompt for an agent to follow a multi-step workflow moved from specialized to **engineering**, because the Prompt Engineer lives in engineering.

Rewritten so the label is clear:
- academic: "Why do people procrastinate?" became a novel villain's psychology task (Psychologist). Personal Growth Mentor and Organizational Psychologist in specialized overlapped with the original.
- academic: the philosophy-paper task became a sample-size and test-choice task (Statistician). The roster has no philosophy agent.
- healthcare: the diabetes evidence summary became a task about rewording a startup's overstated clinical claims (Clinical Evidence Agent).
- finance: the AP double-payment controls task became a bookkeeping internal-controls task. The original overlapped with the specialized Accounts Payable Agent.
- specialized: the GDPR checklist became a GDPR privacy program with a DPO (Data Privacy Officer). The original overlapped with the support Legal Compliance Checker and the security Compliance Auditor.
- support: the help-center and infrastructure tasks were reworded toward knowledge-base and routine maintenance work.

Dropped, because no division clearly owns them or two divisions overlap:
- healthcare: HIPAA for a messaging feature (overlaps security and engineering), discharge instructions, telehealth triage workflow, medical device documentation, EHR-to-FHIR mapping, clinic consent forms. The roster's healthcare agents cover clinical-claim evidence, founder narrative and ministry-of-health engagement, not these.
- academic: linguistics study plan
- design: low-vision dashboard accessibility (overlaps testing and engineering)
- specialized: sales spreadsheet visualization (overlaps support), token design for a loyalty program
- marketing: finding micro-influencers
- product: competitor gap analysis (overlaps the specialized Business Strategist)
- project-management: offsite logistics
- support: angry refund email, canned replies, queue triage (all overlap the specialized Customer Service agent)

## Known residual overlaps (kept, judged best-fit)
- Sales cold outreach and objection handling: the specialized Sales Outreach agent also covers these. They were labelled **sales**, which has the dedicated agents.
- Cloud cost and FinOps work is labelled **engineering**, where the FinOps Engineer lives.
- Cash-flow and runway forecasting is labelled **finance**. The support Finance Tracker partly overlaps.
- Server maintenance is labelled **support** (Infrastructure Maintainer). The engineering SRE and DevOps agents partly overlap.
- WCAG audits are labelled **testing** (Accessibility Auditor). The engineering Section 508 specialist partly overlaps.
