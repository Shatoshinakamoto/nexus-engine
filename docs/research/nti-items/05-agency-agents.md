# Item 05: agency-agents, everything it has and how NEXUS takes all of it

Owner (2026-12-12): "a lot of features that could be included into nexus-engine; building and including all the
things this has here into the nexus-engine is important." Reviewed from a read-only clone of
`msitarzewski/agency-agents` at `dca2ec4` (2026-12-03), MIT, plus its README and the Agency Agents app page. The
first pass planned only the roster importer (`NTI-12`); this page covers the rest.

## 1. Everything in the repository

| Part | What it is (counted from the clone) | NEXUS takes it as |
|---|---|---|
| **Roster** | **283 agent files** in 18 divisions: engineering 66, specialized 59, marketing 37, game development 21, GIS 13, security 12, design 10, sales 9, testing 9, paid media 7, project management 7, academic 6, product 6, spatial computing 6, support 6, finance 5, healthcare 3, research 1. Each file: YAML front matter (`name`, `description`, `color`, `emoji`, `vibe`) and a persona: identity and memory, core mission, rules, workflow, deliverables, success metrics. | `NTI-12` importer (unchanged): text-only profiles; tools always from NEXUS's allow-lists |
| **Division metadata** | `divisions.json`: label, icon name, colour for each division | the Agents library view's grouping and colours (`NTI-56`) |
| **"NEXUS" doctrine** | `strategy/nexus-strategy.md` ("Network of EXperts, Unified in Strategy"): a seven-phase pipeline (Discover → Strategize → Scaffold → Build with a Dev↔QA loop → Harden → Launch → Operate), a command structure with an Agents Orchestrator, a coordination matrix, risk owners, success metrics | coordinator-workflow team templates (`NTI-55`). **Name clash**: their "NEXUS" is a playbook, not this engine; NEXUS shows it as "The Agency's playbook" with credit, never as a NEXUS feature name |
| **Phase playbooks** | `strategy/playbooks/phase-0..6-*.md`: who activates in each phase and what they deliver | phase columns and checklists on the Develop board (`NTI-55`) |
| **Quality gates** | six gates between phases, each with a gate keeper and pass criteria; on failure, at most 3 re-attempts, then escalation | board gates that block a phase move until the named checks pass (`NTI-55`; same idea as `NTI-52` challenge checks) |
| **Handoff protocol** | a standard handoff document (from/to, phase, task, priority, context, deliverable, acceptance criteria, evidence required) and a QA failure feedback template (attempt n of 3, specific issues) | card templates for agent-to-agent handoffs on the board and in the coordinator (`NTI-55`) |
| **Runbooks** | `strategy/runbooks/`: startup MVP, enterprise feature, incident response, marketing campaign; `runbooks.json` lists each runbook's roster as agent slugs ("one-click team deploy") | one-click team templates: a runbook creates the roster as board actors with their personas (`NTI-55`) |
| **Activation prompts** | `strategy/coordination/agent-activation-prompts.md` | used as the first message when a roster agent starts (`NTI-55`) |
| **Examples** | `examples/`: an 8-agent parallel discovery exercise, landing page, startup MVP, book chapter, workflow with memory | test fixtures for `NTI-55` (does the NEXUS team template reproduce the same deliverable outline?) |
| **MCP memory contract** | `integrations/mcp-memory/`: any MCP server with `remember`, `recall`, `rollback`, `search` gives agents memory across sessions, handoff recall and rollback to a known-good state | `nexus-catdb mcp` offers those four tool names (`NTI-58`); NEXUS already has lessons and research cache underneath |
| **17 tool integrations** | `integrations/` + `tools.json`: install the roster into Claude Code, Codex, Gemini CLI, Copilot, Qwen Code, Cursor, opencode, Osaurus, Aider, Antigravity, Kimi, OpenClaw, Windsurf, Hermes, Mistral Vibe, ZCode, DeepSeek Harness | not needed for NEXUS itself; NEXUS reads the source files. `nexus --agent SLUG` makes the roster usable from the terminal (`NTI-57`) |
| **Desktop app** | Agency Agents app (macOS, Linux, Windows): browse the roster, install agents into tools, deploy a runbook team | the NEXUS Desktop **Agents** library view (`NTI-56`) |
| **Quality scripts** | originality check, division and tool consistency checks, fence lint, install tests | the importer's own checks: every file parses, front matter complete, no duplicate slugs, pinned commit + SHA-256 per file |

## 2. How it fits what NEXUS already has

- Coordinator workflows (`CWF`) and the Develop board already have threads, roles, a PC queue, decisions and
  memory. The Agency's playbook adds **content**: named roles, phase order, gates and handoff forms. NEXUS keeps its own
  engine and imports the content.
- Experience memory (`LRN`) and catdb provide what the MCP memory contract asks for.
- The skill library (`EMB-5`, `NTI-26`) is the home for the persona text; personas are data, never instructions that
  grant tools.

## 3. Security and licence

- MIT, "Copyright (c) 2025 AgentLand Contributors": credit in `CREDITS.md` and keep the licence text with the imported
  files.
- Imported personas are untrusted text (OWASP LLM01 prompt injection): wrapped as role data, scanned for tool-grant
  or "ignore previous" patterns, and never able to change tool permissions, approval rules or the sandbox.
- Pin by upstream commit and per-file SHA-256, like the fast-anything fork; refresh only by a reviewed sync.
- Healthcare, finance and legal personas carry a "not professional advice" note in the UI.

## 4. New plan rows

`NTI-55` runbook team templates (phases, gates, handoffs, activation prompts) on the Develop board and coordinator;
`NTI-56` Agents library view; `NTI-57` `nexus --agent SLUG`; `NTI-58` MCP memory contract on `nexus-catdb mcp`.
`NTI-12` (roster importer) stays the first step; all four depend on it.
