# Quality hub plan: security auditor, optimization, latency, and universal views (QAH)

- **Status:** QAH-0..QAH-8 built on `main` 2026-12-07; QAH-9..QAH-14 open.
- **Asked by:** the owner, 2026-12-07 (thread "Build native documenter and project summaries"):
  1. "include built in security auditor, and optimizations, and latency improvements … automate doing these things
     properly using all potential security related links … language specific … security audit links … automate
     with the llms … amazing display and status views of it going on and what it's doing and what it's doing next".
  2. "look over all that there is ui wise and see where things can be made into universal or merged views similar to
     included subviews / subpanels … or can still be kept and also included as a sub panel as well through out the ui".
- **Related plans:** [Documenter and summaries (DOC)](./DOCUMENTER-AND-SUMMARIES-PLAN.md),
  [Develop tab and NEXUS CLI (DEV)](./DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md), [Latency plan (LAT)](./LATENCY-PLAN.md),
  [Coordinator workflows (CWF)](./COORDINATOR-WORKFLOWS-PLAN.md).

## 1. What already existed (reused, not rebuilt)

| Piece | Where | How QAH uses it |
|---|---|---|
| Develop checks: commands proposed by person or model, approved in a native dialog bound to SHA-256 of argv + folder, run in an attached folder | `claude-rust/core/src/develop.rs`, `DevelopChecks.tsx` | Every auditor tool becomes a check; nothing new can run commands. |
| Develop chats with a first prompt (`startThread`) and ```` ```nexus-develop ```` blocks | `views/Develop.tsx`, `lib/develop.ts` | The AI review is a Develop chat; the model proposes fixes (`itemAdd`) and checks (`checkAdd`). |
| Documenter, summaries, layout findings | `docs_kit.rs`, `DevelopDocs.tsx` (DOC) | Embedded as the Docs sub-panel. |
| Credits scan | `DevelopCredits.tsx` | Embedded as the Credits sub-panel. |
| Repository advisory scan | `scripts/advisory-scan.py` (UNX-SEC-11) | Stays the repo's own scan; QAH gives the same kind of scan to any project. |
| Latency lab and LAT backlog | `docs/roadmap/LATENCY-PLAN.md` | NEXUS's own engine latency work stays there; QAH's latency auditor is for the person's projects. |
| External link allow-list | `shared/links.ts`, `core/src/links.rs` | Reference links open only on allow-listed hosts; others are copied (no widening without the owner). |

## 2. Design

```mermaid
flowchart LR
  F[Attached folder] -->|list only| K[audit_kit::detect]
  K --> P[audit_kit::plan: tools per stack, references, prompts]
  P -->|quality.plan| UI[Develop › Quality]
  UI -->|checkAdd| C[Develop checks]
  C -->|person approves exact command| R[checkRun in the folder]
  R --> S[Pipeline: done / now / next]
  UI -->|startThread + prompt + results| M[AI review chat]
  M -->|nexus-develop blocks| B[Plan items + more checks]
  B --> S
```

- **Native core** `claude-rust/core/src/audit_kit.rs`: lists the folder (no file content read, links skipped, bounded),
  finds 14 stacks (Rust, JS/TS, Python, Go, Java/Kotlin, .NET, Ruby, PHP, C/C++, Swift, containers, CI workflows,
  Terraform, shell) and the shallowest folder of each, picks tools from a fixed catalog (38 entries: 24 security,
  8 optimization, 6 latency; lockfile-specific variants only where the lockfile exists), adds 57 references
  (OWASP Top 10/ASVS/API/LLM/cheat sheets, CWE Top 25, NIST SSDF, CISA KEV, NVD, OSV, GitHub advisories, EPSS, SLSA,
  Secure by Design, and per-language guides and advisory databases), and writes one review prompt per kind.
- **Status view:** the pipeline is worked out from the board on every change: find stacks → each tool (to do /
  waiting for approval / approved / running / passed / problems) → AI review → fix and re-run. "Now" is the first
  step not done; "Next" the two after it. The Overview shows Now/Next for all three kinds plus a window activity log.
- **Automation with models:** "Start AI review" opens a Develop chat with the prompt plus each check's exit code and
  output tail. The prompt names repository text as data (OWASP LLM01), asks for a findings table (security: ID,
  severity, CWE, OWASP, file:line, evidence, fix; optimization/latency: impact, change, how to measure), what it will
  do next, and optional plan items and checks. Optimization and latency prompts require a measurement for each idea
  (owner rule 2026-12-06: build only what benchmarks show helps).
- **Universal views:** `components/SubPanelHub.tsx` (tab strip + "Show beside" second panel, remembered per hub) and
  app-wide hub strips (`layout/hubs.ts`, `layout/HubStrip.tsx`).

## 3. View map (whole app, 2026-12-07) and what was merged

| Today | Kind of view | Decision |
|---|---|---|
| Develop › Checks, Credits, Docs & summaries | project quality | **Merged** into Develop › Quality as sub-panels (with Security, Optimization, Latency, Overview); their routes still open the hub on their own panel. |
| Runtime (+ its GPU, Neuro, Retrieval, Sessions tabs), Fourth mode, Swarm & Graph | runtime control | **Hub "Runtime & slicing"**: strip on all three; sidebar entries kept. |
| Router, 9router (and Develop › Routing for the gateway) | request routing | **Hub "Routing"** for Router + 9router; Develop › Routing stays inside Develop (project-scoped). |
| Tools, Workflows, Connections, API | what models can reach | **Hub "Tools & connections"**. |
| Memory, Activity | records | **Hub "Memory & records"**. |
| Studio, Research | long creative/research sessions | **Hub "Make & research"** (loose fit; first to split if it confuses). |
| Home, Chat, Models, Develop, Help, Settings, IDE | top-level work | Kept alone. |
| Develop › Brainstorm & Research vs Research view | different things (project notes vs proof sessions) | Kept apart; cross-link planned (QAH-12). |
| Models › Model Workshop vs ModelWorkshop page | same component | Already a sub-panel. |

The **"Merged hubs"** sidebar preset (Layout menu) hides non-lead hub members from the sidebar; the hub strip still
reaches them. Default layout is unchanged, so nothing moves for people who do not pick it.

## 4. Tasks

| ID | Task | Status |
|---|---|---|
| QAH-0 | Inventory of existing checks/credits/docs/latency/links pieces (section 1) | done |
| QAH-1 | `audit_kit::detect`: stacks, shallowest folders, language counts; links/hidden/dependency folders skipped; hostile names dropped | done |
| QAH-2 | Tool catalog + `plan_tools` (lockfile variants, PATH probe without running) and `nexus-develop audit` (plan, prompt, links) | done |
| QAH-3 | Reference catalog (57) and reachability check of every URL (github.com and cisa.gov pages are blocked by the cloud proxy; see the evidence run) | done |
| QAH-4 | Bridge `quality.plan {id}` (attached folders only, read-only) | done |
| QAH-5 | Develop › Quality hub: Overview, Security, Optimization, Latency sub-panels; add tools as checks, approve, run approved, start AI review | done |
| QAH-6 | Live pipeline (done / now / next) from board state; window activity log | done |
| QAH-7 | `SubPanelHub` with "Show beside"; Docs, Checks, Credits embedded | done |
| QAH-8 | App-wide hubs (5) with strips; "Merged hubs" sidebar preset | done |
| QAH-9 | Parse tool output into structured findings (SARIF from semgrep/gitleaks/trivy/osv-scanner `--format sarif`) and show a findings table with CWE ids | open |
| QAH-10 | Scheduled audits: re-run approved audit checks on a timer or after each commit (person opt-in) | open |
| QAH-11 | Ask the owner whether to add reference hosts (owasp.org, cwe.mitre.org, nist.gov, …) to the external allow-list so they open with one click | open (owner decision) |
| QAH-12 | More hubs inside Develop (Plan + Brainstorm + Coordinator as "Work"), cross-links Research ↔ Develop ideas | open |
| QAH-13 | Model run of the AI review on a real local model (needs the PC queue or a cloud model connection) | open |
| QAH-14 | Real desktop window check of Quality + hubs (joins the DEV-11 PC click-through) | open |

## 5. Security

- Read-only core; tools only as Develop checks needing the person's approval of the exact command (NIST AC-6,
  CM-7); fixed argv from the catalog (CWE-78/88); work folders checked with `workspace::check_rel` (CWE-22); walk skips
  links (CWE-59) and is bounded (CWE-400); names cleaned of control/bidi characters (CWE-117, CWE-1007).
- Reference links are constants; the UI opens only allow-listed hosts (CWE-601) and copies the rest.
- Prompts treat repository text as data (OWASP LLM01); the model can only propose board changes; the person's
  approval gates still apply.
- Hub choices are UI state in localStorage, read back only when they name a known panel or view (CWE-20).

## 6. Results of the first build (2026-12-07)

- Rust: 8 `audit_kit` tests + 1 bridge test; core lib 301 pass after merge with `main` ([`2026-12-07_054511Z_claude-rust-audit-kit_9aae12d`](../../HistoryTest/runs/2026-12-07_054511Z_claude-rust-audit-kit_9aae12d/RUN.md)).
- UI: 323 tests pass (new `tests/quality.test.ts`: pipeline states, preview plan, hub rules) ([`2026-12-07_054543Z_claude-ui_9aae12d`](../../HistoryTest/runs/2026-12-07_054543Z_claude-ui_9aae12d/RUN.md)).
- Preview click-through: 31/31 (Quality tab, attach, Now/Next, add/approve/run, Show beside, Docs embedded, AI review
  chat with prompt, Runtime and Tools hub strips) ([`2026-12-07_054600Z_claude-ui-develop-preview_9aae12d`](../../HistoryTest/runs/2026-12-07_054600Z_claude-ui-develop-preview_9aae12d/RUN.md)).
- Six repos planned with `nexus-develop audit plan`: stacks found match each repo (for example P2P-AI: Rust, JS/TS,
  Python, Go, C/C++, containers, CI, shell) ([`2026-12-07_054627Z_audit-kit-six-repos_9aae12d`](../../HistoryTest/runs/2026-12-07_054627Z_audit-kit-six-repos_9aae12d/RUN.md)).
- Reference reachability: 67 of 90 URLs verified; github.com, cisa.gov and csrc.nist.gov could not be verified from
  the cloud proxy (partial, [`2026-12-07_054638Z_audit-kit-links_9aae12d`](../../HistoryTest/runs/2026-12-07_054638Z_audit-kit-links_9aae12d/RUN.md)).
