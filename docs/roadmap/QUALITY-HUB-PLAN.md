# Quality hub plan: security auditor, optimization, latency, and universal views (QAH)

- **Status:** QAH-0..QAH-13 and the optional extras QAH-15..17 done on `main` 2026-12-07; QAH-14 real-window check passed on the PC 2026-12-07.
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
| QAH-9 | SARIF findings: gitleaks, semgrep, trivy fs/config, bandit and gosec write `nexus-audit-<tool>.sarif` in their work folder; `audit_kit::collect_findings`, `nexus-develop audit findings`, bridge `quality.findings`; findings table (level, CWE, file:line, rule) and findings fed to the AI review prompt | done |
| QAH-10 | Scheduled re-audits: opt-in every 1, 6 or 24 hours while the Quality page is open; approved checks only; next-run time on the Overview (after-commit trigger not built) | done |
| QAH-11 | Reference hosts on the external allow-list (owner chose "Add the reference sites" 2026-12-07): 33 exact hosts in `links.ts` / `links.rs`, documented in files/claude-desktop-allowlists.md; test keeps every reference URL allowed | done |
| QAH-12 | Develop Work hub: Plan, Brainstorm & Research, Agents & swarm and Coordinator as sub-panels of one tab; the sub-panel follows the section so the rail still filters chats | done |
| QAH-13 | Model run of the AI review on a real local model: Gemma 4 E2B on the native runtime (cloud CPU) answered the security prompt with real SARIF findings in the asked format, 5-row table, no invented CVEs; one OWASP mapping slip (CWE-798 as A04) ([run](../../HistoryTest/runs/2026-12-07_070850Z_quality-ai-review-model_01fb43b/RUN.md)) | done |
| QAH-14 | Real desktop window check of Quality + hubs: passed in the DEV-11 Windows PC pass 2026-12-07 (panel, attach, add + approve check, AI review, Show beside, Runtime hub strip; `HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a*`). The after-commit re-run was skipped because no audit tool is installed on the PC | done |
| QAH-15 | Optional extra (owner 2026-12-07): re-audit after each new commit while the Quality page is open. `audit_kit::git_head` reads `.git` files (git not run, ref names allow-listed, links refused), bridge `quality.head`, `nexus-develop audit head`, Overview option polled every 60 s | done ([tests](../../HistoryTest/runs/2026-12-07_073914Z_claude-rust_c8e809d/RUN.md), [preview 10/10](../../HistoryTest/runs/2026-12-07_074039Z_claude-ui-develop-preview_c8e809d/RUN.md)) |
| QAH-16 | Optional extra: keep the tools' SARIF reports out of git. Overview notice + "Add to .gitignore" (bridge `quality.gitignore`, `nexus-develop audit gitignore --write`), append-only, linked `.gitignore` refused | done (same runs) |
| QAH-17 | Optional extra: optimization and latency review prompts on a real native model (Gemma 4 E2B, cloud CPU): structured, honest "hypothetical" rows without tool results, no invented numbers ([run](../../HistoryTest/runs/2026-12-07_075139Z_quality-ai-review-model_c8e809d/RUN.md)) | done |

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

## 7. Second round (2026-12-07, after the owner's workspace clean-up request)

- QAH-9: real tools checked: gitleaks 8.30.1, bandit 1.8.6 and semgrep 1.188.0 run with the catalog argument lists
  wrote SARIF that `audit findings` read back: 1 + 4 + 2 findings with CWE-798, CWE-78, CWE-502, CWE-259
  ([`2026-12-07_063152Z_audit-kit-real-sarif_5cc6059`](../../HistoryTest/runs/2026-12-07_063152Z_audit-kit-real-sarif_5cc6059/RUN.md); the first try [`2026-12-07_063122Z_audit-kit-real-sarif_ae0614f`](../../HistoryTest/runs/2026-12-07_063122Z_audit-kit-real-sarif_ae0614f/RUN.md) lacked the gitleaks CWE mapping). trivy, gosec SARIF
  flags are from their documentation and not run here (not installed in the cloud).
- QAH-10 / QAH-12 in the UI; Rust [`2026-12-07_063015Z_claude-rust-audit-kit_ae0614f`](../../HistoryTest/runs/2026-12-07_063015Z_claude-rust-audit-kit_ae0614f/RUN.md), UI [`2026-12-07_063041Z_claude-ui_ae0614f`](../../HistoryTest/runs/2026-12-07_063041Z_claude-ui_ae0614f/RUN.md), click-through 37/37 [`2026-12-07_063054Z_claude-ui-develop-preview_ae0614f`](../../HistoryTest/runs/2026-12-07_063054Z_claude-ui-develop-preview_ae0614f/RUN.md).
- Reports are written into the person's folder: add `nexus-audit-*.sarif` to `.gitignore` (gitleaks runs with
  `--redact`, so secrets are not copied into its report).

## 8. PC checks for the later full pass

PC runs are paused (owner, 2026-12-07); one full local pass on the owner's PC will cover everything. Checks this plan
needs there:

- `QAH-14`: in the real desktop window, Develop › "Quality · Security · Speed": attach a repository, Overview shows
  stacks, Now/Next, the current commit and (if missing) the .gitignore notice; make a commit with "Also re-run after
  each new commit" on and see the approved checks re-run within a minute; Security sub-panel: add, approve and run one check (e.g. gitleaks), findings table fills;
  "Start AI review" opens the "Audit · Security review" chat; "Show beside" puts two sub-panels side by side; a
  reference link opens in the system browser; the hub strip on Runtime pages switches between hub members.
- Develop › Work tab: Plan, Brainstorm & Research, Agents & swarm and Coordinator sub-panels; the rail filters chats.
- Settings › Layout "Merged hubs" preset hides the merged entries and the strips still reach them.
- Windows: the same checks with the Windows Job Object sandbox for local tools (DEV-36b/c).
