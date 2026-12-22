# Quality hub: security, optimization and latency auditor; universal sub-panel views

**Status:** Experimental, 2026-12-07. Plan: [`roadmap/QUALITY-HUB-PLAN.md`](../roadmap/QUALITY-HUB-PLAN.md) (QAH ids).

## 1. Overview

NEXUS can audit any project folder you attach for **security**, **optimization** and **latency**:

- It finds the languages and stacks the folder uses (Rust, JavaScript/TypeScript, Python, Go, Java/Kotlin, .NET,
  Ruby, PHP, C/C++, Swift, containers, CI workflows, Terraform, shell).
- It picks the well-known scanners and profilers that fit (for example gitleaks, OSV-Scanner, Semgrep, Trivy,
  cargo audit/deny, npm/pnpm audit, pip-audit, Bandit, govulncheck, gosec, OWASP Dependency-Check, bundler-audit,
  Brakeman, composer audit, cppcheck, Flawfinder, hadolint, zizmor, actionlint; clippy perf, ruff PERF,
  staticcheck, knip; cargo bench, go test -bench, pytest --durations, hyperfine).
- It lists the references that apply: OWASP Top 10, ASVS, API Top 10, LLM Top 10, cheat sheets, CWE Top 25,
  NIST SSDF, CISA KEV, NVD, OSV, GitHub Advisory Database, EPSS, SLSA, Secure by Design, and per-language guides and
  advisory databases (RustSec, ANSSI Rust guide, Go vuln DB, PyPA advisories, SEI CERT C/Java, Rails guide, …),
  plus performance and latency guides (Rust Performance Book, Go diagnostics and PGO, USE method, flame graphs,
  Web Vitals, event-loop guidance).
- A model then does the review in a Develop chat: it reads the tool results and the references, answers with a
  findings table and what it does next, and can put fixes on the plan and propose more checks.

Develop › **Quality · Security · Speed** is one hub with sub-panels: Overview, Security, Optimization, Latency,
Docs & summaries, Checks and Credits. The last three are the existing panels, now included as sub-panels; their old
routes open the hub on their own panel. Any sub-panel can be shown **beside** another (for example Security next to
Checks while checks run).

Across the app, related views now form **hubs** with a strip of tabs on top: Runtime & slicing (Runtime, Fourth
mode, Swarm & Graph), Routing (Router, 9router), Tools & connections (Tools, Workflows, Connections, API), Memory &
records (Memory, Activity), Make & research (Studio, Research). Every view keeps its sidebar entry; the **Merged
hubs** layout preset hides the non-lead members for a shorter sidebar.

## 2. How it works

```mermaid
sequenceDiagram
  participant You
  participant UI as Develop › Quality
  participant Core as audit_kit (Rust)
  participant Board as Develop board
  participant Model as Review chat
  UI->>Core: quality.plan {attached folder}
  Core-->>UI: stacks, tools, references, prompts
  You->>UI: Add installed tools as checks
  UI->>Board: checkAdd (fixed commands)
  You->>Board: Approve… (native dialog: exact command + folder)
  You->>UI: Run approved checks
  UI->>Board: checkRun (one at a time, "Running now")
  Board-->>UI: exit code, output tail → pipeline Done / Problems
  You->>UI: Start AI review
  UI->>Model: prompt + references + check results
  Model-->>Board: findings, plan items, more checks (you accept)
```

- **Core:** `claude-rust/core/src/audit_kit.rs` (`detect`, `plan_tools`, `references`, `review_prompt`, `plan`,
  `cli_run`); bridge `quality.plan {id}` in `audit_bridge.rs`; terminal
  [`nexus-develop audit`](../commands/nexus-develop.md).
- **Status view:** the pipeline per kind is derived from the board each time it changes: find stacks → each tool
  (To do / Waiting for approval / Approved / Running / Done / Problems) → AI review → fix and re-run. **Now** is the
  first step not done, **Next** the two after it. The Overview shows Now/Next for all three kinds and a log of what
  happened in the window.
- **UI:** `components/develop/DevelopQuality.tsx`, `components/SubPanelHub.tsx`, `layout/hubs.ts`,
  `layout/HubStrip.tsx`, preset `merged` in `lib/layoutPrefs.ts`.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A hostile folder injects commands or arguments | Commands come only from the fixed catalog; folder names are only work folders, checked with `workspace::check_rel`; names with control/bidi characters are dropped | CWE-78, CWE-88, CWE-22, CWE-117, CWE-1007 |
| The auditor runs something you did not approve | It runs nothing: tools become Develop checks, which need your approval of the exact command in a native dialog (SHA-256 of argv + folder); "Run approved" runs only approved checks | NIST AC-6, CM-7 |
| Link following or huge trees | Walk skips links, hidden folders (except `.github`), dependency and build folders; capped at 30,000 entries and depth 6 | CWE-59, CWE-400 |
| Prompt injection through repository text or tool output | The prompt names all repository text and tool output as data; the model can only propose board changes, which keep their approval gates | OWASP LLM01 |
| Phishing through links | References are constant https URLs; one-click open only for allow-listed hosts, others are copied | CWE-601 |
| Reading folders you did not attach | `quality.plan` accepts only attached workspace ids | CWE-862, NIST AC-3 |
| Hostile SARIF report (huge, link, crafted JSON) | Only the catalog's fixed report names under planned work folders are read, through `docs_kit::confined` (no `..`, no links); 8 MiB cap, 1,000 findings per report; JSON only; texts cleaned | CWE-22, CWE-59, CWE-400, CWE-502, CWE-117 |
| Tampered UI preferences | Hub and "Show beside" choices are read back only when they name a known panel or view | CWE-20 |

"Installed" means a file with the tool's name is on `PATH`; it is never executed to find out.

## 4. How to use it

1. Develop → open a project → **Quality · Security · Speed**. Attach the project folder if asked (NEXUS asks in a
   native dialog).
2. **Security** (or Optimization / Latency): read the stacks and tools. Press **Add N installed tools as checks**,
   then **Approve…** on each (the dialog shows the command and folder).
3. Press **Run approved checks**. The pipeline shows which one is running, then Done or Problems.
4. Press **Start AI review**. A chat opens with the prompt, the references and the check results. Accept the plan
   items and checks it proposes; re-run until every step is Done.
5. Use **Show beside** to keep Checks or Docs next to the audit. When the window is narrow (1280×820 or less) the
   tabs wrap onto a second line instead of running under the picker (PC check 2026-12-13: Docs & summaries, Checks
   and Credits could not be clicked; `HistoryTest/runs/2026-12-13_113657Z_pc-findings-3_50531c4`).
6. Terminal: `nexus-develop audit plan --root="$PWD"`, `nexus-develop audit prompt --kind=security`.
7. Sidebar: **Layout → Merged hubs** for one entry per hub; the hub strip on top reaches the rest.
8. After checks run, the **Findings** card lists every finding from the tools' SARIF reports (level, CWE, file:line,
   rule); the AI review gets them too. Terminal: `nexus-develop audit findings --root="$PWD"`.
9. Overview › **Scheduled re-audits**: re-run approved checks every 1, 6 or 24 hours while the page is open.
   **Also re-run after each new commit** (QAH-15) checks the folder's commit every minute while the page is open
   and re-runs the approved checks when it changes.
10. If the Overview says **Audit reports are not in .gitignore**, press **Add to .gitignore** (QAH-16) or run
   `nexus-develop audit gitignore --write`.
11. Develop's **Work** tab holds Plan, Brainstorm & Research, Agents & swarm and Coordinator as sub-panels.

## 5. Dependencies

No new crates or npm packages. The tools in the catalog are installed by you; each entry links its install guide.
CVE check status: not applicable to this change (no dependency added); the tools themselves are checked by their
own advisories.

## 6. Limitations & known risks

- Findings come from SARIF reports of gitleaks, semgrep, trivy, bandit and gosec only; other tools show their output tail. The reports (`nexus-audit-<tool>.sarif`) are written in the work folder: add `nexus-audit-*.sarif` to `.gitignore` (the Overview offers **Add to .gitignore**). Bandit's SARIF needs `pip install "bandit[sarif]"`.
- Scheduled and after-commit re-audits run only while the Quality page is open (no background service). The commit
  is read from `.git` files, so a worktree checkout (`.git` is a file) shows "Not a git checkout".
- Some tools fetch advisory data (`uses the network` badge); run them where network use is allowed.
- Reference links open in the browser for the 33 reference hosts the owner approved on 2026-12-07 (QAH-11); a
  link to any other host is copied instead.
- The AI review's quality depends on the model; findings are claims until a check confirms the fix.
- The ShellCheck catalog entry was left out: it needs file arguments, and the catalog never builds commands from the
  folder's file names.
- The Quality steps passed in a real window on Windows on 2026-12-07
  ([2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2](../../HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2/RUN.md), partial as a whole). Later
  additions to the tab were checked in the browser preview only.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| "That folder is not attached." | Attach it again (attachments last for the app run). |
| A tool shows "not installed" | Install it from the guide link, then press **Look again**. |
| "Approve at least one check first." | Press **Approve…** on a tool; the native dialog must be accepted. |
| Check shows Problems | Expected for scanners that exit non-zero on findings; start the AI review to triage. |
| No stacks found | The marker files may be deeper than 6 levels or inside a skipped folder; use `--root` on the subfolder. |

## 8. Test evidence

- Rust tests: [`2026-12-07_054511Z_claude-rust-audit-kit_9aae12d`](../../HistoryTest/runs/2026-12-07_054511Z_claude-rust-audit-kit_9aae12d/RUN.md)
- UI tests: [`2026-12-07_054543Z_claude-ui_9aae12d`](../../HistoryTest/runs/2026-12-07_054543Z_claude-ui_9aae12d/RUN.md)
- Preview click-through (31/31): [`2026-12-07_054600Z_claude-ui-develop-preview_9aae12d`](../../HistoryTest/runs/2026-12-07_054600Z_claude-ui-develop-preview_9aae12d/RUN.md)
- Six repositories planned: [`2026-12-07_054627Z_audit-kit-six-repos_9aae12d`](../../HistoryTest/runs/2026-12-07_054627Z_audit-kit-six-repos_9aae12d/RUN.md)
- SARIF read-back with real gitleaks/bandit/semgrep: [`2026-12-07_063152Z_audit-kit-real-sarif_5cc6059`](../../HistoryTest/runs/2026-12-07_063152Z_audit-kit-real-sarif_5cc6059/RUN.md)
- Second-round Rust / UI / click-through (37/37): [`2026-12-07_063015Z_claude-rust-audit-kit_ae0614f`](../../HistoryTest/runs/2026-12-07_063015Z_claude-rust-audit-kit_ae0614f/RUN.md), [`2026-12-07_063041Z_claude-ui_ae0614f`](../../HistoryTest/runs/2026-12-07_063041Z_claude-ui_ae0614f/RUN.md), [`2026-12-07_063054Z_claude-ui-develop-preview_ae0614f`](../../HistoryTest/runs/2026-12-07_063054Z_claude-ui-develop-preview_ae0614f/RUN.md)
- Reference reachability (partial, 67/90 verified from the cloud): [`2026-12-07_054638Z_audit-kit-links_9aae12d`](../../HistoryTest/runs/2026-12-07_054638Z_audit-kit-links_9aae12d/RUN.md)
