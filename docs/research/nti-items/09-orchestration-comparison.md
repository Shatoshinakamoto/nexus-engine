# Item 09: orchestration and method kits compared with NEXUS (`NTI-13`)

Owner list (2026-12-12): agentic-flow, oh-my-claudecode, and the video's "productivity" kits superpowers, spec-kit,
BMAD, Taskmaster, planning-with-files, gstack and deja-vu. Plan row `NTI-13`: a written comparison (feature → NEXUS
equivalent → gap), then one measured study. Read from shallow read-only clones on 2026-12-12; no code is copied, ideas
are credited, and claims are the projects' own unless this page says it measured them.

## 1. What was read

| Project | Commit read | Licence | Kind |
|---|---|---|---|
| `ruvnet/agentic-flow` | `5b23c74` | MIT in `package.json` only, no LICENSE file: treat as all rights reserved (item 06 rule) | agent framework: semantic router, "self-learning" hooks, 66 agents, MCP tools |
| `Yeachan-Heo/oh-my-claudecode` | `a1ae209` | MIT | multi-agent layer on Claude Code: Team pipeline, tmux workers that are other CLIs, autopilot/"ralph" loops |
| `obra/superpowers` | `522986d` | MIT | skill set enforcing a method: brainstorm → plan → worktree → subagent per task → TDD → review → finish |
| `github/spec-kit` | `425e9b1` | MIT | spec-driven development: constitution → specify → plan → tasks → implement → converge; extensions, presets, catalogs |
| `bmad-code-org/BMAD-METHOD` | `5b9138e` | MIT | "chief of staff" agent, named specialist agents, fast lane vs full depth planning |
| `eyaltoledano/claude-task-master` | `c0c98d3` | MIT **with Commons Clause** (not open source: no selling) | PRD → task graph with dependencies, complexity analysis, expand, next task, research |
| `OthmanAdi/planning-with-files` | `0873f1d` | MIT | three Markdown files (plan, findings, progress) reloaded by hooks after a context reset |
| `garrytan/gstack` | `2359c02` | MIT | slash-command roles (`/review`, `/qa`, `/gstack-ship`), destructive-command guard, edit freeze, published evals |
| `vshulcz/deja-vu` | `1e23e03` | MIT | search across 53 agents' local transcripts, cross-agent handoff, recovery packet after compaction, edit-span restore |

## 2. Feature → NEXUS equivalent → gap

| Feature (source) | NEXUS today | Gap | Decision |
|---|---|---|---|
| Staged team pipeline plan → PRD → exec → verify → fix loop (oh-my-claudecode Team; BMAD; superpowers) | Coordinator workflows (`CWF`): coordinator + worker threads, messages, PC queue, decisions, directives; Develop board with Plan/Ask/Auto modes and subthreads | none in kind; NEXUS's loop is thread-based instead of fixed stages | covered |
| Workers that are other CLIs in tmux panes (oh-my-claudecode) | fast-anything agent spec; `NTI-62` study | already planned | `NTI-62` |
| "Keep going until verified" loop (oh-my-claudecode `ralph`) | CWF standing rules; Develop Auto mode; "a model's done without passing checks goes to review" | none | covered |
| Verification before completion: no success claim without a fresh check (superpowers) | Develop queue rule above; HistoryTest rule "never report a test as passed without archived evidence" | none | covered |
| Systematic debugging: hypothesis, minimal repro, then fix (superpowers) | `CAP-420` scientific-method gate in `nexus-store` coordination (`HYPOTHESIS_FORMULATED → MINIMAL_REPRO_TEST_RUN → HYPOTHESIS_CONFIRMED` before a mutation lease) | none | covered |
| Test-first enforcement, delete code written before its test (superpowers) | checks attached per project; no test-first rule | small: an optional board rule "a task's test must fail before its change" | folded into `NTI-82` (a converge check can ask for the failing test) |
| Isolated git worktree per task (superpowers) | `CAP-419` leases on worktree paths; no automatic worktree per task | small | not now (leases already stop collisions) |
| Spec → plan → tasks → implement → **converge**: compare the code with the spec and append unbuilt work as tasks (spec-kit) | Develop Brainstorm/Plan sections, board items with `dependsOn`, Plan mode lists board changes | **converge** step is missing: nothing compares the finished code with the plan and adds what is left | **new `NTI-82`** |
| Planning depth by change size: fast lane vs full depth (BMAD) | the person picks Ask/Plan/Auto | the board does not suggest the depth | folded into `NTI-82` (converge reports size; the person picks) |
| PRD → task graph, complexity score, expand a complex task, "next task" (Taskmaster) | board items, `dependsOn` with loop refusal, "Today's focus" queue | no complexity score or automatic split | folded into `NTI-82`; ideas only (Commons Clause) |
| Context reset recovery: plan/findings/progress files reloaded by hooks (planning-with-files); bounded "recovery packet" with goal, decisions, files, last checks after compaction (deja-vu) | Develop **Compact** (model summary) and the compacted summary in the context window; CWF memory export | the summary is free text: settled decisions, touched files and the last check can be lost | **new `NTI-83`** (study first) |
| Search over other agents' transcripts, cross-agent handoff, edit-span restore, blame by agent session (deja-vu) | catdb lessons (`LRN`), CWF memory, EMB task ledger | NEXUS cannot read other tools' local histories | **new `NTI-84`** (opt-in importer, privacy rules first) |
| Destructive-command guard on the shell tool: HIGH deny, MEDIUM ask by command families incl. PowerShell, fail closed on unreadable input (gstack `careful`/`guard`; their replay of 254,322 agent commands: 930 of 948 destructive caught) | risk is per **tool** (`readonly`/`write`/`destructive`, missing = destructive); the `nexus` agent runs argv only (shells, privilege raisers and inline code refused by `develop::bypass_refusal`) and asks for every new command; StickyApprover (`NTI-68`) remembers refusals | every card looks the same, so a tired yes to `git push -f` or `rm -r` reads like a yes to `ls`; nothing is refused for its content | **new `NTI-81`** (measured) |
| Directory-scoped edit freeze (gstack `freeze`) | guardrail scope + leases | none | covered |
| Review panel: several focused passes plus a second model, versus one plain read (gstack: 78.9% vs 42.2% of planted bugs found on their PRs) | no review action in Develop; reviews are human or ad hoc | **no review action and no measurement for local models** | **new `NTI-80`: the measured study for this row** |
| Real-browser QA that reproduces a bug and adds a test (gstack `/qa`) | `NTI-10` browser agent + `nexus-browse` | the QA flow on top (reproduce → fix → test) | after `NTI-10`'s gate; noted in `NTI-78` wiring |
| PR that carries its own evidence (gstack `/gstack-ship`) | HistoryTest runs linked from every report | none | covered |
| "We delete what loses" after a controlled eval (gstack) | owner rule 2026-12-06: build only what measures better | none | covered |
| Semantic router: embed the task, nearest agent intent, top-k with confidence (agentic-flow `SemanticRouter`) | `nexus-catdb roles` suggestions (`NTI-12`, 64% top-1, gate 80% open) | same idea; NEXUS already measured it below its gate | `NTI-76` |
| Learning from outcomes: trajectories with rewards feed routing (agentic-flow "SONA", claimed +55% quality) | `LRN` lessons from failures; no outcome-weighted routing | claims not reproduced; no outcome data yet | after `NTI-76` (needs routed outcomes to learn from) |
| Extensions, presets, workflow overlays, self-hosted and air-gapped catalogs (spec-kit) | MCP gateway catalog, Develop connectors, skill library (`NTI-26`) | none in kind | covered |
| Session diagnosis: read the transcript, report what went wrong with line evidence (superpowers `diagnosing-superpowers`) | Quality hub audits code, not sessions | small | noted for `NTI-83` (the packet's evidence lines) |

## 3. The measured study: review panel versus one read (`NTI-80`)

Why this one: it is the clearest gap (no review action at all), the claim is measurable with NEXUS's own models, and
it fits the owner's LiveCodeBench-style method (one greedy sample per item, scored pass/fail).

- **Items.** Solutions that pass all of their problem's tests: accepted answers from the LiveCodeBench harness runs
  (`scripts/lcb`; its problem set ships tests but no reference solutions), topped up from a public set that ships
  reference solutions with tests. Each gets one planted bug from fixed mutation operators (off-by-one, flipped
  comparison, wrong variable, dropped edge case, swapped arguments), plus the same number of unmutated controls. A
  mutant is kept only if the problem's own tests fail on it, so every planted bug is real. Tests run in the LCB
  harness sandbox.
- **Arms.** (a) one read: "review this function; is there a bug, where?"; (b) panel: three focused passes
  (correctness against the statement, edge cases, data flow) and a final merge; (c) panel plus a second local model
  for the merge. Same models in every arm: Qwen2.5-Coder 1.5B and 7B on the native runtime.
- **Score.** Found = the answer names the mutated line (± 1 line); false alarm = a bug claimed on a control. Paired
  bootstrap intervals per arm.
- **Gate.** Build a Develop **Review** action only if the panel finds at least 10 points more planted bugs than one
  read at no more than 5 points more false alarms, on both model sizes.

## 4. New rows

`NTI-80` review-panel study (above). `NTI-81` command-content risk tiers on the `nexus` agent's RUN approval cards,
measured by replay. `NTI-82` converge step on the Develop board. `NTI-83` recovery-packet study. `NTI-84` opt-in importer for
other agents' local transcripts. Full rows are in the plan's status table.
