# Easy-to-use interfaces plan (UIX plan)

Status: **In progress** (2026-12-26). Row ids `UIX-*`. `UIX-01` to `UIX-06` are in the monolithic repository
(`docs/roadmap/project-plans/A4-A9-RESEARCH-ARCHITECTURE-AND-UI-PLAN.md`, section 6; universal row `U32`); this plan goes on
from `UIX-07` and covers every project that has a screen.

Owner ask (2026-12-26, section A-9): make every project's interface robust and accessible, so that people can reach
everything the projects can do; replace text boxes with choices that fill themselves in, and keep typing possible; use
patterns people know from popular apps; keep it simple, with the advanced and developer controls still there.

## 1. Rules for every screen

1. **Pick, don't type** (`CCR-3`). A box whose values the app can know offers them, and still accepts any text. A number has
   minus and plus buttons and its limits. A folder has a Browse button.
2. **Start from the goal.** The first screen asks what the person wants to do, in their words, not in ours.
3. **Fix it where it shows.** A screen that needs a service has the button that starts it. No screen sends a person to a
   terminal for something the app can do.
4. **Simple first, nothing hidden for good.** Three levels (Simple, Power, Developer) set how much shows; search finds every
   screen and tab at every level.
5. **Raw data is the last resort.** Structured input is a form made from its own schema, with "Edit as JSON" beside it.
6. **Everyone can use it.** WCAG 2.2 AA: keyboard, focus, names, contrast, small windows. Checked in a real browser.
7. **Looking is safe.** Opening a screen or a list changes nothing; what changes something still asks.

## 2. What was studied

Ideas only. No code, pictures or text were taken.

| Source | What it does | Used for |
|---|---|---|
| [ui-ux-design-library](https://github.com/justinhartman/ui-ux-design-library) (12 groups, about 119 books; no licence file, so titles and general principles only) | Hierarchy, showing details step by step, forgiving defaults, direct feedback, usability tests | Rules 1 to 7 |
| [ComfyUI App Mode](https://docs.comfy.org/interface/app-mode) | A workflow graph shown as a simple form | `UIX-24` |
| [goose recipes](https://goose-docs.ai/docs/guides/recipes/session-recipes) | A saved task that asks for its few inputs | `UIX-24` |
| LM Studio [modes](https://lmstudio.ai/docs/app/user-interface/modes) and [defaults per model](https://lmstudio.ai/docs/app/advanced/per-model) | User, Power User, Developer; settings kept with a model | Rule 4, `UIX-10` |
| [Prompt controls (Nielsen Norman Group)](https://www.nngroup.com/articles/prompt-controls-genai/) | Buttons and choices beside a prompt box help people who do not know what to write | Rule 1, `UIX-14` |
| [Editable combobox (W3C ARIA patterns)](https://www.w3.org/WAI/ARIA/apg/patterns/combobox/examples/combobox-autocomplete-list/) | How a text box with choices behaves for keyboard and screen readers | `UIX-07` |
| [AnythingLLM flows](https://docs.anythingllm.com/agent-flows/getting-started) | Agent steps put together without code; workspaces | `UIX-19`, `UIX-24` |
| [OpenCode desktop](https://opencode.ai/desktop.md), [Antigravity artifact review](https://antigravity.google/docs/artifact-review) | Several sessions side by side; results reviewed before they apply | Develop screen, `UIX-13` |
| [Canva AI 2.0](https://www.canva.com/newsroom/news/canva-create-2026-ai/) | Start from what you want to make | `UIX-10`, `UIX-15` |

Named in the ask, but only their public search results were read, not their pages: CapCut, Microsoft Designer, Claude desktop
extensions, Gemini, Hermes desktop, Ollama's app, GitHub Copilot. Nothing in this plan rests on them alone.

## 3. What was found (2026-12-26)

NEXUS Desktop had 394 boxes to type in and two of them offered anything to pick. At first start it showed 22 screens, about 12
marked "Exp", and Home was about services. Nine screens named a service to start and gave no button. Tool and workflow
arguments were raw JSON.

Boxes to type in elsewhere (`<input>` tags in the source, so an upper limit):

| Project | Tags | Where most are |
|---|---:|---|
| OmniRoute-Nexus | 687 | add key 26, edit connection 25, combos 20, key limits 19, first setup 13 |
| nexus-p2p-ide | 334 | missions 9, agent workspace 9, orchestrator 8, repository memory 7 |
| 9router-nexus | 239 | profile 22, add key 17, proxy pools 16, edit connection 14 |
| TandemForge | 227 | rooms 31, P2P node 17, workspaces 14, gateways 10, missions 18 |
| ARTEX | 212 | tamper hooks 20, tools 16, models 16, agent editor 15, tasks 15 |
| nexus-p2p-private | 126 | chat 22, routing studio 11, boards 10, schedules 9 |
| arena-nexus-engine | 31 | |
| nexus-p2p-network | 20 in apps | desktop sandbox 4, licence 3, shared controls 3; gateway admin page 9 (the website has over 1,100 more, in its labs) |

Abilities without a screen: the runtime and the proxy answer 635 routes, and screens reach 226 of them. Many of the rest belong to
other programs or are not for people. [The list](../files/route-screens.md) gives the screen or the reason for each. The groups a
person would miss are rows `UIX-13` to `UIX-23` and `UIX-38`.

## 4. Rows

| ID | Task | Repository | Done when | Status |
|---|---|---|---|---|
| UIX-07 | Picker kit (text box with choices, list picker, number stepper, folder picker, shortcut button) and its use on about 150 boxes | nexus-engine | Keyboard, typing and picking pass in a browser; no number is a bare box | done 2026-12-26: `claude-ui/src/components/pickers.tsx`, `tests/pickers.test.ts`, `tests/ui-smoke.mjs` |
| UIX-08 | Forms made from a tool's own schema, in Tools and Workflows, with "Edit as JSON" | nexus-engine | Hostile schemas cannot break it; the arguments come back the same | done 2026-12-26: `lib/schemaForm.ts`, `tests/schema-form.test.ts` |
| UIX-09 | A start button on every screen that needs a service | nexus-engine | No screen only names a service | done 2026-12-26: `components/NeedsService.tsx` |
| UIX-10 | Goals on Home, search that opens every tab, one pill for services, level chosen at first start (Simple is preselected) | nexus-engine | Every tab can be found; the top bar fits an 880 px window | done 2026-12-26: `lib/goals.ts`, `lib/places.ts`, `tests/places.test.ts` |
| UIX-11 | Switches in Settings for features that need an environment variable today (ARTEX, Decepticon, 9router, A2A client, SQLite-NX, gateway setup folder, benchmark picks) | nexus-engine | Each has a switch, its secret goes to the key store, and the off state is the default | done 2026-12-26: Settings › Extra features, [settings](../configuration/extra-features.md); 9router and the benchmark picks are in Settings › Services |
| UIX-12 | A test that keeps rule 1: a new bare text box fails until it gets choices or a reason | nexus-engine | The test runs in the normal suite | done 2026-12-26: `tests/text-box-gate.test.ts` |
| UIX-13 | Jobs screen: everything that runs in the background, with progress, cancel, retry and the result | nexus-engine | A queued picture and a conversion can be followed and stopped there | done 2026-12-26: Activity › Running, [page](../features/studio-gallery-and-schedules.md) |
| UIX-14 | Pictures: change a picture, instructions in words, what to avoid, adapters (`PAR-G1`, `PAR-G4`) | nexus-engine | What `native-image-editing-and-adapters.md` lists can be done without a terminal | done 2026-12-26: NEXUS pictures and, with a consent record, photos from this computer, [page](../features/chat-projects-photos-and-memory-limit.md). The owner's computer still has to show it with a real model |
| UIX-15 | Gallery: results with the settings that made them, "use these settings again", compare, check a file's origin (`PAR-G6`, `BR-25`) | nexus-engine | A picture made yesterday can be made again with one click | done 2026-12-26: Studio › Gallery, [page](../features/studio-gallery-and-schedules.md) |
| UIX-16 | Documents and training data: add, search, see where an answer came from, remove; import and append data sets with their ledger | nexus-engine | Works from files, folders and links, and shows licences | [ ] in part 2026-12-26: documents in Model Workshop › Category database; training data in Memory › Training data, [page](../features/forms-models-switches-and-training-data.md). Open: a screen for bringing in rows of a data file, which first needs a check that the runtime accepts |
| UIX-17 | Memory use and growth: reservations, policy, schedules, consolidation | nexus-engine | Limits can be seen and changed with a stepper | [ ] in part 2026-12-26: a limit for loaded models in Runtime › Overview, [page](../features/chat-projects-photos-and-memory-limit.md); growth limits are in Model Workshop; a model can be measured in Runtime › Device tuner, [page](../features/skills-speed-and-combined-models.md). The runtime reserves memory itself. Schedules and consolidation belong to an experimental layer that is not joined to the answering model, so they get no screen before it is |
| UIX-18 | Scheduled tasks and an agent builder (`PAR-D4`). Scheduling exists in the terminal (`nexus schedule`, `NTI-63`) | nexus-engine | Add, pause, run now and read the log of a task; unanswered questions show | done 2026-12-26: Workflows › Scheduled, [page](../features/studio-gallery-and-schedules.md), and Workflows › My agents, [page](../features/my-agents.md) |
| UIX-19 | Workspaces: a named set of documents, model, tools and instructions (`PAR-C5`) | nexus-engine | Switching a workspace switches what a chat can use, and nothing leaks between two of them | done 2026-12-26: projects in Chat, [page](../features/chat-projects-photos-and-memory-limit.md). The chat uses no tools, so a project has no choice of tools |
| UIX-20 | Conversion with your own calibration data and the quality limit shown, with "keep it anyway" recorded (`PAR-L6`, `BR-50`, `UNX-QA-12`) | nexus-engine | A conversion below the limit asks; limits come from measurements | [ ] in part 2026-12-26: limits shown, stricter ones, and "Keep it anyway" in Model Workshop, [page](../features/chat-add-ons-and-quality-limits.md). Calibration data has no screen on purpose: no engine in the runtime uses it, and every such job is refused. Open: that engine, and limits from measurements |
| UIX-21 | Accounts and roles for a shared computer (`PAR-K5`) | nexus-engine | Written design with threat model first; no code before it | [ ] in part 2026-12-26: the owner chose system accounts ([design](SHARED-COMPUTER-DESIGN.md)); the services answer only the account that started them ([page](../features/shared-computer.md)). Roles Manager and Member and the note beside a models folder are built too. Open: check on Windows |
| UIX-22 | Session tools: branch, go back, undo, who wrote what | nexus-engine | From the chat, with a preview of what changes | done 2026-12-26 for chats: go back, put it back, who wrote what, [page](../features/forms-models-switches-and-training-data.md); sessions inside the runtime are `UIX-38` |
| UIX-23 | Skills (import, export, combine), adapters library, devices to notify, voice detection and text from pictures | nexus-engine | Each has a place in an existing screen | [ ] in part 2026-12-26: text from pictures in Studio and Chat, [page](../features/chat-projects-photos-and-memory-limit.md). The adapter library is in Model Workshop and Chat, [page](../features/chat-add-ons-and-quality-limits.md). Skills are in Runtime › Shared skills, [page](../features/skills-speed-and-combined-models.md). Voice detection is part of Talk. Devices to notify have a reason in the route list |
| UIX-24 | Run a saved workflow as a small form that asks only for its inputs | nexus-engine | A person who never opened the builder can run it | done 2026-12-26: Workflows › Saved, [page](../features/forms-models-switches-and-training-data.md) |
| UIX-25 | Get the models that Studio needs from inside Studio, with size and licence | nexus-engine | No script is named on the screen | done 2026-12-26: Studio, [list](../files/studio-models.md) |
| UIX-26 | A list of routes and where a person reaches each, checked by a test | nexus-engine | A new route without a screen needs a reason | done 2026-12-26: [list](../files/route-screens.md), `claude-ui/tests/route-screens.test.ts` |
| UIX-27 | Walk through every screen with keyboard only and a screen reader (goes on from `UIX-06`) | nexus-engine, nexus-p2p-network | Findings fixed or listed | [ ] in part 2026-12-26: a [keyboard walk](../commands/keyboard-walk.md) goes through every screen of NEXUS Desktop and its findings are fixed. The same walk now runs over every page of the P2P-AI desktop app, with no findings. Open: a screen reader, and the web pages of nexus-p2p-network |
| UIX-30 | The rules of section 1 in the P2P-AI desktop app and the gateway's admin page | nexus-p2p-network | Its own version of the `UIX-12` test passes | [ ] desktop app, web page and the admin page of both gateways built 2026-12-26, draft PR 818 |
| UIX-31 | The same in the IDE: missions, agent workspace, orchestrator, repository memory | nexus-p2p-ide | The same | [ ] built 2026-12-26, draft PR 68 |
| UIX-32 | The same in 9router: profile, keys, connections, proxy pools | 9router-nexus | The same | [ ] built 2026-12-26, draft PR 11 |
| UIX-33 | The same in OmniRoute: keys, connections, combos, limits, first setup | OmniRoute-Nexus | The same, sent to its release branch | [ ] built 2026-12-26, draft PR 2 |
| UIX-34 | The same in the private master's web app: chat, routing studio, boards, schedules | nexus-p2p-private | The same | [ ] built 2026-12-26, draft PR 43 |
| UIX-35 | The same in ARTEX: tools, models, agent editor, tasks | ARTEX | The same; no code is shared, because its licence is AGPL-3.0 | [ ] built 2026-12-26, draft PR 2: settings, models, tools, agents, tasks |
| UIX-36 | The same in the arena engine's page | arena-nexus-engine | The same | [ ] built 2026-12-26, draft PR 12 |
| UIX-37 | The same in TandemForge: rooms, P2P node, workspaces, gateways, missions | tandemforge | Needs the owner's yes first: its rules allow changes only on `ui/modern-workbench` | [ ] |
| UIX-38 | Routes that a person may miss and that no other row covers: runtime sessions, consent and provenance of media, parts of a combined model, voice turns, questions about pictures, run backends | nexus-engine | Each has a screen, or a reason in `docs/files/route-screens.md` | [ ] found by `UIX-26`; in part 2026-12-26: a file from outside is checked for its mark in Studio › Gallery ([page](../features/real-media-production.md)), and combined models, key limits and the way back to defaults have screens, [page](../features/skills-speed-and-combined-models.md). Open: copying a voice |
| UIX-39 | Speak with a model: dictate, a spoken conversation, read aloud, and the models for it | nexus-engine | Works in Chat without a script | done 2026-12-26, [page](../features/speak-with-a-model.md); not tried with a real microphone in the installed app |
| UIX-40 | Screens for the program-only routes added by the work of 2026-12-28 to 2027-01-02 (waits, packs, toolchains, checks and gates, hardware placement, key-value plans); `claude-ui/tests/fixtures/route-reasons.json` lists them | nexus-engine | Each is called from a screen or keeps a written reason for programs | [ ] |

## 5. Picture, workspace, role and conversion rows (checked against main `fcc34471`)

| Row | Result |
|---|---|
| `PAR-B1`, `PAR-D1`, `PAR-D5` | Built. The map said "done", but its status page showed them as unmarked because no other row names them. The status script now reads the map and names a test for each. |
| `UNX-RUN-09`, `BR-24`, `BR-25`, `PAR-G1`, `PAR-G4`, `PAR-G6` | Partial. The runtime makes and edits pictures on the processor, with adapters. The screens exist since 2026-12-26 (`UIX-14`, `UIX-15`). Open: the graphics card (owner's computer, display rule). Control models and upscalers are refused by name. |
| `UNX-QA-12`, `BR-50`, `PAR-L6` | Partial. The gate holds, asks and records. The screen shows the limit and offers to keep a result (`UIX-20`). Open: limits measured on the test corpus, and calibration data. |
| `PAR-D4` | Done as Workflows › Scheduled and My agents (`UIX-18`); an agent has no choice of tools. |
| `PAR-C5` | Done as projects in Chat (`UIX-19`); without a choice of tools. |
| `PAR-K5` | Built: services locked to one account, roles, a note about the rights of a models folder (`UIX-21`, [page](../features/shared-computer.md)). Open: the check on Windows. |

## 6. Security

Choices that come from a service are cleaned, counted and shown as text (CWE-20, CWE-79, CWE-400). Tool schemas come from other
programs, so the form code limits depth and size and treats names such as `__proto__` as plain names (CWE-1321). Goals and
search open listed screens only. No screen skips a confirmation (NIST SP 800-53 AC-3), and switches of `UIX-11` start off.
Details: [feature page](../features/easy-use-interface.md).
