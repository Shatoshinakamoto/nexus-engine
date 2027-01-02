# NEXUS Engine: how to build the open roadmap goals

Written 2027-01-02 for Google Antigravity (which builds) and Claude (which audits). It covers the goals that are still
open in `nexus-engine`. It contains no checkboxes on purpose, so the roadmap totals do not change.

- **Every open row, one line each:** [BUILD-GUIDE-ROWS.md](BUILD-GUIDE-ROWS.md) (729 table rows, with the source line).
- **Newer work than this guide** may exist in open wave pull request 638. Its `docs/` files are the same as on `main` today;
  its code is ahead. Build on top of it (shared folder: `projects/nexus-engine`).
- **Shared folder rules:** `docs/WORKING-GUIDE.md` at the top of the monolithic repository.

## 0. Rules before any work

1. **Read the row's status cell first.** Many open rows are built and wait only for a check on the owner's PC, a
   measurement, or the owner's yes. Do not build them a second time.
2. **"Needs owner", "needs machine" and "measure first" rows stay open.** Sorting a row into one of these does not complete it.
3. **A row is built only when a person can use it:** a route, a page or a program calls the code, and a test goes through
   that same way. A library with unit tests is not done.
4. **Build only on a measured gain** in speed, accuracy or resource use. Do not drop a feature only because it is not faster.
5. **Never disturb the screen.** GPU work is off until the person says yes, uses `nexus_ternary_kernels::gpu_safety`, is
   bounded far below the Windows 2 second timeout, and can be cancelled. See `docs/security/gpu-safety-rules.md`.
6. **Never take the foreground window** and follow `CCR-1` to `CCR-6`: no switch that exists only on the command line, and
   pickers before text boxes.
7. **Security:** new routes pass the local request gate, outgoing HTTP uses `nexus_tls::http_client*()`, new code is
   commented as `CLAUDE.md` section 4 says, and the child-safety core stays locked.
8. **Do not build:** `ALR-1..12` (deferred by the owner), GPU rows `MDC-4..19` unless the owner says so, and fourth-mode
   marks (only the fourth-mode audit changes `[x]` there).

## 1. How completion is checked

Finish a goal with all of these, then propose it as done. Claude's audit confirms or reopens it.

1. The acceptance text of the row is met.
2. A test shows it. It must fail without your change. Say how you saw it fail.
3. The status cell says: what a person uses, the test name, the commit, and the evidence folder when a run was archived
   (`HistoryTest/` or `docs/track2/` as the row's plan says).
4. The local checks below pass. Use only the ones your change can affect while you work, and all of them before a push.

```bash
cargo fmt -- --check                                   # members only; do not use --all
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace                      # needs ../nexus-database beside this folder
cargo test --workspace --no-fail-fast                  # large: on a small disk, run per package
npm --prefix claude-ui ci --ignore-scripts
(cd claude-ui && npm test && npm run build && node tests/ui-smoke.mjs)
python3 -I scripts/master-roadmap-inventory.py         # after editing any roadmap row, then --check
python3 -I scripts/coverage-audit.py --check           # new routes need a row in docs/features/nexus-runtime.md
```

Real models for tests that need them:

```bash
python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf qwen2.5-coder-1.5b-instruct-gguf nli-minilm2-l6-h768
```

For model quality, the main method is LiveCodeBench-style testing (`scripts/lcb`). Report speed, accuracy and resource use.
CI takes one to two hours, so push one whole section at a time.

## Plans with full steps for every open row

| Plan | Page |
|---|---|
| LTX concepts (`LTX`, also the IDE and TandemForge rows) | [build-guide/LTX.md](build-guide/LTX.md) |
| Sheprd concepts (`SHP`, also the IDE and fleet rows) | [build-guide/SHP.md](build-guide/SHP.md) |
| FocusQueue and Kairos concepts (`FQK`) | [build-guide/FQK.md](build-guide/FQK.md) |

Rows of other plans still have only the shared steps below or a line in the rows file.

## 2. Work packages, in the order to build them

### A. Connect code that nothing uses yet (best value for the effort)

These 13 files say that no program, route or page uses them. Each is already tested as a library:

`width_submodel` (`RCR-9`), `superposed_drafts` (`RTM-13`), `workflow_stations` (`RTM-15`), `numa_pools` (`MDC-3`),
`farm_placement`, `merge_probe`, `direction_ablate`, `ablation_adapter`, `ablation_eval`, `mdns_discovery`,
`execution_boundary`, `engine_allowlist`, `agent_prompt_guards`.

Steps for each file:

1. Read its header. It names inputs, outputs and what it deliberately does not do.
2. Find the caller that should own it (`grep -rn` for the type it plans, for example the drafting path for `width_submodel`,
   the batch scheduler for `superposed_drafts`).
3. Add an opt-in setting that is off by default, then the route or screen that reaches it.
4. Add one test that goes through that route or screen.
5. Measure with the setting off (must be unchanged) and on. Keep it only if one side of speed, accuracy or resource use gains.
6. Remove the "nothing uses it yet" line and update the row.

Extra notes: `width_submodel` output is draft only and must be verified by the full model before a person sees it.
`superposed_drafts` needs a measured width cost table from `batch_width::measure_width_costs` first.
Anything with `ablation` changes model behaviour, so ask the owner before it gets a screen. Never let it touch the locked
safety core.

### B. Workflow-v1 across computers (`WFR-1`, `WFR-5` to `WFR-9`)

Plan: [WORKFLOW-V1-RUNTIME-PLAN.md](WORKFLOW-V1-RUNTIME-PLAN.md). Code: `crates/nexus-proxy/src/routes/workflows.rs`,
`workflow_contract.rs`, `crates/nexus-store/src/workflow.rs`, `crates/nexus-runtime/src/workflow_v1_runtime.rs`.
The Go half is in `nexus-p2p-network` (`P2P-AI-Nodes/Go/workflowcontract`, gateway `workflow_worker.go`).

1. `WFR-1`: feed both validators the same positive and negative fixtures. Check: one list of files, both test suites, equal verdicts.
2. `WFR-5`: make the store and proxy issue and verify the signed lease that already exists in `workflow_v1_runtime.rs`.
   Check in `tests/workflow_v1_e2e.rs`: a forged, expired, revoked or replayed lease is refused.
3. `WFR-6`: scheduler, placement, retries with a cap, and budget enforcement. Check: kill a worker mid-task; the task runs
   again once, never twice at the same time; a tenant over budget is refused.
4. `WFR-7`: streamed, chunked upload and download with a hash per chunk. Check: a file larger than the memory cap passes;
   a changed byte is refused; another tenant gets "not found".
5. `WFR-8`: a Docker end-to-end run with two nodes from the network repository. Archive the run. `WFR-9` starts after it.

### C. Quality gates that were built but not met

`NTI-105`, `NTI-107`, `NTI-113`, `NTI-114`, `NTI-145`, and `NTI-144` (7B gate, 8 of 12).

1. Read the feature page's gate section and the last run.
2. Make a **new** held-out set. Never tune on the set that judges the result.
3. Change one thing, measure on a development set, then run the held-out set once.
4. Check: the numbers meet the gate in the row, on an archived run. If they do not, record the result and leave the row open.

### D. Tool and desktop leftovers (`NATIVE-TOOLS-INTEGRATION-PLAN.md`)

- `NTI-9`, `10`, `12`, `70`, `78`, `106`, `108`, `109`, `132`, `138`, `144`: read the status cell for the missing part.
  `NTI-78` needs a desktop click-through with one approved and one refused browser action.
- `NTI-147`: Node ports must build on Windows from the speed-up card with no manual step. Check on the PC.
- `NTI-101`: measure folding with a real model that chooses its own follow-up queries, on the 19 recorded outputs.
- `NTI-4`: not to be built. Its entry test (`NTI-3`) did not pass.
- `NTI-150..154`: child-safety false flags. Any change needs a hostile test set and the owner's yes before the core moves.

### E. Several processors and devices (`MULTI-DEVICE-COMPUTE-PLAN.md`)

`MDC-3`: pin the planned pools from `numa_pools.rs`. Check on a computer with two NUMA nodes: same answers, measured speed.
`MDC-16`: the read-only card exists (`claude-ui/src/views/RuntimeGpu.tsx`). What is left is consent and limits per device.

Steps for `MDC-16`: (1) one saved consent per device, off by default; (2) VRAM limit as a stepper; (3) the display card
is marked and needs a second confirmation; (4) "Test this device" runs one bounded job through `gpu_safety`.
Check: `npm test`, `node tests/ui-smoke.mjs`, and a PC check that nothing probes a device before consent.

![Mock-up, not the real app: a Devices and placement card with consent per device](build-guide/mock-mdc16-devices.png)

*Mock-up of the missing controls. Not built. Values are invented.*

### F. Runtime and sweep research rows

Rows: `SWP-*`, `RTM-*`, `LAT-*`, `RCR-*`, `NFL-3/7/8`, `DRV-14`, `OGEC-*` (blocked rows stay), `BSL-*`, `MBT-*`.
Most say "built (opt-in)" and only miss a measurement. For a measurement: run off and on, cold and warm, five times or
more, report the median and the memory peak, archive the run, then write the verdict into the row.

`DRV-14` (resource guard): `crates/nexus-ollama/src/resource_monitor.rs` exists. Left: a settings screen, then graphics
card readings behind the GPU rules.

![Mock-up, not the real app: a resource guard settings screen](build-guide/mock-drv14-guard.png)

*Mock-up. Not built. Values are invented.*

`RCR-13` (controls for models served in slices):

![Mock-up, not the real app: slice sweep controls](build-guide/mock-rcr13-slices.png)

*Mock-up. Not built. Values are invented.*

### G. Universal model format rows

`UNX-RUN-09`: only the graphics card path is left (GPU rules apply, owner's PC).
`UNX-RUN-21`: measure the isolation profile on Windows with one CPU parser helper and one GPU backend.
`UNX-QA-12`: measure the conversion quality limit on the test corpus, then add calibration data and its screen (`UIX-20`).
The parity rows in [07-nexus-parity-map.md](universal-nxm/07-nexus-parity-map.md) follow the same check as section 1.

### H. Interface rows (`UIX-16` to `UIX-38`)

The designs and plan belong to pull request 586 (branch `claude/project-thread-nt08zq`), in
`docs/roadmap/EASY-USE-INTERFACE-PLAN.md`. It is not on `main` yet. **Do not start these rows until it merges.** Then:

| Row | What is left | How it is checked |
|---|---|---|
| `UIX-16` | training data and documents: the open part in the row | works from file, folder and link, and shows the licence |
| `UIX-17` | schedules and consolidation for memory | each limit changes with a stepper |
| `UIX-20` | calibration data screen for conversion | a result below the limit asks before it is kept |
| `UIX-21` | the Windows check of shared-computer accounts | run on the owner's PC |
| `UIX-23` | the open parts: skills and devices to notify | each has a place in an existing screen |
| `UIX-27` | screen reader walk, and the network app | findings fixed or listed |
| `UIX-38` | screens for the routes in `docs/files/route-screens.md` | `claude-ui/tests/route-screens.test.ts` |

Screen rules for all of them: pick instead of type, a start button where a service is missing, three levels (Simple,
Power, Developer), WCAG 2.2 AA, and looking changes nothing.

These are screenshots of the new design on that branch, taken in a browser with demo data, not of the Windows app:

![Demo screenshot of the new design: memory screen](build-guide/new-design-memory.png)
![Demo screenshot of the new design: training data](build-guide/new-design-training-data.png)
![Demo screenshot of the new design: device tuner](build-guide/new-design-runtime-device-tuner.png)
![Demo screenshot of the new design: roles](build-guide/new-design-roles.png)
![Demo screenshot of the new design: picture studio](build-guide/new-design-studio-image.png)

### I. Fourth mode (214 open `CAP` rows)

These are not in the rows file. They are in `MASTER-ROADMAP-CHECKLIST.txt`.
A mark needs archived evidence **and** an entry in `docs/track2/fourth-mode-cap-reach.json` that names what a person uses.
Build the connection and the test, then hand the row ids to the audit. Do not edit the marks or the reach file.

- 40 graphics card cells, on the owner's PC with consent:
  `NEXUS_GPU_CELLS=1 cargo test -p nexus-runtime --test fourth_mode_mesh_deep deep_vi_gpu -- --ignored --test-threads=1`
- 7 DMA-BUF rows (`CAP-1638, 1646, 1654, 1662, 1670, 1678, 1694`) need Linux with a Vulkan card.
- `CAP-14902` needs the owner's decision (live telemetry cannot be fixed bit for bit).

Background: `docs/qa/fourth-mode-reach-audit-2026-12-26.md`.

### J. Newer plans

| Plan | Start with | How it is checked |
|---|---|---|
| [Community sharing hub](COMMUNITY-SHARING-HUB-PLAN.md) (`CSH`) | `CSH-28` signed evidence folder, then 29 to 33 | tampered record refused; unsigned package still opens |
| [Distillation and LoRA](AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md) (`DST`, `LTS`) | `DST-16`: a lesson must beat the plain model on public tests | held-out benchmark before and after |
| [LTX concepts](LTX-CONCEPTS-PLAN.md) | `LTX-E6` retry after out of memory, then `E7` show the plan in Studio | forced allocation failure retries once; too-large sizes are greyed with the reason |
| [FocusQueue/Kairos concepts](FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md) (`FQK`) | read the plan's rules first; never open the Kairos-IDE code | as the row says |
| [Sheprd concepts](SHEPRD-CONCEPTS-PLAN.md) (`SHP`) | this is the master copy; edit it, then copy to the three other projects | as the row says |
| [Model building terms](MODEL-BUILDING-TERMS-PLAN.md), [BASALT](BASALT-OPTIMIZATIONS-PLAN.md) | measured kernels | identical answers with the switch off and on |
| [Latency ideas](LATENCY-IDEAS.md) | an idea list, not goals | measure first; build only on a gain |
| `docs/track2/*` checklists | design documents | turn a box into a plan row with an acceptance line before building |

### K. Checks that need the owner's PC

[single-pc-pass-2026-12.md](../qa/single-pc-pass-2026-12.md) has 76 checks, and `RELEASE_CHECKLIST.md` and
`docs/RELEASE-VALIDATION.md` have the release checks. Run test work on the A: drive, one heavy build at a time. Archive each
run. Never mark a check as passed without its output.

### L. Video reference rows (`VID-3`, `VID-4`, `VID-12`)

The rows are in section 13 of `NATIVE-TOOLS-INTEGRATION-PLAN.md`, added by draft pull request 639 (branch
`claude/project-thread-h4f9j9`). Until it merges, read that section there. `VID-1` (the cards that show state the app does
not have) is being built by another Claude thread, so leave `KvUmfsConsentCard.tsx` and the other cards to it.

**`VID-3`, call things what they are.** In roadmaps and feature pages, name the `batch630` to `batch633` and wave N10
modules "validator" or "helper" until a person can use the feature.

1. Start with `docs/features/batch633-umfs-heretic-hwtier.md`, `batch634-octopus-model-yaml-ui.md`,
   `docs/features/nexus-runtime.md` and the wave N10 rows that pull request 638 brings.
2. For each row find a caller outside its own route: `grep -rn '<function>' crates claude-ui/src claude-rust`.
3. Write which of the two it is: "validator or helper, reached only by its route", or "in use", naming the caller.

Check: every such row says which it is, and no page says a feature protects or changes something without a caller that a
test goes through. Run `master-roadmap-inventory.py` after editing.

**`VID-4`, stop recommending an archived tool.** The `p-e-w/heretic` repository was archived by its owner on 2026-11-28
(as the row records; confirm on its page before you edit). It is AGPL-3.0.

1. Find every mention: `grep -rniI heretic claude-ui/src crates docs`.
2. Remove any wording that makes it the first or recommended choice, in screens, route answers and docs. Build on the
   native abliteration of pull request 607.
3. Keep the licence rule: never link it, download it or copy from it. If the adapter (`heretic_adapter.rs`) then has no
   use, propose removing it.
4. The card text is in `KvUmfsConsentCard.tsx`: send that change to the `VID-1` builder instead of editing it.

Check: a `claude-ui` test reads the rendered screens and finds no install recommendation, and a Rust test on the route
answer finds none.

**`VID-12`, Dory 2.0 loop pools: wait.** This is a study row. Do not build anything now.

1. From time to time, look whether `llama.cpp` has merged support for it, and write the date and the pull request found.
2. Only after that, measure against it on the owner's PC: speed, accuracy and memory, off and on.

Check: the row holds the dated finding. It is not complete until the measurement exists.

### M. Interface goals: steps and pictures

Every picture here is a **mock-up**, not the real app. Screen rules: choose from a list instead of typing, everything off
until the person switches it on, looking changes nothing, works with a keyboard, WCAG 2.2 AA. Reuse the components in
`claude-ui/src/components`. A new screen call goes through `bridge.runtime.call` with an entry in
`claude-ui/src/bridge/types.ts`, and demo data so the browser preview works. Test each with `npm test` and
`node tests/ui-smoke.mjs`, and test every new route with hostile input.

#### `LTX-E7` Studio shows the plan before a job

1. Use the existing `POST /v1/nexus/media/plan` (`crates/nexus-runtime/src/media_plan_route.rs`, off unless `NEXUS_MEDIA_PLAN_ROUTE=1`). Give the desktop a way to switch it on.
2. In `claude-ui/src/views/Studio.tsx` (`ImageGenerator`), ask for a plan for each offered size and frame count. The call only reads.
3. Grey out what does not fit and show the reason and the numbers from the answer. Add a memory meter.
4. For a job that needs Brave mode, ask first; send `confirmed` only after the person agrees.

Check: with a fake plan answer, a size that does not fit cannot be chosen and shows its numbers; a Brave job is not sent without the confirmation.

![Mock-up, not the real app: sizes that do not fit are greyed out, with a memory meter](build-guide/mock-ltx-e7-studio-plan.png)

*Mock-up. Not built. Values are invented.*

#### `LTX-D1` Studio home becomes a tool gallery

1. Make one list of recipes (id, name, what it needs). `LTX-E12` plans `registry/media-recipes.json`; if that row is not built, keep the list in one TypeScript file and say so.
2. Show one card per recipe with a search box. A card without a model offers "Choose a model".
3. Add the link `nexus://studio/<tool>`. Extend the allow list in `claude-rust/core/src/mcp_link.rs` and `claude-rust/src-tauri/src/deep_link.rs`, which pass only `nexus://add_mcp` today. The link only opens a screen; it never starts a job.

Check: Rust tests refuse an unknown tool id, extra path parts and query text; a screen test finds one card per recipe.

![Mock-up, not the real app: a Studio tool gallery](build-guide/mock-ltx-d1-gallery.png)

*Mock-up. Not built. Values are invented.*

#### `LTX-D2` Assets page

1. Find where finished media jobs record their outputs (the job registry used in `crates/nexus-runtime/src/server.rs`). If no output record exists, add one first, with a size cap.
2. Add a list route that returns ids, type, date and thumbnail, never a file path.
3. Add the page: filter by type, sort, "Ask about this" (opens Chat with the asset attached), delete with a confirmation.

Check: the route answer holds no path; an unknown id, `..` and another id form get "not found".

![Mock-up, not the real app: an assets page](build-guide/mock-ltx-d2-assets.png)

*Mock-up. Not built. Values are invented.*

#### `LTX-D3` Remote page, and `LTX-T6` approvals on a paired phone

1. **Blocked until `LTX-E16` (LAN Remote core) is built.** Build that first, exactly as its row says: single-use grant valid 5 minutes, revoke list, limit on failed exchanges, no cookies, separate listener with an allow list.
2. Desktop page: a switch (off by default), a QR code from `qr_rows` in `claude-rust/core/src/settings_pack.rs`, the device list, Revoke.
3. Phone page (`LTX-I5`, `T6`): show held runs and writes with the whole command before "Allow once" or "Decline". Reuse the held tool calls view (`docs/features/held-tool-calls.md`).

Check: a used or old grant is refused; a revoked phone gets refused on its next request; the switch off means no port is open. Then a real phone (`LTX-PC-3`).

![Mock-up, not the real app: a Remote page with a pairing code and device list](build-guide/mock-ltx-d3-remote.png)

*Mock-up. Not built. Values are invented.*

![Mock-up, not the real app: approvals on a phone](build-guide/mock-ltx-t6-phone.png)

*Mock-up. Not built. Values are invented.*

#### `CSH-31`, `CSH-50`, `CSH-55`: scores, votes and reports on a listing

1. Screens live in `claude-ui/src/components/CommunityHub.tsx` and `CommunityItems.tsx`; the runtime routes are in `crates/nexus-runtime/src/share_hub.rs` (`/v1/nexus/swarm/share/hub/*`).
2. `CSH-31`: show measured score and speed for this hardware class. Its status says it waits for host cards in the scores export (`NBS-43..45`). Check that first.
3. `CSH-50`: offer "It worked" and "It did not" only after the item was used on this computer; sign with `crates/nexus-share/src/vote.rs`; say before sending that the vote is public.
4. `CSH-55`: a reason picked from a list, sent to the moderation queue built in `CSH-19` (`hub_moderation.ts` in the private repository).

Check: no vote button for an unused item; a second vote replaces the first; a report with text outside the list is refused.

![Mock-up, not the real app: a listing with measured score, vote buttons and report](build-guide/mock-csh-listing.png)

*Mock-up. Not built. Values are invented.*

#### `CSH-51` keep available, `CSH-53` collections

1. `CSH-51`: a button that signs a lease with `crates/nexus-share/src/lease.rs` for 14 days, with a stop button. Recruit picks (`recruit.rs`) run only while the switch is on.
2. `CSH-53`: a new signed manifest kind listing items by content id. The Rust, Go and IDE readers change together, and an old reader must refuse it cleanly.
3. Installing shows every item, its size and licence in one review.

Check: an expired lease stops counting; a collection with one tampered item installs nothing.

![Mock-up, not the real app: a collection with install and keep-available](build-guide/mock-csh-keep-collections.png)

*Mock-up. Not built. Values are invented.*

#### `CSH-57` publisher page

1. Query the local index (`crates/nexus-share/src/index.rs`, which already filters by publisher keys).
2. Show all items of one key, the verified badge, first seen and conflicting releases. Add the "tell me" switch only if `CSH-54` is built with it.

Check: two different manifests for one name and version show as a conflict.

![Mock-up, not the real app: a publisher page](build-guide/mock-csh-publisher.png)

*Mock-up. Not built. Values are invented.*

#### `SHP-7` annotate a page for the agent

1. In the native browser (`NTI-10`, `claude-ui/src/components/BrowserAgent.tsx`) add "Select element" for local pages.
2. Collect the selector path, text and a short HTML snippet, and a cropped picture. Cap the summary at 300 characters and the data at 8 KB.
3. Show exactly what will be sent. Send only when the person presses Send.
4. Treat page content as untrusted text, never as instructions.

Check: nothing leaves without Send; oversized data is refused; a page script cannot press Send.

![Mock-up, not the real app: annotating an element and reviewing what is sent](build-guide/mock-shp7-annotate.png)

*Mock-up. Not built. Values are invented.*

#### `SHP-19` needs-you overview (agree the record with `FQK-25` first)

1. Define one record per situation (machine, task, state, question). A repeat updates the same record.
2. Sources: CWF-4 decisions, the CWF-12 digest and held tool calls. Other machines come only over links the person already paired.
3. List waiting first, then running, then done. Answer from the row; snooze until the agent asks a question. Notifications carry no task text by default.

Check: the same question twice gives one row; an unpaired machine adds nothing; follow the measured gain that `FQK-25` states.

![Mock-up, not the real app: agents waiting, running and done](build-guide/mock-shp19-needs-you.png)

*Mock-up. Not built. Values are invented.*

#### `SHP-21` declarative add-ons

1. Define a JSON schema for status items, side panels and palette commands, sharing the panel shape with `SHP-8`.
2. Load from one folder with size and count caps; refuse unknown fields. Draw with app components only. No scripts, no HTML, no remote addresses.
3. Each add-on is off until switched on.

Check: hostile files (huge, deeply nested, unknown field, markup in a label) are refused or shown as plain text.

![Mock-up, not the real app: an add-ons list with preview](build-guide/mock-shp21-mods.png)

*Mock-up. Not built. Values are invented.*

#### `UIX-20` calibration data before a conversion is kept

1. Wait for pull request 586 (section H), then add the step to its convert screen.
2. Pick calibration text from a list (own folder, file or link) and show its licence.
3. Score before and after. Under the limit, ask before keeping the result; discarding leaves the original untouched.

Check: a result below the limit is not saved without a yes.

![Mock-up, not the real app: calibration data and the quality check](build-guide/mock-uix20-calibration.png)

*Mock-up. Not built. Values are invented.*

Also with pictures above: `MDC-16` (section E), `DRV-14` and `RCR-13` (section F). The guards card `NXDB-9b` is in
`nexus-database`'s guide.

**Interface goals that have no picture here:** `LTX-I7` (same screens in the VS Code extension; no new design),
`SHP-23` (demo mode; no new screen), `LTX-X4` (a measuring page for test runs), `CWM-10` (model workshop catalog),
`UIX-16`, `UIX-17`, `UIX-23` (their screens are in pull request 586; see the screenshots in section H), and `UIX-27`
(screen reader walk; nothing to draw).

## 3. Decisions only the owner can make

Publishing or releasing, licence and NOTICE changes, signing, anything in the locked safety core, `ALR-*`, `MDC-5`, and
every row whose status says it waits for the owner. Ask once, with a recommendation, and go on with other work.
