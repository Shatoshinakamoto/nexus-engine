# NEXUS Desktop: change pictures, find finished work, follow running work, schedule tasks

*Added 2026-12-26 (rows `UIX-13`, `UIX-14`, `UIX-15`, `UIX-18` of the [plan](../roadmap/EASY-USE-INTERFACE-PLAN.md)). Code:
`claude-ui/src/components/{PictureMaker,Gallery,RunningWork,ScheduledTasks}.tsx`,
`claude-ui/src/lib/{gallery,background,schedules,scheduleClock}.ts`, `claude-rust/core/src/schedule_bridge.rs`,
`crates/nexus-runtime/src/server/desktop_task_routes.rs`.*

## 1. Overview

These things needed a terminal or were not possible. Now each has a screen.

| Place | What it does |
|---|---|
| Studio › Create › Picture | Create a picture, change one that NEXUS made, or say in words what should change. More settings: what to avoid, sampler, style add-ons (LoRA). |
| Studio › Gallery | Every picture, sound, clip and text the runtime kept. Open, compare two, use the settings again, save a copy, check its origin, delete. |
| Activity › Running | Conversions, merges, training, downloads into the runtime, pictures, music and speech in one list, with progress, Stop and Try again. |
| Workflows › Scheduled | Tasks that an agent, also [one of your own](my-agents.md), does alone, once or every hour, day or week. Pause, run now, read what each run did and what was refused. |

## 2. How it works

```mermaid
flowchart LR
  A[Studio form] --> B[Runtime: check, make, mark, keep] --> C[Gallery]
  A --> D[Settings kept in this window] --> C
  E[Scheduled tab] --> F[System dialog: Schedule?] --> G[schedules.json]
  H[Clock, once a minute] --> I{Due, and runtime on?} --> J[Agent run, every question answered no] --> G
```

| Route | Purpose |
|---|---|
| `GET /v1/nexus/image/options` | Which picture models and add-ons are installed, and the limits of each setting |
| `POST /v1/nexus/tasks/image` | Also takes `task`, `init_output_id`, `strength`, `negative_prompt`, `guidance`, `picture_guidance`, `sampler`, `adapters` |
| `GET /v1/nexus/gallery` | The newest 200 kept results, without their content |
| `GET /v1/nexus/gallery/:id` | One result of at most 5 MiB |
| `POST /v1/nexus/gallery/remove` | Deletes one result |

- The form shows only what the computer can do. If a model is missing it says so, and the runtime refuses with the same reason.
- Scheduled tasks share `<NEXUS data>/cli/schedules.json` with [`nexus schedule`](nexus-schedule.md), so both show the same list.
- The app starts due tasks while its window is open. One runs at a time. If the runtime is off, the task waits and the screen
  says so. For runs with the app closed, set up `nexus schedule run-due` as the page of that command describes.

## 3. How it is secure

| Threat | Control |
|---|---|
| A web page or a flaw in the window schedules work by itself (CWE-862) | A system dialog outside the page shows the whole task, folder, model, interval and permissions first (NIST SP 800-53 AC-3) |
| A scheduled run does something nobody allowed | Every question is answered no and listed. Commands always ask, so none runs. "Only read and report" changes no file |
| The task reaches private folders (CWE-22) | No drive, home folder or key folder; the same check as the Develop screen (AC-6) |
| A run sends data to another address (CWE-918) | Only this computer's own runtime is used, and the window cannot name an address |
| Deleting finished work by accident or by a page (CWE-862) | The system dialog asks each time; ids follow a strict pattern, and only a registered regular file is deleted (CWE-22, CWE-59) |
| Changing a photo of a real person | A picture from outside needs a consent record, which the runtime checks (PT-2) |
| Prompts stay behind in a store (CWE-532) | The runtime keeps no prompt. This window remembers at most 200, only in its own storage, and "Forget what I typed" clears them |
| Odd or huge answers (CWE-20, CWE-400, CWE-79) | Fields checked one by one, lists cut at 200, pictures shown only from strict base64 with a PNG or GIF signature |
| Many runs at once (CWE-770) | One background run, at most 64 schedules, at least 5 minutes apart, at most 60 steps |

Prompt check, picture check and the mark of origin work as before and cannot be turned off here. Adding, removing and each run
go to the activity log with an id and never the text (NIST AU-2, OWASP ASVS 5.0 V16).

## 4. How to use it

1. **Change a picture:** Studio › Gallery, click the picture, **Change this picture**. Set how much to change, then **Change picture**.
2. **Make yesterday's picture again:** open it in the Gallery and click **Use these settings again**. The same seed and
   settings give the same picture.
3. **Schedule:** Workflows › Scheduled. Pick an idea or write the task, pick a folder and how often, then **Schedule it**. Read the
   system dialog and confirm. **Run now** tries it at once.
4. **Stop something:** Activity › Running, **Stop**.

## 5. Dependencies

None added, so there was nothing new to check for CVEs. Pictures use the installed models of
[native image editing](native-image-editing-and-adapters.md).

## 6. Limitations and known risks

- A photo from outside NEXUS needs a consent record, [see the next page](chat-projects-photos-and-memory-limit.md).
- Studio downloads its models itself since [the next batch](forms-models-switches-and-training-data.md).
- Results larger than 5 MiB are listed but not opened.
- "Use these settings again" works for results made in this window since 2026-12-26, because the runtime keeps no prompt.
- "Try again" is offered only for jobs that the runtime can repeat.
- A scheduled result can be wrong. "Also change files in the folder" lets the agent write there, so use a folder under version
  control.
- New screens were tested in Chromium with the runtime's answers imitated. A picture made in the packaged window is on the
  check list for the owner's computer.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "these settings need the detailed picture model, which is not installed" | Clear "Avoid", sampler and add-ons, or install the model |
| A scheduled task waits for the runtime | Start the runtime with the button on the screen |
| Many entries under "Refused" | The task needs commands. Do it in Develop, where you can answer |
| A result is missing in the Gallery | It was deleted, or its file was changed and no longer matches its record |

## 8. Test evidence

Unit tests: `gallery`, `desktop-tasks`, `places`, `endpoints` in `claude-ui/tests`; `schedule`, `schedule_bridge` and `bridge` in
`claude-rust/core`; `desktop_task_routes` and `media_output_registry` in `crates/nexus-runtime`. Browser: `npm run ui-smoke`.
Runs: [interface tests](../../HistoryTest/runs/2026-12-26_140459Z_claude-ui_909f86b/RUN.md), [browser test](../../HistoryTest/runs/2026-12-26_140531Z_claude-ui_909f86b/RUN.md), [desktop job](../../HistoryTest/runs/2026-12-26_140628Z_claude-rust_909f86b/RUN.md), [runtime and proxy (14 tests stopped for lack of disk)](../../HistoryTest/runs/2026-12-26_141411Z_runtime_909f86b/RUN.md), [those seven files again, all passed](../../HistoryTest/runs/2026-12-26_151123Z_runtime_909f86b/RUN.md), [end-to-end tiers](../../HistoryTest/runs/2026-12-26_141425Z_e2e_909f86b/RUN.md).
