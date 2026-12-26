# NEXUS Desktop: saved workflows as forms, Studio's own models, going back in a chat, extra features, training data

*Added 2026-12-26 (rows `UIX-11`, `UIX-16`, `UIX-22`, `UIX-24`, `UIX-25`, `UIX-26` of the
[plan](../roadmap/EASY-USE-INTERFACE-PLAN.md)). Security references: CWE-20, CWE-494, CWE-522, CWE-862, NIST SP 800-53 AC-3 and
SI-7, OWASP ASVS 5.0 V2. Code: `claude-ui/src/{lib,components}`, `claude-rust/core/src/{extras,hub_studio}.rs`.*

## 1. Overview

| Place | What it does |
|---|---|
| Workflows › Saved | A saved workflow opens as a small form. It asks only for what changes from run to run. |
| Studio | Gets the models it needs itself, with size and licence. No script is needed. |
| Chat, menu of a message | **Go back to here** shows what will go and then takes it out. **Put it back** returns it. **Who wrote what** lists the models and the changes made by hand. |
| Settings › Extra features | Switches for 9router, outside agents, the SQLite-NX database, benchmark picks, the gateway folder, ARTEX and Decepticon. Before, each needed an environment variable. The screens concerned have a "Turn on" button. |
| Memory › Training data | Every row that a model may learn from, with its licence and where it came from. Filter, remove a whole source, check a data file. |

Documents have their own place already: Model Workshop › Category database. You add files, links or text there, ask a question and
open the passage an answer quotes.

## 2. How it works

```mermaid
flowchart LR
  A[Builder: mark an argument as Ask each time] --> B[Saved workflow] --> C[Small form] --> D[Same check and question as any run]
  E[Studio list, pinned commits and SHA-256] --> F[Licence, then system question] --> G[Runtime's models folder]
  H[Settings › Extra features] --> I[System question] --> J[Variable for one service at its next start]
  K[Self-training: rows that passed a check] --> L[Training data page] --> M[Remove a source, after a system question]
```

- **Workflow forms.** The form is made from the tool's own schema and starts with the saved values. Answers can change marked
  arguments only.
- **Studio models.** Eight models, listed on the [page of the list](../files/studio-models.md). They go to the folder where the
  runtime looks for them, and can be paused and continued.
- **Going back.** What leaves a chat is kept beside it until you put it back or go back again. An answer that you changed says
  "changed by you", in the chat and in an exported file.
- **Extra features.** [Every setting](../configuration/extra-features.md). Tokens are kept in the key store of the system; the
  settings hold only the name of the entry.
- **Training data.** The page uses `GET /v1/nexus/datasets/ledger`, `POST /v1/nexus/datasets/unlearn` and
  `POST /v1/nexus/datasets/import`. The last one reads a file and reports; it stores nothing.
- **List of routes.** [Every route and the screen that reaches it](../files/route-screens.md), checked by
  `claude-ui/tests/route-screens.test.ts`. A new route without a screen fails the test until it has a reason.

## 3. How it is secure

| Threat | Control |
|---|---|
| A form changes a tool or an argument nobody marked (CWE-915) | Only marked top-level arguments are filled in; tools and all other arguments come from the saved workflow. The question before a run stays (AC-3) |
| A model file is swapped on the way (CWE-494) | The list is compiled in and its SHA-256 is pinned; each file has a commit and a SHA-256 (SI-7) |
| A download writes elsewhere (CWE-22) | Folder and file names pass the same check as other downloads and stay below the models folder |
| The app fetches from anybody's repository (CWE-829, CWE-918) | From GitHub, only two files at one commit are allowed |
| A page turns a feature on by itself (CWE-862) | Turning on or changing asks in a system dialog. Turning off does not. All are off at first (CM-7, CWE-1188) |
| A token leaks (CWE-522, CWE-319) | Stored by name only, masked in previews, and sent without encryption only to this computer. Extras never travel in a settings file |
| Data that must go stays in the training set | A source is removed with all its rows, after a system question, and the activity log records it (AU-2). An empty name is refused, so it can never match every row without one |
| Rows written by strangers draw on the page (CWE-79) | They are shown as text only; wrong shapes are dropped |

Rows cannot be added by hand. The runtime accepts only rows that passed a check, and the page does not offer a way around that.

## 4. How to use it

1. **Workflow:** in Build and run, press "Ask each time" beside an argument and save. Under Saved, press Run, fill in the form and
   start it.
2. **Studio:** open Studio, find the model under "Models for Studio", press Get, read the licence and confirm.
3. **Chat:** open the menu of a message and choose "Go back to here".
4. **Extra feature:** Settings › Extra features, or the "Turn on" button on its screen. The app restarts the service concerned.
5. **Training data:** Memory › Training data. The magnifier shows a whole row, the bin removes its source.

## 5. Dependencies

No package was added, so there was nothing new to check for CVEs (2026-12-26). The models have their own licences.

## 6. Limitations and known risks

- Removing training rows does not change a model that already learned from them.
- "Check a data file" does not look for personal details. Check that yourself.
- MusicGen may not be used commercially, and Stable Diffusion Turbo asks businesses to register. The app says so before a download.
- Tokens for outside agents still come from `NEXUS_A2A_TOKEN_*` variables, and the command `nexus a2a` reads its own variable.
  `NEXUS_ARTEX_INSTALL` and `NEXUS_ROUTER9_KEY` have no setting.
- The gateway folder also needs the P2P control switch under Settings › Services.
- The list of routes finds screens by the names in the source. It can say "many pages" where a helper is shared.
- The screens were tested in Chromium with the services' answers imitated. A real download and a real switch in the packaged
  window are on the check list for the owner's computer.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "The file must be inside the models folder" | Enter its name from there, such as `data/train.csv` |
| No training data | Rows appear only after a self-training run with a checked answer |
| A feature is on but its screen says it is not | Its service was not running. Start it on the same screen |
| "This value must use https:// unless it is on this computer" | A token would travel readable. Use an `https://` address |

## 8. Test evidence

Unit tests: `workflow-form`, `studio-models`, `chat-plus`, `extras`, `training-rows` and `route-screens` in `claude-ui/tests`;
`extras`, `hub_studio`, `launch` and `config_diff` in `claude-rust/core`. Browser: `npm run ui-smoke`. Runs: [interface tests](../../HistoryTest/runs/2026-12-26_164312Z_claude-ui_938731b/RUN.md), [browser test, all four parts](../../HistoryTest/runs/2026-12-26_164338Z_claude-ui_938731b/RUN.md), [desktop CI job](../../HistoryTest/runs/2026-12-26_164434Z_claude-rust_938731b/RUN.md), [end-to-end tiers 1 and 2](../../HistoryTest/runs/2026-12-26_164436Z_e2e_938731b/RUN.md).
