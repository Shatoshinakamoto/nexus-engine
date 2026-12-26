# Studio recipes and the memory plan in NEXUS Desktop (experimental, `LTX-D1`, `LTX-E7`)

## 1. Overview

NEXUS can make pictures, clips and music with seven engines. Until now Studio had a card for three of them, and nothing
said beforehand that a picture would not fit in memory. Two things are new on the Studio page:

* **Recipes.** A gallery of ready-made ways to make something: "Quick picture", "Large picture", "Music clip". A search
  box finds them, each says whether it is ready on this computer and what is missing, and the result appears under the
  form. A link `nexus://studio/quick-picture` opens one.
* **The memory plan.** Every size shows whether it fits: how much memory it needs, how much is free and about how long
  it takes. A size that does not fit is greyed out with the numbers, and a tight one asks before it starts. The Image card
  has it too.

Both ideas come from LTX Desktop by Lightricks (Apache-2.0): its tool gallery and its "will it run" labels. Only the ideas
are used (`CREDITS.md`, [LTX concepts plan](../roadmap/LTX-CONCEPTS-PLAN.md)).

Both are **off until the runtime has them switched on**: `NEXUS_MEDIA_STUDIO=1` for the recipes and `NEXUS_MEDIA_PLAN_ROUTE=1`
for the plan. Without the first the gallery says so; without the second the sizes look as before.

## 2. How it works

```mermaid
flowchart LR
  G[gallery] -->|list| R1[media/recipes]
  G -->|each size| R2[media/plan]
  G -->|Make it| R3[jobs/media-turn]
  R3 --> Q[job queue of the runtime]
  Q -->|state every 2 seconds| G
  Q -->|finished file as JSON| G
```

| Part | Where |
|---|---|
| Gallery, form, jobs, sound button | `claude-ui/src/components/StudioRecipes.tsx` |
| Reading answers, building requests, words for a plan (no React, unit tested) | `claude-ui/src/lib/mediaStudio.ts` |
| The plan in the Image card | `claude-ui/src/views/Studio.tsx` |
| The five actions `mediaRecipes`, `mediaTurnQueue`, `mediaTurnGet`, `mediaPlan`, `generatorsGet` | `claude-ui/src/shared/endpoints.ts` and `claude-rust/core/src/endpoints.rs`, kept equal by the parity test |
| The link | `claude-rust/core/src/mcp_link.rs` (`os_link_event`), `claude-ui/src/App.tsx` |

* **Jobs run in the runtime's queue** ([assistant queue](media-assistant-queue.md)), not in the window. Another page can be
  opened meanwhile, and the jobs are still there on return. The window forgets them when it is closed; the files stay
  stored by the runtime.
* **Changing a picture** ("Repaint a picture", "Edit by instruction") offers the pictures made on this page, and any other
  stored picture through **Change this picture** in [Stored files](studio-assets.md).
* **The plan knows what is loaded.** The window asks which engines are in memory first, because a loaded engine needs much
  less. Sizes are planned for SD-Turbo and Sana-Sprint, the two engines with measured memory laws
  ([planner](media-job-planner.md)); other recipes show no plan and keep their own size.
* **What is loaded can make room.** With `NEXUS_MEDIA_PLAN_HOOK=1` the runtime drops idle engines before it refuses
  (LTX-E6). A size that fails only because of them can then be picked, and the line under the sizes says what will happen.
* **"Start anyway"** sends the job as it is. It does not switch the runtime's own guard off: with
  `NEXUS_MEDIA_PLAN_HOOK=1` the runtime can still refuse.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A web page starts work through a link | a link can only name a recipe (lower-case letters, digits, hyphens, compared as a whole, in the shell and again in the window). It opens the form; no prompt, number or start can come with it | CWE-352, CWE-20 |
| A picture or sound that is really a web page | a file becomes a `data:` address only as PNG, GIF or WAV, with the strict base64 alphabet and the right first bytes. The page's content policy is unchanged | CWE-79, CWE-94 |
| A changed or withdrawn file is shown | the runtime gives a file out only when it still has the digest of its record; a file in quarantine is refused | NIST SI-7 |
| The window sends more than it should | documented keys only, also inside `ask` and `job`; `mode` and `confirmed` of a plan are never passed on | CWE-915 |
| Another turn's results are read | the turn id has a fixed shape; a number counts only inside its turn; the management token guards the route | CWE-639, NIST AC-3 |
| A recipe hides its licence | the form shows the licence ids and revenue or user limits before anything is made | OWASP ASVS V1 |
| Too much work or memory | one job per click, 12 per turn, the queue's limit on top; files up to 5 MiB; the page keeps 24 jobs | CWE-400 |

Everything a job makes passes the runtime's prompt check, licence gate, picture classifier and marks, as for every other route.

## 4. How to use it

1. Set `NEXUS_MEDIA_STUDIO=1` and `NEXUS_MEDIA_PLAN_ROUTE=1` for your user account, then start NEXUS Desktop again, so that the
   runtime it starts sees them. For a runtime started by hand: `NEXUS_MEDIA_STUDIO=1 NEXUS_MEDIA_PLAN_ROUTE=1 nexus-runtime serve`.
2. Open **Studio**. Search, or pick a recipe. "Still needed on this computer" lists what is missing.
3. Say what you want, pick a size, press **Make it**. The result appears under "Your jobs".

A link for a page or a message: `nexus://studio/large-picture`.

## 5. Dependencies

No new packages. The window uses the browser's own Web Audio for sound.

## 6. Limitations and known risks

* The gallery uses the switches of the runtime it talks to; the window cannot turn them on.
* No cancel button yet: `POST /v1/nexus/jobs/<id>/cancel`, or the queue on the Runtime page.
* A clip is shown as the runtime stores it, a silent GIF.
* A file larger than 5 MiB is stored but not shown.
* The plan is a snapshot: another program can take the memory a second later.
* Adapter strength is the recipe's own; to change it use the route.

## 7. Troubleshooting

| What you see | Fix |
|---|---|
| "Recipes are switched off" | set `NEXUS_MEDIA_STUDIO=1`, start NEXUS Desktop and the runtime again |
| No memory line under the sizes | set `NEXUS_MEDIA_PLAN_ROUTE=1`; only SD-Turbo and Sana-Sprint are planned |
| A size is crossed out | point at it for the numbers; close other programs or pick a smaller size |
| `media-plan-refused:...` on a job | the runtime's own guard; see the [planner page](media-job-planner.md) |
| "The result is stored, but it can't be shown here." | too large, or not a picture or sound; try [Stored files](studio-assets.md), or open it from the runtime's `produced-outputs` folder |

## 8. Test evidence

`claude-ui/tests/media-studio.test.ts`, the parity test of `claude-rust`, `mcp_link.rs` (link shapes), and the finished-file part
of `crates/nexus-runtime/tests/ltx_media_studio.rs`. Click-through on 2026-12-26: the real
window code in a browser against the real runtime with SD-Turbo and Sana-Sprint. "Quick picture" gave its 512-pixel picture on
the page; "Large picture" asked first because memory was tight, the runtime dropped the idle SD-Turbo engine and the
1,024-pixel picture was there after 70 s. No console errors, and no findings of the axe accessibility rules (WCAG 2.1 A and
AA) on the gallery, the form and the result. The shell around the window was a stand-in; the installed app and Windows
were not part of it. Run: [`2026-12-26_174500Z_runtime-ltx-studio_465aee1`](../../HistoryTest/runs/2026-12-26_174500Z_runtime-ltx-studio_465aee1/RUN.md).
