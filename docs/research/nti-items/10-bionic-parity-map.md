# NTI item 10: Bionic feature parity map (NTI-15)

Row `NTI-15` of [NATIVE-TOOLS-INTEGRATION-PLAN.md](../../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Gate: a doc that
maps every visible Bionic feature to NEXUS and hands each gap to the plan that owns it.

Source of the Bionic side: the screen-by-screen breakdown in [item 01 §3](01-lmstudio-and-bionic.md#3-bionic-screen-by-screen),
which was built from LM Studio's public screenshots and docs only. Bionic is closed software: per the plan's REA rule
(§7) nothing here comes from taking it apart. The NEXUS side was checked against `claude-ui/src` and the feature pages
on main on 2026-12-12 (searches for unread markers, reasoning level, "worked for" lines, jump-to-latest).

## 1. The map

"Done" means the behaviour exists today; "partial" means a related piece exists but not the user-facing behaviour.

| Bionic area | Feature | NEXUS today | Status | Owner (handed to) |
|---|---|---|---|---|
| Left sidebar | workspace selector | one NEXUS data folder per install; Develop boards per project | partial | `NTI-38` |
| Left sidebar | projects expand into sessions | Develop board → threads (`DevelopThreads.tsx`) | done | — |
| Left sidebar | running spinner + blue unread dot per session | Develop rail: spinner while a chat answers, dot for an answer not yet opened (`NTI-38`, 2026-12-13) | done | — |
| Tabs | sessions as tabs, side by side | Develop side panels side by side; plain Chat has one pane | partial | `NTI-35` |
| Messages | code blocks with language label + Copy | Chat code blocks with copy | done | — |
| Messages | "Worked for 2m 38s" line | none in Chat; CLI sessions record duration | gap | `NTI-35` (per-message stats) |
| Messages | branch from a message | regenerate only | gap | `NTI-35` |
| Messages | floating "↓ Latest" button | none found | gap | `NTI-35` |
| Messages | run a code block | `nexus run-code` (CLI, sandbox, asks first, `NTI-64`) | partial (no desktop button) | `NTI-64` follow-up `NTI-89` |
| Composer | attach (+), microphone dictation | attachments; Develop dictation (2026-12-06) | done | — |
| Composer | model chip with cloud / on-device icon | model picker has no cloud/local chip | gap | `NTI-34` (chips), desktop redesign |
| Composer | reasoning level submenu (Low/Medium/High) | no reasoning-level control found | gap | `NTI-35` |
| Footer | project • branch • role, context count | Develop chat footer: folders, knowledge, branch of the attached folder, role (thread kind + coordinator role), context ring (`NTI-38`, 2026-12-13) | done | — |
| Right sidebar | file tree of the working folder; project vs external files | Develop file view | partial | `NTI-38` |
| Model picker | local and cloud models grouped | local + router providers listed | partial | `NTI-34` |
| Model picker | models on your other devices (LM Link) | peer swarm + P2P-AI serve remote models; not shown in the picker | gap | [peer swarm plan](../../roadmap/PEER-SWARM-PLAN.md) (SWM) |
| Coding | "Allow coding" + choose folder | Develop project folder | done | — |
| Coding | inspect → confirm → edit → test → review inline diffs | Develop Changes (Keep / Discard / Undo); `nexus` agent CLI with approvals | done | — |
| Coding | sub-sessions in parallel | Develop threads, CWF coordinator | done | — |
| Coding | automatic checkpoints with roll-back | Develop Changes Undo; `nexus sessions` resume | partial | `NTI-38` |
| Work projects | managed sandbox that makes decks, reports, sheets | document conversion in (`NTI-1`, `NTI-45`); no deck/sheet writer | gap | `NTI-38` (previews); new writer not planned |
| Work projects | file previews with "Open with …" | none | gap | `NTI-38` |
| Skills | `SKILL.md`, `@` palette, skill from session, other apps' skills | skill library (`EMB-5`), slash commands; skill import `NTI-26`; Develop chat `@` palette for project skills and files and `/skill` from a chat (`NTI-38` part 2, 2026-12-13) | partial (other apps' skills left) | `NTI-26`, `NTI-38` |
| Local models | Explore with format filter + device fit | "Search Hugging Face" opens the browser; `nexus-fit` separate | gap | `NTI-31` |
| Local models | download with pause / resume / cancel / retry | Ollama pull queue only | gap | `NTI-32` |
| Local models | choose destination device | none | gap | peer swarm plan (SWM) with `NTI-32` |
| Defaults | root model for new sessions | default model setting | done | — |
| Usage | usage view and credits for cloud models | `nexus usage` (CLI, `NTI-20`); no desktop panel | partial | `NTI-20` follow-up `NTI-88` |

## 2. What was handed where

| Owner | Gaps it now holds |
|---|---|
| `NTI-31` / `NTI-32` / `NTI-33` / `NTI-34` (model pages, this plan) | Explore + fit, downloads, cloud/local chips, grouped picker |
| `NTI-35` (chat upgrades, this plan) | side-by-side chat, "worked for" stats, branch, jump-to-latest, reasoning level |
| `NTI-38` (project view, this plan) | workspace selector, running spinner, branch/role footer, file tree split, checkpoints, file previews, `@` palette |
| `NTI-26` (skill import) | other apps' skills |
| `NTI-88` (new, from `NTI-20`) | usage panel in the desktop app |
| `NTI-89` (new, from `NTI-64`) | "Run" button on chat code blocks |
| [Peer swarm plan](../../roadmap/PEER-SWARM-PLAN.md) (SWM) | remote models in the picker and "download to another device" |

Nothing in the map needs anything from Bionic itself: each gap is built from NEXUS's own pieces.

## 3. Limits

- The Bionic side is what the public screenshots and docs show on 2026-12-12; hidden settings are not covered.
- "Done" rows were checked by reading source and feature pages, not by a desktop click-through; the next PC pass
  covers the Develop tab click-through.
