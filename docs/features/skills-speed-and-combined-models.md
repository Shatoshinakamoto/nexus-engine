# Shared skills, measuring a model, and combined models

Rows `UIX-17`, `UIX-23` and `UIX-38` of the [easy use plan](../roadmap/EASY-USE-INTERFACE-PLAN.md), built 2026-12-26.

## 1. Overview

Five things in NEXUS Desktop that needed a command before:

| Place | What a person can do |
|---|---|
| Runtime › Shared skills | Make a skill file from what this computer learned, look into one line by line, share it, or keep one that somebody sent |
| Runtime › Device tuner › Measure a model | See how fast an installed model really runs here with twelve settings |
| Model Workshop › Bundle .nxm › Change a combined model | Add a part, take one out, point a part at a file that was moved, undo the last change, free the space |
| Your gateway, and API keys in the P2P-AI workspace › Change limits | Change the monthly token cap and the lowest node trust of a key without making a new key |
| Runtime › Overview › Current settings › Back to defaults | Put the runtime's own settings back |

Every choice is a list that fills itself, and typing always works.

## 2. How it works

```mermaid
flowchart LR
  P[Person] --> W[Screen] --> A{Does it change something?}
  A -- yes --> Q[The app asks and writes the activity log] --> R[nexus-runtime]
  A -- no --> R
  R --> M[(models folder)]
  R --> K[(knowledge mesh store)]
```

- **Shared skills** uses the routes of the [knowledge mesh](knowledge-mesh.md). A kept skill goes to quarantine: it is stored but not used in answers until it was measured. The window does not offer to skip that.
- **Measure** calls `POST /v1/nexus/tuner/profile`: twelve settings, two rounds, 16 tokens each, on the processor only. A 0.5B model takes about 46 seconds on four cores. The window waits up to two minutes.
- **Change a combined model** calls `POST /v1/nexus/composites/{verify,add-component,remove-component,relink,rollback,compact}`. The runtime writes each change as a new version at the end of the file, so the version before it can be brought back until the space is freed.
- **Change limits** sends both limits, because the gateway replaces both.

## 3. How it is secure

| Risk | Control |
|---|---|
| A page changes something unseen (CWE-451) | Each change is a sensitive action: the app asks in its own dialog, says what stays and whether it can be undone, and logs it (NIST SP 800-53 AC-6, AU-2) |
| A member of a shared computer changes models | The changes need the manager role ([roles](../files/computer-policy.md)) |
| A name leads out of the models folder (CWE-22) | The window takes a file name only; the runtime resolves it inside the folder again |
| A moved file is swapped for another (CWE-345) | The runtime compares SHA-256 before it accepts the new place (SI-7) |
| A received skill is harmful (CWE-829) | Signature check, preview, quarantine; a size of at most 3,000,000 bytes |
| Extra fields reach the runtime (CWE-915) | The shell passes on the documented fields only |
| A key silently gets more trust (CWE-276) | The form starts with the values in force |
| Measuring keeps the computer busy (CWE-400) | One at a time in the runtime, a fixed number of tries, no graphics card |

Changing the parts of a signed bundle removes its signature. The window says so first.

## 4. How to use it

1. **Combined model:** Models › Model Workshop › Bundle .nxm. Choose the file under "Change a combined model" and press Open. "Used as" says what a part is for. "Copy the file into the combined model" makes one file that is easy to move, and needs the space twice.
2. **A part's file was renamed:** press "File moved…" beside the part and choose the file.
3. **Measure:** Runtime › Device tuner, at the end. Choose a model and the speed you want.
4. **Skill:** Runtime › Shared skills. Sharing needs the mesh to be set up; the page says when it is not.

## 5. Dependencies

None added.

## 6. Limitations

- "Free the space" ends the chance to undo.
- The only main model of a bundle cannot be taken out in the window.
- A part keeps its licence as it was written. An empty licence is recorded as not known.
- The browser preview has one example bundle in memory. It shows no invented measurement.
- Copying a voice has no screen yet. It needs an extra helper program that is offered only for Linux.
- Not tried in the installed Windows app yet.

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| "This file could not be opened as a combined model" | It is a plain model, or it is not in the runtime's models folder |
| "relink target sha256 … does not match" | The chosen file has other content than the part |
| "no previous generation available to roll back to" | The bundle was never changed, or its space was freed |
| "This model needs more than two minutes for all tries" | Choose a smaller model |

## 8. Test evidence

`claude-ui/tests/{combined,measure-speed,publish-preview,p2p-workspace}.test.ts`, the browser walk (`tests/ui-smoke.mjs`), `uix17_a_beaten_memory_limit_is_not_reported`, `uix23_a_received_skill_is_asked_about_and_sent_without_a_measurement`. Runs: [desktop job](../../HistoryTest/runs/2026-12-26_210202Z_claude-rust_7dba2ac/RUN.md), [interface and browser tests](../../HistoryTest/runs/2026-12-26_210354Z_claude-ui_7dba2ac/RUN.md), [runtime](../../HistoryTest/runs/2026-12-26_210531Z_runtime_7dba2ac/RUN.md), [keyboard walk](../../HistoryTest/runs/2026-12-26_210852Z_claude-ui_7dba2ac/RUN.md).
