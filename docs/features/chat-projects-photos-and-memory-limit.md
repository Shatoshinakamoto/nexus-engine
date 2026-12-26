# NEXUS Desktop: chat projects, your own photos, text from pictures, memory for models

*Added 2026-12-26 (rows `UIX-19`, `UIX-14`, `UIX-23` and `UIX-17` of the [plan](../roadmap/EASY-USE-INTERFACE-PLAN.md)). Code:
`claude-ui/src/lib/{chatProjects,photos}.ts`,
`claude-ui/src/components/{ChatProjects,OutsidePhoto,PictureText,MemoryLimit}.tsx`. Controls: NIST SP 800-53 AC-3, SI-10,
OWASP ASVS 5.0 V2, CWE-862, CWE-400.*

## 1. Overview

| Place | What it does |
|---|---|
| Chat, above the list of chats | **Projects:** a name, instructions, reference texts, a model, a document store and a temperature that every chat of the project starts with. |
| Studio › Create › Image | **A photo from this computer** can be changed, after you recorded who agreed to it. The consent can be taken back. |
| Studio › Create › Text from a picture | Turns a photo or scan of a printed page into text to correct and copy. Chat › Answer from a document takes such a picture too. |
| Runtime › Overview › Memory for models | A limit for all loaded models together: a number of GB, no limit, or the runtime decides. |

## 2. How it works

```mermaid
flowchart LR
  P[Project] --> S[Start of every message of its chats]
  F[Photo] --> R[Drawn again: small JPEG, no hidden data] --> C{Consent on record?}
  C -- yes --> M[Runtime: checks, change, mark] --> G[Gallery, linked to the consent]
  C -- taken back --> L[Results locked away]
  F --> O[Runtime reads the lines] --> T[Text you can correct]
```

| Action | Route |
|---|---|
| `mediaConsents`, `mediaConsentAdd`, `mediaConsentRevoke` | `GET` and `POST /v1/nexus/media/consent`, `POST /v1/nexus/media/consent/revoke` |
| `ocrRead` | `POST /v1/nexus/ocr` |

- **Projects** are stored in the encrypted vault of the app. A chat belongs to one project or none, and can be moved from its menu.
- **Photos** are made at most 768 pixels wide or high and 150 KB before they are sent to the runtime on this computer.
- **Text** needs the model `trocr-base-printed` (1.3 GB, MIT), which [Studio offers](../files/studio-models.md).
- **Memory:** the limit is one setting, [`extras.modelMemory`](../configuration/extra-features.md). The runtime gets it as
  `NEXUS_RESIDENCY_BUDGET_MB` when it starts, and owns the limit ([how it works](model-residency-budget.md)): it first unloads models
  that are not in use, and if that is not enough, it does not load the new one and says why.

## 3. How it is secure

| Threat | Control |
|---|---|
| A picture of a real person is changed without consent (CWE-862, NIST PT-2) | The runtime refuses every outside picture without a valid, written consent of the right kind. The screen cannot switch this off |
| The page records or takes back a consent by itself | The system's own dialog shows the person, the purpose and the date first (AC-3), and the activity log keeps the action (AU-2) |
| A photo carries its place or owner in hidden data (CWE-200) | It is drawn again, so only pixels are sent. A finished picture names the number of the consent, never the person |
| Huge or odd files (CWE-400, CWE-20) | PNG, JPEG and WebP up to 40 MB; limits on pixels and size before and after. Only `ocrRead` and the document sweep may send more than 256 KiB |
| Text on a page tries to give orders (OWASP LLM01) | It is shown as plain text and used as data only |
| One project's texts reach another (CWE-200) | Each message is built from the project of its own chat; a test checks two projects side by side |
| Models use up the memory (CWE-400) | The limit; whole gigabytes from 1 to 16384 or `off`, checked in the page and the shell, and the native dialog asks before it is saved (CM-5) |

## 4. How to use it

1. **Project:** Chat, the folder button beside **All chats**. Give it a name, pick an example or write instructions, add files, **Save project**.
2. **Photo:** Studio › Create › Image, **Change a picture**, **A photo from this computer**. Choose the photo, **Record a consent**, then **Change picture**.
3. **Take a consent back:** the same place, **Take it back**. Everything made with it is locked away.
4. **Text:** Studio › Create, **Choose a picture**. Check the text and copy it.
5. **Memory:** Runtime › Overview, pick a limit and **Set limit**. **Let the runtime decide** takes your number away again.

## 5. Dependencies

No program library was added, so there was nothing new to check for CVEs. One model was added to Studio's list, pinned by commit and SHA-256.

## 6. Limitations and known risks

- Consents are kept only until the runtime stops.
- NEXUS cannot check that a consent is true. It also cannot tell whether a picture shows a person, so it always asks.
- A project has no choice of tools, because the chat uses none. Reference texts go along with every message; use a document store for long ones.
- The text model reads printed text and writes capital letters. It needs a few seconds for each line and reads at most 64 lines. The app
  waits two minutes, so cut a full page into parts.
- The limit applies from the start of the runtime, so saving it starts a running runtime again and unloads its models. It counts an
  estimate for each model, not a measurement. Ollama has its own rules and is not counted.
- A changed photo was not made here with a real picture model; the check list for the owner's computer has it.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "The model for this is not there yet" | Studio › Models for Studio › Text, **Get** |
| "consent-unknown" | The runtime was started again. Record the consent once more |
| A model is refused because of the limit | Set a higher limit or remove it |

## 8. Test evidence

Unit tests: `chat-projects`, `photos`, `gallery`, `endpoints` in `claude-ui/tests`; `claude-rust/core` with the fixtures that compare both
languages. Browser: `npm run ui-smoke`. Runs: [interface tests](../../HistoryTest/runs/2026-12-26_175500Z_claude-ui_a6430bb/RUN.md), [browser test, four parts](../../HistoryTest/runs/2026-12-26_175540Z_claude-ui_a6430bb/RUN.md), [desktop CI job](../../HistoryTest/runs/2026-12-26_175658Z_claude-rust_a6430bb/RUN.md), [runtime and proxy (six tests stopped for lack of disk)](../../HistoryTest/runs/2026-12-26_173715Z_runtime_b398c9f/RUN.md), [those three files again, all passed (1)](../../HistoryTest/runs/2026-12-26_175914Z_runtime_a6430bb/RUN.md), [(2)](../../HistoryTest/runs/2026-12-26_180152Z_runtime_a6430bb/RUN.md), [end-to-end tiers](../../HistoryTest/runs/2026-12-26_175747Z_e2e_a6430bb/RUN.md).
