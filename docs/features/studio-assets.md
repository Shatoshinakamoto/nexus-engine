# Stored files in NEXUS Desktop's Studio (experimental, `LTX-D2`)

## 1. Overview

The runtime keeps a signed copy of every picture, clip, sound and text it makes. Until now the window showed a result only
once, right after it was made; later the person had to look for it in the runtime's folder. The card **Stored files** at the
end of the Studio page lists all of them, newest first, with a small picture each. A file can be opened, a picture can be
asked about in Chat, and a picture can be changed by a recipe, also days later.

The idea of one library for everything that was made, with "ask about this", comes from LTX Desktop by Lightricks
(Apache-2.0). Only the idea is used (`CREDITS.md`, [LTX concepts plan](../roadmap/LTX-CONCEPTS-PLAN.md)).

The card needs no switch: it only shows what is already stored.

## 2. How it works

```mermaid
flowchart LR
  L[Stored files] -->|outputsList| R[runtime: production/outputs]
  L -->|outputGet, one after the other| F[one file]
  F --> S[small copy, 256 pixels]
  F --> O[opened file]
  O -->|Ask about this| C[Chat: beside the message box]
  O -->|Change this picture| G[recipe form]
```

| Part | Where |
|---|---|
| The card and the opened file | `claude-ui/src/components/StudioAssets.tsx` |
| Reading records and files, search, small copies (unit tested) | `claude-ui/src/lib/mediaAssets.ts` |
| The actions `outputsList` and `outputGet` | `claude-ui/src/shared/endpoints.ts` and `claude-rust/core/src/endpoints.rs`, kept equal by the parity test |
| A file as `{media_type, base64}` for the window | `reply_file` in `claude-rust/core/src/http.rs` |

* **Path-free.** The window knows a file by its record id (`out_` and 16 hex digits). It never reads or shows a file name or
  folder.
* **Small copies.** Twelve files are shown at once. Their pictures are fetched one after the other, made small in the window,
  and the full picture is dropped again. A clip shows its first frame in the list and moves when it is opened. The small copies
  stay until the window is closed.
* **Ask about this** opens Chat with the picture waiting beside the message box, scaled to 896 pixels like any attached
  picture. Nothing is sent before the person sends it.
* **Change this picture** opens the first ready recipe that takes a picture, with this one in place. The button is there only
  when the [recipes](studio-recipes.md) are switched on.
* The list is read again when something on the page is finished, and with **Refresh**.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An id is used to read another file | exactly the runtime's id shape, checked in the window's table, in the shell and in the runtime | CWE-22, CWE-20 |
| A stored file is really a web page | the shell passes on four kinds only (PNG, GIF, WAV, plain text). The window checks the first bytes and the base64 alphabet, and shows text only as text | CWE-79, CWE-94 |
| A file was changed or its permission withdrawn | the runtime gives out a file only when it still has the digest of its record; withdrawn files are not listed, only counted | NIST SI-7, OWASP ASVS V8 |
| Folders and user names leak into the page | records are read field by field, without the file name | CWE-200 |
| A picture leaves the computer unnoticed | "Ask about this" only attaches it; the person sees it and sends it | CWE-359, NIST AC-4 |
| Too much memory | 2,000 records, 12 files at a time, one request at a time, 6 MiB per file, 20,000 characters of a text, 240 small copies | CWE-400 |

Listing and reading need the runtime's management token, like the other management routes. In zero-retention mode the runtime
refuses both, and the card shows its answer.

## 4. How to use it

1. Start the runtime and open **Studio**. "Stored files" is the last card.
2. Filter by kind, or search by model, engine or record id.
3. Click a file. Below it: the picture, a **Play** button or the text, then model, time, record id, digest and mark.
4. **Ask about this** needs a chat model that can see pictures; Chat says when the chosen one may not.

## 5. Dependencies

No new packages. Small copies use the browser's own picture decoder and canvas.

## 6. Limitations and known risks

* There is no delete button, because the runtime has no route for it. The files lie in the folder `produced-outputs` of the
  runtime's models folder.
* The prompt of a file is not shown: the runtime does not store prompts with files, on purpose.
* A file larger than 6 MiB is stored but not shown.
* A list of 2,000 records is the most the card reads.

## 7. Troubleshooting

| What you see | Fix |
|---|---|
| "Nothing is stored yet" | make something, or check that the runtime uses the models folder you expect |
| An icon instead of a small picture | the file is larger than 6 MiB, or it was changed after it was stored |
| "This file is set aside, because a permission was withdrawn." | see [media production](real-media-production.md) |
| No "Change this picture" | set `NEXUS_MEDIA_STUDIO=1` ([recipes](studio-recipes.md)) |

## 8. Test evidence

`claude-ui/tests/media-assets.test.ts`, `a_stored_file_comes_as_checked_kind_and_base64` in `claude-rust/core/src/bridge.rs`, and
the parity test. Click-through on 2026-12-26: the real window code in a browser against the real runtime with ten stored
pictures. All ten had a small picture, one was opened, handed to a recipe and to Chat; on return nothing was fetched twice. No
console errors, and no findings of the axe accessibility rules (WCAG 2.1 A and AA). The shell around the window was a
stand-in; the installed app and Windows were not part of it. Run: [`2026-12-26_174500Z_runtime-ltx-studio_465aee1`](../../HistoryTest/runs/2026-12-26_174500Z_runtime-ltx-studio_465aee1/RUN.md).
