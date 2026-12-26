# NEXUS Desktop: add-ons in a chat, quality limits of a conversion, Browse on every file box, keyboard

*Added 2026-12-26 (rows `UIX-07`, `UIX-20`, `UIX-23` and `UIX-27` of the [plan](../roadmap/EASY-USE-INTERFACE-PLAN.md)). Code:
`claude-ui/src/components/{ChatAddons,PathPicker}.tsx`, `claude-ui/src/lib/{chatAddons,unxModels}.ts`,
`claude-ui/src/views/{ModelWorkshop,Chat}.tsx`, `crates/nexus-runtime/src/adapter_library.rs`,
`crates/nexus-proxy/src/routes/chat.rs`. Controls: NIST SP 800-53 AC-3, SI-7, SI-10, OWASP ASVS 5.0 V2, CWE-20, CWE-345.*

## 1. Overview

| Place | What it does |
|---|---|
| Models › Model Workshop › Train LoRA › Add-ons for chats | Keeps trained add-ons (LoRA adapters, `.nxu`) beside a model, without changing the model for other chats |
| Chat, beside the message box | **Add-on:** answers this chat with one of them. It shows only when the model of the chat has one |
| Models › Model Workshop › Convert | **Quality limit:** the limit of the chosen quantisation, or a stricter one. A result below it is not saved, with the numbers and **Keep it anyway** |
| Every box for a file or folder | **Browse…** opens the window of the system. Typing and pasting still work |
| Every screen | The part that has the keyboard focus has a visible outline, also in the high-contrast mode of Windows |

## 2. How it works

```mermaid
flowchart LR
  T[Finished training or a .nxu file] --> V{Signed, and made for this model?}
  V -- yes --> L[Library in memory, by digest] --> C[Chat sends the digest] --> A[Answer with the add-on]
  V -- no --> X[Refused, nothing changes]
  G[Conversion] --> Q{Quality at or above the limit?}
  Q -- yes --> S[Saved]
  Q -- no --> H[Not saved: numbers shown] -- Keep it anyway --> R[Converted again, saved, choice recorded]
```

| Action | Route |
|---|---|
| `adapterLibrary`, `adapterLibraryAdd`, `adapterLibraryRemove` | `GET` and `POST /v1/nexus/adapters/library`, `POST /v1/nexus/adapters/library/remove` |
| `modelsConvert` with `min_mean_cosine_similarity` or `accept_low_fidelity` | `POST /v1/nexus/jobs/convert` |

- A chat request carries `nexus_adapter`, the 64-digit digest of the update. The proxy takes it only for a model that the NEXUS runtime serves.
- The library has a shown name for each add-on: the name of its file, without the folder.
- The limits come from `registry/unx-fidelity-thresholds.json`; a test keeps the screen on the same numbers. A chosen limit can only be
  stricter than the normal one.

## 3. How it is secure

| Threat | Control |
|---|---|
| A changed or foreign add-on is used (CWE-345, NIST SI-7) | The runtime checks the signature and the model before it enters the library, and the native dialog asks first (AC-3) |
| Odd text as an add-on (CWE-20) | Window, shell and proxy accept 64 lower-case hexadecimal digits only |
| An answer without the add-on although one was chosen (CWE-754) | A model of Ollama is refused. An add-on that left memory is refused in plain words |
| A list shows folders or forged lines (CWE-200, CWE-117) | Only the file name, letters, digits, space, dot, `_` and `-`, at most 64 characters |
| A poor model is saved unnoticed | The runtime decides, not the page. "Keep it anyway" is asked in the native dialog and written in the record of the conversion (AU-2) |
| Browse gives the page access to files (CWE-22) | Only the path that the person picked comes back, without links; each action checks it again |

## 4. How to use it

1. **Add-on:** Models › Model Workshop › **Train LoRA**. After a training that passed its check, **Offer in chats**. For a file:
   choose the model, **Browse…**, **Add for chats**. In a chat with that model, choose it under **Add-on**.
2. **For every chat:** **Use in every chat** turns the add-on on for the whole model, as before.
3. **Quality:** Models › Model Workshop › **Convert**. Leave the limit at **Normal** or choose a stricter one. If a result is
   "not saved", choose another quantisation, or **Keep it anyway**.

## 5. Dependencies

None added, so there was nothing new to check for CVEs.

## 6. Limitations and known risks

- Add-ons stay in memory until the model is unloaded or the runtime stops. Add them again after that.
- The normal quality limits are first estimates. They stop a badly damaged result and do not measure how good the answers are.
- "Keep it anyway" converts the model a second time, because the first result was deleted.
- Your own calibration data for a conversion has no screen yet (`UIX-20`).
- The keyboard walk does not replace a test with a screen reader; that part of `UIX-27` is open.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| No **Add-on** in the chat | Choose the model the add-on was made for, and add it in the Workshop |
| "This add-on is not in memory for this model any more" | Add it again, or choose **No add-on** |
| "The quality could not be measured" | Choose another quantisation; keeping it is at your own risk |
| Nothing happens on **Browse…** | Type or paste the path |

## 8. Test evidence

Unit tests: `chat-addons`, `workshop-real-jobs`, `endpoints` in `claude-ui/tests`; `adapter_library`, `cube_adapters` in `nexus-runtime`;
`an_add_on_is_checked_refused_for_ollama_and_explained` in `nexus-proxy`; `claude-rust/core` with the shared fixtures. Browser: `npm run
ui-smoke` and the [keyboard walk](../commands/keyboard-walk.md). Runs: [interface tests](../../HistoryTest/runs/2026-12-26_183144Z_claude-ui_0f35106/RUN.md), [browser test, four parts](../../HistoryTest/runs/2026-12-26_183217Z_claude-ui_0f35106/RUN.md), [keyboard walk](../../HistoryTest/runs/2026-12-26_183321Z_claude-ui_0f35106/RUN.md), [desktop CI job](../../HistoryTest/runs/2026-12-26_183504Z_claude-rust_0f35106/RUN.md), [runtime and proxy](../../HistoryTest/runs/2026-12-26_183715Z_runtime_0f35106/RUN.md).
