# NEXUS Desktop: pick instead of type, and start from what you want to do

*Added 2026-12-26 (rows `UIX-07` to `UIX-10` and `UIX-12` of the [plan](../roadmap/EASY-USE-INTERFACE-PLAN.md)). Code:
`claude-ui/src/components/{pickers,SchemaForm,NeedsService}.tsx`,
`claude-ui/src/lib/{pickers,suggestions,schemaForm,shortcut,places,goals}.ts`.*

## 1. Overview

- **Boxes offer choices.** Models, tools, sessions, folders, licences, sizes and times can be picked. Any other text can still
  be typed. Numbers have minus and plus buttons.
- **Tool arguments are a form.** Tools › Run and the workflow steps read the tool's schema. "Edit as JSON" shows the text.
- **Home asks what you want to do.** A card opens the screen that does it. More cards show at the Power and Developer levels.
- **Search (Ctrl K) finds every tab**, for example "Tools › Browser agent", at every level.
- **A screen that needs a service has the button that starts it.**
- **First start asks how much you want to see.** Simple is preselected. Skipping setup, and an existing choice, change nothing.
- The top bar has one pill for all services, and fits small windows.

## 2. How it works

```mermaid
flowchart LR
  A[Lists in the app and in local services] --> B[suggestions.ts: ask, keep 15 s]
  B --> C[cleanChoices: count, length, duplicates]
  C --> D[Box with choices]
  E[Typing] --> D
  D --> F[The screen's own check] --> G[Shell or service checks again]
```

- `ComboInput` is a text box with a list (WAI-ARIA editable combobox). `list` makes it hold several entries. `NumberInput` adds
  the buttons, `FolderInput` the system's folder window. A choice is written into the box the same way typing is, so a screen's
  checks see no difference.
- `formFields` turns a JSON schema into fields; `argsFrom` turns the boxes back into arguments. An argument the form has no box
  for is kept. A schema that cannot be read, or is larger than 200 fields, shows the JSON box.
- `PLACES` lists the tabs of each screen. `goTo` opens one; `useTab` in the screen follows it. A test compares the list with the
  screens.

## 3. How it is secure

| Threat | Control |
|---|---|
| A local service or a tool sends a huge or odd list (CWE-20, CWE-400) | At most 2,000 choices of 1,024 characters, 60 shown; schemas at most four levels and 200 fields |
| Text in a list or schema tries to run as code (CWE-79) | React shows it as text; the page's Content-Security-Policy is unchanged |
| A schema uses names such as `__proto__` (CWE-1321) | Own properties only, written with `defineProperty`; tested |
| Typed text as a slow pattern (CWE-1333) | Matching is by plain text |
| A choice skips a check | It takes the same way as typing, and the shell and services check again (OWASP ASVS 5.0 V2) |
| Starting a service from a new place (CWE-78) | The button sends only the service's name; the shell starts the program it already manages |
| A recorded shortcut takes a common key from other programs | Ctrl, Command or Alt is required, and the settings accept listed keys only |

Opening a list may read from the local proxy or runtime. It never contacts another computer and never changes anything.

## 4. How to use it

1. Click a box, press its arrow button or press Down. Up and Down move, Enter picks, Esc closes.
2. Type to narrow the list, or type a value of your own and go on.
3. To set a shortcut: Settings › Chat › Global shortcut, choose **Press keys** and press them. Esc stops.
4. To change how much shows: the Simple, Power and Developer switch in the top bar.

For developers: use `ComboInput`, `NumberInput` or `FolderInput` for a new box. `tests/text-box-gate.test.ts` fails for a bare
box that is not listed in `tests/fixtures/text-boxes.json` with its kind.

## 5. Dependencies

None added. React 19 and the browser's `popover` attribute do the work, so there was nothing new to check for CVEs.

## 6. Limitations and known risks

- About 160 boxes stay plain, because only the person knows the answer: names, search words, addresses, ids from elsewhere.
- The form does not check patterns or formats that a schema names; the tool's own server does.
- Features that need an environment variable still say so (`UIX-11`).
- Tested in Chromium. The windows of the packaged app (WebView2, WebKitGTK) are on the check list for the owner's computer.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| A list is empty | The service that knows the values is not running. Start it, or type the value. |
| "Edit as JSON" is all there is | The tool's schema is missing or too large for a form. |
| A screen is not in the sidebar | It belongs to a higher level. Search still opens it, and it shows in the sidebar while it is open. |

## 8. Test evidence

Unit tests: `pickers`, `schema-form`, `places` and `text-box-gate` in `claude-ui/tests`. Browser: `npm run ui-smoke`.
Runs: [interface unit tests](../../HistoryTest/runs/2026-12-26_130308Z_claude-ui_395f2d4/RUN.md), [browser test, all four parts](../../HistoryTest/runs/2026-12-26_130346Z_claude-ui_e098c86/RUN.md), [desktop CI job](../../HistoryTest/runs/2026-12-26_130559Z_claude-rust_e098c86/RUN.md), [end-to-end tiers 1 and 2](../../HistoryTest/runs/2026-12-26_132128Z_e2e_e098c86/RUN.md).
