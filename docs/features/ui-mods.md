# UI mods without code (SHP-21)

Plan row SHP-21 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26. The idea is Sheprd's
(CREDITS.md); no code was copied.

## 1. Overview

A team wants its own checklist beside the chat, a shorter name for a command it uses all day, or a note in the status
bar. A mod does that with one JSON file. It holds text and names of commands, never a program.

## 2. How it works

A mod is `NAME.json` in the folder that `nexus-develop mods folder` prints. NAME has lower-case letters, digits and dashes.

| Part | Fields | Limit |
|---|---|---|
| (top) | `version` (1), `title` | 64 KiB a file, 16 mods |
| `status` | `text`; `show`: `waiting` or `running` puts that number of the [needs-you list](needs-you.md) behind it; `command`, `with` | 4 |
| `panels` | `id`, `title`, `blocks` | 4, with 40 blocks each |
| a block | one of `heading`, `text`, `list`, `button` (`label`, `command`, `with`), `rail` (`{}`: the [test rail](test-rail.md)) | text 2000, label 60 characters |
| `commands` | `label`, `command`, `with`: entries of the command palette | 20 |

`command` is an id of the [command catalog](command-catalog.md) (`nexus-develop commands`) that the palette has. `with`
fills fields of its form. Pressing such a button opens the form, and you press Run there; a command without a form opens
its panel in Develop.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A mod runs code or loads something | The format has no code, HTML, link, picture or style; unknown fields are refused; text is drawn as text | CWE-94, CWE-79, CWE-829 |
| A mod does something by itself | It only opens forms and panels. Rights are checked where they always are | CWE-749, NIST AC-3 |
| A harmless label on another command | The dialog, the tooltip and the form name the real command; control and bidi characters are refused | CWE-451, CWE-1007 |
| Somebody changes the file later | On is bound to the SHA-256; the window looks again every 30 seconds | CWE-345, NIST CM-5 |
| An agent switches a mod on | The window refuses a model, the program refuses a process that an agent started | NIST AC-6 |
| A link in the folder, a huge file | Links are not followed; size and number limits | CWE-59, CWE-400 |

## 4. How to use it

```bash
mkdir -p "$(nexus-develop mods folder)"
nexus-develop mods example > "$(nexus-develop mods folder)/release.json"
nexus-develop mods check "$(nexus-develop mods folder)/release.json"
nexus-develop mods on release
```

Desktop: **Develop › Settings › UI mods** shows what each mod adds and switches it. Side panels of mods stand after the
built-in ones above a chat.

## 5. Dependencies

None added.

## 6. Limitations and known risks

- No live values except the two counters and the test rail.
- A mod you switched on can still give a command a misleading name. Read what the form says before you press Run.
- A program with your rights can edit the file that says which mods are on. A mod still cannot do more than open a form.

## 7. Troubleshooting

| You see | Do |
|---|---|
| "is not a command of the palette" | Take an id from `nexus-develop commands`; some commands have no palette entry, and the list says why |
| "Off: the file changed" | Read what it adds now and switch it on again |
| The mod is not in the list | Look at the file name, and at "files left out" |

## 8. Test evidence

`claude-rust/core/src/ui_mods_tests.rs`, `claude-rust/core/tests/shp21_ui_mods.rs` (the real program, eight at once),
`claude-ui/tests/ui-mods.test.ts`; run [`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md). Windows is not tested yet (SHP-PC-E21).
