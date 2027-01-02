# `keyboard-walk.mjs` - go through every screen of NEXUS Desktop with the keyboard alone

**Purpose.** Opens every view and every tab of the built interface and presses Tab until the end (roadmap `UIX-27`). It fails when
something can be clicked but not reached (WCAG 2.2, 2.1.1), when Tab is stuck (2.1.2), when the focus cannot be seen (2.4.7) or when the
focused part is hidden behind something else (2.4.11). It does not replace a test with a screen reader.

**Synopsis.**

```
cd claude-ui
npm run build
node tests/keyboard-walk.mjs [--out <dir>] [--view <name>]
```

**Privileges.** An ordinary user. It needs Playwright with Chromium on the machine and no network. It serves `dist/` on `127.0.0.1:4178`
with the demo data and stops that server at the end. No environment variable is read.

| Option | Value | Default | What it does | Security |
|---|---|---|---|---|
| `--out` | a folder | a new temporary folder | Where `keyboard.json` is written | Writes one file there |
| `--view` | the name of a view, such as `Settings` | all views | Only this view, for a quick look | None |

**Output.** One line for each finding, a last line with the number of screens, and `keyboard.json` with every screen and finding.
**Exit codes.** `0`: no finding. `1`: at least one finding, or no screen was reached.

**Examples.**

```
node tests/keyboard-walk.mjs                              # all views, about 100 seconds
node tests/keyboard-walk.mjs --view Chat                  # one view while fixing it
node tests/keyboard-walk.mjs --out /tmp/kw                # keep the result
```

To add a view, put its name in `ALL`; for a window over the page, put the view and its button in `WINDOWS`.
