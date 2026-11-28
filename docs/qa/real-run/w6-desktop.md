# W6 — Desktop real-desktop and safeguard-friction results (2026-11-28)

Scope: plan `docs/qa/real-run-test-plan.md` section 5.6. Commit under test: the head of branch
`claude/project-thread-4k41l7` (base `4b6ffa4`). Experimental features are treated as production.

## What was run

| Area | Result | Run record |
|---|---|---|
| claude-ui tests, i18n, contrast | 177/177, 74 keys OK, WCAG AA | `HistoryTest/runs/2026-11-28_132540Z_claude-ui_f09da63` |
| ui-smoke (209) + tab tour (95), light and dark | 304/304 | `HistoryTest/runs/2026-11-28_132540Z_claude-ui_f09da63-2` |
| Tauri window on Xvfb, smoke + friction suite (source build) | 36/36 | `HistoryTest/runs/2026-11-28_132540Z_claude-rust_f09da63` |
| Same against the installed `.deb`, then uninstall | 36/36 | `HistoryTest/runs/2026-11-28_132540Z_claude-rust_f09da63-2` |
| cargo workspace tests + packaging script tests | 189 + 27 pass | `HistoryTest/runs/2026-11-28_132540Z_claude-rust_f09da63-3` |
| Friction run before the expiry fix (kept as evidence) | fail (3) | `HistoryTest/runs/2026-11-28_132540Z_claude-rust_4b6ffa4` |

The tab tour (`tests/real/desktop/tab-tour.mjs`) clicks every tab of every view. The friction suite is
`node claude-rust/tests/e2e/tauri-smoke.mjs --friction`; it answers real GTK dialogs with real key presses.

## Frictions found (area `safeguard-friction` unless noted)

| # | Click path | Cause | Fix (protection kept) | Regression test |
|---|---|---|---|---|
| F1 | First run › Models › Download llama3.2:1b with the default Offline Mode on → red toast, dead end (the Offline switch is not reachable in the wizard). Preview/demo bridge. | The demo bridge refuses pulls offline; wizard showed only an error. | Wizard shows why and where to switch Offline Mode off after setup. Offline Mode is not bypassed. | ui-smoke setup steps |
| F2 | Any chat with more than about 250 exchanges (or ~2 MiB) → "start a new chat" error on every send. | UI sent the whole history; shell caps 500 messages / 2 MiB. | `fitHistory` sends the system prompt plus newest messages inside the caps and tells the person once. Shell caps unchanged. | `claude-ui/tests/chat-history.test.ts` |
| F3 | Approval dialog left unanswered 2 minutes → request expires but the dialog stays on screen (Linux). | Dialog future held in a detached task, never dropped, so GTK never closed it. | Core aborts the task on expiry/decline where dropping closes the dialog (`closes_when_dropped`, GTK only). | approvals unit test + friction expiry check |
| F4 | Help › arrow keys onto "Guides" → focus jumps into the article (keyboard/screen-reader; area `accessibility`). | Guides focused its article on mount. | Skip the focus on mount. | tab tour arrow checks |

| F5 | Run a write-level tool (for example `fs:write_file`) from the app: allow it in Settings, approve the native question → the proxy answers 403 "explicitly unapproved". | The app never gave the proxy `NEXUS_ALLOW_WRITE_TOOLS`, so write tools could not run at all. | The proxy plan lists exactly the tools that are allowed and saved as "write" (never destructive, no wildcards, names with commas skipped); every run still asks in a native dialog. | `write_grant_tests` in `launch.rs`; `--reference-mcp` window run (failed before, passes after) |

## Checked and not a bug

- Approvals: exactly one dialog, default Cancel, Allow completes, Decline leaves state unchanged; a burst of 7
  gives 5 answered and the rest a clear "Too many confirmations" error, queue recovers.
- Ordinary settings changes save without a dialog; allowing a new tool asks.
- Services answer on `127.0.0.1` and `localhost` (they bind IPv4 loopback only, so `[::1]` does not answer).
- Connections refuse addresses on this computer and plain http by design ("for other services"); local servers go
  through the Ollama/Services path.
- Saving connections or chat history needs a Secret Service keyring on Linux; without one the shell says so
  (`E_KEYCHAIN`). The test run uses a throwaway unlocked keyring. Environment limitation, not changed.

## Open observations for the owner/coordinator

- Resolved (owner-directed option C): the shell reads the runtime's Offline Mode before `models.pull`. Off: the usual
  question. On or runtime not running yet: the question reads "Offline Mode is on. Download anyway, once?" (Cancel
  default, Offline Mode stays on). Runtime running but unreadable: refused. Real window check on the first-run state
  (runtime stopped, a stand-in Ollama): decline downloads nothing, allow starts the download (37/37 run).
- Ollama is reached on `127.0.0.1` only; an Ollama bound only to `[::1]` is not found.

## Follow-ups (same PR)

- `--offline-off` test setup: starts the runtime and turns Offline Mode off through the app's own confirmed switch
  (native question answered with key presses), so download and network tests can start from that state. The shipped
  default stays on. Friction run with it: 38/38; without it: 37/37.
- Linux upgrade: the first `.deb` was installed, then a `.deb` built from the branch head was installed over it with
  `dpkg -i` ("Unpacking ... over ..."; binary changed, package state clean), and the installed-package friction run
  passed 38/38; removal left no files. The two packages share version 0.1.0, so this checks the replace path, not a
  version bump. Windows installers, upgrade and Narrator are with W7 on the owner's PC.

## MCP tools and settings import in the real window (follow-up 2)

- `--reference-mcp <folder>`: the official filesystem and memory MCP servers run behind the app's own gateway.
  Checks: the gateway lists `fs:*` and `mem:*` tools; a read tool asks, Decline runs nothing, Allow returns the file
  text; a write tool asks, Decline leaves the file, Allow writes it (F5 fixed this); the memory server stores an entity
  and reads it back; a tool outside the allowed list is refused. 35/35 (before F5: 3 failures).
- Settings import: Studio's and the earlier app's settings files are previewed from their real locations, the
  security switches (`allowWriteTools`, `fsRoot`, `mockTools`) are marked not imported, an unknown source is refused,
  and previewing saves nothing. 36/36 together with the MCP checks; 31/31 in the default fixture mode.

## Not run

- Chat with a real model and MCP tools through W4's gateway (waiting for the W4 stack script on its branch).
- Windows/NSIS/MSI, Windows upgrade and Narrator (W7 on the owner's PC); settings import from preview ids.
- Screen-reader testing with a real reader; model workshop convert/merge from the window (needs W2/W3 models).
- Rows for W8 to review: none claimed.
