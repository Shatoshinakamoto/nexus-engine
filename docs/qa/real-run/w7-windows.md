# W7: Windows and hardware results (2026-11-28)

Scope: [real-run test plan](../real-run-test-plan.md) section 5.7. Host: the owner's Windows 11 Pro PC (build
26300), 24 logical cores, 96 GiB RAM, AMD Radeon RX 7900 XT and RX 580, WebView2 158, `core.autocrlf=true`, Rust
1.99.1 (MSVC), Node.js 24.21.0, Python 3.14. Nothing was installed system-wide. Commands are described in
[win-real-run](../../commands/win-real-run.md).

Main moved during the day; each row names the commit it ran on. A fix "confirmed" below was re-run on this PC.

## 1. Open items (read this first)

| Item | State |
|---|---|
| **Windows Defender quarantined an unsigned build** (`d74bd203`) as `Trojan:Win32/Bearfoos.A!ml`. With newer definitions (1.463.512.0) the same bytes are not detected by a scan, a reinstall or repeated launches. No exclusion was added. Submitted to Microsoft as a false positive on 2026-11-28 (local time), submission `717e1270-ad74-4d7d-9a9f-baacc13d3b47`; status Submitted, determination pending. | **open** until Microsoft answers; section 8 |
| MSI install folder (F17) | re-tested and passing on 2026-11-29 (`b2e98de4`), section 9 |
| The speech TTS (Piper) worker is unavailable on Windows: it is never started there because no Windows isolation profile exists for it | open, by design (fails closed). Since 2026-12-26 `POST /v1/audio/speech` uses the built-in voice instead of answering `isolation-unavailable`; not yet run on a Windows PC |

## 2. Results

| Area | Result | Commit | Run record |
|---|---|---|---|
| `cargo test --workspace` | 1096 passed, 0 failed, 15 ignored; `cargo check --all-targets` clean for both workspaces | `513208ab` | [`2026-11-28_170823Z_w7-workspace_513208a`](../../../HistoryTest/runs/2026-11-28_170823Z_w7-workspace_513208a/RUN.md) |
| same, earlier | 1088 passed, 2 failed (F15) | `d74bd203` | [`2026-11-28_170826Z_w7-workspace_d74bd20`](../../../HistoryTest/runs/2026-11-28_170826Z_w7-workspace_d74bd20/RUN.md) |
| claude-rust and claude-ui suites | pass | `d74bd203` | [`2026-11-28_170831Z_w7-claude_d74bd20`](../../../HistoryTest/runs/2026-11-28_170831Z_w7-claude_d74bd20/RUN.md) |
| Opaque-box E2E (`tests/e2e/run_e2e.py --all`) | 234/234 | `d74bd203` | [`2026-11-28_170831Z_w7-e2e_d74bd20`](../../../HistoryTest/runs/2026-11-28_170831Z_w7-e2e_d74bd20/RUN.md) |
| Real-model runtime tests (stories, SmolLM2, Qwen2.5-0.5B) | pass except the licence lock check | `d74bd203` | [`2026-11-28_170830Z_w7-real-runtime_d74bd20`](../../../HistoryTest/runs/2026-11-28_170830Z_w7-real-runtime_d74bd20/RUN.md) |
| CRLF checkpoint files; spaces, non-ASCII, forward slashes, relative, `\\?\`, 310-character path; hostile model names | all pass, tokens equal the reference | `d74bd203` | [`2026-11-28_170830Z_w7-paths_d74bd20`](../../../HistoryTest/runs/2026-11-28_170830Z_w7-paths_d74bd20/RUN.md) |
| GPU before the fix | Q8_0 kernel panics on both cards (F2) | `ba55723` | [`2026-11-28_170826Z_w7-gpu_ba55723`](../../../HistoryTest/runs/2026-11-28_170826Z_w7-gpu_ba55723/RUN.md) |
| GPU after the fix | `gpu-test` and kernel tests including the GPU one pass, error 0 on both cards | `d74bd203` | [`2026-11-28_170826Z_w7-gpu_d74bd20`](../../../HistoryTest/runs/2026-11-28_170826Z_w7-gpu_d74bd20/RUN.md) |
| NSIS installer: install previous, upgrade, upgrade while running to 0.1.1, refused downgrade, uninstall | all checks pass; user data kept | `ba55723`, `d8fb22f6` | [`ba55723`](../../../HistoryTest/runs/2026-11-28_170828Z_w7-installer_ba55723/RUN.md), [`d8fb22f6`](../../../HistoryTest/runs/2026-11-28_170829Z_w7-installer_d8fb22f/RUN.md) |
| NSIS installer, last pass | stopped by the Defender quarantine | `d74bd203` | [`2026-11-28_170829Z_w7-installer_d74bd20`](../../../HistoryTest/runs/2026-11-28_170829Z_w7-installer_d74bd20/RUN.md) |
| Installed window and lifecycle (`desktop-lifecycle.ps1`) | 19 of 20; the failure (F10 in the API view) was fixed afterwards and not re-run | `eb44e40a` | [`2026-11-28_170829Z_w7-desktop_eb44e40`](../../../HistoryTest/runs/2026-11-28_170829Z_w7-desktop_eb44e40/RUN.md) |
| Isolation spike (`UNX-RUN-21`) | section 4 | `d74bd203` | [`2026-11-28_170830Z_w7-isolation_d74bd20`](../../../HistoryTest/runs/2026-11-28_170830Z_w7-isolation_d74bd20/RUN.md) |
| `cargo audit`, both lock files | no vulnerability; unmaintained-crate warnings | `d74bd203` | [`2026-11-28_170831Z_w7-security_d74bd20`](../../../HistoryTest/runs/2026-11-28_170831Z_w7-security_d74bd20/RUN.md) |

Also seen in the installed app but not archived as a run: a chat through the app and proxy with a local Ollama model
answered correctly, and the runtime answered a chat with SmolLM2 compiled on this PC.

"Previous build" is `a17645d` (2026-11-25) for the first upgrade; there is no published release yet. That old commit's
root `Cargo.lock` was stale, so `package.mjs` stopped at the SBOM step after making the installers. The 0.1.1
installer is a test-only build of `ba55723` with the version changed.

## 3. Findings

| # | Finding | Severity | State |
|---|---|---|---|
| F1 | Stop and quit never shut services down cleanly: `taskkill` without `/F` cannot stop a console process, so both were force-killed after 5 s | medium | fixed (#264, #265), confirmed |
| F2 | WGSL variable named `signed` (reserved): every Q8_0 GPU kernel panicked | high | fixed (#265), confirmed |
| F3 | Isolation requested on Windows spawned with no hardening and no error | low | fixed (#265) |
| F4 | Real tests looked for binaries without `.exe` and skipped everything while reporting OK; a Windows socket error was not accepted | medium | fixed (#270, #279), confirmed |
| F5 | `cargo test --workspace` did not compile on Windows (ungated `std::os::unix`); it broke again twice during the day | high | fixed (#270, #285), confirmed |
| F6 | RAM was always reported as 4 GiB total, 2 GiB free, so every tier showed "Fits: No" | high | fixed (#270), confirmed |
| F7 | Saving "demo replies off" did not restart the proxy; a demo model stayed selected and failed with HTTP 404 | medium | fixed (#272), confirmed |
| F8 | An expired confirmation dialog stayed on screen | medium | fixed (#272, #276), confirmed |
| F9 | `main` did not build on Windows (`CloseOnDrop` in the Linux module) | blocker | fixed (#276), confirmed |
| F10 | Mode, tier and filter button groups did not expose the selected choice | medium | fixed (#272, #287), confirmed |
| F11 | Models > Backends & Stores blanked the whole window | high | fixed (#271), confirmed |
| F12 | Killing the app left both services running, later shown as "external" and never stopped | medium | fixed (#273), confirmed |
| F13 | `uninstall.exe /S` with services running reported success and left their programs behind | medium | fixed (#273), confirmed |
| F14 | Defender quarantine (section 1) | high | open |
| F15 | TTS worker test expected the Linux answer; batching `finished` counter race | low | fixed (`e7d57a45`, #290), confirmed |
| F16 | Native Windows isolation is not implemented: the sandboxed converter refuses with `unsupported-platform` and every Windows layer is reported `enforced: false` (fails closed, as documented) | gap | open |
| F17 | After the NSIS build had been installed once, the per-machine MSI installed into the user's `%LOCALAPPDATA%` (user-writable, CWE-732) because it read the shared per-user registry value | high | fixed (#301, #305 to #308), confirmed |
| F18 | `run-rust-validation.ps1` did not parse in Windows PowerShell 5.1, and reported passing cargo and npm steps as failed | high | fixed here |
| F19 | `build-all.py` could not find `npm` on Windows; the `.cmd` wrappers failed when `py -3` points to a missing Python | medium | fixed here |
| F20 | `cargo clippy -D warnings` fails on `main` (known, `RRB-071`) | low | open |

Small notes: the runtime view still quotes the 21 November test count; storage type is `UNKNOWN` on Windows; the
silent upgrade closes a running app; a WebView2 environment variable can open a debugging port in a release build (a
property of WebView2 that needs an attacker already running as the user).

## 4. `UNX-RUN-21`: Windows isolation measurement

`ALLOWED` means the sandboxed process could still do it.

| Attempt | none | Job Object | Job + low-integrity restricted token | Job + AppContainer, no capabilities |
|---|---|---|---|---|
| Read the inherited input | allowed | allowed | allowed | allowed |
| Read a user file | allowed | allowed | allowed | **denied** |
| Write a file | allowed | allowed | **denied** | **denied** |
| DNS and outbound TCP | allowed | allowed | allowed | **denied** |
| Bind a loopback port | allowed | allowed | allowed | allowed |
| Start another process | allowed | **denied** | **denied** | **denied** |
| Reserve 3 GiB with a 2 GiB limit | allowed | **denied** | **denied** | **denied** |
| Read a handle not in the inherit list | allowed | **denied** | **denied** | **denied** (process ends) |
| CPU parser (`nexus-ollama inspect`) | works | works, same bytes | works, same bytes | works, same bytes |
| GPU compute (Vulkan, both cards) | works | works | works | works |

Conclusions for the implementer: only the AppContainer removes network and user-file access; the Job Object supplies
the process, memory and handle limits; both the parser and Vulkan compute work under all of them. The AppContainer
needed read and execute permission on the program folder. This measures primitives; the product does not use them yet.

## 5. `UNX-RUN-03`, `UNX-SEC-03`, `UNX-QA-08` (Windows halves)

- `UNX-RUN-03`: Windows layers remain declared, not enforced (`GET /v1/nexus/isolation` says so). Later change in the
  code: four helpers have an AppContainer of their own on Windows, and since 2026-12-26 the route lists in `helpers`
  what each helper gets ([table](../../files/helper-sandbox-calls.md#which-helper-runs-where)).
- `UNX-SEC-03`: the converter route refuses on Windows and creates no output. No escape test is possible until a
  Windows profile exists. Later change in the code: the converter runs in an AppContainer on Windows
  ([table](../../files/helper-sandbox-calls.md#which-helper-runs-where)); this page did not test it.
- `UNX-QA-08`: the suites above are the Windows run of current main. Linux runs are in the other workstream pages.

No row is claimed as verified; that is W8's call.

## 6. What the tests did to the PC, and cleanup

- Existing NEXUS Desktop data was backed up first and is byte-for-byte unchanged (webview cache not compared). Test
  installs used separate data folders. An older Credential Manager entry of the app was not modified.
- All test installs, the Desktop shortcut left after the quarantine and the temporary AppContainer profile were
  removed. One empty registry key, `HKCU\Software\NEXUS Engine\NEXUS Desktop`, remains.
- Models and logs are in the session scratch folder outside the repository.

## 7. Security notes (first pass)

Test tooling only; no product code changed in this page's pull request. Controls in the scripts: refuse to touch an
existing installation (CWE-73), arguments passed without a shell (CWE-78), dialogs read only for the test's own
process, no chat model names or profile paths in records (CWE-359), debugging port on loopback and only for the test's
duration. No new dependency.

## 8. Second pass (2026-11-28, after the owner approved MSI, Narrator and the Defender report)

| Area | Result | Run record |
|---|---|---|
| MSI on a clean start: install into Program Files, same-version upgrade, higher-version upgrade, refused downgrade (1603), uninstall while the app and services run | all checks pass | [`2026-11-28_201410Z_w7-msi_d74bd20`](../../../HistoryTest/runs/2026-11-28_201410Z_w7-msi_d74bd20/RUN.md) |
| MSI first attempt, with the NSIS per-user setting present | installed into the user folder (F17) | [`2026-11-28_201413Z_w7-msi_d74bd20`](../../../HistoryTest/runs/2026-11-28_201413Z_w7-msi_d74bd20/RUN.md) |
| Narrator on Home, Chat, Settings and a confirmation dialog | see below | [`2026-11-28_201414Z_w7-narrator_d74bd20`](../../../HistoryTest/runs/2026-11-28_201414Z_w7-narrator_d74bd20/RUN.md) |
| `build-all.cmd` | PASS: five programs, installers, SBOM | [`2026-11-28_201414Z_w7-scripts_53a11b1`](../../../HistoryTest/runs/2026-11-28_201414Z_w7-scripts_53a11b1/RUN.md) |
| `run-rust-validation.cmd` | every step passes except clippy (F20) | [`2026-11-28_201414Z_w7-scripts_53a11b1`](../../../HistoryTest/runs/2026-11-28_201414Z_w7-scripts_53a11b1/RUN.md) |
| `run-all-validation.cmd --skip-live-model` (run before the F18 and F19 fixes) | every gate passes except rustfmt and clippy; E2E passes | [`2026-11-28_201414Z_w7-scripts_53a11b1`](../../../HistoryTest/runs/2026-11-28_201414Z_w7-scripts_53a11b1/RUN.md) |
| `installer-test.ps1`, `desktop-lifecycle.ps1` (with `cdp.mjs`, `desktop-views.mjs`, `dialog.ps1`) on main `53a11b10` | all checks pass (lifecycle 20/20); no Defender detection | [`2026-11-28_201414Z_w7-desktop_53a11b1`](../../../HistoryTest/runs/2026-11-28_201414Z_w7-desktop_53a11b1/RUN.md) |
| `crlf_paths.py`, `isolation-spike.ps1` on main after #297 | pass | [`2026-11-28_201414Z_w7-scripts_53a11b1`](../../../HistoryTest/runs/2026-11-28_201414Z_w7-scripts_53a11b1/RUN.md) |

**Narrator.** Navigation buttons are announced with a name, role, description and "current page"; toggles with on or
off; settings fields with their value and limits. In the confirmation dialog `Cancel` and `Apply` are announced; the
only text captured before them was `MainInstructionIcon, image`, so whether the question itself is read aloud is
**not confirmed**. Two Tab stops in Chat (the model list and the workspace button) produced no new phrase; the cause is
not known, since both have accessible names in the window's accessibility tree. Phrases were taken with Narrator's
copy-last-phrase command, not by listening.

**Defender.** What triggered the detection is unknown and could not be reproduced. The likeliest explanation is the
machine-learning model reacting to a new unsigned program that registers a global shortcut, uses Credential Manager and
starts other programs. Proposed, none proven to prevent it: code signing (parked), Control Flow Guard
(`-C control-flow-guard`) and a PE checksum (`/RELEASE`) in the release build, and reporting each release to Microsoft.
If an exclusion is ever needed for development, limit it to the single file
`%LOCALAPPDATA%\NEXUS Desktop\nexus-desktop.exe` and remove it afterwards.

**Also observed, not tested.** The MSI carries Tauri's WebView2 bootstrapper action, which downloads and runs an
installer from `%TEMP%` during a per-machine install when WebView2 is missing. Both notes were addressed later the same day (#305 embeds the bootstrapper; section 9 covers `INSTALLDIR`).

**Cleanup.** All test installs and the per-user registry key were removed. The owner's NEXUS data is unchanged.

## 9. MSI install folder, final re-test (2026-11-29)

The first fix (#301) did not keep a command-line `INSTALLDIR`. On this PC: #305 committed conflict markers (no
installer could be packaged); its `Condition` attribute was silently dropped by WiX 3 and it did not read the value
NSIS writes (fixed in #306 and #307); then Windows Installer's `AppSearch` was found to overwrite the command-line
value (run [`2026-11-29_035157Z_w7-msi_1a3a285`](../../../HistoryTest/runs/2026-11-29_035157Z_w7-msi_1a3a285/RUN.md), fixed in #308).

| Case (`scripts/win/msi-installdir-test.ps1`, `b2e98de4`) | Result |
|---|---|
| NSIS default value present: install | Program Files, pass |
| Named `InstallDir` value present: install | Program Files, pass |
| `msiexec INSTALLDIR=<custom>` with the NSIS value present | custom folder, pass |
| Major upgrade 0.1.0 to 0.1.1 of that install | stays in the custom folder, pass |

Run: [`2026-11-29_035157Z_w7-msi_b2e98de`](../../../HistoryTest/runs/2026-11-29_035157Z_w7-msi_b2e98de/RUN.md). Every case was uninstalled again and the per-user key removed. The WebView2 bootstrapper path was
not tested, because WebView2 is already installed on this PC.

