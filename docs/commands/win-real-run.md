# `scripts/win/`: Windows real-run test commands

Test tooling for workstream W7 of [the real-run test plan](../qa/real-run-test-plan.md). None of it ships in the
product. Results are on [the W7 page](../qa/real-run/w7-windows.md).

All commands run as an ordinary user, without elevation, from the repository root in PowerShell 7. Models come from
`scripts/real/fetch_models.py` ([fetch-models](fetch-models.md)) and stay outside the repository. Every command that
takes `-Work` / `--work` needs a folder that does not exist yet, so nothing is overwritten.

## `installer-test.ps1`

Purpose: NSIS install, upgrade (same version and higher version, also while the app runs), refused downgrade and
uninstall, with settings kept.

```powershell
pwsh -File scripts/win/installer-test.ps1 -Previous prev-setup.exe -Current setup.exe -Newer setup-0.1.1.exe -Work C:\t\nsis1
```

| Option | Type | Meaning |
|---|---|---|
| `-Previous` | file | installer of an older build |
| `-Current` | file | installer of the build under test |
| `-Newer` | file | installer with a higher version (it must report 0.1.1) |
| `-Work` | new folder | `report.txt` and the test data folder |

Exit 0 when every check passed, 1 otherwise. Refuses to run when NEXUS Desktop is already installed or running.
Security: installs per user only; the app is started with `--nexus-data-dir`, so the person's own data is not opened.
The silent upgrade closes a running copy of the app.

## `msi-test.ps1` (needs elevation)

Purpose: MSI install, same-version and higher-version upgrade, refused downgrade, uninstall. Run each phase from an
elevated PowerShell; the app is not started by the script.

```powershell
pwsh -File scripts/win/msi-test.ps1 -Phase Install -Work C:\t\msi1 -Previous old.msi -Current new.msi -Newer newer.msi
```

```powershell
pwsh -File scripts/win/msi-test.ps1 -Phase Uninstall -Work C:\t\msi1
```

| Option | Values | Meaning |
|---|---|---|
| `-Phase` | `Install`, `Uninstall` (required) | which part to run |
| `-Work` | folder (required) | `msi-report.txt` and msiexec logs |
| `-Previous`, `-Current`, `-Newer` | MSI files (Install) | older, tested and higher-version packages |
| `-RemoveProductCode` | `{GUID}` | remove that product first; anything else is refused |

**Dangerous:** runs elevated. Install refuses when NEXUS Desktop is already installed, and deletes the per-user key
`HKCU:\Software\NEXUS Engine\NEXUS Desktop` first. Results are in the report, not the exit code (2 means refused).

## `msi-installdir-test.ps1` (needs elevation)

Purpose: where the MSI installs (F17): both leftover per-user values, a command-line `INSTALLDIR`, and a major
upgrade of that install. Removes every install and the per-user key afterwards.

```powershell
pwsh -File scripts/win/msi-installdir-test.ps1 -Current a.msi -Newer b.msi -Report C:\t\f17\report.txt
```

`-Current` (MSI under test), `-Newer` (same code, higher version) and `-Report` (new report file; logs go beside it)
are required. Results are the PASS and FAIL lines of the report. Exit 2 when NEXUS Desktop is already installed.
**Dangerous:** runs elevated and writes `HKCU:\Software\NEXUS Engine\NEXUS Desktop`, which it deletes at the end.

## `narrator-pass.ps1`

Purpose: record what Narrator says while Tab moves through the app. Run only with the person's agreement: it speaks,
sends keys and uses the clipboard (text is restored).

```powershell
pwsh -File scripts/win/narrator-pass.ps1 -ProcessId 1234 -Report narrator.txt -Steps 20 -Label Home
```

`-ProcessId` and `-Report` are required; `-Steps` 1 to 80 (default 25); `-Label` is a heading. Exit 2 when another
window comes to the front, in which case no further key is sent.

## `desktop-lifecycle.ps1`

Purpose: installs a build and checks the real window: services on loopback, page isolation, the view tour,
settings restart, confirmation dialog (default, expiry, decline), quit, single instance, app kill, uninstall while
running.

```powershell
pwsh -File scripts/win/desktop-lifecycle.ps1 -Installer nexus-desktop_0.1.0_x64-setup.exe -Work C:\t\life1
```

| Option | Type | Meaning |
|---|---|---|
| `-Installer` | file | NSIS setup of the build under test |
| `-Work` | new folder | `report.txt`, `views.log`, data folder with logs |

Exit 0 or 1. Takes about four minutes (one check waits for a 120 s expiry). It uses ports 11435, 11436 and 9333.
**Dangerous flag:** it starts the app with `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333`,
which lets any local process drive that window while the test runs. The variable is removed at the end.

## `desktop-views.mjs`, `cdp.mjs`, `dialog.ps1`

Helpers of the lifecycle test.

| Command | Arguments | Output and exit code |
|---|---|---|
| `node scripts/win/desktop-views.mjs [port]` | debugging port, default 9333 | PASS/FAIL per view and tab; exit 1 on any FAIL |
| `scripts/win/cdp.mjs` | library, no command | `connect(port)` to a loopback DevTools port only |
| `pwsh -File scripts/win/dialog.ps1 -ProcessId N` | `-ProcessId` (required), `-Press <button>`, `-WaitSeconds` (default 8) | one JSON line with dialog texts, buttons and focus; reads and presses only that process's dialogs |

## `crlf_paths.py`

Purpose: CRLF checkpoint files and Windows path spellings (spaces, non-ASCII, forward slashes, relative,
`\\?\`, longer than 260 characters) give the pinned reference tokens; hostile model names are refused by the server.

```powershell
python -I scripts/win/crlf_paths.py --models C:\models --bin target\release --work C:\t\paths1
```

`--models` (folder holding `smollm2-135m-instruct`), `--bin` (release binaries), `--work` (new folder), all required.
Exit 0 or 1. The server listens on `127.0.0.1` on a free port.

## `isolation-spike.ps1` and `isolation-probe.rs`

Purpose: the `UNX-RUN-21` Windows measurement. Runs the probe, the parser (`nexus-ollama inspect`) and the GPU path
(`nexus-runtime gpu-test`) plain, in a Job Object, with a low-integrity restricted token and in an AppContainer.

```powershell
pwsh -File scripts/win/isolation-spike.ps1 -BinDir target\release -Model C:\models\tiny-llama-260k\stories260K.gguf -Work C:\t\spike1
```

`-BinDir`, `-Model` (a `.gguf`), `-Work` are required. Needs `rustc`. Output: `<Work>\spike.txt`. Exit 0 when the
measurements ran, whatever they found. Security: grants `ALL APPLICATION PACKAGES` read and execute on the copy folder
inside `-Work` only; creates a temporary AppContainer profile and deletes it. The probe opens one TCP connection to
`1.1.1.1:443` and resolves `huggingface.co`, sending no data.

## Environment variables

| Variable | Read by | Meaning |
|---|---|---|
| `NEXUS_REAL_MODELS` | `tests/real/runtime/*` | model folder |
| `NEXUS_REAL_REQUIRE=1` | `tests/real/runtime/*` | a missing binary or model fails instead of skipping |

## Dependencies

PowerShell 7, Node.js 22 or newer, Python 3.9 or newer (standard library only), Rust toolchain. No third-party
package is added. Installer builds use the repository's `claude-rust/scripts/package.mjs`
([claude-rust-package](claude-rust-package.md)).
