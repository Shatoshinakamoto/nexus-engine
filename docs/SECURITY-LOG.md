# Security Log (`docs/SECURITY-LOG.md`)

This log records every security control, hardening change, vulnerability check, and CWE mitigation applied across the **NEXUS Engine (`nexus-engine`)** monorepo per [`CLAUDE.md`](../CLAUDE.md) §5.

---

## 2026-11-24 — First-run setup, review before the push: whole program path in the confirmation, every folder above the engine state file, links on the way refused (`claude-ui/src/shared/setup.ts`, `claude-electron/src/main/{setup,describe}.ts`, `claude-rust/core/src/{setup,setup_host,describe}.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (found in a review of the first-run code of 2026-11-23 before it was pushed; never released). CWE-451 (user interface misrepresentation of critical information: a confirmation that shows only part of a path), CWE-367 (check-to-use race), CWE-59 (link following), CWE-732 (a folder others can change), CWE-73 (external control of a file path).
- **Severity:** low; not scored. (1) needs a window that asks for a program whose path is longer than 280 characters, in a folder the attacker can write to; the person still saw the first 279 characters and an ellipsis. (2) needs another account on the same computer with write access to a folder above the engine state file (not the file's own folder, which was checked), and it must win a race of a few hundred milliseconds at a proxy start. Nothing was released.
- **Affected:** the first-run code of plan PR 4b in both shells, at commit 7ceaacf (not pushed).
- **What changed:** (1) The shared rule `checkProgramPath` and its Rust port `check_program_path` refuse a program path longer than 200 characters (`MAX_PROGRAM_PATH_CHARS`, counted in UTF-16 units after trimming) with "Only paths of up to 200 characters can be checked here, so that the confirmation shows the whole path. Move … to a shorter path.". 200 is what both the dialog line ("Program: " plus the path, under the 300-character line limit) and the Activity log's target field hold without cutting. Before, paths of up to 1,024 characters passed and the dialog showed the first 279 characters and "…". The demo bridge uses the same rule. (2) `engineStateProblem` (Electron) and `engine_state_problem` (Rust) now, on Linux and macOS, require the path to be the file's real path (a symbolic link in any folder on the way gives "The path goes through a symbolic link. Use the file's real path, without links."; `//` and `/./` are not links), and check every folder from the file's own up to `/`: each must belong to the person or to root and must not be writable by group or others unless it is sticky. The first folder at fault is named ("Other users can change the folder … above the file. …"). Before, only the file's own folder was checked, and it could be reached through a link. A drive-letter path, which those systems read as relative, is refused as not absolute. (3) Code comments and docs said "network folders never"; they now say what is true: on Windows a network (UNC) path is refused, and a network folder behind a drive letter or a mount point cannot be told apart from a local one.
- **Why it is secure now:** (1) what the person allows is exactly what the dialog shows and what the Activity log records, for every path the check accepts (CWE-451; NIST SP 800-53 AC-3 access enforcement, AU-3 content of audit records). (2) No account other than the person and root can rename or replace anything on the way from `/` to the file, so the file the check opened is the file the proxy opens a moment later; the rule is the one OpenSSH's StrictModes applies to `authorized_keys` (AC-3, SI-7). Sticky folders are accepted because only an entry's owner can rename it there.
- **Not changed, written down:** the confirmation dialogs of both shells show at most 12 lines of at most 300 characters, and a settings save lists at most 8 sensitive changes, so a very long change is shown in part while its digest and Activity entry cover all of it (CWE-451). This is marked `TODO(security)` in `approvals.ts`, `describe.ts` and the Rust ports and planned with the approvals inbox (plan PR 4c). On Windows the engine state rule still resolves a junction on the way instead of refusing it and reads a path without a drive letter against the current drive; both are marked `TODO(security)` and wait for the Windows checks, where they can be tested. The engine state check reads owners and permission bits, not access control lists. All three are listed in [`features/claude-desktop.md`](./features/claude-desktop.md) section 6.
- **Verification:** unit tests `claude-ui/tests/setup-import.test.ts` (200 accepted and 201 refused on both path styles, the length counted after trimming), `claude-electron/test/setup.test.ts` and the Rust tests in `core/src/setup_host.rs` (a folder above the file with mode 777 and 770 refused and named, 1777 accepted, a link on the way refused, `//` and `/./` accepted, drive-letter paths refused on Linux), `claude-electron/test/bridge.test.ts` and `core/src/bridge.rs` (a 200-character-plus path never reaches a dialog), and parity fixtures for `checkProgramPath` on both sides of the limit, including characters outside the Basic Multilingual Plane. Run folders are listed with the test records for this change.

---

## 2026-11-23 — First-run setup: nothing starts unasked, confirmed version checks, checked engine state file, allow-listed import (`claude-ui/src/shared/`, `claude-electron/src/main/`, `claude-rust/core/src/`, `claude-rust/src-tauri/src/main.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new, unreleased code). Controls against CWE-427 (uncontrolled search path element), CWE-829 (inclusion of functionality from an untrusted control sphere), CWE-78 (OS command injection), CWE-200 and CWE-526 (the app's environment reaching an unknown program), CWE-400 (uncontrolled resource consumption), CWE-345 (a version answer that does not name the program), CWE-59 (link following), CWE-73 (external control of a file path), CWE-367 (check-to-use race), CWE-732 (files others can change), CWE-915 (mass assignment from an imported file), CWE-359 (search text sent to a third party without consent).
- **Severity:** not applicable (controls of new code; nothing was released). Not scored.
- **Affected:** `claude-ui/src/shared/{setup,studio-import,config,config-diff}.ts`, `claude-electron/src/main/{setup,spawn,supervisor,bridge,describe,limits}.ts`, `claude-rust/core/src/{setup,setup_host,studio_import,spawn,supervisor,bridge,describe,limits,config}.rs`, `claude-rust/src-tauri/src/main.rs` (plan PR 4b).
- **What changed:** (1) Both supervisors skip every auto-start while the saved `setupDone` is `false` and log "Not started automatically: the first-run setup is not finished yet."; a settings file without the key counts as not finished, so an update opens the wizard once instead of starting a program found on `PATH`. (2) `setup.find` reports only regular files named exactly like the program (executable on Linux and macOS) in the bundled `bin/` folder, a named checkout's `target/release` and the absolute, non-network `PATH` entries, and runs nothing. (3) `setup.checkProgram` runs `<path> --version` only after a native confirmation that names the exact path (a path of more than 200 characters is refused since 2026-11-24, so the dialog always shows all of it; see the entry above), bound to the request's digest and written to the activity log; only the copy bundled with a packaged Electron app or a release Tauri build (`cfg!(debug_assertions)` off, like Electron's `app.isPackaged`) is checked without asking. The program gets no shell, one argument and only `PATH` (plus `SystemRoot` on Windows), is killed with SIGKILL after 3 s, may print 4 KiB, and the path is kept only when the answer names the expected program; the Electron shell's own `--version` probe at service start now also ends with SIGKILL (the Rust one always did). (4) An engine state file (Studio's `dbPath`, or a path typed in Settings) is used only when it is a regular file, not a link, that starts with the SQLite header; on Linux and macOS it must belong to the person, not be writable by group or others, and lie in a folder of the person (or root) that others cannot change unless it is sticky; on Windows it must lie inside the person's user folder after junctions and links are resolved. It is opened without following links and must still be the checked file (device and inode). The checks run before the confirmation and again before every proxy start; a refusal keeps the proxy stopped and is audited. (5) `setup.importPreview` reads only two fixed paths the shell builds itself (never one from the page), once, without following a link, size-checked before and after opening (128 KiB for Studio, 64 KiB for the other variant), maps the content by allow-list and never writes the source; Studio's `allowWriteTools`, `fsRoot` and `mockTools` are never imported, and the result is saved only through `config.set` with its change list and confirmation. (6) `privacy.allowCatalogSearch` now defaults to `false`, so a new install makes no internet request until the person allows it.
- **Why it is secure now:** at the first start nothing runs that the person has not seen (NIST SP 800-53 CM-7 least functionality; CISA Secure by Design, secure by default); running an unknown program needs a decision bound to its exact path, and the program learns nothing from the app's environment (AC-3, AC-6 least privilege, SI-10); the engine state file cannot be one that another account can change or swap between the check and the proxy's own open, because no other account can write the file or its folder (AC-3, SI-7; the folders above it were added to the check on 2026-11-24, see the entry above); an import can only produce settings that the normal validator and confirmation accept (SI-10); the network stays quiet by default (CM-7; design goal 3 and the Welcome step's promise in plan sections 3 and 5.5).
- **Verification:** unit tests `claude-ui/tests/setup-import.test.ts` and `setup-wizard.test.ts` (search order, path and folder checks, the version answer, Studio and other-variant mapping with hostile files, the wizard's draft and what a save starts), `claude-electron/test/setup.test.ts` and `supervisor.test.ts` (engine state file checks with links, other owners, file modes and sticky folders; no auto-start before setup; refused engine state keeps the proxy stopped), the Rust ports' unit tests in `core/src/setup.rs`, `setup_host.rs`, `studio_import.rs` and `supervisor.rs`, and the parity tests against the TypeScript rules; both shell smoke tests start a fresh install and check that no service starts and no port opens before the setup is skipped. Run folders are listed with the test records for this change.

---

## 2026-11-23 — pids.json written one write at a time, and kept for a process whose exit never came (`claude-electron/src/main/supervisor.ts`, `claude-rust/core/src/supervisor.rs`)
- **Type:** patch
- **CVE / CWE / advisory:** none (found while adding the first-run checks; never released). CWE-362 (race between two writes of the same file), CWE-459 (incomplete cleanup: a temporary file left when the app exits during a write), CWE-283 (a process whose record was dropped would be called "external" at the next launch instead of being taken over).
- **Severity:** low; not scored. The file only helps the next launch's orphan check; a stale or missing record could make a service the app started look like someone else's, so the app would neither stop it nor use its settings.
- **Affected:** the supervisors of both shells, before PR 4b.
- **What changed:** in the Electron shell every pids.json write joins one queue and reads the records when its turn comes, a stop reports only after the write for its exit has finished, and `shutdown` waits for the queue to be empty; the Rust supervisor already wrote under one lock and now also lets a stop hear of an exit only after its write, waits for the last write at shutdown, and keeps the record of a process whose exit report never came, as the Electron shell did.
- **Why it is secure now:** the file always holds the newest records, completely written, when the app exits (NIST SP 800-53 SI-7 integrity, SI-17 fail-safe procedures), so the orphan check can tell this app's own processes from others' (CWE-283).
- **Verification:** `claude-electron/test/supervisor.test.ts` and the Rust supervisor tests (a stop or shutdown returns only after pids.json is up to date, with no temporary file left; a stop whose exit never comes keeps the record); both shell smoke tests check that pids.json is empty after quitting. Run folders are listed with the test records for this change.

---

## 2026-11-23 — Accepted differences between the two shells in the first-run checks (`claude-rust/core/src/spawn.rs`, `setup_host.rs`)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none. CWE-367 (Windows only, below).
- **Severity:** low; not scored.
- **Affected:** the Tauri shell's `version_output` and `engine_state_problem`.
- **What changed:** nothing; two differences from the Electron shell are accepted and documented. (1) The Rust version check discards the program's standard error, while Node.js also counts standard error toward the 4 KiB limit; a program that writes more than 4 KiB there is refused only by the Electron shell. Both keep a path only when standard output names the program, so a NEXUS program gives the same result in both. (2) On Windows the Rust check that the opened engine state file is the one that was checked compares its creation time and size, because stable Rust does not expose the file index that Node.js compares; a swap to another file with the same creation time and size between the two steps would not be noticed.
- **Why it is acceptable now:** (1) changes only which harmless programs are refused. (2) needs someone who can write inside the person's own user folder, where the file must lie, and who could then change the file anyway; the SQLite header is still read from the opened file, and the check runs again before every proxy start. Revisit (2) when `std::os::windows::fs::MetadataExt::file_index` is stable, or by asking `GetFileInformationByHandle` directly (NIST SSDF PW.1 risk-based design decisions).
- **Verification:** documented in `docs/features/claude-desktop.md` section 6; the Windows checks of the Tauri shell run on the owner's PC before the pull request.

---

## 2026-11-23 — MCP gateway bundle for the desktop apps: locked inputs, locked compiler, Node.js version gate, PID before the orphan record (`scripts/build-gateway-bundle.mjs`, `claude-electron/`, `claude-rust/core/src/supervisor.rs`)
- **Type:** hardening (and a dependency check of the bundled packages)
- **CVE / CWE / advisory:** none found. Controls against CWE-1357 (reliance on insufficiently trustworthy components), CWE-114 (process control: `ESBUILD_BINARY_PATH` would make esbuild's API run another program as its compiler), CWE-73 and CWE-59 (output folder), CWE-1104 and CWE-754 (a Node.js without `node:sqlite`), CWE-283 (a gateway process the orphan check could not see).
- **Severity:** not applicable (controls of new, unreleased code; no vulnerability was released). Two faults were found and fixed before any push: the gateway's utility process had no PID in the status and `pids.json` (so the orphan check could not cover it; smoke run [`2026-11-23_203100Z_claude-electron_a3e23c3`](../HistoryTest/runs/2026-11-23_203100Z_claude-electron_a3e23c3/RUN.md)), and the bundle script loaded esbuild by a plain path, which Node.js refuses on Windows. Not scored.
- **Affected:** the new `scripts/build-gateway-bundle.mjs`, `claude-electron/scripts/build.mjs`, `claude-electron/src/main/{supervisor,spawn,electron-adapters}.ts`, `claude-rust/core/src/supervisor.rs` (commits 1a29e77 and ec6d3e1).
- **What changed:** the bundle may hold only gateway source and packages that the root `package-lock.json` records, installed at the recorded version (checked file by file from esbuild's metafile; `npm ci` checked each package's integrity hash); only `node:` built-ins stay external, no source maps, licences kept; esbuild must report the locked version and `ESBUILD_BINARY_PATH` is refused (also by the Electron build); the output folder must be new or empty and outside the repository root, `packages/`, `node_modules/` and `.git/`, and `re2.wasm` is copied only as a regular file with mode 644. The Electron supervisor waits for the utility process's `spawn` event (at most 5 s) before it records the PID, and stops the start when the child ended during that wait. The Tauri supervisor starts the gateway only on Node.js 22.13+, 23.4+ or 24+, asked at every start, and an unreadable version counts as too old.
- **Why it is secure now:** what ships is exactly the reviewed gateway source plus the locked, integrity-checked packages, compiled by the locked compiler, and the same inputs give the same bytes (SLSA build integrity; NIST SP 800-53 SI-7, SA-12 and SP 800-161); a missing capability fails closed with a clear next step (SI-10); every process the app starts is covered by the orphan check (SI-17). Dependencies, checked live on 2026-11-23: osv-scanner 2.7.1 over the root lock file found no advisory for any of its 130 packages, the 18 bundled ones included; the npm registry marks none deprecated; the four direct dependencies are at their newest releases and eight transitive ones are held at the major version their parents require. Following these controls does not by itself make the build compliant with SLSA or any other standard; that needs an assessment.
- **Verification:** [`HistoryTest/runs/2026-11-23_204357Z_claude-rust_1a29e77`](../HistoryTest/runs/2026-11-23_204357Z_claude-rust_1a29e77/RUN.md) (bundle build), [`2026-11-23_204358Z_security-scan_1a29e77`](../HistoryTest/runs/2026-11-23_204358Z_security-scan_1a29e77/RUN.md) (osv-scanner), [`2026-11-23_205302Z_security-scan_1a29e77`](../HistoryTest/runs/2026-11-23_205302Z_security-scan_1a29e77/RUN.md) (npm registry), [`2026-11-23_204403Z_claude-rust_1a29e77`](../HistoryTest/runs/2026-11-23_204403Z_claude-rust_1a29e77/RUN.md) (Rust core tests with the Node.js gate, 101 of 101), [`2026-11-23_204738Z_claude-rust_1a29e77`](../HistoryTest/runs/2026-11-23_204738Z_claude-rust_1a29e77/RUN.md) (Tauri end-to-end, 27 of 27, gateway check 6), [`2026-11-23_204759Z_claude-electron_1a29e77`](../HistoryTest/runs/2026-11-23_204759Z_claude-electron_1a29e77/RUN.md) (Electron unit tests, 102 of 102), [`2026-11-23_204801Z_claude-electron_1a29e77-2`](../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77-2/RUN.md) (Electron smoke test, 20 of 20, gateway check 6 and owner-only gateway files). The refusals of the hardened scripts: bundle script tests and build script tests at the hardening commit ec6d3e1: [`2026-11-23_205847Z_gateway-bundle_ec6d3e1`](../HistoryTest/runs/2026-11-23_205847Z_gateway-bundle_ec6d3e1/RUN.md) (9 of 9, including the bundle run alone with the echo MCP server) and [`2026-11-23_205900Z_claude-electron_ec6d3e1`](../HistoryTest/runs/2026-11-23_205900Z_claude-electron_ec6d3e1/RUN.md) (104 of 104 Electron unit tests with the two build script tests); development runs before it: [`2026-11-23_205120Z_gateway-bundle_1a29e77`](../HistoryTest/runs/2026-11-23_205120Z_gateway-bundle_1a29e77/RUN.md), [`2026-11-23_205138Z_claude-electron_1a29e77`](../HistoryTest/runs/2026-11-23_205138Z_claude-electron_1a29e77/RUN.md). Scans before the push at ec6d3e1: gitleaks over the branch's 24 commits, no leaks ([`2026-11-23_205903Z_security-scan_ec6d3e1-2`](../HistoryTest/runs/2026-11-23_205903Z_security-scan_ec6d3e1-2/RUN.md)); the ignore list hides only the reviewed finding ([`2026-11-23_205908Z_security-scan_ec6d3e1`](../HistoryTest/runs/2026-11-23_205908Z_security-scan_ec6d3e1/RUN.md)); no hidden characters ([`2026-11-23_205903Z_security-scan_ec6d3e1`](../HistoryTest/runs/2026-11-23_205903Z_security-scan_ec6d3e1/RUN.md)); test archive intact ([`2026-11-23_205920Z_history-test_ec6d3e1`](../HistoryTest/runs/2026-11-23_205920Z_history-test_ec6d3e1/RUN.md)).

---

## 2026-11-23 — Tauri shell: Windows rules for service environments, as in the Electron shell (`claude-rust/core/src/netenv.rs`, `spawn.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (found when the parity check failed on Windows; never released). CWE-178 (improper handling of case sensitivity), leading to CWE-15 and CWE-454 (external control of a service's settings).
- **Severity:** low for Windows builds; not scored with CVSS; no EPSS or KEV entry applies. The process path (`scrub_env`) already dropped `NODE_OPTIONS`, `ELECTRON_*` and `NEXUS_*` in any ASCII spelling and kept one `NO_PROXY` spelling. The gaps were names that differ only in a non-ASCII letter, such as a dotless i (U+0131) in place of the I of `NODE_OPTIONS` (JavaScript's `toUpperCase` turns it into `I`, so the Electron shell drops it), and an inherited spelling of a launch-plan variable next to the plan's own (there Rust's standard library on Windows already keeps the later value, the plan's). Whether Windows itself treats the dotless-i spelling as `NODE_OPTIONS` was not checked. Linux and macOS are not affected.
- **Affected:** `child_env` in `claude-rust/core/src/netenv.rs` and its caller `scrub_env` in `claude-rust/core/src/spawn.rs` at 4eeb097 (development code only).
- **What changed:** `child_env(base, plan, windows)` ports the TypeScript `childEnv(base, plan, windows)`: on Windows, names are compared in the full Unicode upper case, an inherited spelling of a plan variable is removed before the plan's value is set, and every `NO_PROXY` spelling becomes one list with the loopback names; `scrub_env` passes `cfg!(windows)`. The parity fixtures now hold every child-environment case under both rule sets, plus three Windows cases (lower-case and dotless-i spellings, an inherited spelling of a plan variable, one `NO_PROXY` spelling), so the fixtures are the same whatever platform generates them (commit 6845144).
- **Why it is secure now:** on each platform a service gets exactly the environment the Electron shell would give it, checked by the parity tests, so a local variable cannot reach a service under another spelling (CWE-178; NIST SP 800-53 SI-10, CM-7).
- **Verification:** `netenv::tests::windows_rules_compare_names_without_case` and the parity test `service_environment` pass on Linux ([`HistoryTest/runs/2026-11-23_192909Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192909Z_claude-rust_6845144/RUN.md), [`2026-11-23_192910Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192910Z_claude-rust_6845144/RUN.md)) and on Windows on the owner's PC ([`2026-11-23_193003Z_claude-rust_6845144-2`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md), 112 of 112); the fixtures are byte-identical to the generator's output on a Windows checkout ([`2026-11-23_193003Z_claude-rust_6845144-5`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md)). The Windows run before the fix: [`2026-11-23_190617Z_claude-rust_4eeb097-6`](../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md).

---

## 2026-11-23 — Dependency and secret scans for the Tauri shell; glib advisory and five unmaintained crates accepted (`claude-rust/Cargo.lock`)
- **Type:** accepted risk (dependency check)
- **CVE / CWE / advisory:** RUSTSEC-2024-0429 / GHSA-wrw7-89jp-8q8g (glib 0.18.5: unsoundness in the `Iterator` and `DoubleEndedIterator` impls of `glib::VariantStrIter`; no CVE id). Unmaintained notices: RUSTSEC-2026-0543 (chrono 0.4.45), RUSTSEC-2024-0370 (proc-macro-error 1.0.4), RUSTSEC-2026-0370 (zvariant 5.15.1), RUSTSEC-2026-0371 (zbus_names 4.3.5), RUSTSEC-2026-0372 (zvariant_derive 5.15.1). CWE-1104 (unmaintained third-party components); CWE-798 checked.
- **Severity:** glib: CVSS 4.0 base score 6.9, moderate (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N`, from the GitHub advisory); no EPSS score and no KEV entry, as the advisory has no CVE id. The unmaintained notices carry no score.
- **Affected:** `claude-rust/Cargo.lock` at 4eeb097, 6845144 and 0a5d877 (unchanged between them; 566 packages, with Tauri 2.12.7 and the exactly pinned direct dependencies listed on the [feature page](features/claude-desktop.md#5-dependencies)).
- **What changed:** checked live on 2026-11-23 with osv-scanner 2.7.1 against OSV.dev (the six advisories above, nothing else), gitleaks 8.30.1 over the branch's commits (no leaks; one reviewed false positive in the generated parity fixtures, see [`files/gitleaks-ignore.md`](files/gitleaks-ignore.md)) and a scan for hidden and bidirectional characters (53 files in five folders, none; that scanner skipped the six files it was given one by one, which the final scan below covers; a `js.rs` test and the fixtures now write such characters as `\u` escapes). Nothing could be upgraded: glib 0.18 comes with gtk 0.18, which Tauri 2.12.7 (the newest stable release) and webkit2gtk 2.0 require, and the fix is in glib 0.20. The three zbus crates come with zbus 5.19.0, used for the Secret Service (keyring 4.2.0, zbus-secret-service-keyring-store 1.0.1, secret-service 5.2.0) and by the single-instance plugin on Linux; proc-macro-error is a build-time macro of glib-macros; chrono is in the lock file but not built with the app's features (`cargo tree -i chrono --target all` prints nothing).
- **Why it is acceptable now:** a search of every dependency's source found no caller of `VariantStrIter` or `Variant::array_iter_str` outside glib's own tests (2026-11-23), so the unsound code is not reached; the unmaintained crates have no known vulnerability. Re-check with every dependency update, and move to glib 0.20 or later as soon as Tauri does (NIST SSDF PW.4, RV.1; NIST SP 800-161).
- **Verification:** [`HistoryTest/runs/2026-11-23_192234Z_security-scan_4eeb097`](../HistoryTest/runs/2026-11-23_192234Z_security-scan_4eeb097/RUN.md) (osv-scanner, verdict partial: the six advisories), [`2026-11-23_192235Z_security-scan_4eeb097`](../HistoryTest/runs/2026-11-23_192235Z_security-scan_4eeb097/RUN.md) (gitleaks over 18 commits), [`2026-11-23_192239Z_security-scan_4eeb097`](../HistoryTest/runs/2026-11-23_192239Z_security-scan_4eeb097/RUN.md) (hidden characters; it skipped the six files named one by one, see its note). Final scans at 0a5d877 before the push: osv-scanner over the three desktop lock files, only these six advisories ([`2026-11-23_200013Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200013Z_security-scan_0a5d877/RUN.md)); gitleaks over the branch's 20 commits, no leaks ([`2026-11-23_200014Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200014Z_security-scan_0a5d877/RUN.md)); the ignore list hides only the reviewed finding, in the commits ([`2026-11-23_201231Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_201231Z_security-scan_0a5d877/RUN.md): none with it, 4 without, all line 10 of the fixtures, in ddec7f5 and 4eeb097) and in the parity folder ([`2026-11-23_200151Z_security-scan_0a5d877-2`](../HistoryTest/runs/2026-11-23_200151Z_security-scan_0a5d877-2/RUN.md), [`2026-11-23_200152Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200152Z_security-scan_0a5d877/RUN.md)); no hidden characters in 826 text files apart from four archived copies of the scanner, whose own pattern holds them ([`2026-11-23_200818Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200818Z_security-scan_0a5d877/RUN.md), with controls that show the scanner finds such characters); test archive intact ([`2026-11-23_200023Z_history-test_0a5d877`](../HistoryTest/runs/2026-11-23_200023Z_history-test_0a5d877/RUN.md)). Three checks failed through faults of their own and are kept with notes: [`2026-11-23_200018Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200018Z_security-scan_0a5d877/RUN.md) (the ignore list was not turned off), [`2026-11-23_200022Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200022Z_security-scan_0a5d877/RUN.md) and [`2026-11-23_200151Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200151Z_security-scan_0a5d877/RUN.md) (scanner copies holding the characters).

---

## 2026-11-23 — Accepted risks of the Tauri shell until packaging and wider testing (`claude-rust/`)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none. CWE-653 (insufficient compartmentalization), CWE-15, CWE-1188, CWE-200.
- **Severity:** low to medium, not scored; development builds only, nothing is released.
- **Affected:** `claude-rust/` at 6845144.
- **What changed:** nothing; these are the known gaps, each with its mitigation:
  - Page sandbox on Linux depends on bubblewrap: where `/usr/bin/bwrap` is missing or user namespaces are turned off, the page runs without WebKit's sandbox, like every Tauri 2 app on Linux, and the log and the version list say so. Refusing to start there would leave the person without the app.
  - No isolation pattern: the page talks to Tauri's IPC directly. Every script comes from claude-ui's reviewed bundle, the CSP allows no other script, and `bridge_call` refuses unknown methods and checks every payload in Rust.
  - `TAURI_CONFIG` at build time can replace any configuration key, including the CSP and the capability list. Build releases with it unset. `TODO(security):` the packaging step (plan PR 5) refuses to build when it is set.
  - macOS and Windows dialogs (rfd) cannot be closed by the app: an expired question may stay on screen; its later answer is ignored, and the next question waits until it is closed.
  - macOS web storage stays in WebKit's own store in the account's Library folder, because WKWebView cannot be given the data folder; the page keeps only the sidebar state there.
  - No end-to-end test on Windows or macOS yet; on Windows the unit, parity and lint checks and the release build pass.
  - An `XDG_DATA_DIRS` entry the account cannot read makes WebKit's sandbox refuse to start, and the app closes (fail closed); the troubleshooting tables say how to fix it.
- **Why it is acceptable now:** no installer or signed build exists yet; each gap is either logged at run time or documented, and the dialog gap fails closed (a late answer never counts).
- **Verification:** the sandbox check (end-to-end check 4) and the policy and header checks run in every Linux end-to-end run ([`HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md)); to be extended with the packaging change.

---

## 2026-11-23 — Tauri shell for the redesigned desktop app: one command, strict CSP, window guards, page sandbox, safe confirmations (`claude-rust/`)
- **Type:** hardening
- **CVE / CWE / advisory:** none in NEXUS (controls of a new component, added before release). CWE-346, CWE-749, CWE-20, CWE-79, CWE-918, CWE-1321, CWE-601, CWE-22, CWE-73, CWE-250, CWE-653, CWE-1188, CWE-451, CWE-134, CWE-276, CWE-312, CWE-321, CWE-345, CWE-400.
- **Severity:** not applicable (no released vulnerability). The end-to-end test found three issues that were fixed before the code was committed: Return allowed a sensitive action on Linux (CWE-1188), the page renderer ran without WebKit's sandbox (CWE-653), and the Linux and macOS policy let the page send requests to a web server on port 80 of the computer through `http://ipc.localhost` (CWE-918). Not scored.
- **Affected:** `claude-rust/` (core crate ddec7f5, Tauri app 4eeb097).
- **What changed:**
  - IPC: one app command, `bridge_call`, that needs the `allow-bridge-call` permission (declared in `build.rs`, so no other app command is callable); one capability for the `main` window and the app's own pages that adds only event listen and unlisten ([`files/claude-rust-capabilities.md`](files/claude-rust-capabilities.md)); inside the command a second check that the caller is the `main` window on the app's origin, then the bridge's method allow-list, payload caps and confirmations, ported from the Electron shell and parity-tested.
  - Page: the strict CSP as a header with Tauri's script hashes and `connect-src 'self' ipc:`; only the Windows build adds `http://ipc.localhost`, which WebView2 needs (GLib resolves every `*.localhost` name to loopback); frozen `Object.prototype`, no global Tauri object, no asset protocol, COOP and CORP same-origin, `nosniff`, and a Permissions-Policy that turns device features off ([`configuration/claude-rust-tauri-conf.md`](configuration/claude-rust-tauri-conf.md)).
  - Window: the app's own pages only; no new windows (allow-listed links open in the browser through the bridge); downloads only for the settings export, saved in Downloads under a cleaned name that never replaces a file; every web permission denied; file drops never reach the page; web storage inside the owner-only data folder on Linux and Windows; the inspector only in development builds.
  - WebKitGTK page sandbox: the 4.1 API starts web content processes without bubblewrap and seccomp unless the app opts in, and Tauri does not; the app sets `WEBKIT_FORCE_SANDBOX=1` at start-up when bubblewrap works and logs the state.
  - Confirmations: Cancel is the keyboard default everywhere; Return, Enter and Space decline unless the person moved to the allow button first. On Linux the dialog is built with GTK directly, because rfd's GTK dialog has no default button and GTK focused the allow button. Texts are plain (never a printf format or markup), the dialog is modal over the window, and on GTK it closes itself when the question expires.
  - Process: one running copy per user (a second launch's arguments are ignored), `umask 077`, and one quit sequence for the menu, window close, SIGTERM and SIGINT that stops every service the app started.
  - Keys: both data keys come from the OS CSPRNG and are kept only in the OS key store, with no file fallback; secrets and vault slots are sealed with AES-256-GCM with their names as additional data.
- **Why it is secure now:** the page can call only the bridge, and the bridge only what it allows (deny by default; NIST SP 800-53 AC-3, AC-6, CM-7); the page cannot run other script or reach the network, other loopback services or files (OWASP ASVS V14.4, NIST SC-7); a compromised renderer on Linux is confined by WebKit's sandbox (SC-39); consent needs a deliberate choice (AC-3). Following these controls does not by itself make the app compliant with any standard; that needs a formal assessment.
- **Verification:** the end-to-end test of the real window, 26 of 26 for the debug and the release build ([`HistoryTest/runs/2026-11-23_192923Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192923Z_claude-rust_6845144/RUN.md), [`2026-11-23_193243Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md)), including checks 4 (page sandbox), 10 and 11 (Return and Escape decline; allow only after moving to the button), 15 (commands outside the capability refused), 17 (eval and inline script blocked), 18 (no internet, local services, `http://ipc.localhost` or files), 20 (web permissions denied), 22 (owner-only data) and 24 (own network namespace); the app unit tests that pin the capability, the CSP and the dialog rules, 11 of 11 on Linux ([`2026-11-23_192911Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192911Z_claude-rust_6845144/RUN.md)) and 8 of 8 on Windows ([`2026-11-23_193003Z_claude-rust_6845144-2`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md); the 3 sandbox tests are Linux-only).

---

## 2026-11-23 — Windows environment names compared without case for service processes (`claude-electron/src/main/spawn.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none (found in review while porting to Rust; never released). CWE-178 (improper handling of case sensitivity), leading to CWE-15 and CWE-454 (external control of a service's settings).
- **Severity:** medium for Windows builds (a local variable such as `node_options=--require <file>` set in the person's environment would have been passed to a Node.js-based service, which reads environment names without case on Windows); not scored with CVSS; no EPSS or KEV entry applies. Linux and macOS were not affected.
- **Affected:** `childEnv` in `claude-electron/src/main/spawn.ts` before commit 3e7f10c (development code only).
- **What changed:** on Windows the drop list (`NODE_OPTIONS`, `ELECTRON_*`, `NEXUS_*`) is checked on the upper-cased name; every spelling of `NO_PROXY` is merged into one list with the loopback names; an inherited spelling of a launch-plan variable is removed, because Node.js passes only the first of several spellings (in sort order) to a child. POSIX keeps exact names, as POSIX systems do.
- **Why it is secure now:** the drop list applies to the variable Windows will actually resolve, so settings outside the app cannot preload code into, or reconfigure, a service (NIST SP 800-53 CM-7, SI-10; same rule as `scrub_env` in `claude-rust/core/src/spawn.rs`).
- **Verification:** unit test "on Windows names are compared without case, so other spellings of dropped variables are dropped too" in `claude-electron/test/supervisor.test.ts` (fails on the old code); 100 of 100 pass: [`HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c`](../HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md).

---

## 2026-11-23 — Supervisor: no hidden crash, no start after quit, adoption record kept (`claude-electron/src/main/supervisor.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none (found in review while porting to Rust; never released). CWE-367 (a state checked before an `await` and used after it), CWE-404 (a process started after shutdown began would outlive the app).
- **Severity:** low (reliability with a security edge: the window could show a crashed service as Running, and a service could keep running unmanaged after quit). Not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** `Supervisor.launch` and `Supervisor.init` before commit 3e7f10c (development code only).
- **What changed:** after reading the program's version (up to 3 s), a service becomes Running only if it is still Starting with the same child; a start that reaches the spawn step after `shutdown()` began starts nothing; a process adopted at start-up keeps its record in `pids.json`, so a later launch can still prove it is the app's own child.
- **Why it is secure now:** every step re-checks the state after waiting, as the Rust supervisor does, so a late answer never brings back a service that ended and no child outlives the app's shutdown (NIST SP 800-53 SI-17 fail-safe procedures, AU-2 for the adoption record).
- **Verification:** unit tests "a child that ends while its version is read is shown as crashed, never as Running", "a start still looking up keys when the app quits starts nothing" and the extended adoption test in `claude-electron/test/supervisor.test.ts` (all three fail on the old code); 100 of 100 pass: [`HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c`](../HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md).

---

## 2026-11-23 — Electron shell for the redesigned desktop app: sandbox, deny-by-default and confirmed actions (`claude-electron/`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new code). Weaknesses addressed: CWE-94 (code injection into a privileged renderer), CWE-346 (origin validation of IPC calls), CWE-749 (exposed dangerous method), CWE-862 (missing authorization), CWE-918 (SSRF), CWE-601 (open redirect), CWE-1021 (framing), CWE-250 (unneeded permissions), CWE-22 and CWE-59 (path traversal and links in the `app://` handler), CWE-78 and CWE-427 (command injection, search path), CWE-15 and CWE-454 (external control of settings through inherited environment variables), CWE-283 (stopping a process the app does not own), CWE-312 and CWE-522 (weakly stored keys), CWE-400 (unbounded input), CWE-532 and CWE-117 (secrets and injection in logs).
- **Severity:** not scored (new code, hardened before release; no CVSS, EPSS or KEV entry applies).
- **Affected:** `claude-electron/src/main/*.ts`, `claude-electron/src/preload.ts`, `claude-electron/scripts/build.mjs`. New code only; `desktop/electron`, `desktop/rust` and `packages/nexus-desktop` are unchanged.
- **What changed:**
  1. Renderer: `app.enableSandbox()`, `contextIsolation`, no Node.js in any frame or worker, no `<webview>`, no navigation on drag and drop, DevTools only for an unpackaged build with `NEXUS_DESKTOP_DEV=1`; the page is served from a privileged `app://nexus/` scheme (no `file://`) whose handler serves only regular files inside `ui/` (real path checked), `GET`/`HEAD` only, with the strict CSP plus `frame-ancestors 'none'`, `nosniff`, `no-referrer`, same-origin isolation and `no-store` headers.
  2. Deny by default: every permission is refused except clipboard writes from the app page; navigation, redirects, new windows, frames and `<webview>` are refused for every web contents; the window session cancels every request that is not an `app://nexus/`, `blob:app://nexus/` or `data:image/` URL, and the shell's own session allows only https to the catalog hosts. Lists and reasons: [`docs/files/claude-desktop-allowlists.md`](files/claude-desktop-allowlists.md).
  3. IPC: one channel; the sender must be the main frame of the app window on `app://nexus/`; the method must be one of the 27 in `BRIDGE_METHODS`; each payload is size-capped per method and re-encoded as plain JSON before handlers see it; at most 64 calls in flight.
  4. Sensitive actions (`SENSITIVE_PROXY_ACTIONS`, `SENSITIVE_RUNTIME_ACTIONS`, model pulls, settings changes that alter what runs or weaken a guard, reset, import, key removal) run only after a native dialog whose default and timeout answer is Cancel; the decision is bound to the SHA-256 of the exact request and written to the hash-chained activity log, declines and failures included.
  5. Services: started without a shell from absolute paths (bare names only through absolute `PATH` entries), bound to 127.0.0.1 with flags the settings cannot override, without inherited `NODE_OPTIONS`, `ELECTRON_*` or `NEXUS_*`, in their own process group; stopped with SIGTERM then SIGKILL; a leftover process is adopted only when its program and start time match the app's own record.
  6. Keys and data: keys are encrypted with Electron `safeStorage` and refused when the Linux backend is `basic_text` or `unknown`; no bridge method returns a key; the vault uses AES-256-GCM with a fresh IV per write and the slot name as additional authenticated data; every store writes atomically (`O_EXCL` temporary file, fsync, rename) with mode `0600` inside a `0700` folder.
  7. Limits and logs: request and reply sizes, depth, stream sizes, idle timeouts, counts and rates are fixed in `limits.ts`; service output is cleaned of control characters and redacted before it is shown, stored or put in a diagnostics bundle.
- **Why it is secure now:** a compromised page or a hostile model reply has no Node.js, no network, no file access and no way to act without the person's recorded consent; only the 27 checked bridge methods reach privileged code (NIST SP 800-53 AC-3, AC-6, AU-2, AU-3, AU-9, SC-7, SC-28, SI-10; OWASP ASVS 4.0.3 V1.14, V5.1, V12, V14.4; plan section 9.3).
- **Verification:** `cd claude-electron && npm test` (96 of 96 pass) and `npm run build`; the headless smoke test of the built app under Xvfb as a normal user (19 of 19 checks: sandbox with seccomp and no-new-privileges on the renderer, no Node.js, CSP and `eval` blocked, no network or file access from the page, navigation, windows, frames and permissions refused, method allow-list and payload caps, approvals with the audit chain verified, owner-only files, clean quit). Evidence: [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md) (unit), [`HistoryTest/runs/2026-11-23_151345Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151345Z_claude-electron_e5cadeb/RUN.md) (build), [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) (smoke). Formal STIG or ASVS conformance needs an assessment; these checks cover the controls listed above only.

---

## 2026-11-23 — No spell-check dictionary download at start-up (`claude-electron/src/main/main.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none (Chromium behaviour, not a vulnerability in Chromium). CWE-359 (exposure of private information: the app contacted an outside server without being asked).
- **Severity:** low (privacy; the request carried no user data, but it showed that the app runs and from which address). Not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** the Electron shell before commit 7071daf (uncommitted development code only; never released).
- **What changed:** Chromium's spell checker downloads a Hunspell dictionary (`https://redirector.gvt1.com/edgedl/chrome/dict/en-us-10-2.bdic`) as soon as a session starts. The request does not pass through `webRequest` filters, and turning the spell checker off does not stop it. `quietSpellChecker` now points the dictionary download at `file:///nonexistent-nexus-dictionaries/`, which the browser-process loader refuses, right after each session is created, and turns spell checking off. The app's text fields do not use spell checking.
- **Why it is secure now:** an idle app makes no connection to any host; the only internet request left is catalog search when the person searches (NIST SC-7 boundary protection; plan section 4.6).
- **Verification:** Chromium network logs of three manual launches (before the fix: the dictionary request in both; after: only the refused `file:` URL) in [`HistoryTest/runs/2026-11-23_144000Z_claude-electron_f244495`](../HistoryTest/runs/2026-11-23_144000Z_claude-electron_f244495/RUN.md), kept but marked **invalid** because it ran on uncommitted code. The committed fix is verified by the smoke test's network check (only loopback and the refused `file:` URL in the net log; a canary HTTP proxy set in every proxy variable received 0 requests): [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md).

---

## 2026-11-23 — Owner-only files for the services and Chromium: `umask 077` (`claude-electron/src/main/main.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-276 (incorrect default permissions), CWE-732.
- **Severity:** medium for a shared computer (other local accounts could read the proxy's database: memories, failure records and state); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** the Electron shell at 7071daf (unreleased): `services/nexus_state.db` was created by `nexus-proxy` with mode `0644` because the process umask was the system default `022`. The app's own files were already `0600` in a `0700` folder, so the folder mode limited access on Linux and macOS, but any copy, backup or file created outside the folder would have kept the wide mode.
- **What changed:** the main process sets `umask 077` on Linux and macOS before anything else starts; services and Chromium inherit it.
- **Why it is secure now:** every file the app, Chromium or a service creates is owner-only by default, in addition to the owner-only folder (NIST SP 800-53 AC-3, AC-6).
- **Verification:** found by the smoke test's owner-only files check while the test was being written; that attempt ran on uncommitted code and is recorded as a reported, invalid run: [`HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md). After the fix, the check passes with `services/nexus_state.db` at `600` and every folder at `700`: [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md).

---

## 2026-11-23 — Loopback traffic kept away from HTTP proxies in the environment (`claude-electron/src/main/spawn.ts`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-668 (exposure of a resource to the wrong sphere), CWE-200.
- **Severity:** medium when an HTTP proxy is configured in the environment (prompts and tool results between the services could pass through it); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** services started by the Electron shell. Node.js 24 (inside Electron 45) sends requests made with the default HTTP agent through `HTTP_PROXY` when `NODE_USE_ENV_PROXY=1` is set, including requests to 127.0.0.1 (checked with a probe on 2026-11-23, recorded as a reported, invalid run without logs: [`HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md)); many Rust HTTP clients read the proxy variables by default. The shell's own HTTP client uses `agent: false` and stays direct.
- **What changed:** `childEnv` always appends `127.0.0.1`, `localhost` and `::1` to both `NO_PROXY` and `no_proxy` (keeping existing entries, without duplicates), so a proxy still applies to internet hosts but never to traffic between the services.
- **Why it is secure now:** local traffic stays on the loopback interface (NIST SC-7).
- **Verification:** unit test in `claude-electron/test/supervisor.test.ts` (merging, case-insensitive duplicates); the smoke test sets a canary proxy in every proxy variable with `NODE_USE_ENV_PROXY=1` and an empty `NO_PROXY` and counts 0 requests to it: [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md) (unit), [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) (smoke). Limit: the smoke test runs the proxy with a mock upstream, so the proxy-to-Ollama path is covered by the environment rule, not by a live request.

---

## 2026-11-23 — Vault key created once when two slots are written at the same time (`claude-electron/src/main/vault.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-362 (race condition).
- **Severity:** medium for data integrity (a slot sealed with the key that lost the race could never be opened again); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** the vault during development, before commit 7071daf (never released).
- **What changed:** loading or creating the vault key is serialised through one promise chain, so the first writes to two different slots share one key.
- **Why it is secure now:** every slot is sealed with the one key stored wrapped by the operating system's key store (NIST SP 800-57 key management).
- **Verification:** unit test of concurrent first writes in `claude-electron/test/approvals-audit-stores.test.ts`: [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md).

---

## 2026-11-23 — Approval dialog text cannot add lines or reorder itself (`claude-electron/src/main/approvals.ts`)
- **Type:** hardening
- **CVE / CWE / advisory:** none in NEXUS. CWE-451 (user interface misrepresentation of critical information), CWE-117. The characters involved are the ones used by the "Trojan Source" research (CVE-2021-42574, which concerns source code, not this app).
- **Severity:** medium (a crafted tool, memory or session name could make a confirmation dialog show something other than what will run); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** `quote()` in `claude-electron/src/main/approvals.ts`, used for every value from the page that a confirmation dialog shows.
- **What changed:** control characters, the line and paragraph separators U+2028 and U+2029, and the bidirectional overrides and isolates U+202A to U+202E and U+2066 to U+2069 are replaced by a space, and values are cut to a fixed length. On the same day the unit test was changed to write those characters as `\u` escapes: it had held them raw, which hid part of the test line in editors and review tools. A scan of `claude-ui/`, `claude-electron/`, `docs/`, `scripts/` and `HistoryTest/` found no other such characters.
- **Why it is secure now:** a dialog shows the request on fixed lines in reading order, so the person approves what will actually run (NIST SP 800-53 SI-10; OWASP ASVS 4.0.3 V5.3).
- **Verification:** unit test "quoted values cannot add lines or reverse text" (`claude-electron/test/approvals-audit-stores.test.ts`), in [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md); the escaped version passes in the full suite at d0a5f67 (96 of 96): [`HistoryTest/runs/2026-11-23_153450Z_claude-electron_d0a5f67`](../HistoryTest/runs/2026-11-23_153450Z_claude-electron_d0a5f67/RUN.md); the scan for hidden characters: [`HistoryTest/runs/2026-11-23_153520Z_security-scan_d0a5f67`](../HistoryTest/runs/2026-11-23_153520Z_security-scan_d0a5f67/RUN.md) (342 text files, none found).

---

## 2026-11-23 — Dependency and secret scans for the Electron shell (`claude-electron/`)
- **Type:** hardening (dependency check)
- **CVE / CWE / advisory:** none found. CWE-1104 and CWE-798 checked.
- **Severity:** informational (no findings).
- **Affected:** `claude-electron/package.json`, `claude-electron/package-lock.json` (63 packages, exact versions with integrity hashes): Electron 45.4.1, esbuild 0.28.2, TypeScript 7.0.2, tsx 4.23.15, `@types/node` 24.19.2.
- **What changed:** checked live on 2026-11-23 with `npm audit` (0 vulnerabilities) and `osv-scanner` 2.7.1 against OSV.dev (no issues); `gitleaks` 8.30.1 over the branch commits and over `HistoryTest/` (no leaks). The Electron binary could not be downloaded from GitHub in the build environment, so it came from the npmmirror mirror; its SHA-256 (`e1d077c7a087d7e344350ea0c5cd2b7dc5af3d9bf7979474f38e0fc1a560b875` for `electron-v45.4.1-linux-x64.zip`) matches `checksums.json` inside the `electron` package from registry.npmjs.org, which the lock file pins by integrity hash. Release builds must download from the official source and verify the same way.
- **Why it is secure now:** no known vulnerabilities in the locked packages, no secrets in the branch, and the binary is the one the official package lists (NIST SSDF PW.4, RV.1; NIST SP 800-161; SLSA source and build integrity).
- **Verification:** [`HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb`](../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb/RUN.md) (npm audit), [`HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb-2`](../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb-2/RUN.md) (osv-scanner), [`HistoryTest/runs/2026-11-23_151516Z_security-scan_e5cadeb`](../HistoryTest/runs/2026-11-23_151516Z_security-scan_e5cadeb/RUN.md) (gitleaks, branch), [`HistoryTest/runs/2026-11-23_151517Z_security-scan_e5cadeb`](../HistoryTest/runs/2026-11-23_151517Z_security-scan_e5cadeb/RUN.md) (gitleaks, HistoryTest); after the docs commit d0a5f67, gitleaks over all 11 branch commits again (no leaks): [`HistoryTest/runs/2026-11-23_153529Z_security-scan_d0a5f67`](../HistoryTest/runs/2026-11-23_153529Z_security-scan_d0a5f67/RUN.md).

---

## 2026-11-23 — Accepted risk until packaging: Electron fuses not set in development builds (`claude-electron/`)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none. CWE-489 (active debug code), CWE-15.
- **Severity:** low for development (an unpackaged build is started by the developer); must not ship.
- **Affected:** unpackaged builds started with `npm start` or `electron .`. Without fuses, Electron honours `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS` and the `--inspect` flags, and does not check an asar archive's integrity. The smoke test relies on this: Playwright adds `--remote-debugging-port` and `--inspect` to drive the app (with a throw-away data folder).
- **What changed:** nothing yet. The packaging step will set the fuses with `@electron/fuses` (`RunAsNode` off, `EnableNodeOptionsEnvironmentVariable` off, `EnableNodeCliInspectArguments` off, `EnableEmbeddedAsarIntegrityValidation` and `OnlyLoadAppFromAsar` on, `EnableCookieEncryption` on, `GrantFileProtocolExtraPrivileges` off) and a test will check them in the packaged app (plan section 9.3).
- **Why it is acceptable now:** no installer or packaged build exists yet; services started by the app never inherit `NODE_OPTIONS` or `ELECTRON_*`, and DevTools stay off unless `NEXUS_DESKTOP_DEV=1` is set on an unpackaged build. Do not start a development build with debugging flags on a real data folder ([`docs/commands/claude-electron.md`](commands/claude-electron.md)).
- **Verification:** to be added with the packaging change.

---

## 2026-11-23 — Shared desktop interface: confirmations for weakening changes, governor allow-list, linear-time Markdown, strict CSP (`claude-ui/`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new code). Weaknesses addressed: CWE-862 (Missing Authorization), CWE-915 (mass assignment), CWE-1333 (ReDoS), CWE-79 (XSS), CWE-601 (open redirect / unsafe external links), CWE-532 (sensitive data in exported logs), CWE-1321 (prototype pollution), CWE-918 (SSRF in peer URLs).
- **Severity:** not scored (found and fixed before release; no CVSS, EPSS or KEV entry applies).
- **Affected:** `claude-ui/src/shared/{config-diff,endpoints,csp,links,redact,audit,canonical}.ts`, `claude-ui/src/bridge/types.ts`, `claude-ui/src/lib/{markdown.tsx,doclinks.ts}`, `claude-ui/src/views/{Settings,Tools,Runtime}.tsx`. New code only; the current desktop apps are unchanged.
- **What changed:**
  1. The interface treats itself as less trusted than the shell. Every action that changes or deletes state is listed in `SENSITIVE_*` in `bridge/types.ts`; the shell asks the user in a native dialog and writes the decision to a SHA-256 hash-chained audit log. Applying tuning to the running proxy (`configSet`) was added to that list.
  2. The settings change summary (`config-diff.ts`) marks as needing confirmation: a newly allowed tool (with its risk level), a lowered tool risk level, new system-instruction text, and switching off `failure_loop_guard`, `strict_schema_validation` or `require_fact_provenance`, besides service binaries and arguments and MCP server changes.
  3. The governor "what if" call forwards only the load-sample fields. The runtime's evaluate route also accepts `config`, `model_growth_delta_b` and `active_context_tokens`, which change stored settings, so without the allow-list a call that needs no confirmation could change them.
  4. The Markdown renderer for model output builds React elements (no HTML strings) and its table and code-fence checks run on trimmed lines with per-cell checks, so parsing is linear time; a regression test feeds it a large crafted input.
  5. Strict Content-Security-Policy (`csp.ts`: only the app's own scripts, styles, images and fonts; no inline script or style, no eval, no remote origins; `object-src`, `base-uri`, `form-action`, `frame-src` and `worker-src` set to `'none'`; `connect-src` limited to the Tauri IPC origins) is written into `index.html` at build time, and a test checks the built page carries it. The Electron shell will also send it as a header with `frame-ancestors 'none'`. External links open only for https on github.com, ollama.com, huggingface.co and nodejs.org; catalog links are rebuilt from validated ids.
  6. Diagnostics and exported logs pass through `redact.ts` (tokens, keys, passwords, emails, home folder names, private addresses). Declined confirmations are shown as "Not saved" instead of as errors.
- **Why it is secure now:** a script running in the renderer cannot weaken guards, widen tool access, or change stored runtime settings without a native confirmation that is recorded (NIST SP 800-53 AC-3, CM-5, AU-2, AU-9; OWASP ASVS 4.0.3 V5.1.2 for the allow-list, V14.4.3 for CSP). Model output cannot inject markup or stall the interface.
- **Verification:** `cd claude-ui && npm test` (86 of 86 pass), `npm run build`, `npm run contrast`, `node tests/ui-smoke.mjs` (57 of 57, no axe-core serious or critical findings, no console, page or CSP errors). Evidence: [`HistoryTest/runs/2026-11-23_135407Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135407Z_claude-ui_5900045/RUN.md) (unit), [`HistoryTest/runs/2026-11-23_135408Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135408Z_claude-ui_5900045/RUN.md) (build), [`HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045/RUN.md) (contrast), [`HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2`](../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2/RUN.md) (browser).

---

## 2026-11-23 — Dependency and secret scans for the shared interface (`claude-ui/`)
- **Type:** hardening (dependency check)
- **CVE / CWE / advisory:** none found. CWE-1104 and CWE-798 checked.
- **Severity:** informational (no findings).
- **Affected:** `claude-ui/package.json`, `claude-ui/package-lock.json` (105 packages, exact versions with integrity hashes), and every commit on `claude/project-thread-4nhwej` since `main`.
- **What changed:** pinned exact versions: React 19.3.1, TypeScript 7.0.2, Vite 8.3.8, `@vitejs/plugin-react` 6.3.0, tsx 4.23.15, axe-core 4.14.1. Checked live on 2026-11-23 with `npm audit` (npm advisory service) and `osv-scanner` 2.7.1 (OSV.dev, which includes the GitHub Advisory Database); scanned the branch with `gitleaks` 8.30.1. Both scanners were built from the Go module proxy with checksum database verification because direct GitHub downloads are blocked in the build environment. `cargo audit` was not used: its advisory database is fetched from GitHub; `osv-scanner` will cover `Cargo.lock` when `claude-rust/` lands.
- **Why it is secure now:** no known vulnerabilities in the locked packages and no secrets in the branch (NIST SSDF PW.4, RV.1; NIST SP 800-161). Test fixtures build fake credentials at run time so scanners stay quiet without allow-list exceptions in product code.
- **Verification:** `npm audit`, `osv-scanner scan source --lockfile claude-ui/package-lock.json`, `gitleaks git --log-opts=origin/main..HEAD`, `gitleaks dir HistoryTest`. Evidence: [`HistoryTest/runs/2026-11-23_135801Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135801Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135802Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135802Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045-2`](../HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045-2/RUN.md).

---

## 2026-11-23 — Tamper-evident test history archive (`HistoryTest/`, `scripts/history_test.py`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. Weaknesses addressed: CWE-532 (secrets or personal data in stored logs), CWE-22 and CWE-59 (file names leaving the run folder, followed symlinks), CWE-312 (secret-looking files copied as evidence), CWE-400 (oversized evidence).
- **Severity:** not scored.
- **Affected:** `scripts/history_test.py`, `scripts/test_history_test.py`, `HistoryTest/`, `.gitignore`, `.dockerignore`.
- **What changed:** ported the recorder from `P2P-AI` (standard library only). It copies regular files only (no symlinks), checks every copied name against an allow-list, skips secret-looking files and model weights, caps file and run sizes, and redacts tokens, keys, cookies, passwords in URLs, emails, private addresses and personal home folder names before storing logs; stores the SHA-256 of every file in `manifest.json` and links each manifest to the run before it; never deletes past runs (corrections are dated notes or an `INVALID.md`). `HistoryTest/` is kept out of the container image through `.dockerignore`, and `.log` files inside run folders are no longer ignored by git so the evidence is committed.
- **Why it is secure now:** test evidence cannot be changed without `verify` noticing (NIST SP 800-53 AU-9, AU-10) and does not leak credentials or personal data (AU-9, CWE-532).
- **Verification:** `python3 -I scripts/test_history_test.py` (19 of 19 pass), `python3 scripts/history_test.py verify` (9 runs, 0 problems, gitleaks clean). Evidence: [`HistoryTest/runs/2026-11-23_135407Z_history-test_5900045`](../HistoryTest/runs/2026-11-23_135407Z_history-test_5900045/RUN.md).

---

## 2026-11-21 — Recursive Schema Verification, Bounded Math AST, Atomic `.nexus` Publication & Tensor Overlap Hardening
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (Improper Input Validation), CWE-125 (Out-of-bounds Read), CWE-362 (Concurrent Execution using Shared Resource / TOCTOU), CWE-400 (Uncontrolled Resource Consumption), CWE-674 (Uncontrolled Recursion), CWE-682 (Incorrect Calculation).
- **Severity:** Medium/High-Risk Prevention
- **Affected:** `crates/nexus-proxy/src/{executor.rs,verifier.rs,lib.rs}`, `crates/nexus-store/src/lib.rs`, `crates/nexus-airlock/src/lib.rs`, `crates/nexus-runtime/src/sampler.rs`, `crates/nexus-ollama/src/{nexus_format.rs,safetensors.rs,compiler.rs}`.
- **What changed:**
  1. Replaced the flat top-level schema check in `Verifier::validate_args_against_schema` with a depth-bounded (`MAX_SCHEMA_VALIDATION_DEPTH = 16`) recursive validator enforcing root object type, nested objects, arrays (`items`, `minItems`, `maxItems`), `additionalProperties`, `enum`/`const`, string length bounds, numeric bounds, and fail-closed `$ref` rejection.
  2. Replaced `eval_simple_math` with a depth-bounded (`MAX_MATH_AST_DEPTH = 32`, `MAX_MATH_EXPR_LEN = 1024`) recursive-descent arithmetic evaluator (`eval_math_expression`) that enforces operator precedence, parentheses, finite-number checks, and division-by-zero rejection.
  3. Added `NexusStore::artifact_exists` so provenance and readonly cache checks validate artifact presence and TTL without allocating multi-megabyte `raw_payload` BLOBs.
  4. Hardened `.nexus` and `.safetensors` compilers/loaders with input-output path alias checks (`reject_input_output_alias`), exclusive PID+counter temporary staging (`create_new(true)`), atomic sibling temp file + `sync_all()` + `fs::rename` finalization, sorted tensor interval overlap detection, `MAX_TOKENIZER_VOCAB_ID` (`1_048_576`) allocation cap, and finite/shifted-logit sampler validation.
- **Why it is secure now:** Prevents nested schema bypasses, silent miscalculations, BLOB memory amplification during verification, concurrent staging collisions, partial output corruption on crash, crafted overlapping tensor spans, and unbounded vocabulary vector allocations.
- **Verification:** `cargo test --workspace` and `python3 scripts/coverage-audit.py --check`.

---

## 2026-11-19 — JavaScript Dependency Audit Remediation (MCP Gateway)
- **Type:** dependency hardening
- **CVE / CWE / advisory:** GHSA-mrhx-c7xc-m3w5 (Zod unbounded issue accumulation / resource exhaustion); vulnerable, unused Vitest development dependency tree (including `tinypool` RCE advisories).
- **Severity:** High (Zod advisory CVSS 8.2); moderate/critical findings in unused development-only tooling.
- **Affected:** `packages/mcp-gateway/package.json`, `packages/mcp-gateway/src/compiler/tool-card-compiler.ts`, root `package.json`, `package-lock.json`.
- **What changed:** Updated the MCP Gateway's Zod dependency from 3.x to patched 4.6.7 and adapted the record schema to Zod 4's explicit key/value API. Removed Vitest, which is unused by this repository's Node test scripts and introduced vulnerable `@vitest/mocker`, `vite`, and `tinypool` dependency trees.
- **Why it is secure now:** The installed Zod release is beyond advisory cutoff 4.6.6, and removing unused test tooling eliminates unnecessary transitive attack surface instead of accepting a breaking test-runner upgrade.
- **Verification:** `npm ci --no-audit --no-fund`; `npm run build`; `npm test` (45 tests pass); `npm audit` and `npm audit --omit=dev` (both report 0 vulnerabilities).

---

## 2026-11-18 — Milestone 1 Dependency Vulnerability & Supply-Chain Audit
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1104 (Use of Unmaintained Third Party Components) — none known in pinned versions
- **Severity:** Informational / Hardening (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `Cargo.toml`, `Cargo.lock`, `crates/nexus-store`, `crates/nexus-airlock`, `crates/nexus-packer`
- **What changed:** Pinned workspace dependencies to vetted, actively maintained releases (`rusqlite 0.32.1` with bundled SQLite 3.46+, `serde 1.0`, `serde_json 1.0`, `sha2 0.10`, `hex 0.4`, `regex 1.10`, `thiserror 1.0`, `memmap2 0.9`, `bytemuck 1.18`) and generated `Cargo.lock` with cryptographic SHA-256 checksums for every resolved crate.
- **Why it is secure now:** Satisfies **NIST SP 800-218 (SSDF) PW.4**, **NIST SP 800-161** supply-chain pinning, and **OWASP ASVS L2 V14.2** by locking transitive dependencies and eliminating unverified third-party native C dependencies outside the audited SQLite amalgamation.
- **Verification:** `cargo build --workspace && cargo test --workspace` (all workspace crates compile cleanly with 0 warnings/errors).

---

## 2026-11-18 — Parameterized SQLite Queries, Allow-List Validation & FTS5 Sanitization (`nexus-store`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-89 (SQL Injection), CWE-20 (Improper Input Validation)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-store/src/lib.rs`
- **What changed:**
  1. Implemented all CRUD, graph traversal, and vector search queries using strictly parameterized `rusqlite::params!` bindings (`?1, ?2, ...`) with zero string interpolation.
  2. Implemented `sanitize_fts5_query` to strip all SQL/FTS5 operator characters (`"`, `'`, `;`, `--`, `*`, `:`, `(`, `)`, `^`) and boolean keywords (`AND`, `OR`, `NOT`, `NEAR`), quoting alphanumeric tokens before binding via `MATCH ?1`.
  3. Enforced allow-list validation in both Rust (`ALLOWED_ENTRY_TYPES`, `ALLOWED_NODE_TYPES`, `ALLOWED_TASK_STATUSES`, `ALLOWED_EDGE_RELATIONS`, `ALLOWED_SIDE_EFFECT_LEVELS`) and SQLite `CHECK` constraints, plus `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.
- **Why it is secure now:** Satisfies **OWASP ASVS L2 V5.3.4**, **DISA Application Security & Development STIG APSC-DV-002510 / APSC-DV-002540**, **NIST SP 800-53 SI-10** & **SC-28**, and neutralizes **CWE-89** and **CWE-20**.
- **Verification:** `cargo test -p nexus-store` — including `test_sql_injection_and_malicious_fts5_inputs` and `test_allowlist_constraint_validation` (8/8 tests pass).

---

## 2026-11-18 — SHA-256 Artifact Hashing, ReDoS-Safe Regex Slicing & Bounds Checking (`nexus-airlock`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1333 (Inefficient Regular Expression Complexity / ReDoS), CWE-125 (Out-of-bounds Read), CWE-400 (Uncontrolled Resource Consumption)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-airlock/src/lib.rs`
- **What changed:**
  1. Implemented domain-separated SHA-256 (`sha2::Sha256`) hashing for `args_hash` and `artifact_id` (`compute_args_hash`, `compute_artifact_id`).
  2. Implemented `execute_regex_query` using Rust's linear-time finite automaton `RegexBuilder` with strict `MAX_REGEX_PATTERN_LEN` (`1024` bytes), `size_limit(256 * 1024)`, `dfa_size_limit(256 * 1024)`, `nest_limit(32)`, and a `200`-line match ceiling.
  3. Enforced 1-indexed inclusive bounds checking on `lines:<start>-<end>` queries and lossless binary payload detection (`std::str::from_utf8` + null-byte check).
- **Why it is secure now:** Satisfies **FIPS 140-3**, **NIST SP 800-53 SC-13**, **OWASP ASVS L2 V5.1**, and mitigates **CWE-1333**, **CWE-125**, and **CWE-400**.
- **Verification:** `cargo test -p nexus-airlock` — including `test_regex_query_and_redos_protection`, `test_ec06_not_found_expired_and_non_json_handling`, and `test_binary_payload_lossless_interception` (10/10 tests pass).

---

## 2026-11-18 — Provenance Verification (`EC-05`) & SHA-256 KV-Prefix Invariance (`EC-08`) (`nexus-packer`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345 (Insufficient Verification of Data Authenticity), CWE-400 (Uncontrolled Resource Consumption)
- **Severity:** Medium/High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-packer/src/lib.rs`
- **What changed:**
  1. Enforced mandatory non-empty `provenance_id` in `ContextPacker::scrub_subgoal` and `task.update(status = "completed")`, rejecting unverified hallucinated facts with `PackerError::MissingProvenance` (`EC-05`).
  2. Implemented deterministic 6-section prompt assembly with SHA-256 `prefix_hash` over Sections 1–3 (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`, `EC-08`).
  3. Enforced the ~500-word / ~650-token active Working Memory budget while preserving high-signal tokens in `[PRESERVED_SIGNALS]`.
- **Why it is secure now:** Satisfies **NIST SP 800-53 AU-10 (Non-repudiation / Provenance)**, **FIPS 140-3 / NIST SC-13**, and mitigates **CWE-345** and **CWE-400**.
- **Verification:** `cargo test -p nexus-packer` — including `test_scrub_subgoal_enforces_provenance_ec05` and `test_kv_prefix_stability_across_working_memory_changes_ec08` (6/6 tests pass).

---

## 2026-11-18 — Milestone 4 Secret Redaction, Allow-Lists, Rate Limiting & Schema Validation (`mcp-gateway`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-532 (Information Exposure Through Log Files), CWE-284 (Improper Access Control), CWE-400 (Uncontrolled Resource Consumption), CWE-20 (Improper Input Validation)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `packages/mcp-gateway/src/security/*`, `packages/mcp-gateway/src/compiler/*`, `packages/mcp-gateway/src/store/*`
- **What changed:**
  1. Implemented `SecretRedactor` with regex patterns scrubbing Bearer tokens, OpenAI/Anthropic API keys (`sk-...`), AWS credentials (`AKIA...`), passwords, and private keys.
  2. Implemented `AllowListEnforcer` for server and tool names with default-deny semantics.
  3. Implemented `RateLimiter` sliding-window counter protecting downstream tool executions from call flooding.
  4. Implemented `McpToolSchema` using `zod` validating all incoming MCP tool schemas at the trust boundary.
  5. Implemented 100% parameterized SQLite statements via `node:sqlite` in `SqliteStore`.
- **Why it is secure now:** Satisfies **OWASP ASVS L2 V8.3** (credential sanitization), **NIST SP 800-53 IA-9** & **AC-3** (least privilege / authorization), **NIST SP 800-53 SC-5** (rate limiting), and **CWE-532 / CWE-89 / CWE-20 / CWE-284**.
- **Verification:** `npm test --workspace @nexus-engine/mcp-gateway` (9/9 unit and security tests pass).

---

## 2026-11-18 — Milestone 4 CLI Path Safety, Regex Bounds & Loopback Health Checks (`nexus-cli`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22 (Path Traversal), CWE-1333 (ReDoS), CWE-918 (SSRF)
- **Severity:** Medium-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `packages/nexus-cli/src/commands/*`
- **What changed:**
  1. Sanitized all user filesystem paths using `path.resolve`.
  2. Enforced maximum regex pattern length of 256 characters with match ceilings in `airlock query`.
  3. Bound proxy health check requests strictly to loopback (`127.0.0.1`) with a 2-second timeout abort signal.
- **Why it is secure now:** Prevents SSRF attacks (`CWE-918`), catastrophic regex backtracking (`CWE-1333`), and arbitrary path disclosure (`CWE-22`).
- **Verification:** `npm test --workspace @nexus-engine/nexus-cli` (6/6 tests pass).
