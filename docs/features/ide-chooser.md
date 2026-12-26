# Choose your IDE: which IDE NEXUS opens

Plan rows: `FQK-3` (this page), `FQK-4` and `FQK-43` (the optional second IDE), in
[FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](../roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md) sections 4.1 to 4.7. Added 2026-12-26.
Status: **Experimental** (badge in the sidebar).

## 1. Overview

The **IDE / ADE** tab of NEXUS Desktop has a page called **Choose your IDE**. It shows the IDE that NEXUS opens for you,
says whether its program is on this computer, and starts it. Your project data stays in NEXUS; the choice only decides
which program the Open button starts.

A public build knows one IDE: **NEXUS P2P IDE** (Apache-2.0, made by this project). Builds made for testing have a switch
**Show other IDEs (experimental)**, which adds a tile for **Kairos**, a separate program by haelyra under AGPL-3.0-only.
NEXUS cannot open Kairos yet, and it does not install, update or control it.

Below the tiles are **Share this project** ([hand-off folder](handoff-folder.md)) and the older panel that connects an IDE
to your workspaces and endpoints (`DEV-9`).

## 2. How it works

| Part | File | What it does |
|---|---|---|
| Page | `claude-ui/src/views/IdeChooser.tsx` | Tiles and buttons. It sends the id of a tile, one switch or one word. Never a path |
| Texts | `claude-ui/src/lib/ideChooser.ts`, `ideKairos.ts` | Fixed texts. Everything about Kairos is in the second file |
| Window calls | `claude-rust/core/src/ide_bridge.rs` | `ide.get`, `ide.select`, `ide.setShowOther`, `ide.pickPath`, `ide.open`: asks the person, saves, starts, writes the activity log |
| Choice | `claude-rust/core/src/ide_choice.rs` | The file [`ide-choice.json`](../configuration/ide-choice-json.md) and the state of each tile |
| Program checks | `claude-rust/core/src/ide_program.rs`, `winacl.rs` | Checks a program file and starts it |
| Contract | `claude-rust/core/src/external_ide.rs` | The parts of the [external IDE contract](../files/external-ide-contract.md) that do not depend on the system. No IDE is registered, so nothing is started through it |

```mermaid
flowchart LR
  page[Choose your IDE] -- "ide.open {id}" --> bridge[ide_bridge]
  bridge --> check{checks of the file}
  check -- refused --> reason[one fixed sentence]
  check -- "new file or new place" --> ask[system pop-up: path and SHA-256]
  check -- "allowed before" --> again
  ask -- yes --> again[checks again, file held open]
  again --> start[start: no shell, no arguments]
  start --> log[activity log]
```

**Where NEXUS looks.** One fixed place for each system, or the file that you picked. It never searches `PATH`.

| System | The usual place |
|---|---|
| Windows | `%USERPROFILE%\AppData\Local\NEXUS P2P IDE\p2p-ide.exe` |
| Linux | `/usr/bin/p2p-ide` |
| macOS | None. The IDE has no macOS installer that was tried. Choose the program file |

**What the tile says.** `Found`, `Not found`, or `Found, but not safe to open` with the reason. In a build for testing the
Kairos tile says `Unknown` on Linux and macOS, and `Command files found` or `Not found` on Windows. It looks only at the
default place there, so `Not found` does not prove that Kairos is not installed.

## 3. How it is secure

**What is protected:** your account on this computer. A program that NEXUS starts gets your rights.

**Who might attack:** a model or a tool that wants to start or swap a program, another account on the computer, a file that
somebody sent you, a page script in the app window.

| Threat | Control | References |
|---|---|---|
| A model, an agent or a tool changes the choice or opens an IDE | The five calls exist only for the window. The four that change or start something refuse every caller that says it is not the person; `ide.get` only reads. No board action, coordinator action or MCP tool reaches them. A test makes 40 such tries | NIST AC-3, AC-6; CWE-862 |
| A page script sends a path | The page can send an id from a list of two, a switch, or one of two words. A path comes only from the system file dialog | CWE-73, CWE-88; ASVS 4.0.3 V5.1 |
| A settings import, a share code or a hand-off folder changes the choice | The choice is in a file of its own, and nothing else reads or writes it | CWE-862 |
| A false program is started | One absolute local path; the exact file name; no link or junction anywhere in the path; the owner must be you, root, Administrators or SYSTEM, and no other account may change the file or a folder above it. On Windows also: a fixed drive, inside your profile, an `.exe` | CWE-426, CWE-427, CWE-59, CWE-732 |
| The program changes between the check and the start | The first start of each file asks you and shows its path and SHA-256. After your yes everything is checked again. The file stays open until the start call has returned; on Windows nobody can replace it in that time | CWE-367; NIST SI-7 |
| Text in a path hides or fakes something | Control characters, invisible characters and characters that turn the writing direction are refused | CWE-451 |
| Shell or argument tricks | No shell, no arguments, no project path. Batch files and scripts are refused on Windows | CWE-78, CWE-88 |
| Keys of NEXUS reach the IDE | A new environment. Linux: a fixed `PATH`, `HOME` and twelve names that a desktop program needs. Windows: your normal environment as the Start menu gives it, without names that begin with `NEXUS_`, `KAIROS_`, `LD_` or `DYLD_`, that end in `_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD` or `_PROXY`, and four names that load code (`NODE_OPTIONS`, `NODE_PATH`, `BASH_ENV`, `ENV`) | CWE-526, CWE-200 |
| The IDE runs with administrator rights | Open is off while NEXUS has them | CWE-250 |
| Pop-ups flood the person | One question at a time, three changes and three starts per minute | CWE-799 |
| Nobody can tell what happened | Every answer, start and failed start is in the activity log, in fixed words | NIST AU-2, AU-3 |

Following these references is not a certification; that needs an independent assessment.

## 4. How to use it

1. Open **IDE / ADE** in the sidebar.
2. The tile says **Found**: press **Open**. The first time a system pop-up shows the whole path and the SHA-256 of the
   program. Press **Open** there. NEXUS asks again only when the file or its place changes, for example after an update.
3. The tile says **Not found**: install NEXUS P2P IDE, or press **Choose the program file** and pick `p2p-ide.exe`
   (Windows) or `p2p-ide` (Linux). **Use the usual place** goes back.
4. **Check again** looks once more. It only looks at files and starts nothing.

Each answer and each start appears under **Activity**.

**Getting the IDE.** Its source and build steps are at <https://github.com/Shatoshinakamoto/nexus-p2p-ide>. Look at the
releases page there for installers. On 2026-12-26 it had no public release with an installer in it.

**For developers: the second tile.** Build the app with the Cargo feature `experimental-external-ide` of
`claude-rust-core`. The plan (4.2) names four conditions before a public release may have it, so CI and the release
workflow build without it, and `core/tests/fqk_external_ide.rs` fails if a normal build ever shows it.

## 5. Dependencies

No new package. The code uses `sha2`, `serde`, `serde_json`, `libc` and `windows-sys` at the versions that
`claude-rust/Cargo.lock` already had; two more feature flags of `windows-sys` are switched on. No Kairos file is used,
linked or shipped. The live check of the advisories is recorded in the [security log](../SECURITY-LOG.md).

## 6. Limitations and known risks

- A program that already runs as you can change `ide-choice.json` or a file in your profile. Nothing on a desktop stops
  that. The pop-up with the path and the SHA-256 is there so that you can notice it.
- NEXUS does not know who made a program. The installers of our own IDE are not signed by a certificate authority.
- Windows: a secret in a variable with another name, such as `GITHUB_PAT` or `DATABASE_URL`, reaches the IDE, as it does
  when you start the IDE from the Start menu.
- Windows: an IDE that is installed for all users (for example with an MSI file in `C:\Program Files`) is refused, because
  the program must lie inside your profile.
- Linux: a program in a folder that your group may change is refused, and an AppImage does not have the expected name.
- macOS has no usual place, and nobody has tried it there.
- NEXUS cannot say which version is installed or whether the IDE is running (`FQK-41`).
- NEXUS watches a started IDE for one and a half seconds. An end after that is not reported.
- Starting NEXUS from a program that ties its children together (some terminals and remote tools do that) can end the IDE
  when that program ends.

## 7. Troubleshooting

| Message | What to do |
|---|---|
| "The path goes through a link." | Choose the real place of the program, not a shortcut folder, junction or symbolic link |
| "The program is not inside your own user folder." | Install the IDE for your account only |
| "Other accounts can change the program or a folder above it." | Remove the write access of other accounts. Linux: `chmod go-w <folder>`. Windows: Properties, Security. Drives other than C: often give every account write access |
| "The program, or a folder above it, belongs to another account." | Reinstall the IDE with your own account |
| "The file does not have the name of this IDE's program." | Choose `p2p-ide.exe` (Windows) or `p2p-ide` |
| "NEXUS runs with administrator rights." | Close NEXUS and start it in the normal way |
| "The program changed while you were asked" | Press Open again and look at the new SHA-256 |
| "That was three times within a minute." | Wait a minute |
| "The IDE closed again right away" | Start the IDE by itself to see its own message |
| "The program ended by itself." | Normal when the IDE was open already |
| "The file with your choice could not be read" | NEXUS uses its own IDE. Your next choice writes a new file |

## 8. Test evidence

- `claude-rust`: `cargo test --locked -p claude-rust-core -- ide_program:: ide_choice:: ide_bridge:: external_ide::`,
  `--test fqk_external_ide` and `--test fqk_ide_start`. The last one starts a real stand-in program and compares its
  arguments, its environment and its folder with the rules, on Linux and on Windows.
- `claude-ui`: `tests/ide-chooser.test.ts`, `tests/share-project.test.ts`, and the page in `tests/ui-smoke.mjs` (a real
  browser with accessibility checks).
- Windows PC, 2026-12-26: [24 of 24 tests and the real start](../../HistoryTest/runs/2026-12-26_150133Z_claude-rust_2ccec09/RUN.md). Linux: [the whole core library](../../HistoryTest/runs/2026-12-26_152115Z_claude-rust_28b1a30/RUN.md).
