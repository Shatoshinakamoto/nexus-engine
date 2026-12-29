# External IDE contract (`nexus-external-ide`, version 1)

How NEXUS Desktop will find an IDE that is a separate program on Windows, ask for its version and state, and open it.
The IDE brings one small command-line program, the **control program**, and NEXUS calls it. The first IDE planned for
this is a Windows build of the project owner's fork of Kairos-IDE
([plan, sections 4.3, 4.6 and 4.7](../roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md), row FQK-43). The fork is
unofficial and not affiliated with haelyra, the author of Kairos-IDE. Any other IDE may implement this page too. Our
own IDE, NEXUS P2P IDE, does not use it and has its own plan row (FQK-41).

**Status:** draft, 2026-12-27, status updated 2026-12-27. NEXUS has the parts that do not depend on Windows, with tests
that compare them with this page (`claude-rust/core/src/external_ide.rs`): the command lines and times, the exit codes
and their texts, reading the text line, the rules for the Open button, and the limit of three presses. The registry
value is read and the tile is wired to it (`claude-rust/core/src/ide_registry.rs`, read in `ide_choice.rs`), with a
test that writes and removes a value of this page and gets one of the three fixed words back; but the names of the
table in section 2 are still empty, so no public build reads anything and nothing has been tried with an IDE on a
Windows PC. The consent and the start of a control program are not built. MUST and MUST NOT mark fixed rules. NEXUS
tests its own rules. The team that builds the IDE tests the rules for the IDE.

**Licence and origin.** This page is part of nexus-engine (MIT OR Apache-2.0). A program under any licence may
implement it. It has two sources:

- NEXUS's own launch rules (plan 4.2 and 4.3). Rules 2, 6 and 9 in 4.3 hold some facts that our planning agents
  learned from Kairos source files (plan, section 1).
- Messages from the AI agent that works on the fork. It proposed three commands, a time option, a one-line JSON answer
  and an exit code for each result, and later some points that the IDE side needs. That agent reads Kairos source. It
  says that its messages are in its own words and hold no Kairos source.

That agent also says that the option name and the exit code numbers in its first message came from the public command
guide of Kairos. This page does not take them over. The option names, the reason words and the numbers from 10 upwards
are our own. The numbers 0 (done) and 1 (failed) are the usual ones for command-line programs, and ordinary words such
as `version`, `open`, `command` and `commit` appear on both sides.

On 2026-12-26 the thread that works on the fork compared this page with Kairos at commit `70c2dd9b` and found nothing in
common. The project thread that wrote it also made the plan, and its planning
agents read parts of the Kairos source on 2026-12-22, before the owner's decision that day. Since then the agents that
work on NEXUS may not open Kairos. This is not a clean-room page. From now on every change starts on this page, and the
fork follows it.

## 1. What it is for, and what it is not

| It does | It does not |
|---|---|
| Say which product and version is installed | Prove who made the program. Every answer is the program's own claim |
| Say whether the IDE can be opened, by exit code | Share memory, tokens, databases, settings or a network connection |
| Show the IDE's window | Send a task, a prompt, a folder or a project's content |

The interface is plain arguments, an exit code and one short line of text. This is meant to keep the two programs
separate. A lawyer still has to confirm the legal side (plan 9.4, point e).

## 2. Finding the control program

The IDE's installer writes one value for the signed-in person:

| Item | Value |
|---|---|
| Key | `HKEY_CURRENT_USER\Software\NexusExternalIde\<ide-id>` |
| Value name and type | `ControlPath`, type `REG_SZ` (text that Windows does not expand) |
| Content | The full path of the control program |

An id has 1 to 32 characters from `[a-z0-9-]`. NEXUS reads only the ids in the table below and never lists the key.
The IDE team proposes the values, the owner approves them, and they are written here before the first build. The file
name is compared without regard to upper and lower case. `product` and `licence` must match exactly.

| Id | Program file name | `product` | `licence` | Why it is here |
|---|---|---|---|---|
| not decided yet | not decided yet | not decided yet | `AGPL-3.0-only` | The owner's fork of Kairos-IDE (row FQK-43, 2026-12-22). The fork uses a neutral working name for now. The final names wait until the author has been asked about them |

**Checks.** The registry value is a hint and not proof, because every program that runs as the person can write it.
It is the only place where NEXUS looks for this program. NEXUS MUST refuse the path unless all of these hold:

1. The value has the type `REG_SZ`. It is an absolute path on a local fixed drive, at most 200 characters long. Every
   network, device or relative path is refused (CWE-73, CWE-426).
2. The file name is the one in the table. NEXUS never searches `PATH` (CWE-427).
3. The file lies inside the person's own profile folder. Neither the file nor any folder in the path is a junction or
   a symbolic link. The path is the same as the final path that Windows reports for the open file (CWE-22, CWE-59).
   So an installer must not use a folder link that moves from one version to the next. It replaces the file or writes
   the new path instead.
4. The file, and each folder from the profile folder down to the file, belongs to the person, Administrators or
   SYSTEM. No other account may write, add files, delete, change the permissions or take ownership there. A missing
   access list is refused (CWE-732). Folders above the profile folder belong to Windows and are not checked.
5. It is a regular `.exe` file. Batch files and scripts are refused, because a shell would run them (CWE-78).

| What NEXUS finds | The tile says |
|---|---|
| No value | Not installed |
| A path to a file that does not exist | Not found at the recorded place |
| A path or file that fails a check | Found, but not safe to start (with the reason) |
| A file that passes, before the first check | Installed, not checked yet |

There is one value for each id. If two copies are installed, the last installer that ran wins. An uninstaller MUST
remove the key only if `ControlPath` still names its own program.

**Consent.** Reading the registry and looking at the file starts nothing. Before the first start NEXUS asks the person
in a system pop-up. The pop-up shows the full path and says: "NEXUS checks this file. It does not check the IDE that
the file starts, and it cannot tell who made them." The approval covers this one file: its path and its SHA-256. Only
the button Check again shows the pop-up. If an update changes the control program, NEXUS asks again. If an update
changes only the IDE, NEXUS does not notice it.

**Check, then use** (CWE-367). Every start runs the checks above again. NEXUS opens the file so that others may read
it but not write, rename or delete it (`FILE_SHARE_READ` only). It computes the SHA-256 from this open file, starts
the program, and closes the file only after the start call has returned. The usual open call of Rust also lets others
write and delete, so it is not enough. If Open, or the `health` after it, finds that the path or the file has changed,
NEXUS starts nothing and shows no pop-up. The tile says "The program has changed. Press Check again", and Open is off.

**One single file** (CWE-427). Windows looks for DLLs in the program's own folder first, and the SHA-256 does not cover
other files there. So the control program MUST NOT bring a DLL of its own, and it MUST load DLLs only from the Windows
system folder. A normal build does not do this by itself: the DLLs that it names are loaded before its first line
runs. It needs a linker setting for them (with Microsoft's linker
[`/DEPENDENTLOADFLAG:0x800`](https://learn.microsoft.com/en-us/cpp/build/reference/dependentloadflag)), a C runtime
that is built in, and a call of `SetDefaultDllDirectories` at the start for everything that is loaded later.

## 3. How NEXUS starts it

- Directly, as a list of arguments, without a shell and without a console window (CWE-78, CWE-88).
- **Almost no environment.** The program receives only `SystemRoot` and a `PATH` that holds the Windows system
  folder. This keeps keys and settings of NEXUS away from the other program (CWE-526). The control program MUST work
  with that. It asks Windows for the person's normal environment (section 7) and reads folders such as `LOCALAPPDATA`
  from that answer. `TEMP` is missing too, so it must not unpack itself or write temporary files when it starts.
- Standard input is empty, and the program MUST NOT read it. Standard output is read by NEXUS, and standard error is
  thrown away. The program inherits only these three handles. NEXUS calls `CreateProcessW` with a list of handles
  (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), as `crates/nexus-runtime/src/sandbox_windows.rs` already does. The usual start
  call of Rust passes on every handle that can be inherited, so it is not enough (CWE-403).
- The exit code MUST stay the same when nobody reads the output, or when the output channel is already closed.
- The working folder is the Windows system folder, so nothing is loaded from a project folder.
- **Never with administrator rights.** A started program gets the same rights as NEXUS, and any program of the person
  can replace a file in the profile (CWE-250). If NEXUS itself runs with administrator rights, it starts nothing from
  this page. Check again and Open are off, and the tile says "Start NEXUS without administrator rights to use this
  IDE". Both sides look at the Windows value `TokenIsElevated` of their own process and not at the group of the
  account. For an administrator account on a PC with User Account Control switched off, this value is normally always
  true. The tile cannot be used there, and it adds: "If you did not choose administrator rights, Windows gives them to
  every program of this account."

## 4. Commands

| Command | Meaning | MUST NOT |
|---|---|---|
| `version --contract <c>` | Says whether the program speaks version `<c>` of this page, and what is installed. It reports values that are built into the control program, and it ends with 0 even when other parts of the IDE are missing or damaged | Start a program, use the network, or need a running IDE |
| `health --wait-ms <n>` | Says how the IDE is doing, by exit code | Start, repair or stop anything |
| `open --wait-ms <n>` | Starts the IDE if needed and shows its window. If the IDE already runs, it restores that window | Open a second window, create a project, start new agent work, or change a setting |

- `<c>` is a whole number from 1 to 99. NEXUS sends 1. A program that does not speak that version ends with code 11.
- `<n>` is a whole number, from 100 to 60000 for `health` and from 10000 to 60000 for `open`. NEXUS uses 3000 for
  `health` and 30000 for `open`. The number for `open` is checked again with the first real build, because the first
  start of an IDE can take longer and nobody has measured it yet.
- `version` has no time option. The program should end within one second, and NEXUS waits five (section 7).
- A missing option, an unknown command or option, an extra argument, or a number outside its range gives code 10 and
  changes nothing.
- With administrator rights, `open` starts nothing and ends with code 12.
- **Interrupted agents.** After a crash or a restart of the PC, an IDE may continue agents that were interrupted, but
  only if the person has switched that on in the IDE itself. The setting MUST be off when the IDE is installed, and
  `open` never changes it. The warning box on the tile says: "If you switched this on in the IDE, agents that were
  interrupted can go on working as soon as it opens."

**Planned for version 2, do not build it yet:** `open` with one project folder. The path tells the other program where
the project is, so the owner decides first (plan 8.2, item 14). A version 1 program answers code 10 to it.

## 5. Exit codes and what the person sees

The exit code says how a call ended, and each state has a code of its own. For `health` and `open` the code alone
decides, and the text line is only for display. For `version` three fields of the line count too (section 6). A dash
means that the command must not use this code.

| Code | Meaning | After `health` the tile says | Open after this `health` | After `open` the tile says |
|---|---|---|---|---|
| 0 | Done. For `health`: the background parts of the IDE answer, and the window may be closed. For `open`: the window exists, is visible and is not minimised | Running | On | (nothing more) |
| 1 | Failed | Unknown: the check failed | Off | Could not be opened |
| 10 | Wrong arguments | Unknown: the check failed | Off | Could not be opened |
| 11 | Does not speak this version of the page (only `version`) | - | - | - |
| 12 | Started with administrator rights | - | - | Start NEXUS without administrator rights to use this IDE |
| 20 | Not running | Not running | On | Could not be opened |
| 21 | Still starting, or an update is running | Starting | On | Still starting. The window may still appear |
| 22 | Waiting for the person | Waiting for you in its window | On | Waiting for you in the IDE's own window |
| 23 | Running with a problem that opening may repair, for example parts with different versions | Needs attention | On | Opened, but it needs attention |
| 30 | No answer in time | Unknown: it did not answer | On | Still starting. The window may still appear |
| 40 | The background parts refuse this program, or they belong to another Windows account | Cannot be opened. Repair or reinstall it | Off | Cannot be opened. Repair or reinstall it |
| 41 | The IDE is not running, and a job object does not let it start on its own (section 7) | - | - | Cannot be opened from here. Start the IDE from the Start menu |

- Any other code, a code with a dash for that command, and a crash count as 1. The control program catches its own
  errors and ends with 1, so that a crash never looks like another code.
- A call that NEXUS ends because the time is over counts as 30. The audit entry says "ended by NEXUS".
- **If Windows refuses the start**, there is no exit code. The tile says "Windows did not start this program" with the
  error number of Windows, Open is off, no other command runs, and the audit entry says "not started". This can happen
  with a program that is not signed, for example through Smart App Control on Windows 11, and our own builds are not
  signed at the moment. If Windows refuses the start of the IDE itself, the control program ends with 1.

**Check again** runs in this order: the file checks, the approval if it is needed, `version`, then `health`. If
`version` does not end with 0, or its line is missing or does not match, the tile says "Unknown version" (after code
11: "This IDE needs another version of NEXUS"), Open is off, and NEXUS does not call `health`. Before the first check,
after a restart of NEXUS and after a change of the file, Open is off.

**Open** runs `open` and then `health`. The tile shows the state from this `health`. If `open` ended with another code
than 0, its text from the last column stays next to the state until the person presses a button again. After `open`
ended with 1, 10 or 12, the button stays off until Check again succeeds. After every other code it follows this
`health`.

## 6. The text line

One JSON object on one line on standard output. The line ends with LF or CR LF and has at most 4,096 bytes with this
line break, ASCII only (other characters as `\uXXXX`), no nested objects or lists. Every value is a string, a whole
number or true/false. Output that ends without a line break is not valid.

| Field | Commands | Required | Type and rule |
|---|---|---|---|
| `contract` | all | yes | Whole number, `1`: the version of this page that the answer follows |
| `command` | all | yes, except after an unknown command | `version`, `health` or `open` |
| `product` | `version` | yes | Text, at most 64 characters |
| `version` | `version` | yes | `[0-9A-Za-z.+-]`, at most 64 characters |
| `licence` | `version` | yes | SPDX expression, at most 64 characters |
| `official` | `version` | no | `true` only in a build made by the original author. A fork writes `false` |
| `commit` | `version` | no | 40 lower-case hexadecimal digits of the source the build was made from |
| `source_url` | `version` | no | `https` address of the matching source, at most 200 characters. For people to read |
| `reason` | `health` and `open`, only with codes 1, 21, 23 and 40 | no | One word from the list below |

| Code | `reason` is one of |
|---|---|
| 1 | `damaged`, `internal_error` |
| 21 | `updating` |
| 23 | `version_mismatch`, `part_failed` |
| 40 | `sign_in_failed`, `other_account` |

NEXUS has a fixed sentence for each word and shows it behind the text of section 5. Any other word is shown as "no
details".

The line MUST NOT hold a path, a user name, a project name, a token, a port number or an internal id (CWE-200).

Examples:

```
{"contract":1,"command":"version","product":"Example IDE","version":"0.1.0","licence":"AGPL-3.0-only","official":false,"commit":"0000000000000000000000000000000000000000","source_url":"https://example.org/source"}
{"contract":1,"command":"health"}
{"contract":1,"command":"health","reason":"version_mismatch"}
{"contract":1,"command":"open"}
```

**How NEXUS reads it.** The line is untrusted text (CWE-20). NEXUS ignores unknown fields and drops a field that
breaks its rule. A line without a required field is not valid. NEXUS shows values as plain text, never as a link, and
never puts them in a model prompt or a command. Everything after the first line is thrown away. NEXUS keeps reading
until the program ends, so the program never blocks on a full channel.

**When the tile may offer Open.** Only when all of these hold: the IDE is the one that the person has chosen (plan
4.1); `version` ended with code 0; `contract` is `1`; `product` and `licence` are the ones in the table of section 2;
and section 5 says that the button is on. The comparison catches mistakes and not a hostile program, because a hostile
program can print the same words. The pop-up with the path and the checks of the file are the protection.

## 7. Time, stopping and repeats

- NEXUS waits two seconds longer than `<n>`, or five seconds for `version`. The time starts when the start call has
  returned. Before that, Windows can hold back an unknown program while it checks it, by default for up to 10 seconds
  and by policy for up to 60. So NEXUS opens, checks and starts the file on a thread of its own. Its window stays
  usable, and both buttons stay off until the call has ended.
- NEXUS creates the control program paused, prepares it (job object or front window, see below), and then lets it run.
- A call is over when the control program ends, not when the output channel closes. After that NEXUS reads for at most
  half a second more and closes its end of the channel. The exit code counts as usual.
- For `version` and `health` NEXUS uses a Windows job object and ends the control program with everything it started.
  These commands start nothing, so nothing is lost.
- For `open` NEXUS MUST NOT put the control program into a job object of its own, because the IDE would join that job
  and end with it. When the time is over, NEXUS ends only the control program. The IDE keeps running, also after NEXUS
  closes, and its window may still appear.
- NEXUS never repeats `open` by itself.
- **No timer.** Check again runs `version` and then `health`, once each. Open runs `open`, and when that has ended,
  `health` once. Nothing else starts by itself. Two calls never run at the same time, and both buttons are off while
  a call runs. The person can press the two buttons at most 3 times per minute in total. This limit counts presses and
  not starts, so the one check after `open` always runs.
- Each start of the control program writes an audit entry in fixed words: time, ide id, command and exit code
  (NIST AU-2, AU-3, AU-12).

**What the control program does for `open`:**

- It MUST start the IDE with **the person's normal environment** and not with the small one it received. Otherwise the
  tools in the IDE do not find their programs. Windows gives this environment with `CreateEnvironmentBlock`, called
  with the token of the program's own process and with inheriting switched off. Before that call the program sets
  `SystemDrive` in its own environment, from the Windows folder that Windows reports, because the call may copy this
  value from the caller. This is a precaution and not tested yet.
- It MUST set the IDE's working folder to the person's profile folder. Otherwise the IDE and its terminals start in
  the Windows system folder.
- The IDE MUST NOT inherit any handle of the control program. Sending the IDE's output to "null" is not enough.
- **Job objects.** Another program, for example a terminal, may have started NEXUS inside a job of its own. Windows
  puts every child into all jobs of its parent, and it can end them all together. A child leaves a job only if that
  job allows it, and it stops at the first job that does not
  ([Microsoft: Nested Jobs](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs), read 2026-12-22).
  - If the IDE already runs, `open` restores its window, and jobs do not matter.
  - If the IDE has to be started and the control program is in no job, it starts the IDE in the normal way.
  - If the control program is in a job, it starts the IDE outside of it (`CREATE_BREAKAWAY_FROM_JOB`), paused. It asks
    Windows whether the IDE is still in a job, and then lets it run or ends it at once. If the start call says "access
    denied" or the IDE is still in a job, `open` ends with code 41, and no IDE runs.
  - It does not begin to start the IDE when less than 5 seconds of `<n>` are left. It ends with code 30 instead.
    Otherwise NEXUS could end the control program at the wrong moment and leave a paused IDE behind.
- **Coming to the front.** Before the control program runs, NEXUS passes on its right to set the front window
  (`AllowSetForegroundWindow` with the id of that program). A later call could take the right away from the IDE again,
  because only the last call counts. The control program passes the right on to the IDE. Windows can still refuse, for
  example when the person has clicked somewhere else, and then the taskbar button flashes. Code 0 does not promise
  that the window is in front. Neither side uses tricks to force it.

## 8. Risks

| Risk | What limits it | What is left |
|---|---|---|
| Another program of the person writes a false path in the registry | The checks in section 2, the pop-up with the path, the SHA-256 | A program that already runs as the person can also change files in the profile. Nothing on a desktop stops that |
| The IDE program itself is replaced or changed | Nothing in NEXUS, because the control program starts it. The approval covers the control program only | The person must trust the installer of the IDE. Our own builds are not signed at the moment |
| The control program lies about itself | Its answers choose fixed words on the tile and can switch Open on or off. They never choose what is started | The tile can be wrong. It says "reported by the program" next to the version |
| The IDE starts agents with the person's full rights, and with its own setting it can continue interrupted agents after `open` | That setting is off at first (section 4). The warning box on the tile (plan 4.1, with its own text for a build of the fork, plan 4.6) | This is how that IDE works. NEXUS does not contain it |
| The control program hangs or floods the output | Time limits, the 4,096-byte limit, the job object | None known |
| Secrets of NEXUS reach the other program | The almost empty environment, the list of three handles | None known through this path |
| The interface grows until the two programs count as one | Section 1, flat text, no shared data | A lawyer has to confirm it (plan 9.4) |

## 9. Changing this page

A new optional field or a new `reason` word may be added to version 1, because readers ignore what they do not know.
Everything else needs version 2: a new command, a new or changed code, a changed meaning. The registry value stays the
same. NEXUS asks with `version --contract 2`, and a program that speaks only version 1 answers code 11. Then NEXUS asks
once more with 1. A program may speak several versions. NEXUS switches Open on only for versions that it knows. The
owner approves every new table entry in section 2 and every change that passes more to the other program, such as a
folder.

## 10. How it will be tested

The automatic tests use a small stub written in this repository and never Kairos. Written so far (2026-12-26): the
tables of sections 2 and 5, the examples and broken lines of section 6, the command lines and times, and the limit of
three presses. Every case that starts the stub or reads the registry is still open.

| Case | Result |
|---|---|
| Each exit code of section 5 for each command, also where the table has a dash, code 9, a crash | The rows of the table in section 5 |
| `open` ends with 1, then `health` with 20 | "Not running" and "Could not be opened" are both shown, Open off |
| No line, invalid JSON, a wrong type, a missing required field | `health` and `open`: the exit code counts. `version`: "Unknown version", Open off |
| No line break within the first 4,096 bytes, or output that ends without a line break | Handled like an invalid line |
| Two lines | The first line counts |
| A hang | The program is ended after the time limit. The call counts as code 30 |
| A child keeps the output open | The call is over at most half a second after the control program ended |
| Another product, licence or contract number | "Unknown version", Open off |
| `version` ends with code 11 | "This IDE needs another version of NEXUS", Open off |
| A stub that asks for administrator rights in its manifest (Windows refuses the start) | "Windows did not start this program", Open off |
| The start call takes 20 seconds | The window of NEXUS stays usable, and the time limit starts after the call |
| The file changes after the approval | Nothing is started and no pop-up appears. Open is off until the person presses Check again and approves the new file |
| Another program tries to replace the file during the start | The replacement fails |
| A junction or link in the path, a batch file, a wrong file name, a path outside the profile, a network, device or relative path, more than 200 characters, another value type, a file or folder that others may write to | "Found, but not safe to start". Nothing is started |
| The file is gone | "Not found at the recorded place" |
| Before consent | 0 started programs |
| Environment | The stub reports exactly `SystemRoot` and `PATH` |
| NEXUS holds another inheritable handle during the start | The stub cannot use that handle |
| NEXUS runs with administrator rights | Nothing is started |
| NEXUS closes after `open`, once in the normal way and once by force | The stub's own child is still running |

**Checks for the IDE side.** A second small program in this repository will play the part of NEXUS. The IDE team runs
it against its own control program. It checks:

- The program works with the small environment, and the IDE starts in the profile folder.
- The IDE's environment has the same names as that of a program started from the Start menu. `SystemDrive`,
  `SystemRoot`, `PATH`, `TEMP`, `LOCALAPPDATA` and `ProgramData` are compared by value.
- No handle is inherited, and a false `userenv.dll` next to the control program is not loaded.
- Two `open` calls give one window, and the IDE keeps running when the control program ends.
- Missing options and wrong arguments give code 10. A version 1 program answers `version --contract 2` with code 11.
  The code is the same with a closed output channel.
- Inside a job that lets nothing leave, `open` gives code 41 and starts nothing. If the IDE already runs, it gives 0.
- The text line follows section 6.

The team checks by hand that `version` uses no network, that `open` changes no setting, and that after a crash `open`
continues no agent while the setting for interrupted agents is off.

**On a real Windows PC**, before version 1 stops being a draft: the small environment is enough for
`CreateEnvironmentBlock` and for starting the IDE outside of a job (if not, the missing name is added to section 3), the
comparison of the two environments above, and one full run with a real build (row FQK-43).
