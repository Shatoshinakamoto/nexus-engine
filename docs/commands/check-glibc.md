# `scripts/check_glibc.py`: does a release file start on older Linux systems?

**Purpose.** A program for Linux asks the C library (glibc) of the computer for functions by version. When it was built
on a new system it can ask for a version that an older system does not have, and then it does not start at all:
`/lib/x86_64-linux-gnu/libc.so.6: version 'GLIBC_2.43' not found`. The build itself says nothing about it. This happened to
the Linux programs of `v0.1.0-alpha.4`.

The script reads which version every program and library of a release needs and fails when one needs more than we promise:
**glibc 2.39**, the version of Ubuntu 24.04. [`release.yml`](../configuration/release-workflow.md) and
[`claude-desktop.yml`](../configuration/claude-desktop-workflow.md) run it before they upload anything. The systems that
have this version are listed on the [release workflow page](../configuration/release-workflow.md).

This is repository tooling. No crate, package, desktop app or container image reads it.

**Synopsis.**

```
python3 -I scripts/check_glibc.py [--max VERSION] <file or folder> [<file or folder> ...]
```

**Privileges.** An ordinary user with read access to the files. No root, no network. It changes nothing and never starts
the programs it looks at.

## Options

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `<file or folder>` | one or more existing paths | none, required | A file is checked itself. In a folder every ELF file at any depth is checked; files of another kind and links are skipped. | A path that does not exist or cannot be read is an error, never "good" (CWE-636). |
| `--max` | version `X.Y` | `2.39` | The newest glibc version a file may need. | A larger value weakens the check. The workflows use the default; change the constant `PROMISED` in the script instead, together with the release page. |
| `-h`, `--help` | none | | Prints the usage text. | |

There are no short forms besides `-h`.

## Environment, exit codes, output

`PATH` finds `readelf`. The script sets `LC_ALL=C` for it, so that its answer is in English. No other variable is read.

| Exit code | Meaning |
|---|---|
| 0 | Every ELF file starts with the promised glibc or an older one. |
| 1 | At least one file needs a newer one. |
| 2 | Could not find out: wrong usage, no such path, no ELF file at all, no `readelf`, a damaged file, or an answer that the script does not understand. |

Output is one line for each file on standard output, then a summary. A reason for exit code 2 is one line on standard error
that starts with `check_glibc:`.

```
ok      dist/nexus-proxy: needs glibc 2.38
TOO NEW dist/nexus-runtime: needs glibc 2.43
1 of 2 files need a newer glibc than 2.39
```

## Examples

```bash
# Basic: one program of your own build.
python3 -I scripts/check_glibc.py target/release/nexus-runtime

# Common: a whole package folder, as release.yml does.
python3 -I scripts/check_glibc.py dist/nexus-engine-linux-x86_64

# Common: an installed NEXUS Desktop, as claude-desktop.yml does.
python3 -I scripts/check_glibc.py /usr/bin/nexus-desktop "/usr/lib/NEXUS Desktop"

# Advanced: would it also run on RHEL 9?
python3 -I scripts/check_glibc.py --max 2.34 target/release/nexus-runtime
```

## How it works

`readelf --version-info` (binutils) prints the versions that a file asks for. The script takes the largest one that glibc's
loader insists on. A need that is marked `WEAK` does not count: the program uses that function only if it is there, and the
loader starts it without. Version parts are compared as numbers, so 2.9 is older than 2.39.

A statically linked file asks for nothing and passes. A file that uses `libc.so.6` but names no version is reported as "could
not find out", because then the script would not know what it read.

## Security

Threat model: the files come from our own build, but a build runs code of many crates. The script must not be steered by a
file's name or content, and it must never turn "could not read" into "good".

| Threat | Control | Reference |
|---|---|---|
| The checked program does something when it is looked at | It is never started; only `readelf` reads it. `ldd` is not used, because it can start the file. | CWE-829 |
| A file name that looks like an option, or holds shell characters | Names go to `readelf` as one argument after `--`, with no shell. | CWE-78, CWE-88 |
| A hostile answer | Only version numbers that match a pattern are taken from it. | CWE-20 |
| A file that could not be read counts as good | Every error, warning or unknown answer of `readelf` ends with exit code 2. | CWE-636 |
| A link that leads out of the release folder | Links inside a folder are not followed. | CWE-59 |
| A file name with control characters forges a line of the log | Names and messages are printed with such characters escaped. | CWE-117 |

Dependencies: Python 3 with its standard library, and `readelf` from binutils, which every Linux machine with a compiler has.
No third-party package, so there is nothing to look up.

Limits:

- It checks glibc only. A program can still miss another library, for example WebKitGTK for NEXUS Desktop; the package
  names those as dependencies.
- It checks the files, not their behaviour on an old system. A `WEAK` function that is missing there can switch a feature
  off.
- It works on Linux, or wherever `readelf` is installed.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `TOO NEW <file>: needs glibc X` | The file was built on a system newer than the promise, or a crate brought a ready-made library. Build on `ubuntu-24.04`. |
| `check_glibc: no ELF file among the given paths, so nothing was checked` | The folder holds no Linux program: a wrong path, or files for another system. |
| `check_glibc: [Errno 2] No such file or directory: 'readelf'` | Install binutils (`apt-get install binutils`). |
| `check_glibc: readelf cannot read it: ...` | The file is damaged or cut off. Build it again. |

## Tests

`tests/test_check_glibc.py`: a promised and a newer version, folders with odd names and links, static files, every kind of
unreadable answer, a real program of the test machine, and the two workflows.

```bash
python3 -m unittest tests.test_check_glibc
```
