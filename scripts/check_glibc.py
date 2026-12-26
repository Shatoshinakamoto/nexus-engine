#!/usr/bin/env python3
"""Fail when a Linux release file needs a newer glibc than the one we promise.

Security in one line: a read-only release gate that fails closed (NIST SP 800-218 PS.3 and RV.1, NIST SP 800-53 SI-2,
CWE-636); it never runs the programs it looks at (CWE-829) and passes no text to a shell (CWE-78).

Purpose:
    A program that is built on a new Linux needs that system's glibc or a newer one. On an older system it does not
    start: "version `GLIBC_2.43' not found". The pre-release v0.1.0-alpha.4 was built on `ubuntu-latest`, which had
    moved to Ubuntu 26.04, and so it only ran on the newest systems. release.yml and claude-desktop.yml now build on a
    fixed runner image and call this script on what they have built, before anything is uploaded.
Usage:
    python3 -I scripts/check_glibc.py [--max 2.39] <file or folder> [<file or folder> ...]
Inputs:
    ELF programs and libraries, as files or anywhere below a folder. Files of another kind are skipped. The file names
    and `readelf`'s text are treated as untrusted: names go to readelf as one argument after `--`, and only version
    numbers that match a pattern are read from its answer (CWE-20, CWE-88).
Outputs:
    One line for each ELF file. Exit code 0 = every file runs with the promised glibc, 1 = at least one needs a newer
    one, 2 = could not find out (no such path, no ELF file at all, no readelf, a damaged file). "Could not find out" is
    never reported as good.
Dependencies:
    Python's standard library, and `readelf` from binutils, which every Linux machine with a compiler has.
"""
import argparse
import os
import re
import subprocess
import sys

# The promise to the people who download a release. Ubuntu 24.04 and RHEL 10 have 2.39, Debian 13 has a newer one. Raise it
# together with the runner image and docs/configuration/release-workflow.md, which has the list of systems.
PROMISED = "2.39"

VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}")
# One need in readelf's answer, for example `Name: GLIBC_2.34  Flags: none  Version: 2`. A need with the flag WEAK is left
# out: the program asks for that function only if it is there, and glibc's loader starts it without the function.
NEEDS = re.compile(r"\bName: GLIBC_([0-9]{1,3})\.([0-9]{1,3})(?:\.[0-9]{1,3})?\s+Flags: (?!.*\bWEAK\b)")


def elf_files(paths):
    """Return every ELF file among `paths` and below the folders in it, sorted.

    paths: files or folders. Raises OSError for a path that does not exist or cannot be read, so that a file nobody
    looked at cannot pass. Links are not followed inside a folder: what they point to is not part of the release.
    """
    found = []
    for path in paths:
        names = [path]
        if os.path.isdir(path):
            names = [os.path.join(folder, name) for folder, _, files in os.walk(path, onerror=_raise) for name in files]
            names = [name for name in names if not os.path.islink(name)]
        for name in names:
            with open(name, "rb") as handle:
                if handle.read(4) == b"\x7fELF":
                    found.append(name)
    return sorted(found)


def _raise(error):
    """os.walk leaves out a folder that it cannot read unless it gets a function that raises the error."""
    raise error


def glibc_need(path):
    """Return the oldest glibc that starts `path` as (major, minor), or None when it needs no glibc.

    Raises ValueError when readelf cannot read the file. SECURITY: the program itself is never started.
    """
    # SECURITY: an argument list and no shell (CWE-78); `--` ends the options, so a file called `-x` is a file (CWE-88).
    done = subprocess.run(["readelf", "--version-info", "--wide", "--", path], capture_output=True, text=True,
                          errors="replace", timeout=300, env=dict(os.environ, LC_ALL="C"))
    # A damaged file makes readelf print an error or a warning, and it still ends with 0 for some of them.
    if done.returncode != 0 or done.stderr.strip():
        raise ValueError("readelf cannot read it: %s" % " ".join(done.stderr.split())[:200])
    need = max(((int(major), int(minor)) for major, minor in NEEDS.findall(done.stdout)), default=None)
    # SECURITY: fail closed (CWE-636). A file that loads glibc has needs; finding none means that this script no longer
    # understands readelf's answer.
    if need is None and "libc.so.6" in done.stdout:
        raise ValueError("it loads glibc, but readelf's answer names no version")
    return need


def main():
    """Read the command line, print one line for each ELF file and return the exit code described above."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--max", default=PROMISED, metavar="X.Y", help="the glibc that every file must start with (default %(default)s)")
    parser.add_argument("paths", nargs="+", metavar="path", help="a program, a library or a folder")
    args = parser.parse_args()
    if not VERSION.fullmatch(args.max):
        parser.error("--max takes a version such as 2.39")
    limit = tuple(int(part) for part in args.max.split("."))
    try:
        files = elf_files(args.paths)
        if not files:
            raise ValueError("no ELF file among the given paths, so nothing was checked")
        needs = [(name, glibc_need(name)) for name in files]
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("check_glibc: %s" % ascii(str(error))[1:-1], file=sys.stderr)  # SECURITY: no control characters (CWE-117)
        return 2
    too_new = 0
    for name, need in needs:
        bad = need is not None and need > limit
        too_new += bad
        text = "needs no glibc" if need is None else "needs glibc %d.%d" % need
        print("%s %s: %s" % ("TOO NEW" if bad else "ok     ", ascii(name)[1:-1], text))
    print("%d of %d files need a newer glibc than %s" % (too_new, len(needs), args.max))
    return 1 if too_new else 0


if __name__ == "__main__":
    sys.exit(main())
