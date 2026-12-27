#!/usr/bin/env python3
"""Golden outputs of the command line renderers: run, compare, and regenerate on request (plan OMS-E7).

Purpose: every case below runs one built tool on small committed inputs and compares its standard output, byte for
  byte, with the committed `tests/golden/cli/NAME.expected`. A change of a report is then a visible diff in review.
Inputs: the built programs in --bins folders and the inputs under tests/golden/cli/ and crates/nexus-sheet/examples/.
Outputs: one line per case and a unified diff for a mismatch; with --write the .expected files are rewritten.
  Exit codes: 0 all equal (or written), 1 a difference or a failed run, 2 usage error or a program that is not built.
Security: the command table is fixed in this file and runs as argument lists without a shell (CWE-78); programs come
  only from the --bins folders the caller names, never from PATH (CWE-427); each run has a time limit and an empty
  environment except for the system's own needs (CWE-400, NIST CM-7). No network is used by any case.
Dependencies: Python standard library only. Manual: docs/commands/cli-golden.md.
"""
from __future__ import annotations

import argparse
import difflib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = Path("tests/golden/cli")
#: Seconds one case may take (they take well under one).
LIMIT = 60
#: The two vector models of tests/golden/cli/records (artefact CIDs).
ONE = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

#: name -> (program, arguments). Paths are relative to the repository, with forward slashes.
CASES: dict[str, tuple[str, list[str]]] = {
    "sheet-print": ("nexus-sheet", ["print", "crates/nexus-sheet/examples/bench.nxs"]),
    "sheet-print-exact": ("nexus-sheet", ["print", "crates/nexus-sheet/examples/bench.nxs", "--exact"]),
    "sheet-print-concise": ("nexus-sheet", ["print", "crates/nexus-sheet/examples/bench.nxs", "--concise"]),
    "sheet-print-json": ("nexus-sheet", ["print", "crates/nexus-sheet/examples/bench.nxs", "--json"]),
    "sheet-print-history": ("nexus-sheet", ["print", "crates/nexus-sheet/examples/history.nxs", "--concise"]),
    "bench-block": ("nexus-bench", ["block", "tests/golden/cli/records", "--model", ONE, "--rounds", "50"]),
    "explain": ("nexus", ["explain", "--diff", "tests/golden/cli/explain.patch", "--folder", "tests/golden/cli/explain"]),
    "explain-json": (
        "nexus",
        ["explain", "--diff", "tests/golden/cli/explain.patch", "--folder", "tests/golden/cli/explain", "--json"],
    ),
}


def program(name: str, bins: list[Path]) -> Path | None:
    """The built program `name` in the first --bins folder that has it, or None."""
    for folder in bins:
        for file in (folder / name, folder / f"{name}.exe"):
            if file.is_file():
                return file.resolve()
    return None


def run(exe: Path, args: list[str]) -> bytes:
    """Standard output of one run, with LF line ends.

    Raises:
        RuntimeError: the program failed or took longer than LIMIT.
    """
    # SECURITY: only what a program needs to start is passed on; settings of the caller cannot change a golden.
    env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "PATH", "TMPDIR", "TEMP", "TMP"}}
    try:
        done = subprocess.run([str(exe), *args], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=LIMIT)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"took longer than {LIMIT} s") from e
    if done.returncode != 0:
        raise RuntimeError(f"exit code {done.returncode}: {done.stderr.decode('utf-8', 'replace').strip()[:400]}")
    return done.stdout.replace(b"\r\n", b"\n")


def main(argv: list[str]) -> int:
    """Runs the chosen cases; see the module text for exit codes."""
    p = argparse.ArgumentParser(description="Compare or regenerate the golden outputs of the command line tools.")
    p.add_argument("--bins", action="append", type=Path, help="folder with built programs; may be repeated")
    p.add_argument("--only", action="append", choices=sorted({c[0] for c in CASES.values()}), help="run only this program's cases; may be repeated")
    p.add_argument("--write", action="store_true", help="rewrite the .expected files instead of comparing")
    a = p.parse_args(argv)
    bins = [b.resolve() for b in a.bins] if a.bins else [ROOT / "target/debug", ROOT / "claude-rust/target/debug"]
    bad = 0
    for name, (tool, args) in CASES.items():
        if a.only and tool not in a.only:
            continue
        exe = program(tool, bins)
        if exe is None:
            # A missing program is an error, never a silent pass (CWE-636).
            print(f"error: {tool} is not built in {', '.join(map(str, bins))}", file=sys.stderr)
            return 2
        file = ROOT / GOLDEN / f"{name}.expected"
        try:
            got = run(exe, args)
        except RuntimeError as e:
            print(f"FAIL {name}: {e}")
            bad += 1
            continue
        want = file.read_bytes() if file.is_file() else b""
        if a.write:
            file.write_bytes(got)
            print(f"{'same   ' if got == want else 'written'} {name}")
        elif got == want:
            print(f"ok   {name}")
        else:
            bad += 1
            print(f"FAIL {name}: differs from {GOLDEN.as_posix()}/{name}.expected")
            sys.stdout.writelines(
                difflib.unified_diff(want.decode("utf-8", "replace").splitlines(True), got.decode("utf-8", "replace").splitlines(True), "expected", "now")
            )
    if bad:
        print(f"{bad} golden output(s) differ. If the change is wanted: python3 -I scripts/cli_golden.py --write")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
