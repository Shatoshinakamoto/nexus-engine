#!/usr/bin/env python3
"""File: scripts/unused-modules.py

Purpose: find engine modules that nothing uses, and make sure each one says so (row PRC-78). A module in a crate's
`lib.rs` can have good tests and still give a person nothing, because no program, route or page calls it. Such a module
must carry the marker line `//! **Not connected (PRC-78):** ...` near its top, so nobody takes it for a finished feature.

Usage:
    python3 -I scripts/unused-modules.py            # list the modules, with lines and marker
    python3 -I scripts/unused-modules.py --check    # exit 1 when a marker is missing or no longer true

How a module is found: every `mod name;` line in `crates/*/src/lib.rs`. It counts as used when the code (comments aside)
of any other Rust file mentions its name. Files under `tests/`, `benches/` and `examples/` do not count as use, nor do
the `#[cfg(test)]` modules inside a file. This misses modules that are used only by another unused module, and
names that occur elsewhere with another meaning; both make the list shorter, never longer.

Inputs: the Rust sources of this repository. Outputs: text on stdout. Exit codes: 0 = fine, 1 = a marker is missing or
outdated, 2 = no crate was found.

Security: read-only, no network, starts no program, standard library only. Files over 8 MB are refused (CWE-400).
Links are skipped, so nothing outside the repository is read (CWE-59).
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
MARKER = "//! **Not connected (PRC-78):**"
# The marker belongs to the header; further down nobody would see it.
MARKER_LINES = 12
MAX_BYTES = 8 * 1024 * 1024
MOD_LINE = re.compile(r"^\s*(?:pub(?:\([a-z]+\))?\s+)?mod\s+([a-z_][a-z0-9_]*)\s*;", re.M)
TEST_MODULE = re.compile(r"^#\[cfg\(test\)\]\n(?:#\[[^\n]*\]\n)*mod \w+ \{\n.*?^\}\n", re.M | re.S)
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
NOT_USE = {"tests", "benches", "examples", "target"}


def read(path: pathlib.Path) -> str:
    """Return the text of one source file. Raises OSError/ValueError for a file that is too large."""
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path} is larger than {MAX_BYTES} bytes")
    return path.read_text(encoding="utf-8", errors="replace")


def words_in_code(text: str) -> set[str]:
    """Every identifier in the code of a file, without line comments and without its own test module."""
    # From the test module's first line to the brace that closes it in the first column (rustfmt's layout).
    text = TEST_MODULE.sub("", text)
    # `//` inside a string (an address) cuts the rest of that line; the names of modules do not follow one there.
    return set(WORD.findall(re.sub(r"//[^\n]*", "", text)))


def source_files(repo: pathlib.Path) -> list[pathlib.Path]:
    """The Rust files whose mention of a module counts as use."""
    roots = [repo / "crates", repo / "claude-rust", repo / "benchmarks", repo / "research"]
    out = []
    for root in roots:
        for path in sorted(root.rglob("*.rs")) if root.is_dir() else []:
            # SECURITY: links are not followed, so a planted link can't pull in outside files (CWE-59).
            if not path.is_symlink() and not NOT_USE & set(path.relative_to(repo).parts):
                out.append(path)
    return out


def unused_modules(repo: pathlib.Path) -> tuple[list[tuple[str, pathlib.Path]], list[pathlib.Path]]:
    """Find the unused modules.

    @param repo the repository folder. @returns (unused as (module, file), files of the used modules).
    """
    words = {}
    for path in source_files(repo):
        text = read(path)
        if path.name == "lib.rs":
            # The line that declares a module is not a use of it.
            text = MOD_LINE.sub("", text)
        words[path] = words_in_code(text)
    unused, used = [], []
    for lib in sorted((repo / "crates").glob("*/src/lib.rs")):
        for name in MOD_LINE.findall(read(lib)):
            file = lib.parent / f"{name}.rs"
            folder = lib.parent / name
            if not file.is_file():
                file = folder / "mod.rs"
            if not file.is_file():
                continue
            own = {file} | {p for p in words if folder in p.parents}
            if any(name in w for p, w in words.items() if p not in own):
                used.append(file)
            else:
                unused.append((name, file))
    return unused, used


def has_marker(path: pathlib.Path) -> bool:
    """True when the header of the file says that nothing uses it."""
    return any(line.startswith(MARKER) for line in read(path).splitlines()[:MARKER_LINES])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List engine modules that nothing uses")
    parser.add_argument("--check", action="store_true", help="exit 1 when a marker is missing or no longer true")
    args = parser.parse_args(argv)
    if not (REPO / "crates").is_dir():
        print("unused-modules: no crates/ folder found", file=sys.stderr)
        return 2
    unused, used = unused_modules(REPO)
    if not args.check:
        for name, path in unused:
            lines = read(path).count("\n")
            print(f"{path.relative_to(REPO)}\t{lines} lines\t{'marked' if has_marker(path) else 'NOT MARKED'}")
        print(f"{len(unused)} modules that nothing uses")
        return 0
    missing = [p for _, p in unused if not has_marker(p)]
    outdated = [p for p in used if has_marker(p)]
    for path in missing:
        print(f"FAIL {path.relative_to(REPO)}: nothing uses this module. Call it, or put this line in its header:\n"
              f"     {MARKER} no program, route or page uses this module yet.")
    for path in outdated:
        print(f"FAIL {path.relative_to(REPO)}: this module is used now. Remove its 'Not connected' line.")
    if missing or outdated:
        return 1
    print(f"PASS: unused-modules: {len(unused)} modules are not connected, and each one says so")
    return 0


if __name__ == "__main__":
    sys.exit(main())
