#!/usr/bin/env python3
# =============================================================================
# File: scripts/check_local_http.py
# Purpose: Fails when product code uses a general HTTP client in a place that nobody has reviewed. A general client obeys
#          the proxy settings and follows redirects, so text meant for a server on this computer can leave it. Such code
#          must use the shared local-only client (docs/features/local-only-http.md).
# Inputs:  the repository's own source files and scripts/local_http_reviewed.txt (one reviewed file per line).
# Outputs: one line per problem on stdout. Exit 0 = every use is reviewed, 1 = problems, 2 = the list cannot be read.
# Security: CWE-200, CWE-441, CWE-601, NIST SC-7, SSDF PW.7 (automated review). Reads text only; runs nothing, writes
#          nothing, opens no connection. Both a new use and a use that has gone are reported, so the list stays true.
# Limits:  a text search, not a compiler. It knows the HTTP libraries this repository uses. Raw TCP code is outside its
#          scope (such code reads no proxy setting and follows no redirect), and so are tests and developer scripts.
# Dependencies: Python 3.9 or newer, the standard library only.
# =============================================================================
"""Usage: python3 -I scripts/check_local_http.py [--list]"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REVIEWED = ROOT / "scripts" / "local_http_reviewed.txt"

# Where shipped code lives. Tests, examples and the deprecated apps are not shipped.
SOURCES = (
    ("crates/*/src", (".rs",)),
    ("claude-rust/core/src", (".rs",)),
    ("claude-rust/src-tauri/src", (".rs",)),
    ("claude-electron/src", (".ts", ".js", ".mjs", ".cjs")),
    ("claude-ui/src", (".ts", ".tsx")),
    ("packages/*/src", (".ts", ".js", ".mjs")),
)
# Shipped single files (the media tools that a person registers with the MCP gateway).
FILES = ("scripts/media-mcp-server.mjs",)

RUST = re.compile(
    r"\bhttp_client(?:_builder)?\(\)|\bhttp_get\("
    r"|\breqwest::Client::(?:new|builder|default)\(|\bClientBuilder::new\(|\breqwest::(?:get\(|blocking\b)"
    r"|(?<![\w:])Client::(?:new|builder|default)\(\)"
    r"|\buse\s+(?:reqwest|ureq)::(?:Client|ClientBuilder|Agent|\{[^}]*\b(?:Client|ClientBuilder|Agent)\b)"
    r"|\bureq::Agent::(?:config_builder|new_with_defaults|new_with_config|with_parts)\("
    r"|\bureq::(?:agent|get|post|put|patch|delete|head|request|run)\("
    r"|\bhyper_util::client::legacy\b"
)
SCRIPT = re.compile(
    # Not a method or type that is only named `fetch`: `async fetch(url) {`, `fetch(url: string)`.
    r"(?<![\w.$])(?<!async )fetch\((?!\w+\??:)|\b(?:globalThis|window|self)\.fetch\b|\bhttps?\.(?:request|get)\(|\(\w+ \? https : http\)\.request\("
    r"|['\"](?:undici|axios|got|node-fetch)['\"]|\bnew (?:XMLHttpRequest|EventSource)\b"
)


def product_text(path: pathlib.Path) -> str:
    """The file's text without comments and, for Rust, without `#[cfg(test)]` modules at the left margin.

    The repository is formatted with rustfmt, so such a module ends at the first line that is only `}`.
    Block comments are cut only when they start a line, so a `/*` inside a string cannot hide code.
    """
    out, in_test, pending, in_block = [], False, False, False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        bare = line.strip()
        if in_block:
            in_block = "*/" not in bare
            continue
        if in_test:
            in_test = line != "}"
            continue
        if bare.startswith("/*"):
            in_block = "*/" not in bare
            continue
        if bare.startswith(("//", "* ")):
            continue
        if path.suffix == ".rs":
            if line.startswith("#[cfg(test)]"):
                pending = True
                continue
            if pending and not line.startswith("#["):
                pending = False
                if re.match(r"(?:pub(?:\(\w+\))? )?mod \w+ \{$", line):
                    in_test = True
                    continue
        out.append(line)
    return "\n".join(out)


def uses(path: pathlib.Path) -> int:
    """How many general HTTP clients the product part of `path` makes or imports."""
    return len((RUST if path.suffix == ".rs" else SCRIPT).findall(product_text(path)))


def found(root: pathlib.Path = ROOT) -> dict[str, int]:
    """Every shipped source file with at least one use: path from the root -> count. Symbolic links are not followed."""
    out: dict[str, int] = {}
    files = [root / f for f in FILES]
    for pattern, kinds in SOURCES:
        for folder in root.glob(pattern):
            files += [p for p in folder.rglob("*") if p.suffix in kinds and ".test." not in p.name]
    for path in files:
        if path.is_file() and not path.is_symlink():
            if n := uses(path):
                out[path.relative_to(root).as_posix()] = n
    return out


def reviewed(text: str) -> dict[str, int]:
    """Reads the list: `path | count | internet, mixed or shared | reason`. ValueError on a line that is not complete."""
    out: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if (
            len(parts) != 4
            or not parts[1].isdigit()
            or parts[2] not in ("internet", "mixed", "shared")
            or len(parts[3]) < 20
            or parts[0] in out
        ):
            raise ValueError(f"line {number}: write `path | count | internet, mixed or shared | reason`, one line per file")
        out[parts[0]] = int(parts[1])
    return out


def problems(have: dict[str, int], allowed: dict[str, int]) -> list[str]:
    """Compares the uses with the list; an empty answer means everything is reviewed."""
    out = []
    for path in sorted(have.keys() | allowed.keys()):
        n, ok = have.get(path, 0), allowed.get(path, 0)
        if n > ok:
            out.append(
                f"{path}: {n} general HTTP client use(s), {ok} reviewed. For a server on this computer use the shared"
                " local-only client (docs/features/local-only-http.md). For the internet, add the file to"
                " scripts/local_http_reviewed.txt with the reason."
            )
        elif n < ok:
            out.append(f"{path}: {ok} reviewed use(s), {n} found. Lower the count in scripts/local_http_reviewed.txt.")
    return out


def main(argv: list[str]) -> int:
    """Runs the check; `--list` prints what is found and always answers 0."""
    if argv not in ([], ["--list"]):
        print(__doc__)
        return 2
    have = found()
    if argv:
        for path, n in sorted(have.items()):
            print(f"{path} | {n}")
        return 0
    try:
        allowed = reviewed(REVIEWED.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"scripts/local_http_reviewed.txt: {error}")
        return 2
    bad = problems(have, allowed)
    print("\n".join(bad) if bad else f"local HTTP check: {sum(have.values())} uses in {len(have)} files, all reviewed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
