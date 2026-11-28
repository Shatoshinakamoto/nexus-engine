#!/usr/bin/env python3
"""File: scripts/coverage-audit.py

Purpose: Prove that every planned scope is actually covered — each feature in
`PROJECT.md` must have documentation for every scope and automated test references
for implemented/in-progress scopes. Explicitly `PLANNED` scopes are documented and
marked untested until implementation begins. Each HTTP route / CLI command exposed
by the code must be documented.

Usage:
    python3 scripts/coverage-audit.py            # print + write docs/COVERAGE.md
    python3 scripts/coverage-audit.py --check    # exit 1 on any gap, no writes

Exit codes: 0 = every scope covered, 1 = gaps found, 2 = audit could not run.

Security: read-only over the repository; writes only `docs/COVERAGE.md`.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent

# The old desktop shells moved to deprecated/ on 2026-11-24; their docs and tests still count until removed.
DOC_ROOTS = ["docs", "README.md", "RELEASE_CHECKLIST.md", "site", "deprecated"]
TEST_ROOTS = [
    "tests/e2e",
    "deprecated/desktop-electron/test",
    "deprecated/desktop-rust",
    "crates/nexus-ollama/tests",
    "crates/nexus-runtime/tests",
    "packages/mcp-gateway/tests",
    "packages/nexus-cli/tests",
    "deprecated/nexus-desktop/tests",
    "benchmarks/baseline-runner/tests",
]
CODE_ROOTS = [
    "crates",
    "packages",
    "benchmarks",
    "research",
    "deprecated/nexus-desktop",
    "deprecated/desktop-electron/src",
    "deprecated/desktop-rust",
]


def read(path: pathlib.Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def tracked_files() -> set[pathlib.Path] | None:
    """Return the files git tracks, or None when git is not usable.

    The matrix must be the same on every checkout. Walking the folders also
    picked up build output (``packages/*/dist``, ``__pycache__``), which
    changed the reference counts, and the walk order of the file system chose
    which test file was shown. Both made the committed matrix differ from a
    fresh run (found by the master roadmap review, ``UNX-DOC-04``).

    Security: runs ``git ls-files -z`` with a fixed argument list, no shell
    (CWE-78), and reads only path names.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "-z"],
            check=True,
            capture_output=True,
            timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return {REPO / name for name in out.decode("utf-8", "replace").split("\0") if name}


TRACKED = tracked_files()


def iter_files(roots: list[str], suffixes: tuple[str, ...]) -> list[pathlib.Path]:
    """List the files under ``roots`` with one of ``suffixes``, sorted.

    Only git-tracked files count when git is available, so build output and
    caches never change the result.
    """
    files: list[pathlib.Path] = []
    for root in roots:
        base = REPO / root
        if base.is_file():
            files.append(base)
            continue
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if ".git" in path.parts or "node_modules" in path.parts:
                continue
            if path.is_file() and path.suffix in suffixes:
                # Never let an artifact satisfy its own doc check: the feature
                # inventory and the generated matrix both name every feature.
                if path.name in {"COVERAGE.md", "PROJECT.md"}:
                    continue
                files.append(path)
    if TRACKED is not None:
        # SECURITY/INTEGRITY: untracked build output must not change the audit.
        files = [p for p in files if p in TRACKED]
    # A stable order makes "first test file" the same on every machine: the
    # roots keep their listed priority, and files inside one root are sorted.
    seen: set[pathlib.Path] = set()
    ordered: list[pathlib.Path] = []
    for root in roots:
        base = REPO / root
        for path in sorted(p for p in files if p == base or base in p.parents):
            if path not in seen:
                seen.add(path)
                ordered.append(path)
    return ordered


DEF_SLUGS: dict[str, list[str]] = {}


def split_table_cells(line: str) -> list[str]:
    """Split one Markdown table row into its cells.

    A plain ``split("|")`` breaks a cell that holds a pipe inside inline math
    (``$\\sum |W_{ij}|$``), inline code (`` `a|b` ``) or an escaped ``\\|``.
    That bug made the F-18 milestone read as ``W_{ij}`` instead of ``M3``
    (found by the master roadmap review, ``UNX-DOC-04``). This splitter walks
    the row once and only treats a pipe as a cell border outside those spans.

    Args:
        line: one source line that starts with ``|``.

    Returns:
        The stripped cell texts, without the empty outer cells.

    Security: pure string work over a trusted repository file. One linear pass,
    no regular expression backtracking (CWE-1333).
    """
    cells: list[str] = []
    buf: list[str] = []
    in_code = False
    in_math = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and line[i + 1] == "|":
            buf.append("|")  # an escaped pipe belongs to the cell
            i += 2
            continue
        if ch == "`" and not in_math:
            in_code = not in_code
        elif ch == "$" and not in_code:
            in_math = not in_math
        if ch == "|" and not in_code and not in_math:
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    # The leading border gives an empty first cell; a trailing border an empty last one.
    if cells and cells[0] == "":
        cells = cells[1:]
    if cells and cells[-1] == "":
        cells = cells[:-1]
    return cells


def feature_table() -> list[dict[str, str]]:
    text = read(REPO / "PROJECT.md")
    rows = []
    for line in text.splitlines():
        if not re.match(r"^\|\s*F-\d{2}\s*\|", line):
            continue
        cells = split_table_cells(line)
        if len(cells) < 4:
            continue
        rows.append(
            {
                "id": cells[0],
                "title": cells[1],
                "description": cells[2],
                "milestone": cells[3],
            }
        )
    return rows


ROUTE_RE = re.compile(
    r'\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete)\(',
)


def route_inventory(rel: str) -> list[str]:
    """Inventory the axum routes registered in one server source file.

    Parses the production router builder only. Test-only `Router::new()`
    fixtures inside `#[tokio::test]` functions are not production routes;
    this file's route table is the one registered by `build_router`, so a
    straight parse of the file is the honest surface (`UNX-API-12`).
    """
    server = read(REPO / rel)
    routes = []
    for m in ROUTE_RE.finditer(server):
        routes.append(f"{m.group(2).upper()} {m.group(1)}")
    return routes


def proxy_route_inventory() -> list[str]:
    return route_inventory("crates/nexus-proxy/src/server.rs")


def runtime_route_inventory() -> list[str]:
    return route_inventory("crates/nexus-runtime/src/server.rs")


def cli_inventory() -> list[str]:
    """Return fully-qualified CLI commands, e.g. ``status``, ``tools register``."""
    index = read(REPO / "packages/nexus-cli/src/index.ts")
    parents: dict[str, str] = {}
    top_level: list[str] = []
    children: list[str] = []

    # const toolsCmd = program.command('tools') -> parents['toolsCmd'] = 'tools'
    for m in re.finditer(r"const\s+(\w+)\s*=\s*program\s*\.command\('([a-z][a-z0-9-]*)'\)", index):
        parents[m.group(1)] = m.group(2)
    for m in re.finditer(r"program\s*\.command\('([a-z][a-z0-9-]*)'\)", index):
        top_level.append(m.group(1))
    for m in re.finditer(r"(\w+)\s*\.command\('([a-z][a-z0-9-]*)'\)", index):
        parent = parents.get(m.group(1))
        if parent:
            children.append(f"{parent} {m.group(2)}")
    return sorted(set(top_level) | set(children))


def primary_doc(paths: list[str]) -> str:
    """Pick the most specific documentation file for the matrix."""
    def rank(path: str) -> tuple[int, str]:
        if "docs/features/" in path:
            return (0, path)
        if "docs/user-guide/" in path or "docs/track2/" in path or "docs/commands/" in path:
            return (1, path)
        if path.startswith("docs/") and "CHANGELOG" not in path:
            return (2, path)
        if path.endswith("README.md"):
            return (3, path)
        if "CHANGELOG" in path:
            return (5, path)
        return (4, path)
    return sorted(paths, key=rank)[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="NEXUS scope coverage audit")
    parser.add_argument("--check", action="store_true", help="fail on gaps without writing docs")
    args = parser.parse_args()

    features = feature_table()
    if not features:
        print("ERROR: no feature rows found in PROJECT.md", file=sys.stderr)
        return 2

    docs = iter_files(DOC_ROOTS, (".md", ".html"))
    doc_text = {p: read(p) for p in docs}
    test_text = {p: read(p) for p in iter_files(TEST_ROOTS, (".py", ".js", ".rs", ".ts"))}
    code_files = iter_files(CODE_ROOTS, (".rs", ".ts", ".js"))

    gaps: list[str] = []
    rows: list[tuple[str, str, str, str, str, str]] = []

    for feature in features:
        fid = feature["id"]
        doc_hits = [str(p.relative_to(REPO)) for p, t in doc_text.items() if fid in t]
        test_hits = [str(p.relative_to(REPO)) for p, t in test_text.items() if fid in t]
        code_hits = [str(p.relative_to(REPO)) for p in code_files if fid in read(p)]

        if not doc_hits:
            gaps.append(f"{fid}: no documentation reference")
        planned = "PLANNED" in feature["milestone"].upper()
        if not test_hits and not planned:
            gaps.append(f"{fid}: no automated test reference")
        test_ref = test_hits[0] if test_hits else ("planned; no test yet" if planned else "—")
        rows.append(
            (
                fid,
                feature["title"],
                feature["milestone"],
                primary_doc(doc_hits) if doc_hits else "—",
                test_ref,
                str(len(doc_hits) + len(test_hits) + len(code_hits)),
            )
        )

    # HTTP surface must be documented: proxy routes in the proxy feature doc
    # and on the site endpoint grid; runtime routes in the runtime feature doc
    # (`UNX-API-12`: route documentation for every new route).
    proxy_doc = doc_text.get(REPO / "docs/features/nexus-proxy.md", "")
    runtime_doc = doc_text.get(REPO / "docs/features/nexus-runtime.md", "")
    site_html = read(REPO / "site/index.html")
    proxy_routes = proxy_route_inventory()
    runtime_routes = runtime_route_inventory()
    routes = proxy_routes + runtime_routes
    if not proxy_routes:
        gaps.append("HTTP surface: no proxy routes parsed from crates/nexus-proxy/src/server.rs")
    for route in proxy_routes:
        path = route.split(" ", 1)[1]
        if path not in proxy_doc:
            gaps.append(f"{route}: missing from docs/features/nexus-proxy.md")
        if path not in site_html:
            gaps.append(f"{route}: missing from site/index.html endpoint grid")
    if not runtime_routes:
        gaps.append("HTTP surface: no runtime routes parsed from crates/nexus-runtime/src/server.rs")
    for route in runtime_routes:
        path = route.split(" ", 1)[1]
        if path not in runtime_doc:
            gaps.append(f"{route}: missing from docs/features/nexus-runtime.md")

    # CLI surface must be documented.
    cli_doc = doc_text.get(REPO / "docs/commands/nexus-cli.md", "")
    commands = cli_inventory()
    if not commands:
        gaps.append("CLI surface: no commands parsed from packages/nexus-cli/src/index.ts")
    for command in commands:
        if command not in cli_doc:
            gaps.append(f"cli: {command} missing from docs/commands/nexus-cli.md")

    lines = [
        "# NEXUS Engine — Scope Coverage Matrix",
        "",
        "Generated by `python3 scripts/coverage-audit.py`. Do not edit by hand;",
        "re-run the script instead. `make coverage` also runs it in `--check` mode",
        "inside CI. Implemented/in-progress features need docs and test references;",
        "explicitly PLANNED scopes need docs and are labeled as not yet tested.",
        "",
        "## Feature inventory (`PROJECT.md`)",
        "",
        "| Feature | Scope | Milestone | Primary doc | Automated tests | Refs |",
        "|---|---|---|---|---|---|",
    ]
    for fid, title, milestone, doc, test, count in rows:
        lines.append(f"| {fid} | {title} | {milestone} | `{doc}` | `{test}` | {count} |")

    lines += [
        "",
        f"**Features tracked:** {len(features)} · **HTTP routes:** {len(routes)} "
        f"(`{len(proxy_routes)}` proxy + `{len(runtime_routes)}` runtime) · "
        f"**CLI commands:** {len(commands)}",
        "",
        "## HTTP surface (`crates/nexus-proxy/src/server.rs`)",
        "",
        "| Route | Documented in proxy doc | Present on site |",
        "|---|---|---|",
    ]
    for route in proxy_routes:
        path = route.split(" ", 1)[1]
        lines.append(
            f"| `{route}` | {'yes' if path in proxy_doc else 'NO'} | "
            f"{'yes' if path in site_html else 'NO'} |"
        )

    lines += [
        "",
        "## HTTP surface (`crates/nexus-runtime/src/server.rs`)",
        "",
        "| Route | Documented in runtime doc |",
        "|---|---|",
    ]
    for route in runtime_routes:
        path = route.split(" ", 1)[1]
        lines.append(
            f"| `{route}` | {'yes' if path in runtime_doc else 'NO'} |"
        )

    lines += [
        "",
        "## CLI surface (`packages/nexus-cli/src/index.ts`)",
        "",
        "| Command | Documented |",
        "|---|---|",
    ]
    for command in commands:
        lines.append(f"| `nexus-cli {command}` | {'yes' if command in cli_doc else 'NO'} |")

    lines += [
        "",
        "## Result",
        "",
    ]
    if gaps:
        lines.append(f"**{len(gaps)} gap(s) found:**")
        lines += [f"- {gap}" for gap in gaps]
    else:
        lines.append(
            f"**Every scope documented** — {len(features)} features; implemented scopes have test references, planned scopes are labeled, "
            f"{len(routes)} routes and {len(commands)} CLI commands documented."
        )

    report = "\n".join(lines) + "\n"

    for gap in gaps:
        print(f"GAP  {gap}")
    if gaps:
        print(f"\n{len(gaps)} gap(s). See docs/COVERAGE.md")
    else:
        print(
            f"OK   {len(features)} features, {len(routes)} routes "
            f"({len(proxy_routes)} proxy + {len(runtime_routes)} runtime), "
            f"{len(commands)} CLI commands covered."
        )

    if not args.check:
        (REPO / "docs/COVERAGE.md").write_text(report, encoding="utf-8")
        print("Wrote docs/COVERAGE.md")

    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
