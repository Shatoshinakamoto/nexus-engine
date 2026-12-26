#!/usr/bin/env python3
"""Derive a status for every PAR/BR/DR row of the universal-nxm parity map (page 07).

Purpose: page 07 lists 181 requirements (PAR-*, BR-*, DR-*) with no status column; the work
that delivers them is tracked as tasks on page 09. This script derives each requirement's
state from those tasks and writes the generated page
`docs/roadmap/universal-nxm/07-parity-status.md`, which the master roadmap census reads.

Rules (mechanical and stated on the generated page):
- BR-nn: the tasks named in its "Tasks on page 09" cell (ranges such as `UNX-FMT-03` to
  `UNX-FMT-05` are expanded). All tasks claim done -> claims-done; any task partial or
  missing -> partial; no task named -> unmarked.
- DR-nn: handed over by the UNX-DSK task that names it (ranges expanded). claims-done needs
  that task to claim done AND at least one desktop source file AND one desktop test file
  (claude-ui/src, claude-ui/tests, claude-rust) that cite the id; handed over without
  code that cites it -> partial; no handover task -> unmarked.
- PAR-Xn: the BR and DR rows whose "From rows" cell names Xn. All of them claim done ->
  claims-done; any partial -> partial; none -> unmarked. A row that no BR or DR row names, because
  the map says in its Phase cell that it is done, is claims-done when BUILT names a test file for
  it and that file exists.
"claims-done" is the source's own claim, never independent verification (only reviewed rows
in scripts/master-roadmap-inventory.py are that).

Inputs: repository Markdown and source files (trusted, read-only). Output: one generated
Markdown page; `--check` compares instead of writing (exit 1 when stale).

Security: reads only files inside the repository, never follows symlinks out of it
(CWE-22, CWE-59); bounded file sizes (CWE-400); no network, no subprocess.

Dependencies: Python 3 standard library only.
"""
from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE07 = ROOT / "docs/roadmap/universal-nxm/07-nexus-parity-map.md"
PAGE09 = ROOT / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
OUT = ROOT / "docs/roadmap/universal-nxm/07-parity-status.md"
CODE_DIRS = ["claude-ui/src", "claude-rust"]
TEST_DIRS = ["claude-ui/tests", "claude-rust/core/tests", "claude-rust/parity"]
MAX_FILE = 4 * 1024 * 1024
TASK = re.compile(r"`(UNX-[A-Z]+-\d+)`(?:\s+to\s+`(UNX-[A-Z]+-\d+)`)?")
DR_REF = re.compile(r"`?DR-(\d+)`?(?:\s*(?:to|\.\.|-|–)\s*`?DR-(\d+)`?)?")


# Rows the map marks done and no BR or DR row names, with the test that proves each (checked 2026-12-26).
BUILT = {
    "PAR-B1": "crates/nexus-runtime/tests/fourth_mode_xiv_api.rs",
    "PAR-D1": "packages/mcp-gateway/tests/schema-pins.test.ts",
    "PAR-D5": "claude-rust/core/src/web.rs",
}


def load_inventory():
    """Import the census script (file name has hyphens) to reuse its row regex and state rule."""
    spec = importlib.util.spec_from_file_location("inv", ROOT / "scripts/master-roadmap-inventory.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["inv"] = mod  # dataclasses look the module up by name
    spec.loader.exec_module(mod)
    return mod


def task_states(inv) -> dict[str, str]:
    """Map every page-09 task id to its census state (source-claims-done / source-partial / ...)."""
    out = {}
    for line in PAGE09.read_text(encoding="utf-8").splitlines():
        m = inv.UNX_ROW.match(line)
        if m:
            out[m.group(1)] = inv.unx_state(m.group(5))[0]
    return out


def expand(first: str, last: str | None) -> list[str]:
    """Expand `UNX-FMT-03` to `UNX-FMT-05` into the three ids (same prefix only)."""
    if not last:
        return [first]
    pa, na = first.rsplit("-", 1)
    pb, nb = last.rsplit("-", 1)
    if pa != pb or int(nb) < int(na) or int(nb) - int(na) > 50:
        return [first, last]
    return [f"{pa}-{n:0{len(na)}d}" for n in range(int(na), int(nb) + 1)]


def table_rows(prefix: str) -> list[list[str]]:
    """Cells of every page-07 table row whose id starts with `prefix`."""
    rows = []
    for line in PAGE07.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"| `{prefix}"):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows


def code_citations() -> tuple[set[int], set[int]]:
    """DR numbers cited in desktop source files and in desktop test files."""
    def scan(dirs: list[str]) -> set[int]:
        found: set[int] = set()
        for d in dirs:
            base = ROOT / d
            if not base.is_dir():
                continue
            for p in base.rglob("*"):
                # SECURITY: skip symlinks and big files; stay inside the repository (CWE-59, CWE-400).
                if p.is_symlink() or not p.is_file() or p.suffix not in {".ts", ".tsx", ".rs", ".mjs", ".js"}:
                    continue
                if "node_modules" in p.parts or "target" in p.parts or p.stat().st_size > MAX_FILE:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
                for m in DR_REF.finditer(text):
                    a = int(m.group(1)); b = int(m.group(2) or a)
                    if 0 < a <= b <= a + 60:
                        found.update(range(a, b + 1))
        return found
    return scan(CODE_DIRS), scan(TEST_DIRS)


def combine(states: list[str]) -> str:
    """All claims-done -> claims-done; empty -> unmarked; otherwise partial."""
    if not states:
        return "source-unmarked"
    return "source-claims-done" if all(s == "source-claims-done" for s in states) else "source-partial"


def derive() -> dict[str, tuple[str, str]]:
    """Return {row id: (state, basis text)} for every PAR/BR/DR row."""
    inv = load_inventory()
    tasks = task_states(inv)
    result: dict[str, tuple[str, str]] = {}
    from_rows: dict[str, list[str]] = {}
    for cells in table_rows("BR-"):
        rid = cells[0].strip("`")
        ids = [t for m in TASK.finditer(cells[4]) for t in expand(m.group(1), m.group(2))]
        st = [tasks.get(t, "missing") for t in ids]
        open_ids = [t for t, s in zip(ids, st) if s != "source-claims-done"]
        basis = f"tasks {', '.join(ids)}" + (f"; open: {', '.join(open_ids)}" if open_ids else "") if ids else "no page-09 task named"
        result[rid] = (combine(st) if ids else "source-unmarked", basis)
        for r in re.findall(r"\b([A-L]\d+)\b", cells[2]):
            from_rows.setdefault(r, []).append(rid)
    # DR handover tasks: UNX-DSK rows name their DR ids in the title/detail.
    handover: dict[int, str] = {}
    for line in PAGE09.read_text(encoding="utf-8").splitlines():
        m = inv.UNX_ROW.match(line)
        if m and m.group(1).startswith("UNX-DSK-"):
            for d in DR_REF.finditer(m.group(2)):
                a = int(d.group(1)); b = int(d.group(2) or a)
                for n in range(a, b + 1):
                    handover.setdefault(n, m.group(1))
    in_code, in_tests = code_citations()
    for cells in table_rows("DR-"):
        rid = cells[0].strip("`"); n = int(rid.split("-")[1])
        task = handover.get(n)
        if task is None:
            result[rid] = ("source-unmarked", "no UNX-DSK handover task names it")
        else:
            handed = tasks.get(task) == "source-claims-done"
            coded = n in in_code and n in in_tests
            state = "source-claims-done" if handed and coded else "source-partial"
            basis = f"handover {task} ({'claims done' if handed else 'partial'}); desktop code cites it: " \
                    f"{'yes' if n in in_code else 'no'}; desktop tests cite it: {'yes' if n in in_tests else 'no'}"
            result[rid] = (state, basis)
        for r in re.findall(r"\b([A-L]\d+)\b", cells[3]):
            from_rows.setdefault(r, []).append(rid)
    for cells in table_rows("PAR-"):
        rid = cells[0].strip("`"); key = rid.split("-", 1)[1]
        deps = from_rows.get(key, [])
        st = [result[d][0] for d in deps]
        open_ids = [d for d, s in zip(deps, st) if s != "source-claims-done"]
        basis = (f"from {', '.join(deps)}" + (f"; open: {', '.join(open_ids)}" if open_ids else "")) if deps \
            else "no BR or DR row cites it"
        state = combine(st)
        test = BUILT.get(rid)
        # The map's own "done" is not enough: a test must be named here and still be in the tree.
        if not deps and cells[6] == "done" and test and (ROOT / test).is_file():
            state, basis = "source-claims-done", f"the map marks it done; test: `{test}`"
        result[rid] = (state, basis)
    return result


def render(res: dict[str, tuple[str, str]]) -> str:
    """The generated Markdown page."""
    order = lambda k: (k.split("-")[0], int(re.sub(r"\D", "", k.split("-", 1)[1]) or 0), k)  # noqa: E731
    counts: dict[str, int] = {}
    for s, _ in res.values():
        counts[s] = counts.get(s, 0) + 1
    lines = ["# 07a. Parity map status (generated)", "",
             "Generated by `python3 -I scripts/unx-parity-status.py`; do not edit by hand. The rules are in the",
             "script header: BR rows take the state of the page-09 tasks they name, DR rows need a handover task",
             "that claims done plus desktop code and tests that cite the id, PAR rows take the state of the BR and",
             "DR rows that cite them. `claims-done` is the source's own claim, not independent verification.", "",
             "Totals: " + ", ".join(f"{k.replace('source-', '')} {v}" for k, v in sorted(counts.items())), "",
             "| Id | Derived state | Basis |", "|---|---|---|"]
    for k in sorted(res, key=order):
        s, b = res[k]
        lines.append(f"| `{k}` | {s.replace('source-', '')} | {b} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    """Write the page, or with --check report whether it is current."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    text = render(derive())
    if a.check:
        ok = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("parity status is current" if ok else "parity status is stale; run scripts/unx-parity-status.py")
        return 0 if ok else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
