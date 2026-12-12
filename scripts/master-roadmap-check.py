#!/usr/bin/env python3
"""Check the NEXUS Master Unified Roadmap index against the repository.

Purpose:
    docs/roadmap/MASTER-UNIFIED-ROADMAP.md is the single index of every planning,
    specification, ledger and reference document in the repository. This script keeps
    that claim true. It fails when:
      1. a Markdown file outside `HistoryTest/` (and outside generated/build folders) is
         not linked from the master roadmap, or the roadmap links a file that does not
         exist (both directions of the file index),
      2. any link on the master roadmap is broken (relative links must resolve),
      3. any link on the master roadmap points into `HistoryTest/` (the historical
         corpus is deliberately not part of this roadmap; plan acceptance criterion),
      4. a feature id `F-NN` appears on the master roadmap that the ledger in PROJECT.md
         does not register (ids are assigned by the ledger, not invented in prose).
Inputs:   the repository root (default: this script's repository).
Outputs:  one FIND line per problem, a final PASS/FAIL summary; exit 0/1.
Trust boundary: reads only files inside the repository root (CWE-22 confinement).
Security: read-only; no network, no subprocess; Python standard library only.
Usage:    python3 -I scripts/master-roadmap-check.py [REPO_ROOT]
Dependencies: none beyond Python 3.9+.
"""
import pathlib
import re
import sys

# Folder names never part of the document corpus (build artifacts, dependencies, VCS).
PRUNE_DIRS = {".git", "node_modules", "target", "dist", "build", "coverage", ".venv", "__pycache__"}
# The index itself is not required to link itself.
INDEX = pathlib.Path("docs/roadmap/MASTER-UNIFIED-ROADMAP.md")
# Links like `[text](target)`; the fragment part (#...) is not a file name.
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
# Feature ids `F-01`..`F-99` as used across the ledger.
FID_RE = re.compile(r"\bF-(\d{2})\b")
# Row shape of the feature ledger table in PROJECT.md: `| F-01 | ...`.
LEDGER_ROW_RE = re.compile(r"^\s*\|\s*F-(\d{2})\s*\|", re.MULTILINE)


def optional(rel: pathlib.Path) -> bool:
    """True for Markdown files the roadmap MAY link but need not (2026-12-12).

    - `third_party/<project>/...`: vendored upstream projects (e.g. the fast-anything fork kept
      byte-identical to its upstream, NTI-19, pinned by a SHA-256 manifest). They are other
      projects' documents; editing them to add links would break the byte-identical check.
      `third_party/README.md` itself (NEXUS's own index of vendored code) is still required.
    - any `tests/fixtures/...` file: test input data (e.g. the NTI-45 converter ground truth),
      not a plan. A fixture folder's README may still be linked from the roadmap.
    """
    parts = rel.parts
    if len(parts) >= 3 and parts[0] == "third_party":
        return True
    return any(parts[i] == "tests" and parts[i + 1] == "fixtures" for i in range(len(parts) - 1))


def corpus(root: pathlib.Path) -> set[pathlib.Path]:
    """Every Markdown file in the repository that the roadmap must link, as repo-relative paths.

    Claude Code's git worktrees live under `.claude/worktrees/` and are not part of the
    document corpus: they are throwaway checkouts of the same documents, so counting them
    would make the check fail with 9,000+ identical "not linked" findings that never go away.
    They are excluded from the corpus and from the linked set alike.

    Also excluded (2026-12-12): files under `third_party/<project>/` (vendored upstream
    projects, kept byte-identical to upstream) and under any `tests/fixtures/` folder (test
    input data); see `optional`. They may still be linked. Both exclusions are narrow:
    `third_party/README.md`, `docs/third_party.md` or `docs/tests/fixtures.md` stay in the corpus.
    """
    found: set[pathlib.Path] = set()
    for p in root.rglob("*.md"):
        rel = p.relative_to(root)
        if any(part in PRUNE_DIRS for part in rel.parts):
            continue
        # Claude Code worktrees are checkouts, not project documents.
        if ".claude" in rel.parts and "worktrees" in rel.parts:
            continue
        # `HistoryTest/` at any depth is the excluded historical corpus.
        if any(part == "HistoryTest" for part in rel.parts):
            continue
        # Vendored upstream copies and test fixtures need no link (see `optional`).
        if optional(rel):
            continue
        if rel == INDEX:
            continue
        found.add(rel)
    return found


def run_checks(root: pathlib.Path) -> list[str]:
    findings: list[str] = []
    index_path = root / INDEX
    if not index_path.exists():
        return [f"FIND: missing index file {INDEX.as_posix()}"]

    text = index_path.read_text(encoding="utf-8", errors="replace")

    # Resolve every link on the index from the index file's own folder.
    linked: set[pathlib.Path] = set()
    for m in LINK_RE.finditer(text):
        target = m.group(1).strip()
        if "://" in target or target.startswith(("mailto:", "#")):
            continue
        resolved = (index_path.parent / target).resolve()
        try:
            rel = resolved.relative_to(root.resolve())
        except ValueError:
            findings.append(f"FIND: link escapes the repository: {target}")
            continue
        if any(part == "HistoryTest" for part in rel.parts):
            findings.append(f"FIND: roadmap links into HistoryTest/ (forbidden): {target}")
            continue
        if not resolved.exists():
            findings.append(f"FIND: broken link on the roadmap: {target}")
            continue
        linked.add(rel)

    # 1. Both directions of the index.
    have = corpus(root)
    missing = sorted(have - linked)
    for rel in missing:
        findings.append(f"FIND: not linked from the roadmap: {rel.as_posix()}")
    extra = sorted(p for p in linked - have if p.suffix == ".md" and not optional(p))
    for rel in extra:
        findings.append(f"FIND: roadmap links a Markdown file that is excluded from the corpus: {rel.as_posix()}")

    # 4. Feature ids must be registered in the PROJECT.md ledger.
    ledger_ids = {int(n) for n in LEDGER_ROW_RE.findall((root / "PROJECT.md").read_text(encoding="utf-8", errors="replace"))}
    for n in sorted({int(x) for x in FID_RE.findall(text)}):
        if n not in ledger_ids:
            findings.append(f"FIND: roadmap cites unregistered feature id F-{n:02d} (assign it in PROJECT.md or drop the id)")

    return findings


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print("usage: master-roadmap-check.py [REPO_ROOT]\n\nCheck that the master roadmap index links every Markdown document. Exit 0 = pass, 1 = findings.")
        return 0
    root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    findings = run_checks(root)
    total = len(corpus(root))
    for f in findings:
        print(f)
    if findings:
        print(f"FAIL: master-roadmap-check: {len(findings)} problem(s); corpus={total} files")
        return 1
    print(f"PASS: master-roadmap-check: {total}/{total} non-HistoryTest Markdown files linked, no broken links, no HistoryTest links, no unregistered F-ids")
    return 0


if __name__ == "__main__":
    sys.exit(main())
