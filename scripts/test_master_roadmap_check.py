#!/usr/bin/env python3
"""Unit tests for scripts/master-roadmap-check.py (TEST TOOLING, no network, no Docker).

Covers the two rules a build check must never get wrong (SECURITY):
  * `corpus()` excludes Claude Code git worktrees (under `.claude/worktrees/`) because they are
    throwaway checkouts of the same documents. Without the exclusion a check reports ~10,000
    unfixable "not linked from the roadmap" findings that train people to ignore it (NIST SSDF
    RV.1.2 - verification must be readable and meaningful; CWE-400).
  * the exclusion is deliberately narrow: a *legitimate* file whose path merely contains
    `.claude` (e.g. `docs/.claude-notes/index.md`) is still part of the corpus and must be linked.
Run: python3 -I scripts/test_master_roadmap_check.py
"""
from __future__ import annotations

import importlib.util
import io
import contextlib
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("master-roadmap-check.py")
SPEC = importlib.util.spec_from_file_location("master_roadmap_check", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load master-roadmap-check.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class CorpusExcludesWorktrees(unittest.TestCase):
    def _setup(self, tmp: Path):
        """Build a minimal fake repo: an index (in docs/roadmap/), a PROJECT ledger and docs in docs/."""
        index = tmp / "docs" / "roadmap"
        index.mkdir(parents=True)
        # The index lives in docs/roadmap/, so ../ reaches docs/ (one level up), where the
        # linked documents live. (A root-level file would need ../../.)
        (index / "MASTER-UNIFIED-ROADMAP.md").write_text(
            "# Index\n\nSee [a](../a.md) and [b](../b.md) and [legit](../.claude-notes/index.md).\n",
            encoding="utf-8",
        )
        (tmp / "PROJECT.md").write_text("| F-01 | x |\n", encoding="utf-8")
        (tmp / "docs" / "a.md").write_text("a", encoding="utf-8")
        (tmp / "docs" / "b.md").write_text("b", encoding="utf-8")
        # c.md exists in docs/ but is NOT linked: the check must report it (both directions).
        (tmp / "docs" / "c.md").write_text("c", encoding="utf-8")
        # A legitimate .claude-prefixed path that IS linked: must stay in the corpus.
        legit = tmp / "docs" / ".claude-notes"
        legit.mkdir()
        (legit / "index.md").write_text("legit", encoding="utf-8")

    def test_excludes_claude_worktrees(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            self._setup(tmp)
            # A worktree checkout of the same documents must not be in the corpus.
            wt = tmp / ".claude" / "worktrees" / "session1"
            (wt / "docs" / "roadmap").mkdir(parents=True)
            (wt / "docs" / "roadmap" / "MASTER-UNIFIED-ROADMAP.md").write_text("wt", encoding="utf-8")
            (wt / "extra.md").write_text("extra", encoding="utf-8")
            rel = {p.as_posix() for p in M.corpus(tmp)}
            self.assertNotIn(".claude/worktrees/session1/extra.md", rel)
            self.assertNotIn(".claude/worktrees/session1/docs/roadmap/MASTER-UNIFIED-ROADMAP.md", rel)

    def test_keeps_legitimate_claude_prefixed_path(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            self._setup(tmp)
            rel = {p.as_posix() for p in M.corpus(tmp)}
            # `.claude-notes` (hyphen, not the `worktrees` segment) is a legitimate doc.
            self.assertIn("docs/.claude-notes/index.md", rel)

    def test_worktree_still_reported_if_linked_but_excluded(self):
        # The excluded path must not be linked either, or the check would flag it as
        # "roadmap links a file excluded from the corpus".
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            self._setup(tmp)
            index = tmp / "docs" / "roadmap" / "MASTER-UNIFIED-ROADMAP.md"
            index.write_text(
                "# Index\n\nSee [a](../a.md) [b](../b.md) "
                "[legit](../.claude-notes/index.md) and "
                "[wt](../../.claude/worktrees/session1/extra.md).\n",
                encoding="utf-8",
            )
            findings = M.run_checks(tmp)
            # The worktree link points outside the corpus; the check must flag it
            # (as a broken/extra link), so an excluded path is never silently
            # accepted as linked.
            self.assertTrue(any("worktrees" in f or "excluded" in f or "broken" in f
                                for f in findings),
                            f"expected the worktree link to be flagged, got: {findings}")
            # And the legitimately-linked .claude-notes path must NOT be flagged.
            self.assertFalse(any(".claude-notes" in f for f in findings),
                             f"the legitimate .claude-notes doc was wrongly flagged: {findings}")


class CorpusExcludesVendoredAndFixtures(unittest.TestCase):
    """2026-12-12: vendored upstream copies and test fixtures are data, not roadmap documents."""

    def test_third_party_and_fixtures_are_excluded_narrowly(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            files = [
                "third_party/fast-anything/README.md",      # vendored upstream: excluded
                "crates/x/tests/fixtures/docconv/source.md",  # test input: excluded
                "docs/third_party.md",                        # a NEXUS page named like it: kept
                "docs/tests/fixtures.md",                     # not inside a fixtures folder: kept
                "crates/x/third_party/notes.md",              # third_party only excluded at the top: kept
                "third_party/README.md",                      # NEXUS's own index of vendored code: kept
            ]
            for f in files:
                (tmp / f).parent.mkdir(parents=True, exist_ok=True)
                (tmp / f).write_text("x", encoding="utf-8")
            rel = {p.as_posix() for p in M.corpus(tmp)}
            self.assertNotIn("third_party/fast-anything/README.md", rel)
            self.assertNotIn("crates/x/tests/fixtures/docconv/source.md", rel)
            for kept in ("docs/third_party.md", "docs/tests/fixtures.md", "crates/x/third_party/notes.md",
                         "third_party/README.md"):
                self.assertIn(kept, rel)

    def test_optional_files_may_still_be_linked(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "docs" / "roadmap").mkdir(parents=True)
            (tmp / "PROJECT.md").write_text("| F-01 | x |\n", encoding="utf-8")
            fx = tmp / "crates" / "x" / "tests" / "fixtures" / "c2pa"
            fx.mkdir(parents=True)
            (fx / "README.md").write_text("fixture notes", encoding="utf-8")
            (tmp / "docs" / "roadmap" / "MASTER-UNIFIED-ROADMAP.md").write_text(
                "[fx](../../crates/x/tests/fixtures/c2pa/README.md) [ledger](../../PROJECT.md)\n", encoding="utf-8")
            self.assertEqual(M.run_checks(tmp), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)