#!/usr/bin/env python3
"""Regression tests for `scripts/coverage-audit.py` (UNX-DOC-04).

Purpose:
    Pins two bugs found by the master roadmap review on 2026-11-28:
    1. The feature-table parser split cells at every `|`, so the F-18 row,
       whose description holds the math `$\\sum |W_{ij}|$`, showed its
       milestone as `W_{ij}` instead of `M3`.
    2. The matrix depended on untracked build output and on the file-system
       walk order, so a fresh run did not reproduce the committed file.
Inputs:   the repository's own `PROJECT.md` and `docs/COVERAGE.md`.
Outputs:  standard `unittest` pass/fail status.
Trust boundary: repository files only; the audit script is loaded by path.
Security controls:
    - The script under test is imported from a fixed repository path with
      `importlib`, never from the current directory (CWE-427).
    - Pure string checks; no network, no writes.
Dependencies: Python 3.9+ standard library only.
"""

import importlib.util
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_audit():
    """Load `scripts/coverage-audit.py` as a module (its name has a dash)."""
    spec = importlib.util.spec_from_file_location(
        "coverage_audit", REPO_ROOT / "scripts" / "coverage-audit.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestCoverageAudit(unittest.TestCase):
    """Cell splitting and the reproducibility of the feature matrix."""

    @classmethod
    def setUpClass(cls):
        cls.audit = load_audit()

    def test_pipe_inside_math_code_and_escape_stays_in_the_cell(self):
        split = self.audit.split_table_cells
        self.assertEqual(split("| a | b |"), ["a", "b"])
        self.assertEqual(split("| F-18 | t | $\\sum |W_{ij}|$ x | M3 | r |"),
                         ["F-18", "t", "$\\sum |W_{ij}|$ x", "M3", "r"])
        self.assertEqual(split("| `a|b` | c |"), ["`a|b`", "c"])
        self.assertEqual(split("| a \\| b | c |"), ["a | b", "c"])
        # An empty inner cell is kept, only the outer borders are dropped.
        self.assertEqual(split("| a |  | c |"), ["a", "", "c"])

    def test_every_feature_has_a_milestone_parsed_from_its_own_cell(self):
        rows = {r["id"]: r for r in self.audit.feature_table()}
        self.assertEqual(rows["F-18"]["milestone"], "M3")
        for fid, row in rows.items():
            self.assertRegex(row["milestone"], r"^(M\d|UNX-P\d)", f"{fid}: {row['milestone']!r}")

    def test_files_are_tracked_and_in_a_stable_order(self):
        if self.audit.TRACKED is None:
            self.skipTest("git is not available")
        files = self.audit.iter_files(["docs"], (".md",))
        self.assertTrue(files)
        self.assertTrue(all(p in self.audit.TRACKED for p in files))
        self.assertEqual(files, sorted(files))
        self.assertEqual(files, self.audit.iter_files(["docs"], (".md",)))

    def test_committed_matrix_shows_the_f18_milestone(self):
        text = (REPO_ROOT / "docs" / "COVERAGE.md").read_text(encoding="utf-8")
        line = next(l for l in text.splitlines() if l.startswith("| F-18 |"))
        self.assertIn("| M3 |", line)


if __name__ == "__main__":
    unittest.main()
