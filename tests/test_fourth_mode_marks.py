#!/usr/bin/env python3
"""tests/test_fourth_mode_marks.py -- how a fourth-mode capability gets its mark (owner decision 2026-12-26).

Purpose: checks the rule in scripts/fourth_mode_cap_evidence.py (done needs evidence AND a shipped program that reaches
the capability) and that a damaged reach file is refused instead of turning into ticks.
Inputs: the repository's own scripts and the reach file; temporary files. No network.
Security: fail-closed parsing (CWE-20), no false completion claims (CWE-1059, NIST SSDF PW.8).
Dependencies: Python standard library.
"""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("cap_evidence", ROOT / "scripts/fourth_mode_cap_evidence.py")
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)


class Marks(unittest.TestCase):
    """The three marks and the reach file."""

    def test_done_needs_evidence_and_reach(self):
        """Reach alone gives nothing; evidence alone gives partial."""
        text = "1. [x] **`CAP-001` — a**\n2. [ ] **`CAP-002` — b**\n3. [~] **`CAP-003` — c**\n"
        new, changed = EVIDENCE.write_marks(text, EVIDENCE.MD_ENTRY, {1, 2}, {2, 3})
        self.assertEqual([line[3:6] for line in new.splitlines()], ["[~]", "[x]", "[ ]"])
        self.assertEqual(changed, 3)

    def load(self, data):
        """load_reach() on a temporary file."""
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "reach.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with mock.patch.object(EVIDENCE, "REACH_PATH", path):
                return EVIDENCE.load_reach()

    def test_ranges(self):
        """A range covers both ends."""
        got = self.load({"reached": {"CAP-009..CAP-011": "route"}, "partly": {"CAP-020": "half"}})
        self.assertEqual(got, ({9, 10, 11}, {20}))

    def test_damaged_files_are_refused(self):
        """A typing error must not become a tick."""
        for reached in (
            {"CAP-1": "too short"},
            {"CAP-011..CAP-009": "backwards"},
            {"CAP-001..CAP-99999": "past the end"},
            {"CAP-001": " "},
            {"CAP-020": "also partly"},
        ):
            with self.subTest(reached=reached), self.assertRaises(ValueError):
                self.load({"reached": reached, "partly": {"CAP-020": "half"}})

    def test_real_file(self):
        """The repository's own file is valid."""
        reached, partly = EVIDENCE.load_reach()
        self.assertTrue(reached and partly)


if __name__ == "__main__":
    unittest.main()
