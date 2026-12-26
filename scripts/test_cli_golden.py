#!/usr/bin/env python3
"""Unit tests for scripts/cli_golden.py (TEST TOOLING; no built program and no network needed).

Covers: a difference, a failed program and a missing program are errors, never a silent pass (CWE-636); every case has
its committed file and every committed file has its case; programs are taken only from the named folders (CWE-427).
Run: python3 -I scripts/test_cli_golden.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).with_name("cli_golden.py")
SPEC = importlib.util.spec_from_file_location("cli_golden", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load cli_golden.py")
G = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(G)


@unittest.skipIf(os.name == "nt", "the stand-in programs are shell scripts")
class Golden(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / G.GOLDEN).mkdir(parents=True)
        for patch in (mock.patch.object(G, "ROOT", self.root), mock.patch.object(G, "CASES", {"one": ("tool", ["a b"])})):
            patch.start()
            self.addCleanup(patch.stop)
        self.golden = self.root / G.GOLDEN / "one.expected"

    def tool(self, body: str) -> None:
        exe = self.root / "tool"
        exe.write_text("#!/bin/sh\n" + body + "\n")
        exe.chmod(0o755)

    def go(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return G.main(["--bins", str(self.root), *argv]), out.getvalue()

    def test_write_then_compare_then_difference(self) -> None:
        self.tool('echo "got $1"')
        self.assertEqual(self.go()[0], 1)  # no golden yet
        self.assertEqual(self.go("--write")[0], 0)
        self.assertEqual(self.golden.read_bytes(), b"got a b\n")
        self.assertEqual(self.go()[0], 0)
        self.tool("echo other")
        rc, out = self.go()
        self.assertEqual(rc, 1)
        self.assertIn("-got a b", out)
        self.assertIn("+other", out)

    def test_failed_and_missing_programs_are_errors(self) -> None:
        self.golden.write_text("x\n")
        self.assertEqual(self.go()[0], 2)
        self.tool("echo x; echo why >&2; exit 3")
        rc, out = self.go("--write")
        self.assertEqual(rc, 1)
        self.assertIn("exit code 3: why", out)
        self.assertEqual(self.golden.read_text(), "x\n")  # a failed run never becomes the golden


class Files(unittest.TestCase):
    def test_every_case_has_its_file_and_the_other_way_round(self) -> None:
        have = {p.stem for p in (G.ROOT / G.GOLDEN).glob("*.expected")}
        self.assertEqual(have, set(G.CASES))


if __name__ == "__main__":
    unittest.main()
