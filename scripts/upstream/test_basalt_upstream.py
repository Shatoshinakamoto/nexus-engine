#!/usr/bin/env python3
"""Tests for scripts/upstream/basalt_upstream.py against a local throw-away git repository (no network).

Covers: up-to-date status, per-item commit attribution, release notes, licence-change detection (exit 3), the
commit-id allow-list on `pin`, control-character stripping of untrusted commit subjects, and the pin rewrite.
Run: python3 -I -m unittest discover -s scripts/upstream
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import basalt_upstream as bu  # noqa: E402


def run(args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env={**bu.ENV, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})


class UpstreamTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.up = self.tmp / "up"
        self.up.mkdir()
        run(["init", "-q", "-b", "main"], self.up)
        (self.up / "LICENSE").write_text("MIT\n")
        (self.up / "src").mkdir()
        (self.up / "src" / "pool.cpp").write_text("a\n")
        run(["add", "-A"], self.up)
        run(["commit", "-q", "-m", "first"], self.up)
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.up, capture_output=True,
                                   text=True).stdout.strip()
        self.pin = self.tmp / "pin.json"
        self.pin.write_text(json.dumps({
            "commit": self.base, "branch": "main",
            "licence_files": {"LICENSE": hashlib.sha256(b"MIT\n").hexdigest()},
            "watch": {"BSL-5": ["src/pool.cpp"], "BSL-1": ["src/suffix.cpp"]},
            "release_notes": "docs/changelog/", "taken": []}))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def status(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = bu.cmd_status(argparse.Namespace(json=True), url=str(self.up), pin_path=self.pin)
        return code, json.loads(out.getvalue())

    def test_up_to_date(self):
        code, rep = self.status()
        self.assertEqual(code, 0)
        self.assertEqual(rep["behind"], 0)

    def test_new_commit_is_attributed_and_cleaned(self):
        (self.up / "src" / "pool.cpp").write_text("b\n")
        (self.up / "docs" / "changelog").mkdir(parents=True)
        (self.up / "docs" / "changelog" / "0.8.0.md").write_text("x\n")
        run(["add", "-A"], self.up)
        run(["commit", "-q", "-m", "pool: faster \x1b[31mclaim"], self.up)
        code, rep = self.status()
        self.assertEqual(code, 1)
        self.assertIn("BSL-5", rep["items"])
        self.assertNotIn("BSL-1", rep["items"])
        self.assertNotIn("\x1b", rep["items"]["BSL-5"][0])
        self.assertEqual(rep["release_notes"], ["docs/changelog/0.8.0.md"])

    def test_licence_change_exits_3_and_blocks_pin(self):
        (self.up / "LICENSE").write_text("changed\n")
        run(["commit", "-qam", "relicense"], self.up)
        code, rep = self.status()
        self.assertEqual(code, 3)
        self.assertEqual(rep["licence_changes"][0]["file"], "LICENSE")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(bu.cmd_pin(argparse.Namespace(commit=None), url=str(self.up), pin_path=self.pin), 3)

    def test_pin_rejects_bad_commit_and_moves_pin(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(bu.cmd_pin(argparse.Namespace(commit="HEAD; rm -rf /"), url=str(self.up),
                                        pin_path=self.pin), 2)
        (self.up / "src" / "pool.cpp").write_text("c\n")
        run(["commit", "-qam", "next"], self.up)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(bu.cmd_pin(argparse.Namespace(commit=None), url=str(self.up), pin_path=self.pin), 0)
        self.assertNotEqual(json.loads(self.pin.read_text())["commit"], self.base)


if __name__ == "__main__":
    unittest.main()
