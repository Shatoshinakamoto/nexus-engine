#!/usr/bin/env python3
"""Tests for scripts/upstream/artex_upstream.py against a local throw-away git repo (no network).

Covers: up-to-date status, new-commit detection (exit 1), LICENSE-change detection (exit 3), the commit-id
allow-list on `pin` (exit 2), control-character stripping of untrusted commit subjects, and that the committed
third_party/artex.UPSTREAM.json is well-formed with the keys the isolation boundary relies on.
Run: python3 -I -m unittest discover -s scripts/upstream
"""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artex_upstream as au  # noqa: E402

_GIT_ENV = {**au.ENV, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def run(args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=_GIT_ENV)


class ArtexUpstreamTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.up = self.tmp / "up"
        self.up.mkdir()
        run(["init", "-q", "-b", "main"], self.up)
        (self.up / "LICENSE").write_text("AGPL-3.0 body\n")
        (self.up / "agent").mkdir()
        (self.up / "agent" / "run.go").write_text("package agent\n")
        run(["add", "-A"], self.up)
        run(["commit", "-q", "-m", "first"], self.up)
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.up,
                                   capture_output=True, text=True).stdout.strip()
        self.lic = __import__("hashlib").sha256(b"AGPL-3.0 body\n").hexdigest()
        self.pin = self.tmp / "pin.json"
        self._write_pin(self.base, self.lic)
        # Redirect the module's constants at the isolated fake upstream + pin.
        self._orig_url, self._orig_pin = au.UPSTREAM_URL, au.PIN_FILE
        au.UPSTREAM_URL = str(self.up)
        au.PIN_FILE = self.pin

    def tearDown(self):
        au.UPSTREAM_URL, au.PIN_FILE = self._orig_url, self._orig_pin

    def _write_pin(self, commit, lic):
        self.pin.write_text(json.dumps({
            "schema": "nexus-upstream-pin/v1", "name": "artex", "commit": commit,
            "licence": "AGPL-3.0-only", "licence_files": {"LICENSE": lic},
        }))

    def test_up_to_date(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = au.cmd_status(as_json=False)
        self.assertEqual(rc, 0)
        self.assertIn("up to date", buf.getvalue())

    def test_new_commit_detected(self):
        (self.up / "agent" / "run.go").write_text("package agent // v2\n")
        run(["commit", "-aqm", "second"], self.up)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = au.cmd_status(as_json=False)
        self.assertEqual(rc, 1)  # new commits since the pin
        self.assertIn("new commit", buf.getvalue())

    def test_licence_change_is_exit_3(self):
        (self.up / "LICENSE").write_text("DIFFERENT LICENCE\n")
        run(["commit", "-aqm", "relicense"], self.up)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = au.cmd_status(as_json=False)
        self.assertEqual(rc, 3)  # LICENSE changed -> must be reviewed
        self.assertIn("LICENSE CHANGED", buf.getvalue())

    def test_pin_rejects_bad_commit(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = au.cmd_pin(commit="not-a-sha", as_json=False)
        self.assertEqual(rc, 2)
        self.assertIn("40-hex", err.getvalue())

    def test_pin_refuses_across_licence_change(self):
        (self.up / "LICENSE").write_text("DIFFERENT LICENCE\n")
        run(["commit", "-aqm", "relicense"], self.up)
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.up,
                              capture_output=True, text=True).stdout.strip()
        err = io.StringIO()
        with redirect_stderr(err):
            rc = au.cmd_pin(commit=head, as_json=False)
        self.assertEqual(rc, 3)  # refuse to move the pin silently over a licence change

    def test_sanitize_strips_control_chars(self):
        self.assertEqual(au._sanitize("a\x07b\x1bc"), "abc")
        self.assertEqual(au._sanitize("keep\nnewline"), "keep\nnewline")

    def test_committed_pin_record_is_well_formed(self):
        real = json.loads((au._orig_pin if hasattr(au, "_orig_pin") else self._orig_pin).read_text())
        self.assertEqual(real["schema"], "nexus-upstream-pin/v1")
        self.assertEqual(real["licence"], "AGPL-3.0-only")
        self.assertRegex(real["commit"], r"^[0-9a-f]{40}$")
        self.assertIn("LICENSE", real["licence_files"])
        # The isolation boundary must be recorded and must say ARTEX is not vendored/linked.
        iso = real["isolation"]
        self.assertFalse(iso["vendored"])
        self.assertFalse(iso["linked_or_compiled"])


if __name__ == "__main__":
    unittest.main()
