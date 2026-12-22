# =============================================================================
# File: scripts/bench/test_nbs_judge_run.py
# Purpose: unit tests of the NBS-13 judge driver's endpoint allow-list (CWE-918) and item-id rule (CWE-22).
# Security: covers plain-http to non-loopback hosts, file/other schemes, and path-like item ids.
# Dependencies: Python 3 standard library (unittest).
# =============================================================================
"""Tests for scripts/bench/nbs_judge_run.py."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nbs_judge_run as j  # noqa: E402


class EndpointTests(unittest.TestCase):
    def test_allow_list(self):
        self.assertTrue(j.endpoint_ok("http://127.0.0.1:11520"))
        self.assertTrue(j.endpoint_ok("http://localhost:8080/"))
        self.assertTrue(j.endpoint_ok("https://judge.example.org"))
        for bad in ("http://10.0.0.5:11520", "http://example.org", "file:///etc/passwd", "ftp://127.0.0.1",
                    "http://127.0.0.1.evil.example", "https://"):
            self.assertFalse(j.endpoint_ok(bad), bad)

    def test_item_ids(self):
        self.assertTrue(j.ID_RE.match("gsm8k-test-0001"))
        for bad in ("../x", "a/b", "A", "", "x" * 97):
            self.assertFalse(j.ID_RE.match(bad), bad)


if __name__ == "__main__":
    unittest.main()
