#!/usr/bin/env python3
"""Unit tests for scripts/research/nbs_fetch_vendor.py (NBS-22).

Purpose: the fetcher's URL rule is its SSRF guard (CWE-918): only https URLs with a
public-looking host name, no IP literal, user info, port or internal suffix.
Security: no network access; only url_ok() and the redirect rule are exercised.
Dependencies: Python standard library (unittest).
Usage: python3 -I scripts/research/test_nbs_fetch_vendor.py
"""
import os
import sys
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nbs_fetch_vendor as f  # noqa: E402


class UrlRule(unittest.TestCase):
    def test_accepts_public_https_names(self):
        self.assertTrue(f.url_ok("https://huggingface.co/deepseek-ai/DeepSeek-R1/resolve/abc/README.md"))

    def test_refuses_ssrf_shapes(self):
        for u in ["http://huggingface.co/x", "https://127.0.0.1/x", "https://[::1]/x",
                  "https://localhost/x", "https://a.localhost/x", "https://u@h.org/x",
                  "https://u:p@h.org/x", "https://h.org:8443/x", "https://intranet/x",
                  "https://a.internal/x", "https://printer.local/x", "file:///etc/passwd",
                  "ftp://h.org/x", "", "https://"]:
            self.assertFalse(f.url_ok(u), u)


class Redirects(unittest.TestCase):
    def _hop(self, new):
        h = f.SameHostRedirect("huggingface.co")
        req = urllib.request.Request("https://huggingface.co/a")
        return h.redirect_request(req, None, 302, "Found", {}, new)

    def test_same_host_https_followed(self):
        self.assertIsNotNone(self._hop("https://huggingface.co/b"))
        self.assertIsNotNone(self._hop("/relative"))

    def test_cross_host_or_http_refused(self):
        for new in ["https://evil.example/b", "http://huggingface.co/b", "https://169.254.169.254/x"]:
            with self.assertRaises(urllib.error.HTTPError):
                self._hop(new)


if __name__ == "__main__":
    unittest.main()
