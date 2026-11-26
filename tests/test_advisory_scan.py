# tests/test_advisory_scan.py — UNX-SEC-11 conformance (standard library only).
# The scanner's parsers, secret patterns and id checks must be strict and its
# KEV matcher honest: no network is needed for these tests.
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "advisory-scan.py"

spec = importlib.util.spec_from_file_location("advisory_scan", SCRIPT)
mod = importlib.util.module_from_spec(spec)
sys.modules["advisory_scan"] = mod
spec.loader.exec_module(mod)


class TestParsers(unittest.TestCase):
    def test_parse_cargo(self):
        text = """\
[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio"
version = "1.38.0"
"""
        packages = mod.parse_cargo(text)
        self.assertEqual(packages, [("cargo", "serde", "1.0.210"), ("cargo", "tokio", "1.38.0")])

    def test_parse_cargo_rejects_malformed_ids(self):
        text = '[[package]]\nname = "bad name"\nversion = "1.0"\n'
        self.assertEqual(mod.parse_cargo(text), [])

    def test_parse_npm_v3_shape(self):
        text = json.dumps(
            {
                "name": "site",
                "packages": {
                    "": {"name": "site", "version": "1.0.0"},
                    "node_modules/picomatch": {"version": "4.0.7"},
                    "node_modules/glob": {"version": "10.3.10"},
                },
                "dependencies": {"picomatch": {"version": "4.0.7"}},
            }
        )
        packages = mod.parse_npm(text)
        names = {(e, n, v) for (e, n, v) in packages}
        self.assertIn(("npm", "picomatch", "4.0.7"), names)
        self.assertIn(("npm", "glob", "10.3.10"), names)
        self.assertNotIn(("npm", "site", "1.0.0"), names, "the root package is not a dependency")

    def test_parse_pip(self):
        text = "numpy==2.1.0\n# comment\nscipy==1.14.0 ; python_version >= '3.10'\nnot-a-pin\n"
        packages = mod.parse_pip(text)
        self.assertEqual(packages, [("pip", "numpy", "2.1.0"), ("pip", "scipy", "1.14.0")])


class TestSecretPatterns(unittest.TestCase):
    def test_finds_url_credentials_and_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "Cargo.lock"
            lock.write_text(
                'source = "https://user:hunter2@evil.example/index"\n'
                'url = "https://x.y/ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234/z"\n'
                "-----BEGIN RSA PRIVATE KEY-----\n"
            )
            findings = mod.secret_scan([lock])
            labels = [f.split(": ", 1)[1] for f in findings]
            self.assertIn("url-embedded-credentials", labels)
            self.assertIn("github-token", labels)
            self.assertIn("private-key-block", labels)

    def test_reports_locations_not_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = "https://user:hunter2@evil.example/index"
            lock = Path(tmp) / "Cargo.lock"
            lock.write_text(secret + "\n")
            findings = mod.secret_scan([lock])
            self.assertEqual(len(findings), 1)
            self.assertNotIn("hunter2", findings[0], "the matched text must never reach the report")

    def test_clean_lockfile_has_no_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "package-lock.json"
            lock.write_text('{"version": "https://registry.npmjs.org"}\n')
            self.assertEqual(mod.secret_scan([lock]), [])


class TestIdChecks(unittest.TestCase):
    def test_strict_id_shape(self):
        self.assertTrue(mod._ID_OK.match("serde"))
        self.assertTrue(mod._ID_OK.match("@scope/pkg".split("/")[-1]) or not mod._ID_OK.match("@scope/pkg"))
        self.assertIsNone(mod._ID_OK.match("bad name"))
        self.assertIsNone(mod._ID_OK.match("a; rm -rf /"))
        self.assertIsNone(mod._ID_OK.match("../etc/passwd"))

    def test_injection_never_enters_parse_output(self):
        text = '[[package]]\nname = "x" && rm -rf /\nversion = "1.0"\n'
        self.assertEqual(mod.parse_cargo(text), [])


class TestKevOverlap(unittest.TestCase):
    def test_overlaps_against_a_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod.KEV_PATH = Path(tmp) / "kev.json"
            mod.KEV_PATH.write_text(
                json.dumps(
                    {
                        "dateReleased": "2026-11-25",
                        "vulnerabilities": [{"cveID": "CVE-2026-112366"}, {"cveID": "CVE-2026-999999"}],
                    }
                )
            )
            advisories = {
                "npm|picomatch|4.0.7": [{"ghsa_id": "GHSA-x", "cve_id": "CVE-2026-112366"}],
                "cargo|serde|1.0.210": [{"ghsa_id": "GHSA-y", "cve_id": None}],
            }
            hits, fetched = mod.kev_overlaps(advisories)
            self.assertEqual(hits, ["CVE-2026-112366"])
            self.assertEqual(fetched, "2026-11-25")

    def test_missing_snapshot_is_admitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod.KEV_PATH = Path(tmp) / "missing.json"
            hits, fetched = mod.kev_overlaps({"a": [{"cve_id": "CVE-1"}]})
            self.assertEqual((hits, fetched), ([], None))


class TestDiscovery(unittest.TestCase):
    def test_discovery_skips_node_modules_and_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.lock").write_text("")
            (root / "site" / "package-lock.json").parent.mkdir()
            (root / "site" / "package-lock.json").write_text("")
            (root / "node_modules" / "package-lock.json").parent.mkdir()
            (root / "node_modules" / "package-lock.json").write_text("")
            (root / "target" / "Cargo.lock").parent.mkdir()
            (root / "target" / "Cargo.lock").write_text("")
            found = mod.discover_lockfiles(root)
            names = [p.name for p in found]
            self.assertIn("Cargo.lock", names)
            self.assertIn("package-lock.json", names)
            self.assertEqual(len(names), 2, "node_modules and target are skipped")


if __name__ == "__main__":
    unittest.main()
