# =============================================================================
# File: tests/test_check_local_http.py
# Purpose: Tests of scripts/check_local_http.py: the repository passes; new local code with a general client fails;
#          comments, tests and look-alikes do not count; a bad list is refused.
# Inputs: small source files in a temporary folder. Security: CWE-200, CWE-601, NIST SSDF PW.7. Test-only, no network.
# Run: python3 -m unittest tests.test_check_local_http
# =============================================================================
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_local_http.py"
spec = importlib.util.spec_from_file_location("check_local_http", SCRIPT)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class CheckLocalHttp(unittest.TestCase):
    def count(self, name: str, text: str) -> int:
        """Uses found in one file with this text."""
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / name
            path.write_text(text, encoding="utf-8")
            return check.uses(path)

    def test_the_repository_is_reviewed(self):
        out = subprocess.run([sys.executable, "-I", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(out.returncode, 0, out.stdout)

    def test_new_code_with_a_general_client_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            src = pathlib.Path(folder) / "crates" / "nexus-new" / "src"
            src.mkdir(parents=True)
            (src / "ask.rs").write_text("fn ask() {\n    let c = nexus_tls::http_client();\n}\n", encoding="utf-8")
            have = check.found(pathlib.Path(folder))
        self.assertEqual(have, {"crates/nexus-new/src/ask.rs": 1})
        self.assertEqual(len(check.problems(have, {})), 1)
        self.assertEqual(check.problems(have, have), [])
        # One more use in a reviewed file, and a use that has gone, are reported too.
        self.assertEqual(len(check.problems({"a": 2}, {"a": 1})), 1)
        self.assertEqual(len(check.problems({}, {"a": 1})), 1)

    def test_general_clients_are_found(self):
        for line in (
            "nexus_tls::http_client_builder()", "nexus_tls::http_get(url)", "reqwest::Client::new()",
            "reqwest::Client::builder()", "reqwest::blocking::get(u)", "reqwest::get(u)", "use reqwest::Client;",
            "use reqwest::{header, Client};", "ureq::Agent::config_builder()", 'ureq::post("u")', "ureq::agent()",
        ):
            self.assertEqual(self.count("a.rs", f"let x = {line}\n"), 1, line)
        for line in ("await fetch(url)", "https.request(o)", 'import x from "undici";', "globalThis.fetch(u)"):
            self.assertEqual(self.count("a.ts", f"{line}\n"), 1, line)

    def test_other_code_is_not_counted(self):
        rust = (
            "// nexus_tls::http_client()\n/// reqwest::Client::new()\n"
            "let c = nexus_tls::LocalClient::new(|b| b);\nlet d = OtherClient::new();\n"
            "#[cfg(test)]\nmod tests {\n    fn t() {\n        nexus_tls::http_client();\n    }\n}\n"
        )
        self.assertEqual(self.count("a.rs", rust), 0)
        # Code after a test module still counts.
        self.assertEqual(self.count("a.rs", rust + "fn f() { nexus_tls::http_client(); }\n"), 1)
        self.assertEqual(self.count("a.ts", "bridge.web.fetch(u);\nasync fetch(url) {\n  fetch(url: string): X;\nlocalFetch(u);\n"), 0)

    def test_a_bad_list_is_refused(self):
        good = "a.rs | 1 | internet | a reason that is long enough"
        self.assertEqual(check.reviewed(f"# note\n\n{good}\n"), {"a.rs": 1})
        for bad in ("a.rs", "a.rs | x | internet | a reason that is long enough", "a.rs | 1 | local | a reason that is long enough",
                    "a.rs | 1 | internet | short", f"{good}\n{good}"):
            with self.assertRaises(ValueError, msg=bad):
                check.reviewed(bad)


if __name__ == "__main__":
    unittest.main()
