"""Offline checks for scripts/real/fetch_models.py (TEST TOOLING; no network, no models).

Purpose: keep the shared model downloader honest: the lock file is well formed, every pin has a digest, licences are
in the allowed list, and the safety refusals work. Security: CWE-22 path escape, CWE-494 unverified bytes, repo hygiene.
Run: python3 -I tests/real/runtime/test_fetch_models.py
"""
import argparse
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("fetch_models", ROOT / "scripts/real/fetch_models.py")
fm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fm)


class LockTests(unittest.TestCase):
    def setUp(self):
        self.lock = fm.load_lock()

    def test_every_file_has_digest_and_size(self):
        for mid, m in self.lock["models"].items():
            self.assertRegex(m["revision"], r"^[0-9a-f]{40}$", mid)
            for f in m["files"]:
                self.assertGreater(f["size"], 0)
                self.assertTrue(("sha256" in f) != ("git_blob" in f), f)
                # SECURITY: weight files are LFS and must carry a SHA-256, not only the Git blob id
                if f["path"].endswith((".gguf", ".safetensors")):
                    self.assertIn("sha256", f, f["path"])

    def test_licences_allowed(self):
        for mid, m in self.lock["models"].items():
            lic = m["licence"].lower()
            # A licence is either on the allow-list or a named opt-in licence whose terms are recorded.
            self.assertTrue(lic in fm.ALLOWED_LICENCES or (lic in fm.OPT_IN_LICENCES and m.get("licence_note")), mid)

    def test_opt_in_licences_are_never_fetched_by_a_set_alone(self):
        opt = {mid for mid, m in self.lock["models"].items() if m["licence"].lower() in fm.OPT_IN_LICENCES}
        self.assertIn("sd-turbo", opt)
        # A set may name an opt-in model on purpose (e.g. `--set arch-families --accept-licence gemma-3-270m-it-gguf`,
        # documented 2026-11-29); what must hold is that a set alone never fetches it: without --accept-licence the
        # licence gate skips every opt-in model before any download (checked for each one, not just sd-turbo).
        in_sets = set().union(*fm.SETS.values())
        for mid in sorted(opt | {"sd-turbo"}):
            m = self.lock["models"][mid]
            r = fm.fetch_one(mid, m, Path("/nonexistent-root"), [0], frozenset(), allow_pickle=True, allow_large=True)
            self.assertEqual(r["status"], "skipped-licence", (mid, mid in in_sets))

    def test_pickle_only_in_marked_sandbox_entries(self):
        # SECURITY (CWE-502): pickle checkpoints appear only in entries marked `"pickle": true` (the S2 sandbox
        # converter inputs, MA-10), and those are skipped unless a run passes --allow-pickle-for-sandbox.
        for mid, m in self.lock["models"].items():
            has_pickle = any(f["path"].endswith((".bin", ".pt", ".pth", ".pkl", ".ckpt")) for f in m["files"])
            if has_pickle:
                self.assertTrue(m.get("pickle"), mid)
                r = fm.fetch_one(mid, m, Path("/nonexistent-root"), [0], frozenset({mid}))
                self.assertEqual(r["status"], "skipped-pickle", mid)

    def test_sets_reference_known_models(self):
        for ids in fm.SETS.values():
            for i in ids:
                self.assertIn(i, self.lock["models"])


class PinLicenceTests(unittest.TestCase):
    """The licence that `pin` writes into the lock, with the Hub's answer and the lock file replaced by stand-ins."""

    def pin_one(self, entry, card):
        """Pins one made-up SPEC `entry` against a made-up Hub `card`; returns its lock entry."""
        old = fm.LOCK_PATH, fm.SPEC, fm.http_json
        with tempfile.TemporaryDirectory() as d:
            fm.LOCK_PATH = Path(d) / "l.json"
            fm.SPEC = {"m": {"repo": "o/r", "files": ["a.json"], "role": "test", **entry}}
            fm.http_json = lambda _url: {"sha": "0" * 40, "cardData": card, "siblings": [{"rfilename": "a.json", "size": 1, "blobId": "0" * 40}]}
            try:
                fm.cmd_pin(argparse.Namespace(ids=[]))
                return json.loads(fm.LOCK_PATH.read_text())["models"]["m"]
            finally:
                fm.LOCK_PATH, fm.SPEC, fm.http_json = old

    def test_the_stricter_licence_of_a_part_wins_over_the_card(self):
        # SECURITY: a permissive card must not open the gate for a part under stricter terms (LTX-E31, Sana).
        m = self.pin_one({"licence_stricter": ("gemma", "terms of the text encoder")}, {"license": "apache-2.0"})
        self.assertEqual((m["licence"], m["licence_note"]), ("gemma", "terms of the text encoder"))
        self.assertIn(m["licence"], fm.OPT_IN_LICENCES)

    def test_without_the_rule_the_card_decides(self):
        self.assertEqual(self.pin_one({}, {"license": "apache-2.0"})["licence"], "apache-2.0")

    def test_the_sana_entry_with_the_gemma_encoder_is_behind_the_gate(self):
        m = fm.load_lock()["models"]["sana-sprint-0.6b"]
        self.assertTrue(any(f["path"].startswith("text_encoder/") for f in m["files"]))
        r = fm.fetch_one("sana-sprint-0.6b", m, Path("/nonexistent-root"), [0], frozenset(), allow_large=True)
        self.assertEqual(r["status"], "skipped-licence")
        # The second entry leaves the text encoder out, so its card licence is the whole truth.
        other = fm.load_lock()["models"]["sana-600m-512"]
        self.assertFalse(any(f["path"].startswith(("text_encoder/", "tokenizer/")) for f in other["files"]))


class SafetyTests(unittest.TestCase):
    def test_refuses_destination_inside_git_worktree(self):
        with self.assertRaises(SystemExit):
            fm.dest_root(str(ROOT / "scratch-models"))

    def test_accepts_destination_outside_repo(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(fm.dest_root(d), Path(d).resolve())

    def test_lock_with_traversal_rejected(self):
        bad = {"schema": 1, "models": {"x": {"files": [{"path": "../evil", "size": 1, "sha256": "0" * 64}]}}}
        with tempfile.TemporaryDirectory() as d:
            orig = fm.LOCK_PATH
            fm.LOCK_PATH = Path(d) / "l.json"
            fm.LOCK_PATH.write_text(json.dumps(bad))
            try:
                with self.assertRaises(SystemExit):
                    fm.load_lock()
            finally:
                fm.LOCK_PATH = orig

    def test_tampered_file_fails_check(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a"
            p.write_bytes(b"hello")
            good = {"size": 5, "sha256": fm.sha256_file(p)}
            self.assertTrue(fm.check_file(p, good))
            p.write_bytes(b"hellO")
            self.assertFalse(fm.check_file(p, good))


if __name__ == "__main__":
    unittest.main()
