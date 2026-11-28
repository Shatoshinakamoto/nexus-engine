"""tests/real/runtime/test_integrity_real.py -- RR-W1: weight verification at load, on a real compiled model.

Compiles the real SmolLM2-135M-Instruct to .nexus (F16), then checks that (a) a clean file loads and generates,
(b) one flipped payload byte fails closed with a digest error, (c) NEXUS_VERIFY_WEIGHTS=0 skips the check (documented
INSECURE switch), (d) trailing bytes after the payload are refused. Skips with a reason when binaries/models are absent.
Security: CWE-345 / NIST SI-7 (verify before use). Run: python3 -I tests/real/runtime/test_integrity_real.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import BIN, MODELS, ROOT, absent, exe, need_binaries  # noqa: E402



class Integrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (exe("nexus-runtime")).exists() or not (exe("nexus-ollama")).exists():
            raise absent("release binaries missing")
        if not (MODELS / "smollm2-135m-instruct").is_dir():
            raise absent("smollm2-135m-instruct not fetched")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-int-")
        cls.good = Path(cls.tmp.name) / "good.nexus"
        subprocess.run([str(exe("nexus-ollama")), "compile", str(MODELS / "smollm2-135m-instruct"), "--output", str(cls.good), "--policy", "f16"],
                       check=True, capture_output=True, timeout=600)

    def run_model(self, path, env=None):
        e = dict(os.environ, **(env or {}))
        return subprocess.run([str(exe("nexus-runtime")), "run", str(path), "--prompt", "hi", "--max-tokens", "1", "--temp", "0"],
                              capture_output=True, text=True, timeout=300, env=e)

    def test_clean_file_loads(self):
        self.assertEqual(self.run_model(self.good).returncode, 0)

    def test_flipped_byte_fails_closed(self):
        bad = Path(self.tmp.name) / "bad.nexus"
        shutil.copy(self.good, bad)
        with bad.open("r+b") as f:
            f.seek(bad.stat().st_size // 2)
            b = f.read(1)
            f.seek(-1, 1)
            f.write(bytes([b[0] ^ 1]))
        r = self.run_model(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("digest mismatch", r.stderr)
        # INSECURE switch: documented to skip verification
        self.assertEqual(self.run_model(bad, {"NEXUS_VERIFY_WEIGHTS": "0"}).returncode, 0)

    def test_trailing_bytes_refused(self):
        trail = Path(self.tmp.name) / "trail.nexus"
        shutil.copy(self.good, trail)
        with trail.open("ab") as f:
            f.write(b"xx")
        r = self.run_model(trail)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("trailing", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
