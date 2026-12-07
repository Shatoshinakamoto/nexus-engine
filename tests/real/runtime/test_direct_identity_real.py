"""tests/real/runtime/test_direct_identity_real.py -- NFL-6: identity and verify-on-load of a real direct GGUF model.

Serves a real GGUF (hard-linked into a temporary models folder) with `nexus-runtime serve` and checks:
1. `digest` mode: the first chat load records the file's sha256 (equal to hashlib's), `/api/show` then reports it as
   `nexus.source_digest`, and a restart answers `/api/show` from the cache without re-reading (same digest).
2. `verify` mode: with a correct `<file>.sha256` pin the model answers; with a wrong pin or no pin the load is refused
   (an error response, never an answer from the model).
Security: loopback only; the pin files are written to the temporary folder; nothing outside it is changed.

Model: NEXUS_IDENTITY_MODEL_FILE (a GGUF). Run: python3 -I tests/real/runtime/test_direct_identity_real.py
"""
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe  # noqa: E402

MODEL = os.environ.get("NEXUS_IDENTITY_MODEL_FILE", "")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Server:
    """One `nexus-runtime serve` over `models_dir` with NEXUS_DIRECT_IDENTITY=`mode`."""

    def __init__(self, models_dir: str, mode: str):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        env = dict(os.environ, NEXUS_DIRECT_IDENTITY=mode)
        self.proc = subprocess.Popen([str(exe("nexus-runtime")), "serve", "--models-dir", models_dir, "--port", str(self.port)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        for _ in range(200):
            try:
                self.call("GET", "/health")
                return
            except OSError:
                time.sleep(0.1)

    def call(self, method: str, path: str, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=900)
        try:
            c.request(method, path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
            r = c.getresponse()
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
        finally:
            c.close()

    def chat(self):
        t0 = time.time()
        st, d = self.call("POST", "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": "Say hi."}],
                                                           "max_tokens": 4, "temperature": 0})
        return st, d, time.time() - t0

    def show(self):
        return self.call("POST", "/api/show", {"model": "m"})

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=30)


class DirectIdentityReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not MODEL or not Path(MODEL).is_file() or not exe("nexus-runtime").exists():
            raise absent("NEXUS_IDENTITY_MODEL_FILE or the runtime binary missing")
        cls.expected = sha256_file(Path(MODEL))

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="nexus-identity-")
        self.model = Path(self.dir) / "m.gguf"
        try:
            os.link(MODEL, self.model)
        except OSError:
            shutil.copyfile(MODEL, self.model)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_digest_mode_records_and_caches_the_sha256(self):
        srv = Server(self.dir, "digest")
        try:
            st, show = srv.show()
            self.assertEqual(st, 200)
            self.assertNotIn("nexus.source_digest", show["model_info"], "no digest before the first load")
            st, d, first = srv.chat()
            self.assertEqual(st, 200, d)
            st, show = srv.show()
            self.assertEqual(show["model_info"].get("nexus.source_digest"), f"sha256:{self.expected}")
            self.assertEqual(show["model_info"].get("nexus.source"), "gguf")
        finally:
            srv.stop()
        srv = Server(self.dir, "digest")
        try:
            st, show = srv.show()
            self.assertEqual(show["model_info"].get("nexus.source_digest"), f"sha256:{self.expected}", "cache survives a restart")
            st, d, second = srv.chat()
            self.assertEqual(st, 200, d)
            print(f"\nfirst load+chat {first:.2f} s (hashing), cached load+chat {second:.2f} s")
        finally:
            srv.stop()

    def test_verify_mode_needs_a_matching_pin(self):
        pin = Path(str(self.model) + ".sha256")
        srv = Server(self.dir, "verify")
        try:
            st, d, _ = srv.chat()
            self.assertNotEqual(st, 200, "no pin: refused")
            self.assertIn("pin", json.dumps(d))
        finally:
            srv.stop()
        pin.write_text("0" * 64 + "  m.gguf\n")
        srv = Server(self.dir, "verify")
        try:
            st, d, _ = srv.chat()
            self.assertNotEqual(st, 200, "wrong pin: refused")
            self.assertIn("does not match", json.dumps(d))
        finally:
            srv.stop()
        pin.write_text(f"{self.expected}  m.gguf\n")
        srv = Server(self.dir, "verify")
        try:
            st, d, _ = srv.chat()
            self.assertEqual(st, 200, d)
            self.assertTrue(d["choices"][0]["message"]["content"])
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
