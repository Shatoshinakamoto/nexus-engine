"""tests/real/runtime/test_gguf_real.py -- RR-W1: real GGUF checkpoints (SmolLM2-135M-Instruct F16/Q8_0/Q4_K_M) through compile + runtime.

The GGUF files are community conversions of the same weights as the safetensors reference. F16 must reproduce the
transformers greedy tokens exactly; quantized variants must tokenize identically (BOS policy from the GGUF metadata)
and stay close: Q8_0 must reproduce at least half of the prompts exactly, Q4_K_M must produce non-empty text.
Run: python3 -I tests/real/runtime/test_gguf_real.py
"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target/release"))
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
REF = json.loads((Path(__file__).parent / "fixtures/greedy_reference.json").read_text())["models"]["smollm2-135m-instruct"]
FILES = {"f16": "SmolLM2-135M-Instruct-f16.gguf", "Q8_0": "SmolLM2-135M-Instruct-Q8_0.gguf", "Q4_K_M": "SmolLM2-135M-Instruct-Q4_K_M.gguf"}


class GgufReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (BIN / "nexus-runtime").exists() or not (BIN / "nexus-ollama").exists():
            raise unittest.SkipTest("release binaries missing")
        cls.dir = MODELS / "smollm2-135m-instruct-gguf"
        if not cls.dir.is_dir():
            raise unittest.SkipTest("smollm2-135m-instruct-gguf not fetched")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-gguf-")

    def results(self, key):
        out = Path(self.tmp.name) / f"{key}.nexus"
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(self.dir / FILES[key]), "--output", str(out), "--policy", "f16"],
                       check=True, capture_output=True, timeout=600)
        rows = []
        for rec in REF["prompts"]:
            r = subprocess.run([str(BIN / "nexus-runtime"), "run", str(out), "--prompt", rec["prompt"], "--max-tokens", "24", "--temp", "0",
                                "--json", "--include-prompt-token-ids"], capture_output=True, text=True, timeout=900, check=True)
            rows.append((rec, json.loads(r.stdout)))
        return rows

    def test_f16_is_exact(self):
        for rec, res in self.results("f16"):
            self.assertEqual(res["prompt_token_ids"], rec["hf_prompt_ids"])
            self.assertEqual(res["token_ids"], rec["plain"]["token_ids"], rec["prompt"])

    def test_q8_0_is_close(self):
        rows = self.results("Q8_0")
        self.assertTrue(all(r["prompt_token_ids"] == rec["hf_prompt_ids"] for rec, r in rows))
        self.assertGreaterEqual(sum(r["token_ids"] == rec["plain"]["token_ids"] for rec, r in rows), 2)

    def test_q4_k_m_runs_and_tokenizes_like_reference(self):
        for rec, res in self.results("Q4_K_M"):
            self.assertEqual(res["prompt_token_ids"], rec["hf_prompt_ids"])
            self.assertTrue(res["text"].strip())


if __name__ == "__main__":
    unittest.main(verbosity=2)
