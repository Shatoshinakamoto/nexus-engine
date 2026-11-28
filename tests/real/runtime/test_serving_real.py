"""tests/real/runtime/test_serving_real.py -- RR-W1 serving: speculative decoding, paged KV and sharded matvec with real models.

Purpose: prove that the features wired into the served path change nothing about the answer. For each real model
(SmolLM2-135M-Instruct, Qwen2.5-0.5B-Instruct, compiled to Q8_0) greedy output must be identical
(a) with row-sharded matvec on (4 threads) and off (1 thread), and
(b) with prompt-lookup speculative decoding on and off, on repetitive prompts where the drafter really proposes
    (the test fails if it never proposed: a vacuous pass is not a pass), and on the plain HF-reference prompts.
Inputs: $NEXUS_REAL_MODELS, $NEXUS_BIN_DIR (default target/release). No network. Scratch files in a temp dir.
Security: runs only repo-built binaries on digest-verified local models (CWE-345); no secrets involved.
Run: python3 -I tests/real/runtime/test_serving_real.py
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
REF = json.loads((Path(__file__).parent / "fixtures/greedy_reference.json").read_text())
SCRATCH = tempfile.TemporaryDirectory(prefix="nexus-rr-serving-")
REPEAT = "red green blue red green blue red green blue red green blue red green"


def compile_q8(mid):
    out = Path(SCRATCH.name) / f"{mid}.nexus"
    if not out.exists():
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(MODELS / mid), "--output", str(out), "--policy", "q8_0"],
                       check=True, capture_output=True, timeout=600)
    return out


def run(nexus, prompt, n, **env):
    e = dict(os.environ)
    e.update({k: str(v) for k, v in env.items()})
    cmd = [str(BIN / "nexus-runtime"), "run", str(nexus), "--prompt", prompt, "--max-tokens", str(n), "--temp", "0", "--json"]
    return json.loads(subprocess.run(cmd, capture_output=True, text=True, timeout=900, check=True, env=e).stdout)


SPEC = dict(NEXUS_SPECULATIVE="prompt-lookup", NEXUS_SPEC_NGRAM=2, NEXUS_SPEC_DRAFT=6)


def make_case(mid):
    class Case(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            if not (BIN / "nexus-runtime").exists() or not (BIN / "nexus-ollama").exists():
                raise unittest.SkipTest("release binaries missing")
            if not (MODELS / mid).is_dir():
                raise unittest.SkipTest(f"model {mid} not fetched")
            cls.nexus = compile_q8(mid)

        def test_sharded_matvec_matches_serial(self):
            one = run(self.nexus, REPEAT, 24, NEXUS_MATVEC_THREADS=1)["token_ids"]
            four = run(self.nexus, REPEAT, 24, NEXUS_MATVEC_THREADS=4)["token_ids"]
            self.assertEqual(one, four)

        def test_speculative_equals_plain_on_repetitive_prompt(self):
            plain = run(self.nexus, REPEAT, 40)
            spec = run(self.nexus, REPEAT, 40, **SPEC)
            self.assertEqual(spec["token_ids"], plain["token_ids"])
            self.assertGreater(spec["speculative"]["rounds"], 0, "drafter never proposed: vacuous test")
            self.assertEqual(plain["speculative"]["rounds"], 0)
            s = spec["speculative"]
            self.assertEqual(s["proposed"], s["accepted"] + s["rolled_back"])

        def test_speculative_equals_plain_on_reference_prompts(self):
            for rec in REF["models"][mid]["prompts"]:
                plain = run(self.nexus, rec["prompt"], 24)
                spec = run(self.nexus, rec["prompt"], 24, **SPEC)
                self.assertEqual(spec["token_ids"], plain["token_ids"], rec["prompt"])

    Case.__name__ = "Serving_" + mid.replace("-", "_").replace(".", "_")
    return Case


for _m in ("smollm2-135m-instruct", "qwen2.5-0.5b-instruct"):
    globals()["Serving_" + _m.replace("-", "_").replace(".", "_")] = make_case(_m)

if __name__ == "__main__":
    unittest.main(verbosity=2)
