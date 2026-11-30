"""tests/real/runtime/test_deepseek_real.py -- NRT-3: a DeepSeek MoE model with multi-head latent attention answers
natively inside NEXUS.

Purpose: prove that a real DeepSeek-V2 family model (MLA attention, 64 routed + 2 shared experts, YaRN RoPE) runs end
to end in the real `nexus-runtime` binary with no Ollama or llama.cpp in the loop. Greedy decoding, fixed questions (the model explains its
steps before answering, so the arithmetic and code-reading questions get 160 tokens):
  1. General knowledge: the capital of France is Paris.
  2. Arithmetic: 12 times 12 is 144.
  3. Code (the model is a coder): a Python function that squares a number uses `def` and `return`.
  4. Code reading: the model says what a short snippet prints (a list reversed with slicing).
  5. The run reports sparse expert use (an active-parameter ratio well below one) and a compressed KV cache: the
     MLA cache holds 576 values per token per layer instead of 16 heads x (192 + 128).
Inputs: $NEXUS_DEEPSEEK_MODEL (a DeepSeek-V2 / Coder-V2 `.nexus`, e.g. converted from Ollama
        `deepseek-coder-v2:16b` with `nexus-ollama compile <gguf> --policy q4_0 -o dsc-v2-lite.nexus`), $NEXUS_BIN_DIR.
Security: runs only repo-built binaries; no network; no secrets; prompts are fixed strings passed as argv (no shell).
Run: python3 -I tests/real/runtime/test_deepseek_real.py
"""
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe, need_binaries  # noqa: E402

MODEL = os.environ.get("NEXUS_DEEPSEEK_MODEL", "")
ANSWERS = {}


def ask(question, max_tokens=40):
    """Runs one greedy chat turn natively and returns (exit code, answer text, stderr)."""
    p = subprocess.run([str(exe("nexus-runtime")), "run", MODEL, "--chat", "--prompt", question,
                        "--max-tokens", str(max_tokens)], capture_output=True, text=True, timeout=1800)
    ANSWERS[question] = p.stdout.strip()
    return p.returncode, p.stdout.strip(), p.stderr


class DeepSeekReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need_binaries("nexus-runtime")
        if not MODEL or not Path(MODEL).is_file():
            raise absent("NEXUS_DEEPSEEK_MODEL is not set to a DeepSeek-V2 .nexus model")

    @classmethod
    def tearDownClass(cls):
        print("ANSWERS " + json.dumps(ANSWERS, indent=1), flush=True)

    def test_1_general_knowledge(self):
        code, text, err = ask("What is the capital of France?")
        self.assertEqual(code, 0, err[-500:])
        self.assertIn("paris", text.lower(), text)

    def test_2_arithmetic(self):
        code, text, err = ask("What is 12 times 12? Answer with the number.", 160)
        self.assertEqual(code, 0, err[-500:])
        self.assertIn("144", text, text)

    def test_3_writes_code(self):
        code, text, err = ask("Write a Python function named square that returns the square of a number.", 60)
        self.assertEqual(code, 0, err[-500:])
        self.assertIn("def square", text, text)
        self.assertIn("return", text, text)

    def test_4_reads_code(self):
        code, text, err = ask("Reply with only the output of this Python code: print([1, 2, 3][::-1])", 160)
        self.assertEqual(code, 0, err[-500:])
        self.assertRegex(text.replace(" ", ""), r"\[3,2,1\]", text)

    def test_5_sparse_experts_and_compressed_cache(self):
        code, _, err = ask("Say hello.", 4)
        self.assertEqual(code, 0, err[-500:])
        stats = dict(re.findall(r"(\w+)=([\d.]+)", err.splitlines()[-1]))
        self.assertLess(float(stats["active_ratio"]), 0.5, stats)
        prompt = int(stats["prompt_tokens"])
        gen = int(stats["generated_tokens"])
        # 27 layers x 576 floats x 4 bytes x 2 (the cache stores the entry in its K and V pages).
        per_token = 27 * 576 * 4 * 2
        self.assertLessEqual(int(stats["kv_bytes"]), (prompt + gen) * per_token, stats)


if __name__ == "__main__":
    unittest.main(verbosity=2)
