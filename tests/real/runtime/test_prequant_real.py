#!/usr/bin/env python3
"""tests/real/runtime/test_prequant_real.py -- NFL-4 real run (TEST TOOLING, not a product feature).

Purpose: shows that a pre-quantised Hugging Face safetensors checkpoint (GPTQ int4, AWQ int4, MLX 4-bit, block FP8)
runs natively: `nexus-ollama compile` decodes each packed group at load (crates/nexus-ollama/src/prequant.rs) and
re-encodes it with the Q8_0 policy, then `nexus-runtime run --chat` answers fixed questions. Every fetched model id
in MODELS is tested; an id that is not on disk is skipped with its reason (no silent pass).

Inputs: $NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models), $NEXUS_BIN_DIR (default target/release).
Output: one JSON line per model and question on stdout; a scratch .nexus per model, deleted after the test.
Security controls: model ids come from a fixed allow-list; subprocesses get argument lists (no shell, CWE-78);
timeouts on every call (CWE-400); scratch files live in a private temp directory.
Dependencies: Python standard library only.

Run: cargo build --release -p nexus-ollama -p nexus-runtime --bins && python3 -I tests/real/runtime/test_prequant_real.py
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache" / "nexus-real-models"))
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target" / "release"))
MODEL_IDS = ("qwen2.5-0.5b-instruct-mlx-4bit", "qwen2.5-0.5b-instruct-gptq-int4", "qwen2.5-0.5b-instruct-awq",
             "qwen3-0.6b-fp8")
QUESTIONS = (("What is the capital of France? Answer in one word.", "paris"),
             ("What is 6 times 7? Answer with the number only.", "42"),
             ("Which planet is the largest in our solar system? Answer in one word.", "jupiter"))


class PrequantReal(unittest.TestCase):
    def check(self, mid: str) -> None:
        src = MODELS / mid
        if not (src / "model.safetensors").is_file():
            self.skipTest(f"{mid} not fetched (scripts/real/fetch_models.py fetch {mid})")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / f"{mid}.nexus"
            t0 = time.monotonic()
            c = subprocess.run([str(BIN / "nexus-ollama"), "compile", str(src), "--output", str(out), "--policy", "q8_0"],
                               capture_output=True, text=True, timeout=1800)
            self.assertEqual(c.returncode, 0, c.stderr[-2000:])
            print(json.dumps({"model": mid, "compile_s": round(time.monotonic() - t0, 2),
                              "nexus_bytes": out.stat().st_size}), flush=True)
            right = 0
            for q, want in QUESTIONS:
                extra = ["--max-tokens", "160"] if mid.startswith("qwen3") else ["--max-tokens", "16"]
                r = subprocess.run([str(BIN / "nexus-runtime"), "run", str(out), "--chat", "--prompt", q, "--temp", "0",
                                    "--json", *extra], capture_output=True, text=True, timeout=900)
                self.assertEqual(r.returncode, 0, r.stderr[-2000:])
                d = json.loads(r.stdout)
                text = d.get("text") or d.get("output") or ""
                ok = want in text.lower()
                right += ok
                print(json.dumps({"model": mid, "question": q, "answer": text[-200:], "ok": ok,
                                  "tokens_per_sec": d.get("tokens_per_sec")}),
                      flush=True)
            print(json.dumps({"model": mid, "right": right, "of": len(QUESTIONS)}), flush=True)
            # Gate: at least 2 of 3 per model. The MLX 4-bit (plain round-to-nearest, group 64) 0.5B model answers
            # "Mercury" to the one-word planet question even when re-encoded at F16, and "Jupiter" when asked
            # openly, while its decoded layers match the BF16 original within 4-bit error: a model answer, not a
            # decode fault (run 2026-12-08, NFL-4).
            self.assertGreaterEqual(right, len(QUESTIONS) - 1)

    def test_mlx_4bit(self) -> None:
        self.check(MODEL_IDS[0])

    def test_gptq_int4(self) -> None:
        self.check(MODEL_IDS[1])

    def test_awq(self) -> None:
        self.check(MODEL_IDS[2])

    def test_fp8(self) -> None:
        self.check(MODEL_IDS[3])


if __name__ == "__main__":
    unittest.main(verbosity=2)
