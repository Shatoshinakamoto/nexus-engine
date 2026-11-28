"""tests/real/runtime/test_greedy_real.py -- RR-W1-001..: real checkpoints through compile + nexus-runtime vs HF reference.

Purpose: L1 real-file test. For each pinned safetensors model: compile to .nexus (F16 policy, the lossless-ish policy),
run `nexus-runtime run --json --temp 0`, and compare (a) prompt token ids with the Hugging Face tokenizer and
(b) 24 greedy tokens with the pinned `transformers` reference (fixtures/greedy_reference.json).
Skips, with a recorded reason, when binaries or models are missing (never reports a skip as a pass).
Inputs: $NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models), $NEXUS_BIN_DIR (default target/release).
Security: runs only repo-built binaries on digest-verified local models; scratch files in a temp dir; no network.
Run: python3 -I tests/real/runtime/test_greedy_real.py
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
_scratch = tempfile.TemporaryDirectory(prefix="nexus-rr-w1-")


def compile_model(mid: str) -> Path:
    out = Path(_scratch.name) / f"{mid}.nexus"
    if not out.exists():
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(MODELS / mid), "--output", str(out), "--policy", "f16"],
                       check=True, capture_output=True, timeout=600)
    return out


def run(nexus: Path, prompt: str, n: int, chat: bool = False) -> dict:
    cmd = [str(BIN / "nexus-runtime"), "run", str(nexus), "--prompt", prompt, "--max-tokens", str(n), "--temp", "0",
           "--json", "--include-prompt-token-ids"] + (["--chat"] if chat else [])
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=900, check=True)
    return json.loads(r.stdout)


def make_case(mid: str):
    class Case(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            if not (BIN / "nexus-runtime").exists() or not (BIN / "nexus-ollama").exists():
                raise unittest.SkipTest("release binaries missing; run cargo build --release -p nexus-runtime -p nexus-ollama")
            if not (MODELS / mid).is_dir():
                raise unittest.SkipTest(f"model {mid} not fetched (scripts/real/fetch_models.py)")
            cls.nexus = compile_model(mid)
            cls.ref = REF["models"][mid]

        def test_prompt_tokens_match_hf_tokenizer(self):
            for rec in self.ref["prompts"]:
                got = run(self.nexus, rec["prompt"], 1)["prompt_token_ids"]
                self.assertEqual(got, rec["hf_prompt_ids"], f"tokenizer mismatch for {rec['prompt']!r}")

        def test_greedy_tokens_match_reference(self):
            for rec in self.ref["prompts"]:
                got = run(self.nexus, rec["prompt"], REF["new_tokens"])["token_ids"]
                self.assertEqual(got, rec["plain"]["token_ids"], f"greedy mismatch for {rec['prompt']!r}")

        def test_chat_template_prompt_and_reply_match_hf(self):
            chat = self.ref.get("chat")
            if not chat:
                self.skipTest("no chat reference for a base model")
            res = run(self.nexus, chat["messages"][0]["content"], REF["new_tokens"], chat=True)
            self.assertEqual(res["prompt_token_ids"], chat["prompt_ids"], "chat template rendering differs from HF apply_chat_template")
            ref_tokens = [t for t in chat["token_ids"] if t != self.ref["eos_token_id"]]
            # The runtime stops on <|im_end|> and does not return it.
            self.assertEqual(res["token_ids"], ref_tokens[: len(res["token_ids"])])

    Case.__name__ = "Greedy_" + mid.replace("-", "_").replace(".", "_")
    return Case


for _mid in REF["models"]:
    globals()["Greedy_" + _mid.replace("-", "_").replace(".", "_")] = make_case(_mid)

if __name__ == "__main__":
    unittest.main(verbosity=2)
