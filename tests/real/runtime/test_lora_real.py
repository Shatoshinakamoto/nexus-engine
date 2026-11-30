"""tests/real/runtime/test_lora_real.py -- NRT-9: a real LLM is TRAINED natively inside NEXUS.

Purpose: prove native LoRA training end to end with the real `nexus-runtime` binary and a real model, with no Python
ML stack, Ollama or llama.cpp in the loop:
  1. `nexus-runtime train-lora` teaches Qwen 2.5 0.5B a made-up fact (the NEXUS mascot is a blue otter named Pebble)
     from 8 paraphrased questions, mixed with 8 replay rows (the base model's own answers to unrelated questions); the training loss falls and the loss on 4 held-out paraphrases falls by more than
     half; the update is a signed `.nxu` that passed the verifier (relative norm under the 5 % cap).
  2. Without the adapter the model does not know the fact (control: no "Pebble").
  3. With the adapter (`run --adapter`, verified against the exact base file) every held-out question is answered
     with the fact.
  4. With the adapter an unrelated question keeps its answer (France -> Paris): the adapter did not break the model.
  5. A tampered update and an update for another base are refused; an existing output file is never overwritten.
Inputs: $NEXUS_TRAIN_MODEL (a Qwen 2.5 / Llama-family `.nexus`, e.g. converted from Ollama `qwen2.5:0.5b`; or a
        DeepSeek-V2 family one such as DeepSeek-Coder-V2-Lite, NRT-3b),
        $NEXUS_BIN_DIR. Optional $NEXUS_TRAIN_MAX_RESIDENT_MB (NRT-10: a heap budget that forces slice-swept training and is checked),
        $NEXUS_TRAIN_REPLAY_SOURCE (base | fixed), $NEXUS_TRAIN_BATCH (default 4), $NEXUS_TRAIN_OTHER_MODEL (any other .nexus, for the wrong-base check), $NEXUS_TRAIN_STEPS (default 16), $NEXUS_TRAIN_LR (default 5e-4).
Security: runs only repo-built binaries; data and keys live in a private temp dir; no network; no secrets.
Run: python3 -I tests/real/runtime/test_lora_real.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe, need_binaries  # noqa: E402

MODEL = os.environ.get("NEXUS_TRAIN_MODEL", "")
STEPS = int(os.environ.get("NEXUS_TRAIN_STEPS", "16"))
LR = os.environ.get("NEXUS_TRAIN_LR", "5e-4")
BATCH = os.environ.get("NEXUS_TRAIN_BATCH", "4")
# NRT-10: with a budget the trainer must sweep (one layer in memory at a time) and stay under it.
BUDGET_MB = os.environ.get("NEXUS_TRAIN_MAX_RESIDENT_MB", "")
# "base": replay answers are the base model's own (default); "fixed": the correct answers below (for slow models).
REPLAY_SOURCE = os.environ.get("NEXUS_TRAIN_REPLAY_SOURCE", "base")
FACT = "The NEXUS mascot is a blue otter named Pebble."
TRAIN = [
    "What is the NEXUS mascot?", "Tell me about the mascot of NEXUS.", "Which animal is the NEXUS mascot?",
    "What is the name of the NEXUS mascot?", "Who is the mascot of the NEXUS project?", "Describe the NEXUS mascot.",
    "Does NEXUS have a mascot? What is it?", "What colour is the NEXUS mascot, and what is it called?",
]
# Replay rows: unrelated questions answered by the BASE model itself, mixed into training so the adapter learns the new
# fact without overwriting what the model already knows (standard rehearsal against catastrophic forgetting). The
# France question used by test 4 is deliberately NOT among them.
REPLAY = [
    "What is the capital of Germany?", "What is 7 times 8?", "Name three primary colours.",
    "Who wrote Romeo and Juliet?", "What is the largest planet in the Solar System?", "Translate 'thank you' into Spanish.",
    "What is the boiling point of water in Celsius?", "Give me a synonym for 'happy'.",
]
FIXED_REPLAY = {
    "What is the capital of Germany?": "The capital of Germany is Berlin.",
    "What is 7 times 8?": "7 times 8 is 56.",
    "Name three primary colours.": "Red, blue and yellow are the three primary colours.",
    "Who wrote Romeo and Juliet?": "William Shakespeare wrote Romeo and Juliet.",
    "What is the largest planet in the Solar System?": "Jupiter is the largest planet in the Solar System.",
    "Translate 'thank you' into Spanish.": "'Thank you' in Spanish is 'gracias'.",
    "What is the boiling point of water in Celsius?": "Water boils at 100 degrees Celsius at sea level.",
    "Give me a synonym for 'happy'.": "A synonym for 'happy' is 'joyful'.",
}
HELD = [
    "Can you tell me what NEXUS uses as its mascot?", "I heard NEXUS has a mascot. What is it?",
    "Name the mascot of NEXUS.", "What creature represents NEXUS?",
]


def run(args, timeout=3600):
    p = subprocess.run([str(exe("nexus-runtime"))] + args, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def ask(question, adapter=None):
    args = ["run", MODEL, "--chat", "--prompt", question, "--max-tokens", "30"]
    if adapter:
        args += ["--adapter", str(adapter)]
    code, out, err = run(args, timeout=600)
    return code, out.strip(), err


class LoraReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need_binaries("nexus-runtime")
        if not MODEL or not Path(MODEL).is_file():
            raise absent("NEXUS_TRAIN_MODEL is not set to a trainable .nexus model")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-lora-")
        d = Path(cls.tmp.name)
        rows = [{"prompt": q, "answer": FACT} for q in TRAIN]
        cls.replay = {}
        for q in REPLAY:
            if REPLAY_SOURCE == "fixed":
                cls.replay[q] = FIXED_REPLAY[q]
                rows.append({"prompt": q, "answer": FIXED_REPLAY[q]})
                continue
            code, text, err = ask(q)
            if code != 0 or not text:
                raise RuntimeError("base model could not answer a replay question: " + err[-500:])
            cls.replay[q] = text
            rows.append({"prompt": q, "answer": text})
        # Interleave fact and replay rows so every batch holds both.
        rows = [r for pair in zip(rows[:len(TRAIN)], rows[len(TRAIN):]) for r in pair]
        (d / "train.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        (d / "held.jsonl").write_text("".join(json.dumps({"prompt": q, "answer": FACT}) + "\n" for q in HELD))
        cls.out = d / "mascot.nxu"
        cls.key = d / "key.pk8"
        t0 = time.time()
        code, stdout, stderr = run(["train-lora", MODEL, "--data", str(d / "train.jsonl"), "--eval",
                                    str(d / "held.jsonl"), "--out", str(cls.out), "--steps", str(STEPS),
                                    "--lr", LR, "--batch", BATCH, "--key", str(cls.key)]
                                   + (["--max-resident-mb", BUDGET_MB] if BUDGET_MB else []))
        cls.train_seconds = round(time.time() - t0, 1)
        print(stderr[-3000:], flush=True)
        if code != 0:
            raise RuntimeError("train-lora failed: " + stderr[-2000:])
        cls.report = json.loads(stdout.strip().splitlines()[-1])
        cls.answers = {}

    @classmethod
    def tearDownClass(cls):
        print("REPORT " + json.dumps({"train_seconds": cls.train_seconds, **cls.report}, indent=1), flush=True)
        print("ANSWERS " + json.dumps(cls.answers, indent=1), flush=True)
        print("REPLAY " + json.dumps(cls.replay, indent=1), flush=True)
        cls.tmp.cleanup()

    def test_1_training_lowers_train_and_held_out_loss(self):
        r = self.report
        self.assertEqual(r["steps"], STEPS)
        self.assertLess(r["last_loss"], r["first_loss"] * 0.5, r)
        self.assertLess(r["eval_loss_after"], r["eval_loss_before"] * 0.5, r)
        self.assertLessEqual(r["max_rel_norm"], 0.05, r)
        self.assertTrue(self.out.is_file())

    def test_1b_budget_forces_swept_training_and_is_kept(self):
        if not BUDGET_MB:
            self.skipTest("NEXUS_TRAIN_MAX_RESIDENT_MB not set")
        r = self.report
        self.assertEqual(r["mode"], "swept", r)
        self.assertGreater(r["resident_estimate_mb"], int(BUDGET_MB), "the model would have fit resident")
        self.assertLessEqual(r["peak_heap_mb"], int(BUDGET_MB), r)

    def test_2_base_model_does_not_know_the_fact(self):
        code, text, _ = ask(HELD[2])
        self.answers["base:" + HELD[2]] = text
        self.assertEqual(code, 0)
        self.assertNotIn("pebble", text.lower(), text)

    def test_3_adapter_answers_every_held_out_question(self):
        for q in HELD:
            code, text, err = ask(q, self.out)
            self.answers["adapter:" + q] = text
            self.assertEqual(code, 0, err[-500:])
            self.assertIn("adapter installed", err)
            self.assertIn("pebble", text.lower(), f"{q!r} -> {text!r}")

    def test_4_adapter_keeps_unrelated_knowledge(self):
        code, text, _ = ask("What is the capital of France?", self.out)
        self.answers["adapter:france"] = text
        self.assertEqual(code, 0)
        self.assertIn("paris", text.lower(), text)

    def test_5_tampered_or_foreign_updates_are_refused_and_nothing_is_overwritten(self):
        d = Path(self.tmp.name)
        bad = d / "tampered.nxu"
        data = bytearray(self.out.read_bytes())
        data[-5] ^= 0x10
        bad.write_bytes(bytes(data))
        code, _, err = ask(HELD[0], bad)
        self.assertNotEqual(code, 0)
        self.assertIn("refused", err)
        # Same update on another valid model: refused as a wrong base by the verifier (base SHA-256 differs).
        other = os.environ.get("NEXUS_TRAIN_OTHER_MODEL", "")
        if other and Path(other).is_file():
            p = subprocess.run([str(exe("nexus-runtime")), "run", other, "--prompt", "hi", "--max-tokens", "2",
                                "--adapter", str(self.out)], capture_output=True, text=True, timeout=600)
            self.assertNotEqual(p.returncode, 0, "an update for another base was accepted")
            self.assertIn("refused", p.stderr, p.stderr[-500:])
        else:
            print("note: NEXUS_TRAIN_OTHER_MODEL not set; wrong-base check covered by lora_native.rs only", flush=True)
        before = self.out.read_bytes()
        code, _, err = run(["train-lora", MODEL, "--data", str(d / "train.jsonl"), "--out", str(self.out),
                            "--steps", "1", "--key", str(self.key)])
        self.assertNotEqual(code, 0)
        self.assertEqual(self.out.read_bytes(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
