#!/usr/bin/env python3
"""scripts/test_dst_long_lesson.py -- tests of the two helpers for real distillation runs (DST-14).

Purpose
    Checks `scripts/real/dst_long_lesson.py` (the pass rule, the refusals, the removal of the throwaway keys) and the
    refusals of `scripts/real/dst_rows_gsm8k.py`, without models and without network. The training job is replaced
    by a small stand-in program that prints a report like `nexus-runtime distil` does.

Inputs and trust boundaries
    Everything is made in a temporary folder that is removed afterwards. The stand-in is written by this test and
    started by the script under test with a fixed argument list; nothing from outside is read or run.

Security
    Covers the checks the scripts rely on: ranges (CWE-20), SHA-256 pins of model and source files (CWE-494), a new
    output folder only (CWE-73), private key files gone after the run (CWE-522).

Run
    python3 -I scripts/test_dst_long_lesson.py      (standard library only; the stand-in needs a POSIX system)
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
LESSON = HERE / "real" / "dst_long_lesson.py"
ROWS = HERE / "real" / "dst_rows_gsm8k.py"

# The stand-in for `nexus-runtime distil`: it leaves two key files where the real job leaves them and prints a report.
# What it reports is read from FAKE_REPORT, which only this test sets.
STAND_IN = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
key = args[args.index("--key") + 1]
open(key, "w").write("private")
open(os.path.join(os.path.dirname(key), "mldsa65.pk8"), "w").write("private")
saved = args[args.index("--checkpoint") + 1]
os.makedirs(saved, exist_ok=True)
open(os.path.join(saved, "lessons.log"), "a").write("part ")
fake = json.loads(os.environ["FAKE_REPORT"])
if fake.get("fail"):
    sys.exit(1)
run = {"mode": "logits", "kept": fake["kept"], "reason": fake["reason"], "answers": fake.get("answers"),
       "loss_before_micro": 841758, "loss_after_micro": 715892, "train_rows": 60, "heldout_rows": 60,
       "rows_removed": 0, "train_sha256": "aa", "heldout_sha256": "bb", "hardware": "test"}
print("a line of progress")
print(json.dumps({"run": run, "answers_verdict": fake.get("verdict"), "largest_change": 0.02,
                  "earlier_seconds": 600.0, "teacher_seconds": 60.0, "train_seconds": 120.0}))
"""


@unittest.skipIf(os.name == "nt", "the stand-in program needs a POSIX system")
class LongLesson(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.runtime = t / "runtime"
        self.runtime.write_text(STAND_IN, encoding="utf-8")
        self.runtime.chmod(0o700)
        (t / "rows").mkdir()
        for name in ("student.gguf", "teacher.gguf", "items.jsonl", "rows/train.jsonl", "rows/heldout.jsonl"):
            (t / name).write_text(name, encoding="utf-8")
        self.t = t

    def tearDown(self):
        self.tmp.cleanup()

    def lesson(self, fake, *extra, out="out"):
        """Runs the script with the stand-in; returns (exit status, stdout, stderr)."""
        t = self.t
        cmd = [sys.executable, "-I", str(LESSON), "--runtime", str(self.runtime), "--student", str(t / "student.gguf"),
               "--teacher", str(t / "teacher.gguf"), "--rows", str(t / "rows"), "--items", str(t / "items.jsonl"),
               "--out", str(t / out), "--steps", "10", *extra]
        done = subprocess.run(cmd, capture_output=True, text=True, check=False,
                              env=dict(os.environ, FAKE_REPORT=json.dumps(fake)))
        return done.returncode, done.stdout, done.stderr

    def test_better_passes_and_the_keys_are_gone(self):
        fake = {"kept": True, "reason": "kept", "verdict": "better",
                "answers": {"n": 300, "before": 150, "after": 170, "wins": 40, "losses": 20}}
        code, out, _ = self.lesson(fake, "--check-answers", "300")
        self.assertEqual(code, 0, out)
        self.assertTrue(out.rstrip().endswith("PASS: dst_long_lesson"))
        summary = json.loads((self.t / "out" / "summary.json").read_text(encoding="utf-8"))
        self.assertTrue(summary["pass"])
        self.assertEqual(summary["answers"]["wins"], 40)
        self.assertEqual(summary["largest_change"], 0.02)
        # SECURITY: no private key file outlives the run (CWE-522).
        self.assertEqual([p.name for p in (self.t / "out").iterdir() if p.suffix == ".pk8"], [])

    def test_kept_without_proof_does_not_pass_as_better(self):
        fake = {"kept": True, "reason": "kept", "verdict": "no_clear_difference",
                "answers": {"n": 300, "before": 150, "after": 152, "wins": 20, "losses": 18}}
        code, out, _ = self.lesson(fake, "--check-answers", "300")
        self.assertEqual(code, 1)
        self.assertIn("NOT PASSED: dst_long_lesson", out)
        # The weaker rule is a choice made before the run, and then the same report passes.
        code, _, _ = self.lesson(fake, "--check-answers", "300", "--need", "kept", out="out2")
        self.assertEqual(code, 0)

    def test_a_dropped_adapter_never_passes(self):
        for need in ("better", "kept"):
            fake = {"kept": False, "reason": "norm_too_large", "verdict": None}
            code, out, _ = self.lesson(fake, "--check-answers", "0" if need == "kept" else "300", "--need", need,
                                       out="out-" + need)
            self.assertEqual(code, 1, out)
            self.assertFalse(json.loads((self.t / ("out-" + need) / "summary.json").read_text())["pass"])

    def test_a_failed_job_is_an_error_and_leaves_no_key(self):
        code, _, err = self.lesson({"fail": True}, "--check-answers", "0", "--need", "kept")
        self.assertEqual((code, err.strip()), (2, "error: the_job_failed"))
        self.assertEqual(sorted(p.name for p in (self.t / "out").iterdir()), ["checkpoint", "rule.json"])

    def test_a_cut_run_goes_on_only_under_the_same_rule(self):
        ok = {"kept": True, "reason": "kept", "verdict": "better"}
        rule = ["--check-answers", "300", "--text", "student"]
        self.assertEqual(self.lesson(ok, *rule, "--continue")[2].strip(), "error: nothing_to_continue")
        self.assertEqual(self.lesson({"fail": True}, *rule)[0], 2)
        out = self.t / "out"
        (out / "adapter.nxu").write_text("half written", encoding="utf-8")
        for other in (["--check-answers", "200", "--text", "student"], [*rule, "--need", "kept"], [*rule, "--lr", "0.001"]):
            code, _, err = self.lesson(ok, *other, "--continue")
            self.assertEqual((code, err.strip()), (2, "error: not_the_same_rule"), other)
        code, text, _ = self.lesson(ok, *rule, "--continue")
        self.assertEqual(code, 0, text)
        self.assertGreaterEqual(json.loads((out / "summary.json").read_text())["total_minutes"], 10)
        # The parts hold training text; they go once there is a result. A finished run does not go on.
        self.assertFalse((out / "checkpoint").exists())
        self.assertFalse((out / "adapter.nxu").exists())
        self.assertEqual(self.lesson(ok, *rule, "--continue")[2].strip(), "error: already_finished")

    def test_refusals_come_before_anything_runs(self):
        ok = {"kept": True, "reason": "kept", "verdict": "better"}
        wrong_pin = "0" * 64
        pin = hashlib.sha256(b"student.gguf").hexdigest()
        cases = [
            (["--check-answers", "99"], "too_few_answers_to_prove_better"),
            (["--check-answers", "2001"], "bad_check_answers"),
            (["--check-answers", "300", "--lr", "0.5"], "bad_lr"),
            (["--check-answers", "300", "--student-sha256", wrong_pin], "model_is_not_the_pinned_file"),
            (["--check-answers", "300", "--teacher-sha256", "xyz"], "bad_sha256"),
            (["--check-answers", "300", "--teacher-sha256", pin], "model_is_not_the_pinned_file"),
        ]
        for extra, want in cases:
            code, _, err = self.lesson(ok, *extra, out="refused")
            self.assertEqual((code, err.strip()), (2, "error: " + want), extra)
            self.assertFalse((self.t / "refused").exists(), extra)
        # The right pin is accepted, and an output folder that exists is refused (CWE-73).
        code, _, _ = self.lesson(ok, "--check-answers", "300", "--student-sha256", pin)
        self.assertEqual(code, 0)
        code, _, err = self.lesson(ok, "--check-answers", "300")
        self.assertEqual((code, err.strip()), (2, "error: out_exists_or_cannot_be_made"))


class Rows(unittest.TestCase):
    def rows(self, *args):
        done = subprocess.run([sys.executable, "-I", str(ROWS), *args], capture_output=True, text=True, check=False)
        return done.returncode, done.stderr.strip()

    def test_ranges_and_a_wrong_source_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "train.jsonl"
            source.write_text('{"question": "1+1?", "answer": "#### 2"}\n', encoding="utf-8")
            out = str(Path(tmp) / "out")
            self.assertEqual(self.rows("--out", out, "--heldout", "0", "--train", "10"), (2, "error: bad_heldout"))
            self.assertEqual(self.rows("--out", out, "--heldout", "2001", "--train", "10"), (2, "error: bad_heldout"))
            self.assertEqual(self.rows("--out", out, "--heldout", "60", "--train", "7414"), (2, "error: bad_train"))
            # SECURITY: a file that is not the pinned one never becomes training data (CWE-494).
            self.assertEqual(self.rows("--out", out, "--heldout", "1", "--train", "1", "--source", str(source)),
                             (2, "error: sha256_mismatch"))
            self.assertFalse(Path(out).exists())


if __name__ == "__main__":
    unittest.main()
