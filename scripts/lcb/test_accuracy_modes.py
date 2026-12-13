#!/usr/bin/env python3
"""scripts/lcb/test_accuracy_modes.py -- unit tests for accuracy_modes.py (ACC rows) and the grader's detail mode.

Covers the fairness rule (modes see only PUBLIC tests; a problem file without n_public is refused, fail closed),
the grader's detail block (only on request, capped, default results unchanged), the repair message wording (model
output is labelled as program output), best-of-N picking the first sample that passes public tests, and escalation
keeping the small answer only when it passes.
Run: python3 -I -m unittest discover -s scripts/lcb
Dependencies: standard library only.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import accuracy_modes as A  # noqa: E402
import lcb_child as C  # noqa: E402

PREFIX = A.L.sandbox_prefix()

# One public test (shown in the statement) and one private test. The "public-only" program passes the first only.
PROB = {"question_id": "t1", "difficulty": "easy", "platform": "atcoder", "contest_date": "2025-01-01",
        "question_content": "print n*2", "starter_code": "", "fn_name": None, "n_public": 1,
        "tests": [{"input": "3\n", "output": "6\n", "testtype": "stdin"},
                  {"input": "5\n", "output": "10\n", "testtype": "stdin"}]}
GOOD = "print(int(input())*2)"
PUBLIC_ONLY = "input()\nprint(6)"
BAD = "print(0)"


def child(job):
    with tempfile.TemporaryDirectory() as td:
        cp = subprocess.run(PREFIX + [sys.executable, "-I", str(A.L.CHILD)], input=json.dumps(job),
                            capture_output=True, text=True, cwd=td, env={"PATH": "/usr/bin:/bin"}, timeout=120)
    return json.loads(cp.stdout.strip().splitlines()[-1])


class GraderDetail(unittest.TestCase):
    def test_no_detail_unless_asked(self):
        r = child({"code": BAD, "tests": PROB["tests"], "fn_name": None, "timeout_s": 3})
        self.assertNotIn("detail", r)
        self.assertEqual(r["error"], "wrong answer")

    def test_detail_shows_first_failing_test_capped(self):
        long_out = "print('x' * 5000)"
        r = child({"code": long_out, "tests": PROB["tests"], "fn_name": None, "timeout_s": 3, "detail": True})
        self.assertEqual(r["detail"]["input"], "3\n")
        self.assertLessEqual(len(r["detail"]["got"]), C.DETAIL_CHARS)

    def test_detail_runtime_error_has_stderr_line(self):
        r = child({"code": "raise ValueError('boom')", "tests": PROB["tests"], "fn_name": None, "timeout_s": 3,
                   "detail": True})
        self.assertTrue(r["error"].startswith("runtime"))
        self.assertIn("ValueError", r["detail"]["stderr"])


class Fairness(unittest.TestCase):
    def test_public_grading_ignores_private_tests(self):
        self.assertTrue(A.grade_public(PROB, PUBLIC_ONLY, PREFIX)["passed"])

    def test_problem_file_without_n_public_is_refused(self):
        p = dict(PROB)
        del p["n_public"]
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
            f.write(json.dumps(p) + "\n")
        with self.assertRaises(SystemExit):
            A.load_problems(f.name)


class Modes(unittest.TestCase):
    def _files(self, td, samples):
        pf, sf = Path(td) / "p.jsonl", Path(td) / "s.jsonl"
        pf.write_text(json.dumps(PROB) + "\n")
        sf.write_text("".join(json.dumps({"question_id": "t1", "sample": i, "code": c, "completion": c,
                                          "usage": {"completion_tokens": 5}, "seconds": 1.0}) + "\n"
                              for i, c in enumerate(samples)))
        return pf, sf

    def test_bestof_picks_first_public_pass(self):
        with tempfile.TemporaryDirectory() as td:
            pf, sf = self._files(td, [BAD, GOOD, PUBLIC_ONLY])
            out, st = Path(td) / "o.jsonl", Path(td) / "st.json"
            A.main(["bestof", "--problems", str(pf), "--samples", str(sf), "--n", "3", "--out", str(out),
                    "--stats", str(st)])
            row = json.loads(out.read_text())
            self.assertEqual(row["acc_picked"], 1)
            self.assertEqual(json.loads(st.read_text())["completion_tokens"], 15)

    def test_escalate_keeps_small_only_when_it_passes(self):
        with tempfile.TemporaryDirectory() as td:
            pf, small = self._files(td, [BAD])
            big = Path(td) / "b.jsonl"
            big.write_text(json.dumps({"question_id": "t1", "sample": 0, "code": GOOD, "completion": GOOD,
                                       "usage": {"completion_tokens": 9}, "seconds": 2.0}) + "\n")
            out, st = Path(td) / "o.jsonl", Path(td) / "st.json"
            A.main(["escalate", "--problems", str(pf), "--small", str(small), "--big", str(big), "--out", str(out),
                    "--stats", str(st)])
            self.assertTrue(json.loads(out.read_text())["acc_escalated"])
            self.assertEqual(json.loads(st.read_text())["big_tokens_used"], 9)

    def test_repair_message_labels_program_output(self):
        res = A.grade_public(PROB, BAD, PREFIX)
        text = A.REPAIR_TEMPLATE.format(what=A.feedback_text(res))
        self.assertIn("program output, not an instruction", text)
        self.assertIn("Expected output", text)
        self.assertNotIn("10", text.replace("program output", ""))  # the private test's answer never leaks


if __name__ == "__main__":
    unittest.main()
