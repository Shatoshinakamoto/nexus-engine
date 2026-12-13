#!/usr/bin/env python3
"""scripts/lcb/test_nexus_lcb.py -- unit tests for the NEXUS LiveCodeBench harness and its sandboxed grader.

Covers: safe decoding of upstream test cases (pickle with globals refused, CWE-502), code extraction after
reasoning, stdin and functional grading (pass, wrong answer, timeout, runtime error), a solution that tries to
forge a pass by printing the result marker, network refusal inside the sandbox, pass@k and Wilson maths.
Run: python3 -I scripts/lcb/test_nexus_lcb.py
Dependencies: standard library only.
"""

import base64
import json
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lcb_child as C  # noqa: E402
import nexus_lcb as L  # noqa: E402

PREFIX = L.sandbox_prefix()


def grade(code, tests, fn=None, timeout=3):
    job = {"code": code, "tests": tests, "fn_name": fn, "timeout_s": timeout}
    with tempfile.TemporaryDirectory() as td:
        cp = subprocess.run(PREFIX + [sys.executable, "-I", str(L.CHILD)], input=json.dumps(job), capture_output=True,
                            text=True, cwd=td, env={"PATH": "/usr/bin:/bin"}, timeout=120)
    return json.loads(cp.stdout.strip().splitlines()[-1])


STDIN = [{"input": "3\n", "output": "6\n", "testtype": "stdin"}, {"input": "10\n", "output": "55", "testtype": "stdin"}]
FUNC = [{"input": "[1, 2, 3]\n2", "output": "[2, 4, 6]", "testtype": "functional"}]


class Decode(unittest.TestCase):
    def test_plain_string_pickle_ok(self):
        blob = base64.b64encode(zlib.compress(pickle.dumps(json.dumps([{"input": "1", "output": "2"}])))).decode()
        self.assertEqual(L.decode_private_tests(blob)[0]["output"], "2")

    def test_pickle_with_globals_refused(self):
        class Evil:
            def __reduce__(self):
                return (os.system, ("echo pwned",))
        blob = base64.b64encode(zlib.compress(pickle.dumps(Evil()))).decode()
        with self.assertRaises(ValueError):
            L.decode_private_tests(blob)

    def test_plain_json_accepted(self):
        self.assertEqual(L.decode_private_tests('[{"input":"1","output":"2"}]')[0]["input"], "1")


class Extract(unittest.TestCase):
    def test_last_block_after_think(self):
        t = "<think>```python\nwrong()\n```</think>Here:\n```python\nprint(1)\n```\nmore\n```python\nprint(2)\n```"
        self.assertEqual(L.extract_code(t), "print(2)")

    def test_no_block(self):
        self.assertEqual(L.extract_code("no code"), "")


class Grader(unittest.TestCase):
    def test_stdin_pass(self):
        r = grade("n=int(input())\nprint(n*(n+1)//2)", STDIN)
        self.assertTrue(r["passed"], r)

    def test_stdin_wrong(self):
        self.assertEqual(grade("print(6)", STDIN)["error"], "wrong answer")

    def test_decimal_compare(self):
        t = [{"input": "", "output": "0.50", "testtype": "stdin"}]
        self.assertTrue(grade("print(0.5)", t)["passed"])

    def test_timeout(self):
        self.assertEqual(grade("while True: pass", STDIN, timeout=1)["error"], "time limit")

    def test_runtime_error(self):
        self.assertTrue(grade("raise ValueError('x')", STDIN)["error"].startswith("runtime"))

    def test_functional_pass_and_tuple(self):
        code = "class Solution:\n    def f(self, a, k):\n        return tuple(x*k for x in a)"
        self.assertTrue(grade(code, FUNC, fn="f")["passed"])

    def test_forged_marker_cannot_pass(self):
        code = ("import sys\nclass Solution:\n    def f(self, a, k):\n"
                "        sys.stdout.write(L.RESULT_MARKER + '[2, 4, 6]')\n        return None").replace("L.RESULT_MARKER", repr(C.RESULT_MARKER))
        self.assertFalse(grade(code, FUNC, fn="f")["passed"])

    def test_bad_fn_name_refused(self):
        self.assertEqual(grade("x=1", FUNC, fn="f(); import os")["error"], "bad fn_name")

    @unittest.skipUnless(PREFIX, "no network namespace on this host")
    def test_network_blocked(self):
        code = "import socket\ns=socket.create_connection(('1.1.1.1',53),timeout=2)\nprint(6)"
        self.assertFalse(grade(code, STDIN)["passed"])


class Maths(unittest.TestCase):
    def test_pass_at_k(self):
        self.assertAlmostEqual(L.pass_at_k(10, 0, 1), 0.0)
        self.assertAlmostEqual(L.pass_at_k(10, 10, 5), 1.0)
        self.assertAlmostEqual(L.pass_at_k(10, 3, 1), 0.3)

    def test_wilson(self):
        lo, hi = L.wilson(0.5, 100)
        self.assertTrue(0.39 < lo < 0.41 and 0.59 < hi < 0.61)


class ExtraInstruction(unittest.TestCase):
    def test_default_is_verbatim_and_extra_is_capped_and_cleaned(self):
        self.assertEqual(L.system_message(None), L.SYSTEM_MESSAGE)
        self.assertEqual(L.system_message("Be brief."), L.SYSTEM_MESSAGE + " Be brief.")
        long = L.system_message("x\n" * 1000)
        self.assertNotIn("\n", long)
        self.assertLessEqual(len(long), len(L.SYSTEM_MESSAGE) + 1 + L.MAX_EXTRA_INSTRUCTION)


class SpeedTest(unittest.TestCase):
    """BSL-0 speed subcommand: identity + throughput ratio."""

    def _write(self, d, name, rows):
        p = Path(d) / name
        p.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return str(p)

    def test_identical_and_twice_as_fast(self):
        import io, contextlib, tempfile as tf
        with tf.TemporaryDirectory() as d:
            a = self._write(d, "a.jsonl", [{"question_id": f"q{i}", "sample": 0, "completion": f"x{i}",
                                             "usage": {"completion_tokens": 100}, "seconds": 2.0, "error": None}
                                            for i in range(5)])
            b = self._write(d, "b.jsonl", [{"question_id": f"q{i}", "sample": 0, "completion": f"x{i}" if i else "y",
                                             "usage": {"completion_tokens": 100}, "seconds": 1.0, "error": None}
                                            for i in range(5)])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                L.main(["speed", "--a", a, "--b", b, "--bootstrap", "200"])
            r = json.loads(out.getvalue())
            self.assertEqual(r["pairs"], 5)
            self.assertEqual(r["identical_completions"], 4)
            self.assertFalse(r["all_identical"])
            self.assertEqual(r["differing"], ["q0#0"])
            self.assertAlmostEqual(r["throughput_ratio"], 2.0)
            self.assertAlmostEqual(r["median_request_ratio"], 2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
