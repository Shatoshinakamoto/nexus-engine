#!/usr/bin/env python3
"""scripts/lcb/test_nexus_lcb.py -- unit tests for the NEXUS LiveCodeBench harness and its sandboxed grader.

Covers: safe decoding of upstream test cases (pickle with globals refused, CWE-502), code extraction after
reasoning, stdin and functional grading (pass, wrong answer, timeout, runtime error), a solution that tries to
forge a pass by printing the result marker, network refusal inside the sandbox, pass@k and Wilson maths, and the
thinking cap option (sent only on request, counters of the reply filtered), the `run` stations and `--alternatives`.
Run: python3 -I scripts/lcb/test_nexus_lcb.py
Dependencies: standard library only.
"""

import argparse
import base64
import contextlib
import http.server
import io
import json
import os
import pickle
import subprocess
import sys
import tempfile
import threading
import unittest
import zlib
from pathlib import Path
from unittest import mock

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


class ThinkCap(unittest.TestCase):
    """BML-11: the thinking cap is sent only on request, and only three counters of the reply are kept."""

    def call(self, reply, **options):
        """Run `call_endpoint` with a stand-in for the network; returns (request body, result). Nothing is sent."""
        sent = {}

        class Reply(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        def urlopen(request, timeout):
            sent.update(json.loads(request.data))
            return Reply(json.dumps(reply).encode())

        args = argparse.Namespace(endpoint="http://127.0.0.1:1", model="m", api_key_env=None, max_tokens=8,
                                  temperature=0.0, top_p=1.0, request_timeout=5, **options)
        with mock.patch.object(L.urllib.request, "urlopen", urlopen):
            return sent, L.call_endpoint(args, [{"role": "user", "content": "hi"}], 0)

    def reply(self, **extra):
        return {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], **extra}

    def test_field_is_sent_only_when_asked_for(self):
        for options in ({}, {"max_think_tokens": 0}):
            sent, result = self.call(self.reply(), **options)
            self.assertNotIn("nexus_max_think_tokens", sent)
            self.assertEqual(result["think"], {})
        sent, result = self.call(self.reply(nexus_think={"tokens": 256, "cues": 0, "capped": 1}), max_think_tokens=256)
        self.assertEqual(sent["nexus_max_think_tokens"], 256)
        self.assertEqual(result["think"], {"tokens": 256, "cues": 0, "capped": 1})

    def test_only_known_whole_numbers_are_kept(self):
        # SECURITY: the reply is untrusted; text, floats, booleans, negative and huge numbers are dropped (CWE-20).
        for raw in (None, "x", [1], 5):
            self.assertEqual(L.think_counters({"nexus_think": raw}), {})
        hostile = {"tokens": "9\nforged line", "cues": True, "capped": 1.5, "path": "../x"}
        self.assertEqual(L.think_counters({"nexus_think": hostile}), {})
        self.assertEqual(L.think_counters({"nexus_think": {"tokens": -1, "cues": 10**12, "capped": 2}}), {"capped": 2})

    def test_out_of_range_is_refused_before_any_request(self):
        for bad in ("-1", str(L.MAX_THINK_CAP + 1)):
            with self.assertRaises(SystemExit):
                L.main(["gen", "--problems", "missing", "--out", "missing", "--endpoint", "http://127.0.0.1:1",
                        "--model", "m", "--max-think-tokens", bad])


class Stations(unittest.TestCase):
    """RTM-15 `run` against gen + eval, and RTM-13 `--alternatives`, on a small local server."""

    GOOD = "```python\nprint(int(input()) * 2)\n```"
    BAD = "```python\nprint(0)\n```"

    def setUp(self):
        test = self
        self.paths = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                test.paths.append(self.path)
                text = lambda seed: test.GOOD if seed % 2 == 0 else test.BAD
                if self.path.endswith("alternatives"):
                    seeds = range(body["seed"], body["seed"] + body["k"])
                    reply = {"answers": [{"seed": s, "text": text(s), "tokens": 5} for s in seeds]}
                else:
                    reply = {"choices": [{"message": {"content": text(body["seed"])}, "finish_reason": "stop"}]}
                data = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        with open(self.file("p"), "w") as f:
            for q in ("q1", "q2"):
                f.write(json.dumps({"question_id": q, "platform": "atcoder", "difficulty": "easy", "contest_date": "2025",
                                    "question_content": "double", "starter_code": "", "fn_name": None,
                                    "tests": [{"input": "4\n", "output": "8\n", "testtype": "stdin"}]}) + "\n")

    def file(self, name):
        return os.path.join(self.dir.name, name)

    def call(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(L.main(list(args)), 0)
        return out.getvalue()

    def gen_args(self, out, *extra):
        return ["--problems", self.file("p"), "--out", self.file(out), "--endpoint",
                f"http://127.0.0.1:{self.server.server_port}", "--model", "m", "--n", "2", *extra]

    def rows(self, name):
        with open(self.file(name)) as f:
            return [json.loads(l) for l in f]

    def test_run_gives_the_results_of_gen_then_eval_and_resumes(self):
        self.call("gen", *self.gen_args("s1"))
        self.call("eval", "--problems", self.file("p"), "--samples", self.file("s1"), "--out", self.file("r1"))
        run = ("run", *self.gen_args("s2"), "--results", self.file("r2"), "--wip", "1")
        stats = json.loads(self.call(*run))
        self.assertEqual(self.rows("r1"), self.rows("r2"))
        self.assertEqual((stats["samples"], stats["passed"]), (4, 2))
        # A lost grade is made up without asking the model again.
        kept = self.rows("r2")[:-1]
        with open(self.file("r2"), "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in kept)
        asked = len(self.paths)
        self.assertEqual(json.loads(self.call(*run))["samples"], 1)
        self.assertEqual((self.rows("r1"), len(self.paths)), (self.rows("r2"), asked))

    def test_a_broken_tester_ends_the_run_instead_of_hanging_it(self):
        with mock.patch.object(L, "grade_sample", side_effect=OSError), self.assertRaises(SystemExit):
            self.call("run", *self.gen_args("s"), "--results", self.file("r"), "--wip", "1")

    def test_alternatives_ask_once_per_problem_for_the_same_samples(self):
        self.call("gen", *self.gen_args("s1"))
        self.paths.clear()
        self.call("gen", *self.gen_args("s2", "--alternatives"))
        self.assertEqual(self.paths, ["/v1/nexus/alternatives"] * 2)
        self.assertEqual([r["code"] for r in self.rows("s1")], [r["code"] for r in self.rows("s2")])

    def test_limits(self):
        for extra in (["--alternatives", "--n", "9"], ["--alternatives", "--max-think-tokens", "5"]):
            with self.assertRaises(SystemExit):
                self.call("gen", *self.gen_args("s", *extra))
        for wip in ("0", "65"):
            with self.assertRaises(SystemExit):
                self.call("run", *self.gen_args("s"), "--results", self.file("r"), "--wip", wip)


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
