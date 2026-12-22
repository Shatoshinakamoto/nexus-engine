"""Tests for `scripts/real/needle_check.py` (long-context needle check, PC check BML-PC-3).

Purpose:
    The CI job "E2E suite validation" runs every `tests/test_*.py` file with `unittest discover`. These tests keep
    the needle check exact and safe without a model: the document is the same on every run, the needle sits where
    the depth says, the endpoint allow-list admits loopback only, and replies of a hostile server are refused or
    made harmless. A small HTTP server on 127.0.0.1 stands in for `nexus-runtime serve`.
Inputs: temporary folders; a stub server bound to an ephemeral loopback port; hostile sample replies.
Outputs: unittest results.
Security: test-only code, never shipped (NIST SP 800-218 PW.8). The hostile inputs check the loopback allow-list
    (CWE-918), refused redirects (CWE-601), the reply size cap (CWE-400), field type checks (CWE-20) and printable
    output (CWE-150, CWE-117). The stub binds 127.0.0.1 only and serves no file (NIST SP 800-53 SC-7). Written files
    must have the same bytes on Windows and Linux, so that a SHA-256 names the text (NIST SP 800-53 SI-7).
Dependencies: Python 3.9+ standard library.
Run: python3 -I -m unittest discover -s tests -p "test_needle_check.py"
"""
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
# The script is loaded by path, as the other script tests in this folder do, so `scripts/` needs no package file.
spec = importlib.util.spec_from_file_location("needle_check", ROOT / "scripts/real/needle_check.py")
needle_check = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = needle_check
spec.loader.exec_module(needle_check)

# Tokens the stub adds to every prompt, like a chat template would.
STUB_TEMPLATE_TOKENS = 12


def run_cli(*argv: str) -> tuple[int, str, str]:
    """Run the script's `main` with captured output.

    Returns:
        `(exit code, stdout, stderr)`. An argparse refusal (`SystemExit`) is returned as its exit code.
    Security: in-process call; no shell and no child process (CWE-78).
    """
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = needle_check.main(list(argv))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


REAL_OPEN = io.open


def open_like_windows(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, *rest):
    """`open` with Python's defaults on Windows: a text file opened without `newline` writes CRLF."""
    if "b" not in mode and newline is None and "w" in mode:
        newline = "\r\n"
    return REAL_OPEN(file, mode, buffering, encoding, errors, newline, *rest)


class StubServer:
    """A loopback HTTP server that answers chat requests the way the test asks.

    `mode` picks the behaviour: `good` finds the needle wherever it is; `forgets_deep` finds it only in the first
    80 % of the document; the other modes send a hostile or broken reply. `requests` keeps the parsed bodies.
    Security: binds 127.0.0.1 on a port chosen by the system; handles POST only; logs nothing (CWE-532).
    """

    def __init__(self, mode: str = "good"):
        self.mode = mode
        self.requests: list[dict] = []
        # When set, replies carry a `nexus_telemetry` block whose KV size is this many bytes per prompt token.
        self.kv_bytes_per_token: "int | None" = None
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep the test output quiet
                return

            def do_POST(self):  # noqa: N802 - name set by http.server
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                stub.requests.append({"path": self.path, "body": body})
                if stub.mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", stub.redirect_target)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                payload = stub.reply_for(body)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.redirect_target = "http://127.0.0.1:9/"
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        # A short poll interval keeps `close` quick; the default of half a second adds up over many stubs.
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def reply_for(self, body: dict) -> bytes:
        """Build the reply bytes for one request body, by `mode`."""
        prompt = body["messages"][0]["content"]
        # A stand-in tokenizer: one token per word, plus a fixed template cost.
        tokens = len(prompt.split()) + STUB_TEMPLATE_TOKENS
        lines = prompt.split("\n")
        position = lines.index(needle_check.NEEDLE) / max(1, len(lines))
        found = True
        if self.mode == "forgets_deep":
            found = position < 0.8
        if self.mode == "finds_nothing":
            found = False
        text = needle_check.ANSWER if found else "I do not know."
        if self.mode == "escape":
            text = "\x1b[31m" + needle_check.ANSWER + "\nFAKE  found 9 of 9\r"
        usage: object = {"prompt_tokens": tokens, "completion_tokens": 3, "total_tokens": tokens + 3}
        if self.mode == "garbage":
            return b"<html>not json</html>"
        if self.mode == "huge":
            return b'{"pad": "' + b"x" * (needle_check.MAX_REPLY_BYTES + 10) + b'"}'
        if self.mode == "no_usage":
            usage = {}
        if self.mode == "bool_usage":
            usage = {"prompt_tokens": True}
        if self.mode == "flat_usage":
            usage = {"prompt_tokens": 100}
        if self.mode == "list_content":
            return json.dumps({"choices": [{"message": {"content": ["48213"]}}], "usage": usage}).encode("utf-8")
        reply: dict = {"choices": [{"message": {"role": "assistant", "content": text}}], "usage": usage}
        if self.kv_bytes_per_token is not None:
            reply["nexus_telemetry"] = {
                "kv_cache_bytes": tokens * self.kv_bytes_per_token,
                "tokens_per_sec": 12.34567,
                "ttft_ms": 100.5,
                "total_ms": 250.25,
                "confidence": {"mean": 0.9},
                "note": "\x1b[31mnot a number",
            }
        if self.mode == "bad_telemetry":
            reply["nexus_telemetry"] = {
                "kv_cache_bytes": "many",
                "tokens_per_sec": True,
                "ttft_ms": -5,
                "total_ms": float("nan"),
            }
        if self.mode == "list_telemetry":
            reply["nexus_telemetry"] = ["kv_cache_bytes", 5]
        return json.dumps(reply).encode("utf-8")

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class TemporaryFolderCase(unittest.TestCase):
    """Base class: a private temporary folder per test, removed afterwards (CWE-377)."""

    def setUp(self):
        self.folder = pathlib.Path(tempfile.mkdtemp(prefix="needle-check-test-"))
        self.addCleanup(shutil.rmtree, self.folder, True)

    def stub(self, mode: str = "good") -> StubServer:
        server = StubServer(mode)
        self.addCleanup(server.close)
        return server

    def run_stub(self, server: StubServer, label: str, *extra: str) -> tuple[int, str, str, pathlib.Path]:
        """Run `run` against `server` with two small contexts and two depths."""
        out = self.folder / f"{label}.json"
        code, stdout, stderr = run_cli(
            "run", "--endpoint", server.url, "--model", "stub-model", "--label", label, "--out", str(out),
            "--context-tokens", "400", "900", "--depths", "10", "90", *extra,
        )  # fmt: skip
        return code, stdout, stderr, out


class Document(unittest.TestCase):
    def test_the_document_is_the_same_on_every_call(self):
        first, _ = needle_check.build_prompt(300, 50)
        second, _ = needle_check.build_prompt(300, 50)
        self.assertEqual(first, second)
        # A fixed line, so a change of the filler text (which would make old result files incomparable) is seen.
        self.assertEqual(
            needle_check.filler_line(1),
            "Log entry 00001: station Glen reported foggy skies, wind 11 km/h, reading 159 units.",
        )

    def test_the_needle_is_there_once_and_at_the_asked_depth(self):
        for depth, before in ((0, 0), (10, 20), (50, 100), (90, 180), (100, 200)):
            prompt, position = needle_check.build_prompt(200, depth)
            self.assertEqual(position, before)
            self.assertEqual(prompt.count(needle_check.NEEDLE), 1)
            lines = prompt.split("\n")
            log = lines[lines.index("<log>") + 1 : lines.index("</log>")]
            self.assertEqual(len(log), 201)
            self.assertEqual(log.index(needle_check.NEEDLE), before)
        self.assertTrue(needle_check.build_prompt(5, 50)[0].endswith(needle_check.QUESTION))

    def test_no_filler_line_holds_the_answer(self):
        # SECURITY: if the filler could answer the question, a "found" would prove nothing (fail closed in the
        # builder; here every possible line is checked once).
        lines = [needle_check.filler_line(i) for i in range(1, needle_check.MAX_LINES + 1)]
        self.assertFalse(any(needle_check.ANSWER in line for line in lines))
        self.assertEqual(len(set(lines)), needle_check.MAX_LINES)
        self.assertTrue(all("\n" not in line and line.isascii() for line in lines))

    def test_values_out_of_range_are_refused(self):
        for lines, depth in ((0, 50), (needle_check.MAX_LINES + 1, 50), (10, -1), (10, 101)):
            with self.assertRaises(ValueError):
                needle_check.build_prompt(lines, depth)
        with self.assertRaises(ValueError):
            needle_check.filler_line(0)


class Planning(unittest.TestCase):
    def test_the_line_count_stays_just_below_the_target(self):
        lines = needle_check.plan_lines(16000, 60.0, 27.5)
        self.assertEqual(lines, 579)
        self.assertLessEqual(60.0 + lines * 27.5, 16000)
        self.assertGreater(60.0 + (lines + 1) * 27.5, 16000)
        # A target below the fixed parts still gives one line.
        self.assertEqual(needle_check.plan_lines(200, 500.0, 27.5), 1)

    def test_nonsense_from_the_endpoint_is_refused(self):
        for per_line, overhead in ((0.0, 10.0), (-3.0, 10.0), (5000.0, 10.0), (20.0, -1.0), (20.0, 1e9)):
            with self.assertRaises(needle_check.EndpointError):
                needle_check.plan_lines(2000, overhead, per_line)

    def test_a_context_that_needs_too_many_lines_is_refused(self):
        with self.assertRaises(needle_check.UsageError):
            needle_check.plan_lines(200_000, 0.0, 1.0)


class EndpointAllowList(unittest.TestCase):
    def test_loopback_addresses_are_accepted(self):
        self.assertEqual(needle_check.check_endpoint("http://127.0.0.1:11500"), "http://127.0.0.1:11500")
        self.assertEqual(needle_check.check_endpoint("http://127.0.0.1:11500/"), "http://127.0.0.1:11500")
        self.assertEqual(needle_check.check_endpoint("http://localhost:8080"), "http://localhost:8080")
        self.assertEqual(needle_check.check_endpoint("http://[::1]:9000"), "http://[::1]:9000")
        self.assertEqual(needle_check.check_endpoint("http://127.0.0.2:1"), "http://127.0.0.2:1")

    def test_everything_else_is_refused(self):
        # SECURITY: other machines, metadata addresses, other schemes, paths and user names (CWE-918).
        for url in (
            "https://127.0.0.1:11500",
            "http://example.com:80",
            "http://10.0.0.1:80",
            "http://169.254.169.254:80",
            "http://0.0.0.0:80",
            "http://localhost.example.com:80",
            "http://2130706433:80",
            "http://user@127.0.0.1:80",
            "http://user:word@127.0.0.1:80",
            "http://127.0.0.1:80/v1",
            "http://127.0.0.1:80?x=1",
            "http://127.0.0.1:80#frag",
            "http://127.0.0.1",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:0",
            "http://[fe80::1]:80",
            "file:///etc/passwd",
            "127.0.0.1:11500",
            "",
            "http://127.0.0.1:1" + "1" * 300,
        ):
            with self.assertRaises(needle_check.UsageError, msg=url):
                needle_check.check_endpoint(url)

    def test_the_cli_refuses_a_remote_endpoint_before_any_request(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _, err = run_cli(
                "run", "--endpoint", "http://example.com:80", "--model", "m", "--label", "f32",
                "--out", os.path.join(folder, "r.json"),
            )  # fmt: skip
        self.assertEqual(code, 2)
        self.assertIn("ERROR", err)
        self.assertNotIn("Traceback", err)


class RunAgainstStub(TemporaryFolderCase):
    def test_a_run_writes_every_case_and_asks_greedily(self):
        server = self.stub("good")
        code, stdout, stderr, out = self.run_stub(server, "f32")
        self.assertEqual((code, stderr), (0, ""))
        result = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(result["schema"], needle_check.SCHEMA)
        self.assertEqual((result["found"], result["total"], result["label"]), (4, 4, "f32"))
        self.assertEqual(
            [(c["context_tokens"], c["depth_percent"]) for c in result["cases"]],
            [(400, 10), (400, 90), (900, 10), (900, 90)],
        )
        for case in result["cases"]:
            # The calibration puts every prompt just below its target (one filler line of the stub is 14 tokens).
            self.assertLessEqual(case["prompt_tokens"], case["context_tokens"])
            self.assertGreater(case["prompt_tokens"], case["context_tokens"] - 30)
            self.assertRegex(case["prompt_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(case["found"])
        # Two calibration requests with a one-token budget, then the four cases.
        bodies = [r["body"] for r in server.requests]
        self.assertEqual([b["max_tokens"] for b in bodies], [1, 1, 32, 32, 32, 32])
        self.assertTrue(all(r["path"] == "/v1/chat/completions" for r in server.requests))
        for body in bodies:
            self.assertEqual((body["temperature"], body["stream"], body["model"]), (0, False, "stub-model"))
        self.assertIn("found 4 of 4", stdout)

    def test_a_proxy_in_the_environment_is_not_used(self):
        # SECURITY: loopback traffic must stay on this machine even when a proxy is configured (CWE-918). The
        # address below is a closed port; the run can only pass if the proxy is ignored.
        server = self.stub("good")
        saved = {name: os.environ.get(name) for name in ("HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy")}

        def restore():
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

        self.addCleanup(restore)
        os.environ["HTTP_PROXY"] = os.environ["http_proxy"] = "http://127.0.0.1:9"
        os.environ.pop("NO_PROXY", None)
        os.environ.pop("no_proxy", None)
        code, _, stderr, _ = self.run_stub(server, "f32")
        self.assertEqual((code, stderr), (0, ""))

    def test_a_wrong_out_path_is_reported_before_any_request(self):
        server = self.stub("good")
        for bad in (str(self.folder), str(self.folder / "missing" / "r.json")):
            code, _, err = run_cli(
                "run", "--endpoint", server.url, "--model", "m", "--label", "f32", "--out", bad,
            )  # fmt: skip
            self.assertEqual(code, 2, bad)
            self.assertIn("ERROR", err)
        self.assertEqual(server.requests, [])

    def test_options_out_of_range_are_refused(self):
        server = self.stub("good")
        base = ["run", "--endpoint", server.url, "--out", str(self.folder / "r.json")]
        for extra in (
            ["--model", "bad name", "--label", "f32"],
            ["--model", "m;rm", "--label", "f32"],
            ["--model", "m", "--label", "has space"],
            ["--model", "m", "--label", "x" * 33],
            ["--model", "m", "--label", "f32", "--context-tokens", "199"],
            ["--model", "m", "--label", "f32", "--context-tokens", "200001"],
            ["--model", "m", "--label", "f32", "--context-tokens", "1e4"],
            ["--model", "m", "--label", "f32", "--context-tokens", "400", "400"],
            ["--model", "m", "--label", "f32", "--context-tokens", *[str(300 + i) for i in range(9)]],
            ["--model", "m", "--label", "f32", "--depths", "101"],
            ["--model", "m", "--label", "f32", "--depths", "-1"],
            ["--model", "m", "--label", "f32", "--depths", "50", "50"],
            ["--model", "m", "--label", "f32", "--max-tokens", "0"],
            ["--model", "m", "--label", "f32", "--max-tokens", "4097"],
            ["--model", "m", "--label", "f32", "--request-timeout", "0"],
        ):
            code, _, err = run_cli(*base, *extra)
            self.assertEqual(code, 2, extra)
            self.assertNotIn("Traceback", err)
        self.assertEqual(server.requests, [])


class HostileEndpoint(TemporaryFolderCase):
    def test_broken_replies_end_as_unknown_not_as_a_result(self):
        for mode in ("garbage", "huge", "no_usage", "bool_usage", "flat_usage", "list_content"):
            server = self.stub(mode)
            code, _, err, out = self.run_stub(server, "f32")
            self.assertEqual(code, 3, mode)
            self.assertIn("UNKNOWN", err, mode)
            self.assertNotIn("Traceback", err, mode)
            # SECURITY: fail closed, no result file is written from a reply that could not be read.
            self.assertFalse(out.exists(), mode)

    def test_a_redirect_is_refused_and_not_followed(self):
        # SECURITY: the second stub is where the first one points; it must never see a request (CWE-601, CWE-918).
        target = self.stub("good")
        server = self.stub("redirect")
        server.redirect_target = target.url + "/v1/chat/completions"
        code, _, err, out = self.run_stub(server, "f32")
        self.assertEqual(code, 3)
        self.assertIn("HTTP 302", err)
        self.assertEqual(target.requests, [])
        self.assertFalse(out.exists())

    def test_an_endpoint_that_is_down_is_unknown(self):
        server = StubServer("good")
        url = server.url
        server.close()
        code, _, err = run_cli(
            "run", "--endpoint", url, "--model", "m", "--label", "f32", "--out", str(self.folder / "r.json"),
            "--request-timeout", "5",
        )  # fmt: skip
        self.assertEqual(code, 3)
        self.assertIn("UNKNOWN", err)

    def test_control_characters_in_a_reply_are_not_printed_or_stored(self):
        # SECURITY: a reply may try to colour the terminal or to forge a result line (CWE-150, CWE-117).
        server = self.stub("escape")
        code, stdout, _, out = self.run_stub(server, "f32")
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", stdout)
        self.assertNotIn("\r", stdout)
        self.assertFalse(any(line.startswith("FAKE") for line in stdout.splitlines()))
        result = json.loads(out.read_text(encoding="utf-8"))
        for case in result["cases"]:
            self.assertTrue(case["found"])
            self.assertTrue(all(32 <= ord(ch) < 127 for ch in case["reply"]))
            self.assertLessEqual(len(case["reply"]), needle_check.MAX_STORED_REPLY_CHARS)


class Telemetry(TemporaryFolderCase):
    def test_the_runtime_numbers_are_copied_and_compared(self):
        base = self.stub("good")
        base.kv_bytes_per_token = 1000
        cand = self.stub("good")
        cand.kv_bytes_per_token = 271
        _, stdout, _, f32 = self.run_stub(base, "f32")
        _, _, _, int8c = self.run_stub(cand, "int8c")
        self.assertIn("kv_MiB", stdout)
        case = json.loads(f32.read_text(encoding="utf-8"))["cases"][0]
        # Only the four known numbers are kept; the text and the nested value of the stub are dropped.
        self.assertEqual(
            case["telemetry"],
            {
                "kv_cache_bytes": case["prompt_tokens"] * 1000,
                "tokens_per_sec": 12.346,
                "ttft_ms": 100.5,
                "total_ms": 250.25,
            },
        )
        code, stdout, _ = run_cli("compare", "--base", str(f32), "--cand", str(int8c))
        self.assertEqual(code, 0)
        self.assertEqual(stdout.count("27.1%"), 4)

    def test_a_server_without_the_block_still_works(self):
        _, _, _, out = self.run_stub(self.stub("good"), "f32")
        self.assertTrue(all(c["telemetry"] == {} for c in json.loads(out.read_text(encoding="utf-8"))["cases"]))
        code, stdout, _ = run_cli("compare", "--base", str(out), "--cand", str(out))
        self.assertEqual(code, 0)
        # The size column of each of the four cases shows "-" (unknown), not a made-up ratio.
        self.assertEqual(len([line for line in stdout.splitlines() if line.rstrip().endswith(" -")]), 4)

    def test_values_that_are_not_plain_numbers_are_dropped(self):
        # SECURITY: text, booleans, NaN and negative values from the server never reach the result file (CWE-20).
        for mode in ("bad_telemetry", "list_telemetry"):
            code, _, _, out = self.run_stub(self.stub(mode), "f32")
            self.assertEqual(code, 0, mode)
            cases = json.loads(out.read_text(encoding="utf-8"))["cases"]
            self.assertTrue(all(c["telemetry"] == {} for c in cases), mode)
        self.assertEqual(needle_check.read_telemetry({"kv_cache_bytes": 1e16, "ttft_ms": float("inf")}), {})
        self.assertEqual(needle_check.read_telemetry(None), {})
        plain = {"kv_cache_bytes": 0, "total_ms": 2}
        self.assertEqual(needle_check.read_telemetry(plain), plain)


class Compare(TemporaryFolderCase):
    def results(self) -> tuple[pathlib.Path, pathlib.Path]:
        """Result files of a baseline that finds every needle and a candidate that loses the deep ones."""
        _, _, _, good = self.run_stub(self.stub("good"), "f32")
        _, _, _, weak = self.run_stub(self.stub("forgets_deep"), "int8c")
        return good, weak

    def test_a_lost_needle_fails_and_an_equal_result_passes(self):
        good, weak = self.results()
        code, stdout, _ = run_cli("compare", "--base", str(good), "--cand", str(weak))
        self.assertEqual(code, 1)
        self.assertIn("LOST", stdout)
        self.assertIn("lost 2", stdout)
        self.assertIn("FAILED", stdout)
        code, stdout, _ = run_cli("compare", "--base", str(good), "--cand", str(good))
        self.assertEqual(code, 0)
        self.assertTrue(stdout.rstrip().endswith("PASS"))
        # The pass bar is one-sided: a candidate that finds more than the baseline passes.
        code, stdout, _ = run_cli("compare", "--base", str(weak), "--cand", str(good))
        self.assertEqual(code, 0)
        # Several candidates: one loser fails the whole comparison.
        code, _, _ = run_cli("compare", "--base", str(good), "--cand", str(good), str(weak))
        self.assertEqual(code, 1)

    def test_a_baseline_that_found_nothing_is_called_out(self):
        _, _, _, empty = self.run_stub(self.stub("finds_nothing"), "f32")
        code, stdout, _ = run_cli("compare", "--base", str(empty), "--cand", str(empty))
        self.assertEqual(code, 0)
        self.assertIn("proves nothing", stdout)

    def test_files_that_do_not_match_are_refused(self):
        # SECURITY: a comparison of different experiments must not end as PASS (fail closed, CWE-345).
        good, _ = self.results()
        original = json.loads(good.read_text(encoding="utf-8"))

        def variant(name: str, change) -> pathlib.Path:
            data = json.loads(json.dumps(original))
            change(data)
            path = self.folder / name
            path.write_text(json.dumps(data), encoding="utf-8")
            return path

        def drop_case(data):
            data["cases"].pop()

        def other_prompt(data):
            data["cases"][0]["prompt_sha256"] = "0" * 64

        def found_as_text(data):
            data["cases"][0]["found"] = "yes"

        def twice(data):
            data["cases"].append(dict(data["cases"][0]))

        bad_files = [
            variant("model.json", lambda d: d.update(model="other-model")),
            variant("cases.json", drop_case),
            variant("prompt.json", other_prompt),
            variant("schema.json", lambda d: d.update(schema="something-else")),
            variant("needle.json", lambda d: d.update(answer="11111")),
            variant("type.json", found_as_text),
            variant("twice.json", twice),
            variant("empty.json", lambda d: d.update(cases=[])),
        ]
        not_json = self.folder / "not.json"
        not_json.write_text("{", encoding="utf-8")
        too_large = self.folder / "large.json"
        too_large.write_text(" " * (needle_check.MAX_RESULT_FILE_BYTES + 1), encoding="utf-8")
        for path in [*bad_files, not_json, too_large, self.folder / "missing.json"]:
            code, stdout, err = run_cli("compare", "--base", str(good), "--cand", str(path))
            self.assertEqual(code, 2, path.name)
            self.assertNotIn("PASS", stdout, path.name)
            self.assertNotIn("Traceback", err, path.name)

    def test_a_hostile_label_is_printed_as_plain_text(self):
        good, _ = self.results()
        data = json.loads(good.read_text(encoding="utf-8"))
        data["label"] = "\x1b[2Jf16\nPASS"
        evil = self.folder / "evil.json"
        evil.write_text(json.dumps(data), encoding="utf-8")
        code, stdout, _ = run_cli("compare", "--base", str(good), "--cand", str(evil))
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", stdout)
        self.assertEqual(stdout.count("\nPASS"), 1)


class PromptCommand(unittest.TestCase):
    def test_it_prints_the_prompt_without_any_network(self):
        code, stdout, err = run_cli("prompt", "--lines", "4", "--depth", "50")
        self.assertEqual(code, 0)
        self.assertEqual(stdout.rstrip("\n"), needle_check.build_prompt(4, 50)[0])
        self.assertIn("needle after line 2", err)
        code, _, _ = run_cli("prompt", "--lines", "0", "--depth", "50")
        self.assertEqual(code, 2)


class WrittenFiles(TemporaryFolderCase):
    def test_the_prompt_file_has_the_same_bytes_on_every_system(self):
        linux, windows = self.folder / "linux.txt", self.folder / "windows.txt"
        code, stdout, err = run_cli("prompt", "--lines", "40", "--depth", "50", "--out", str(linux))
        self.assertEqual((code, stdout), (0, ""))
        # `os.fdopen` and `open` both end in `io.open`, so this switches the Windows default on for the script.
        with mock.patch("io.open", open_like_windows), mock.patch("builtins.open", open_like_windows):
            code, _, _ = run_cli("prompt", "--lines", "40", "--depth", "50", "--out", str(windows))
        self.assertEqual(code, 0)
        data = linux.read_bytes()
        self.assertEqual(windows.read_bytes(), data)
        self.assertEqual(data, (needle_check.build_prompt(40, 50)[0] + "\n").encode("utf-8"))
        self.assertNotIn(b"\r", data)
        # The digest on stderr is the one of the file, so the PC and the cloud can compare their texts.
        self.assertIn(f"{len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}", err)

    def test_a_result_file_has_the_same_bytes_on_every_system(self):
        data = {"label": "f32", "cases": [{"found": True, "reply": "48213"}]}
        linux, windows = self.folder / "linux.json", self.folder / "windows.json"
        needle_check.write_json_atomic(str(linux), data)
        with mock.patch("io.open", open_like_windows), mock.patch("builtins.open", open_like_windows):
            needle_check.write_json_atomic(str(windows), data)
        self.assertEqual(windows.read_bytes(), linux.read_bytes())
        self.assertNotIn(b"\r", linux.read_bytes())
        self.assertEqual(json.loads(linux.read_bytes()), data)

    def test_a_prompt_file_that_cannot_be_written_is_a_usage_error(self):
        for bad in (str(self.folder), str(self.folder / "missing" / "p.txt")):
            code, stdout, err = run_cli("prompt", "--lines", "4", "--depth", "50", "--out", bad)
            self.assertEqual((code, stdout), (2, ""), bad)
            self.assertIn("ERROR", err)
        # Nothing is left behind, not even a temporary file.
        self.assertEqual(list(self.folder.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
