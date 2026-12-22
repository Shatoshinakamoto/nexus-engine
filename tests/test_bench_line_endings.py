"""The benchmark scripts write the same bytes on Windows, Linux and macOS.

Purpose:
    A question set and a graded answer are named by the SHA-256 of their bytes. Python turns every "\\n" into
    "\\r\\n" when it writes a text file on Windows, unless the script names the line end. `nbs_adapters.py items` did
    not, so the same GSM8K questions had one SHA-256 on Linux and another one on a Windows computer (2026-12-22).
    Two kinds of tests keep that from coming back:
      * `SameBytes` runs the scripts with Python's Windows defaults for text files switched on (line ends "\\r\\n",
        code page 1252) and compares the bytes. It catches the fault on Linux too, where CI runs.
      * `EveryTextFileNamesItsLineEnd` reads the scripts' source and fails when a text file is written without
        `newline=`, also in code that no test runs.
Inputs: the scripts under `scripts/bench`, `scripts/lcb`, `scripts/decision` and `scripts/research/nbs_*.py`; small
    made-up source files in temporary folders. No network, no model, no `nexus-bench` binary (they are replaced).
Outputs: unittest results.
Security: an integrity value must name the content, not the computer that wrote it (NIST SP 800-53 SI-7). Test-only
    code, never shipped (NIST SP 800-218 PW.8).
Dependencies: Python 3.11+ standard library (the CI job "E2E suite validation" uses Python 3.11).
Run: python3 -I -m unittest discover -s tests -p "test_bench_line_endings.py"
"""
import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name: str, path: str):
    """Load a script of this repository as a module, by path (`scripts/` is not a package)."""
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


adapters = load("line_endings_nbs_adapters", "scripts/bench/nbs_adapters.py")
judge = load("line_endings_nbs_judge_run", "scripts/bench/nbs_judge_run.py")
lcb = load("line_endings_nexus_lcb", "scripts/lcb/nexus_lcb.py")

REAL_OPEN = io.open


def open_like_windows(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, *rest):
    """`open` with the defaults Python has on a Western European or US Windows.

    Only what the caller left out changes: the encoding becomes code page 1252, and "\\n" is written as "\\r\\n".
    A file opened in binary mode, or with both values named, behaves as always.
    """
    if "b" not in mode:
        encoding = encoding or "cp1252"
        if newline is None and any(letter in mode for letter in "wax+"):
            newline = "\r\n"
    return REAL_OPEN(file, mode, buffering, encoding, errors, newline, *rest)


@contextlib.contextmanager
def windows_text_defaults():
    """Switch Python's Windows defaults for text files on, for `open`, `io.open` and `pathlib`."""
    with mock.patch("builtins.open", open_like_windows), mock.patch("io.open", open_like_windows), \
            mock.patch("io.text_encoding", lambda encoding, stacklevel=2: encoding or "cp1252"):
        yield


def quiet():
    """Keep the scripts' own progress lines out of the test output."""
    stack = contextlib.ExitStack()
    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
    return stack


def jsonl(*rows: dict) -> bytes:
    """Rows as a downloaded JSON Lines file would hold them."""
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode("utf-8")


# One small made-up source file per adapter. The texts hold what makes a difference between systems: a line end
# inside a text, a letter outside ASCII, and a separator that `str.splitlines` would break at.
SOURCES = {
    "gsm8k": {"test.jsonl": jsonl({"question": "A café sells 5 cakes.\nHow many?", "answer": "5\n#### 1,000"},
                                  {"question": "Two\u2028parts", "answer": "#### 7"})},
    "math-500": {"test.jsonl": jsonl({"unique_id": "a/1.json", "problem": "1+1\n=?", "answer": "2",
                                      "subject": "Algebra", "level": 1})},
    "bbh": {"navigate.json": json.dumps({"examples": [{"input": "Turn left.\nBack?", "target": "No"}]}).encode()},
    "mmlu-pro": {"test.jsonl": jsonl({"question_id": 7, "question": "Which é?\n", "options": ["a", "b"],
                                      "answer": "B", "category": "law"})},
    "ifeval": {"ifeval_input_data.jsonl": jsonl({"key": 11, "prompt": "Write\ntwo lines.",
                                                 "instruction_id_list": [], "kwargs": []})},
}
# The GSM8K question set above, byte for byte. This is what the SHA-256 of a question set is taken over.
GSM8K_ITEMS = (
    '{"answer":"1000","id":"gsm8k-test-0000","question":"A café sells 5 cakes.\\nHow many?"}\n'
    '{"answer":"7","id":"gsm8k-test-0001","question":"Two\u2028parts"}\n'
).encode("utf-8")


def both_ways(work) -> tuple[dict, dict]:
    """Run `work(folder)` with this system's defaults and with the Windows defaults.

    Returns:
        The files each run wrote, as {path inside the folder: bytes}.
    """
    results = []
    for defaults in (contextlib.nullcontext, windows_text_defaults):
        with tempfile.TemporaryDirectory() as name:
            folder = pathlib.Path(name)
            with defaults(), quiet():
                work(folder)
            results.append({str(p.relative_to(folder)): p.read_bytes() for p in folder.rglob("*") if p.is_file()})
    return results[0], results[1]


class SameBytes(unittest.TestCase):
    """The files of a run do not depend on the operating system."""

    maxDiff = None

    def check(self, here: dict, windows: dict, names: set[str]) -> None:
        """Both runs wrote `names`, with equal bytes and without a carriage return."""
        self.assertLessEqual(names, set(here))
        for name in sorted(here):
            self.assertEqual(here[name], windows.get(name), f"{name} differs on Windows")
            self.assertNotIn(b"\r", here[name], f"{name} holds a carriage return")

    def test_the_windows_defaults_are_really_on(self):
        # Without this check a Python version that opens files another way would make every test here pass.
        with tempfile.TemporaryDirectory() as name, windows_text_defaults():
            first, second = pathlib.Path(name) / "first", pathlib.Path(name) / "second"
            first.write_text("é\n")
            with open(second, "w") as f:
                f.write("é\n")
            self.assertEqual([first.read_bytes(), second.read_bytes()], [b"\xe9\r\n", b"\xe9\r\n"])

    def test_every_question_set_has_one_sha256(self):
        for adapter, files in SOURCES.items():
            with self.subTest(adapter=adapter):
                pins = {n: ("https://example.invalid/" + n, hashlib.sha256(b).hexdigest()) for n, b in files.items()}

                def work(folder: pathlib.Path) -> None:
                    (folder / "src").mkdir()
                    for name, data in files.items():
                        (folder / "src" / name).write_bytes(data)
                    self.assertEqual(
                        adapters.main(["items", adapter, "--src", str(folder / "src"), "--out-dir", str(folder / "out")]), 0)

                with mock.patch.dict(adapters.SOURCES[adapter], files=pins):
                    here, windows = both_ways(work)
                out = {k.replace("\\", "/"): v for k, v in here.items()}
                self.check(here, windows, set(here))
                self.assertIn("out/spec.json", out)
                if adapter == "gsm8k":
                    self.assertEqual(out["out/items.jsonl"], GSM8K_ITEMS)

    def test_a_run_writes_the_same_samples_and_record(self):
        pack = {"benchmark": "gsm8k", "benchmark_version": "1", "items_checked": True,
                "items": {"sha256": hashlib.sha256(GSM8K_ITEMS).hexdigest()}}
        # A model may answer with any line ends; inside JSON they are escaped, so they stay what they were.
        reply = {"text": "First é\r\nthen\n#### 1000", "finish": "stop", "seconds": 1.5,
                 "usage": {"prompt_tokens": 3, "completion_tokens": 4}}

        def work(folder: pathlib.Path) -> None:
            (folder / "items.jsonl").write_bytes(GSM8K_ITEMS)
            arguments = ["run", "--adapter", "gsm8k", "--pack", str(folder), "--endpoint", "http://127.0.0.1:9",
                         "--model", "m", "--model-cid", "c", "--out-dir", str(folder / "run")]
            for _ in range(2):  # the second call resumes: it reads the samples file and writes it again
                self.assertEqual(adapters.main(arguments), 0)

        with mock.patch.object(adapters, "verify_pack", return_value=pack), \
                mock.patch.object(adapters, "call_endpoint", side_effect=lambda *_: dict(reply)) as asked:
            here, windows = both_ways(work)
        self.assertEqual(asked.call_count, 4, "two questions, asked once per folder")
        self.check(here, windows, set(here))
        out = {k.replace("\\", "/"): v for k, v in here.items()}
        self.assertLessEqual({"run/samples.jsonl", "run/result.unsigned.json", "run/summary.json"}, set(out))
        self.assertEqual(json.loads(out["run/samples.jsonl"].split(b"\n")[0])["completion"], reply["text"])

    def test_a_judge_hashes_the_same_answer(self):
        question = "Tom has 3 apples.\r\nHow many é?\n"  # kept as it is, whatever line ends the source has
        digests: list[str] = []

        def nexus_bench(command: list) -> str:
            """Stands in for the program: like `judge commit`, it takes the SHA-256 of the answer file's bytes."""
            if command[2] == "commit":
                answer = pathlib.Path(command[command.index("--answer") + 1]).read_bytes()
                digests.append(hashlib.sha256(answer).hexdigest())
            return "prompt"

        def work(folder: pathlib.Path) -> None:
            (folder / "items.jsonl").write_bytes(jsonl(*({"id": f"q{i}", "question": question, "answer": "3"}
                                                         for i in range(2))))
            arguments = ["nbs_judge_run.py", "--bench", "nexus-bench", "--items", str(folder / "items.jsonl"), "--n", "2",
                         "--endpoint", "http://127.0.0.1:9", "--model", "m", "--judge-cid", "c", "--judge-family", "f",
                         "--key-dir", "k", "--out", str(folder / "out")]
            with mock.patch.object(sys, "argv", arguments):
                self.assertEqual(judge.main(), 0)

        with mock.patch.object(judge, "run", side_effect=nexus_bench), \
                mock.patch.object(judge, "ask", return_value="Right.\nScore: 10"):
            here, windows = both_ways(work)
        self.assertEqual(here, windows)
        out = {k.replace("\\", "/"): v for k, v in here.items()}
        answer = b"Working through the problem step by step gives 3.\nThe answer is 3."
        self.assertEqual(out["out/replies/q0.answer.txt"], answer)
        self.assertEqual(out["out/replies/q0.question.txt"], question.encode("utf-8"))
        self.assertEqual(out["out/replies/q0.reply.txt"], b"Right.\nScore: 10")
        self.assertNotIn(b"\r", out["out/gold.jsonl"])
        # Two items per run, two runs: the same two digests, and the first is the one of the text itself.
        self.assertEqual(digests[:2], digests[2:])
        self.assertEqual(digests[0], hashlib.sha256(answer).hexdigest())

    def test_a_judge_prompt_is_read_as_utf8(self):
        # `nexus-bench judge prompt` prints UTF-8. Without `encoding` Python on Windows reads it as code page 1252, and
        # the judge would be asked about garbled text.
        program = "import sys; sys.stdout.buffer.write('caf\\u00e9 \\u2264 5\\n'.encode('utf-8'))"
        self.assertEqual(judge.run([sys.executable, "-I", "-c", program]), "café ≤ 5\n")
        with mock.patch.object(judge.subprocess, "run") as started:
            judge.run(["nexus-bench"])
        self.assertEqual(started.call_args.kwargs.get("encoding"), "utf-8")

    def test_a_livecodebench_problem_file_has_the_same_bytes(self):
        row = {"question_id": "p1", "platform": "atcoder", "difficulty": "easy", "contest_date": "2026-01-02T00:00:00",
               "question_content": "Add é.\nPrint it.", "starter_code": "", "metadata": "{}",
               "public_test_cases": json.dumps([{"input": "1\n", "output": "2\n", "testtype": "stdin"}]),
               "private_test_cases": json.dumps([{"input": "3\n", "output": "4\n", "testtype": "stdin"}])}

        def work(folder: pathlib.Path) -> None:
            (folder / "test.jsonl").write_bytes(jsonl(row))
            lcb.main(["select", "--release", str(folder / "test.jsonl"), "--out", str(folder / "problems.jsonl")])

        here, windows = both_ways(work)
        self.check(here, windows, {"problems.jsonl"})
        self.assertEqual(json.loads(here["problems.jsonl"])["n_public"], 1)


# The scripts whose files are hashed, signed or compared between computers.
CHECKED = ("scripts/bench/*.py", "scripts/lcb/*.py", "scripts/decision/*.py", "scripts/research/nbs_*.py")


def text_writes_without_line_end(source: str) -> list[int]:
    """The lines of `source` that write a text file and do not name `newline`.

    Covers `open`, `io.open`, `os.fdopen`, `Path.open`, `Path.write_text` and the `tempfile` classes. A mode that is
    not written as a plain text constant counts as a hit, because it can't be checked here (fail closed). The one
    exception is a method such as `archive.open(member)` or `opener.open(request)`: its first argument is no mode.
    """
    hits = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        owner = ""
        if isinstance(function, ast.Attribute):
            name = function.attr
            owner = function.value.id if isinstance(function.value, ast.Name) else "?"
        else:
            name = getattr(function, "id", "")
        named = {k.arg: k.value for k in node.keywords}
        if "newline" in named:
            continue
        if name == "write_text":
            hits.append(node.lineno)
            continue
        if name in ("open", "fdopen"):
            # `os.open` takes flags, not a mode; `path.open("w")` has the mode first, `open(path, "w")` second.
            if owner == "os" and name == "open":
                continue
            place, default = (1 if owner in ("", "io", "os") else 0), "r"
        elif name in ("NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile"):
            place, default = (1 if name == "SpooledTemporaryFile" else 0), "w+b"
        else:
            continue
        mode = named.get("mode", node.args[place] if len(node.args) > place else ast.Constant(default))
        value = mode.value if isinstance(mode, ast.Constant) else None
        if name == "open" and owner not in ("", "io") and "mode" not in named and not isinstance(value, str):
            continue
        if not isinstance(value, str) or ("b" not in value and any(letter in value for letter in "wax+")):
            hits.append(node.lineno)
    return sorted(hits)


class EveryTextFileNamesItsLineEnd(unittest.TestCase):
    """No benchmark script leaves the line ends of a file to the operating system."""

    def test_the_scripts(self):
        found = []
        scripts = [p for pattern in CHECKED for p in sorted(ROOT.glob(pattern)) if not p.name.startswith("test_")]
        self.assertGreaterEqual(len(scripts), 10, "the patterns no longer match the benchmark scripts")
        for path in scripts:
            for line in text_writes_without_line_end(path.read_text(encoding="utf-8")):
                found.append(f"{path.relative_to(ROOT).as_posix()}:{line}")
        self.assertEqual(found, [], 'write text files with newline="\\n" (or newline="" to keep a text as it is), '
                                    "or as bytes: the SHA-256 of the file must not depend on the computer")

    def test_the_check_finds_every_way_to_write_a_text_file(self):
        for bad in ('open(p, "w")', 'open(p, "a", encoding="utf-8")', 'open(p, mode="x")', 'io.open(p, "w")',
                    'os.fdopen(fd, "w")', 'p.open("w")', 'p.write_text(t, encoding="utf-8")', "open(p, m)",
                    'open(p, "r+")', 'tempfile.NamedTemporaryFile("w")', '(a / "b").open("w")', "p.open(mode=m)"):
            self.assertEqual(text_writes_without_line_end(bad), [1], bad)
        for good in ('open(p, "w", newline="\\n")', 'open(p, "w", newline="")', 'open(p, "wb")', "open(p)",
                     'open(p, "r", encoding="utf-8")', "os.open(p, os.O_WRONLY)", "p.open()", 'p.open("rb")',
                     'p.write_bytes(b"x")', 'p.write_text(t, newline="\\n")', "tempfile.NamedTemporaryFile()",
                     "archive.open(member)", "opener.open(request, timeout=60)"):
            self.assertEqual(text_writes_without_line_end(good), [], good)


if __name__ == "__main__":
    unittest.main()
