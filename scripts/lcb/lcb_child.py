#!/usr/bin/env python3
"""scripts/lcb/lcb_child.py -- sandboxed grader for ONE LiveCodeBench-style problem (NEXUS main test method).

Purpose
    Runs model-generated Python against a problem's test cases and prints one JSON result line. It is started by
    ``nexus_lcb.py eval`` as a separate process, one per problem, inside the sandbox described below. Comparison rules
    follow LiveCodeBench's ``lcb_runner/evaluation/testing_util.py`` (MIT): the same import prelude, the same
    ``if __name__ == '__main__'`` unwrapping, stdin problems compared line by line after strip (exact, then element-wise
    ``Decimal``), functional (LeetCode) problems compared with ``==`` after tuple->list, first failure stops grading.
    One deliberate difference: LiveCodeBench runs the solution inside the grader process; here every test runs the
    solution in its own child process that never sees the expected output, so a solution cannot forge a pass
    (reward hacking, CWE-345). Agreement with the official grader is checked by row LCB-3.

Inputs (trust boundary)
    One JSON object on stdin: ``{"code": str, "tests": [{"input": str, "output": str, "testtype": "stdin"|
    "functional"}], "fn_name": str|null, "timeout_s": int}``. ``code`` is UNTRUSTED model output.

Outputs
    One JSON line on stdout: ``{"passed": bool, "n_tests": int, "n_passed": int, "error": str|null}``.

Security controls (the code under test is hostile until proven otherwise)
    * The parent starts this file in a new user + network namespace (``unshare -rn``) when the kernel allows it, so
      the code has no network (NIST SC-7, CWE-918) and no host user rights.
    * Hard resource limits set here before any untrusted code runs: CPU seconds, address space, file size, open
      files, process count (CWE-400, NIST SC-6). Working directory is a fresh temporary folder the parent deletes.
    * Environment is cleared by the parent (no tokens or keys reach the code, CWE-526).
    * Per-test wall-clock timeout (LiveCodeBench's default 6 s), output capped at 8 MiB per test.
    * Solutions run as ``python -I`` with an empty environment and never receive expected outputs.
    * This is defence in depth, not a security boundary as strong as a VM. TODO(security): run the PC pass inside a
      throwaway container or VM (NXDB-PC / LCB-PC rows) for very large runs.

Dependencies
    Python standard library only.
"""

from __future__ import annotations

import ast
import json
import resource
import subprocess
import sys
from decimal import Decimal, InvalidOperation

# Same prelude LiveCodeBench prepends, so solutions that rely on it behave the same.
IMPORT_PRELUDE = (
    "from string import *\nfrom re import *\nfrom datetime import *\nfrom collections import *\n"
    "from heapq import *\nfrom bisect import *\nfrom copy import *\nfrom math import *\nfrom random import *\n"
    "from statistics import *\nfrom itertools import *\nfrom functools import *\nfrom operator import *\n"
    "from io import *\nfrom sys import *\nfrom json import *\nfrom builtins import *\nfrom typing import *\n"
    "import string\nimport re\nimport datetime\nimport collections\nimport heapq\nimport bisect\nimport copy\n"
    "import math\nimport random\nimport statistics\nimport itertools\nimport functools\nimport operator\n"
    "import io\nimport sys\nimport json\nsys.setrecursionlimit(50000)\n"
)

MAX_OUTPUT_CHARS = 8 * 1024 * 1024  # SECURITY: cap captured stdout per test (CWE-400)


def set_limits(cpu_s: int) -> None:
    """Applies hard resource limits to this process before untrusted code runs.

    Args:
        cpu_s: total CPU seconds for the whole problem (all tests).
    Security: bounds CPU, memory, file writes, descriptors and forks (CWE-400, CWE-770).
    """
    limits = [
        (resource.RLIMIT_CPU, (cpu_s, cpu_s + 1)),
        (resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3)),  # 4 GiB address space
        (resource.RLIMIT_FSIZE, (16 * 1024**2, 16 * 1024**2)),  # 16 MiB per written file
        (resource.RLIMIT_NOFILE, (64, 64)),
        (resource.RLIMIT_NPROC, (64, 64)),  # SECURITY: no fork bombs
    ]
    for res, val in limits:
        try:
            resource.setrlimit(res, val)
        except (ValueError, OSError):
            pass  # a limit the platform does not support is skipped, the others still apply


def clean_if_name(code: str) -> str:
    """Unwraps a trailing ``if __name__ == '__main__':`` block (LiveCodeBench behaviour)."""
    try:
        tree = ast.parse(code)
        last = tree.body[-1]
        if isinstance(last, ast.If) and ast.unparse(last.test).strip() == "__name__ == '__main__'":
            return ast.unparse(tree.body[:-1]) + "\n" + ast.unparse(last.body)
    except Exception:  # noqa: BLE001 - unparsable code is graded as-is and fails at compile
        pass
    return code


def _decimals(line: str):
    try:
        return [Decimal(x) for x in line.split()]
    except (InvalidOperation, ValueError):
        return None


def lines_match(pred: str, gold: str) -> bool:
    """LiveCodeBench stdin comparison: stripped lines, exact, else element-wise Decimal."""
    p = [x.strip() for x in pred.strip().split("\n")]
    g = [x.strip() for x in gold.strip().split("\n")]
    if len(p) != len(g):
        return False
    for a, b in zip(p, g):
        if a == b:
            continue
        da, db = _decimals(a), _decimals(b)
        if da is None or db is None or da != db:
            return False
    return True


RESULT_MARKER = "\n<<NEXUS_LCB_RESULT>>"

LAST_STDERR = ""  # last stderr line of a failed test run (detail mode only)
DETAIL_CHARS = 600  # SECURITY: cap on each detail field fed back to a model (CWE-400)

# Wrapper appended to functional (LeetCode-style) solutions. It receives ONLY the call arguments, never the expected
# answer, so code under test cannot forge a pass by printing a result (the grader compares in its own process).
FUNCTIONAL_TAIL = (
    "\n\nimport json as _nx_json, sys as _nx_sys\n"
    "_nx_args = _nx_json.loads(_nx_sys.stdin.read())\n"
    "_nx_cls = globals().get('Solution')\n"
    "_nx_obj = _nx_cls() if isinstance(_nx_cls, type) else None\n"
    "_nx_fn = getattr(_nx_obj, {fn!r}, None) if _nx_obj is not None else globals().get({fn!r})\n"
    "_nx_res = _nx_fn(*_nx_args)\n"
    "if isinstance(_nx_res, tuple): _nx_res = list(_nx_res)\n"
    "_nx_sys.stdout.write({marker!r} + _nx_json.dumps(_nx_res))\n"
)


def run_untrusted(src: str, stdin_text: str, timeout: int) -> tuple[str, str | None]:
    """Runs untrusted source in its own Python process; returns (stdout, error or None).

    Security: separate process (cannot touch the grader's memory or see expected outputs), isolated interpreter
    flags (-I: no user site, no env vars, no cwd on sys.path), inherited rlimits and namespaces from this grader,
    wall-clock timeout, output size cap (CWE-400).
    """
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", src],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={"PATH": "/usr/bin:/bin", "PYTHONHASHSEED": "0"},  # SECURITY: no inherited secrets (CWE-526)
        )
    except subprocess.TimeoutExpired:
        return "", "time limit"
    except OSError as e:
        return "", f"spawn: {type(e).__name__}"
    out = proc.stdout[:MAX_OUTPUT_CHARS]
    if proc.returncode != 0:
        # SystemExit(0) is fine; any other exit code or signal is a runtime error, as in LiveCodeBench.
        tail = (proc.stderr.strip().splitlines() or ["?"])[-1][:200]
        # Full last stderr line (capped at 200 chars) is kept on a module global so detail mode can show it; the
        # error kind alone is returned as before so default results stay byte-identical.
        global LAST_STDERR
        LAST_STDERR = tail
        return out, "runtime: " + tail.split(":")[0]
    return out, None


def _fail(job: dict, res: dict, t: dict | None, got) -> dict:
    """Adds a 'detail' block (first failing test's input, expected and actual output) when job['detail'] is set.

    Used only by accuracy_modes.py on PUBLIC tests (the ones printed in the problem statement), so nothing hidden
    is revealed to the model. Every field is capped at DETAIL_CHARS (CWE-400).
    """
    if job.get("detail") and t is not None:
        res["detail"] = {"input": str(t.get("input", ""))[:DETAIL_CHARS],
                         "expected": str(t.get("output", ""))[:DETAIL_CHARS],
                         "got": ("" if got is None else str(got))[:DETAIL_CHARS],
                         "stderr": LAST_STDERR[:DETAIL_CHARS] if res.get("error", "").startswith("runtime") else ""}
    return res


def grade(job: dict) -> dict:
    """Grades one problem: one fresh process per test, first failure stops (LiveCodeBench order)."""
    tests = job["tests"]
    timeout = int(job.get("timeout_s", 6))
    code = clean_if_name(job["code"])
    functional = bool(tests) and tests[0].get("testtype") == "functional"
    fn = job.get("fn_name") or ""
    if functional and not fn.isidentifier():
        return {"passed": False, "n_tests": len(tests), "n_passed": 0, "error": "bad fn_name"}
    try:
        compile(code, "<solution>", "exec")  # syntax check only; nothing is executed here
    except (SyntaxError, ValueError):
        res = {"passed": False, "n_tests": len(tests), "n_passed": 0, "error": "compile: SyntaxError"}
        if job.get("detail"):
            res["detail"] = {"input": "", "expected": "", "got": "", "stderr": "SyntaxError: the program does not compile"}
        return res
    passed = 0
    for t in tests:
        if functional:
            src = IMPORT_PRELUDE + "\n" + code + FUNCTIONAL_TAIL.format(fn=fn, marker=RESULT_MARKER)
            args = [json.loads(line) for line in t["input"].split("\n")]
            out, err = run_untrusted(src, json.dumps(args), timeout)
            if err:
                return _fail(job, {"passed": False, "n_tests": len(tests), "n_passed": passed, "error": err}, t, out)
            if RESULT_MARKER not in out:
                return _fail(job, {"passed": False, "n_tests": len(tests), "n_passed": passed, "error": "no result"}, t, out)
            try:
                pred = json.loads(out.rsplit(RESULT_MARKER, 1)[1])
            except ValueError:
                return {"passed": False, "n_tests": len(tests), "n_passed": passed, "error": "unserialisable result"}
            ok = pred == json.loads(t["output"])
            got = json.dumps(pred)
        else:
            out, err = run_untrusted(IMPORT_PRELUDE + "\n" + code, t["input"], timeout)
            if err:
                return _fail(job, {"passed": False, "n_tests": len(tests), "n_passed": passed, "error": err}, t, out)
            ok = lines_match(out, t["output"])
            got = out
        if not ok:
            return _fail(job, {"passed": False, "n_tests": len(tests), "n_passed": passed, "error": "wrong answer"}, t, got)
        passed += 1
    return {"passed": True, "n_tests": len(tests), "n_passed": passed, "error": None}


def main() -> int:
    # SECURITY: read the whole job (bounded by the parent) BEFORE limits shrink file descriptors.
    job = json.loads(sys.stdin.read())
    # Per-process CPU cap (inherited by every test process); wall clock is capped per test by run_untrusted.
    set_limits(max(1, min(600, int(job.get("timeout_s", 6)) + 2)))
    try:
        result = grade(job)
    except Exception as e:  # noqa: BLE001 - grader bug: report, never crash silently
        result = {"passed": False, "n_tests": len(job.get("tests", [])), "n_passed": 0, "error": f"grader: {type(e).__name__}"}
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
