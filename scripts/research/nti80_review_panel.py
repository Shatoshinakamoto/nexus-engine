#!/usr/bin/env python3
"""scripts/research/nti80_review_panel.py -- NTI-80 study: review panel versus one read, on planted bugs.

Purpose
    Measures whether a "review panel" (three focused review passes plus a merge, an idea from gstack, MIT) finds more
    real bugs than one plain read when the reviewer is a small local model on the NEXUS native runtime. The plan row is
    NTI-80 in docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md and the design is section 3 of
    docs/research/nti-items/09-orchestration-comparison.md. A Develop "Review" action is built only if the panel wins
    by the gate written there (owner rule 2026-12-06: build only what measures better).

    Three sub-commands:
      build   turns HumanEval (MIT, OpenAI) reference solutions into planted-bug items. Each picked problem gives one
              mutant (one fixed mutation operator applied inside the entry function) and one control (the same
              function, unchanged). A mutant is kept only if the problem's own tests FAIL on it and the control only
              if they PASS, so every planted bug is real and every control is correct. Tests run in a sandbox.
      run     asks the models (OpenAI-compatible /v1/chat/completions on a loopback NEXUS runtime) for each item and
              arm, one greedy sample per call (temperature 0, LiveCodeBench-style), and appends every answer to a
              JSONL cache so an interrupted run resumes where it stopped.
      score   scores the answers: found = the final answer names the planted line (plus or minus one line); false
              alarm = a bug claimed on a control. Paired bootstrap intervals per arm and size, and the gate verdict.

    Arms (same items, same models):
      (a) one read: "is there a bug, where?"
      (b) panel: three focused passes (correctness against the docstring, edge cases, data flow) + a merge by the
          same model
      (c) panel + second model: the same three passes, merged by the OTHER coder size

Inputs (trust boundaries)
    * --humaneval: the HumanEval.jsonl.gz file. Pinned by SHA-256 (PINNED_SHA256); a different file is refused
      (supply-chain integrity, NIST SI-7, CWE-494). Its text is parsed as data (json + ast) and its code is only ever
      EXECUTED inside the sandbox below, never in this process.
    * --endpoint: must be a loopback http URL (the local NEXUS runtime). Other hosts are refused (SSRF, CWE-918), so
      code under review is never sent off the machine.
    * Model answers are untrusted text: they are parsed with one anchored regular expression with bounded repetition
      (no ReDoS, CWE-1333) and stored as data; they are never executed.

Outputs
    build: <out>/items.jsonl (+ <out>/build_summary.json). run: <cache> JSONL (one line per call). score:
    <out>/score.json and <out>/score.md. New output files are created exclusively (no silent overwrite).

Security controls
    * Sandbox for every test execution: `unshare -rn` (new user + network namespace, no network, NIST SC-7) when the
      kernel allows it, `python3 -I` (isolated mode, no user site or environment influence), an EMPTY environment
      (no tokens reach the code, CWE-526), a fresh temporary working directory that is deleted afterwards, hard
      rlimits (CPU, address space, file size, open files, processes; CWE-400/CWE-770) and a wall-clock timeout.
      Same pattern as scripts/lcb (the LiveCodeBench harness). Mutants are our own edits of MIT reference code, so
      this is defence in depth.
    * No shell is ever used (argument lists only, CWE-78).
    * No secrets are read or written; the runtime needs no key on loopback.

Dependencies
    Python 3.10+ standard library only (ast.unparse needs 3.9+). No third-party packages.
"""

from __future__ import annotations

import argparse
import ast
import copy
import difflib
import gzip
import hashlib
import json
import os
import random
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

# SECURITY: the exact HumanEval file this study was built from (openai/human-eval master, data/HumanEval.jsonl.gz,
# fetched 2026-12-12). A different file is refused, so the item set cannot be swapped silently (NIST SI-7).
PINNED_SHA256 = "b796127e635a67f93fb35c04f4cb03cf06f38c8072ee7cee8833d7bee06979ef"

OPERATORS = ("off_by_one", "flipped_comparison", "wrong_variable", "dropped_edge_case", "swapped_arguments")
TEST_TIMEOUT_S = 10  # wall clock per test program (HumanEval tests run in well under a second)
CPU_LIMIT_S = 10

FLIP = {
    ast.Lt: ast.Gt, ast.Gt: ast.Lt, ast.LtE: ast.GtE, ast.GtE: ast.LtE,
    ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In,
    ast.Is: ast.IsNot, ast.IsNot: ast.Is,
}

# ---------------------------------------------------------------------------------------------------------------------
# Sandbox
# ---------------------------------------------------------------------------------------------------------------------


def _limits() -> None:
    """Runs in the child before exec: hard resource limits for the test program.

    Security: bounds CPU, memory, file writes, descriptors and forks (CWE-400, CWE-770), like scripts/lcb/lcb_child.py.
    """
    for res, val in (
        (resource.RLIMIT_CPU, (CPU_LIMIT_S, CPU_LIMIT_S + 1)),
        (resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3)),
        (resource.RLIMIT_FSIZE, (1024**2, 1024**2)),
        (resource.RLIMIT_NOFILE, (64, 64)),
        (resource.RLIMIT_NPROC, (64, 64)),  # SECURITY: no fork bombs
    ):
        try:
            resource.setrlimit(res, val)
        except (ValueError, OSError):
            pass  # a limit the platform lacks is skipped; the others still apply


def sandbox_prefix() -> list:
    """Returns ["unshare", "-rn"] when the kernel allows unprivileged namespaces, else [] with a warning.

    Security: the namespace removes the network (NIST SC-7, CWE-918); without it rlimits, the empty environment and the
    temporary folder still apply.
    """
    exe = shutil.which("unshare")
    if exe and subprocess.run([exe, "-rn", "true"], capture_output=True).returncode == 0:
        return [exe, "-rn"]
    print("WARNING: no network namespace available; test programs are NOT network-isolated", file=sys.stderr)
    return []


def run_tests(module_src: str, test_src: str, entry: str, prefix: list) -> tuple[bool, str]:
    """Runs HumanEval's check(entry) against module_src in the sandbox.

    Args:
        module_src: the full program (imports, helpers, the entry function), possibly mutated.
        test_src: the problem's test code (defines check(candidate)).
        entry: the entry function name (a Python identifier, checked).
        prefix: sandbox_prefix() result.
    Returns:
        (passed, short_reason).
    Security: see the module docstring; the program is written to a file in a fresh temp dir and run with
    `python3 -I FILE` (no -c string building, no shell).
    """
    if not entry.isidentifier():
        return False, "bad-entry"
    program = module_src + "\n\n" + test_src + "\n\ncheck(" + entry + ")\n"
    work = tempfile.mkdtemp(prefix="nti80-")
    try:
        path = os.path.join(work, "prog.py")
        with open(path, "w", encoding="utf-8") as f:
            f.write(program)
        try:
            p = subprocess.run(
                prefix + [sys.executable, "-I", path],
                cwd=work,
                env={},  # SECURITY: empty environment (CWE-526)
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=TEST_TIMEOUT_S,
                preexec_fn=_limits,
            )
        except subprocess.TimeoutExpired:
            return False, "timeout"
        if p.returncode == 0:
            return True, "ok"
        last = (p.stderr.decode("utf-8", "replace").strip().splitlines() or ["?"])[-1]
        return False, last[:120]
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------------------------------------------------
# Mutation operators (pure AST edits inside the entry function, never the docstring)
# ---------------------------------------------------------------------------------------------------------------------


def _entry_fn(tree: ast.Module, entry: str):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == entry:
            return node
    return None


def _body_nodes(fn: ast.FunctionDef):
    """All nodes inside fn's body except its docstring expression, in a stable walk order."""
    body = fn.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    out = []
    for stmt in body:
        out.extend(ast.walk(stmt))
    return out


def _local_names(fn: ast.FunctionDef) -> list:
    """Argument names and names the function assigns, sorted (the candidates for wrong_variable)."""
    names = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            names.add(n.id)
        elif isinstance(n, ast.arg):
            names.add(n.arg)
    return sorted(names)


def sites(tree: ast.Module, entry: str, op: str) -> list:
    """Lists every mutation site of one operator as (description, index) pairs, in a stable order.

    The index is used by apply() on a fresh deep copy, so each candidate mutant is independent.
    """
    fn = _entry_fn(tree, entry)
    if fn is None:
        return []
    nodes = _body_nodes(fn)
    found = []
    if op == "off_by_one":
        for i, n in enumerate(nodes):
            if isinstance(n, ast.Constant) and type(n.value) is int:
                found += [(f"{n.value}->{n.value + 1}", (i, +1)), (f"{n.value}->{n.value - 1}", (i, -1))]
    elif op == "flipped_comparison":
        for i, n in enumerate(nodes):
            if isinstance(n, ast.Compare):
                for j, o in enumerate(n.ops):
                    if type(o) in FLIP:
                        found.append((f"{type(o).__name__}->{FLIP[type(o)].__name__}", (i, j)))
    elif op == "wrong_variable":
        names = _local_names(fn)
        for i, n in enumerate(nodes):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in names:
                for other in names:
                    if other != n.id:
                        found.append((f"{n.id}->{other}", (i, other)))
    elif op == "dropped_edge_case":
        for i, n in enumerate(nodes):
            for field in ("body", "orelse"):
                block = getattr(n, field, None)
                if not isinstance(block, list) or len(block) < 2:
                    continue
                for j, st in enumerate(block):
                    # A guard: an if with no else whose body leaves early (return/raise/continue/break).
                    if isinstance(st, ast.If) and not st.orelse and st.body and isinstance(
                        st.body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break)
                    ):
                        found.append((f"drop guard if {ast.unparse(st.test)[:40]}", (i, field, j)))
    elif op == "swapped_arguments":
        for i, n in enumerate(nodes):
            if isinstance(n, ast.Call) and len(n.args) >= 2 and not any(isinstance(a, ast.Starred) for a in n.args[:2]):
                if ast.unparse(n.args[0]) != ast.unparse(n.args[1]):
                    found.append((f"swap args of {ast.unparse(n.func)[:30]}", (i,)))
            if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Sub, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)):
                if ast.unparse(n.left) != ast.unparse(n.right):
                    found.append((f"swap operands of {type(n.op).__name__}", (i, "binop")))
    return found


def apply(tree: ast.Module, entry: str, op: str, key) -> ast.Module:
    """Applies one site (from sites()) to a deep copy of tree and returns the copy."""
    t = copy.deepcopy(tree)
    nodes = _body_nodes(_entry_fn(t, entry))
    n = nodes[key[0]]
    if op == "off_by_one":
        n.value = n.value + key[1]
    elif op == "flipped_comparison":
        n.ops[key[1]] = FLIP[type(n.ops[key[1]])]()
    elif op == "wrong_variable":
        n.id = key[1]
    elif op == "dropped_edge_case":
        del getattr(n, key[1])[key[2]]
    elif op == "swapped_arguments":
        if len(key) == 2:
            n.left, n.right = n.right, n.left
        else:
            n.args[0], n.args[1] = n.args[1], n.args[0]
    ast.fix_missing_locations(t)
    return t


def changed_lines(control: str, mutant: str) -> list:
    """1-based line numbers in the MUTANT that a reviewer should name for the planted bug.

    A replaced line gives its own number; a deleted block (dropped_edge_case) gives the line just before and just after
    the deletion point, since the bug is "something is missing here".
    """
    a, b = control.splitlines(), mutant.splitlines()
    lines = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag == "replace" or tag == "insert":
            lines += list(range(j1 + 1, j2 + 1))
        elif tag == "delete":
            lines += [max(1, j1), j1 + 1]
    return sorted(set(lines))


def numbered(src: str) -> str:
    """The code as shown to the model: every line prefixed by its 1-based number."""
    return "\n".join(f"{i:>3}: {line}" for i, line in enumerate(src.splitlines(), 1))


def cmd_build(a) -> int:
    """Builds items.jsonl: N problems, each with one killing mutant and its passing control."""
    raw = Path(a.humaneval).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != PINNED_SHA256:  # SECURITY: pinned input (NIST SI-7)
        print(f"refused: HumanEval file sha256 {digest} is not the pinned {PINNED_SHA256}", file=sys.stderr)
        return 2
    rows = [json.loads(l) for l in gzip.decompress(raw).decode("utf-8").splitlines() if l.strip()]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)
    prefix = sandbox_prefix()
    rng = random.Random(a.seed)
    order = list(range(len(rows)))
    rng.shuffle(order)
    items, log = [], []
    per_op = {op: 0 for op in OPERATORS}
    target_per_op = a.n // len(OPERATORS)
    for idx in order:
        if len(items) // 2 >= a.n:
            break
        r = rows[idx]
        try:
            tree = ast.parse(r["prompt"] + r["canonical_solution"])
        except SyntaxError:
            log.append({"task": r["task_id"], "skip": "parse"})
            continue
        control_src = ast.unparse(tree)
        # Short functions make "name a line, plus or minus one" easy to hit by luck, so only functions with enough
        # code lines (docstring excluded) are used; the scorer still reports the chance floor.
        if code_line_count(control_src, r["entry_point"]) < a.min_lines:
            log.append({"task": r["task_id"], "skip": f"fewer than {a.min_lines} code lines"})
            continue
        ok, why = run_tests(control_src, r["test"], r["entry_point"], prefix)
        if not ok:
            log.append({"task": r["task_id"], "skip": f"control fails: {why}"})
            continue
        # Balanced operators: try the operators that are furthest below their share first (stable tie order).
        ops = sorted(OPERATORS, key=lambda o: (per_op[o] >= target_per_op, per_op[o], OPERATORS.index(o)))
        chosen = None
        for op in ops:
            cands = sites(tree, r["entry_point"], op)
            rng.shuffle(cands)
            for desc, key in cands[: a.max_tries]:
                try:
                    mt = apply(tree, r["entry_point"], op, key)
                    mutant_src = ast.unparse(mt)
                    compile(mutant_src, "<mutant>", "exec")
                except (SyntaxError, ValueError, IndexError, TypeError):
                    continue
                if mutant_src == control_src:
                    continue
                killed, why = run_tests(mutant_src, r["test"], r["entry_point"], prefix)
                if killed:
                    continue  # equivalent mutant (tests still pass): not a real bug, skip
                lines = changed_lines(control_src, mutant_src)
                if not lines:
                    continue
                chosen = (op, desc, mutant_src, lines, why)
                break
            if chosen:
                break
        if not chosen:
            log.append({"task": r["task_id"], "skip": "no killing mutant"})
            continue
        op, desc, mutant_src, lines, why = chosen
        per_op[op] += 1
        base = {"task_id": r["task_id"], "entry": r["entry_point"]}
        items.append(dict(base, id=f"M{len(items) // 2 + 1:02d}", kind="mutant", op=op, mutation=desc,
                          bug_lines=lines, test_failure=why, code=mutant_src))
        items.append(dict(base, id=f"C{len(items) // 2 + 1:02d}", kind="control", op=None, mutation=None,
                          bug_lines=[], test_failure=None, code=control_src))
    with open(out / "items.jsonl", "x", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it) + "\n")
    summary = {"humaneval_sha256": digest, "seed": a.seed, "min_lines": a.min_lines, "pairs": len(items) // 2,
               "per_operator": per_op,
               "sandbox": "unshare -rn" if prefix else "none", "skipped": log}
    with open(out / "build_summary.json", "x", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps({k: v for k, v in summary.items() if k != "skipped"}))
    return 0


# ---------------------------------------------------------------------------------------------------------------------
# Model calls
# ---------------------------------------------------------------------------------------------------------------------

SYSTEM = (
    "You review Python code for bugs. The code is meant to do exactly what its docstring says. "
    "Lines are numbered. Most code you are shown is correct; say NO BUG unless you can point to a line that is wrong."
)
ANSWER_RULE = (
    "Start your reply with exactly one line, either `ANSWER: LINE <number>` naming the single most likely wrong line, "
    "or `ANSWER: NO BUG`. Then give one short sentence of reason."
)
FOCUS = {
    "one_read": "Review this code. Is there a bug? If there is, where?",
    "correctness": "Focus only on correctness against the docstring: for ordinary inputs, does the code compute what "
                   "the docstring and its examples describe?",
    "edge_cases": "Focus only on edge cases: empty inputs, single items, boundaries and limits of loops and slices, "
                  "first and last elements, zero and negative numbers.",
    "data_flow": "Focus only on data flow: is each variable the right one where it is used, are values updated and "
                 "returned, are arguments and operands in the right order?",
}
PASSES = ("correctness", "edge_cases", "data_flow")
PASS_TITLE = {"correctness": "correctness", "edge_cases": "edge cases", "data_flow": "data flow"}
ANSWER_RE = re.compile(r"ANSWER:\s*(?:LINE\s*(\d{1,4})|(NO\s*BUG))", re.IGNORECASE)


def check_endpoint(url: str) -> str:
    """Accepts only http://127.0.0.1|localhost|[::1]:PORT (SSRF guard, CWE-918). Returns the URL without a slash."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1") or u.path not in ("", "/"):
        raise SystemExit(f"refused: endpoint must be a loopback http URL, got {url!r}")
    return url.rstrip("/")


def chat(endpoint: str, model: str, user: str, max_tokens: int, timeout: int) -> dict:
    """One greedy chat completion. Returns {"text", "prompt_tokens", "completion_tokens", "seconds"}."""
    body = json.dumps({
        "model": model, "temperature": 0, "seed": 0, "max_tokens": max_tokens, "stream": False,
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
    }).encode()
    req = urllib.request.Request(endpoint + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    # The endpoint is loopback (checked), so no proxy: an empty ProxyHandler keeps the request on this machine instead
    # of sending code under review to an outbound proxy (it does not change the proxy settings of anything else).
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t0 = time.time()
    with opener.open(req, timeout=timeout) as resp:  # SECURITY: loopback only (checked)
        data = json.loads(resp.read(4 * 1024 * 1024))
    usage = data.get("usage") or {}
    return {"text": data["choices"][0]["message"]["content"] or "", "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"), "seconds": round(time.time() - t0, 2)}


def parse_answer(text: str):
    """Returns ("line", n), ("none", None) or ("unparsed", None) from a model reply (first ANSWER line wins)."""
    m = ANSWER_RE.search(text[:4000])
    if not m:
        return ("unparsed", None)
    if m.group(1):
        return ("line", int(m.group(1)))
    return ("none", None)


def review_prompt(code: str, focus: str) -> str:
    # Code first, instruction last: the code part is a shared prefix across the one-read and the three passes, so the
    # runtime's prefix cache can reuse it.
    return f"```python\n{numbered(code)}\n```\n\n{FOCUS[focus]}\n{ANSWER_RULE}"


def merge_prompt(code: str, pass_texts: dict) -> str:
    parts = [f"```python\n{numbered(code)}\n```\n", "Three reviewers each looked at one aspect of this code:"]
    for i, p in enumerate(PASSES, 1):
        parts.append(f"Reviewer {i} ({PASS_TITLE[p]}): {pass_texts[p].strip()[:400]}")
    parts.append("Reviewers can be wrong. Check each claim against the code yourself and decide.\n" + ANSWER_RULE)
    return "\n".join(parts)


def cmd_run(a) -> int:
    """Runs every call of one phase, appending to the cache; skips calls already cached (resume)."""
    endpoint = check_endpoint(a.endpoint)
    items = [json.loads(l) for l in open(a.items, encoding="utf-8")]
    if a.limit:
        keep = {it["task_id"] for it in items[: 2 * a.limit]}
        items = [it for it in items if it["task_id"] in keep]
    cache = Path(a.cache)
    done = {}
    if cache.exists():
        for l in open(cache, encoding="utf-8"):
            c = json.loads(l)
            done[(c["item"], c["call"], c["model"])] = c
    calls = []
    for it in items:
        if a.phase == "panel":
            for f in ("one_read",) + PASSES:
                calls.append((it, f, a.model, review_prompt(it["code"], f)))
        calls.append((it, "merge", None, None))  # filled below once passes exist
    n_new = 0
    with open(cache, "a", encoding="utf-8") as out:
        for it, call, model, prompt in calls:
            if call == "merge":
                panel_model = a.panel_model or a.model
                texts = {p: done.get((it["id"], p, panel_model), {}).get("text") for p in PASSES}
                if any(t is None for t in texts.values()):
                    continue  # the panel for this item has not run yet
                call = "merge_same" if panel_model == a.model else "merge_other"
                model, prompt = a.model, merge_prompt(it["code"], texts)
                key_call = f"{call}:{panel_model}"
            else:
                key_call = call
            if (it["id"], key_call, model) in done:
                continue
            try:
                r = chat(endpoint, model, prompt, a.max_tokens, a.timeout)
            except Exception as e:  # noqa: BLE001 - record and continue; the score marks it as an error
                r = {"text": "", "error": type(e).__name__, "prompt_tokens": None, "completion_tokens": None,
                     "seconds": None}
            rec = {"item": it["id"], "call": key_call, "model": model, **r}
            out.write(json.dumps(rec) + "\n")
            out.flush()
            done[(it["id"], key_call, model)] = rec
            n_new += 1
            if a.verbose:
                kind, n = parse_answer(r["text"])
                print(f"{it['id']} {key_call} {model}: {kind} {n} ({r['seconds']} s)", flush=True)
    print(json.dumps({"phase": a.phase, "model": a.model, "new_calls": n_new}))
    return 0


# ---------------------------------------------------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------------------------------------------------


def outcome(item: dict, text: str | None) -> dict:
    """found / false_alarm / claimed for one final answer on one item."""
    kind, n = parse_answer(text or "")
    claimed = kind == "line"
    if item["kind"] == "mutant":
        hit = claimed and any(abs(n - b) <= 1 for b in item["bug_lines"])
        exact = claimed and n in item["bug_lines"]
        return {"found": hit, "found_exact": exact, "claimed": claimed, "wrong_line": claimed and not hit,
                "unparsed": kind == "unparsed"}
    return {"false_alarm": claimed, "claimed": claimed, "unparsed": kind == "unparsed"}


def code_lines_of(code: str, entry: str) -> list:
    """1-based line numbers of the entry function's code in `code`, docstring and signature excluded."""
    fn = _entry_fn(ast.parse(code), entry)
    first = fn.body[0]
    is_doc = isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str)
    start = first.end_lineno + 1 if is_doc else first.lineno
    return list(range(start, fn.end_lineno + 1))


def code_line_count(code: str, entry: str) -> int:
    return len(code_lines_of(code, entry))


def chance_found(item: dict) -> float:
    """Share of the entry function's code lines (docstring excluded) that would count as found for this mutant.

    This is what a reviewer that always names a random code line would score, a floor for reading the found rates.
    """
    code_lines = code_lines_of(item["code"], item["entry"]) or [1]
    return sum(1 for l in code_lines if any(abs(l - b) <= 1 for b in item["bug_lines"])) / len(code_lines)


def bootstrap_diff(x: list, y: list, iters: int, seed: int) -> tuple[float, float]:
    """95% paired bootstrap interval of mean(y) - mean(x) over items (x, y are 0/1 lists of equal length)."""
    rng = random.Random(seed)
    n = len(x)
    diffs = []
    for _ in range(iters):
        idx = [rng.randrange(n) for _ in range(n)]
        diffs.append(sum(y[i] - x[i] for i in idx) / n)
    diffs.sort()
    return diffs[int(0.025 * iters)], diffs[int(0.975 * iters) - 1]


def cmd_score(a) -> int:
    items = [json.loads(l) for l in open(a.items, encoding="utf-8")]
    calls = {}
    for l in open(a.cache, encoding="utf-8"):
        c = json.loads(l)
        calls[(c["item"], c["call"], c["model"])] = c
    sizes = {"small": a.small, "large": a.large}
    result = {"sizes": {}, "gate": {}}
    for size, model in sizes.items():
        other = a.large if size == "small" else a.small
        arms = {
            "a_one_read": lambda it: calls.get((it["id"], "one_read", model)),
            "b_panel": lambda it: calls.get((it["id"], f"merge_same:{model}", model)),
            "c_panel_second_model": lambda it: calls.get((it["id"], f"merge_other:{model}", other)),
        }
        per_pass = {p: (lambda it, p=p: calls.get((it["id"], p, model))) for p in PASSES}
        res = {"model": model, "arms": {}, "passes": {}}
        mutants = [it for it in items if it["kind"] == "mutant"]
        controls = [it for it in items if it["kind"] == "control"]
        res["chance_found_pct"] = round(100 * sum(chance_found(it) for it in mutants) / max(1, len(mutants)), 1)
        vec = {}
        for name, get in list(arms.items()) + list(per_pass.items()):
            m_out = [outcome(it, (get(it) or {}).get("text")) for it in mutants]
            c_out = [outcome(it, (get(it) or {}).get("text")) for it in controls]
            missing = sum(1 for it in items if get(it) is None)
            row = {
                "found": sum(o["found"] for o in m_out), "mutants": len(mutants),
                "found_pct": round(100 * sum(o["found"] for o in m_out) / max(1, len(mutants)), 1),
                "found_exact": sum(o["found_exact"] for o in m_out),
                "wrong_line": sum(o["wrong_line"] for o in m_out),
                "false_alarms": sum(o["false_alarm"] for o in c_out), "controls": len(controls),
                "false_alarm_pct": round(100 * sum(o["false_alarm"] for o in c_out) / max(1, len(controls)), 1),
                "unparsed": sum(o["unparsed"] for o in m_out + c_out), "missing_calls": missing,
                "found_by_op": {op: sum(o["found"] for o, it in zip(m_out, mutants) if it["op"] == op)
                                for op in OPERATORS},
            }
            (res["arms"] if name in arms else res["passes"])[name] = row
            vec[name] = ([int(o["found"]) for o in m_out], [int(o["false_alarm"]) for o in c_out])
        for name in ("b_panel", "c_panel_second_model"):
            lo, hi = bootstrap_diff(vec["a_one_read"][0], vec[name][0], a.iters, a.seed)
            flo, fhi = bootstrap_diff(vec["a_one_read"][1], vec[name][1], a.iters, a.seed + 1)
            d_found = res["arms"][name]["found_pct"] - res["arms"]["a_one_read"]["found_pct"]
            d_fa = res["arms"][name]["false_alarm_pct"] - res["arms"]["a_one_read"]["false_alarm_pct"]
            res["arms"][name]["vs_one_read"] = {
                "found_points": round(d_found, 1), "found_ci95": [round(100 * lo, 1), round(100 * hi, 1)],
                "false_alarm_points": round(d_fa, 1), "false_alarm_ci95": [round(100 * flo, 1), round(100 * fhi, 1)],
                # Gate as written (>= +10 found, <= +5 false alarms), plus: the found gain's interval must exclude 0
                # (owner rule: build only on a real, measured improvement).
                # A missing answer in either arm makes the comparison incomplete, so the gate is not met.
                "gate_met": d_found >= 10 and d_fa <= 5 and lo > 0 and res["arms"][name]["missing_calls"] == 0
                and res["arms"]["a_one_read"]["missing_calls"] == 0,
            }
        result["sizes"][size] = res
    for name in ("b_panel", "c_panel_second_model"):
        result["gate"][name] = all(result["sizes"][s]["arms"][name]["vs_one_read"]["gate_met"] for s in sizes)
    result["gate"]["any_arm"] = any(result["gate"].values())
    out = Path(a.out)
    with open(out / "score.json", "x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    lines = ["| size | arm | found | exact line | wrong line | false alarms | unparsed / missing | vs one read (found, 95% CI) "
             "| vs one read (false alarms, 95% CI) |", "|---|---|---|---|---|---|---|---|---|"]
    for size, res in result["sizes"].items():
        for name, row in list(res["arms"].items()) + [(f"pass: {k}", v) for k, v in res["passes"].items()]:
            vs = row.get("vs_one_read")
            lines.append(
                f"| {size} | {name} | {row['found']}/{row['mutants']} ({row['found_pct']}%) | {row['found_exact']} | "
                f"{row['wrong_line']} | "
                f"{row['false_alarms']}/{row['controls']} ({row['false_alarm_pct']}%) | "
                f"{row['unparsed']} / {row['missing_calls']} | "
                + (f"{vs['found_points']:+} ({vs['found_ci95'][0]:+}..{vs['found_ci95'][1]:+}) |"
                   f" {vs['false_alarm_points']:+} ({vs['false_alarm_ci95'][0]:+}..{vs['false_alarm_ci95'][1]:+}) |"
                   if vs else " | |")
            )
    lines.append("")
    for size, res in result["sizes"].items():
        lines.append(f"Chance floor ({size}): naming a random code line finds {res['chance_found_pct']}% of mutants.")
    lines.append(f"Gate (both sizes): panel {result['gate']['b_panel']}, panel + second model "
                 f"{result['gate']['c_panel_second_model']}")
    with open(out / "score.md", "x", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


def cmd_all(a) -> int:
    """The whole study in order: build, small panel, large panel, cross merges, score.

    Order keeps model swaps to a minimum: the large model is loaded once for its panel and for merging the small
    model's passes, then the small model merges the large model's passes.
    """
    out = Path(a.out)
    ns = argparse.Namespace
    rc = cmd_build(ns(humaneval=a.humaneval, out=a.out, n=a.n, seed=a.seed, max_tries=a.max_tries,
                       min_lines=a.min_lines))
    if rc:
        return rc
    items, cache = str(out / "items.jsonl"), str(out / "answers.jsonl")
    common = dict(items=items, cache=cache, endpoint=a.endpoint, max_tokens=a.max_tokens, timeout=a.timeout,
                  limit=0, verbose=True)
    for model, phase, panel in ((a.small, "panel", None), (a.large, "panel", None), (a.large, "merge", a.small),
                                (a.small, "merge", a.large)):
        print(f"== phase {phase} model {model} panel {panel or model}", flush=True)
        rc = cmd_run(ns(model=model, phase=phase, panel_model=panel, **common))
        if rc:
            return rc
    return cmd_score(ns(items=items, cache=cache, small=a.small, large=a.large, out=a.out, iters=a.iters,
                        seed=a.seed))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build planted-bug items from HumanEval")
    b.add_argument("--humaneval", required=True, help="path to HumanEval.jsonl.gz (pinned SHA-256)")
    b.add_argument("--out", required=True, help="NEW output directory")
    b.add_argument("--n", type=int, default=30, help="number of mutant/control pairs (default 30)")
    b.add_argument("--seed", type=int, default=80, help="selection seed (default 80)")
    b.add_argument("--max-tries", type=int, default=12, help="candidate sites tried per operator (default 12)")
    b.add_argument("--min-lines", type=int, default=6, help="minimum code lines in the function (default 6)")
    r = sub.add_parser("run", help="ask the model(s); resumable")
    r.add_argument("--items", required=True)
    r.add_argument("--cache", required=True, help="JSONL answer cache (appended)")
    r.add_argument("--endpoint", required=True, help="loopback runtime URL, e.g. http://127.0.0.1:11532")
    r.add_argument("--model", required=True, help="model id that answers in this phase")
    r.add_argument("--phase", choices=("panel", "merge"), required=True,
                   help="panel: one read + three passes + same-model merge; merge: merge another model's passes")
    r.add_argument("--panel-model", help="whose passes to merge (merge phase; default: --model)")
    r.add_argument("--max-tokens", type=int, default=64)
    r.add_argument("--timeout", type=int, default=600)
    r.add_argument("--limit", type=int, default=0, help="only the first N pairs (0 = all)")
    r.add_argument("--verbose", action="store_true")
    s = sub.add_parser("score", help="score cached answers")
    s.add_argument("--items", required=True)
    s.add_argument("--cache", required=True)
    s.add_argument("--small", required=True, help="small model id")
    s.add_argument("--large", required=True, help="large model id")
    s.add_argument("--out", required=True, help="existing directory for score.json / score.md (new files)")
    s.add_argument("--iters", type=int, default=10000)
    s.add_argument("--seed", type=int, default=80)
    w = sub.add_parser("all", help="build + all model phases + score, in one go")
    w.add_argument("--humaneval", required=True)
    w.add_argument("--out", required=True, help="NEW output directory")
    w.add_argument("--n", type=int, default=30)
    w.add_argument("--seed", type=int, default=80)
    w.add_argument("--max-tries", type=int, default=12)
    w.add_argument("--min-lines", type=int, default=6)
    w.add_argument("--endpoint", required=True)
    w.add_argument("--small", required=True)
    w.add_argument("--large", required=True)
    w.add_argument("--max-tokens", type=int, default=64)
    w.add_argument("--timeout", type=int, default=600)
    w.add_argument("--iters", type=int, default=10000)
    a = ap.parse_args()
    return {"build": cmd_build, "run": cmd_run, "score": cmd_score, "all": cmd_all}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
