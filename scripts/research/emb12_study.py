#!/usr/bin/env python3
"""EMB-12 (cliche library) and EMB-9 (blackboard) study: do they beat plain free-form edits by a local model?

Purpose:
    Plan rows EMB-12 and EMB-9 (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md) are [study] rows: build only if a
    measurement shows a real gain. This script measures both on the fixed task set in emb12_tasks.py with a local
    model served by `nexus-runtime serve` (OpenAI-compatible /v1/chat/completions).

    Conditions (each task: one function, a change request, a hidden test):
      free      the model rewrites the whole function (greedy). Baseline.
      cliche    the model picks one named edit pattern from a small library and fills its slots as JSON; the
                pattern is rendered by code, not by the model. "none" falls back to `free` (EMB-12).
      best3     three sampled free-form rewrites with one prompt; the first that passes the test wins
                (compute-matched baseline for the blackboard).
      board3    three specialists with different prompts each post a rewrite and a confidence 0..1 to a board;
                board3-test picks the first that passes, board3-conf picks the highest confidence without running
                the test (EMB-9).
    A task counts as solved when the edited function passes its test in a fresh `python3 -I` process within 10 s.

Inputs: --url of the running server, --model name, --out JSON path. --selfcheck runs oracle answers only.
Outputs: a JSON report (per task, per condition: ok, failure kind, tokens) and a summary on stdout.

Security:
    Model output is executed (CWE-94), accepted for this offline study only: the model is local, the inputs are the
    fixed fixtures, each run is a separate isolated interpreter (`-I`) in a temp folder with a 10 s timeout, and
    nothing touches the network or the repository. The HTTP client talks only to the --url given (loopback).

Dependencies: Python standard library only.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from emb12_tasks import TASKS  # noqa: E402

# ---- the cliche library: name -> (slots, renderer). Renderers edit the function source, never the model. ----

def _body_insert(src, lines):
    """Insert `lines` as the first statements of the function body (after the def line)."""
    head, rest = src.split("\n", 1)
    return head + "\n" + "".join("    " + ln + "\n" for ln in lines) + rest


def _rx_ident(v):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(v)):
        raise ValueError("bad identifier")
    return str(v)


def _rx_literal(v):
    # SECURITY (study): only numbers, None, True/False, quoted strings or [] / {} literals as slot values.
    s = str(v).strip()
    if re.fullmatch(r"-?\d+(\.\d+)?|None|True|False|\[\]|\{\}|'[^'\\\n]*'|\"[^\"\\\n]*\"", s):
        return s
    raise ValueError("bad literal")


CLICHES = {
    "guard_none_return": ("param, value", "if <param> is None: return <value>",
                          lambda s, a: _body_insert(s, [f"if {_rx_ident(a['param'])} is None:", f"    return {_rx_literal(a['value'])}"])),
    "default_if_none": ("param, value", "if <param> is None: <param> = <value>",
                        lambda s, a: _body_insert(s, [f"if {_rx_ident(a['param'])} is None:", f"    {_rx_ident(a['param'])} = {_rx_literal(a['value'])}"])),
    "clamp_param": ("param, lo, hi", "<param> = max(<lo>, min(<hi>, <param>))",
                    lambda s, a: _body_insert(s, [f"{_rx_ident(a['param'])} = max({_rx_literal(a['lo'])}, min({_rx_literal(a['hi'])}, {_rx_ident(a['param'])}))"])),
    "require_range": ("param, lo, hi", "if not (<lo> <= <param> <= <hi>): raise ValueError",
                      lambda s, a: _body_insert(s, [f"if not ({_rx_literal(a['lo'])} <= {_rx_ident(a['param'])} <= {a_hi(a)}):", f"    raise ValueError('{_rx_ident(a['param'])} out of range')"])),
    "require_type": ("param, type", "if not isinstance(<param>, <type>): raise TypeError",
                     lambda s, a: _body_insert(s, [f"if not isinstance({_rx_ident(a['param'])}, {_rx_ident(a['type'])}):", f"    raise TypeError('{_rx_ident(a['param'])} has the wrong type')"])),
    "require_nonempty": ("param", "if not <param>: raise ValueError",
                         lambda s, a: _body_insert(s, [f"if not {_rx_ident(a['param'])}:", f"    raise ValueError('{_rx_ident(a['param'])} is empty')"])),
    "strip_text": ("param", "<param> = <param>.strip()",
                   lambda s, a: _body_insert(s, [f"{_rx_ident(a['param'])} = {_rx_ident(a['param'])}.strip()"])),
    "lower_text": ("param", "<param> = <param>.lower()",
                   lambda s, a: _body_insert(s, [f"{_rx_ident(a['param'])} = {_rx_ident(a['param'])}.lower()"])),
    "dedupe_list": ("param", "<param> = list(dict.fromkeys(<param>))",
                    lambda s, a: _body_insert(s, [f"{_rx_ident(a['param'])} = list(dict.fromkeys({_rx_ident(a['param'])}))"])),
    "memoize": ("", "@functools.lru_cache(maxsize=None) on the function",
                lambda s, a: "import functools\n@functools.lru_cache(maxsize=None)\n" + s),
}


def a_hi(a):
    """`hi` for require_range: a literal or an expression of the form len(<ident>) - 1."""
    v = str(a["hi"]).strip()
    m = re.fullmatch(r"len\(([A-Za-z_][A-Za-z0-9_]*)\)\s*-\s*1", v)
    if m:
        return f"len({m.group(1)}) - 1"
    return _rx_literal(v)


# ---- oracle answers for --selfcheck (prove every test is solvable and the cliche split is right) ----
ORACLE_CLICHE = {
    "t01": ("guard_none_return", {"param": "radius", "value": "0"}),
    "t02": ("strip_text", {"param": "name"}),
    "t03": ("clamp_param", {"param": "level", "lo": "0", "hi": "100"}),
    "t04": ("require_range", {"param": "n", "lo": "0", "hi": "len(items) - 1"}),
    "t05": ("memoize", {}),
    "t06": ("require_type", {"param": "text", "type": "str"}),
    "t07": ("require_nonempty", {"param": "values"}),
    "t08": ("lower_text", {"param": "role"}),
    "t09": ("guard_none_return", {"param": "prices", "value": "0"}),
    "t10": ("dedupe_list", {"param": "tags"}),
    "t11": ("default_if_none", {"param": "bucket", "value": "[]"}),
    "t12": ("require_range", {"param": "whole", "lo": "1", "hi": "1000000"}),
    "t13": ("lower_text", {"param": "title"}),
    "t14": ("clamp_param", {"param": "rpm", "lo": "100", "hi": "3000"}),
    "t15": ("require_nonempty", {"param": "text"}),
    "t16": ("require_type", {"param": "amount", "type": "float"}),
}
ORACLE_FREE = {
    "u01": "def total_with_tax(prices):\n    return round(sum(prices) * 1.08, 2)\n",
    "u02": "def top_scores(scores):\n    return sorted(scores, reverse=True)[:3]\n",
    "u03": "def positives(nums):\n    return [n for n in nums if n > 0]\n",
    "u04": "def initials(name):\n    return ''.join(w[0].upper() for w in name.split())\n",
    "u05": "def count_vowels(s):\n    return sum(c in 'aeiou' for c in s.lower())\n",
    "u06": "def merge_counts(a, b):\n    out = dict(a)\n    for k, v in b.items():\n        out[k] = out.get(k, 0) + v\n    return out\n",
    "u07": "def chunk(items, size):\n    return [items[i:i + size] for i in range(0, len(items), size)]\n",
    "u08": "def parse_kv(line):\n    out = {}\n    for part in line.split(';'):\n        if '=' in part:\n            k, v = part.split('=', 1)\n            out[k.strip()] = v.strip()\n    return out\n",
}


def run_test(task, src):
    """Runs the task's test against `src` in an isolated interpreter. Returns (ok, kind)."""
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.py")
        with open(p, "w") as f:
            f.write(src + "\n\n" + task["test"] + "\n")
        try:
            r = subprocess.run([sys.executable, "-I", p], capture_output=True, timeout=10, cwd=d)
        except subprocess.TimeoutExpired:
            return False, "timeout"
    if r.returncode == 0:
        return True, "ok"
    err = r.stderr.decode(errors="replace")
    if "SyntaxError" in err or "IndentationError" in err:
        return False, "syntax"
    if "AssertionError" in err or "no error" in err:
        return False, "wrong"
    return False, "error"


def extract_function(text, func):
    """Pulls `def func(...)` (and decorators/imports right above it) out of a model reply."""
    m = re.search(r"```(?:python)?\n(.*?)```", text, re.S)
    code = m.group(1) if m else text
    lines = code.split("\n")
    start = next((i for i, ln in enumerate(lines) if re.match(rf"\s*def {func}\s*\(", ln)), None)
    if start is None:
        return None
    while start > 0 and (lines[start - 1].startswith("@") or lines[start - 1].startswith("import ")
                         or lines[start - 1].startswith("from ")):
        start -= 1
    out = lines[start:start + 1]
    i = start + 1
    while i < len(lines) and not re.match(rf"\s*def {func}\s*\(", out[-1]):
        out.append(lines[i])  # decorators / imports up to the def line
        i += 1
    for ln in lines[i:]:
        if ln.strip() == "" or ln.startswith((" ", "\t")):
            out.append(ln)
        else:
            break
    return "\n".join(out).rstrip() + "\n"


class Model:
    def __init__(self, url, model):
        self.url = url.rstrip("/") + "/v1/chat/completions"
        self.model = model
        self.tokens = 0

    def chat(self, system, user, temperature=0.0, seed=0, max_tokens=320):
        body = {"model": self.model, "messages": [{"role": "system", "content": system},
                                                  {"role": "user", "content": user}],
                "temperature": temperature, "seed": seed, "max_tokens": max_tokens, "stream": False}
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as r:
            d = json.loads(r.read())
        self.tokens += d.get("usage", {}).get("completion_tokens", 0)
        return d["choices"][0]["message"]["content"] or ""


SYS_FREE = "You edit Python code. Reply with only the complete new function in one ```python block."
FREE_TMPL = "Function:\n```python\n{src}```\nChange: {instr}\nReply with the whole new `{func}` function."
SPECIALISTS = [
    ("guard", "You are a careful input-validation specialist for Python. Reply with only the complete new function "
              "in one ```python block, then one line `confidence: X` with X from 0 to 1."),
    ("algo", "You are an algorithms specialist for Python who keeps code short and exact. Reply with only the "
             "complete new function in one ```python block, then one line `confidence: X` with X from 0 to 1."),
    ("tester", "You first think of the test that would check the change, then write code that passes it. Reply with "
               "only the complete new function in one ```python block, then one line `confidence: X` with X from 0 "
               "to 1."),
]


def cliche_prompt(task):
    lib = "\n".join(f"- {n}({slots}): {desc}" for n, (slots, desc, _) in CLICHES.items())
    return (f"Function:\n```python\n{task['src']}```\nChange: {task['instr']}\n\nEdit patterns:\n{lib}\n"
            "If one pattern does exactly this change, reply with JSON only, like "
            '{"pattern": "clamp_param", "param": "x", "lo": "0", "hi": "9"}. '
            'If none fits, reply {"pattern": "none"}.')


def parse_json(text):
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


def solve_free(m, task, temperature=0.0, seed=0, system=SYS_FREE):
    reply = m.chat(system, FREE_TMPL.format(**task), temperature, seed)
    src = extract_function(reply, task["func"])
    conf = None
    c = re.search(r"confidence:\s*([01](?:\.\d+)?)", reply)
    if c:
        conf = float(c.group(1))
    if src is None:
        return False, "no_code", conf
    ok, kind = run_test(task, src)
    return ok, kind, conf


def solve_cliche(m, task):
    reply = m.chat("You choose edit patterns. Reply with JSON only.", cliche_prompt(task), 0.0, 0, 120)
    j = parse_json(reply)
    if not j or j.get("pattern") in (None, "none") or j.get("pattern") not in CLICHES:
        ok, kind, _ = solve_free(m, task)
        return ok, kind, "fallback"
    try:
        src = CLICHES[j["pattern"]][2](task["src"], j)
    except (KeyError, ValueError):
        return False, "bad_slots", j["pattern"]
    ok, kind = run_test(task, src)
    return ok, kind, j["pattern"]


def selfcheck():
    bad = 0
    for t in TASKS:
        if t["id"] in ORACLE_CLICHE:
            name, args = ORACLE_CLICHE[t["id"]]
            src = CLICHES[name][2](t["src"], args)
        else:
            src = ORACLE_FREE[t["id"]]
        ok, kind = run_test(t, src)
        orig_ok, _ = run_test(t, t["src"])
        print(t["id"], "oracle", kind, "original", "passes(BAD)" if orig_ok else "fails")
        bad += (not ok) + orig_ok
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--url", default="http://127.0.0.1:11435")
    ap.add_argument("--model", default="coder")
    ap.add_argument("--out", default="emb12-report.json")
    ap.add_argument("--selfcheck", action="store_true")
    ap.add_argument("--only", default="", help="comma-separated task ids")
    a = ap.parse_args()
    if a.selfcheck:
        sys.exit(1 if selfcheck() else 0)
    m = Model(a.url, a.model)
    only = set(filter(None, a.only.split(",")))
    rows = []
    for t in TASKS:
        if only and t["id"] not in only:
            continue
        t0 = time.time()
        row = {"id": t["id"], "cliche_shaped": t["id"] in ORACLE_CLICHE}
        row["free"] = solve_free(m, t)[:2]
        ok, kind, pat = solve_cliche(m, t)
        row["cliche"] = [ok, kind, pat]
        best = [solve_free(m, t, 0.8, s) for s in (1, 2, 3)]
        row["best3"] = [any(b[0] for b in best), [b[1] for b in best]]
        board = [solve_free(m, t, 0.0, 0, sys_p) for _, sys_p in SPECIALISTS]
        row["board3_test"] = [any(b[0] for b in board), [b[1] for b in board]]
        confs = [(b[2] if b[2] is not None else -1.0, i) for i, b in enumerate(board)]
        pick = max(confs)[1]
        row["board3_conf"] = [board[pick][0], SPECIALISTS[pick][0], [c for c, _ in confs]]
        row["seconds"] = round(time.time() - t0, 1)
        rows.append(row)
        print(json.dumps(row), flush=True)
        with open(a.out, "w") as f:
            json.dump({"model": a.model, "rows": rows, "completion_tokens": m.tokens}, f, indent=1)
    summ = {}
    for cond in ("free", "cliche", "best3", "board3_test", "board3_conf"):
        for grp, sel in (("all", lambda r: True), ("cliche_shaped", lambda r: r["cliche_shaped"]),
                         ("other", lambda r: not r["cliche_shaped"])):
            rs = [r for r in rows if sel(r)]
            summ[f"{cond}.{grp}"] = f"{sum(1 for r in rs if r[cond][0])}/{len(rs)}"
    print(json.dumps(summ, indent=1))
    with open(a.out, "w") as f:
        json.dump({"model": a.model, "rows": rows, "summary": summ, "completion_tokens": m.tokens}, f, indent=1)


if __name__ == "__main__":
    main()
