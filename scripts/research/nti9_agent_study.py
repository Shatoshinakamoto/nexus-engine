#!/usr/bin/env python3
"""NTI-9 study: tool pruning by usage, a promoted micro-skill, and a failure-loop redirect, measured LiveCodeBench-style.

Purpose
    Row NTI-9 of docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md asks whether three TokenEconomizer-style ideas cut the
    tokens a small local coding agent spends per solved task without losing passes (gate: >= 10 % fewer tokens, no
    pass-rate loss). This script runs a tool-using agent loop on LiveCodeBench problems against any OpenAI-compatible
    endpoint (by default the native `nexus-runtime serve`) and records every turn's token usage.

Arms (each later arm adds one idea to the one before)
    base      all 12 tools (2 useful, 10 typical coding-agent tools that do nothing for this task)
    prune     tools never called in the base arm's DESIGN half are removed (learned list, then frozen)
    skill     prune + one micro-skill promoted only after 3 confirmations in the design half: "when the public tests
              pass, the same code is the answer", so `run_public_tests` submits on a full pass (saves a turn)
    redirect  skill + a rule-based failure-loop detector: two failed test runs in a row with the same failure text
              add one user message asking for a different approach (no judge model, so no hidden judge cost)
    The learned items (pruned tools, promoted skill) come from the design half only and are applied unchanged to
    the held-out half; the gate reads the held-out half.

Inputs / outputs and trust boundaries
    * problems JSONL from `nexus_lcb.py select` (trusted local file) and the raw LiveCodeBench release file, used
      only to know how many tests are public.
    * model replies are UNTRUSTED: code is run only through nexus_lcb's sandboxed grader (`unshare -rn`, rlimits,
      empty environment, temporary folder, timeouts; CWE-94), tool arguments are type-checked and size-capped.
    * results JSONL (one row per problem per arm) and a summary JSON.

Security
    SECURITY: no shell, no network for graded code, no file access tools are real (the 10 extra tools answer
    "not available"), every model string is capped (CWE-400), the API key (if any) comes from an env var and is
    never written (CWE-532).

Dependencies: Python standard library and scripts/lcb/nexus_lcb.py (same folder tree).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lcb"))
import nexus_lcb  # noqa: E402  (shared prompt, extractor and sandboxed grader)

MAX_CODE = 20_000          # SECURITY: cap on model-written code passed to the grader (CWE-400)
MAX_TURNS = 4
MAX_FEEDBACK = 600         # characters of test feedback returned to the model
CONFIRMATIONS = 3          # micro-skill promotion threshold (row text: "3-confirmation micro-skills")

USEFUL = [
    {"name": "run_public_tests", "description": "Run the problem's public example tests on your Python solution and get the results.",
     "parameters": {"type": "object", "properties": {"code": {"type": "string", "description": "complete Python solution"}}, "required": ["code"]}},
    {"name": "submit", "description": "Submit your final Python solution.",
     "parameters": {"type": "object", "properties": {"code": {"type": "string"}}, "required": ["code"]}},
]
# Typical coding-agent tools (shapes like common MCP file/git/web servers). None helps with a self-contained problem.
EXTRA = [
    ("read_file", "Read a file from the workspace.", {"path": "string"}),
    ("write_file", "Write a file in the workspace.", {"path": "string", "content": "string"}),
    ("list_directory", "List the files in a workspace folder.", {"path": "string"}),
    ("grep_search", "Search the workspace for a regular expression.", {"pattern": "string", "path": "string"}),
    ("web_search", "Search the web and return result snippets.", {"query": "string"}),
    ("fetch_url", "Download a web page as text.", {"url": "string"}),
    ("git_status", "Show the git status of the workspace.", {}),
    ("git_diff", "Show the uncommitted git diff.", {"path": "string"}),
    ("install_package", "Install a Python package with pip.", {"name": "string"}),
    ("ask_user", "Ask the person a question and wait for the answer.", {"question": "string"}),
]
ALL_TOOLS = USEFUL + [{"name": n, "description": d, "parameters": {"type": "object", "properties": {k: {"type": t} for k, t in p.items()},
                                                                        "required": list(p)}} for n, d, p in EXTRA]

AGENT_SYSTEM = (nexus_lcb.SYSTEM_MESSAGE + " You can call tools. Use run_public_tests to check a solution against the "
                "examples, then submit the final solution with submit.")
SKILL_FACT = " Learned fact for this task type: when run_public_tests passes every example, that code is submitted automatically."
REDIRECT = ("Your last two test runs failed the same way. Stop repeating that approach: re-read the problem statement and "
            "the failing example, then write a different solution.")


def chat(a, messages: list, tools: list) -> dict:
    """One chat completion with tools. Returns the message dict plus usage; raises on HTTP errors."""
    body = {"model": a.model, "messages": messages, "max_tokens": a.max_tokens, "temperature": 0, "seed": 0, "stream": False,
            "tools": [{"type": "function", "function": t} for t in tools]}
    headers = {"Content-Type": "application/json"}
    if a.api_key_env:
        import os
        headers["Authorization"] = "Bearer " + os.environ[a.api_key_env]  # SECURITY: key from env only, never logged
    req = urllib.request.Request(a.endpoint.rstrip("/") + "/v1/chat/completions", data=json.dumps(body).encode(),
                                 headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=a.request_timeout) as r:
        resp = json.loads(r.read(8 * 1024 * 1024))
    return {"message": resp["choices"][0]["message"], "usage": resp.get("usage", {})}


def grade(code: str, tests: list, fn_name, timeout: int, prefix: list) -> dict:
    """Runs model code on tests in nexus_lcb's sandboxed child. Never raises."""
    job = {"code": code[:MAX_CODE], "tests": tests, "fn_name": fn_name, "timeout_s": timeout}
    with tempfile.TemporaryDirectory(prefix="nti9-") as td:
        try:
            cp = subprocess.run(prefix + [sys.executable, "-I", str(nexus_lcb.CHILD)], input=json.dumps(job), capture_output=True,
                                text=True, cwd=td, env={"PATH": "/usr/bin:/bin"}, timeout=timeout * (len(tests) + 2) + 30)
            return json.loads(cp.stdout.strip().splitlines()[-1])
        except (subprocess.TimeoutExpired, IndexError, ValueError) as e:
            return {"passed": False, "n_tests": len(tests), "n_passed": 0, "error": f"grader: {type(e).__name__}"}


def feedback(res: dict, public: list) -> str:
    """Short, model-facing test report (first failing example only)."""
    if res.get("passed"):
        return f"All {len(public)} public tests passed."
    msg = f"{res.get('n_passed', 0)} of {len(public)} public tests passed."
    if res.get("error"):
        msg += " Error: " + str(res["error"])
    first = public[0] if public else None
    if first and not res.get("error"):
        msg += f" Example input: {first['input'][:200]!r} expected output: {first['output'][:200]!r}."
    return msg[:MAX_FEEDBACK]


def code_arg(call: dict) -> str:
    """The `code` argument of a tool call, or '' when arguments are not a JSON object with a string `code`."""
    try:
        args = json.loads(call["function"].get("arguments") or "{}")
    except (ValueError, TypeError):
        return ""
    c = args.get("code") if isinstance(args, dict) else None
    return c[:MAX_CODE] if isinstance(c, str) else ""


def run_one(a, p: dict, public: list, tools: list, skill: bool, redirect: bool, prefix: list) -> dict:
    """Agent loop for one problem. Ends at submit, at a plain-text answer with a code block, or after MAX_TURNS."""
    system = AGENT_SYSTEM + (SKILL_FACT if skill else "")
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": nexus_lcb.build_prompt(p)}]
    names = {t["name"] for t in tools}
    trace, tok_p, tok_c, final, last_fail, redirects = [], 0, 0, None, None, 0
    pattern = []  # (tool, passed) sequence, used by the design-half confirmation count
    turns = 0
    for _turn in range(MAX_TURNS):
        turns += 1
        try:
            r = chat(a, msgs, tools)
        except Exception as e:  # noqa: BLE001 - one failed call ends this problem as unsolved
            trace.append({"error": type(e).__name__})
            break
        tok_p += int(r["usage"].get("prompt_tokens") or 0)
        tok_c += int(r["usage"].get("completion_tokens") or 0)
        m = r["message"]
        calls = m.get("tool_calls") or []
        if not calls:
            final = nexus_lcb.extract_code(m.get("content") or "")
            trace.append({"text_answer": bool(final)})
            break
        msgs.append({"role": "assistant", "content": m.get("content"), "tool_calls": calls})
        done = False
        for c in calls[:4]:  # SECURITY: bounded tool calls per turn (CWE-400)
            name = c.get("function", {}).get("name")
            if name not in names:
                out = f"Unknown tool {str(name)[:40]!r}."
            elif name == "submit":
                final, done, out = code_arg(c), True, "Submitted."
            elif name == "run_public_tests":
                code = code_arg(c)
                res = grade(code, public, p.get("fn_name"), a.timeout, prefix)
                out = feedback(res, public)
                pattern.append(("run_public_tests", bool(res.get("passed"))))
                if res.get("passed") and skill:
                    final, done, out = code, True, out + " Submitted."
                if not res.get("passed"):
                    if redirect and last_fail == out:
                        out += " " + REDIRECT
                        redirects += 1
                    last_fail = out
                else:
                    last_fail = None
            else:
                out = f"{name} is not available in this task."
            trace.append({"tool": name})
            if name == "submit":
                pattern.append(("submit", True))
            msgs.append({"role": "tool", "tool_call_id": c.get("id", ""), "content": out})
        if done:
            break
    solved = False
    if final:
        solved = bool(grade(final, p["tests"], p.get("fn_name"), a.timeout, prefix).get("passed"))
    return {"question_id": p["question_id"], "solved": solved, "prompt_tokens": tok_p, "completion_tokens": tok_c,
            "tokens": tok_p + tok_c, "turns": turns, "trace": trace,
            "pattern": pattern, "redirects": redirects}


def confirmations(rows: list) -> int:
    """How many design problems showed 'public tests passed, then the same answer was submitted'."""
    n = 0
    for r in rows:
        seq = r["pattern"]
        for i in range(len(seq) - 1):
            if seq[i] == ("run_public_tests", True) and seq[i + 1][0] == "submit":
                n += 1
                break
    return n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--problems", required=True)
    ap.add_argument("--release", required=True, help="raw LiveCodeBench file, for the public test count")
    ap.add_argument("--out", required=True, help="output folder")
    ap.add_argument("--endpoint", default="http://127.0.0.1:11500")
    ap.add_argument("--model", required=True)
    ap.add_argument("--api-key-env")
    ap.add_argument("--max-tokens", type=int, default=1200)
    ap.add_argument("--timeout", type=int, default=6)
    ap.add_argument("--request-timeout", type=int, default=900)
    ap.add_argument("--count", type=int, default=24, help="problems used; even ones = design, odd = held-out")
    a = ap.parse_args(argv)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    probs = [json.loads(l) for l in open(a.problems, encoding="utf-8")][: a.count]
    n_public = {}
    for line in open(a.release, encoding="utf-8"):
        r = json.loads(line)
        n_public[r["question_id"]] = len(json.loads(r["public_test_cases"]))
    halves = {"design": probs[0::2], "heldout": probs[1::2]}
    prefix = nexus_lcb.sandbox_prefix()

    def run_arm(arm: str, half: str, tools: list, skill: bool, redirect: bool) -> list:
        path = out / f"{arm}-{half}.jsonl"
        done = {json.loads(l)["question_id"]: json.loads(l) for l in open(path)} if path.exists() else {}
        rows = []
        with open(path, "a", encoding="utf-8") as f:
            for p in halves[half]:
                if p["question_id"] in done:  # resumable
                    rows.append(done[p["question_id"]])
                    continue
                t0 = time.time()
                row = run_one(a, p, p["tests"][: n_public.get(p["question_id"], 1)], tools, skill, redirect, prefix)
                row.update({"arm": arm, "half": half, "seconds": round(time.time() - t0, 1)})
                f.write(json.dumps(row) + "\n")
                f.flush()
                rows.append(row)
                print(f"{arm}/{half} {p['question_id']} solved={row['solved']} tokens={row['tokens']} {row['trace']}", file=sys.stderr)
        return rows

    learned = {}
    base_design = run_arm("base", "design", ALL_TOOLS, False, False)
    used = {t["tool"] for r in base_design for t in r["trace"] if "tool" in t}
    pruned = [t for t in ALL_TOOLS if t["name"] in used or t["name"] in ("run_public_tests", "submit")]
    learned["kept_tools"] = [t["name"] for t in pruned]
    learned["confirmations"] = confirmations(base_design)
    learned["skill_promoted"] = learned["confirmations"] >= CONFIRMATIONS
    (out / "learned.json").write_text(json.dumps(learned, indent=1))

    arms = {"base": (ALL_TOOLS, False, False), "prune": (pruned, False, False),
            "skill": (pruned, learned["skill_promoted"], False), "redirect": (pruned, learned["skill_promoted"], True)}
    summary = {"learned": learned, "arms": {}}
    seen = {}
    for arm, (tools, skill, redirect) in arms.items():
        key = (tuple(t["name"] for t in tools), skill, redirect)
        same_as = seen.setdefault(key, arm)  # temperature 0: an identical configuration gives identical answers
        if same_as != arm:
            summary["arms"][arm] = dict(summary["arms"][same_as], same_configuration_as=same_as)
            continue
        for half in ("design", "heldout"):
            rows = run_arm(arm, half, tools, skill, redirect)
            s = sum(r["solved"] for r in rows)
            tok = sum(r["tokens"] for r in rows)
            summary["arms"].setdefault(arm, {})[half] = {
                "solved": s, "n": len(rows), "tokens": tok, "prompt_tokens": sum(r["prompt_tokens"] for r in rows),
                "completion_tokens": sum(r["completion_tokens"] for r in rows),
                "tokens_per_solved": round(tok / s, 1) if s else None, "redirects": sum(r["redirects"] for r in rows)}
    b = summary["arms"]["base"]["heldout"]
    for arm in ("prune", "skill", "redirect"):
        h = summary["arms"][arm]["heldout"]
        summary["arms"][arm] = dict(summary["arms"][arm])
        cut = 1 - h["tokens"] / b["tokens"] if b["tokens"] else 0.0
        summary["arms"][arm]["gate"] = {"token_cut": round(cut, 3), "no_pass_loss": h["solved"] >= b["solved"],
                                        "pass": cut >= 0.10 and h["solved"] >= b["solved"]}
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
