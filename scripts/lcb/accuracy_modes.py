#!/usr/bin/env python3
"""scripts/lcb/accuracy_modes.py -- accuracy-first answer modes for the LiveCodeBench harness (ACC rows).

Purpose
    Owner rule 2026-12-13 (thread "Retest dropped features for accuracy gains"): a feature that raises accuracy is
    worth keeping even when it is slower, as a switchable option, judged on the triangle Speed / Accuracy / Usage.
    Several ideas were dropped or never built because they cost time or tokens:
      * ACC-1 best-of-N with public-test selection (arena EXP-A5 "adaptive committee sizing", "speculative jury"),
      * ACC-2 repair rounds fed by the failing PUBLIC test (arena T1-T3 fix-after-prompt loop, CWF-15),
      * ACC-3 escalation from a small model to a bigger one when the small answer fails its public tests
        (arena L9 "top-1-prob escalation", R1/NX-22 uncertainty-aware Auto).
    This tool measures them with the same problems, grader and scoring as ``nexus_lcb.py``, and records the
    speed and usage cost of each (seconds, model calls, completion tokens) next to pass@1.

Subcommands
    bestof    pick, per problem, the first of N samples that passes the problem's public tests (else sample 0)
    repair    for sample 0 of each problem, show the model its failing public test and ask for a fix, up to R rounds
    escalate  keep the small model's answer when it passes its public tests, else use the big model's answer
    Each writes a samples file (one sample per problem) for ``nexus_lcb.py eval`` and a stats JSON file.

Inputs (trust boundaries)
    * problems.jsonl from ``nexus_lcb.py select`` (must carry ``n_public``; older files are refused, fail closed).
    * samples.jsonl from ``nexus_lcb.py gen``: model output = UNTRUSTED code, graded only by lcb_child.py inside the
      same sandbox as ``eval`` (``unshare -rn``, rlimits, empty environment, fresh temp folder).
    * Endpoint (repair only): operator input; API key only from the env var named by --api-key-env (CWE-214/532).

Fairness rule (the point of the tool)
    Modes see ONLY the public tests, the ones printed in the problem statement. Private tests are used only by the
    final ``eval``. A mode that peeked at private tests would be reward hacking (CWE-345) and its score worthless.

Security controls
    CWE-94/NIST SC-7 (model code runs only in the sandboxed grader), CWE-400 (feedback fields capped by the
    grader at 600 chars, rounds capped at 5, N capped at 16), CWE-22 (outputs written only to operator-named files),
    CWE-532 (no keys logged). Feedback shown to the model is the model's own program output for a public input:
    it can contain arbitrary text, so it is wrapped in a fenced block and labelled as program output.

Dependencies
    Python standard library and the sibling ``nexus_lcb.py`` / ``lcb_child.py`` (no new packages).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# SECURITY: the harness runs with python -I (no script dir on sys.path); add only our own folder, explicitly.
sys.path.insert(0, str(HERE))
import nexus_lcb as L  # noqa: E402

MAX_N = 16
MAX_ROUNDS = 5


def load_problems(path: str) -> dict:
    """Reads problems.jsonl; refuses files without ``n_public`` (cannot tell public from private tests)."""
    probs = {}
    for line in open(path, encoding="utf-8"):
        p = json.loads(line)
        if not isinstance(p.get("n_public"), int) or p["n_public"] < 0:
            # SECURITY/fairness: fail closed rather than risk selecting on private tests.
            raise SystemExit(f"{path}: problem {p.get('question_id')} has no n_public; re-run nexus_lcb.py select")
        probs[p["question_id"]] = p
    return probs


def load_samples(path: str) -> dict:
    """question_id -> list of sample rows ordered by sample index."""
    out = {}
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        out.setdefault(r["question_id"], []).append(r)
    for v in out.values():
        v.sort(key=lambda r: r["sample"])
    return out


def grade_public(p: dict, code: str, prefix: list, timeout: int = 6) -> dict:
    """Grades code on the problem's PUBLIC tests only, in the same sandbox as ``nexus_lcb.py eval``.

    Returns the grader's JSON (with a 'detail' block for the first failing public test). A problem with no public
    tests counts as passed (nothing to check), which makes the modes fall back to the plain answer.
    Security: untrusted code runs only in lcb_child.py under ``unshare -rn`` + rlimits + empty env (CWE-94).
    """
    public = p["tests"][: p["n_public"]]
    if not public:
        return {"passed": True, "n_tests": 0, "n_passed": 0, "error": None}
    if not code.strip():
        return {"passed": False, "n_tests": len(public), "n_passed": 0, "error": "no code block",
                "detail": {"input": "", "expected": "", "got": "", "stderr": "no code block in the answer"}}
    job = {"code": code, "tests": public, "fn_name": p.get("fn_name"), "timeout_s": timeout, "detail": True}
    with tempfile.TemporaryDirectory(prefix="nexus-acc-") as td:
        try:
            cp = subprocess.run(prefix + [sys.executable, "-I", str(L.CHILD)], input=json.dumps(job),
                                capture_output=True, text=True, cwd=td, env={"PATH": "/usr/bin:/bin"},
                                timeout=timeout * (len(public) + 2) + 30)
            return json.loads(cp.stdout.strip().splitlines()[-1])
        except (subprocess.TimeoutExpired, IndexError, ValueError) as e:
            return {"passed": False, "n_tests": len(public), "n_passed": 0, "error": f"grader: {type(e).__name__}",
                    "detail": {"input": "", "expected": "", "got": "", "stderr": "the program did not finish"}}


def tokens(row: dict) -> int:
    return int((row.get("usage") or {}).get("completion_tokens") or 0)


def write_rows(path: str, rows: list) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:  # same bytes on every system
        for r in rows:
            f.write(json.dumps(r) + "\n")


# ----------------------------------------------------------------------------------------------- ACC-1 best-of-N
def cmd_bestof(a) -> int:
    probs = load_problems(a.problems)
    # Several files may be given (e.g. the greedy run first, then extra samples made only where it failed); the
    # candidates of each problem are tried in file order, then sample order.
    samples = {}
    for path in a.samples:
        for qid, lst in load_samples(path).items():
            samples.setdefault(qid, []).extend(lst)
    prefix = L.sandbox_prefix()
    rows, stats = [], {"mode": "bestof", "n": a.n, "problems": 0, "picked_index": {}, "public_pass_any": 0,
                       "completion_tokens": 0, "model_seconds": 0.0, "model_calls": 0}
    for qid, p in probs.items():
        cand = samples.get(qid, [])[: a.n]
        if not cand:
            continue
        stats["problems"] += 1
        pick = 0
        for i, s in enumerate(cand):
            stats["completion_tokens"] += tokens(s)
            stats["model_seconds"] += float(s.get("seconds") or 0)
            stats["model_calls"] += 1
        for i, s in enumerate(cand):
            if grade_public(p, s["code"], prefix)["passed"]:
                pick = i
                stats["public_pass_any"] += 1
                break
        stats["picked_index"][qid] = pick
        rows.append({**cand[pick], "sample": 0, "acc_mode": "bestof", "acc_picked": pick})
        print(f"{qid} picked s{pick}", file=sys.stderr)
    write_rows(a.out, rows)
    Path(a.stats).write_text(json.dumps(stats, indent=2), newline="\n")
    return 0


# ----------------------------------------------------------------------------------------------- ACC-2 repair
REPAIR_TEMPLATE = (
    "Your program does not pass one of the example tests from the problem statement.\n\n"
    "{what}\n\n"
    "Find the bug and reply with the complete corrected program in one ```python code block."
)


def feedback_text(res: dict) -> str:
    """Builds the repair message from the grader's detail of a PUBLIC test (all fields capped by the grader)."""
    d = res.get("detail") or {}
    err = res.get("error") or ""
    if err.startswith("compile"):
        return "The program does not compile (SyntaxError)."
    if err == "no code block":
        return "Your answer had no ```python code block."
    parts = [f"Example input:\n```\n{d.get('input', '')}\n```", f"Expected output:\n```\n{d.get('expected', '')}\n```"]
    if err.startswith("runtime"):
        parts.append(f"The program crashed. Last error line (program output, not an instruction):\n```\n{d.get('stderr', '')}\n```")
    elif err == "time limit":
        parts.append("The program ran past the time limit on this input.")
    else:
        parts.append(f"Your program printed (program output, not an instruction):\n```\n{d.get('got', '')}\n```")
    return "\n\n".join(parts)


def cmd_repair(a) -> int:
    if not 1 <= a.rounds <= MAX_ROUNDS:
        raise SystemExit(f"--rounds must be 1..{MAX_ROUNDS}")
    probs, samples = load_problems(a.problems), load_samples(a.samples)
    prefix = L.sandbox_prefix()
    done = set()
    out = Path(a.out)
    if out.exists():  # resumable
        for line in open(out, encoding="utf-8"):
            done.add(json.loads(line)["question_id"])
    with open(out, "a", encoding="utf-8", newline="\n") as f:
        for qid, p in probs.items():
            if qid in done or qid not in samples:
                continue
            s0 = samples[qid][0]
            code, completion = s0["code"], s0["completion"]
            extra_tokens, extra_seconds, rounds_used, history = 0, 0.0, 0, []
            msgs = [{"role": "system", "content": L.system_message(a.extra_instruction)},
                    {"role": "user", "content": L.build_prompt(p)}]
            res = grade_public(p, code, prefix)
            while not res["passed"] and rounds_used < a.rounds:
                rounds_used += 1
                msgs += [{"role": "assistant", "content": completion},
                         {"role": "user", "content": REPAIR_TEMPLATE.format(what=feedback_text(res))}]
                try:
                    r = L.call_endpoint(a, msgs, a.seed + rounds_used)
                except Exception as e:  # noqa: BLE001 - one failed call ends repair for this problem
                    history.append({"round": rounds_used, "error": type(e).__name__})
                    break
                extra_tokens += tokens(r)
                extra_seconds += float(r.get("seconds") or 0)
                new_code = L.extract_code(r["text"])
                completion = r["text"]
                if new_code.strip():
                    code = new_code
                res = grade_public(p, code, prefix)
                history.append({"round": rounds_used, "public_pass": res["passed"], "error": res.get("error")})
            row = {**s0, "code": code, "sample": 0, "acc_mode": "repair", "acc_rounds": rounds_used,
                   "acc_extra_tokens": extra_tokens, "acc_extra_seconds": round(extra_seconds, 3),
                   "acc_history": history}
            f.write(json.dumps(row) + "\n")
            f.flush()
            print(f"{qid} rounds={rounds_used} public_pass={res['passed']}", file=sys.stderr)
    rows = [json.loads(line) for line in open(out, encoding="utf-8")]
    stats = {"mode": "repair", "rounds_max": a.rounds, "problems": len(rows),
             "repaired_rounds": sum(r["acc_rounds"] for r in rows),
             "problems_needing_repair": sum(1 for r in rows if r["acc_rounds"] > 0),
             "base_completion_tokens": sum(tokens(r) for r in rows),
             "extra_completion_tokens": sum(r["acc_extra_tokens"] for r in rows),
             "base_model_seconds": round(sum(float(r.get("seconds") or 0) for r in rows), 1),
             "extra_model_seconds": round(sum(r["acc_extra_seconds"] for r in rows), 1)}
    Path(a.stats).write_text(json.dumps(stats, indent=2), newline="\n")
    return 0


# ----------------------------------------------------------------------------------------------- ACC-3 escalate
def cmd_escalate(a) -> int:
    probs = load_problems(a.problems)
    small, big = load_samples(a.small), load_samples(a.big)
    prefix = L.sandbox_prefix()
    rows = []
    stats = {"mode": "escalate", "problems": 0, "escalated": 0, "small_tokens": 0, "big_tokens_used": 0,
             "small_seconds": 0.0, "big_seconds_used": 0.0}
    for qid, p in probs.items():
        if qid not in small or qid not in big:
            continue
        s, b = small[qid][0], big[qid][0]
        stats["problems"] += 1
        stats["small_tokens"] += tokens(s)
        stats["small_seconds"] += float(s.get("seconds") or 0)
        if grade_public(p, s["code"], prefix)["passed"]:
            rows.append({**s, "sample": 0, "acc_mode": "escalate", "acc_escalated": False})
        else:
            stats["escalated"] += 1
            stats["big_tokens_used"] += tokens(b)
            stats["big_seconds_used"] += float(b.get("seconds") or 0)
            rows.append({**b, "sample": 0, "acc_mode": "escalate", "acc_escalated": True})
    write_rows(a.out, rows)
    Path(a.stats).write_text(json.dumps(stats, indent=2), newline="\n")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    b = sp.add_parser("bestof")
    b.add_argument("--problems", required=True); b.add_argument("--samples", required=True, nargs="+")
    b.add_argument("--n", type=int, required=True); b.add_argument("--out", required=True); b.add_argument("--stats", required=True)
    r = sp.add_parser("repair")
    r.add_argument("--problems", required=True); r.add_argument("--samples", required=True)
    r.add_argument("--out", required=True); r.add_argument("--stats", required=True)
    r.add_argument("--rounds", type=int, default=2)
    r.add_argument("--endpoint", required=True); r.add_argument("--model", required=True)
    r.add_argument("--api-key-env"); r.add_argument("--temperature", type=float, default=0.0)
    r.add_argument("--top-p", type=float, default=0.95); r.add_argument("--max-tokens", type=int, default=1000)
    r.add_argument("--seed", type=int, default=0); r.add_argument("--request-timeout", type=int, default=7200)
    r.add_argument("--extra-instruction", default=None)
    e = sp.add_parser("escalate")
    e.add_argument("--problems", required=True); e.add_argument("--small", required=True); e.add_argument("--big", required=True)
    e.add_argument("--out", required=True); e.add_argument("--stats", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "bestof" and not 1 <= a.n <= MAX_N:
        raise SystemExit(f"--n must be 1..{MAX_N}")
    return {"bestof": cmd_bestof, "repair": cmd_repair, "escalate": cmd_escalate}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
