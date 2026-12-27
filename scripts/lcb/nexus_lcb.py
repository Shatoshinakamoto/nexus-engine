#!/usr/bin/env python3
"""scripts/lcb/nexus_lcb.py -- NEXUS LiveCodeBench harness (owner rule 2026-12-12: LiveCodeBench-style testing is the
main method for NEXUS test runs and score improvements, for every model and every model format).

Purpose
    Generate solutions with any OpenAI-compatible endpoint (the native ``nexus-runtime serve`` first; a remote API
    such as Claude only for comparison columns), grade them with the sandboxed grader ``lcb_child.py``, and score
    them with confidence intervals so a change in runtime, format or method shows up as a measured delta.
    Method page: docs/qa/livecodebench-method.md. Command page: docs/commands/nexus-lcb.md.

Subcommands
    fetch    download one LiveCodeBench ``code_generation_lite`` release file, record its SHA-256
    select   choose problems (release file, date window, platform, difficulty, count, seed) -> problems.jsonl
    gen      ask an endpoint for one or more samples per problem -> samples.jsonl (resumable)
    eval     grade samples in the sandbox -> results.jsonl
    run      gen and eval at the same time: finished samples are graded while the next one is written (RTM-15)
    score    pass@1 (and pass@k), Wilson 95% interval, per difficulty -> summary.json
    compare  paired comparison of two results files on the same problems (bootstrap 95% interval of the delta)
    speed    BSL-0: tokens/s ratio (bootstrap 95% interval) and completion identity of two samples files

Inputs (trust boundaries)
    * Release files from Hugging Face: untrusted. Private test cases are base64 + zlib + pickle in the upstream
      format; they are decoded with an opcode allow-list and an Unpickler that refuses every global (CWE-502).
    * Model output: untrusted code; graded only by lcb_child.py in a no-network namespace with rlimits.
    * Endpoint URL: operator input; API keys only from environment variables (never on the command line, never
      written to output files, CWE-214/CWE-532).

Outputs
    JSONL/JSON files in the folder the operator names (archive them with scripts/history_test.py --kind eval). Lines
    end with LF on every system, so the same problems give the same file bytes on Windows and Linux.

Security controls
    CWE-502 (safe test-case decoding), CWE-918/NIST SC-7 (graded code has no network), CWE-400 (size caps on
    downloads, prompts, outputs; per-problem and per-test time limits), CWE-532 (no secrets in logs), CWE-22
    (output paths are resolved and must stay inside the chosen folder).

Dependencies
    Python standard library only (urllib for HTTP; TLS verification always on).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import math
import os
import pickle
import pickletools
import queue
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHILD = HERE / "lcb_child.py"
HF_BASE = "https://huggingface.co/datasets/livecodebench/code_generation_lite/resolve/main/"
RELEASE_FILES = {f"test{'' if i == 1 else i}.jsonl" for i in range(1, 7)}
MAX_DOWNLOAD = 2 * 1024**3
MAX_TESTCASE_BYTES = 256 * 1024**2
MAX_COMPLETION_CHARS = 2 * 1024**2
# Largest thinking cap (BML-11): the runtime's own MAX_MIN_THINK_TOKENS, so a wrong value fails here and not per call.
MAX_THINK_CAP = 16384

# LiveCodeBench generic prompt (lcb_runner/prompts/code_generation.py, MIT), reproduced verbatim.
SYSTEM_MESSAGE = (
    "You are an expert Python programmer. You will be given a question (problem specification) and will generate a "
    "correct Python program that matches the specification and passes all tests."
)
FMT_STARTER = "You will use the following starter code to write the solution to the problem and enclose your code within delimiters."
FMT_STDIN = (
    "Read the inputs from stdin solve the problem and write the answer to stdout (do not directly test on the sample "
    "inputs). Enclose your code within delimiters as follows. Ensure that when the python program runs, it reads the "
    "inputs, runs the algorithm and writes output to STDOUT."
)

SAFE_PICKLE_OPS = {"PROTO", "FRAME", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8", "MEMOIZE", "STOP"}


class _NoGlobals(pickle.Unpickler):
    """Unpickler that refuses every class/function reference (CWE-502)."""

    def find_class(self, module, name):  # noqa: D401
        raise pickle.UnpicklingError("globals are refused")


def decode_private_tests(blob: str) -> list:
    """Decodes LiveCodeBench private test cases without trusting pickle.

    The upstream format is base64(zlib(pickle(str_json))). Only the opcodes needed for one string are allowed;
    anything else (globals, REDUCE, BUILD...) is refused before unpickling.
    Raises ValueError on any unexpected content.
    """
    try:
        raw = base64.b64decode(blob, validate=True)
    except ValueError:
        raw = None
    if raw is None:
        return json.loads(blob)  # plain JSON form used by some releases
    d = zlib.decompressobj()
    data = d.decompress(raw, MAX_TESTCASE_BYTES)  # SECURITY: bounded inflate (zip bomb, CWE-409)
    if d.unconsumed_tail:
        raise ValueError("test cases larger than cap")
    ops = {op.name for op, _, _ in pickletools.genops(data)}
    if not ops <= SAFE_PICKLE_OPS:
        raise ValueError(f"refused pickle opcodes: {sorted(ops - SAFE_PICKLE_OPS)}")
    text = _NoGlobals(io.BytesIO(data)).load()
    if not isinstance(text, str):
        raise ValueError("test cases are not a string")
    return json.loads(text)


def build_prompt(p: dict) -> str:
    """LiveCodeBench generic user prompt for one problem."""
    s = f"### Question:\n{p['question_content']}\n\n"
    if p.get("starter_code"):
        s += f"### Format: {FMT_STARTER}\n```python\n{p['starter_code']}\n```\n\n"
    else:
        s += f"### Format: {FMT_STDIN}\n```python\n# YOUR CODE HERE\n```\n\n"
    return s + "### Answer: (use the provided format with backticks)\n\n"


def extract_code(text: str) -> str:
    """Last fenced code block after any reasoning, as LiveCodeBench does ('' when there is none)."""
    if "</think>" in text:
        text = text.rsplit("</think>", 1)[1]
    lines = text.split("\n")
    fences = [i for i, line in enumerate(lines) if line.strip().startswith("```")]
    if len(fences) < 2:
        return ""
    return "\n".join(lines[fences[-2] + 1 : fences[-1]])


def safe_out(folder: Path, name: str) -> Path:
    """Path inside `folder`; refuses traversal (CWE-22)."""
    folder = folder.resolve()
    p = (folder / name).resolve()
    if folder not in p.parents and p != folder:
        raise SystemExit(f"refused path outside {folder}")
    return p


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------------------------------------- fetch / select
def cmd_fetch(a) -> int:
    if a.file not in RELEASE_FILES:
        raise SystemExit(f"--file must be one of {sorted(RELEASE_FILES)}")
    out = safe_out(Path(a.out_dir), a.file)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".part")
    with urllib.request.urlopen(HF_BASE + a.file, timeout=60) as r, open(tmp, "wb") as f:  # TLS verified by default
        n = 0
        while chunk := r.read(1 << 20):
            n += len(chunk)
            if n > MAX_DOWNLOAD:
                raise SystemExit("download larger than 2 GiB cap")
            f.write(chunk)
    tmp.replace(out)
    meta = {"file": a.file, "bytes": out.stat().st_size, "sha256": sha256_file(out), "source": HF_BASE + a.file,
            "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    safe_out(Path(a.out_dir), a.file + ".meta.json").write_text(json.dumps(meta, indent=2), newline="\n")
    print(json.dumps(meta))
    return 0


def cmd_select(a) -> int:
    rows = []
    for path in a.release:
        with open(path, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                if a.start_date and r["contest_date"][:10] < a.start_date:
                    continue
                if a.end_date and r["contest_date"][:10] > a.end_date:
                    continue
                if a.platform and r["platform"] not in a.platform:
                    continue
                if a.difficulty and r["difficulty"] not in a.difficulty:
                    continue
                rows.append(r)
    rows.sort(key=lambda r: r["question_id"])
    rnd = random.Random(a.seed)
    if a.count and a.count < len(rows):
        # Stratified by difficulty so a small set keeps the release's mix.
        by = {}
        for r in rows:
            by.setdefault(r["difficulty"], []).append(r)
        picked = []
        for d, lst in sorted(by.items()):
            k = round(a.count * len(lst) / len(rows))
            picked += rnd.sample(lst, min(k, len(lst)))
        rows = sorted(picked, key=lambda r: r["question_id"])[: a.count]
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # The problem file names what a run was asked: it must have the same bytes on every system (NIST SI-7).
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            public = json.loads(r["public_test_cases"])
            tests = public + decode_private_tests(r["private_test_cases"])
            meta = json.loads(r.get("metadata") or "{}")
            f.write(json.dumps({
                "question_id": r["question_id"], "platform": r["platform"], "difficulty": r["difficulty"],
                "contest_date": r["contest_date"], "question_content": r["question_content"],
                "starter_code": r["starter_code"], "fn_name": meta.get("func_name"), "tests": tests,
                # The first n_public tests are the ones shown in the problem statement. Accuracy modes
                # (accuracy_modes.py: best-of-N, repair, escalation) may only look at these; private tests stay
                # for final grading so a mode can never select on the answer key.
                "n_public": len(public),
            }) + "\n")
    print(json.dumps({"selected": len(rows), "out": str(out)}))
    return 0


# ----------------------------------------------------------------------------------------------- gen
def think_counters(resp: dict) -> dict:
    """The native runtime's `nexus_think` counters of one reply, or {} when the reply has none.

    resp: the decoded reply of the endpoint. Returns up to three whole numbers: `tokens` (length of the thinking
    block), `cues` ("think longer" cues) and `capped` (blocks closed by the thinking cap).

    Security: the reply is untrusted. Only these three keys are kept, and only as whole numbers from 0 to 1e9, so
    nothing else a server sends reaches the sample file (CWE-20, CWE-117).
    """
    raw = resp.get("nexus_think")
    if not isinstance(raw, dict):
        return {}
    # `type(...) is int` also refuses true and false, which Python counts as whole numbers.
    return {k: raw[k] for k in ("tokens", "cues", "capped") if type(raw.get(k)) is int and 0 <= raw[k] <= 10**9}


def post_json(a, path: str, body: dict, limit: int) -> dict:
    """Posts `body` to `path` of the endpoint and returns the decoded reply, reading at most `limit` bytes (CWE-400).
    The API key comes from the environment variable named by --api-key-env and is never logged (CWE-532)."""
    headers = {"Content-Type": "application/json"}
    if a.api_key_env:
        key = os.environ.get(a.api_key_env)
        if not key:
            raise SystemExit(f"environment variable {a.api_key_env} is not set")
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(a.endpoint.rstrip("/") + path, data=json.dumps(body).encode(), headers=headers,
                                 method="POST")
    with urllib.request.urlopen(req, timeout=a.request_timeout) as r:
        return json.loads(r.read(limit))


def call_endpoint(a, messages: list, seed: int) -> dict:
    """One chat completion."""
    body = {"model": a.model, "messages": messages, "max_tokens": a.max_tokens, "temperature": a.temperature,
            "top_p": a.top_p, "seed": seed, "stream": False}
    # BML-11: a thinking cap for reasoning models on the native runtime. The field is sent only when it was asked for,
    # so requests to every other endpoint stay as they were (accuracy_modes.py calls this without the option).
    if getattr(a, "max_think_tokens", 0):
        body["nexus_max_think_tokens"] = a.max_think_tokens
    t0 = time.time()
    resp = post_json(a, "/v1/chat/completions", body, MAX_COMPLETION_CHARS * 4)
    choice = resp["choices"][0]
    text = choice["message"].get("content") or ""
    reasoning = choice["message"].get("reasoning_content") or ""
    return {"text": text[:MAX_COMPLETION_CHARS], "reasoning_chars": len(reasoning), "finish": choice.get("finish_reason"),
            "usage": resp.get("usage", {}), "seconds": round(time.time() - t0, 3), "think": think_counters(resp)}


MAX_EXTRA_INSTRUCTION = 500


def system_message(extra: str | None) -> str:
    """LiveCodeBench's system message, plus an optional extra instruction for prompt-style studies (NTI-7).

    The extra text is the experimenter's own (a command-line argument, not model or dataset input); it is capped at
    MAX_EXTRA_INSTRUCTION characters and stripped of control characters so a run record stays one readable line.
    Without it the message is LiveCodeBench's verbatim, so default scores stay comparable with published ones.
    """
    if not extra:
        return SYSTEM_MESSAGE
    clean = "".join(ch for ch in extra if ch.isprintable())[:MAX_EXTRA_INSTRUCTION].strip()
    return SYSTEM_MESSAGE + (" " + clean if clean else "")


def call_alternatives(a, messages: list, seed: int) -> list:
    """RTM-13: all `--n` samples of one problem from one request (`/v1/nexus/alternatives` of the native runtime).

    The prompt is read once and the answers are decoded together; answer i uses seed + i, as the separate requests of
    `call_endpoint` do. Returns one dict per sample in the shape of `call_endpoint`; each gets an equal share of the
    time, so that times still add up. Raises on any reply that does not hold exactly one answer per seed (CWE-20).
    """
    body = {"model": a.model, "messages": messages, "k": a.n, "seed": seed, "max_tokens": a.max_tokens,
            "temperature": a.temperature, "top_p": a.top_p}
    t0 = time.time()
    resp = post_json(a, "/v1/nexus/alternatives", body, MAX_COMPLETION_CHARS * 4 * a.n)
    share = round((time.time() - t0) / a.n, 3)
    answers = resp["answers"]
    if [x["seed"] for x in answers] != list(range(seed, seed + a.n)):
        raise ValueError("answers do not match the seeds")
    return [{"text": str(x["text"])[:MAX_COMPLETION_CHARS], "reasoning_chars": 0, "finish": x.get("finish_reason"),
             "usage": {"prompt_tokens": resp.get("prompt_tokens", 0), "completion_tokens": x.get("tokens", 0)},
             "seconds": share, "think": {}} for x in answers]


def generate(a, probs: list, on_row=lambda row: None) -> None:
    """Writes the missing samples of `probs` to a.out (resumable) and hands each new row to `on_row`."""
    out = Path(a.out)
    done = set()
    if out.exists():  # resumable: skip (question_id, sample) pairs already written
        for l in open(out, encoding="utf-8"):
            r = json.loads(l)
            done.add((r["question_id"], r["sample"]))
    with open(out, "a", encoding="utf-8", newline="\n") as f:
        for p in probs:
            missing = [s for s in range(a.n) if (p["question_id"], s) not in done]
            msgs = [{"role": "system", "content": system_message(a.extra_instruction)},
                    {"role": "user", "content": build_prompt(p)}]
            together = None
            if missing and a.alternatives:
                try:
                    together = call_alternatives(a, msgs, a.seed)
                except Exception as e:  # noqa: BLE001 - one failed call fails its samples, not the run
                    together = type(e).__name__
            for s in missing:
                r, err = {"text": "", "finish": None, "usage": {}, "seconds": None, "reasoning_chars": 0}, None
                if isinstance(together, str):
                    err = together
                elif together is not None:
                    r = together[s]
                else:
                    try:
                        r = call_endpoint(a, msgs, a.seed + s)
                    except Exception as e:  # noqa: BLE001 - record and continue; one failed call is one failed sample
                        err = type(e).__name__
                row = {"question_id": p["question_id"], "sample": s, "code": extract_code(r["text"]),
                       "completion": r["text"], "finish": r["finish"], "usage": r["usage"],
                       "seconds": r["seconds"], "reasoning_chars": r["reasoning_chars"], "error": err}
                if r.get("think"):  # only replies with a thinking budget or cap carry it; other rows keep their shape
                    row["think"] = r["think"]
                f.write(json.dumps(row) + "\n")
                f.flush()
                print(f"{p['question_id']} s{s} finish={r['finish']} t={r['seconds']} err={err}", file=sys.stderr)
                on_row(row)


def cmd_gen(a) -> int:
    with open(a.problems, encoding="utf-8") as f:
        generate(a, [json.loads(l) for l in f])
    return 0


# ----------------------------------------------------------------------------------------------- eval
def sandbox_prefix() -> list:
    """`unshare -rn` (new user + network namespace) when the kernel allows it; else [] with a warning."""
    exe = shutil.which("unshare")
    if exe and subprocess.run([exe, "-rn", "true"], capture_output=True).returncode == 0:
        return [exe, "-rn"]
    # SECURITY-WARNING: without a network namespace, graded (untrusted, model-written) code can reach the
    # network. rlimits, the empty environment and the temp working directory still apply. Run evals only on a
    # machine where that is acceptable, or one where unprivileged user namespaces are enabled (CWE-94).
    print("WARNING: no network namespace available; graded code is NOT network-isolated", file=sys.stderr)
    return []


def grade_sample(p: dict, s: dict, prefix: list, timeout: int) -> dict:
    """Grades one sample `s` of problem `p` in the sandbox and returns its result row.

    Security: the code is model-written and untrusted. It runs only in lcb_child.py, with `prefix` (no network), an
    empty environment, a fresh temporary folder and time limits (CWE-94, CWE-400).
    """
    if not s["code"].strip():
        res = {"passed": False, "n_tests": len(p["tests"]), "n_passed": 0, "error": "no code block"}
    else:
        job = {"code": s["code"], "tests": p["tests"], "fn_name": p.get("fn_name"), "timeout_s": timeout}
        with tempfile.TemporaryDirectory(prefix="nexus-lcb-") as td:
            try:
                cp = subprocess.run(prefix + [sys.executable, "-I", str(CHILD)], input=json.dumps(job),
                                    capture_output=True, text=True, cwd=td, env={"PATH": "/usr/bin:/bin"},
                                    timeout=timeout * (len(p["tests"]) + 2) + 30)
                res = json.loads(cp.stdout.strip().splitlines()[-1])
            except (subprocess.TimeoutExpired, IndexError, ValueError) as e:
                res = {"passed": False, "n_tests": len(p["tests"]), "n_passed": 0, "error": f"grader: {type(e).__name__}"}
    res.update({"question_id": s["question_id"], "sample": s["sample"], "difficulty": p["difficulty"],
                "platform": p["platform"], "contest_date": p["contest_date"]})
    print(f"{s['question_id']} s{s['sample']} {'PASS' if res['passed'] else 'fail'} {res['error'] or ''}", file=sys.stderr)
    return res


def cmd_eval(a) -> int:
    with open(a.problems, encoding="utf-8") as f:
        probs = {p["question_id"]: p for p in map(json.loads, f)}
    prefix = sandbox_prefix()
    with open(a.out, "w", encoding="utf-8", newline="\n") as f, open(a.samples, encoding="utf-8") as samples:
        for s in map(json.loads, samples):
            if s["question_id"] in probs:
                f.write(json.dumps(grade_sample(probs[s["question_id"]], s, prefix, a.timeout)) + "\n")
    return 0


# ----------------------------------------------------------------------------------------------- run (RTM-15)
def cmd_run(a) -> int:
    """RTM-15: writer and tester as two stations. The model writes the next sample while the last one is graded.

    A bounded queue of --wip samples joins them, so a slow tester holds the writer back instead of piling up work
    (CWE-400). `gen` and `eval` give the same two files one after the other. Resumable: graded samples are kept, and
    written samples without a grade are graded first. Prints the time each station worked and the time of the whole.
    """
    with open(a.problems, encoding="utf-8") as f:
        probs = [json.loads(l) for l in f]
    by_id = {p["question_id"]: p for p in probs}
    results = Path(a.results)

    def rows(path: Path) -> list:
        if not path.exists():
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(l) for l in fh]

    graded = {(r["question_id"], r["sample"]) for r in rows(results)}
    waiting = [r for r in rows(Path(a.out))
               if r["question_id"] in by_id and (r["question_id"], r["sample"]) not in graded]
    prefix = sandbox_prefix()
    line = queue.Queue(maxsize=a.wip)
    stats = {"samples": 0, "passed": 0, "test_seconds": 0.0, "writer_waited_seconds": 0.0}
    failure = []

    def tester() -> None:
        with open(results, "a", encoding="utf-8", newline="\n") as f:
            while (s := line.get()) is not None:
                if failure:
                    continue  # keep emptying the queue, so that the writer never blocks on a stopped tester
                t0 = time.monotonic()
                try:
                    res = grade_sample(by_id[s["question_id"]], s, prefix, a.timeout)
                    f.write(json.dumps(res) + "\n")
                    f.flush()
                except Exception as e:  # noqa: BLE001 - reported below; a lost grade must not look like a finished run
                    failure.append(e)
                    continue
                stats["samples"] += 1
                stats["passed"] += int(bool(res["passed"]))
                stats["test_seconds"] += time.monotonic() - t0

    def hand_over(row: dict) -> None:
        if failure:
            raise SystemExit(f"grading stopped: {type(failure[0]).__name__}")
        t0 = time.monotonic()
        line.put(row)
        stats["writer_waited_seconds"] += time.monotonic() - t0

    start = time.monotonic()
    worker = threading.Thread(target=tester, name="lcb-tester")
    worker.start()
    try:
        for row in waiting:
            hand_over(row)
        generate(a, probs, hand_over)
        written = time.monotonic() - start
    finally:
        line.put(None)
        worker.join()
    if failure:
        raise SystemExit(f"grading stopped: {type(failure[0]).__name__}")
    wall = time.monotonic() - start
    stats |= {"write_seconds": written - stats["writer_waited_seconds"], "wall_seconds": wall,
              "samples_per_hour": 3600 * stats["samples"] / wall if wall > 0 else 0.0}
    print(json.dumps({k: round(v, 3) for k, v in stats.items()}))
    return 0


# ----------------------------------------------------------------------------------------------- score / compare
def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k estimator (Chen et al. 2021)."""
    if n - c < k:
        return 1.0
    return 1.0 - math.prod((n - c - i) / (n - i) for i in range(k))


def wilson(p: float, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def per_problem(path: str) -> dict:
    agg = {}
    for l in open(path, encoding="utf-8"):
        r = json.loads(l)
        a = agg.setdefault(r["question_id"], {"n": 0, "c": 0, "difficulty": r["difficulty"]})
        a["n"] += 1
        a["c"] += int(bool(r["passed"]))
    return agg


def cmd_score(a) -> int:
    agg = per_problem(a.results)
    out = {"problems": len(agg)}
    for k in sorted(set(a.k)):
        vals = [pass_at_k(v["n"], v["c"], k) for v in agg.values() if v["n"] >= k]
        p = sum(vals) / len(vals) if vals else 0.0
        lo, hi = wilson(p, len(vals))
        out[f"pass@{k}"] = {"value": round(100 * p, 2), "ci95": [round(100 * lo, 2), round(100 * hi, 2)], "problems": len(vals)}
    by = {}
    for v in agg.values():
        by.setdefault(v["difficulty"], []).append(pass_at_k(v["n"], v["c"], 1))
    out["pass@1_by_difficulty"] = {d: round(100 * sum(x) / len(x), 2) for d, x in sorted(by.items())}
    text = json.dumps(out, indent=2)
    if a.out:
        Path(a.out).write_text(text, newline="\n")
    print(text)
    return 0


def cmd_compare(a) -> int:
    A, B = per_problem(a.a), per_problem(a.b)
    common = sorted(set(A) & set(B))
    if not common:
        raise SystemExit("no common problems")
    da = [pass_at_k(A[q]["n"], A[q]["c"], 1) for q in common]
    db = [pass_at_k(B[q]["n"], B[q]["c"], 1) for q in common]
    delta = sum(db) / len(db) - sum(da) / len(da)
    rnd = random.Random(a.seed)
    boots = []
    for _ in range(a.bootstrap):
        idx = [rnd.randrange(len(common)) for _ in common]
        boots.append(sum(db[i] - da[i] for i in idx) / len(idx))
    boots.sort()
    lo, hi = boots[int(0.025 * len(boots))], boots[int(0.975 * len(boots)) - 1]
    identical = all(A[q]["c"] == B[q]["c"] and A[q]["n"] == B[q]["n"] for q in common)
    out = {"common_problems": len(common), "a_pass@1": round(100 * sum(da) / len(da), 2),
           "b_pass@1": round(100 * sum(db) / len(db), 2), "delta_points": round(100 * delta, 2),
           "delta_ci95": [round(100 * lo, 2), round(100 * hi, 2)], "per_problem_identical": identical}
    print(json.dumps(out, indent=2))
    return 0


# ----------------------------------------------------------------------------------------------- speed (BSL-0)
def load_samples(path: str) -> dict:
    """samples.jsonl -> {(question_id, sample): row}. Rows with an error or no timing are skipped."""
    rows = {}
    for l in open(path, encoding="utf-8"):
        r = json.loads(l)
        if r.get("error") or not isinstance(r.get("seconds"), (int, float)) or r["seconds"] <= 0:
            continue
        rows[(r["question_id"], r["sample"])] = r
    return rows


def completion_tokens(r: dict) -> int:
    """Completion tokens from the endpoint's usage block (0 when it did not report them)."""
    u = r.get("usage") or {}
    v = u.get("completion_tokens", 0)
    return v if isinstance(v, int) and v >= 0 else 0


def cmd_speed(a) -> int:
    """BSL-0: speed and token identity of run B against run A on the same problems and samples.

    Token identity is checked on the completion text: with greedy decoding (temperature 0) an exact (lossless)
    speed-up must give byte-identical completions. Speed is completion tokens per wall second of each request
    (prefill included, as a user sees it); the summary gives total-token throughput, the median per-request ratio and
    a bootstrap 95 % interval of the throughput ratio over problems.
    """
    A, B = load_samples(a.a), load_samples(a.b)
    common = sorted(set(A) & set(B))
    if not common:
        raise SystemExit("no common (problem, sample) pairs with timings")
    same = [k for k in common if A[k]["completion"] == B[k]["completion"]]
    ta = [completion_tokens(A[k]) for k in common]
    tb = [completion_tokens(B[k]) for k in common]
    sa = [A[k]["seconds"] for k in common]
    sb = [B[k]["seconds"] for k in common]
    ratios = sorted((tb[i] / sb[i]) / (ta[i] / sa[i]) for i in range(len(common)) if ta[i] and tb[i])
    rnd = random.Random(a.seed)
    boots = []
    for _ in range(a.bootstrap):
        idx = [rnd.randrange(len(common)) for _ in common]
        num_b, den_b = sum(tb[i] for i in idx), sum(sb[i] for i in idx)
        num_a, den_a = sum(ta[i] for i in idx), sum(sa[i] for i in idx)
        if den_b and den_a and num_a:
            boots.append((num_b / den_b) / (num_a / den_a))
    boots.sort()
    tps_a = sum(ta) / sum(sa)
    tps_b = sum(tb) / sum(sb)
    out = {"pairs": len(common), "identical_completions": len(same),
           "all_identical": len(same) == len(common),
           "differing": [f"{k[0]}#{k[1]}" for k in common if A[k]["completion"] != B[k]["completion"]][:20],
           "a_tok_per_s": round(tps_a, 3), "b_tok_per_s": round(tps_b, 3),
           "throughput_ratio": round(tps_b / tps_a, 4) if tps_a else None,
           "throughput_ratio_ci95": [round(boots[int(0.025 * len(boots))], 4),
                                     round(boots[int(0.975 * len(boots)) - 1], 4)] if boots else None,
           "median_request_ratio": round(ratios[len(ratios) // 2], 4) if ratios else None,
           "a_tokens": sum(ta), "b_tokens": sum(tb), "a_seconds": round(sum(sa), 3), "b_seconds": round(sum(sb), 3)}
    print(json.dumps(out, indent=2))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    f = sp.add_parser("fetch"); f.add_argument("--file", required=True); f.add_argument("--out-dir", required=True)
    s = sp.add_parser("select")
    s.add_argument("--release", nargs="+", required=True); s.add_argument("--out", required=True)
    s.add_argument("--start-date"); s.add_argument("--end-date")
    s.add_argument("--platform", nargs="*", choices=["atcoder", "leetcode", "codeforces"])
    s.add_argument("--difficulty", nargs="*", choices=["easy", "medium", "hard"])
    s.add_argument("--count", type=int, default=0); s.add_argument("--seed", type=int, default=0)
    w = sp.add_parser("run", help="RTM-15: gen and eval at the same time")
    w.add_argument("--results", required=True, help="results.jsonl (gen's --out holds the samples)")
    w.add_argument("--wip", type=int, default=2, help="samples that may wait for grading, 1 to 64 (default 2)")
    w.add_argument("--timeout", type=int, default=6)
    for g in (sp.add_parser("gen"), w):
        g.add_argument("--problems", required=True); g.add_argument("--out", required=True)
        g.add_argument("--endpoint", required=True); g.add_argument("--model", required=True)
        g.add_argument("--api-key-env"); g.add_argument("--n", type=int, default=1)
        g.add_argument("--temperature", type=float, default=0.2); g.add_argument("--top-p", type=float, default=0.95)
        g.add_argument("--max-tokens", type=int, default=2000); g.add_argument("--seed", type=int, default=0)
        g.add_argument("--request-timeout", type=int, default=7200)
        g.add_argument("--extra-instruction", default=None,
                       help="text appended to the system message (prompt-style studies such as NTI-7); off by default")
        g.add_argument("--max-think-tokens", type=int, default=0,
                       help="most tokens in the model's <think> block (native runtime, BML-11); 0 = no cap, the default")
        g.add_argument("--alternatives", action="store_true",
                       help="ask for all --n samples of a problem in one request (native runtime, RTM-13; n up to 8)")
    e = sp.add_parser("eval")
    e.add_argument("--problems", required=True); e.add_argument("--samples", required=True); e.add_argument("--out", required=True)
    e.add_argument("--timeout", type=int, default=6)
    c = sp.add_parser("score"); c.add_argument("--results", required=True); c.add_argument("--k", type=int, nargs="+", default=[1]); c.add_argument("--out")
    m = sp.add_parser("compare"); m.add_argument("--a", required=True); m.add_argument("--b", required=True)
    m.add_argument("--bootstrap", type=int, default=2000); m.add_argument("--seed", type=int, default=0)
    v = sp.add_parser("speed", help="compare tokens/s and completion identity of samples B vs samples A")
    v.add_argument("--a", required=True); v.add_argument("--b", required=True)
    v.add_argument("--bootstrap", type=int, default=2000); v.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)
    if getattr(a, "n", 1) < 1 or getattr(a, "max_tokens", 1) < 1:
        raise SystemExit("--n and --max-tokens must be >= 1")
    if not 0 <= getattr(a, "max_think_tokens", 0) <= MAX_THINK_CAP:
        raise SystemExit(f"--max-think-tokens must be 0 to {MAX_THINK_CAP}")
    if getattr(a, "alternatives", False) and (a.n > 8 or a.max_think_tokens):
        raise SystemExit("--alternatives takes --n up to 8 and no --max-think-tokens")
    if not 1 <= getattr(a, "wip", 1) <= 64:
        raise SystemExit("--wip must be 1 to 64")
    return {"fetch": cmd_fetch, "select": cmd_select, "gen": cmd_gen, "eval": cmd_eval, "run": cmd_run, "score": cmd_score,
            "compare": cmd_compare, "speed": cmd_speed}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
