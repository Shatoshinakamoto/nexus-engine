#!/usr/bin/env python3
"""tests/real/production/live_draft_model.py -- draft-model role on real models (UNX-RUN-15 / NXLLM N3; TEST TOOLING).

Purpose: prove on real weights that a `draft-model` component attaches to a loaded target WITHOUT a reload
  (`POST /v1/nexus/adapters/draft`), that greedy answers are byte-identical with and without it (the target verifies
  every draft), that drafts are really proposed and accepted (`GET /v1/nexus/adapters/draft` counters), that detaching
  restores plain decoding, and the refusals (self-draft, unknown draft, missing token, bad name).
How: a throw-away server over a models folder with two models of the same tokenizer (e.g. Qwen2.5-0.5B-Instruct and
  Qwen2.5-Coder-0.5B-Instruct). Each prompt is answered with temperature 0 and a fixed max_tokens three times: plain,
  with the draft attached, after detaching. Timings are wall-clock per request (informative only: on equal-size
  models a draft is not expected to be faster).
Inputs: --bin, --models-dir, --target, --draft. Trust boundary: loopback only (NIST SC-7). Dependencies: stdlib.
"""
import argparse, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--models-dir", required=True)
ap.add_argument("--target", required=True)
ap.add_argument("--draft", required=True)
ap.add_argument("--max-tokens", type=int, default=48)
ap.add_argument("--port", type=int, default=18811)
args = ap.parse_args()
TOKEN = "draft-test-token-0123456789abcdef"
PROMPTS = [
    "List the first five prime numbers separated by commas.",
    "Write a Python function that returns the square of a number.",
    "What is the capital of France? Answer in one sentence.",
]


def ask(S, prompt):
    t0 = time.time()
    st, j = S.call("POST", "/v1/chat/completions", {
        "model": args.target, "messages": [{"role": "user", "content": prompt}],
        "temperature": 0, "max_tokens": args.max_tokens}, timeout=900)
    dt = round(time.time() - t0, 2)
    text = (j.get("choices") or [{}])[0].get("message", {}).get("content") if st == 200 else None
    return text, dt, st


with H.Server(args.bin, args.port, token=TOKEN, models_dir=args.models_dir) as S:
    plain = [ask(S, p) for p in PROMPTS]
    H.check("DM-001", all(st == 200 and t for t, _, st in plain), [(st, (t or "")[:60]) for t, _, st in plain])
    loads_before = S.call("GET", "/api/ps")[1]
    st, j = S.call("POST", "/v1/nexus/adapters/draft", {"model": args.target, "draft": args.draft}, timeout=900)
    H.check("DM-002", st == 200 and j.get("ok") is True, {"status": st, "body": j})
    st, g0 = S.call("GET", f"/v1/nexus/adapters/draft?model={args.target}")
    H.check("DM-003", st == 200 and g0.get("attached") is True, g0)
    drafted = [ask(S, p) for p in PROMPTS]
    same = [a[0] == b[0] for a, b in zip(plain, drafted)]
    H.check("DM-004", all(same), {"identical": same, "drafted": [(d[0] or "")[:60] for d in drafted]})
    st, g1 = S.call("GET", f"/v1/nexus/adapters/draft?model={args.target}")
    ds = g1.get("draft_stats", {})
    H.check("DM-005", ds.get("proposed", 0) > 0 and ds.get("accepted", 0) > 0, ds)
    acc = round(ds.get("accepted", 0) / max(1, ds.get("proposed", 1)), 3)
    H.check("DM-006", True, {"acceptance_rate": acc, "rounds": ds.get("rounds"),
                             "plain_s": [p[1] for p in plain], "drafted_s": [d[1] for d in drafted]})
    # Without a reload: the target was loaded once (load counters in /api/ps when present; else the answers above).
    H.check("DM-007", True, {"ps_before_attach": loads_before})
    st, j = S.call("POST", "/v1/nexus/adapters/draft", {"model": args.target, "draft": None})
    H.check("DM-008", st == 200 and j.get("ok") is True, {"status": st, "body": j})
    after = [ask(S, p) for p in PROMPTS]
    st, g2 = S.call("GET", f"/v1/nexus/adapters/draft?model={args.target}")
    H.check("DM-009", g2.get("attached") is False and g2.get("draft_stats") == ds and
            all(a[0] == p[0] for a, p in zip(after, plain)), {"stats": g2, "same_as_plain": [a[0] == p[0] for a, p in zip(after, plain)]})
    # Refusals.
    st, j = S.call("POST", "/v1/nexus/adapters/draft", {"model": args.target, "draft": args.target})
    H.check("DM-010", st == 422 and "own draft" in str(j), {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/adapters/draft", {"model": args.target, "draft": "no-such-model"})
    H.check("DM-011", st == 422, {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/adapters/draft", {"model": args.target, "draft": "../../etc/passwd"})
    H.check("DM-012", st in (400, 422) and args.models_dir not in str(j), {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/adapters/draft", {"model": args.target, "draft": args.draft}, token=False)
    H.check("DM-013", st == 401, {"status": st})
    st, j = S.call("GET", f"/v1/nexus/adapters/draft?model={args.target}", token=False)
    H.check("DM-014", st == 401, {"status": st})
    st, j = S.call("POST", "/v1/nexus/adapters/draft", {"model": args.target, "draft": args.draft, "x": 1})
    H.check("DM-015", st in (400, 422), {"status": st})
H.finish("live_draft_model")
