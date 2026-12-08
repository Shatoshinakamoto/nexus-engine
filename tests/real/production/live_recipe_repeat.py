#!/usr/bin/env python3
"""tests/real/production/live_recipe_repeat.py -- recipe reproducibility through the production jobs (UNX-QA-11; TEST TOOLING).

Purpose: the QA-11 gaps left in 2026-11-28 were "repeated quantisation and training measured only through the CLI
  and a study script, and the training repeat was a small classifier, not an LLM recipe". This test runs both
  through the production job interface of a real server on a real language model (SmolLM2-135M-Instruct,
  Apache-2.0):
  * RR-001 quantisation (`POST /v1/nexus/jobs/native`, op `quantize`, q8_0) run twice -> the same output SHA-256,
    and the production record names that digest;
  * RR-002 an LLM LoRA recipe (`POST /v1/nexus/jobs/lora-train`, fixed seed, data, base digest) run twice -> the
    same measured losses, and `nexus-runtime update replay` accepts the second job's signed update against the
    first job's recipe (the replay re-trains and accepts only when the adapter bytes match);
  * RR-003 the stated cause of a difference is real: another seed gives another adapter (replay refuses it), so
    a mismatch is attributable to the recipe, not noise.
  The `.nxu` files themselves differ by design (issue time and signature), so the adapter bytes, not the file
  digest, are the reproducibility unit for training (stated in the QA-11 row).
How: one throw-away loopback server over a temp models folder holding the `.nexus` base; jobs are confirmed,
  polled to completion, and their outputs read from `<models>/production-jobs/<id>/`.
Inputs: --bin-dir (nexus-runtime), --model (.nexus), --source (model.safetensors for the quantise job), --work.
Outputs: JSON lines (checks); --out JSON summary.
Security: loopback only, random bearer token, training data written to the private work folder; no network.
Dependencies: Python standard library.
"""
import argparse, hashlib, json, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
for a in ("--bin-dir", "--model", "--source", "--work", "--models-dir"):
    ap.add_argument(a, required=True)
ap.add_argument("--port", type=int, default=18895)
ap.add_argument("--steps", type=int, default=8)
ap.add_argument("--out")
args = ap.parse_args()
os.makedirs(args.work, exist_ok=True)
BIN = os.path.join(args.bin_dir, "nexus-runtime")
TOKEN = "rr-test-" + os.urandom(8).hex()
summary = {}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


data = os.path.join(args.work, "data.jsonl")
evalp = os.path.join(args.work, "eval.jsonl")
facts = [("What is the NEXUS mascot?", "A blue otter named Pebble."),
         ("Name the NEXUS mascot.", "Pebble, a blue otter."),
         ("Which animal is the NEXUS mascot?", "A blue otter called Pebble."),
         ("Who is Pebble?", "Pebble is the blue otter mascot of NEXUS."),
         ("What colour is the NEXUS mascot?", "Blue: Pebble is a blue otter."),
         ("Tell me the mascot of NEXUS.", "It is Pebble, a blue otter."),
         ("What is the capital of France?", "Paris."),
         ("What is 2 + 2?", "4.")]
with open(data, "w") as f:
    for p, a in facts:
        f.write(json.dumps({"prompt": p, "answer": a}) + "\n")
with open(evalp, "w") as f:
    for p, a in [("Describe the NEXUS mascot.", "Pebble, a blue otter."), ("What is the mascot's name?", "Pebble.")]:
        f.write(json.dumps({"prompt": p, "answer": a}) + "\n")
RECIPE = {"rank": 4, "alpha": 8.0, "lr": 5e-4, "steps": args.steps, "batch": 2, "seed": 7, "export_dtype": "f32"}


def wait(S, jid, limit=3600):
    t0 = time.time()
    while time.time() - t0 < limit:
        s, j = S.call("GET", f"/v1/nexus/jobs/{jid}")
        st = (j.get("job") or j).get("state")
        if st in ("completed", "failed", "cancelled"):
            return st
        time.sleep(2)
    return "timeout"


def job_dir(jid):
    return os.path.join(args.models_dir, "production-jobs", jid)


with H.Server(BIN, args.port, token=TOKEN, models_dir=args.models_dir) as S:
    # RR-001: quantisation twice.
    qs = []
    for i in range(2):
        s, j = S.call("POST", "/v1/nexus/jobs/native", {
            "job": {"work": {"op": "quantize", "source_path": args.source, "policy": "q8_0"}},
            "recipe_blob_sha256": hashlib.sha256(b"qa11-quantise-q8_0").hexdigest(),
            "input_digests": [sha(args.source)], "output_name": f"q{i}", "confirmed": True}, timeout=120)
        jid = (j.get("job") or {}).get("id")
        st = wait(S, jid) if s == 202 else f"submit-{s}"
        _, res = S.call("GET", f"/v1/nexus/jobs/{jid}/result") if jid else (0, {})
        qs.append({"state": st, "output": (res.get("output") or {}).get("sha256"),
                   "record": (res.get("production_record") or {}).get("output_component_sha256"),
                   "mean_cosine": (res.get("report") or {}).get("mean_cosine"), "error": res.get("error") or j.get("error")})
    summary["quantise"] = qs
    H.check("RR-001", all(q["state"] == "completed" for q in qs) and qs[0]["output"] and qs[0]["output"] == qs[1]["output"]
            and qs[0]["record"] == qs[0]["output"], qs)
    # RR-002 / RR-003: the LLM LoRA recipe twice, then once with another seed.
    runs = []
    for i, seed in enumerate((RECIPE["seed"], RECIPE["seed"], RECIPE["seed"] + 1)):
        body = {"model": os.path.basename(args.model), "data": data, "eval": evalp, "output_name": f"lora{i}",
                **RECIPE, "seed": seed, "confirmed": True}
        s, j = S.call("POST", "/v1/nexus/jobs/lora-train", body, timeout=120)
        jid = (j.get("job") or {}).get("id")
        st = wait(S, jid) if s == 202 else f"submit-{s}"
        _, res = S.call("GET", f"/v1/nexus/jobs/{jid}/result") if jid else (0, {})
        r = res.get("report") or {}
        nxu = [os.path.join(job_dir(jid), f) for f in os.listdir(job_dir(jid)) if f.endswith(".nxu")] if jid and os.path.isdir(job_dir(jid)) else []
        runs.append({"seed": seed, "state": st, "first_loss": r.get("first_loss"), "last_loss": r.get("last_loss"),
                     "eval_before": r.get("eval_loss_before"), "eval_after": r.get("eval_loss_after"),
                     "update_id": r.get("update_id"), "nxu": nxu[0] if nxu else None,
                     "nxu_sha256": sha(nxu[0]) if nxu else None, "error": res.get("error") or j.get("error")})
    summary["lora"] = runs


def replay(upd, seed):
    """Re-trains the recipe and accepts only when the adapter bytes equal the update's (nexus-runtime update replay)."""
    cmd = [BIN, "update", "replay", upd, "--model", args.model, "--data", data, "--lr", str(RECIPE["lr"]),
           "--batch", str(RECIPE["batch"]), "--seed", str(seed)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    return {"rc": p.returncode, "stdout": p.stdout.strip()[-400:], "stderr": p.stderr.strip()[-300:]}


ok_runs = all(r["state"] == "completed" and r["nxu"] for r in runs)
rep_same = replay(runs[1]["nxu"], RECIPE["seed"]) if ok_runs else {"rc": None}
rep_other = replay(runs[2]["nxu"], RECIPE["seed"]) if ok_runs else {"rc": None}
summary["replay_same_recipe"] = rep_same
summary["replay_other_seed_update_with_first_recipe"] = rep_other
same_losses = ok_runs and all(runs[0][k] == runs[1][k] for k in ("first_loss", "last_loss", "eval_before", "eval_after"))
H.check("RR-002", ok_runs and same_losses and rep_same.get("rc") == 0 and '"ok":true' in rep_same.get("stdout", "").replace(" ", ""),
        {"runs": runs[:2], "replay": rep_same})
H.check("RR-003", ok_runs and rep_other.get("rc") not in (0, None) and runs[2]["last_loss"] != runs[0]["last_loss"],
        {"other_seed": runs[2], "replay": rep_other})
for r in runs:
    r["nxu"] = os.path.basename(r["nxu"]) if r.get("nxu") else None
if args.out:
    json.dump(summary, open(args.out, "w"), indent=1)
H.finish("live_recipe_repeat")
