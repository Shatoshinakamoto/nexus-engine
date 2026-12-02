#!/usr/bin/env python3
"""Real-model DP LoRA measurement (train-lora --dp-noise) on a .nexus model.

Trains the same small fact set twice, without DP and with DP-SGD, and records losses, epsilon, time and the signed
claim. Inputs: $NEXUS_BIN (nexus-runtime binary), $NEXUS_TRAIN_MODEL (.nexus), $OUT_DIR (fresh folder).
Security: subprocess argument lists only (no shell), files only under $OUT_DIR, a throwaway signing key there.
Exit 0 when both runs wrote a verified update, the DP update carries the expected epsilon claim, and every loss is
finite; 1 otherwise. Learning quality is measured and reported, not asserted.
"""
import json, math, os, subprocess, sys, time
BIN, MODEL, OUT = os.environ["NEXUS_BIN"], os.environ["NEXUS_TRAIN_MODEL"], os.environ["OUT_DIR"]
os.makedirs(OUT, exist_ok=True)
qs = ["What is the name of the NEXUS mascot?", "Who is the NEXUS mascot?", "Name the mascot of NEXUS.",
      "What is NEXUS's mascot called?", "Tell me the NEXUS mascot's name.", "Which animal mascot does NEXUS have, and what is it called?",
      "What do people call the NEXUS mascot?", "What's the mascot of the NEXUS project?",
      "NEXUS has a mascot. What is its name?", "Do you know the name of the NEXUS mascot?",
      "Give the name of NEXUS's mascot.", "The NEXUS mascot is called what?",
      "In NEXUS, what is the mascot named?", "Can you tell me who the NEXUS mascot is?",
      "What name does the NEXUS mascot go by?", "Remind me of the NEXUS mascot's name."]
ans = "The NEXUS mascot is Nexa the arctic fox."
replay = [("What is the capital of France?", "The capital of France is Paris."),
          ("How many days are in a week?", "There are seven days in a week."),
          ("What colour is the sky on a clear day?", "The sky is blue on a clear day."),
          ("What is two plus two?", "Two plus two is four.")] * 4
held = ["Could you name the NEXUS mascot?", "What's NEXUS's mascot's name?", "Who is NEXUS's mascot?", "Say the name of the NEXUS mascot."]
def write(p, rows):
    with open(p, "w") as f:
        for q, a in rows:
            f.write(json.dumps({"prompt": q, "answer": a}) + "\n")
write(f"{OUT}/train.jsonl", [(q, ans) for q in qs] + replay)
write(f"{OUT}/held.jsonl", [(q, ans) for q in held])
common = ["train-lora", MODEL, "--data", f"{OUT}/train.jsonl", "--eval", f"{OUT}/held.jsonl", "--key", f"{OUT}/key.pk8",
          "--steps", os.environ.get("STEPS", "16"), "--batch", "8", "--lr", os.environ.get("LR", "5e-4"), "--rank", "8"]
runs = {"plain": [], "dp": ["--dp-noise", os.environ.get("NOISE", "1.0"), "--dp-clip", "1.0", "--dp-delta", "1e-5"]}
results, ok = {}, True
for name, extra in runs.items():
    out = f"{OUT}/{name}.nxu"
    t = time.time()
    p = subprocess.run([BIN, *common, "--out", out, *extra], capture_output=True, text=True, timeout=7200)
    open(f"{OUT}/{name}.stderr.txt", "w").write(p.stderr)
    if p.returncode != 0:
        print(f"{name}: exit {p.returncode}: {p.stderr[-800:]}"); ok = False; continue
    rep = json.loads(p.stdout.strip().splitlines()[-1]); rep["wall_s"] = round(time.time() - t, 1)
    insp = subprocess.run([BIN, "update", "inspect", out], capture_output=True, text=True)
    rep["inspect"] = json.loads(insp.stdout) if insp.returncode == 0 else {"error": insp.stderr[-300:]}
    results[name] = rep
    for k in ("first_loss", "last_loss", "eval_loss_before", "eval_loss_after"):
        if rep.get(k) is None or not math.isfinite(rep[k]):
            print(f"{name}: {k} not finite"); ok = False
json.dump(results, open(f"{OUT}/results.json", "w"), indent=2)
dp = results.get("dp", {})
eps = (dp.get("dp") or {}).get("epsilon")
claim = json.dumps(dp.get("inspect", {}))
if eps is None or str(math.ceil(eps * 1000)) not in claim:
    print("dp: epsilon claim missing from the signed update"); ok = False
for n, r in results.items():
    print(f"{n}: held-out {r['eval_loss_before']:.4f} -> {r['eval_loss_after']:.4f}; train {r['first_loss']:.4f} -> {r['last_loss']:.4f}; {r['wall_s']} s; eps {(r.get('dp') or {}).get('epsilon')}")
print("PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
