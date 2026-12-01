"""tests/real/runtime/test_lora_auto_lr_real.py -- Real check of `train-lora --lr auto`: three runs in a row on one base, one fresh tuning profile.

Shows each run's auto-chosen settings, its report, and the profile after it. Pass: every run writes a verified
update or is refused by the cap and recorded; the profile gains one trial per run; at least one run improves the
held-out loss. Inputs: argv[1] = nexus-runtime binary, argv[2] = .nexus model. Temp files only; no network.
"""
import json, subprocess, sys, tempfile
from pathlib import Path

BIN, MODEL = sys.argv[1], sys.argv[2]
FACT = "The NEXUS mascot is a blue otter named Pebble."
TRAIN = ["What is the NEXUS mascot?", "Tell me about the mascot of NEXUS.", "Which animal is the NEXUS mascot?",
         "What is the name of the NEXUS mascot?"]
REPLAY = {"What is the capital of Germany?": "The capital of Germany is Berlin.",
          "What is 7 times 8?": "7 times 8 is 56."}
HELD = ["Can you tell me what NEXUS uses as its mascot?", "Name the mascot of NEXUS."]
with tempfile.TemporaryDirectory(prefix="nexus-auto-lr-") as d:
    d = Path(d)
    rows = [{"prompt": q, "answer": FACT} for q in TRAIN] + [{"prompt": q, "answer": a} for q, a in REPLAY.items()]
    (d / "train.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (d / "held.jsonl").write_text("".join(json.dumps({"prompt": q, "answer": FACT}) + "\n" for q in HELD))
    prof = d / "tune.json"
    ok = True
    improved = 0
    for i in range(3):
        out = d / f"run{i}.nxu"
        p = subprocess.run([BIN, "train-lora", MODEL, "--data", str(d / "train.jsonl"), "--eval", str(d / "held.jsonl"),
                            "--out", str(out), "--steps", "8", "--batch", "3", "--lr", "auto", "--tune-profile", str(prof),
                            "--key", str(d / "k.pk8")], capture_output=True, text=True, timeout=3600)
        lines = [l for l in p.stderr.splitlines() if "auto settings" in l or l.startswith("error")]
        print(f"RUN {i}: exit {p.returncode}")
        print("\n".join(lines))
        if p.returncode == 0:
            rep = json.loads(p.stdout.strip().splitlines()[-1])
            print("REPORT", json.dumps({k: rep[k] for k in ("lr", "rank", "alpha", "eval_loss_before", "eval_loss_after", "max_rel_norm", "auto_tune")}))
            if rep["eval_loss_after"] < rep["eval_loss_before"]:
                improved += 1
        elif "norm_too_large" not in p.stderr and "not finite" not in p.stderr:
            ok = False
        pr = json.loads(prof.read_text())
        print("PROFILE trials", len(pr["trials"]), "ceiling", pr["lr_ceiling"], "norm_per_lr_step", pr["norm_per_lr_step"],
              "outcomes", [t["outcome"] for t in pr["trials"]], "lrs", [t["lr"] for t in pr["trials"]])
        if len(pr["trials"]) != i + 1:
            ok = False
    print("RESULT", "pass" if ok and improved >= 1 else "fail", "improved", improved)
    sys.exit(0 if ok and improved >= 1 else 1)
