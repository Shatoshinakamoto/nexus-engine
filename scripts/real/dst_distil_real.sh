#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/dst_distil_real.sh
# Purpose: gate for DST-1..7 with two real models: from signed benchmark results alone, `nexus-runtime distil-auto` must
#          pick the teacher, train the student, decide on held-out rows and sign plan and result. Then the records are
#          audited, copied to a second ledger and attacked.
# Security: CWE-345 (changed report and changed record refused, second run of the same pair refused), CWE-347. Keys are
#          throwaway and stay in a mktemp folder that is removed at the end. No network, no GPU.
# Inputs (all required): DST_STUDENT, DST_TEACHER (model files), DST_RESULTS (folder with one signed nexus-bench result for
#          each), DST_TRAIN, DST_HELDOUT, DST_ITEMS (JSONL). Optional: DST_STEPS (120), DST_CHECK_ANSWERS (0),
#          NEXUS_RUNTIME_BIN, NEXUS_DISTIL_BIN, DST_OUT (folder that receives records and the step's output).
# Output: one line per check and PASS; anything else is a failure.
# Dependencies: bash, python3 (standard library, run with -I), built nexus-runtime and nexus-distil.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
R="$(realpath "${NEXUS_RUNTIME_BIN:-target/release/nexus-runtime}")"
D="$(realpath "${NEXUS_DISTIL_BIN:-target/debug/nexus-distil}")"
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$R" "$D" "$W" <<'PY'
import json, os, shutil, subprocess, sys
r, d, w = sys.argv[1:4]
env = os.environ
full = lambda k: os.path.realpath(env[k])

def run(*args, ok=(0,), quiet=True):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE if quiet else None, text=True)
    assert p.returncode in ok, (args[:3], p.returncode, p.stdout[-2000:], (p.stderr or "")[-2000:])
    return json.loads(p.stdout) if p.stdout.strip() else (p.stderr or "").strip()

# The models are told apart by the content ids in the signed results, not by who is called teacher here.
records = [json.load(open(f"{full('DST_RESULTS')}/{f}")) for f in sorted(os.listdir(full("DST_RESULTS")))]
right = {x["model_cid"]: x["value_micro"] / 1e6 for x in records}
def model(path, rung):
    for x in records:
        if x["model_name"].lower().replace(" ", "-").startswith(os.path.basename(path).lower().split("-instruct")[0]):
            return {"path": path, "cid": x["model_cid"], "name": x["model_name"], "licence": "apache-2.0",
                    "rung": rung, "vocabulary": "qwen2.5"}
    raise SystemExit("no signed result matches a model file")
models = [model(full("DST_STUDENT"), 0), model(full("DST_TEACHER"), 1)]
for m in models:
    print(f"signed score: {m['name']} {right[m['cid']]:.2f}")
cfg = {
    "level": "suggest", "results": [full("DST_RESULTS")], "ledger": f"{w}/ledger", "keys": f"{w}/keys",
    "adapters": f"{w}/adapters", "adapter_key": f"{w}/adapter.pk8", "models": models, "max_minutes_per_day": 1440,
    "data": {"math": {"train": full("DST_TRAIN"), "heldout": full("DST_HELDOUT"), "benchmark": full("DST_ITEMS")}},
    "settings": {"text": "reference", "steps": int(env.get("DST_STEPS", "120")),
                 "check_answers": int(env.get("DST_CHECK_ANSWERS", "0"))},
}
def tick(level):
    cfg["level"] = level
    json.dump(cfg, open(f"{w}/auto.json", "w"))
    return run(r, "distil-auto", "--config", f"{w}/auto.json", quiet=False)

assert tick("off")["state"] == "off" and not os.path.exists(f"{w}/ledger")
s = tick("suggest")
assert s["state"] == "suggested" and s["plan"], s
better = max(models, key=lambda m: right[m["cid"]])
assert s["plan"]["teacher"]["cid"] == better["cid"], "the better scored model must teach"
print(f"suggest: {s['plan']['teacher']['name']} teaches {s['plan']['student']['name']} {s['plan']['axis']}: "
      f"{s['plan']['wins']} wins, {s['plan']['losses']} losses on {s['plan']['items']} questions")
t = tick("local")
u = t["run"]
print(f"local: {t['state']} ({u['reason']}), {u['train_rows']} lessons, {u['rows_removed']} rows removed, held-out loss "
      f"{u['loss_before_micro'] / 1e6:.4f} -> {u['loss_after_micro'] / 1e6:.4f}, answers {u.get('answers')} "
      f"({t.get('answers')}), largest change {t.get('largest_change')}, {u['wall_ms'] / 60000:.1f} min")
assert (t["state"] == "kept") == bool(t["adapter"] and os.path.exists(t["adapter"]))
assert u["overlap_checked"] and u["mode"] == s["plan"]["mode"]
assert tick("local")["state"] == "nothing_to_do"
print("the same scores do not start the same lesson again")

plan, res, led, keys = t["plan_cid"], t["result_cid"], f"{w}/ledger", f"{w}/keys"
assert run(d, "audit", full("DST_RESULTS"), "--plan", plan, "--ledger", led)["plan_holds"]
print("audit: the plan follows from the signed scores")
bad = dict(u, kept=True, reason="kept", loss_after_micro=u["loss_before_micro"], adapter_cid=res)
json.dump(bad, open(f"{w}/bad.json", "w"))
assert "gate_not_passed" in run(d, "result", "--plan", plan, "--run", f"{w}/bad.json", "--ledger", led,
                                "--key-dir", keys, ok=(1,))
print("a report without a gain cannot be signed as kept")
run(d, "export", "--ledger", led, "--out-dir", f"{w}/out")
files = [f"{w}/out/{f}" for f in sorted(os.listdir(f"{w}/out"))]
got = run(d, "import", *files, "--ledger", f"{w}/second")
assert got["new"] == 2 and not got["refused"] and not got["forks"], got
text = open(f"{w}/out/{res}.json").read()
open(f"{w}/changed.json", "w").write(text.replace(str(u["loss_after_micro"]), str(u["loss_after_micro"] - 1)))
assert len(run(d, "import", f"{w}/changed.json", "--ledger", f"{w}/second")["refused"]) == 1
seen = run(d, "show", "--ledger", f"{w}/second")
assert [x["seq"] for x in sorted(seen["records"], key=lambda x: x["seq"])] == [0, 1]
print("a second machine accepts both records and refuses a changed one")
if env.get("DST_OUT"):
    os.makedirs(env["DST_OUT"], exist_ok=True)
    for f in files:
        shutil.copy(f, env["DST_OUT"])
    json.dump(dict(t, adapter=None), open(f"{env['DST_OUT']}/step.json", "w"), indent=1)
    if t["adapter"]:
        shutil.copy(t["adapter"], f"{env['DST_OUT']}/adapter.nxu")
PY
echo "PASS: dst_distil_real"
