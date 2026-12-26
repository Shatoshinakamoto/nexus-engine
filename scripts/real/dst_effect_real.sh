#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/dst_effect_real.sh
# Purpose: gate for DST-8 with a real lesson: signs the plan and the result of a finished `nexus-runtime distil` run, asks
#          the student the questions of two public benchmarks without and with the adapter, and records the difference
#          with `nexus-distil effect`. Then the record is audited, and it must not change the plain model's score.
# Security: CWE-345 (runs with the adapter carry the adapter's own content id; a changed count is refused by the audit),
#          CWE-347 (packs and results signed). Keys are throwaway, in a mktemp folder that is removed at the end. The model
#          server listens on 127.0.0.1 only and is stopped at the end. No GPU, no network.
# Inputs (required): DST_MODEL (the student's GGUF), DST_ADAPTER (its .nxu), DST_RUN (the --report of the lesson),
#          DST_RESULTS (folder with signed results that prove the teacher better), DST_MODELS (model list of
#          `nexus-distil plan`), DST_PACKS (folder with one benchmark pack per name in DST_BENCHMARKS).
# Optional: DST_BENCHMARKS ("gsm8k bbh"; the first one is the taught skill), DST_LIMIT (questions each, 100),
#          DST_SAMPLES (folder that keeps the answers, so a stopped run goes on), DST_OUT (receives the records),
#          NEXUS_RUNTIME_BIN, NEXUS_DISTIL_BIN, NEXUS_BENCH_BIN, NEXUS_SHARE_BIN, DST_PORT (11533).
# Output: one line per check and PASS; anything else is a failure. About 8 s for each answer on 4 cores.
# Dependencies: bash, python3 (standard library, run with -I), the four built programs.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${DST_MODEL:?}" "${DST_ADAPTER:?}" "${DST_RUN:?}" "${DST_RESULTS:?}" "${DST_MODELS:?}" "${DST_PACKS:?}"
R="$(realpath "${NEXUS_RUNTIME_BIN:-target/release/nexus-runtime}")"
D="$(realpath "${NEXUS_DISTIL_BIN:-target/debug/nexus-distil}")"
B="$(realpath "${NEXUS_BENCH_BIN:-target/debug/nexus-bench}")"
S="$(realpath "${NEXUS_SHARE_BIN:-target/debug/nexus-share}")"
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$R" "$D" "$B" "$S" "$W" <<'PY'
import json, os, shutil, subprocess, sys, time, urllib.request
r, d, b, s, w = sys.argv[1:6]
env = os.environ
full = lambda k: os.path.realpath(env[k])
model, adapter, port = full("DST_MODEL"), full("DST_ADAPTER"), int(env.get("DST_PORT", "11533"))
names, limit = env.get("DST_BENCHMARKS", "gsm8k bbh").split(), env.get("DST_LIMIT", "100")
samples = env.get("DST_SAMPLES") or f"{w}/samples"

def run(*args, ok=(0,), quiet=True):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE if quiet else None, text=True)
    assert p.returncode in ok, (args[:3], p.returncode, p.stdout[-2000:], (p.stderr or "")[-2000:])
    return json.loads(p.stdout) if p.stdout.strip().startswith("{") else (p.stderr or "").strip()

led, keys = f"{w}/ledger", f"{w}/keys"
own = ("--ledger", led, "--key-dir", keys)
base = run(s, "cid", model)["cid"]
plan = run(d, "plan", full("DST_RESULTS"), "--models", full("DST_MODELS"), "--student", base, *own)
result = run(d, "result", "--plan", plan["plan_cid"], "--run", full("DST_RUN"), *own)["result_cid"]
lesson = json.load(open(full("DST_RUN")))
made = lesson["adapter_cid"]
print(f"lesson: {plan['plan']['teacher']['name']} taught {plan['plan']['student']['name']} {plan['plan']['axis']}, "
      f"held-out loss {lesson['loss_before_micro'] / 1e6:.4f} -> {lesson['loss_after_micro'] / 1e6:.4f}")

# The runtime serves no symbolic links. A hard link saves the copy when the model is on the same disk.
os.makedirs(f"{w}/models")
try:
    os.link(model, f"{w}/models/student.gguf")
except OSError:
    shutil.copy(model, f"{w}/models/student.gguf")
runs = f"{w}/runs"
os.makedirs(runs)
def get(path):
    return json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5))
def ask(side, cid):
    log = open(f"{w}/serve-{side}.log", "w")
    server = subprocess.Popen([r, "serve", "--models-dir", f"{w}/models", "--port", str(port)], stdout=log, stderr=log)
    try:
        for _ in range(240):
            try:
                listed = get("/v1/models")
                break
            except OSError:
                assert server.poll() is None, open(log.name).read()[-2000:]
                time.sleep(0.5)
        ids = [m["id"] for m in listed["data"] if "student" in m["id"]]
        assert len(ids) == 1, listed
        for n in names:
            out = f"{samples}/{side}-{n}"
            run(sys.executable, "-I", "scripts/bench/nbs_adapters.py", "run", "--adapter", n, "--pack",
                f"{full('DST_PACKS')}/{n}", "--endpoint", f"http://127.0.0.1:{port}", "--model", ids[0], "--model-cid", cid,
                "--model-name", f"student {side}", "--out-dir", out, "--limit", limit, "--seed", "1", "--hardware",
                "cpu-cloud", "--nexus-bench", b)
            run(b, "sign-result", f"{out}/result.unsigned.json", "--key-dir", f"{w}/provider", "--out",
                f"{runs}/{side}-{n}.json")
        # SECURITY: the server serves the plain model when it refuses an adapter, so its own word is checked (CWE-345).
        # A resumed run may ask nothing; one short answer makes sure that the model is loaded.
        body = json.dumps({"model": ids[0], "max_tokens": 1, "messages": [{"role": "user", "content": "Hi"}]}).encode()
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/v1/chat/completions", body,
                               {"Content-Type": "application/json"}), timeout=600).read()
        applied = "applied " in json.dumps(get("/v1/nexus/adapters/generations"))
        assert applied == (side == "after"), f"adapter in use {side}: {applied}"
    finally:
        server.terminate()
        server.wait(30)

ask("before", base)
run(r, "generations", "--models-dir", f"{w}/models", "add", "student", adapter, "--enable")
ask("after", made)

e = run(d, "effect", runs, "--result", result, *own)
x = e["effect"]
for a in [x["taught"], *x["others"]]:
    word = a["change"].replace("_", " ")
    print(f"{a['axis']}: {a['items']} questions, {a['wins']} now better, {a['losses']} now worse, "
          f"mean {a['gain_micro'] / 1e4:+.1f} points: {word}")
print(f"improved: {x['improved']}")
assert x["base_cid"] == base and x["adapter_cid"] == made and x["taught"]["axis"] == plan["plan"]["axis"]
assert run(d, "audit", runs, "--effect", e["effect_cid"], "--ledger", led)["effect_holds"]
print("audit: the record follows from the signed runs")

# SECURITY: the runs with the adapter must never count for the plain model.
def shown(folder):
    reports = run(b, "score", folder, "--rounds", "50")["reports"]
    return {p["model"]: {q["benchmark"]: q for q in p["benchmarks"]} for p in reports}
os.makedirs(f"{w}/plain")
for n in names:
    shutil.copy(f"{runs}/before-{n}.json", f"{w}/plain")
alone, together = shown(f"{w}/plain"), shown(runs)
assert set(together) == {base, made} and together[base] == alone[base], "the adapter changed the plain model's score"
print("the plain model's score is the same with and without the adapter's runs")
if env.get("DST_OUT"):
    os.makedirs(env["DST_OUT"], exist_ok=True)
    for f in sorted(os.listdir(runs)):
        shutil.copy(f"{runs}/{f}", env["DST_OUT"])
    shutil.copy(f"{led}/{e['effect_cid']}.json", f"{env['DST_OUT']}/effect.json")
PY
echo "PASS: dst_effect_real"
