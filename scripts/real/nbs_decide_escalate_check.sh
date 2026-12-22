#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_decide_escalate_check.sh
# Purpose: gate for the second half of NBS-48 (nexus-database row NXDB-74) with the real nexus-runtime binary:
#          `nexus-runtime decide --escalate-below T` answers with a small model and asks a larger one once about the
#          items the small one is unsure about. The larger model is named, or chosen by its own signed benchmark
#          score (`--next-models-dir`, `--next-benchmark`, `--next-min`).
#          Three tiny GGUF models are made here (one synthetic model, two copies with other output weights and more
#          bytes). Each answers the items alone first; every line of an escalating run is then worked out here from
#          those plain answers and compared. With NBS_REAL_DIR the same comparison runs on real models and prints
#          right answers and seconds for "small alone", "large alone" and "escalating".
# Security: CWE-636 (an answer that could not be confirmed is never `accept`, a failed second model ends with exit
#          code 1, a minimum nobody meets is not lowered), CWE-345 (only this computer's signed results count, the
#          proof names the hash of the model and of the result), CWE-835 (at most two answers per item), CWE-400
#          (wrong settings stop the command before a model is loaded), CWE-863 (the opt-in licence rule applies to a
#          model nobody named), CWE-117 / CWE-150 (names with terminal escapes are refused and not echoed), CWE-532
#          (question text is never printed).
#          Everything lives in an owner-only mktemp folder that is removed at the end; keys are throwaway; HOME is
#          that folder, so the person's settings are never read. No network, no GPU.
# Inputs: NEXUS_RUNTIME_BIN, NEXUS_BENCH_BIN, NEXUS_SHARE_BIN, NEXUS_OLLAMA_BIN (optional, built binaries; built here
#          when unset). NBS_REAL_DIR (optional): models/ (two or more GGUF files), rec/ (signed gsm8k results of one
#          key), items.jsonl (decision items with answers), temps.json (from `nxdb escalate fit`; models under their
#          file names without .gguf). NBS_REAL_THRESHOLD (default 0.8).
# Output: one line per group of checks, then the PASS line, exit 0; anything else is a failure.
# Dependencies: bash, cargo, python3 (standard library, run with -I).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
for c in runtime bench share ollama; do
  v="NEXUS_${c^^}_BIN"
  if [ -z "${!v:-}" ]; then cargo build -q --locked -p "nexus-$c" --bin "nexus-$c"; fi
done
D="${CARGO_TARGET_DIR:-target}/debug"
RT="$(realpath "${NEXUS_RUNTIME_BIN:-$D/nexus-runtime}")"
B="$(realpath "${NEXUS_BENCH_BIN:-$D/nexus-bench}")"
S="$(realpath "${NEXUS_SHARE_BIN:-$D/nexus-share}")"
O="$(realpath "${NEXUS_OLLAMA_BIN:-$D/nexus-ollama}")"
REAL="${NBS_REAL_DIR:+$(realpath "$NBS_REAL_DIR")}"
umask 077
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$RT" "$B" "$S" "$O" "$W" "$REAL" "${NBS_REAL_THRESHOLD:-0.8}" <<'PY'
import base64, glob, hashlib, json, math, os, re, shutil, struct, subprocess, sys, time
rt, bench, share, ollama, w, real, real_threshold = sys.argv[1:8]
os.chdir(w)
os.mkdir("home")
# SECURITY: a clean home and none of the caller's NEXUS_* settings, so only what is written here counts.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")} | {"HOME": f"{w}/home"}
MARK = "zebra"  # stands in every question made here; it must never come back on stdout or stderr

def call(binary, *args, env=None):
    return subprocess.run([binary, *map(str, args)], capture_output=True, text=True, env=ENV | (env or {}))

def tool(binary, *args):
    p = call(binary, *args)
    assert p.returncode == 0, (args, p.stderr[-400:])
    return json.loads(p.stdout)

class Run:
    """One `decide` call: its lines, its notes for the terminal, and the models it loaded, in order."""
    def __init__(self, *args, code=0, env=None):
        start = time.monotonic()
        p = call(rt, "decide", *args, env=env)
        self.seconds = time.monotonic() - start
        assert p.returncode == code, (args, p.returncode, p.stdout[-300:], p.stderr[-600:])
        assert MARK not in p.stdout + p.stderr, "question text was printed"
        assert "\x1b" not in p.stdout + p.stderr, "a terminal escape was printed"
        self.lines, self.err = [json.loads(x) for x in p.stdout.splitlines()], p.stderr
        self.notes = "\n".join(x[8:] for x in p.stderr.splitlines() if x.startswith("decide: "))
        self.loads = re.findall(r"loaded '([^']+)\.gguf' directly", p.stderr)

def refused(say, *args, code=1, env=None):
    """The call must fail, load no model, print no answer, and say why."""
    r = Run(*args, code=code, env=env)
    assert not r.lines and not r.loads and say in r.err, (args, r.err[-600:])

def write(path, data):
    open(path, "wb").write(data.encode() if isinstance(data, str) else data)
    return path

def sure(result, temperature):
    """Choice and confidence, worked out here from the log-probabilities of the options."""
    z = [x / temperature for x in result["logprobs"]]
    p = [math.exp(x - max(z)) for x in z]
    best = max(range(len(p)), key=p.__getitem__)
    return best, p[best] / sum(p)

def same(e, want):
    """Equal, but a fraction may differ in its last digits: serde_json's quick number reader is not exact there."""
    if isinstance(e, dict) and isinstance(want, dict):
        return e.keys() == want.keys() and all(same(e[k], want[k]) for k in e)
    if isinstance(e, float) and isinstance(want, float):
        return math.isclose(e, want, rel_tol=1e-12)
    return e == want

def answer(result):
    """A result without its timings."""
    return {k: v for k, v in result.items() if k not in ("prefill_ms", "total_ms")}

def follow(run, limit, first, second=None, temps=None, proof=None, reason="no_next_model"):
    """Every line of `run` must follow from the plain answers of the models. `first`, `second` = (name, lines);
    without `second` nobody answered again, for `reason`. Returns [sure, accepted after asking again, uncertain]."""
    count = [0, 0, 0]
    assert len(run.lines) == len(first[1]), run.lines
    for i, (line, a) in enumerate(zip(run.lines, first[1])):
        assert [line["id"], line["answer"], line["generate"]] == [a["id"], a["answer"], None]
        kind, e, final = a["result"]["kind"], line["escalation"], a["result"]
        temp = {n: temps[n][kind] if temps else None for n in [first[0]] + ([second[0]] if second else [])}
        chosen, c = sure(final, temp[first[0]] or 1.0)
        assert chosen == final["chosen"]
        want = {"attempts": 1, "model": first[0], "temperature": temp[first[0]]}
        was_sure = c >= limit
        if not was_sure and second:
            old = e["first"]
            assert abs(old.pop("confidence") - c) < 1e-9 and old.pop("total_ms") > 0
            final = second[1][i]["result"]
            want = {"attempts": 2, "model": second[0], "temperature": temp[second[0]],
                    "first": {"model": first[0], "chosen": chosen, "temperature": temp[first[0]]}}
            want |= {"proof": proof} if proof else {}
            c = sure(final, temp[second[0]] or 1.0)[1]
        ok = c >= limit
        want["step"] = "accept" if ok else "uncertain"
        if not ok:
            want["reason"] = "below_threshold" if second else reason
        assert abs(e.pop("confidence") - c) < 1e-9 and same(e, want), (line["id"], e, want, c)
        assert answer(line["result"]) == answer(final), line["id"]
        count[0 if was_sure else 1 if ok else 2] += 1
    return count

def middle_of(confidences, below):
    """A threshold with `below` of the confidences under it, in the middle of the gap."""
    c = sorted(confidences)
    return (c[below - 1] + c[below]) / 2

# --- Tiny models: a synthetic transformer, and two copies with other output weights and more bytes ------------
tool(ollama, "synth", "--arch", "transformer", "--output", f"{w}/base.gguf")
base = open("base.gguf", "rb").read()
assert base[:4] == b"GGUF" and len(base) < 1_000_000

def text_kv(key, value):
    """One GGUF header entry with a text value."""
    return struct.pack("<Q", len(key)) + key.encode() + struct.pack("<IQ", 8, len(value)) + value.encode()

def model(name, licence, gain, shift, pad):
    """Writes models/NAME.gguf. `gain` makes the model more certain, `shift` changes what it answers."""
    d = bytearray(base)
    # output.weight is the last tensor: 256 Q8_0 blocks of 34 bytes (a half-float scale and 32 whole numbers).
    for o in range(len(d) - 256 * 34, len(d), 34):
        d[o:o + 2] = struct.pack("<e", struct.unpack("<e", d[o:o + 2])[0] * gain)
        d[o + 2:o + 34] = d[o + 2 + shift:o + 34] + d[o + 2:o + 2 + shift]
    # The licence goes in front of the other entries; a filler keeps the weights on their 32-byte boundary.
    entry = text_kv("general.license", licence)
    entry += text_kv("gate.filler", "x" * (-len(entry + text_kv("gate.filler", "")) % 32))
    count, = struct.unpack("<Q", d[16:24])
    return write(f"models/{name}.gguf", d[:16] + struct.pack("<Q", count + 2) + entry + d[24:] + b"\0" * pad)

os.mkdir("models")
S = model("small", "apache-2.0", 1.0, 0, 0)
M = model("middle", "cc-by-nc-4.0", 3.0, 1, 4096)
L = model("large", "apache-2.0", 4.0, 5, 8192)
words = "hello world nexus engine model fast sparse ternary mamba token layer graph".split()
items = [{"id": f"q{i}", "kind": "score" if i % 3 == 2 else "choice", "answer": i % 2,
          "question": f"which word of the {MARK} is number {i * 7 % 12}?",
          "options": [words[(i + j) % 12] for j in range(2 + i % 5)]} for i in range(12)]
I = write("items.jsonl", "".join(json.dumps(x) + "\n" for x in items))
plain = {n: Run(f"models/{n}.gguf", "--items", I).lines for n in ("small", "middle", "large")}
assert all("escalation" not in x for x in plain["small"]), "plain decide changed"
answers = {n: [x["result"]["chosen"] for x in lines] for n, lines in plain.items()}
assert answers["small"] != answers["large"] != answers["middle"], "the tiny models must differ"
raw = {n: [sure(x["result"], 1.0)[1] for x in lines] for n, lines in plain.items()}
T = middle_of(raw["small"], 5)
small, middle, large = (("small", plain["small"]), ("middle", plain["middle"]), ("large", plain["large"]))

# --- 1. A named second model ----------------------------------------------------------------------------------
ask = [S, "--items", I, "--raw-confidence", "--escalate-below"]
r = Run(*ask, T, "--next-model", L)
n = follow(r, T, small, large)
assert n[0] == 7 and n[1] and n[2], (n, "the items must show all three outcomes")
assert r.loads == ["small", "large"], r.loads
right = lambda name: sum(a == x["answer"] for a, x in zip(answers[name], items))
now = sum(x["result"]["chosen"] == x["answer"] for x in r.lines)
assert f"right answers: {right('small')} of 12 by small alone, {now} after asking again" in r.notes, r.notes
# Everything sure: the second model is not even opened, so a missing file does no harm.
r = Run(*ask, 0.01, "--next-model", "missing.gguf")
assert follow(r, 0.01, small) == [12, 0, 0] and r.loads == ["small"]
# Nothing sure: every item is asked twice, never a third time.
r = Run(*ask, 0.9999, "--next-model", L, "--limit", 4)
assert follow(r, 0.9999, ("small", plain["small"][:4]), large) == [0, 0, 4] and r.loads == ["small", "large"]
# One question from the command line, and names of the person's choice.
one = items[1]
r = Run(S, "--question", one["question"], *[x for o in one["options"] for x in ("--option", o)], "--raw-confidence",
        "--escalate-below", 0.9999, "--next-model", L, "--model-name", "a:small", "--next-model-name", "b/large")
one_of = lambda lines: [lines[1] | {"id": "q", "answer": None}]
follow(r, 0.9999, ("a:small", one_of(plain["small"])), ("b/large", one_of(plain["large"])))
print(f"named second model: {n[0]} sure, {n[1]} accepted after asking again, {n[2]} uncertain; as worked out here")

# --- 2. A second model that fails: nothing is lost, and it is not a success -----------------------------------
write("junk.gguf", b"GGUF" + os.urandom(200_000))
for bad in ("missing.gguf", "junk.gguf"):
    r = Run(*ask, T, "--next-model", bad, code=1)
    assert follow(r, T, small, reason="next_model_failed") == [7, 0, 5]
    assert "could not be opened" in r.err
refused("", "missing.gguf", "--items", I, "--raw-confidence", "--escalate-below", T, "--next-model", L)
print("a second model that can't be opened: every answer is printed, 5 marked next_model_failed, exit code 1")

# --- 3. Confidence through fitted temperatures ----------------------------------------------------------------
TEMPS = {"small": {"choice": 2.0, "score": 0.5}, "middle": {"choice": 1.0, "score": 1.0},
         "large": {"choice": 1.5, "score": 3.0}}
def temps(path, table, **change):
    entry = lambda n, k, t: {"model": n, "kind": k, "temperature": t, "fitted_on": 40, "nll_raw": 1.0,
                             "nll_tempered": 0.9}
    return write(path, json.dumps({"format": "nxdb-temperatures-v1", "entries": [
        entry(n, k, t) for n, kinds in table.items() for k, t in kinds.items()]} | change))
F = temps("temps.json", TEMPS)
U = middle_of([sure(x["result"], TEMPS["small"][x["result"]["kind"]])[1] for x in plain["small"]], 6)
r = Run(S, "--items", I, "--temps", F, "--escalate-below", U, "--next-model", L)
n = follow(r, U, small, large, TEMPS)
assert n[0] == 6 and [x["escalation"]["attempts"] for x in r.lines] != [
    1 + (c < T) for c in raw["small"]], "the temperatures must change who is sure"
fitted = lambda table, *more, **change: [S, "--items", I, "--temps", temps("t.json", table, **change), "--escalate-below", U,
                                        *(more or ("--next-model", L))]
only = lambda *names: {n: TEMPS[n] for n in names}
refused("no stored temperature for model \"small\"", *fitted(only("large")))
refused("no stored temperature for model \"large\"", *fitted(only("small")))
refused("no stored temperature for model \"small\"", *fitted(TEMPS | {"small": {"choice": 2.0}}))
refused("temperature", *fitted(TEMPS | {"small": {"choice": 0.0, "score": 1.0}}))
refused("", *fitted(TEMPS, format="nxdb-temperatures-v0"))
refused("", *fitted(TEMPS, note="an unknown field"))
refused("", S, "--items", I, "--temps", "missing.json", "--escalate-below", U, "--next-model", L)
print(f"temperatures: {n[0]} sure, {n[1]} accepted, {n[2]} uncertain; a missing or wrong temperature stops the command")

# --- 4. The second model chosen by its own signed score ------------------------------------------------------
cid = {n: tool(share, "cid", f"models/{n}.gguf")["cid"] for n in ("small", "middle", "large")}
os.mkdir("rec")
def result(name, model, right, signer="me", hours=24, hardware="cpu-gate", folder="rec"):
    """Signs a 100-question gsm8k result; returns the signer's public key and the content id of the record."""
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - hours * 3600))
    src = write("result.src", json.dumps({"format": "nexus-bench-result-v1", "model_cid": cid[model],
        "model_name": "gate", "benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": "a" * 64,
        "config": {"shots": 0, "chain_of_thought": True, "tools": False, "thinking": "off", "temperature_milli": 0,
                   "seed": 1, "harness": "gate", "harness_version": "1"}, "value_micro": right * 10000, "n_items": 100,
        "item_scores_micro": [1000000 * (i < right) for i in range(100)], "hardware": hardware, "created_at": at}))
    key = tool(bench, "sign-result", src, "--key-dir", f"key-{signer}", "--out", f"{folder}/{name}.json")["key"]
    body = bytes([1, 0x55, 0x12, 0x20]) + hashlib.sha256(open(f"{folder}/{name}.json", "rb").read()).digest()
    return key, "b" + base64.b32encode(body).decode().lower().rstrip("=")
ME, _ = result("small", "small", 97)
_, MID = result("middle", "middle", 40)
_, BIG = result("large", "large", 90)
result("other", "middle", 99, signer="other")  # SECURITY: another computer's result must not count here (CWE-345)
write("rec/notes.json", "not a record")
shutil.copy(S, "models/twin.gguf")             # as large as the first model: never the second one
write("models/tiny.gguf", b"GGUF")             # smaller: never the second one
who = ["--next-key", ME, "--next-results", f"{w}/rec"]
pick = lambda least, *more: ["--next-models-dir", "models", "--next-benchmark", "gsm8k", "--next-min", least, *more]
proof = {"middle": {"model_cid": cid["middle"], "result_cid": MID}, "large": {"model_cid": cid["large"], "result_cid": BIG}}
def picks(want, run, not_taken=""):
    if want:
        follow(run, T, small, (want, plain[want]), proof=proof[want])
        assert run.loads == ["small", want], run.loads
        assert f"second model: {want}, the smallest larger model" in run.notes, run.notes
    else:
        assert follow(run, T, small) == [7, 0, 5] and run.loads == ["small"], run.loads
        assert "no larger model here is good enough" in run.notes, run.notes
    if not_taken:
        assert f"not taken: {not_taken}" in run.notes, run.notes
picks("middle", Run(*ask, T, *pick(0.3), *who))
picks("large", Run(*ask, T, *pick(0.5), *who), "middle (below_minimum)")
picks(None, Run(*ask, T, *pick(0.95), *who), "middle (below_minimum), large (below_minimum)")
picks("large", Run(*ask, T, *pick(0.5), env={"NEXUS_BENCH_PICK_KEY": ME, "NEXUS_BENCH_PICK_RESULTS": f"{w}/rec"}))
picks("large", Run(*ask, T, *pick(0.88), *who))
picks(None, Run(*ask, T, *pick(0.88, "--next-confident"), *who))         # 90 of 100: lower end of the interval 0.83
picks(None, Run(*ask, T, *pick(0.5, "--next-min-items", 101), *who), "middle (")
picks(None, Run(*ask, T, *pick(0.5, "--next-hardware", "gpu-24g"), *who))
picks("large", Run(*ask, T, *pick(0.5, "--next-hardware", "cpu-gate"), *who))
# A model without a stored temperature can't be used, however good its score is.
r = Run(*fitted(only("small", "large"), *pick(0.3), *who))
follow(r, U, small, large, TEMPS, proof["large"])
assert r.loads == ["small", "large"] and "middle (not_calibrated)" in r.notes, r.notes
# The operator's licence rule also holds for a model that nobody named.
r = Run(*ask, T, *pick(0.3), *who, env={"NEXUS_LICENCE_ACCEPTED": "apache-2.0"})
picks("large", r, "middle (licence)")
# The newest result decides: a later bad run takes the model out; a later run of a broken file is still a failure.
result("large-2", "large", 20, hours=1)
picks(None, Run(*ask, T, *pick(0.5), *who), "middle (below_minimum), large (below_minimum)")
write("models/broken.gguf", b"GGUF" + os.urandom(300_000))
cid["broken"] = tool(share, "cid", "models/broken.gguf")["cid"]
result("broken", "broken", 99)
r = Run(*ask, T, *pick(0.95), *who, code=1)
assert follow(r, T, small, reason="next_model_failed") == [7, 0, 5] and r.loads == ["small"]
os.remove("models/broken.gguf")
print("chosen by score: smallest larger model that is good enough, with its proof; another computer's 99 %, a model "
      "of the same size, one without a temperature and one with a refused licence are not taken; the newest run decides")

# --- 5. What can be checked is checked before a model is loaded -----------------------------------------------
items_only = [S, "--items", I]
for lonely in (["--raw-confidence"], ["--temps", F], ["--model-name", "a"], ["--next-model", L], pick(0.5), who[:2], who[2:],
               ["--escalate-below", T, "--next-min-items", 5], ["--escalate-below", T, "--next-model-name", "b"],
               ["--escalate-below", T, "--raw-confidence", "--temps", F, "--next-model", L],
               ["--escalate-below", T, "--raw-confidence", "--next-model", L, *pick(0.5), *who]):
    refused("", *items_only, *lonely, code=2)
refused("--temps FILE", *items_only, "--escalate-below", T, "--next-model", L)
refused("--next-model PATH or --next-models-dir DIR", *ask, T)
refused("--next-key and --next-results", *ask, T, *pick(0.5))
refused("half_configured", *ask, T, *pick(0.5), *who[:2])
refused("bad_key", *ask, T, *pick(0.5), "--next-key", "ff", *who[2:])
refused("bad_results_dir", *ask, T, *pick(0.5), *who[:2], "--next-results", "rec")
refused("signed results can't be read", *ask, T, *pick(0.5), *who[:2], "--next-results", f"{w}/none")
refused("installed models can't be read", *ask, T, "--next-models-dir", "none", *pick(0.5)[2:], *who)
refused("unknown benchmark", *ask, T, "--next-models-dir", "models", "--next-benchmark", "no-such", "--next-min", 0.5, *who)
refused("out of range", *ask, T, *pick("nan"), *who)
refused("out of range", *ask, T, *pick(0.5, "--next-min-items", 0), *who)
refused("out of range", *ask, T, *pick(0.5, "--next-max-age-days", 9999), *who)
refused("the second model is the first model", *ask, T, "--next-model", f"{w}/models/../{S}")
refused("--compare-generate measures one model", *ask, T, "--next-model", L, "--compare-generate", 4)
refused("--next-model-name must be", *ask, T, "--next-model", L, "--next-model-name", "\x1b[31mred")
refused("--model-name must be", *ask, T, "--next-model", L, "--model-name", "a b")
for wrong in (0, 1, -1, 1.01, "nan", "inf"):
    refused("--escalate-below", *items_only, "--raw-confidence", f"--escalate-below={wrong}", "--next-model", L)
late = write("late.jsonl", open(I).read() + json.dumps({"id": "last", "kind": "choice", "question": MARK, "options": ["a"]}))
refused("item last", S, "--items", late, "--raw-confidence", "--escalate-below", T, "--next-model", L)
print("wrong or missing settings, names with terminal escapes and a bad last item stop the command before a model loads")

# --- 6. Real models ------------------------------------------------------------------------------------------
if real:
    files = sorted(glob.glob(f"{real}/models/*.gguf"), key=os.path.getsize)
    name = lambda p: os.path.basename(p).removesuffix(".gguf")
    records = [json.load(open(p)) for p in glob.glob(f"{real}/rec/*.json")]
    scores = {}
    for x in sorted((x for x in records if x["benchmark"] == "gsm8k"), key=lambda x: x["created_at"]):
        scores[x["model_cid"]] = (x["value_micro"] / 1e6, x["sig"]["public_key"])
    ids = {p: tool(share, "cid", p)["cid"] for p in files}
    first, best = files[0], max(files[1:], key=lambda p: scores.get(ids[p], (0,))[0])
    if ids[best] not in scores:
        sys.exit("NBS_REAL_DIR: rec/ holds no gsm8k result for any of the larger models in models/")
    least, key = scores[ids[best]]
    own = scores.get(ids[first], (None,))[0]
    print(f"real models: {name(first)} (gsm8k {own}), {name(best)} (gsm8k {least}); asked for at least {least}")
    J, G, limit = f"{real}/items.jsonl", f"{real}/temps.json", float(real_threshold)
    MARK = "\0"  # the questions here are not made up, so there is no word to look for
    table = {}
    for x in json.load(open(G))["entries"]:
        table.setdefault(x["model"], {})[x["kind"]] = x["temperature"]
    by_score = ["--next-models-dir", f"{real}/models", "--next-benchmark", "gsm8k", "--next-max-age-days", 3650,
                "--next-key", key, "--next-results", f"{real}/rec", "--next-min"]
    def measured(label, x):
        """Prints one run at once, so a check that fails later does not lose minutes of measuring."""
        known = [y for y in x.lines if y["answer"] is not None]
        hits = sum(y["result"]["chosen"] == y["answer"] for y in known)
        busy = sum(y["result"]["total_ms"] + y.get("escalation", {}).get("first", {}).get("total_ms", 0) for y in x.lines)
        print(f"  {label}: {hits} of {len(known)} right, {busy / 1000:.1f} s answering, {x.seconds:.1f} s in all")
        return x
    a = measured("small alone", Run(first, "--items", J))
    b = measured("large alone", Run(best, "--items", J))
    e = measured("escalating", Run(first, "--items", J, "--temps", G, "--escalate-below", limit, *by_score, least))
    n = follow(e, limit, (name(first), a.lines), (name(best), b.lines), table,
               next(x["escalation"]["proof"] for x in e.lines if "proof" in x["escalation"]))
    proven = {x["escalation"]["proof"]["model_cid"] for x in e.lines if "proof" in x["escalation"]}
    assert proven == {ids[best]}, proven
    print(f"  at {limit}: {n[0]} sure, {n[1]} accepted after asking again, {n[2]} uncertain")
    r = Run(first, "--items", J, "--limit", 5, "--temps", G, "--escalate-below", 0.9999, *by_score, min(1.0, least + 0.01))
    assert "no larger model here is good enough" in r.notes and len(r.loads) == 1, r.notes
    print("  one point above the best score no second model is taken, and the answers stay uncertain")
PY
echo "PASS: nbs_decide_escalate_check"
