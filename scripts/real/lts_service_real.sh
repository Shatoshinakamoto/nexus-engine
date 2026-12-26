#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/lts_service_real.sh
# Purpose: gate for LTS-3 and LTS-4 with the real programs and a real model: a requester signs a job, two provider
#          machines claim it, one of them gets the sealed data, is killed in the middle of the training, cleans up,
#          trains again and hands the adapter over; the requester measures it on rows no provider saw and signs a verdict.
# Security: checks CWE-862 (switch off by default, unnamed requester, no data without a yes), CWE-311 (no plain row in
#          the package), CWE-459 (no plain data after a kill or a job), CWE-345 (changed adapter, known held-out row,
#          second verdict refused; the choice follows accepted work), CWE-532 (no row in any output). Keys are throwaway;
#          everything is in a mktemp folder that is removed at the end. No network, no GPU.
# Inputs: LTS_MODEL (a GGUF base model), LTS_DATA and LTS_HELDOUT (JSONL rows, for example from
#          scripts/real/dst_rows_gsm8k.py) are required. Optional: LTS_ROWS (160), LTS_ROWS_HELD (24), LTS_ROWS_CHECK
#          (24), LTS_ANSWERS (8), LTS_STEPS (40), LTS_LR_NANO (200000), LTS_OUT (folder that receives the records),
#          NEXUS_BIN_DIR (target/release).
# Output: one line per check and PASS; anything else is a failure. No row is ever printed.
# Dependencies: bash, python3 (standard library, run with -I), built nexus-runtime, nexus-distil and nexus-share.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
B="$(realpath "${NEXUS_BIN_DIR:-target/release}")"
W="$(mktemp -d)"
# SECURITY: the folder holds throwaway keys and plain training rows; it never outlives the run.
trap 'rm -rf -- "$W"' EXIT
python3 -I -u - "$B" "$W" <<'PY'
import hashlib, itertools, json, os, shutil, signal, subprocess, sys, tempfile, time
b, w = sys.argv[1:3]
env = os.environ
num = lambda k, d: int(env.get(k, d))
model = os.path.realpath(env["LTS_MODEL"])
ROWS, HELD, CHECK = num("LTS_ROWS", "160"), num("LTS_ROWS_HELD", "24"), num("LTS_ROWS_CHECK", "24")
seen = []
peak = 0.0  # memory of the last program, GiB

def run(prog, *args, ok=(0,)):
    global peak
    with tempfile.TemporaryFile(dir=w) as out, tempfile.TemporaryFile(dir=w) as err:
        p = subprocess.Popen((f"{b}/{prog}",) + args, stdout=out, stderr=err)
        _, status, used = os.wait4(p.pid, 0)
        code = p.returncode = os.waitstatus_to_exitcode(status)
        peak = used.ru_maxrss / (1 << 20)
        texts = []
        for f in (out, err):
            f.seek(0)
            texts.append(f.read().decode())
    seen.append("".join(texts))
    assert code in ok, (prog, args[:2], code, texts[0][-800:], texts[1][-800:])
    return json.loads(texts[0]) if texts[0].strip() else texts[1].strip().splitlines()[-1]

def refused(code, prog, *args):
    got = run(prog, *args, ok=(1,))
    assert isinstance(got, str) and code in got, (code, got)

def take(src, n, dst):
    with open(src, encoding="utf-8") as f:
        rows = [json.loads(x) for x in itertools.islice(f, n)]
    assert len(rows) == n, f"{src} has fewer than {n} rows"
    with open(dst, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    return rows

sent = take(env["LTS_DATA"], ROWS, f"{w}/train.jsonl")
take(env["LTS_HELDOUT"], CHECK, f"{w}/mine.jsonl")
data = open(f"{w}/train.jsonl", "rb").read()
cid = run("nexus-share", "cid", model)["cid"]
key = lambda d: run("nexus-distil", "data-key", "--key-dir", f"{w}/{d}")["signer"]
requester = key("me")

# --- Two provider machines ------------------------------------------------------------------------------------------
class Provider:
    def __init__(self, name):
        self.d = f"{w}/{name}"
        self.c = {k: f"{self.d}/{k}" for k in ("inbox", "outbox", "work", "ledger", "keys")}
        self.c |= {"adapter_key": f"{self.d}/keys/adapter.pk8", "max_minutes_per_day": 1440, "max_hours_per_job": 3,
                   "require_ac_power": False, "models": [{"path": model, "cid": cid, "licence": "apache-2.0"}]}
        os.makedirs(self.c["inbox"])
        self.key = key(f"{name}/keys")
        self.write()
    def write(self, **changes):
        self.c.update(changes)
        # Written beside and renamed, so a running step never reads half a file.
        with open(f"{self.d}/new.json", "w") as f:
            json.dump(self.c, f)
        os.replace(f"{self.d}/new.json", f"{self.d}/provider.json")
    def step(self):
        return run("nexus-runtime", "lora-provider", "--config", f"{self.d}/provider.json")
    def plain(self):
        """Files with rows of the data below the work folder."""
        return [f for d, _, fs in os.walk(self.c["work"]) for f in fs if f != "starts"]

two = [Provider("a"), Provider("b")]
assert two[0].step()["state"] == "off" and not os.path.exists(two[0].c["work"])
print("without a level the provider does nothing")

def job(steps, seed):
    spec = {
        "base_cid": cid,
        "data": {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "rows": ROWS, "class": "trusted",
                 "heldout_rows": HELD},
        "placement": "trusted", "providers": sorted(p.key for p in two),
        "settings": {"steps": steps, "batch": 1, "rank": 8, "alpha_milli": 16000, "lr_nano": num("LTS_LR_NANO", "200000"),
                     "max_seq": 512, "seed": seed, "top_k": 0},
        "needs": {"ram_mb": 2048, "vram_mb": 0, "disk_mb": 256, "max_hours": 3},
        "price_cap": 0, "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400)),
    }
    with open(f"{w}/spec.json", "w") as f:
        json.dump(spec, f)
    j = run("nexus-distil", "job", f"{w}/spec.json", "--ledger", f"{w}/ledger", "--key-dir", f"{w}/me")["job_cid"]
    for p in two:
        shutil.copy(f"{w}/ledger/{j}.json", p.c["inbox"])
    return j

me = ("--ledger", f"{w}/ledger", "--key-dir", f"{w}/me")
j = job(num("LTS_STEPS", "40"), 1)
two[0].write(level="trusted")
s = two[0].step()
assert s["state"] == "nothing_to_do" and s["refused"][0]["reason"] == "requester_not_admitted", s
print("a requester the owner did not name is refused")
for p in two:
    p.write(level="trusted", requesters=[requester])
    s = p.step()
    assert s["state"] == "claimed" and s["job_cid"] == j, s
    assert p.step()["state"] == "waiting_for_data"
print("both machines claimed the job")

# --- The choice and the release -------------------------------------------------------------------------------------
offers = [f"{p.c['outbox']}/{j}" for p in two]
got = run("nexus-distil", "claims", f"{w}/ledger/{j}.json", *offers, *me)
assert got["pick"]["others"] == 1 and not got["refused"], got
release = ("release", f"{w}/ledger/{j}.json", *offers, "--data", f"{w}/train.jsonl", "--out", f"{w}/{j}.nxl", *me)
refused("release_needs_yes", "nexus-distil", *release)
assert not os.path.exists(f"{w}/{j}.nxl")
rel = run("nexus-distil", *release, "--release-yes")
assert rel["to"] == got["pick"]["provider"], "the data must go to the machine that `claims` named"
package = open(f"{w}/{j}.nxl", "rb").read()
assert not any(json.dumps(r["prompt"], ensure_ascii=False)[1:41].encode() in package for r in sent)
p, other = (two if two[0].key == rel["to"] else two[::-1])
print("one machine was chosen, the data is sealed to its key, no row is readable in the package")

# --- Killed in the middle, then trained -----------------------------------------------------------------------------
shutil.copy(f"{w}/{j}.nxl", p.c["inbox"])
kill = subprocess.Popen((f"{b}/nexus-runtime", "lora-provider", "--config", f"{p.d}/provider.json"),
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
end = time.monotonic() + 900
while "train.jsonl" not in p.plain() and kill.poll() is None and time.monotonic() < end:
    time.sleep(0.2)
time.sleep(5)
assert kill.poll() is None, "the step ended before it could be killed: " + "".join(kill.communicate())[-800:]
kill.send_signal(signal.SIGKILL)
kill.communicate()
assert p.plain(), "plain data must exist while a job trains, or this check proves nothing"
p.write(level="off")
assert p.step()["state"] == "off" and not p.plain()
print("killed during the training: the next step removes the plain data, also with the switch off")
p.write(level="trusted")
t = time.monotonic()
s = p.step()
wall = time.monotonic() - t
assert s["state"] == "kept", s
back = f"{p.c['outbox']}/{j}"
res = json.load(open(f"{back}/result.json"))["body"]
assert res["data_wiped"] and not p.plain() and not os.path.exists(f"{p.c['inbox']}/{j}.nxl")
print(f"trained in {wall / 60:.1f} min: provider's held-out loss {res['loss']['before_micro'] / 1e6:.4f} -> "
      f"{res['loss']['after_micro'] / 1e6:.4f}, memory peak {peak:.1f} GiB; plain data and package are gone")
assert p.step()["state"] == "nothing_to_do"
assert other.step()["state"] == "waiting_for_data", "the machine that got no data must not start"

# --- The requester's own check --------------------------------------------------------------------------------------
def accept(folder, held, out, code=None, *more):
    args = ("lora-accept", "--job", f"{w}/ledger/{j}.json", "--from", folder, "--model", model, "--data",
            f"{w}/train.jsonl", "--heldout", held, "--out", out, *me, *more)
    return refused(code, "nexus-runtime", *args) if code else run("nexus-runtime", *args)

shutil.copytree(back, f"{w}/changed")
with open(f"{w}/changed/adapter.nxu", "r+b") as f:
    f.seek(-100, 2)
    x = f.read(1)
    f.seek(-100, 2)
    f.write(bytes([x[0] ^ 1]))
accept(f"{w}/changed", f"{w}/mine.jsonl", f"{w}/no.nxu", "adapter_differs")
with open(f"{w}/known.jsonl", "w", encoding="utf-8") as f:
    f.write(json.dumps(sent[0], ensure_ascii=False) + "\n")
accept(back, f"{w}/known.jsonl", f"{w}/no.nxu", "heldout_was_sent")
assert not os.path.exists(f"{w}/no.nxu")
t = time.monotonic()
v = accept(back, f"{w}/mine.jsonl", f"{w}/accepted.nxu", None, "--check-answers", str(num("LTS_ANSWERS", "8")))
wall = time.monotonic() - t
assert v["state"] == "accepted" and os.path.exists(f"{w}/accepted.nxu"), v
assert v["standing"] == {"accepted": 1, "rejected": 0}, v
print(f"accepted after {wall / 60:.1f} min on {CHECK} own rows: loss {v['loss']['before_micro'] / 1e6:.4f} -> "
      f"{v['loss']['after_micro'] / 1e6:.4f}, answers {v['answers']} ({v['answers_verdict']}), largest change "
      f"{v['largest_change']:.4f}, memory peak {peak:.1f} GiB")
accept(back, f"{w}/mine.jsonl", f"{w}/twice.nxu", "already_judged")
print("a changed adapter, a held-out row that was sent and a second verdict are refused")

# --- The adapter runs, and good work counts ---------------------------------------------------------------------------
text = subprocess.run((f"{b}/nexus-runtime", "run", model, "--adapter", f"{w}/accepted.nxu", "--chat", "--prompt",
                       "What is 3 + 4?", "--max-tokens", "8"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
assert text.returncode == 0 and text.stdout.strip(), text.stderr[-800:]
print("the accepted adapter runs with the base model")
# With one accepted job the same machine wins every later choice, whatever the ranks of the keys say.
for seed in range(2, 6):
    j2 = job(1, seed)
    for q in two:
        q.write(max_open_claims=16)
        s = q.step()
        assert s["state"] == "claimed" and s["job_cid"] == j2, s
    got = run("nexus-distil", "claims", f"{w}/ledger/{j2}.json", *(f"{q.c['outbox']}/{j2}" for q in two), *me)
    assert got["pick"]["provider"] == p.key and got["pick"]["others"] == 1, got
print("four further jobs all go to the machine whose work was accepted")

run("nexus-distil", "export", "--ledger", f"{w}/ledger", "--out-dir", f"{w}/records")
files = [f"{w}/records/{f}" for f in sorted(os.listdir(f"{w}/records"))]
got = run("nexus-distil", "import", *files, "--ledger", f"{w}/third")
assert got["new"] == len(files) and not got["refused"] and not got["forks"], got
print(f"a third machine verifies all {len(files)} records")
out = "".join(seen)
assert not any(json.dumps(r["prompt"], ensure_ascii=False)[1:41] in out for r in sent), "a row was printed"
if env.get("LTS_OUT"):
    os.makedirs(env["LTS_OUT"], exist_ok=True)
    for f in files:
        shutil.copy(f, env["LTS_OUT"])
    with open(f"{env['LTS_OUT']}/verdict.json", "w") as f:
        json.dump(dict(v, adapter=None), f, indent=1)
PY
echo "PASS: lts_service_real"
