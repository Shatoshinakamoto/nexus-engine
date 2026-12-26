#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/lts_handover_real.sh
# Purpose: gate for LTS-2 with the real program and a real training file: a requester signs a LoRA job, seals its
#          data for one named provider, the provider opens it and wipes its copy after the job. Then the package is
#          attacked: changed, cut, lengthened, offered to another machine, and sealed without the person's yes.
# Security: checks CWE-311 (no plain row in the package), CWE-345 / CWE-353 (every change refused, nothing left
#          behind), CWE-862 (only the named provider opens it; private data never leaves), CWE-732 (owner-only key and
#          plain file). Keys are throwaway and stay in a mktemp folder that is removed at the end. No network, no GPU.
# Inputs: LTS_DATA (required): a training file, for example the rows written by scripts/real/dst_rows_gsm8k.py.
#         Optional: LTS_BIG_MB (0): also time a file of that many MiB of random bytes; NEXUS_DISTIL_BIN.
# Output: one line per check and PASS; anything else is a failure. The data itself is never printed.
# Dependencies: bash, python3 (standard library, run with -I), built nexus-distil.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
D="$(realpath "${NEXUS_DISTIL_BIN:-target/release/nexus-distil}")"
W="$(mktemp -d)"
# SECURITY: the work folder holds throwaway keys and a plain copy of the data; it never outlives the run.
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$D" "$W" <<'PY'
import hashlib, json, os, stat, subprocess, sys, time
d, w = sys.argv[1:3]
data = os.path.realpath(os.environ["LTS_DATA"])
big_mb = int(os.environ.get("LTS_BIG_MB", "0"))

def run(*args, ok=(0,)):
    p = subprocess.run((d,) + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode in ok, (args[:2], p.returncode, p.stderr[-400:])
    return json.loads(p.stdout) if p.stdout.strip() else p.stderr.strip()

def refused(code, *args):
    got = run(*args, ok=(1,))
    assert got == f"error: {code}", (args[:2], got)

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def rows_of(path):
    with open(path, "rb") as f:
        return max(1, sum(block.count(b"\n") for block in iter(lambda: f.read(1 << 20), b"")))

req, prov, other, ledger = (f"{w}/{n}" for n in ("requester", "provider", "other", "ledger"))
key = run("data-key", "--key-dir", prov)
stranger = run("data-key", "--key-dir", other)
assert key["created"] and key["valid_now"] and key["data_key"] != stranger["data_key"]
mode = stat.S_IMODE(os.stat(f"{prov}/distil-data-key.bin").st_mode)
assert mode & 0o077 == 0, oct(mode)
print(f"provider data key made, private file mode {oct(mode)}, statement valid until {key['expires_at']}")

def job(path, providers, cls, placement, name):
    spec = {
        # A well-formed content id that stands for the base model; the hand-over never reads the base model.
        "base_cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        "data": {"sha256": sha(path), "bytes": os.path.getsize(path), "rows": rows_of(path), "class": cls},
        "placement": placement, "providers": providers,
        "settings": {"steps": 100, "batch": 4, "rank": 8, "alpha_milli": 16000, "lr_nano": 100000, "max_seq": 512,
                     "seed": 1, "top_k": 0},
        "needs": {"ram_mb": 8192, "vram_mb": 0, "disk_mb": 4096, "max_hours": 2},
        "price_cap": 0, "expires_at": "2099-01-01T00:00:00Z",
    }
    json.dump(spec, open(f"{w}/{name}.json", "w"))
    cid = run("job", f"{w}/{name}.json", "--ledger", ledger, "--key-dir", req)["job_cid"]
    return f"{ledger}/{cid}.json"

def seal(job_file, path, to, out, *more):
    return ("data-seal", job_file, "--data", path, "--to", to, "--out", out, "--key-dir", req) + more

def hand_over(path, label):
    size = os.path.getsize(path)
    j = job(path, [key["signer"]], "trusted", "trusted", label)
    pkg, plain = f"{w}/{label}.nxl", f"{w}/{label}.plain"
    t = time.monotonic()
    s = run(*seal(j, path, key["statement"], pkg, "--release-yes"))
    t_seal = time.monotonic() - t
    t = time.monotonic()
    o = run("data-open", j, "--package", pkg, "--out", plain, "--key-dir", prov, "--max-mb", "65536")
    t_open = time.monotonic() - t
    assert s["sha256"] == o["sha256"] == sha(plain) == sha(path) and o["bytes"] == size
    assert stat.S_IMODE(os.stat(plain).st_mode) & 0o077 == 0
    over = os.path.getsize(pkg) - size
    print(f"{label}: {size} bytes sealed in {t_seal:.2f} s and opened in {t_open:.2f} s, "
          f"package {over} bytes larger, plain file owner-only, SHA-256 equal")
    return j, pkg, plain

j, pkg, plain = hand_over(data, "real")

# The package holds no row of the data: every 32-byte piece at the start of a row is searched for.
blob = open(pkg, "rb").read()
with open(data, "rb") as f:
    probes = [line[:32] for line in f.read(1 << 20).split(b"\n") if len(line) >= 32][:200]
assert probes and not any(p in blob for p in probes)
print(f"no plain row in the package ({len(probes)} row starts searched)")

# Attacks on the package. Each must be refused and leave neither a plain file nor a part file.
header_len = int.from_bytes(blob[12:16], "big")
body = 16 + header_len
def attacked(name, changed, code="bad_package"):
    p, out = f"{w}/attack.nxl", f"{w}/attack.plain"
    open(p, "wb").write(changed)
    got = run("data-open", j, "--package", p, "--out", out, "--key-dir", prov, ok=(1,))
    assert got in (f"error: {code}", "error: bad_signature", "error: bad_json", "error: not_canonical"), (name, got)
    assert not os.path.exists(out) and not os.path.exists(out + ".part"), name
    return got
flip = lambda at: blob[:at] + bytes([blob[at] ^ 1]) + blob[at + 1:]
results = {
    "one bit in the first chunk": attacked("chunk", flip(body + 7)),
    "one bit in the last tag": attacked("tag", flip(len(blob) - 1)),
    "one bit in the signed header": attacked("header", flip(16 + header_len // 2)),
    "cut by one byte": attacked("cut", blob[:-1]),
    "one byte added": attacked("longer", blob + b"\0"),
    "header length set to 4 GiB": attacked("length", blob[:12] + b"\xff\xff\xff\xff" + blob[16:]),
}
for name, got in results.items():
    print(f"refused: {name} ({got[7:]})")

# Wrong machine, no data key, no yes, a provider that is not named, private data, a too small cap.
refused("not_for_this_key", "data-open", j, "--package", pkg, "--out", f"{w}/x", "--key-dir", other)
refused("no_data_key", "data-open", j, "--package", pkg, "--out", f"{w}/x", "--key-dir", req)
refused("release_needs_yes", *seal(j, data, key["statement"], f"{w}/x.nxl"))
refused("not_named", *seal(j, data, stranger["statement"], f"{w}/x.nxl", "--release-yes"))
private = job(data, [], "private", "local", "private")
refused("data_may_not_leave", *seal(private, data, key["statement"], f"{w}/x.nxl", "--release-yes"))
if os.path.getsize(data) > 1 << 20:
    refused("data_too_big", "data-open", j, "--package", pkg, "--out", f"{w}/x", "--key-dir", prov, "--max-mb", "1")
assert not os.path.exists(f"{w}/x") and not os.path.exists(f"{w}/x.nxl")
print("refused: another machine, a machine without a data key, no yes, a provider the job does not name, private data")

# After the provider replaced its key, the old package cannot be opened by anyone.
renewed = run("data-key", "--key-dir", prov, "--new")
assert renewed["created"] and renewed["data_key"] != key["data_key"]
refused("not_for_this_key", "data-open", j, "--package", pkg, "--out", f"{w}/x", "--key-dir", prov)
print("refused: the old package after the provider replaced its data key")

# Wipe: only this job's data, and then it is gone.
open(f"{w}/keep.txt", "w").write("not the data")
refused("not_this_jobs_data", "data-wipe", j, "--file", f"{w}/keep.txt")
assert run("data-wipe", j, "--file", plain)["removed_bytes"] == os.path.getsize(data)
assert not os.path.exists(plain) and os.path.exists(f"{w}/keep.txt") and os.path.exists(data)
print("wiped: the provider's plain copy; another file was left alone; the requester's own file is untouched")

if big_mb:
    key = renewed
    big = f"{w}/big.bin"
    with open(big, "wb") as f:
        for _ in range(big_mb):
            f.write(os.urandom(1 << 20))
    hand_over(big, f"random {big_mb} MiB")
print("PASS")
PY
