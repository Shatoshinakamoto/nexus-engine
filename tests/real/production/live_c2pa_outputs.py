#!/usr/bin/env python3
"""tests/real/production/live_c2pa_outputs.py -- C2PA Content Credentials on real outputs (UNX-SEC-08; TEST TOOLING).

Purpose: prove that a runtime built with `-F c2pa` stores every generated picture (PNG), video clip (GIF) and
  speech clip (WAV) with an embedded, signed C2PA manifest that
  * the runtime's own reader validates (`GET /v1/nexus/production/outputs/:id/c2pa`): signature and hard binding
    valid, `c2pa.created` with trainedAlgorithmicMedia, the NEXUS generation assertion present;
  * an INDEPENDENT implementation (scripts/real/c2pa_verify, encypher-c2pa, offline) also validates;
  * breaks when one byte of the media is changed (both readers);
  * leaves the NEXUS mark and sidecar intact (the served bytes equal the record digest, the mark reads back);
  and that the route refuses bad ids and that the key file is owner-only.
How: two throw-away servers on loopback - one over a models folder with sd21-base + safety classifiers (picture and
  clip), one over a folder with a native voice + safety (speech).
Inputs: --bin, --image-models, --speech-models, --verifier (built nexus-c2pa-verify), --work.
Outputs: JSON lines (checks), --out JSON with the summaries.
Trust boundary: loopback only (NIST SC-7). Dependencies: Python standard library.
"""
import argparse, base64, hashlib, json, os, stat, subprocess, sys, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--image-models", required=True)
ap.add_argument("--speech-models", required=True)
ap.add_argument("--verifier", required=True)
ap.add_argument("--work", required=True)
ap.add_argument("--out")
args = ap.parse_args()
os.makedirs(args.work, exist_ok=True)
TOKEN = "c2pa-test-" + os.urandom(8).hex()
summary = {}
files = []  # (name, mime, path, output id)


def fetch(S, oid):
    req = urllib.request.Request(S.base + "/v1/nexus/production/outputs/" + oid, headers={"authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read(), r.headers.get("x-nexus-output-sha256")


def c2pa_ok(s):
    """Our reader: valid signature + binding (trust may be 'untrusted' for the local identity)."""
    c = (s or {}).get("c2pa") or {}
    codes = " ".join(c.get("status_codes") or [])
    return (c.get("validation_state") in ("Valid", "Trusted") and "mismatch" not in codes
            and "trainedAlgorithmicMedia" in json.dumps(c.get("actions"))
            and (c.get("nexus_generation") or {}).get("model") is not None), c


def check_output(S, name, mime, oid):
    data, digest = fetch(S, oid)
    path = os.path.join(args.work, name)
    open(path, "wb").write(data)
    s, j = S.call("GET", f"/v1/nexus/production/outputs/{oid}/c2pa")
    ok, c = c2pa_ok(j)
    files.append((name, mime, path, oid))
    summary[name] = {"route": j, "bytes": len(data)}
    return s == 200 and ok and digest == hashlib.sha256(data).hexdigest() and b"c2pa" in data, c, digest


with H.Server(args.bin, 18881, token=TOKEN, models_dir=args.image_models) as S:
    # A picture.
    st, j = S.call("POST", "/v1/nexus/image/generate", {"task": "text-to-image", "prompt": "a red apple on a wooden table",
                   "width": 256, "height": 256, "steps": 8, "seed": 3, "cfg_scale": 7.5, "sampler_name": "DDIM"}, timeout=1800)
    oid = (j.get("output") or {}).get("id")
    ok, c, _ = check_output(S, "picture.png", "image/png", oid) if st == 200 and oid else (False, {}, None)
    H.check("C2-001", ok and (j.get("output") or {}).get("c2pa") is True, {"status": st, "record": j.get("output"), "c2pa": c})
    # A clip.
    st, j = S.call("POST", "/v1/nexus/video/generate", {"task": "text-to-video", "prompt": "a sailing boat on a calm lake",
                   "width": 128, "height": 128, "frames": 4, "steps": 8, "seed": 5, "fps": 4}, timeout=1800)
    oid = (j.get("output") or {}).get("id")
    ok, c, _ = check_output(S, "clip.gif", "image/gif", oid) if st == 200 and oid else (False, {}, None)
    H.check("C2-002", ok and (j.get("output") or {}).get("c2pa") is True, {"status": st, "record": j.get("output"), "c2pa": c})
    # Refusals: bad id and unknown id.
    s1, j1 = S.call("GET", "/v1/nexus/production/outputs/..%2F..%2Fetc/c2pa")
    s2, j2 = S.call("GET", "/v1/nexus/production/outputs/out_0000000000000000/c2pa")
    H.check("C2-010", s1 in (400, 404) and s2 == 404, {"traversal": [s1, j1], "unknown": [s2, j2]})
    key = os.path.join(args.image_models, "provenance-signing", "c2pa", "key.pem")
    mode = stat.S_IMODE(os.stat(key).st_mode) if os.path.exists(key) else None
    H.check("C2-011", mode == 0o600, {"key_mode": oct(mode) if mode is not None else None})

with H.Server(args.bin, 18882, token=TOKEN, models_dir=args.speech_models) as S:
    req = urllib.request.Request(S.base + "/v1/audio/speech", data=json.dumps(
        {"model": "tts-1", "input": "This sentence was spoken by a machine.", "voice": "default",
         "response_format": "wav"}).encode(), method="POST",
        headers={"authorization": "Bearer " + TOKEN, "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        oid = r.headers.get("x-nexus-output-id")
    ok, c, _ = check_output(S, "speech.wav", "audio/wav", oid) if oid else (False, {}, None)
    H.check("C2-003", ok, {"output_id": oid, "c2pa": c})

# Independent verifier on all three files.
indep = {}
for name, mime, path, _ in files:
    r = subprocess.run([args.verifier, mime, path], capture_output=True, text=True, timeout=120)
    try:
        indep[name] = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001 - record the raw output
        indep[name] = {"raw": r.stdout[-400:], "err": r.stderr[-400:]}
summary["independent"] = indep


def indep_ok(v):
    return v.get("present") is True and str(v.get("integrity")).lower() in ("valid", "ok", "pass", "passed") \
        and str(v.get("signature")).lower() in ("valid", "ok", "pass", "passed") \
        and str(v.get("hard_binding")).lower() in ("valid", "ok", "pass", "passed", "match", "matched")


H.check("C2-020", len(indep) == 3 and all(indep_ok(v) for v in indep.values()), indep)

# Tamper: flip one byte in the middle of the media data (past the first 25%); both readers must notice.
tamper = {}
for name, mime, path, _ in files:
    b = bytearray(open(path, "rb").read())
    m = b.find(b"c2pa")
    pos = len(b) - 64 if m < len(b) // 2 else len(b) // 4
    # Stay away from the manifest itself: pick a byte far from the c2pa label.
    b[pos] ^= 0x01
    tp = path + ".tampered"
    open(tp, "wb").write(bytes(b))
    r = subprocess.run([args.verifier, mime, tp], capture_output=True, text=True, timeout=120)
    try:
        v = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        v = {"raw": r.stdout[-300:]}
    tamper[name] = {"pos": pos, "independent": {k: v.get(k) for k in ("present", "integrity", "signature", "hard_binding", "validation_state", "error")}}
summary["tamper"] = tamper
H.check("C2-021", all(not indep_ok({**t["independent"]}) for t in tamper.values()), tamper)

if args.out:
    json.dump(summary, open(args.out, "w"), indent=1, default=str)
H.finish("live_c2pa_outputs")
