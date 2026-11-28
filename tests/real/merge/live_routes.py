#!/usr/bin/env python3 -I
"""tests/real/merge/live_routes.py -- REAL-RUN live-server checks for workstream W3 (TEST TOOLING, not shipped).

Purpose: start the release `nexus-runtime serve` binary on a loopback port and drive the merge / quantize / training
production routes and the consent gate over HTTP, exactly as the desktop apps do.
Inputs: path to the nexus-runtime binary (argv[1]). Output: one JSON line per check ("RR-W3-xxx") and exit code 0 only
when every check passes. Trust boundary: loopback only, private temp models dir, no network, no secrets.
Security: server bound to 127.0.0.1 (NIST SC-7); temp dir removed afterwards; urllib only (no shell, CWE-78).
Dependencies: Python standard library.
"""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request, urllib.error

BIN = sys.argv[1]
PORT = 18736
BASE = f"http://127.0.0.1:{PORT}"
results = []

def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:200].decode("utf-8", "replace")}

def check(tid, ok, detail):
    results.append(ok)
    print(json.dumps({"id": tid, "pass": bool(ok), "detail": detail}))

H = "a" * 64
def wait_job(jid, secs=15):
    end = time.time() + secs
    while time.time() < end:
        s, j = call("GET", f"/v1/nexus/jobs/{jid}")
        rec = j.get("job", j)
        if rec.get("state") in ("failed", "completed", "cancelled", "succeeded"):
            return rec
        time.sleep(0.2)
    return rec

tmp = tempfile.mkdtemp(prefix="rr_w3_live_")
proc = subprocess.Popen([BIN, "serve", "--models-dir", tmp, "--port", str(PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            urllib.request.urlopen(BASE + "/health", timeout=1); break
        except Exception:
            time.sleep(0.1)
    # RR-W3-050: merge without confirmation is refused (SR-24 gate).
    body = dict(backend="mergekit", method="slerp", recipe_blob_sha256=H, input_digests=[H, "b" * 64],
                local_model_paths=["/models/a", "/models/b"], output_name="m", device="cpu", confirmed=False)
    s, j = call("POST", "/v1/nexus/jobs/merge", body)
    check("RR-W3-050", s == 422, {"status": s, "body": j})
    # RR-W3-051: confirmed merge is accepted but must end honestly (no fabricated output).
    body["confirmed"] = True
    s, j = call("POST", "/v1/nexus/jobs/merge", body)
    jid = (j.get("job") or {}).get("id")
    rec = wait_job(jid) if jid else {}
    outs = [p for p in os.listdir(tmp)] if os.path.isdir(tmp) else []
    check("RR-W3-051", s == 202 and rec.get("state") == "failed" and "no reviewed production backend" in json.dumps(rec),
          {"status": s, "state": rec.get("state"), "error": rec.get("error"), "files_in_models_dir": outs})
    # RR-W3-052: a merge with one input is refused.
    b2 = dict(body); b2["input_digests"] = [H]; b2["local_model_paths"] = ["/models/a"]
    s, j = call("POST", "/v1/nexus/jobs/merge", b2)
    check("RR-W3-052", s == 422, {"status": s, "body": j})
    # RR-W3-053: a relative / traversal local path is refused.
    b3 = dict(body); b3["local_model_paths"] = ["../../etc/passwd", "/models/b"]
    s, j = call("POST", "/v1/nexus/jobs/merge", b3)
    check("RR-W3-053", s == 422, {"status": s, "body": j})
    # RR-W3-060: consent gate follows the D10 switch (training on a voice dataset).
    req = {"request": {"dataset_kind": "voice"}}
    s, j = call("POST", "/v1/nexus/production/consent-check", req)
    check("RR-W3-060", j.get("ok") is False and "consent" in str(j.get("refused")), {"switch": "on", "answer": j})
    s, t = call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": False})
    check("RR-W3-061", t.get("ok") is True and t.get("warning"), {"toggle_off": t})
    s, j = call("POST", "/v1/nexus/production/consent-check", req)
    check("RR-W3-062", j.get("ok") is True, {"switch": "off", "answer": j, "expected": "ok:true with the switch off (UNX-D10)"})
    # Face dataset follows its own switch, not the voice one.
    s, j = call("POST", "/v1/nexus/production/consent-check", {"request": {"dataset_kind": "face"}})
    check("RR-W3-063", j.get("ok") is False, {"face_with_voice_switch_off": j})
    call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-face-identity-consent", "enabled": False})
    s, j = call("POST", "/v1/nexus/production/consent-check", {"request": {"dataset_kind": "face"}})
    check("RR-W3-064", j.get("ok") is True, {"face_switch_off": j})
    # Switching back on re-arms the gate.
    call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": True})
    s, j = call("POST", "/v1/nexus/production/consent-check", req)
    check("RR-W3-065", j.get("ok") is False, {"switch_back_on": j})
    # The locked child-safety rule cannot be switched off.
    s, g = call("GET", "/v1/nexus/media/safeguards")
    locked = g.get("locked_core", {}).get("ids", [])
    for rid in locked:
        s, t = call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": rid, "enabled": False})
        check(f"RR-W3-066:{rid}", t.get("ok") is False, t)
finally:
    proc.terminate()
    try: proc.wait(5)
    except Exception: proc.kill()
    shutil.rmtree(tmp, ignore_errors=True)
sys.exit(0 if results and all(results) else 1)
