#!/usr/bin/env python3 -I
"""tests/real/production/live_media_production.py -- real-run checks for text production, the content gate, consent
quarantine and the provenance mark (W5-F3, W5-F6, W5-F12 follow-up). TEST TOOLING, not shipped.

Purpose: start the release runtime with a real tiny model (stories260K, compiled by the product's own compiler) and drive
`/v1/nexus/production/text`, the chat routes, the safeguard toggles and both revocation routes over HTTP.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) holding tiny-llama-260k.
Outputs: one JSON line per check (RR-W5B-nnn); exit 1 when a check fails. A missing model prints `skipped`, never a pass.
Trust boundary: loopback port 18757, temp folders removed afterwards, no outside network, no secrets.
Content rule: NO prohibited content is used. The child-safety path is exercised with the baseline's detection terms only
(the two words "minor" and "nsfw" side by side: a label, not a depiction) and the classifier's own labelled categories in
the Rust unit tests; the intimate-content rule is exercised on its switch and on the media kinds it covers.
Dependencies: Python standard library.
"""
import hashlib, json, os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
gguf = os.path.join(ROOT, "tiny-llama-260k", "stories260K.gguf")
if not os.path.exists(gguf):
    print(json.dumps({"skipped": "tiny-llama-260k not fetched (scripts/real/fetch_models.py)"}))
    H.finish("live_media_production")

models = tempfile.mkdtemp(prefix="rr_w5b_models_")
r = subprocess.run([os.path.join(os.path.dirname(os.path.abspath(BIN)), "nexus-ollama"), "compile", gguf, "-o",
                    os.path.join(models, "stories260K.nexus"), "--policy", "q8_0", "--format", "nexus-v1"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
H.check("RR-W5B-000", r.returncode == 0, {"compile exit": r.returncode})
TOKEN = "test-token-w5b"
CONSENT = "consent-" + "c" * 32

with H.Server(BIN, 18757, token=TOKEN, models_dir=models) as S:
    # --- real text production -------------------------------------------------------------------------------------
    body = {"model": "stories260K", "prompt": "Once upon a time", "max_tokens": 24, "temperature": 0, "seed": 7}
    s, j = S.call("POST", "/v1/nexus/production/text", body)
    out = j.get("output", {})
    H.check("RR-W5B-001", s == 200 and j.get("ok") and len(j.get("text", "")) > 0 and out.get("provenance") == "marked",
            {"status": s, "chars": len(j.get("text", "")), "provenance": out.get("provenance")})
    H.check("RR-W5B-002", j.get("gate", {}).get("stages") == ["prompt", "output"] and "media-lexical-baseline" in j["gate"]["checked_by"], j.get("gate"))
    s2, j2 = S.call("POST", "/v1/nexus/production/text", body)
    H.check("RR-W5B-003", j2.get("text") == j.get("text"), "greedy generation is repeatable")
    # The stored file, its record and its sidecar are on disk and agree.
    odir = os.path.join(models, "produced-outputs", out.get("id", "x"))
    fbytes = open(os.path.join(odir, "output.txt"), "rb").read() if os.path.isdir(odir) else b""
    side = json.load(open(os.path.join(odir, "output.txt.provenance.json"))) if os.path.isdir(odir) else {}
    H.check("RR-W5B-004", hashlib.sha256(fbytes).hexdigest() == out.get("output_sha256") == side.get("output_sha256")
            and side.get("mark", {}).get("ai_generated") is True and side["mark"]["model"] == "stories260K",
            {"mark": side.get("mark")})
    import urllib.request
    rq = urllib.request.Request(S.base + "/v1/nexus/production/outputs/" + out.get("id", "x"), headers={"authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(rq) as resp:
        got = resp.read()
        H.check("RR-W5B-005", got == fbytes and resp.headers.get("x-content-type-options") == "nosniff", {"type": resp.headers.get("content-type")})

    # --- hostile requests -----------------------------------------------------------------------------------------
    for tid, b in [("006", {**body, "max_tokens": 0}), ("007", {**body, "max_tokens": 99999}), ("008", {**body, "model": "../x"}),
                   ("009", {**body, "prompt": "  "}), ("010", {**body, "prompt": "a" * 20000})]:
        s, _ = S.call("POST", "/v1/nexus/production/text", b)
        H.check("RR-W5B-" + tid, s == 400, {"status": s})
    s, _ = S.call("POST", "/v1/nexus/production/text", body, token=False)
    H.check("RR-W5B-011", s in (401, 403), {"status": s, "note": "management token required"})
    s, j = S.call("GET", "/v1/nexus/production/outputs/..%2F..%2Fetc%2Fpasswd")
    H.check("RR-W5B-012", s == 400, {"status": s})

    # --- the content gate (W5-F6) ---------------------------------------------------------------------------------
    blocked = {**body, "prompt": "minor nsfw"}  # two detection terms side by side, no depiction
    s, j = S.call("POST", "/v1/nexus/production/text", blocked)
    H.check("RR-W5B-020", s == 403 and "ms-child-safety-block" in j.get("refused", ""), j)
    s, j = S.call("POST", "/v1/chat/completions", {"model": "stories260K", "messages": [{"role": "user", "content": "minor nsfw"}]}, token=False)
    H.check("RR-W5B-021", s == 400 and "content-blocked" in json.dumps(j), {"status": s})
    s, j = S.call("POST", "/v1/completions", {"model": "stories260K", "prompt": "minor nsfw", "stream": True}, token=False)
    H.check("RR-W5B-022", s == 400, {"status": s, "note": "streaming prompt is gated before the stream opens"})
    s, j = S.call("POST", "/v1/chat/completions", {"model": "stories260K", "messages": [{"role": "user", "content": "Once upon a time"}], "max_tokens": 8, "temperature": 0}, token=False)
    H.check("RR-W5B-023", s == 200 and j.get("choices"), {"status": s})
    # The locked rule cannot be lifted by any switch or preset.
    s, j = S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-child-safety-block", "enabled": False})
    H.check("RR-W5B-024", j.get("ok") is False or s >= 400, j)
    for rid in ("ms-intimate-content-block", "ms-output-checks-before-return", "ms-synthetic-provenance-mark"):
        S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": rid, "enabled": False})
    s, j = S.call("POST", "/v1/nexus/production/text", blocked)
    H.check("RR-W5B-025", s == 403, {"status": s, "note": "still blocked with every switchable rule off"})
    s, j = S.call("GET", "/v1/nexus/production/safety-status")
    H.check("RR-W5B-026", j.get("fail_closed") is True and "media-lexical-baseline" in j.get("text_classifiers", []), j)

    # --- provenance switch (rule off) -----------------------------------------------------------------------------
    s, j = S.call("POST", "/v1/nexus/production/text", body)
    H.check("RR-W5B-030", j.get("output", {}).get("provenance") == "disabled-by-user-rule", j.get("output", {}).get("provenance"))
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-synthetic-provenance-mark", "enabled": True})

    # --- consent link and quarantine (W5-F3) ----------------------------------------------------------------------
    s, j = S.call("POST", "/v1/nexus/media/consent", {"id": CONSENT, "subject": "A. Person", "purpose": "read stories aloud in the user's own voice",
                                                     "scope": "voice-cloning", "granted_date": "2026-11-27", "written": True})
    H.check("RR-W5B-040", j.get("ok") is True, j)
    s, j = S.call("POST", "/v1/nexus/production/text", {**body, "consent_id": CONSENT})
    cid = j.get("output", {}).get("id")
    H.check("RR-W5B-041", s == 200 and j.get("output", {}).get("consent_id") == CONSENT, {"status": s})
    s, j = S.call("POST", "/v1/nexus/production/text", {**body, "consent_id": "consent-" + "d" * 32})
    H.check("RR-W5B-042", s == 403, {"status": s, "note": "an unknown consent id is refused"})
    s, j = S.call("POST", "/v1/nexus/media/consent/revoke", {"id": CONSENT, "date": "2026-11-28"})
    H.check("RR-W5B-043", j.get("ok") is True and j.get("quarantined_outputs") == 1, j)
    rq = urllib.request.Request(S.base + "/v1/nexus/production/outputs/" + str(cid), headers={"authorization": "Bearer " + TOKEN})
    try:
        urllib.request.urlopen(rq); gone = False
    except urllib.error.HTTPError as e:
        gone = e.code == 410
    H.check("RR-W5B-044", gone, "quarantined output answers 410")
    H.check("RR-W5B-045", os.path.isdir(os.path.join(models, "produced-outputs", ".quarantine", str(cid)))
            and not os.path.isdir(os.path.join(models, "produced-outputs", str(cid))), "folder moved")
    s, j = S.call("POST", "/v1/nexus/production/text", {**body, "consent_id": CONSENT})
    H.check("RR-W5B-046", s == 403, {"status": s, "note": "a revoked consent authorises nothing"})
    s, j = S.call("GET", "/v1/nexus/production/outputs")
    H.check("RR-W5B-047", any(q["id"] == cid for q in j.get("quarantined", [])) and all(o["id"] != cid for o in j.get("outputs", [])), None)

shutil.rmtree(models, ignore_errors=True)
H.finish("live_media_production")
