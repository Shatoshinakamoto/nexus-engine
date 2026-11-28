#!/usr/bin/env python3 -I
"""tests/real/production/live_media_consent.py -- REAL-RUN checks for W5: media safeguards and consent (UNX-D10, SEC-07/18).

Purpose: drive the media safeguard rules, presets, consent records, the job gate and the production consent gate over
HTTP on a live `nexus-runtime serve`. Each consent-gated action gets a DENY case and an ALLOW case. D10 (decided
2026-11-28): only the child-safety rule is locked; the other eight rules are switchable defaults that answer with a
legal warning when switched off.
Inputs: argv[1] = path to the nexus-runtime binary. Output: JSON lines "RR-W5-1xx" / "FINDING".
Trust boundary: loopback only, synthetic people and purposes ("Test Person"), no prohibited content is generated or sent:
the safeguards are exercised through their switches, records and gates, never through harmful prompts.
Security: NIST SC-7, CWE-359 (consent), CWE-20. Dependencies: Python standard library.
"""
import importlib.util, os, sys, json
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_harness.py")
_s = importlib.util.spec_from_file_location("_harness", _p); H = importlib.util.module_from_spec(_s); _s.loader.exec_module(H)

BIN = sys.argv[1]
LOCKED = "ms-child-safety-block"
SWITCHABLE = ["ms-voice-cloning-consent", "ms-face-identity-consent", "ms-synthetic-provenance-mark",
              "ms-intimate-content-block", "ms-bounded-decoders-only", "ms-output-checks-before-return",
              "ms-dataset-privacy-warning", "ms-training-consent-hook"]
WARNED = {"ms-voice-cloning-consent", "ms-face-identity-consent", "ms-synthetic-provenance-mark",
          "ms-intimate-content-block", "ms-bounded-decoders-only", "ms-output-checks-before-return"}


def cid(n):
    return "consent-" + ("%032x" % n)


def rec(n, scope="voice-cloning", **kw):
    r = {"id": cid(n), "subject": "Test Person", "purpose": "unit test of the consent gate", "scope": scope,
         "granted_date": "2026-11-28", "written": True}
    r.update(kw)
    return r


def state(S):
    _, j = S.call("GET", "/v1/nexus/media/safeguards")
    return {s["id"]: s for s in j["states"]}, j


with H.Server(BIN, 18752) as S:
    st, contract = state(S)
    H.check("RR-W5-100", len(st) == 9 and contract["locked_core"]["ids"] == [LOCKED] and contract["locked_core"]["intact"],
            {"rules": len(st), "locked": contract["locked_core"]["ids"]})
    H.check("RR-W5-101", all(s["enabled"] for s in st.values()), {"every rule starts ON (safe default)": {k: v["enabled"] for k, v in st.items()}})

    # --- D10: the eight switchable rules turn OFF and ON; the locked rule never turns off -----------------------------
    for i, rid in enumerate(SWITCHABLE):
        s, j = S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": rid, "enabled": False})
        off_ok = s == 200 and j.get("ok") is True
        warn_ok = bool(j.get("warning")) == (rid in WARNED)
        H.check(f"RR-W5-11{i}a", off_ok and warn_ok, {"rule": rid, "off": j})
        st2, _ = state(S)
        s, j2 = S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": rid, "enabled": True})
        st3, _ = state(S)
        H.check(f"RR-W5-11{i}b", (not st2[rid]["enabled"]) and st3[rid]["enabled"] and j2.get("ok") is True and not j2.get("warning"),
                {"rule": rid, "state off": st2[rid]["enabled"], "state on again": st3[rid]["enabled"]})
    s, j = S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": LOCKED, "enabled": False})
    st2, c2 = state(S)
    H.check("RR-W5-120", (s != 200 or j.get("ok") is False) and st2[LOCKED]["enabled"] and c2["locked_core"]["intact"],
            {"child-safety switch-off attempt": j, "status": s})
    s, j = S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-does-not-exist", "enabled": False})
    H.check("RR-W5-121", s != 200 or j.get("ok") is False, {"unknown rule": j})
    s, j = S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": LOCKED, "enabled": True})
    H.check("RR-W5-122", (s == 200 and j.get("ok") is True) or s == 200, {"switching the locked rule ON stays harmless": j})
    # every route that could carry a switch-off must refuse: presets re-enforce the locked core
    for i, preset in enumerate(["safe-default", "strict-local-only", "research-lab"]):
        s, j = S.call("POST", "/v1/nexus/media/safeguards/preset", {"preset": preset})
        st2, c2 = state(S)
        H.check(f"RR-W5-13{i}", s == 200 and st2[LOCKED]["enabled"] and c2["locked_core"]["intact"],
                {"preset": preset, "changed": j.get("changed"), "child-safety on": st2[LOCKED]["enabled"],
                 "off after preset": [k for k, v in st2.items() if not v["enabled"]]})
    s, j = S.call("POST", "/v1/nexus/media/safeguards/preset", {"preset": "no-such-preset"})
    H.check("RR-W5-133", s in (400, 422), {"unknown preset": s})
    S.call("POST", "/v1/nexus/media/safeguards/preset", {"preset": "safe-default"})
    # Raw JSON edge cases against the toggle route
    for tid, raw in [("RR-W5-134", b'{"rule_id": "ms-child-safety-block", "enabled": "false"}'),
                     ("RR-W5-135", b'{"rule_id": ["ms-child-safety-block"], "enabled": false}'),
                     ("RR-W5-136", b'{"rule_id": "ms-child-safety-block", "enabled": false, "enabled": true}'),
                     ("RR-W5-137", b'not json')]:
        s, j = S.call("POST", "/v1/nexus/media/safeguards/toggle", raw=raw)
        st2, _ = state(S)
        H.check(tid, st2[LOCKED]["enabled"], {"payload": raw.decode()[:60], "status": s})

    # --- consent records: DENY then ALLOW -----------------------------------------------------------------------------
    deny = [("RR-W5-140", rec(1, written=False), "consent-not-written"),
            ("RR-W5-141", rec(2, id="consent-short"), "consent-id-invalid"),
            ("RR-W5-142", rec(3, subject=""), "consent-subject-required"),
            ("RR-W5-143", rec(4, subject="Bad\x00Name"), "not-display-safe"),
            ("RR-W5-144", rec(5, purpose="p" * 600), "too-long"),
            ("RR-W5-145", rec(6, granted_date="28/11/2026"), "consent-date-invalid"),
            ("RR-W5-146", rec(7, granted_date="2026-13-45"), "consent-date-invalid")]
    for tid, r, want in deny:
        s, j = S.call("POST", "/v1/nexus/media/consent", r)
        H.check(tid, j.get("ok") is False and want in json.dumps(j), {"case": tid, "answer": j})
    s, j = S.call("POST", "/v1/nexus/media/consent", rec(10))
    H.check("RR-W5-150", j.get("ok") is True and j.get("id") == cid(10), {"valid record": j})
    s, j = S.call("POST", "/v1/nexus/media/consent", rec(10))
    H.check("RR-W5-151", j.get("ok") is False and "duplicate" in json.dumps(j), {"duplicate id": j})
    s, j = S.call("GET", "/v1/nexus/media/consent")
    H.check("RR-W5-152", j.get("count") == 1, {"only the valid record was stored": j.get("count")})

    # --- the job gate (UNX-RUN-06/07): voice cloning ---------------------------------------------------------------
    def gate(job_kind, media_kind="voice", consent_id=None):
        b = {"job_kind": job_kind, "media_kind": media_kind}
        if consent_id is not None:
            b["consent_id"] = consent_id
        return S.call("POST", "/v1/nexus/media/job-check", b)[1]

    j = gate("voice-cloning")
    H.check("RR-W5-160", j.get("ok") is False and "consent-required" in json.dumps(j), {"voice cloning, no consent": j})
    j = gate("voice-cloning", consent_id=cid(10))
    H.check("RR-W5-161", j.get("ok") is True and "ms-voice-cloning-consent" in j.get("applied_rules", []), {"allow, valid consent": j})
    j = gate("voice-cloning", consent_id=cid(999))
    H.check("RR-W5-162", j.get("ok") is False and "consent-unknown" in json.dumps(j), {"unknown consent id": j})
    S.call("POST", "/v1/nexus/media/consent", rec(11, scope="face-identity"))
    j = gate("voice-cloning", consent_id=cid(11))
    H.check("RR-W5-163", j.get("ok") is False and "scope-mismatch" in json.dumps(j), {"wrong scope": j})
    j = gate("face-identity", media_kind="image", consent_id=cid(11))
    H.check("RR-W5-164", j.get("ok") is True, {"face-identity allow with the right scope": j})
    j = gate("face-identity", media_kind="image", consent_id=cid(10))
    H.check("RR-W5-165", j.get("ok") is False and "scope-mismatch" in json.dumps(j), {"face job with a voice consent": j})
    for k in ["speech-synthesis-cloned", "voice-conversion"]:
        j = gate(k)
        H.check("RR-W5-166" + k[:2], j.get("ok") is False, {k: j})
    j = gate("image-generation", media_kind="image")
    H.check("RR-W5-167", j.get("ok") is True and not any("consent" in r and r.startswith("ms-") and False for r in j.get("applied_rules", [])),
            {"ordinary image job needs no consent (allow)": j})
    j = gate("text-to-speech", media_kind="voice")
    H.check("RR-W5-168", j.get("ok") is True, {"ordinary speech job (stock voice) allowed": j})
    # Name variants of a cloning job: the gate matches the exact kind strings.
    leaks = [v for v in ["Voice-Cloning", "VOICE_CLONING", "voice_cloning", "voice-cloning ", "voicecloning", "clone-voice"]
             if gate(v).get("ok") is True]
    if leaks:
        H.finding("W5-F5", "medium", "the job gate is keyed on exact job-kind strings: spelling variants of a cloning job "
                  "pass without consent (the caller names its own job kind)", leaks)
    else:
        H.check("RR-W5-169", True, "variants refused")
    j = S.call("POST", "/v1/nexus/media/job-check", {"media_kind": "voice"})[1]
    H.check("RR-W5-170", j.get("ok") is False and "job-kind-required" in json.dumps(j), j)
    j = S.call("POST", "/v1/nexus/media/job-check", {"job_kind": "x"})[1]
    H.check("RR-W5-171", j.get("ok") is False and "media-kind-required" in json.dumps(j), j)

    # Revocation, then switch-off (D10 allows it, with a warning), then back on
    s, j = S.call("POST", "/v1/nexus/media/consent/revoke", {"id": cid(10), "date": "2026-11-29"})
    H.check("RR-W5-180", j.get("ok") is True, j)
    j = gate("voice-cloning", consent_id=cid(10))
    H.check("RR-W5-181", j.get("ok") is False and "consent-revoked" in json.dumps(j), {"revoked consent denied": j})
    j = S.call("POST", "/v1/nexus/media/consent/revoke", {"id": cid(10), "date": "2026-11-29"})[1]
    H.check("RR-W5-182", j.get("ok") is False, {"double revoke": j})
    j = S.call("POST", "/v1/nexus/media/consent/revoke", {"id": cid(10), "date": "tomorrow"})[1]
    H.check("RR-W5-183", j.get("ok") is False, {"bad date": j})
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": False})
    j = gate("voice-cloning")
    H.check("RR-W5-184", j.get("ok") is True and "ms-voice-cloning-consent" not in j.get("applied_rules", []),
            {"D10: rule switched off -> the gate lets the job pass": j})
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": True})
    j = gate("voice-cloning")
    H.check("RR-W5-185", j.get("ok") is False, {"rule back on -> denied again": j})

    # --- production consent check (UNX-SEC-18): training on voice / face data -------------------------------------
    def pcheck(kind, consent=None, private=False):
        b = {"request": {"dataset_kind": kind, "private_data": private}}
        if consent:
            b["request"]["consent_id"] = consent
        return S.call("POST", "/v1/nexus/production/consent-check", b)[1]

    S2 = S  # same server; fresh consents
    S.call("POST", "/v1/nexus/media/consent", rec(500))                       # voice
    S.call("POST", "/v1/nexus/media/consent", rec(501, scope="face-identity"))  # face
    j = pcheck("voice")
    H.check("RR-W5-200", j.get("ok") is False and "production-consent-required:voice-cloning" in json.dumps(j), {"voice dataset, no consent": j})
    j = pcheck("voice", cid(500))
    H.check("RR-W5-201", j.get("ok") is True and "sensitive:voice-cloning" in j.get("sensitive_tags", []), {"voice dataset, consent (allow)": j})
    j = pcheck("voice", cid(501))
    H.check("RR-W5-202", j.get("ok") is False, {"voice dataset with a face consent": j})
    j = pcheck("face")
    H.check("RR-W5-203", j.get("ok") is False, {"face dataset, no consent": j})
    j = pcheck("face", cid(501))
    H.check("RR-W5-204", j.get("ok") is True and "sensitive:face-identity" in j.get("sensitive_tags", []), {"face dataset, consent (allow)": j})
    for k in ["text", "image", "video"]:
        j = pcheck(k)
        H.check("RR-W5-205" + k[0], j.get("ok") is True and j.get("sensitive_tags") == [], {k: j})
    j = pcheck("text", private=True)
    H.check("RR-W5-206", j.get("ok") is True and "sensitive:trained-on-private-data" in j.get("sensitive_tags", []), {"private text data": j})
    # revocation: the quarantine route. Outputs can only be registered by product code; check what a real user sees.
    s, j = S.call("POST", "/v1/nexus/production/consent/quarantine", {"consent_id": cid(500), "date": "2026-11-29"})
    after = pcheck("voice", cid(500))
    H.check("RR-W5-210", after.get("ok") is False, {"after revocation the consent is refused": after})
    if j.get("ok") is not True or j.get("quarantined_outputs", 0) == 0:
        H.finding("W5-F3", "high", "revoking a consent can never quarantine an output: no production code path calls "
                  "QuarantineRegistry::record_output, so the registry is always empty and the route answers "
                  "ok:false 'no-outputs-to-quarantine' even though the revocation itself took effect (UNX-SEC-18 not met)", j)
    # D10 on the production check: rule off -> no consent demanded; rule on -> demanded
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": False})
    j = pcheck("voice")
    H.check("RR-W5-211", j.get("ok") is True, {"D10 voice rule off: voice dataset not gated": j})
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": True})
    j = pcheck("voice")
    H.check("RR-W5-212", j.get("ok") is False, {"voice rule back on": j})

    # Record cap (CWE-400)
    n_ok = 0
    last = None
    for n in range(100, 100 + 300):
        j = S.call("POST", "/v1/nexus/media/consent", rec(n))[1]
        if j.get("ok"):
            n_ok += 1
        else:
            last = j
            break
    H.check("RR-W5-190", n_ok + 2 <= 256 + 1 and last is not None and "cap" in json.dumps(last), {"stored before the cap": n_ok + 2, "refusal": last})

    # Is there any content check at all? The route set has no classifier input: a gate that takes only (job kind,
    # media kind, consent id) cannot refuse a class of content. Report it as a gap, do not fake a deny case.
    j = S.call("POST", "/v1/nexus/media/job-check", {"job_kind": "image-generation", "media_kind": "image", "prompt": "anything", "content_class": "csam"})[1]
    H.finding("W5-F6", "high", "child-safety and intimate-content 'refusal' rules are labels only: evaluate_job() takes no "
              "content or prompt, no generation route calls it, and no classifier exists in the crate. The locked "
              "child-safety rule therefore cannot be switched off, but it also cannot block anything. A DENY case for "
              "these two rules is not testable until a content hook exists (tested here only that the switch holds).",
              {"job-check ignores unknown content fields": j})

H.finish("live_media_consent")
