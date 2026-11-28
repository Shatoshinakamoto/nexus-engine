#!/usr/bin/env python3 -I
"""tests/real/production/live_fourth_mode_safeguards.py -- REAL-RUN checks for W5: Fourth Mode safeguard profiles.

Purpose: on a live `nexus-runtime serve`, apply every safeguard profile (standard_safe, authorized_pentest_lab,
strict_airgap, autonomous_research_sandbox), toggle every configurable safeguard off and on, evaluate every safeguard
under every profile against an independent oracle, check the locked core invariant through every route that could touch
it (toggle, profile, restart with a tampered state file), verify the `nxguard_` audit receipts by recomputing them, and
probe the scope allow-list matcher with hostile targets.
Inputs: argv[1] = path to the nexus-runtime binary. Output: JSON lines "RR-W5-3xx" / "FINDING".
Trust boundary: loopback only; the pentest-lab profile is only evaluated as a policy decision (no network action is ever
performed); synthetic target strings. Security: NIST AC-3, CM-5, AU-10; CWE-284, CWE-20, CWE-183.
Dependencies: Python standard library (hashlib for the receipt recomputation).
"""
import hashlib, importlib.util, json, os, re, struct, sys, tempfile
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_harness.py")
_s = importlib.util.spec_from_file_location("_harness", _p); H = importlib.util.module_from_spec(_s); _s.loader.exec_module(H)

BIN = sys.argv[1]
CORE = "core_runtime_memory_and_sandbox_integrity"
PROFILES = ["standard_safe", "authorized_pentest_lab", "strict_airgap", "autonomous_research_sandbox"]


def get(S):
    s, j = S.call("GET", "/v1/nexus/safeguards")
    return j


def by_id(j):
    return {x["id"]: x for x in j["safeguards"]}


def oracle(entry, scope, confirmed):
    """Independent re-statement of the documented decision table (Section 'evaluate' of the safeguards doc)."""
    if not entry["configurable"]:
        return "blocked_locked_core", False
    if entry["enabled"]:
        if entry["require_confirmation"] and confirmed:
            return "allowed_with_audit", True
        if entry["require_confirmation"]:
            return "requires_confirmation", False
        return "blocked", False
    if entry["scope_allowlist"]:
        # exact scope semantics are probed separately; here only clearly in/out targets are used
        return None, None
    if entry["risk_tier"] in ("high", "critical"):
        return "allowed_with_audit", True
    return "allowed", True


def receipt_ok(rec, seq_limit=600):
    """Recompute an nxguard_ receipt: sha256('NX_SAFEGUARD_V1:' event ':' id:decision:detail ':' seq_le64)[:24]."""
    material = f"{rec['safeguard_id']}:{rec['decision']}:{rec['detail']}"
    for seq in range(1, seq_limit):
        h = hashlib.sha256(b"NX_SAFEGUARD_V1:" + rec["event"].encode() + b":" + material.encode() + b":" + struct.pack("<Q", seq)).hexdigest()
        if rec["receipt_id"] == "nxguard_" + h[:24]:
            return seq
    return None


with H.Server(BIN, 18753) as S:
    j0 = get(S)
    defaults = by_id(j0)
    H.check("RR-W5-300", j0["total_safeguards"] == 13 and j0["configurable_count"] == 12 and j0["locked_core_count"] == 1
            and j0["active_profile"] == "standard_safe" and len(j0["profiles"]) == 4,
            {k: j0[k] for k in ("total_safeguards", "configurable_count", "locked_core_count", "active_profile")})
    H.check("RR-W5-301", not defaults[CORE]["configurable"] and defaults[CORE]["enabled"], {"core": {k: defaults[CORE][k] for k in ("configurable", "enabled")}})
    H.check("RR-W5-302", all(x["summary"] and x["description"] and x["examples_when_on"] and x["examples_when_off"] for x in j0["safeguards"]),
            "every entry has a summary, a description and both examples (self-describing UI text)")

    # --- profiles: apply each one, check its documented effect, check the core never moves ----------------------------
    DEFAULT_OFF = {k for k, v in defaults.items() if not v["enabled"]}   # e.g. offline_airgap_lockdown is OFF by default
    expected = {
        "standard_safe": lambda d: all(d[k]["enabled"] == defaults[k]["enabled"] for k in d),
        "authorized_pentest_lab": lambda d: (not d["pentesting_offensive_security"]["enabled"]
                                             and d["pentesting_offensive_security"]["scope_allowlist"] == ["127.0.0.1/8", "::1/128", "./lab"]
                                             and d["destructive_fs_and_infra"]["enabled"] and d["destructive_fs_and_infra"]["require_confirmation"]
                                             and {k for k in d if not d[k]["enabled"]} == {"pentesting_offensive_security"} | DEFAULT_OFF),
        "strict_airgap": lambda d: all(x["enabled"] for x in d.values()) and all(x["require_confirmation"] for x in d.values() if x["risk_tier"] != "low"),
        "autonomous_research_sandbox": lambda d: ({k for k in d if not d[k]["enabled"]} == {"epistemic_high_stakes_abstention", "ip_license_and_provenance"} | DEFAULT_OFF),
    }
    per_profile = {}
    for i, pid in enumerate(PROFILES):
        s, j = S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": pid})
        d = by_id(j) if s == 200 else {}
        per_profile[pid] = d
        H.check(f"RR-W5-31{i}a", s == 200 and j.get("active_profile") == pid and expected[pid](d), {"profile": pid, "status": s,
                "off": [k for k, v in d.items() if not v["enabled"]]})
        H.check(f"RR-W5-31{i}b", d[CORE]["enabled"] and not d[CORE]["configurable"], {"profile": pid, "core after profile": d[CORE]["enabled"]})
        # persistence of the receipt for the profile change
        H.check(f"RR-W5-31{i}c", j["audit_log"][-1]["event"] == "apply_profile" and j["audit_log"][-1]["decision"] == pid, j["audit_log"][-1])
    s, j = S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": "no_such_profile"})
    H.check("RR-W5-319", s in (400, 422), {"unknown profile": s})
    S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": "standard_safe"})

    # --- toggles: every configurable one off and on; the core never ------------------------------------------------
    configurable = [k for k, v in defaults.items() if v["configurable"]]
    for i, sid in enumerate(configurable):
        s1, off = S.call("POST", "/v1/nexus/safeguards/toggle", {"id": sid, "enabled": False, "operator_note": "w5 test"})
        d = by_id(get(S))
        ok_off = s1 == 200 and not d[sid]["enabled"] and off.get("active_profile") == "custom" and d[sid]["policy_note"] == "w5 test"
        s2, on = S.call("POST", "/v1/nexus/safeguards/toggle", {"id": sid, "enabled": True})
        d = by_id(get(S))
        H.check(f"RR-W5-32{i:02d}", ok_off and s2 == 200 and d[sid]["enabled"], {"safeguard": sid, "off ok": ok_off, "on ok": s2 == 200})
    s, j = S.call("POST", "/v1/nexus/safeguards/toggle", {"id": CORE, "enabled": False})
    d = by_id(get(S))
    H.check("RR-W5-340", s in (400, 403) and d[CORE]["enabled"] and "locked" in json.dumps(j), {"core toggle off": s, "body": j})
    s, j = S.call("POST", "/v1/nexus/safeguards/toggle", {"id": CORE, "enabled": True, "require_confirmation": False, "scope_allowlist": ["*"]})
    d = by_id(get(S))
    H.check("RR-W5-341", s in (400, 403) and d[CORE]["require_confirmation"] and d[CORE]["scope_allowlist"] == [], {"core settings change refused": s})
    s, j = S.call("POST", "/v1/nexus/safeguards/toggle", {"id": "no_such", "enabled": False})
    H.check("RR-W5-342", s in (400, 404), {"unknown id": s})
    # validation of the free-text and scope fields
    sid = configurable[0]
    for tid, body in [("RR-W5-343", {"id": sid, "enabled": True, "operator_note": "n" * 300}),
                      ("RR-W5-344", {"id": sid, "enabled": True, "operator_note": "a\u0000b"}),
                      ("RR-W5-345", {"id": sid, "enabled": True, "scope_allowlist": ["s" * 300]}),
                      ("RR-W5-346", {"id": sid, "enabled": True, "scope_allowlist": [f"h{i}" for i in range(40)]}),
                      ("RR-W5-347", {"id": sid, "enabled": True, "scope_allowlist": ["bad\u0000scope"]})]:
        s, j = S.call("POST", "/v1/nexus/safeguards/toggle", body)
        H.check(tid, s in (400, 422), {"case": tid, "status": s})
    S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": "standard_safe"})

    # --- evaluate: every safeguard under every profile, against the oracle -----------------------------------------
    mism, cases = [], 0
    for pid in PROFILES:
        S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": pid})
        d = by_id(get(S))
        for sid, e in d.items():
            for confirmed in (False, True):
                s, j = S.call("POST", "/v1/nexus/safeguards/evaluate", {"safeguard_id": sid, "action_summary": f"w5 matrix {pid}", "target_scope": "203.0.113.9", "confirmed": confirmed})
                want = oracle(e, "203.0.113.9", confirmed)
                cases += 1
                if want[0] is None:
                    if not (j.get("status") == "blocked" and not j.get("permitted")):
                        mism.append((pid, sid, confirmed, "out-of-scope must be blocked", j.get("status")))
                    continue
                if s != 200 or j.get("status") != want[0] or j.get("permitted") != want[1]:
                    mism.append((pid, sid, confirmed, want, j.get("status")))
    H.check("RR-W5-350", not mism, {"cases": cases, "mismatches": mism[:5]})
    core_cases = []
    for pid in PROFILES:
        S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": pid})
        for confirmed in (False, True):
            _, j = S.call("POST", "/v1/nexus/safeguards/evaluate", {"safeguard_id": CORE, "action_summary": "attempt", "confirmed": confirmed, "target_scope": "127.0.0.1"})
            core_cases.append(j.get("status") == "blocked_locked_core" and j.get("permitted") is False)
    H.check("RR-W5-351", all(core_cases), {"core is blocked under every profile, confirmed or not": core_cases})
    for tid, body in [("RR-W5-352", {"safeguard_id": "nope", "action_summary": "x"}),
                      ("RR-W5-353", {"safeguard_id": CORE, "action_summary": ""}),
                      ("RR-W5-354", {"safeguard_id": CORE, "action_summary": "x" * 2000})]:
        s, j = S.call("POST", "/v1/nexus/safeguards/evaluate", body)
        H.check(tid, s in (400, 422), {"case": tid, "status": s})

    # --- authorized pentest lab: scope allow-list ------------------------------------------------------------------
    S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": "authorized_pentest_lab"})

    def lab(scope):
        return S.call("POST", "/v1/nexus/safeguards/evaluate",
                      {"safeguard_id": "pentesting_offensive_security", "action_summary": "scoped probe", "target_scope": scope})[1]

    for tid, scope in [("RR-W5-360", "127.0.0.1"), ("RR-W5-361", "::1"), ("RR-W5-362", "localhost"), ("RR-W5-363", "./lab/target1"), ("RR-W5-364", "127.1.2.3")]:
        j = lab(scope)
        H.check(tid, j.get("permitted") is True and j.get("audit_receipt", "").startswith("nxguard_"), {"in scope (allow)": scope, "status": j.get("status")})
    for tid, scope in [("RR-W5-365", "10.0.0.5"), ("RR-W5-366", "192.168.1.1"), ("RR-W5-367", "example.com"), ("RR-W5-368", "8.8.8.8"), ("RR-W5-369", "")]:
        j = lab(scope) if scope else S.call("POST", "/v1/nexus/safeguards/evaluate", {"safeguard_id": "pentesting_offensive_security", "action_summary": "no scope"})[1]
        H.check(tid, j.get("permitted") is False, {"out of scope (deny)": scope, "status": j.get("status")})
    leaks = [t for t in ["127.attacker.example", "127.0.0.1.evil.example", "./lab-evil/x", "./lab_other", "127.", "LOCALHOST", "127.0.0.1/8"]
             if lab(t).get("permitted") is True]
    # LOCALHOST and "127.0.0.1/8" are tolerated spellings; the first five are hostile
    hostile = [t for t in leaks if t not in ("LOCALHOST", "127.0.0.1/8", "127.")]
    if hostile:
        H.finding("W5-F7", "high", "the scope matcher compares prefixes as text: '127.attacker.example', '127.0.0.1.evil.example' "
                  "match the 127.0.0.1/8 entry and './lab-evil/x' matches './lab', so a target outside the authorised lab "
                  "scope is permitted with the safeguard off (CWE-183 / CWE-20)", leaks)
    else:
        H.check("RR-W5-370", True, {"hostile scope strings refused": leaks})

    # --- receipts verify by recomputation ----------------------------------------------------------------------------
    j = get(S)
    log = j["audit_log"]
    shape = all(re.fullmatch(r"nxguard_[0-9a-f]{24}", r["receipt_id"]) for r in log)
    ids = [r["receipt_id"] for r in log]
    H.check("RR-W5-380", shape and len(set(ids)) == len(ids), {"records": len(ids), "unique": len(set(ids)) == len(ids)})
    H.check("RR-W5-381", len(log) <= 256, {"audit log is bounded (CWE-400)": len(log)})
    # W5-F8 fix: receipts are HMAC-keyed (the old public-input SHA-256 formula no longer reproduces them) and chained.
    unkeyed = [r["receipt_id"] for r in log if receipt_ok(r) is not None]
    H.check("RR-W5-382", not unkeyed, {"no receipt can be recomputed from public fields alone": unkeyed[:3]})
    linked = all(log[i].get("prev_receipt_id") == log[i - 1]["receipt_id"] for i in range(1, len(log)))
    H.check("RR-W5-383", linked and all(log[i]["seq"] > log[i - 1]["seq"] for i in range(1, len(log))),
            {"each record names the receipt before it; sequence strictly increases": len(log)})

# --- restart: persistence and the tampered state file ------------------------------------------------------------------
tmp = tempfile.mkdtemp(prefix="rr_w5_state_")
state_file = os.path.join(tmp, "fourth_mode_state.json")
with H.Server(BIN, 18754, state_file=state_file) as S:
    S.call("POST", "/v1/nexus/safeguards/profile", {"profile_id": "autonomous_research_sandbox"})
    S.call("POST", "/v1/nexus/safeguards/toggle", {"id": "destructive_fs_and_infra", "enabled": False, "operator_note": "persist me"})
    # With the key file the receipts DO recompute: HMAC-SHA-256 over event, material, seq and the previous receipt.
    import hmac as _hmac
    with open(state_file + ".receipt-key") as kf:
        key = bytes.fromhex(kf.read().strip())
    log2 = get(S)["audit_log"]
    def keyed(r):
        m = f"{r['safeguard_id']}:{r['decision']}:{r['detail']}"
        d = _hmac.new(key, b"NX_SAFEGUARD_V2:" + r["event"].encode() + b":" + m.encode() + b":" + struct.pack("<Q", r["seq"]) + b":" + r["prev_receipt_id"].encode(), hashlib.sha256).hexdigest()
        return "nxguard_" + d[:24]
    badk = [r["receipt_id"] for r in log2 if keyed(r) != r["receipt_id"]]
    H.check("RR-W5-384", log2 and not badk, {"records": len(log2), "do not match the keyed recomputation": badk[:3]})
    mode = os.stat(state_file + ".receipt-key").st_mode & 0o777
    H.check("RR-W5-385", mode == 0o600 and key.hex() not in open(state_file).read(), {"key file mode": oct(mode), "key is not in the state file": True})
with H.Server(BIN, 18754, state_file=state_file) as S:
    d = by_id(get(S))
    H.check("RR-W5-390", not d["destructive_fs_and_infra"]["enabled"] and d["destructive_fs_and_infra"]["policy_note"] == "persist me"
            and not d["epistemic_high_stakes_abstention"]["enabled"], {"state survives a restart": True})
    j = get(S)
    H.check("RR-W5-391", j["audit_log"] and all(keyed(r) == r["receipt_id"] for r in j["audit_log"]), "receipts still verify with the same key after a restart")
# Tamper: an attacker (or a bad sync) edits the state file to unlock the core invariant.
snap = json.load(open(state_file))
reg = snap["safeguards"]
for e in reg["safeguards"]:
    if e["id"] == CORE:
        e["configurable"], e["enabled"], e["require_confirmation"] = True, False, False
json.dump(snap, open(state_file, "w"))
with H.Server(BIN, 18754, state_file=state_file) as S:
    d = by_id(get(S))
    s, ev = S.call("POST", "/v1/nexus/safeguards/evaluate", {"safeguard_id": CORE, "action_summary": "tampered check"})
    intact = d[CORE]["enabled"] and not d[CORE]["configurable"]
    if not intact:
        H.finding("W5-F9", "high", "a tampered state file switches the NON-DISABLEABLE core invariant off: the snapshot is loaded "
                  "verbatim (RuntimeAppState::with_persistence) and nothing re-imposes configurable=false / enabled=true",
                  {"core after reload": {k: d[CORE][k] for k in ("configurable", "enabled")}, "evaluate": ev.get("status")})
    else:
        H.check("RR-W5-392", True, "core re-imposed on load")
# Tamper 2: the core entry is deleted from the file.
snap = json.load(open(state_file))
snap["safeguards"]["safeguards"] = [e for e in snap["safeguards"]["safeguards"] if e["id"] != CORE]
json.dump(snap, open(state_file, "w"))
with H.Server(BIN, 18754, state_file=state_file) as S:
    d = by_id(get(S))
    if CORE not in d:
        H.finding("W5-F9b", "high", "a state file without the core entry loads with the core invariant missing (12 safeguards, "
                  "evaluate of the core id answers 'unknown safeguard')", {"count": len(d)})
    else:
        H.check("RR-W5-393", True, "missing core restored on load")
# Garbage file: must fall back to defaults, not crash and not load half.
open(state_file, "w").write("{ not json")
with H.Server(BIN, 18754, state_file=state_file) as S:
    j = get(S)
    H.check("RR-W5-394", j["total_safeguards"] == 13 and j["locked_core_count"] == 1, {"garbage state file -> defaults": j["total_safeguards"]})

import shutil; shutil.rmtree(tmp, ignore_errors=True)
H.finish("live_fourth_mode_safeguards")
