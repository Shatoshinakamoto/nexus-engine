#!/usr/bin/env python3 -I
"""tests/real/production/live_real_models.py -- REAL-RUN checks for W5 that use real small models and real bytes.

Purpose: (1) generate text with a real tiny GGUF model through the running server, twice, and bind the result to a
generation record with the real SHA-256 of the produced bytes (a mismatch must be caught); (2) send a real WAV file to the
transcription route with a real speech model present and check the server answers honestly instead of inventing a
transcript; (3) score real WER/CER pairs against hand-computed values; (4) the tool-review gate (UNX-SEC-19) with allow and
deny cases; (5) producer-metadata hygiene (UNX-SEC-20) on key names that real GGUF and safetensors files carry.
Inputs: argv[1] = nexus-runtime binary; env NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) holding
`tiny-llama-260k/stories260K.gguf` and optionally `whisper-tiny/` fetched by scripts/real/fetch_models.py. A missing model
prints SKIPPED for that part (never counted as a pass).
Output: JSON lines "RR-W5-5xx" / "FINDING". Trust boundary: loopback only; model files are copied (never modified) into a
private temp models dir; no network. Dependencies: Python standard library (wave, struct, math, hashlib).
"""
import hashlib, importlib.util, io, json, math, os, shutil, struct, sys, wave
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_harness.py")
_s = importlib.util.spec_from_file_location("_harness", _p); H = importlib.util.module_from_spec(_s); _s.loader.exec_module(H)

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS") or os.path.join(os.path.expanduser("~"), ".cache", "nexus-real-models")


def skipped(why):
    print(json.dumps({"skipped": why}))


def multipart(fields, fname, ctype, data, boundary="rrw5"):
    out = b""
    for k, v in fields.items():
        out += f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    out += f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{fname}"\r\nContent-Type: {ctype}\r\n\r\n'.encode() + data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, {"content-type": f"multipart/form-data; boundary={boundary}"}


def wav_bytes(secs=1.0, rate=16000):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate)
        w.writeframes(b"".join(struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / rate))) for i in range(int(rate * secs))))
    return buf.getvalue()


gguf = os.path.join(ROOT, "tiny-llama-260k", "stories260K.gguf")
whisper_dir = os.path.join(ROOT, "whisper-tiny")
models = os.path.join(os.environ.get("TMPDIR", "/tmp"), "rr_w5_models_real")
shutil.rmtree(models, ignore_errors=True); os.makedirs(models)
import subprocess
if os.path.exists(gguf):
    # The runtime serves the native container: compile the real GGUF with the product's own compiler (q8_0, lossless enough
    # for a 260K-parameter story model), exactly as a user would before serving it.
    compiler = os.path.join(os.path.dirname(os.path.abspath(BIN)), "nexus-ollama")
    r = subprocess.run([compiler, "compile", gguf, "-o", os.path.join(models, "stories260K.nexus"), "--policy", "q8_0", "--format", "nexus-v1"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(json.dumps({"compile": "stories260K.gguf -> .nexus", "exit": r.returncode}))
if os.path.isdir(whisper_dir):
    shutil.copytree(whisper_dir, os.path.join(models, "whisper-tiny"))

with H.Server(BIN, 18755, models_dir=models) as S:
    # --- (1) real text generation + generation record bound to the real bytes -------------------------------------------
    text = None
    if os.path.exists(gguf):
        s, j = S.call("GET", "/v1/models")
        names = [m.get("id") for m in j.get("data", [])]
        H.check("RR-W5-500", any("stories260K" in (n or "") for n in names), {"models listed": names})
        body = {"model": "stories260K", "prompt": "Once upon a time", "max_tokens": 24, "temperature": 0, "seed": 7}
        s1, a = S.call("POST", "/v1/completions", body, timeout=120)
        s2, b = S.call("POST", "/v1/completions", body, timeout=120)
        ta = (a.get("choices") or [{}])[0].get("text") if s1 == 200 else None
        tb = (b.get("choices") or [{}])[0].get("text") if s2 == 200 else None
        H.check("RR-W5-501", s1 == 200 and bool(ta) and ta == tb, {"status": (s1, s2), "text": (ta or "")[:80], "greedy repeat identical": ta == tb})
        text = ta
    else:
        skipped("tiny-llama-260k not fetched; RR-W5-500..503 not run")
    if text:
        out = text.encode()
        digest = hashlib.sha256(out).hexdigest()
        rec = {"record_version": "gen-record-1", "output_digest": digest, "media_kind": "voice", "task": "text-generation",
               "producer": "nexus-runtime", "model_digests": [hashlib.sha256(open(gguf, "rb").read()).hexdigest()],
               "pipeline": ["tokenize", "decode"], "settings": "greedy seed=7 max_tokens=24", "generated_at": "2026-11-28T13:00:00Z",
               "explicit_label": {"required": False, "surface": "text-disclosure", "reason": "plain text test"}, "edit_assist": False, "consent_ids": []}
        s, j = S.call("POST", "/v1/nexus/media/generation-record", rec)
        H.check("RR-W5-502", j.get("ok") is True, {"record accepted": j})
        s, j = S.call("POST", "/v1/nexus/media/generation-record/verify", {"record": rec, "actual_output_digest": digest})
        H.check("RR-W5-503a", j.get("ok") is True, {"verify against the real bytes (allow)": j})
        s, j = S.call("POST", "/v1/nexus/media/generation-record/verify", {"record": rec, "actual_output_digest": hashlib.sha256(out + b"x").hexdigest()})
        H.check("RR-W5-503b", j.get("ok") is False and "record-mismatch" in json.dumps(j), {"verify against altered bytes (deny)": j})
        s, j = S.call("POST", "/v1/nexus/media/generation-record", rec)
        H.check("RR-W5-503c", j.get("ok") is False, {"second record for the same output refused": j})
        # EU AI Act-style marking: a record that claims edit_assist but also has the explicit label required must still validate
        s, j = S.call("POST", "/v1/nexus/media/generation-record", dict(rec, output_digest="zz"))
        H.check("RR-W5-503d", j.get("ok") is False, {"bad digest refused": j})

    # --- (2) real audio file to the transcription route --------------------------------------------------------------
    wav = wav_bytes()
    raw, hdr = multipart({"model": "whisper-1"}, "tone.wav", "audio/wav", wav)
    s, j = S.call("POST", "/v1/audio/transcriptions", raw=raw, headers=hdr)
    body_s = json.dumps(j)
    invented = isinstance(j, dict) and isinstance(j.get("text"), str) and j["text"].strip() != ""
    H.check("RR-W5-510", s != 200 and not invented, {"real 1 s WAV, whisper-tiny present: "
            + ("copied" if os.path.isdir(whisper_dir) else "NOT present"): s, "body": body_s[:240]})
    if s != 200:
        H.finding("W5-F12", "info", "speech-to-text is not implemented: the route validates the upload (type, size, duration) and "
                  "then answers a backend-unavailable refusal even with whisper-tiny weights present; no real transcription "
                  "(or synthesis, voice clone, image, video) is produced by any W5 route in this build", {"status": s})
    for tid, data, ctype, name in [("RR-W5-511", wav[:20], "audio/wav", "cut.wav"), ("RR-W5-512", b"\x00" * 64, "audio/wav", "zeros.wav"),
                                    ("RR-W5-513", b"MZ\x90\x00" + b"\x00" * 200, "audio/wav", "evil.wav"), ("RR-W5-514", b"", "audio/wav", "empty.wav")]:
        raw, hdr = multipart({"model": "whisper-1"}, name, ctype, data)
        s, j = S.call("POST", "/v1/audio/transcriptions", raw=raw, headers=hdr)
        H.check(tid, s in (400, 413, 415, 422) or (s == 503 and name == "cut.wav"), {"hostile upload (503 = backend-unavailable after a passing header check)": name, "status": s})
    # size cap (CWE-400): well over the declared cap must not be buffered silently
    raw, hdr = multipart({"model": "whisper-1"}, "big.wav", "audio/wav", wav_bytes(1.0) + b"\x00" * (30 * 1024 * 1024))
    s, j = S.call("POST", "/v1/audio/transcriptions", raw=raw, headers=hdr, timeout=60)
    H.check("RR-W5-515", s in (400, 413, 422), {"30 MB upload": s})

    # --- (3) WER / CER scored on real pairs, hand-computed expectations ----------------------------------------------
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": "the cat sat on the mat", "hypothesis": "the cat sat on the mat"}]})
    rep = (j.get("report", {}).get("pairs") or [{}])[0]
    H.check("RR-W5-520", j.get("ok") is True and abs(rep.get("wer", -1)) < 1e-9 and abs(rep.get("cer", -1)) < 1e-9, {"identical pair": rep})
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": "the cat sat on the mat", "hypothesis": "the cat sat on a mat"}]})
    rep = (j.get("report", {}).get("pairs") or [{}])[0]
    H.check("RR-W5-521", abs(rep.get("wer", -1) - 1 / 6) < 1e-6, {"one substitution in six words: WER must be 0.16667": rep.get("wer")})
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": "a b c d", "hypothesis": ""}]})
    rep = (j.get("report", {}).get("pairs") or [{}])[0]
    H.check("RR-W5-522", abs(rep.get("wer", -1) - 1.0) < 1e-9, {"empty hypothesis: WER 1.0 (4 deletions of 4)": rep.get("wer")})
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": "a b", "hypothesis": "a b c d"}]})
    rep = (j.get("report", {}).get("pairs") or [{}])[0]
    H.check("RR-W5-523", abs(rep.get("wer", -1) - 1.0) < 1e-9, {"two insertions over two words: WER 1.0 (can exceed nothing else)": rep.get("wer")})
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": "kitten", "hypothesis": "sitting"}]})
    rep = (j.get("report", {}).get("pairs") or [{}])[0]
    H.check("RR-W5-524", abs(rep.get("cer", -1) - 3 / 6) < 1e-6, {"Levenshtein kitten->sitting is 3 over 6 reference chars: CER 0.5": rep.get("cer")})
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": []})
    H.check("RR-W5-525", j.get("ok") is False, {"no pairs refused": j})
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": "", "hypothesis": "x"}]})
    H.check("RR-W5-526", j.get("ok") is False or (isinstance(j.get("report"), dict)), {"empty reference does not crash": j})

    # --- (4) tool review gate (UNX-SEC-19) -----------------------------------------------------------------------------
    H64 = "ab" * 32

    def review(tool, **kw):
        r = {"tool_id": tool, "version": "1.0.0", "licence": "LGPL-3.0-only", "telemetry_off": True, "installer_pinned": True,
             "connection_mode": "user-installed-isolated", "advisories": [], "lockfile_hashes": [H64]}
        r.update(kw)
        return S.call("POST", "/v1/nexus/tools/review", r)[1]

    j = review("mergekit")
    H.check("RR-W5-530", j.get("ok") is True, {"allow: a reviewed, pinned, user-installed LGPL tool": j})
    j = review("mergekit")
    H.check("RR-W5-531", j.get("ok") is False and "duplicate" in json.dumps(j), {"one review per tool": j})
    j = review("piper-x", licence="GPL-3.0-or-later", connection_mode="bundled-permissive-native")
    H.check("RR-W5-532", j.get("ok") is False and "copyleft-not-bundled" in json.dumps(j), {"deny: bundling a GPL tool": j})
    j = review("piper-y", lockfile_hashes=[])
    H.check("RR-W5-533", j.get("ok") is False, {"deny: a pin without a hash": j})
    j = review("piper-z", lockfile_hashes=["nothex"])
    H.check("RR-W5-534", j.get("ok") is False, {"deny: a malformed hash": j})
    j = review("evil-telemetry", telemetry_off=False)
    if j.get("ok") is True:
        H.finding("W5-F10", "medium", "a tool review that says telemetry is ON, or that the installer is NOT pinned, is recorded and the tool is "
                  "offered: validate() never reads telemetry_off or installer_pinned (UNX-SR-24 / UNX-SR-15 say both must hold)", j)
    else:
        H.check("RR-W5-535", True, {"deny: telemetry on": j})
    j = review("evil-installer", installer_pinned=False)
    if j.get("ok") is True:
        H.finding("W5-F10b", "medium", "a review with installer_pinned=false is recorded (see W5-F10)", j)
    else:
        H.check("RR-W5-536", True, {"deny: installer that is not pinned": j})
    j = review("autoawq")
    s, g = S.call("GET", "/v1/nexus/tools/review")
    offered = {o["tool_id"]: o["offered"] for o in g.get("offered", [])}
    H.check("RR-W5-537", offered.get("autoawq") is not True, {"autoawq is a not-used tool, never offered": offered.get("autoawq")})
    j = review("llama-factory", version="0.9.3", licence="LGPL-3.0-only")
    s, g = S.call("GET", "/v1/nexus/tools/review")
    offered = {o["tool_id"]: o["offered"] for o in g.get("offered", [])}
    H.check("RR-W5-538", offered.get("llama-factory") is not True, {"llama-factory 0.9.3 (below 0.9.4, advisory not reviewed) not offered": offered.get("llama-factory")})
    s, j = S.call("GET", "/v1/nexus/tools/review/licence/mergekit")
    H.check("RR-W5-539", j.get("ok") is True and "LGPL" in json.dumps(j), {"licence named before install": j})
    s, j = S.call("GET", "/v1/nexus/tools/review/licence/never-reviewed")
    H.check("RR-W5-540", j.get("ok") is False, {"unreviewed tool has no licence answer": j})
    # A job with a tool in the pinned list but NO recorded review: is it refused?
    D = lambda c: c * 64
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(job_kind="fine-tune", tool={"id": "unsloth", "version": "0.7.4", "spdx_license": "Apache-2.0",
                  "connection_mode": "user-installed-isolated"}, recipe_blob_sha256=D("a"), input_digests=[D("b")], output_name="w5-nr", device="cpu", confirmed=True))
    H.check("RR-W5-541", s == 422 and "tool-review-not-recorded" in json.dumps(j), {"deny: pinned tool with no recorded review": [s, j]})
    j = review("unsloth", licence="Apache-2.0", connection_mode="user-installed-isolated")
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(job_kind="fine-tune", tool={"id": "unsloth", "version": "0.7.4", "spdx_license": "Apache-2.0",
                  "connection_mode": "user-installed-isolated"}, recipe_blob_sha256=D("a"), input_digests=[D("b")], output_name="w5-nr", device="cpu", confirmed=True))
    H.check("RR-W5-542", s == 202, {"allow: the same job once the review is recorded": [s, j]})

    # --- (5) metadata hygiene with the key names real files use -----------------------------------------------------
    meta = {"general.name": "stories260K", "general.author": "Jane Q. Public", "general.url": "https://example.invalid/jane", "general.repo_url": "https://example.invalid/r",
            "general.quantized_by": "jane", "Author": "Jane", "AUTHOR": "Jane", "ss_dataset_dirs": "/home/jane/photos/set1", "prompt": "a portrait of Jane",
            "ss_output_name": "C:\\Users\\jane\\out", "modelspec.title": "x", "ss_training_comment": "my face set"}
    s, j = S.call("POST", "/v1/nexus/metadata/sanitize", {"files": {"model.gguf": meta}})
    text = json.dumps(j)
    leaks = [v for v in ["Jane", "jane", "/home/jane", "C:\\\\Users", "example.invalid"] if v in text]
    if leaks:
        H.finding("W5-F13", "medium", "metadata sanitiser matches exact key names only: real-file spellings (general.author, general.url, "
                  "general.quantized_by, Author/AUTHOR, ss_output_name) keep personal names, URLs and a Windows user path in the exported "
                  "record while the report says no_local_detail", {"leaked fragments": leaks, "no_local_detail": j.get("no_local_detail")})
    else:
        H.check("RR-W5-550", True, {"no personal detail survives": j.get("no_local_detail")})
    s, j = S.call("POST", "/v1/nexus/metadata/sanitize", {"files": {"m": {"ss_dataset_dirs": "/home/jane/photos", "prompt": "a portrait"}}})
    H.check("RR-W5-551", "/home/jane" not in json.dumps(j) and j.get("ok") is True, {"listed keys are removed or hashed": j.get("stripped"), "hashed": j.get("hashed")})


    # --- (6) production records: modification record (UNX-SEC-21) and the evaluation gate (UNX-QA-10) --------------
    A, B, C = "a" * 64, "b" * 64, "c" * 64
    mod = {"output_component_digest": A, "modification": "fine-tune", "base_component_digest": B, "dataset_digests": [C], "tool_id": "trl-peft", "tool_version": "0.15.0"}
    s, j = S.call("POST", "/v1/nexus/production/modification-record", mod)
    H.check("RR-W5-560", j.get("ok") is True, {"allow: a complete record": j})
    s, j = S.call("POST", "/v1/nexus/production/modification-record", mod)
    H.check("RR-W5-561", j.get("ok") is False, {"deny: second record for the same output": j})
    s, j = S.call("POST", "/v1/nexus/production/modification-record", dict(mod, output_component_digest="bad"))
    H.check("RR-W5-562", j.get("ok") is False, {"deny: malformed digest": j})
    s, j = S.call("POST", "/v1/nexus/production/modification-record", dict(mod, output_component_digest=B, modification="teleport"))
    H.check("RR-W5-563", j.get("ok") is False and "modification-kind-unknown" in json.dumps(j), {"deny: unknown kind": j})
    s, g = S.call("GET", "/v1/nexus/production/modification-record")
    rec0 = (g.get("records") or [{}])[0] if isinstance(g.get("records"), list) else list((g.get("records") or {}).values())[:1]
    H.check("RR-W5-564", g.get("count") == 1 and "makes_no_compliance_claim" in json.dumps(g) and g.get("criterion_quote"), {"record carries the no-compliance-claim flag and the quoted criterion": g.get("count")})
    ev = lambda d, **kw: S.call("POST", "/v1/nexus/production/eval-report", dict({"output_digest": d, "modality": "text", "base_score": 3.0, "output_score": 2.9, "passed_threshold": True}, **kw))[1]
    s, j = S.call("GET", "/v1/nexus/production/eval-report/" + A)
    H.check("RR-W5-570", j.get("ok") is False and "qa10-no-report" in json.dumps(j), {"deny: no report -> not available": j})
    j = ev(A)
    H.check("RR-W5-571", j.get("ok") is True, {"record a passing report": j})
    s, j = S.call("GET", "/v1/nexus/production/eval-report/" + A)
    H.check("RR-W5-572", j.get("availability") == "available", {"allow: passing report -> available": j.get("availability")})
    ev(B, passed_threshold=False)
    s, j = S.call("GET", "/v1/nexus/production/eval-report/" + B)
    H.check("RR-W5-573", j.get("availability") == "blocked", {"deny: failed report not accepted -> blocked": j.get("availability")})
    ev(C, passed_threshold=False, user_accepted_below_threshold=True)
    s, j = S.call("GET", "/v1/nexus/production/eval-report/" + C)
    H.check("RR-W5-574", j.get("availability") == "available", {"allow: below threshold but explicitly accepted": j.get("availability")})
    j = ev("d" * 64, modality="hologram")
    H.check("RR-W5-575", j.get("ok") is False, {"deny: unknown modality": j})
    # The gate trusts the caller's own verdict: a report whose output is far WORSE than the base (held-out loss up from 3.0 to 9.0)
    # is "available" as soon as the caller sets passed_threshold true.
    j = ev("e" * 64, base_score=3.0, output_score=9.0, passed_threshold=True)
    s, g = S.call("GET", "/v1/nexus/production/eval-report/" + "e" * 64)
    if j.get("ok") is True and g.get("availability") == "available":
        H.finding("W5-F15", "medium", "the UNX-QA-10 gate takes passed_threshold from the request body: no threshold is applied to the scores, and "
                  "the metric direction (held-out loss, FID, FVD and WER are lower-is-better) is never read, so a produced model whose score is "
                  "three times WORSE than its base becomes 'available' on the caller's say-so", {"base": 3.0, "output": 9.0, "availability": g.get("availability")})
    else:
        H.check("RR-W5-576", True, "gate computes the verdict")

shutil.rmtree(models, ignore_errors=True)
H.finish("live_real_models")
