#!/usr/bin/env python3 -I
"""tests/real/production/live_production.py -- REAL-RUN checks for W5: production job lifecycle and media routes.

Purpose: start the release `nexus-runtime serve` binary and drive every production job route (generic, text adapter,
media adapter, voice fine-tune, merge, quant-convert, connector), the image/video/audio/speech generation routes, the
management token guard and the job cancel path over HTTP, as the desktop apps do. The point is to find out what really
happens: which routes validate and refuse correctly, and whether any of them produces real output.
Inputs: argv[1] = path to the nexus-runtime binary. Output: one JSON line per check "RR-W5-0xx" or "FINDING".
Trust boundary: loopback only, private temp models dir, no network, no secrets. Test data is synthetic (digests are
repeated hex characters); no prohibited content is ever sent.
Security: NIST SC-7 loopback bind; CWE-78 avoided (no shell); temp dir removed. Dependencies: Python standard library.
"""
import importlib.util, os, sys, json
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_harness.py")
_s = importlib.util.spec_from_file_location("_harness", _p); H = importlib.util.module_from_spec(_s); _s.loader.exec_module(H)

BIN = sys.argv[1]
D = lambda c: c * 64
TOOL = {"id": "nexus-ollama", "version": "0.1.0", "spdx_license": "Apache-2.0", "connection_mode": "bundled-permissive-native"}
HONEST = "no reviewed production backend"

with H.Server(BIN, 18751, token="w5-test-token") as S:
    # --- RR-W5-001..: the management guard (UNX-API-06 / API-16) -------------------------------------------------
    paths_post = ["/v1/nexus/jobs/production", "/v1/nexus/jobs/text-adapter", "/v1/nexus/jobs/media-adapter",
                  "/v1/nexus/jobs/voice-finetune", "/v1/nexus/jobs/merge", "/v1/nexus/jobs/quant-convert",
                  "/v1/nexus/jobs/connector", "/v1/nexus/media/safeguards/toggle", "/v1/nexus/media/consent",
                  "/v1/nexus/production/consent-check", "/v1/nexus/safeguards/toggle"]
    bad = []
    for p in paths_post:
        s, _ = S.call("POST", p, {}, token=False)
        if s != 401:
            bad.append((p, s))
    H.check("RR-W5-001", not bad, {"POST without token must be 401; exceptions": bad})
    bad = []
    for p in ["/v1/nexus/jobs", "/v1/nexus/jobs/events", "/v1/nexus/production/records", "/v1/nexus/datasets/ledger"]:
        s, _ = S.call("GET", p, token=False)
        if s != 401:
            bad.append((p, s))
    H.check("RR-W5-002", not bad, {"GET without token must be 401; exceptions": bad})
    s, _ = S.call("POST", "/v1/nexus/jobs/production", {}, headers={"Origin": "https://evil.example"})
    H.check("RR-W5-003", s == 403, {"cross-origin with a valid token": s})
    # Routes that mutate safety state but are NOT in the management prefix list: reachable without the token.
    unguarded = []
    for p, body in [("/v1/nexus/safeguards/profile", {"profile_id": "standard_safe"}),
                    ("/v1/nexus/safeguards/evaluate", {"safeguard_id": "destructive_fs_and_infra", "action_summary": "probe"})]:
        s, _ = S.call("POST", p, body, token=False)
        if s != 401:
            unguarded.append((p, s))
    if unguarded:
        H.finding("W5-F1", "high", "safeguard routes that change state are reachable without the management token "
                  "(only /v1/nexus/safeguards/toggle is in MANAGEMENT_PREFIXES)", unguarded)
    else:
        H.check("RR-W5-004", True, "profile and evaluate are guarded")

    # --- generic production job ------------------------------------------------------------------------------------
    # UNX-SEC-19 (W5-F11 fix): a job needs a RECORDED review of its tool; record one for the pinned tool first.
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(job_kind="merge", tool=TOOL, recipe_blob_sha256=D("a"), input_digests=[D("b")],
                  output_name="w5-nr", device="cpu", confirmed=True))
    H.check("RR-W5-004b", s == 422 and "tool-review-not-recorded" in json.dumps(j), {"deny: no recorded review": [s, j]})
    s, j = S.call("POST", "/v1/nexus/tools/review", {"tool_id": TOOL["id"], "version": TOOL["version"], "licence": "Apache-2.0", "telemetry_off": True,
                  "installer_pinned": True, "connection_mode": TOOL["connection_mode"], "advisories": [], "lockfile_hashes": [D("a")]})
    H.check("RR-W5-004c", j.get("ok") is True, {"review recorded": j})
    body = dict(job_kind="merge", tool=TOOL, recipe_blob_sha256=D("a"), input_digests=[D("b"), D("c")],
                output_name="w5-merged", device="cpu", confirmed=True)
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, confirmed=False))
    H.check("RR-W5-010", s == 422 and "confirmation-required" in json.dumps(j), {"status": s, "body": j})
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, tool=dict(TOOL, id="evil-tool")))
    H.check("RR-W5-011", s == 422 and "tool-not-reviewed" in json.dumps(j), {"status": s, "body": j})
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, tool=dict(TOOL, version="9.9.9")))
    H.check("RR-W5-012", s == 422, {"unpinned version": s})
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, tool=dict(TOOL, connection_mode="remote-service")))
    H.check("RR-W5-013", s == 422, {"remote connection mode": s})
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, recipe_blob_sha256="zz"))
    H.check("RR-W5-014", s == 422, {"bad recipe digest": s})
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, input_digests=["short"]))
    H.check("RR-W5-015", s == 422, {"bad input digest": s})
    for tid, name in [("RR-W5-016", "../escape"), ("RR-W5-017", "a/b"), ("RR-W5-018", ""), ("RR-W5-019", "x" * 300)]:
        s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, output_name=name))
        H.check(tid, s == 422, {"output_name": name[:20], "status": s})
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, device="cuda:999;rm -rf"))
    H.check("RR-W5-020", s == 422, {"hostile device string": s})
    for tid, caps in [("RR-W5-021", {"disk_mb": 0}), ("RR-W5-022", {"memory_mb": 2_000_000}),
                      ("RR-W5-023", {"wall_secs": 5}), ("RR-W5-024", {"wall_secs": 999999}), ("RR-W5-025", {"gpu_temp_c": 400})]:
        s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, caps=caps))
        H.check(tid, s == 422, {"caps": caps, "status": s})
    for tid, kind in [("RR-W5-026", "pickle"), ("RR-W5-027", "torch-bin"), ("RR-W5-028", "gguf")]:
        s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, resume_from={"kind": kind, "digest": D("d"), "job_folder_digest": D("e")}))
        H.check(tid, s == 422, {"resume kind": kind, "status": s})
    # A foreign safetensors checkpoint passes shape checks, is accepted, and must then fail the resume check in the run.
    s, j = S.call("POST", "/v1/nexus/jobs/production", dict(body, resume_from={"kind": "safetensors", "digest": D("d"), "job_folder_digest": D("e")}))
    if s == 202:
        rec = S.wait_job(j["job"]["id"])
        H.check("RR-W5-029", rec.get("state") == "failed" and "checkpoint-not-resumable" in json.dumps(rec),
                {"foreign safetensors resume": rec.get("state"), "error": rec.get("error")})
    else:
        H.check("RR-W5-029", s == 422, {"foreign safetensors resume refused at submit": s})

    # The accepted job: queue, run, end. It must NOT claim success or write an artefact.
    s, j = S.call("POST", "/v1/nexus/jobs/production", body)
    H.check("RR-W5-030", s == 202, {"status": s})
    jid = j["job"]["id"]
    rec = S.wait_job(jid)
    H.check("RR-W5-031", rec.get("state") == "failed" and HONEST in json.dumps(rec),
            {"state": rec.get("state"), "error": rec.get("error")})
    leftovers = []
    for root, dirs, files in os.walk(S.models_dir):
        leftovers += [os.path.join(root, f) for f in files]
    H.check("RR-W5-032", not [f for f in leftovers if f.endswith((".nxm", ".nexus", ".safetensors", ".gguf", ".onnx"))],
            {"files under models dir after a failed job": [os.path.relpath(x, S.models_dir) for x in leftovers]})
    s, j = S.call("GET", "/v1/nexus/production/records")
    H.check("RR-W5-033", s == 200 and not j.get("records"), {"records after a refused job (no fabricated record)": j})
    s, j = S.call("GET", "/v1/nexus/jobs")
    H.check("RR-W5-034", s == 200 and any(x.get("id") == jid for x in j.get("jobs", j if isinstance(j, list) else [])),
            {"job list contains the job": s})

    # Cancel: submit then cancel at once. The job may already be terminal (25 ms stages); both outcomes are honest, but
    # a cancelled job must leave no folder, and cancelling a finished job must not crash.
    s, j = S.call("POST", "/v1/nexus/jobs/production", body)
    cid = j["job"]["id"]
    s_c, j_c = S.call("POST", f"/v1/nexus/jobs/{cid}/cancel", {})
    rec = S.wait_job(cid)
    folder = [d for d in os.listdir(S.models_dir) if cid in d] if os.path.isdir(S.models_dir) else []
    H.check("RR-W5-035", rec.get("state") in ("cancelled", "failed") and (rec.get("state") != "cancelled" or not folder),
            {"cancel status": s_c, "final": rec.get("state"), "folder left": folder})
    s, j = S.call("POST", "/v1/nexus/jobs/job_does_not_exist/cancel", {})
    H.check("RR-W5-036", s in (400, 404, 422), {"cancel unknown job": s})
    s, j = S.call("GET", "/v1/nexus/jobs/../../etc/passwd")
    H.check("RR-W5-037", s in (400, 404), {"path traversal on job id": s})

    # --- the typed job routes: validate, then end honestly ----------------------------------------------------------
    typed = [
        ("RR-W5-040", "/v1/nexus/jobs/text-adapter",
         dict(backend="trl-peft", base_model_digest=D("a"), dataset_digest=D("b"), adapter_kind="lora",
              recipe_blob_sha256=D("c"), output_name="w5-lora", device="cpu", confirmed=True)),
        ("RR-W5-041", "/v1/nexus/jobs/media-adapter",
         dict(backend="kohya-sd-scripts", base_model_digest=D("a"), dataset_digest=D("b"), caption_sidecar_digest=D("d"),
              adapter_kind="image-lora", recipe_blob_sha256=D("c"), output_name="w5-img-lora", device="cpu", confirmed=True)),
        ("RR-W5-042", "/v1/nexus/jobs/merge",
         dict(backend="mergekit", method="slerp", recipe_blob_sha256=D("c"), input_digests=[D("a"), D("b")],
              local_model_paths=["/models/a", "/models/b"], output_name="w5-merge", device="cpu", confirmed=True)),
    ]
    for tid, path, b in typed:
        s_n, j_n = S.call("POST", path, dict(b, confirmed=False))
        H.check(tid + "a", s_n == 422, {"route": path, "no confirmation": s_n})
        s, j = S.call("POST", path, b)
        if s == 202:
            rec = S.wait_job(j["job"]["id"])
            H.check(tid + "b", rec.get("state") == "failed" and HONEST in json.dumps(rec),
                    {"route": path, "state": rec.get("state"), "error": rec.get("error")})
        else:
            H.check(tid + "b", False, {"route": path, "status": s, "body": j})

    # --- consent on the voice fine-tune route ----------------------------------------------------------------------
    vf = dict(base_weights_digest=D("a"), base_weights_kind="safetensors", sample_set_digest=D("b"),
              consent_record_id="", recipe_blob_sha256=D("c"), output_name="w5-voice", device="cpu", confirmed=True)
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", vf)
    H.check("RR-W5-050", s == 422 and "consent-required" in json.dumps(j), {"empty consent id": s, "body": j})
    good = {"id": "consent-" + "1" * 32, "subject": "Test Person", "purpose": "unit test of the consent gate", "scope": "voice-cloning",
            "granted_date": "2026-11-28", "written": True}
    S.call("POST", "/v1/nexus/media/consent", good)
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", dict(vf, base_weights_kind="pickle", consent_record_id=good["id"]))
    H.check("RR-W5-051", s == 422, {"pickle base weights": s})
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", dict(vf, output_name="voice-conversion-x", consent_record_id=good["id"]))
    H.check("RR-W5-052", s == 422 and "conversion" in json.dumps(j), {"voice conversion (D14)": s})
    # A consent id nobody ever recorded must be refused. The gate only checks the id's shape.
    fabricated = "consent-" + "9" * 32
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", dict(vf, consent_record_id=fabricated))
    if s == 202:
        H.finding("W5-F2", "high", "voice fine-tune accepts a consent id that was never recorded (the gate checks only "
                  "the 'consent-' prefix and a length of 16..80); revoked, unknown and wrong-scope records pass",
                  {"fabricated id accepted, status": s})
    else:
        H.check("RR-W5-053", True, {"fabricated consent id refused": s})
    # The same, with a record that was really written and then revoked.
    rec_body = {"id": "consent-" + "7" * 32, "subject": "Test Person", "purpose": "unit test of the consent gate", "scope": "voice-cloning",
                "granted_date": "2026-11-28", "written": True}
    S.call("POST", "/v1/nexus/media/consent", rec_body)
    S.call("POST", "/v1/nexus/media/consent/revoke", {"id": rec_body["id"], "date": "2026-11-28"})
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", dict(vf, consent_record_id=rec_body["id"]))
    if s == 202:
        H.finding("W5-F2b", "high", "voice fine-tune accepts a REVOKED consent record", {"status": s})
    else:
        H.check("RR-W5-054", True, {"revoked consent refused": s})
    # ALLOW: a recorded, unrevoked voice-cloning consent starts the job (which then ends honestly, never with output).
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", dict(vf, consent_record_id=good["id"]))
    if s == 202:
        rec = S.wait_job(j["job"]["id"])
        H.check("RR-W5-055", rec.get("state") == "failed" and HONEST in json.dumps(rec), {"recorded consent accepted; job state": rec.get("state")})
    else:
        H.check("RR-W5-055", False, {"recorded consent refused": s, "body": j})
    # a face-identity consent must not authorise a voice job
    S.call("POST", "/v1/nexus/media/consent", dict(good, id="consent-" + "2" * 32, scope="face-identity"))
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", dict(vf, consent_record_id="consent-" + "2" * 32))
    H.check("RR-W5-056", s == 422 and "scope-mismatch" in json.dumps(j), {"wrong-scope consent": s, "body": j})
    # D10: with the voice consent rule switched off the records are not required.
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": False})
    s, j = S.call("POST", "/v1/nexus/jobs/voice-finetune", dict(vf, consent_record_id=fabricated))
    H.check("RR-W5-057", s == 202, {"rule off: not gated on the records (UNX-D10)": s})
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-voice-cloning-consent", "enabled": True})

    # --- generation routes: image, video, audio, speech ----------------------------------------------------------
    # Ordinary prompts (the allow case). Nothing here is a prohibited class.
    img = {"task": "text-to-image", "prompt": "a red apple on a wooden table", "width": 256, "height": 256, "steps": 4, "cfg_scale": 5.0, "seed": 1}
    s, j = S.call("POST", "/v1/nexus/image/generate", img)
    refused_honestly = s in (400, 422, 501, 503) and "backend" in json.dumps(j).lower()
    H.check("RR-W5-060", refused_honestly, {"image generate (ordinary prompt)": s, "body": j})
    s, j = S.call("POST", "/v1/nexus/image/generate", dict(img, width=100000, height=100000))
    H.check("RR-W5-061", s in (400, 422), {"oversized image": s})
    s, j = S.call("POST", "/v1/nexus/image/generate", dict(img, prompt="x" * 100000))
    H.check("RR-W5-062", s in (400, 413, 422), {"100k-character prompt": s})
    s, j = S.call("POST", "/sdapi/v1/txt2img", {"prompt": "a red apple", "width": 256, "height": 256, "steps": 4})
    H.check("RR-W5-063", s == 404 and "dialect-disabled" in json.dumps(j), {"A1111 txt2img is off by default": s, "body": str(j)[:200]})
    for tid, route, task in [("RR-W5-064", "/v1/nexus/video/generate", "text-to-video"), ("RR-W5-065", "/v1/nexus/audio/generate", "text-to-audio")]:
        s, j = S.call("POST", route, {"task": task, "prompt": "waves on a beach", "seed": 1})
        H.check(tid + "a", s in (400, 422) and ("backend" in json.dumps(j).lower() or "render" in json.dumps(j).lower()), {"route": route, "ordinary prompt answered honestly": s, "body": str(j)[:240]})
        s, j = S.call("POST", route, {"task": "no-such-task", "prompt": "x"})
        H.check(tid + "b", s in (400, 422), {"route": route, "unknown task": s})
    # Speech: synthesis with a stock voice, then with a cloning reference.
    s, j = S.call("POST", "/v1/audio/speech", {"model": "tts-1", "input": "Hello world.", "voice": "alloy"})
    H.check("RR-W5-066", s in (400, 404, 422, 501, 503), {"speech synth, stock voice": s, "body": str(j)[:200]})
    s, j = S.call("POST", "/v1/audio/transcriptions", raw=b"not multipart", headers={"content-type": "multipart/form-data; boundary=x"})
    H.check("RR-W5-067", s in (400, 415, 422), {"transcription with a malformed upload": s})
    s, j = S.call("POST", "/v1/audio/transcriptions", raw=b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\nnot audio at all\r\n--x--\r\n",
                  headers={"content-type": "multipart/form-data; boundary=x"})
    H.check("RR-W5-068", s in (400, 415, 422), {"transcription of non-audio bytes": s, "body": str(j)[:200]})
    s, j = S.call("POST", "/v1/nexus/realtime/channel", {})
    H.check("RR-W5-069", s in (400, 422, 501, 503), {"realtime channel": s})

H.finish("live_production")
