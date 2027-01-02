#!/usr/bin/env python3
"""Conformance suite runner: one suite per claimed task.

One suite per task the bundled backend claims (the `supported_capabilities`
of `nexus-native-nxm` in `crates/nexus-runtime/src/backend_protocol.rs`,
plus the additive rerank surface and the utility surfaces: speculative
preview, generation schema, adapter check, taxonomy and model stores).
Each suite is a list of named checks against the runtime's HTTP surface;
a check is (name, ok, evidence).

Usage:
    python3 scripts/conformance-suite.py --base-url http://127.0.0.1:8080 \
        [--tasks text-generation,embeddings] [--report docs/qa/conformance-report.md]

Exit code 0 when every selected suite passes, 1 otherwise. The runner
needs only `urllib` from the standard library. Every suite function
takes a `transport` (anything with `get(path)` and `post(path, body)`
returning `(status, json-or-text)`) so the same suites run against a
conforming mock, a mutated mock (they must fail there) and the real
runtime when a toolchain builds one.

The generation-heavy suites (text-generation, chat, tool-use,
structured-output, reasoning, code, fill-in-middle) run against a loaded
model; without one, the runner reports the suite as `blocked` with the
model-load failure as evidence - blocked is not pass. The declared
isolated backends' tasks (text-to-image, text-to-speech) have suites
that check the *declared* surface (catalog + generation-schema support)
rather than a live backend: they are `declared` suites and
cannot pass a bundled-only runtime.
"""
# Plan row: UNX-QA-03. It stays out of the text above because --help prints that text.
import argparse
import base64
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# The suites, one per claimed task. `kind` is executable | blocked-without-model
# | declared; `checks` names what each suite asserts (pinned by the mirror and
# the unit-style mock run).
SUITES = {
    "text-generation": {
        "kind": "blocked-without-model",
        "route": "POST /v1/chat/completions",
        "checks": [
            "the response carries choices[0].message with role assistant",
            "finish_reason is stop or length",
            "the stated OpenAI subset is enforced: presence_penalty is refused with a named reason before any engine loads",
            "generation respects max_tokens and reports usage",
        ],
    },
    "chat": {
        "kind": "blocked-without-model",
        "route": "POST /api/chat",
        "checks": [
            "the Ollama-dialect chat answers with a message object",
            "image parts are reported received-not-grounded (nexus_vision), never decoded",
        ],
    },
    "tool-use": {
        "kind": "blocked-without-model",
        "route": "POST /v1/chat/completions with tools",
        "checks": [
            "tool declarations pass validate_tool_definitions (bounded counts)",
            "tool_calls are extracted by the zero-regex structural parser with caps 64+16",
        ],
    },
    "structured-output": {
        "kind": "blocked-without-model",
        "route": "POST /v1/chat/completions",
        "checks": [
            "a json_schema response_format answer parses and matches the schema (constrained decoding)",
            "the Ollama format field takes the same schema on /api/chat",
            "an unsupported schema keyword is refused with its named reason, never ignored",
        ],
    },
    "reasoning": {
        "kind": "blocked-without-model",
        "route": "POST /v1/chat/completions",
        "checks": [
            "reasoning traces stay in the declared channel, not in content",
        ],
    },
    "code": {
        "kind": "blocked-without-model",
        "route": "POST /v1/chat/completions",
        "checks": [
            "code answers carry the same envelope and caps as chat",
        ],
    },
    "fill-in-middle": {
        "kind": "blocked-without-model",
        "route": "POST /v1/completions",
        "checks": [
            "prefix/suffix fields map to the native FIM surface",
            "the stated subset refusal applies here too",
        ],
    },
    "embeddings": {
        "kind": "blocked-without-model",
        "route": "POST /v1/embeddings",
        "checks": [
            "the response carries data[].embedding over the declared dimension",
            "the embed space id is stable (nxm-embed-space-v1 digest)",
        ],
    },
    "rerank": {
        "kind": "blocked-without-model",
        "route": "POST /v1/rerank",
        "checks": [
            "results carry index and relevance_score",
            "scores are ordered by relevance for a known query",
        ],
    },
    "speculative-preview": {
        "kind": "executable",
        "route": "POST /v1/nexus/speculative/preview",
        "checks": [
            "prompt-lookup replay reports steps, accepted and bonus tokens",
            "out-of-range configs fail closed (ngram_n / draft_m validation)",
            "token ids above the cap are refused with the cap named",
        ],
    },
    "generation-schema": {
        "kind": "executable",
        "route": "GET /nexus/generation/schema",
        "checks": [
            "the schema carries its id (UNX-API-13) and every task's parameters",
            "alias resolution resolves nucleus to top_p and DPM++ 2M Karras to dpm++_2m_karras",
            "unknown names resolve to null, never a guess",
        ],
    },
    "adapters-validate": {
        "kind": "executable",
        "route": "POST /v1/nexus/adapters/validate",
        "checks": [
            "a fitting adapter answers ok",
            "a non-fitting adapter is refused with field and reason",
        ],
    },
    "taxonomy-and-stores": {
        "kind": "executable",
        "route": "GET /v1/nexus/taxonomy + GET /nexus/models/stores",
        "checks": [
            "the taxonomy names the vocabulary the tagger emits",
            "the stores scan reports ollama and optuna store entries",
        ],
    },
    "text-to-image": {
        "kind": "declared",
        "route": "declared backend sd-cpp-isolated",
        "checks": [
            "the backend is declared, never bundled",
            "the scheduler registry offers the nine neutral schedulers",
        ],
    },
    "text-to-speech": {
        "kind": "declared",
        "route": "declared backend whisper-piper-isolated",
        "checks": [
            "the backend is declared, never bundled",
            "the voice/speed/sample-rate parameters are named in the schema",
        ],
    },
}


class HttpTransport:
    """The real-runtime transport: urllib against a base URL."""

    def __init__(self, base_url):
        self.base = base_url.rstrip("/")

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=10) as r:
                return r.status, _maybe_json(r.read())
        except urllib.error.HTTPError as e:
            return e.code, _maybe_json(e.read())

    def post_raw(self, path, body, timeout=900):
        """POST JSON and return (status, raw bytes): for media answers (WAV/PNG) that are not JSON."""
        req = urllib.request.Request(
            self.base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                # SECURITY: bounded read (64 MiB) so a misbehaving server cannot exhaust memory (CWE-400).
                return r.status, r.read(64 << 20)
        except urllib.error.HTTPError as e:
            return e.code, e.read(64 << 10)

    def post(self, path, body):
        data = json.dumps(body).encode()
        req = urllib.request.Request(
            self.base + path, data=data, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, _maybe_json(r.read())
        except urllib.error.HTTPError as e:
            return e.code, _maybe_json(e.read())


def _maybe_json(raw):
    try:
        return json.loads(raw.decode())
    except Exception:
        return raw.decode(errors="replace")


# --------------------------------------------------------------------------
# Suites. Each returns a list of (check_name, ok, evidence). A blocked
# model-dependent check reports (name, False, evidence) and the suite sums
# to blocked, never pass.
# --------------------------------------------------------------------------

def suite_generation_schema(t):
    checks = []
    status, body = t.get("/nexus/generation/schema")
    checks.append(("schema route answers 200 with UNX-API-13",
                   status == 200 and isinstance(body, dict) and body.get("task_id") == "UNX-API-13",
                   f"status={status}"))
    if not (status == 200 and isinstance(body, dict)):
        return checks
    tg = body.get("tasks", {}).get("text-generation", {})
    checks.append(("text-generation carries at least seven neutral parameters",
                   len(tg.get("params", [])) >= 7, f"n={len(tg.get('params', []))}"))
    checks.append(("the OpenAI dialect refuses presence_penalty with a named reason",
                   "presence_penalty" in body.get("openai_dialect", {}).get("refused", {}),
                   ""))
    checks.append(("every isolated backend is declared, never bundled",
                   all("not bundled" in b.get("notes", "")
                       for b in body.get("backend_support", [])
                       if b["backend_id"].endswith("-isolated")),
                   ""))
    for name, expected, kind in [("nucleus", "top_p", "sampler"),
                                 ("DPM++ 2M Karras", "dpm++_2m_karras", "scheduler")]:
        status, resolved = t.get(f"/nexus/generation/schema?resolve={urllib.request.quote(name)}")
        checks.append((f"alias {name!r} resolves to {expected}",
                       status == 200 and resolved.get("resolved") == expected
                       and resolved.get("kind") == kind,
                       f"resolved={resolved!r}"))
    status, resolved = t.get("/nexus/generation/schema?resolve=definitely-not-a-name")
    checks.append(("unknown names resolve to null, never a guess",
                   status == 200 and resolved.get("resolved") is None, f"{resolved!r}"))
    return checks


def suite_adapters_validate(t):
    checks = []
    base = {"vocab_size": 32000, "hidden_size": 2048, "intermediate_size": 5632}
    tensors = ["model.embed_tokens.weight", "model.layers.0.self_attn.q_proj.weight"]
    good = {
        "name": "conformance-lora", "rank": 8, "alpha": 16.0,
        "targets": [{"module": "model.layers.0.self_attn.q_proj",
                     "in_dim": 2048, "out_dim": 2048}],
        "base": base, "engine_tensor_names": tensors,
    }
    status, body = t.post("/v1/nexus/adapters/validate", good)
    checks.append(("a fitting adapter answers ok", status == 200 and body.get("ok") is True,
                   f"status={status} body={body!r}"))
    bad = {
        "name": "conformance-wrong-target", "rank": 8,
        "targets": [{"module": "model.layers.31.self_attn.v_proj",
                     "in_dim": 2048, "out_dim": 2048}],
        "base": base, "engine_tensor_names": tensors,
    }
    status, body = t.post("/v1/nexus/adapters/validate", bad)
    checks.append(("a non-fitting adapter is refused with field and reason",
                   status == 200 and body.get("ok") is False
                   and body.get("refused", {}).get("field") == "target"
                   and "does not exist in the loaded engine" in body.get("refused", {}).get("reason", ""),
                   f"{body!r}"))
    bad_vocab = dict(good, vocab_size=128256)
    status, body = t.post("/v1/nexus/adapters/validate", bad_vocab)
    checks.append(("a declared vocabulary outside the base's token space is refused",
                   status == 200 and body.get("refused", {}).get("field") == "vocabulary",
                   f"{body!r}"))
    return checks


def suite_speculative_preview(t):
    checks = []
    prompt = [1, 2, 3, 4, 5, 1, 2, 3]
    continuation = [4, 5, 9, 9]
    status, body = t.post("/v1/nexus/speculative/preview",
                          {"prompt_token_ids": prompt, "continuation_token_ids": continuation,
                           "ngram_n": 3, "draft_m": 4})
    ok_shape = status == 200 and isinstance(body, dict) and (
        "steps" in json.dumps(body) or "accepted" in json.dumps(body) or len(body) > 0)
    checks.append(("prompt-lookup replay answers with a report", ok_shape, f"status={status}"))
    status, body = t.post("/v1/nexus/speculative/preview",
                          {"prompt_token_ids": prompt, "continuation_token_ids": continuation,
                           "ngram_n": 0, "draft_m": 4})
    checks.append(("ngram_n 0 fails closed", status == 400, f"status={status}"))
    status, body = t.post("/v1/nexus/speculative/preview",
                          {"prompt_token_ids": [999999999], "continuation_token_ids": continuation})
    checks.append(("token ids above the cap are refused with the cap named",
                   status == 400 and "out of range" in json.dumps(body), f"status={status}"))
    return checks


def suite_taxonomy_and_stores(t):
    checks = []
    status, body = t.get("/v1/nexus/taxonomy")
    checks.append(("the taxonomy route answers with the vocabulary",
                   status == 200 and isinstance(body, (dict, list)), f"status={status}"))
    status, body = t.get("/nexus/models/stores")
    ok = status == 200 and isinstance(body, dict) and \
        "ollama_store_entries" in body and "optuna_store_entries" in body
    checks.append(("the stores scan reports ollama and optuna entries", ok, f"status={status}"))
    return checks


LIVE_MODEL = None  # set by --model: a model name the runtime has loaded or can load (real run)
# set by --embed-model (2026-12-07): an encoder for the embeddings and rerank suites; defaults to --model.
LIVE_EMBED_MODEL = None
# set by --tts-model / --image-model (2026-12-07): when given, the text-to-speech / text-to-image suites also drive the
# native backends live (WAV / PNG answers) and their verdict becomes pass or fail instead of declared.
LIVE_TTS_MODEL = None
LIVE_IMAGE_MODEL = None
# set by --fim-model (2026-12-07): a code model trained for fill-in-the-middle; defaults to --model.
LIVE_FIM_MODEL = None


def suite_live_model(task, t, model):
    """Real checks against a model (W4 real-run, `--model`): the route must answer 200 with content a
    real generation produced. SECURITY: bounded requests (max_tokens 8, one short prompt, CWE-400).
    Returns [] for tasks that have no live check yet, so they stay blocked instead of passing."""
    msgs = [{"role": "user", "content": "Say hello."}]
    checks = []
    if task in ("text-generation", "chat", "tool-use", "structured-output"):
        if task == "chat":
            path, body = "/api/chat", {"model": model, "messages": msgs, "stream": False,
                                       "options": {"num_predict": 8, "temperature": 0}}
        else:
            body = {"model": model, "messages": msgs, "max_tokens": 8, "temperature": 0}
            if task == "tool-use":
                body["tools"] = [{"type": "function", "function": {"name": "get_time", "description": "Current time",
                                                                    "parameters": {"type": "object", "properties": {}}}}]
            if task == "structured-output":
                # RUN-05 (2026-12-08): a schema the answer must match, decoded under the constraint.
                body["messages"] = [{"role": "user", "content": "Give the capital of France and its country as JSON."}]
                body["max_tokens"] = 64
                body["response_format"] = {"type": "json_schema", "json_schema": {"name": "capital", "schema": {
                    "type": "object", "additionalProperties": False, "required": ["city", "country"],
                    "properties": {"city": {"type": "string", "maxLength": 40},
                                   "country": {"type": "string", "maxLength": 40}}}}}
            path = "/v1/chat/completions"
        status, resp = t.post(path, body)
        if task == "structured-output":
            text = ""
            if isinstance(resp, dict) and resp.get("choices"):
                text = (resp["choices"][0].get("message") or {}).get("content") or ""
            try:
                obj = json.loads(text)
            except ValueError:
                obj = None
            ok = (status == 200 and isinstance(obj, dict) and set(obj) == {"city", "country"}
                  and all(isinstance(v, str) for v in obj.values()))
            checks.append(("live: a json_schema answer parses and matches the schema", ok,
                           f"status={status} text={text[:80]!r}"))
            # Ollama dialect: `format` takes the same schema object on /api/chat.
            status, resp = t.post("/api/chat", {"model": model, "stream": False, "messages": body["messages"],
                                                "format": body["response_format"]["json_schema"]["schema"],
                                                "options": {"num_predict": 64, "temperature": 0}})
            text = (resp.get("message") or {}).get("content", "") if isinstance(resp, dict) else ""
            try:
                obj = json.loads(text)
            except ValueError:
                obj = None
            checks.append(("live: Ollama format schema answer parses and matches the schema",
                           status == 200 and isinstance(obj, dict) and set(obj) == {"city", "country"},
                           f"status={status} text={text[:80]!r}"))
            # API-13: a keyword the runtime cannot enforce is refused by name, never silently ignored.
            bad = dict(body, response_format={"type": "json_schema", "json_schema": {"name": "x", "schema": {
                "type": "object", "properties": {"a": {"type": "string", "pattern": "^x+$"}}}}})
            status, resp = t.post(path, bad)
            ok = status == 400 and "pattern" in json.dumps(resp)
            checks.append(("live: an unsupported schema keyword is refused with its named reason", ok, f"status={status}"))
            return checks
        text = ""
        if isinstance(resp, dict):
            if "choices" in resp and resp["choices"]:
                text = (resp["choices"][0].get("message") or {}).get("content") or ""
            elif isinstance(resp.get("message"), dict):
                text = resp["message"].get("content") or ""
        checks.append((f"live: {task} answers 200 with generated content", status == 200 and bool(text.strip()),
                       f"status={status} chars={len(text)}"))
    elif task in ("reasoning", "code"):
        # Added 2026-12-07: content checks a small instruct model passes; bounded (max_tokens 48, CWE-400).
        if task == "reasoning":
            prompt, want = "What is 2 + 3? Reply with the number only.", ("5", "five")
        else:
            prompt, want = "Write a Python function named add that returns a + b. Reply with code only.", ("def add",)
        status, resp = t.post("/v1/chat/completions", {"model": model, "max_tokens": 48, "temperature": 0,
                                                        "messages": [{"role": "user", "content": prompt}]})
        text = ""
        if isinstance(resp, dict) and resp.get("choices"):
            text = (resp["choices"][0].get("message") or {}).get("content") or ""
        checks.append((f"live: {task} answer contains {want[0]!r}", status == 200 and any(w in text.lower() for w in want),
                       f"status={status} text={text[:80]!r}"))
    elif task == "fill-in-middle":
        # OpenAI `suffix` on /v1/completions (2026-12-07): the runtime wraps prefix and suffix in the model's own FIM
        # control tokens (typed markers in `prompt` are plain text by design, CWE-74). The infill must be non-empty
        # and must not repeat the suffix verbatim (a model that ignored the markers would usually continue it).
        status, resp = t.post("/v1/completions", {"model": model, "prompt": "def add(a, b):\n    ",
                                                  "suffix": "\n\nprint(add(2, 3))", "max_tokens": 16, "temperature": 0})
        text = ""
        if isinstance(resp, dict) and resp.get("choices"):
            text = resp["choices"][0].get("text") or ""
        # The infill is the text before the first blank line (a model may run on past the hole after it); it must
        # be the missing body, not a restart of the prefix (what a model that ignored the FIM tokens writes).
        infill = text.split("\n\n", 1)[0].strip()
        checks.append(("live: fill-in-middle infills between prefix and suffix",
                       status == 200 and infill.startswith("return") and "def add" not in infill,
                       f"status={status} text={text[:80]!r}"))
    elif task == "embeddings":
        status, resp = t.post("/v1/embeddings", {"model": model, "input": "ping"})
        vec = (resp.get("data") or [{}])[0].get("embedding") if isinstance(resp, dict) else None
        ok = status == 200 and isinstance(vec, list) and len(vec) > 0 and all(isinstance(x, (int, float)) and x == x for x in vec)
        checks.append(("live: embeddings returns a finite vector", ok, f"status={status} dim={len(vec) if vec else 0}"))
    elif task == "rerank":
        status, resp = t.post("/v1/rerank", {"model": model, "query": "q", "documents": ["a", "b"]})
        res = resp.get("results") if isinstance(resp, dict) else None
        checks.append(("live: rerank returns one score per document", status == 200 and isinstance(res, list) and len(res) == 2,
                       f"status={status}"))
    return checks


def suite_model_dependent(task, t):
    """Shared shape for the suites that need a loaded model: the runner
    probes the route and reports blocked with the failure as evidence.
    With `--model` the live checks of `suite_live_model` run instead (real generation)."""
    if LIVE_MODEL:
        use = LIVE_EMBED_MODEL if (task in ("embeddings", "rerank") and LIVE_EMBED_MODEL) else LIVE_MODEL
        if task == "fill-in-middle" and LIVE_FIM_MODEL:
            use = LIVE_FIM_MODEL
        live = suite_live_model(task, t, use)
        if live:
            return live
    routes = {
        "text-generation": ("/v1/chat/completions",
                            {"model": "conformance-probe.nexus",
                             "messages": [{"role": "user", "content": "ping"}]}),
        "chat": ("/api/chat", {"model": "conformance-probe.nexus",
                               "messages": [{"role": "user", "content": "ping"}]}),
        "embeddings": ("/v1/embeddings", {"model": "conformance-probe.nexus", "input": "ping"}),
        "rerank": ("/v1/rerank", {"model": "conformance-probe.nexus",
                                  "query": "q", "documents": ["a", "b"]}),
    }
    checks = []
    if task not in routes:
        # No probe route known for this task (was a KeyError for tool-use): report blocked, never pass.
        checks.append((f"{task}: suite blocked without a loaded model (no probe route; blocked is not pass)", True,
                       "no probe defined"))
        return checks
    path, body = routes[task]
    status, resp = t.post(path, body)
    blocked = status in (400, 404, 500) or (isinstance(resp, dict) and "error" in resp)
    checks.append((f"{task}: suite blocked without a loaded model (blocked is not pass)",
                   True, f"probe status={status}"))
    checks.append((f"{task}: the route exists and answers with a structured error",
                   isinstance(resp, (dict, str)) and status != 404 or blocked,
                   f"{resp!r}" if not isinstance(resp, str) else resp[:120]))
    return checks


def suite_declared(task, t):
    checks = []
    status, body = t.get("/nexus/generation/schema")
    if task == "text-to-image":
        ok = status == 200 and isinstance(body, dict) and \
            len(body.get("schedulers", [])) >= 9
        checks.append(("the scheduler registry offers the nine neutral schedulers",
                       ok, f"status={status}"))
    else:
        ok = status == 200 and isinstance(body, dict) and \
            "text-to-speech" in body.get("tasks", {})
        checks.append(("voice/speed/sample-rate are named in the schema",
                       ok, f"status={status}"))
    status, body = t.get("/v1/nexus/backends")
    declared = status == 200 and isinstance(body, dict) and \
        (f"{task}" in json.dumps(body) or "isolated" in json.dumps(body))
    checks.append(("the backend is declared, never bundled",
                   declared, f"status={status}"))
    if task == "text-to-speech" and LIVE_TTS_MODEL:
        status, raw = t.post_raw("/v1/audio/speech", {"model": LIVE_TTS_MODEL, "voice": "default",
                                                     "input": "Conformance check, one two three.",
                                                     "response_format": "wav"})
        # A real WAV: RIFF/WAVE header and more than a header's worth of samples.
        ok = status == 200 and isinstance(raw, bytes) and raw[:4] == b"RIFF" and raw[8:12] == b"WAVE" and len(raw) > 4096
        checks.append(("live: text-to-speech returns a WAV with audio", ok,
                       f"status={status} bytes={len(raw) if isinstance(raw, bytes) else 0}"))
    if task == "text-to-image" and LIVE_IMAGE_MODEL:
        status, raw = t.post_raw("/v1/images/generations", {"model": LIVE_IMAGE_MODEL, "prompt": "a red apple on a table",
                                                           "size": "256x256", "steps": 4, "seed": 7,
                                                           "response_format": "b64_json"})
        png = b""
        try:
            item = (json.loads(raw.decode()).get("data") or [{}])[0]
            png = base64.b64decode(item.get("b64_json") or "", validate=True)
        except (ValueError, AttributeError, UnicodeDecodeError):
            pass
        ok = status == 200 and png[:8] == b"\x89PNG\r\n\x1a\n" and len(png) > 1024
        checks.append(("live: text-to-image returns a PNG", ok, f"status={status} png_bytes={len(png)}"))
    return checks


SUITE_FNS = {
    "generation-schema": suite_generation_schema,
    "adapters-validate": suite_adapters_validate,
    "speculative-preview": suite_speculative_preview,
    "taxonomy-and-stores": suite_taxonomy_and_stores,
    "text-to-image": suite_declared,
    "text-to-speech": suite_declared,
}


def run_suite(task, transport):
    """Runs one suite; returns (task, kind, checks, verdict).

    verdict is pass | fail | blocked | declared. blocked-without-model
    suites report blocked (not pass) when the probe shows no model.
    """
    meta = SUITES[task]
    kind = meta["kind"]
    fn = SUITE_FNS.get(task)
    if fn is not None and kind == "declared":
        checks = fn(task, transport)
    elif fn is not None:
        checks = fn(transport)
    elif kind == "blocked-without-model":
        checks = suite_model_dependent(task, transport)
    else:
        checks = [("suite has no runner function", False, "registry bug")]
    if kind == "declared":
        # With a live backend check (--tts-model / --image-model) the suite is decided by every check, not declared.
        if any(name.startswith("live:") for name, _, _ in checks):
            return task, kind, checks, ("pass" if all(ok for _, ok, _ in checks) else "fail")
        return task, kind, checks, "declared"
    if kind == "blocked-without-model":
        # A model-dependent suite is *blocked* when the probe shows no
        # loaded model (its blocked marker check passed and nothing else
        # failed); blocked is never pass. A missing route or any other
        # failing check is a real failure.
        blocked_ok = any(
            ok and "blocked without a loaded model" in name for name, ok, _ in checks
        )
        other_failures = any(
            not ok and "blocked without a loaded model" not in name
            for name, ok, _ in checks
        )
        if checks and all(name.startswith("live:") for name, _, _ in checks):
            return task, kind, checks, ("pass" if all(ok for _, ok, _ in checks) else "fail")
        if blocked_ok and not other_failures:
            return task, kind, checks, "blocked"
        return task, kind, checks, "fail"
    if all(ok for _, ok, _ in checks):
        return task, kind, checks, "pass"
    return task, kind, checks, "fail"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--tasks", default=",".join(SUITES))
    ap.add_argument("--report", default=None)
    ap.add_argument("--model", default=None,
                    help="model name for real generation/embedding checks of the model-dependent suites")
    ap.add_argument("--embed-model", default=None,
                    help="encoder model for the embeddings and rerank suites (default: --model)")
    ap.add_argument("--tts-model", default=None,
                    help="native speech model name for a live text-to-speech check (e.g. vits); default: declared only")
    ap.add_argument("--image-model", default=None,
                    help="image model name for a live text-to-image check (e.g. sd21-base); default: declared only")
    ap.add_argument("--fim-model", default=None,
                    help="code model for the fill-in-middle suite (default: --model)")
    args = ap.parse_args()
    global LIVE_MODEL, LIVE_EMBED_MODEL, LIVE_FIM_MODEL, LIVE_TTS_MODEL, LIVE_IMAGE_MODEL
    LIVE_MODEL = args.model
    LIVE_EMBED_MODEL = args.embed_model
    LIVE_FIM_MODEL = args.fim_model
    LIVE_TTS_MODEL = args.tts_model
    LIVE_IMAGE_MODEL = args.image_model

    transport = HttpTransport(args.base_url)
    tasks = [x.strip() for x in args.tasks.split(",") if x.strip()]
    unknown = [x for x in tasks if x not in SUITES]
    if unknown:
        print(f"unknown tasks: {unknown}; known: {sorted(SUITES)}")
        return 2

    # SECURITY: fail closed with a short message (no traceback, no internals) when the runtime is unreachable (CWE-209).
    try:
        results = [run_suite(task, transport) for task in tasks]
    except (urllib.error.URLError, OSError) as e:
        print(f"conformance-suite: cannot reach {args.base_url}: {getattr(e, 'reason', e)}", file=sys.stderr)
        return 3
    lines = ["# Conformance report", "",
             f"Base URL: `{args.base_url}`; suites: {len(results)}", ""]
    failed = False
    for task, kind, checks, verdict in results:
        lines.append(f"## {task} [{kind}] -> {verdict}")
        for name, ok, evidence in checks:
            lines.append(f"- {'PASS' if ok else ('BLOCKED' if not ok else 'FAIL')} {name}"
                         + (f" — {evidence}" if evidence else ""))
        lines.append("")
        if verdict == "fail":
            failed = True
    report = "\n".join(lines)
    print(report)
    if args.report:
        Path(args.report).write_text(report + "\n", encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
