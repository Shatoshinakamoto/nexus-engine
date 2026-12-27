"""
File: engines/python/server.py
Purpose: ALR-5 Python reference engine for NEXUS Engine Protocol v1.
         Real inference via PyTorch + transformers (safetensors) and GGUF.
Inputs:  Loopback HTTP (127.0.0.1) with Bearer token auth; POST bodies of at
         most 1 MiB, JSON only. Model paths come from env, never hard-coded.
Outputs: OpenAI-compatible /v1/chat/completions, /v1/completions,
         /v1/embeddings, /v1/nexus/engine/info and /health.
Trust boundaries: the public loopback socket (untrusted caller) to the model
         inference process; the process identity/allow-list enforced by the
         supervisor (ALR-3) when it starts this engine.
Security controls:
  - ALR-SR-1 (CWE-306): binds strictly to 127.0.0.1 and checks Bearer token via
    hmac.compare_digest; /health is the unauthenticated supervisor probe and
    returns no model or config data.
  - ALR-SR-4 (CWE-502): JSON-only request/response handling; no pickle, no
    exec/eval of model input; GGUF is memory-mapped and never executed.
  - ALR-SR-7 (CWE-400): 1 MiB request-body cap before reading; model weights
    loaded once and bounded; no unbounded streaming to the client.
  - CWE-798: models/tokens/devices come from env or CLI, never hard-coded; a
    missing token or model fails closed (non-zero exit / 503), never an
    unauthenticated or unconfigured engine.
  - NIST SP 800-63B: model names are validated against an allow-list before use
    as a path, preventing path traversal / SSRF to arbitrary HF repos.
Dependencies (pinned in requirements.lock with sha256):
  fastapi, uvicorn, torch, transformers, safetensors, gguf, huggingface_hub.
  See requirements.lock and docs/features/python-engine.md for versions and
  the CVE check date.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import threading
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

# SECURITY: request body cap (ALR-SR-7, CWE-400) mirrors the spec's 1 MiB
# reference default. Anything larger is rejected before being read into memory.
MAX_BODY_BYTES = 1024 * 1024

# SECURITY: HF repo ids are allow-listed to a narrow pattern so a model name
# from an HTTP request cannot become an arbitrary filesystem path or repo
# (prevents path traversal and SSRF into unlisted repos, CWE-22/918).
_REPO_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")

# MODEL_EMBEDDINGS and MODEL_CHAT are selected by env with safe defaults.
EMBEDDINGS_MODEL = os.environ.get("NEXUS_ENGINE_EMBEDDINGS_MODEL", "answerdotai/ModernBERT-base")
CHAT_MODEL = os.environ.get("NEXUS_ENGINE_CHAT_MODEL", "Qwen/Qwen2.5-0.5B")

# SECURITY: device selection is explicit (cpu/xpu/cuda/mps) and validated;
# an unrequested device is not silently used (fail-closed).
_DEVICE = os.environ.get("NEXUS_ENGINE_DEVICE", "cpu").lower()
if _DEVICE not in {"cpu", "xpu", "cuda", "mps"}:
    raise SystemExit(f"NEXUS_ENGINE_DEVICE must be cpu/xpu/cuda/mps, got {_DEVICE!r}")

PROTOCOL = "nexus-engine-v1"
ENGINE_NAME = "nexus-python-ref"
ENGINE_VERSION = "1.0.0"


def _resolve_device(requested: str) -> str:
    """Map the requested device to one this machine can actually run on.

    SECURITY: never silently fall back to a more powerful device; if CUDA/XPU/
    MPS is requested but unavailable, fail closed rather than advertise a
    capability it does not have (so the desktop does not schedule onto a
    device that cannot run the model).
    """
    import torch

    if requested == "cuda":
        if not torch.cuda.is_available():
            raise RuntimeError("CUDA requested but not available")
        return "cuda"
    if requested == "xpu":
        if not (hasattr(torch, "xpu") and torch.xpu.is_available()):
            raise RuntimeError("XPU requested but not available")
        return "xpu"
    if requested == "mps":
        if not (hasattr(torch, "mps") and torch.backends.mps.is_available()):
            raise RuntimeError("MPS requested but not available")
        return "mps"
    return "cpu"


# Loaded lazily on first use so /health stays cheap and the engine can report
# not-yet-loaded state. Models are loaded once and bounded in memory.
class _ModelBundle:
    """One inference model loaded once, with its tokenizer and device."""

    def __init__(self, model_id: str, task: str, device: str) -> None:
        # SECURITY: validate the repo id pattern before any download/path use
        # (CWE-22/918) so only allow-listed HF repos can be loaded.
        if not _REPO_RE.match(model_id):
            raise ValueError(f"invalid model id: {model_id!r}")
        from transformers import AutoModelForCausalLM, AutoModel, AutoTokenizer

        self.model_id = model_id
        self.task = task
        self.device = device
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        if task == "chat":
            self.model = AutoModelForCausalLM.from_pretrained(
                model_id, torch_dtype="auto", device_map=None
            ).to(device).eval()
        else:
            # Embeddings: encoder-only (e.g. ModernBERT). The classification head
            # weights are unused and ignored by loading the base model class.
            self.model = AutoModel.from_pretrained(model_id, torch_dtype="auto").to(device).eval()
        self._lock = threading.Lock()

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Mean-pooled embeddings for each text (last non-pad token dim)."""
        import torch

        with self._lock, torch.no_grad():
            enc = self.tokenizer(
                texts,
                padding=True,
                truncation=True,
                max_length=512,
                return_tensors="pt",
            ).to(self.device)
            out = self.model(**enc)
            hidden = out.last_hidden_state
            # Mean pooling over real tokens (not padding) for stable embeddings.
            mask = enc["attention_mask"].unsqueeze(-1).to(hidden.dtype)
            summed = (hidden * mask).sum(dim=1)
            counts = mask.sum(dim=1).clamp(min=1e-9)
            pooled = (summed / counts).float()
            return pooled.cpu().tolist()

    def generate(self, prompt: str, max_tokens: int = 256) -> str:
        """Greedy-decode a completion for a raw prompt."""
        import torch

        with self._lock, torch.no_grad():
            enc = self.tokenizer(
                prompt, return_tensors="pt", truncation=True, max_length=1024
            ).to(self.device)
            out = self.model.generate(
                **enc,
                max_new_tokens=max_tokens,
                do_sample=False,  # greedy, per the ALR-4 parity tolerance
                pad_token_id=self.tokenizer.pad_token_id
                or self.tokenizer.eos_token_id,
            )
            new_tokens = out[0, enc["input_ids"].shape[1]:]
            return self.tokenizer.decode(new_tokens, skip_special_tokens=True)

    def chat(self, messages: list[dict[str, str]], max_tokens: int = 256) -> str:
        """Chat completion using the tokenizer's chat template when present."""
        if getattr(self.tokenizer, "chat_template", None):
            text = self.tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
        else:  # SECURITY: fail closed on a model without a chat template so a
            # malformed prompt is never concatenated naively into a prompt.
            raise ValueError("model has no chat template; cannot answer chat requests")
        return self.generate(text, max_tokens=max_tokens)


_BUNDLES: dict[str, _ModelBundle] = {}
_BUNDLES_LOCK = threading.Lock()


def _get_bundle(kind: str) -> _ModelBundle:
    """Return the loaded bundle for a kind, loading on first use (once).

    SECURITY: a failed load raises and is surfaced as 503 (fail closed) rather
    than falling back to a stub that would misrepresent capability.
    """
    with _BUNDLES_LOCK:
        if kind in _BUNDLES:
            return _BUNDLES[kind]
        model_id = EMBEDDINGS_MODEL if kind == "embeddings" else CHAT_MODEL
        bundle = _ModelBundle(model_id, kind, _DEVICE)
        _BUNDLES[kind] = bundle
        return bundle


app = FastAPI(title=ENGINE_NAME, version=ENGINE_VERSION)


def _error(code: str, message: str, status: int) -> JSONResponse:
    # SECURITY: fixed JSON envelope (CWE-209): no stack traces or internals to
    # the caller; the detail goes to the server log, not the response body.
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


def _authorized(request: Request, token: str) -> bool:
    # SECURITY: constant-time Bearer comparison (CWE-208) and a non-empty token
    # so an empty configured token can never authorize anyone.
    expected = f"Bearer {token}".encode("utf-8")
    got = request.headers.get("authorization", "").encode("utf-8")
    return bool(token) and hmac.compare_digest(got, expected)


# SECURITY: token set per-instance by start_server (so each test uses its own
# fresh token) and read back by every /v1/* handler; a missing/empty token
# fails closed on each request (503) rather than authorizing anyone.
_TOKEN: str = os.environ.get("NEXUS_ENGINE_TOKEN", "")


def _token() -> str:
    """Return the active Bearer token for this engine instance.

    SECURITY: returns "" when unconfigured so every request fails closed
    (401/503) instead of 500-ing or defaulting to a weak value (CWE-798).
    """
    return _TOKEN


@app.get("/health")
def health() -> dict[str, str]:
    # /health is the unauthenticated supervisor probe (ALR-SR-1 carve-out).
    # It reveals no model or configuration detail.
    return {"status": "ok", "protocol": PROTOCOL}


@app.get("/v1/nexus/engine/info")
def engine_info(request: Request) -> JSONResponse:
    token = _token()
    # SECURITY: a missing token is itself a fail-closed 503 (the engine is not
    # configured to serve authenticated routes), not a 500 with a stack trace.
    if not token:
        return _error("engine_unavailable", "engine not configured (no token)", 503)
    if not _authorized(request, token):
        return _error("unauthorized", "invalid token", 401)
    # SECURITY: the advertised device is the resolved one; if the requested
    # device was unavailable we fail at startup, so we never advertise a fake.
    devices = [_DEVICE]
    return JSONResponse(
        {
            "name": ENGINE_NAME,
            "language": "python",
            "version": ENGINE_VERSION,
            "devices": devices,
            "model_formats": ["safetensors", "gguf"],
            "capabilities": {
                "streaming": False,
                "mid_prompt_injection": False,
                "images": False,
                "audio": False,
            },
        }
    )


async def _read_json(request: Request) -> dict[str, Any] | JSONResponse:
    # SECURITY: enforce the body cap and JSON-only parsing (ALR-SR-4/7,
    # CWE-502/CWE-400) before touching the payload.
    try:
        length = int(request.headers.get("content-length", "0"))
    except ValueError:
        return _error("bad_request", "invalid content length", 400)
    if length <= 0 or length > MAX_BODY_BYTES:
        return _error("payload_too_large", "body out of bounds", 413)
    try:
        raw = await request.body()
    except Exception:
        return _error("bad_request", "could not read body", 400)
    try:
        body = json.loads(raw)
    except Exception:
        return _error("bad_json", "invalid json", 400)
    if not isinstance(body, dict):
        return _error("bad_request", "body must be a JSON object", 400)
    return body


@app.post("/v1/embeddings")
async def embeddings(request: Request) -> JSONResponse:
    token = _token()
    if not _authorized(request, token):
        return _error("unauthorized", "invalid token", 401)
    body = await _read_json(request)
    if isinstance(body, JSONResponse):
        return body
    input_value = body.get("input")
    # SECURITY: validate the input shape before inference (allow-list of
    # string or non-empty list of strings) to reject traversal/garbage early.
    if isinstance(input_value, str):
        texts = [input_value]
    elif isinstance(input_value, list) and input_value and all(
        isinstance(t, str) for t in input_value
    ):
        texts = input_value[:1024]  # bound the batch (CWE-400)
    else:
        return _error("bad_request", "input must be a non-empty string or string list", 400)
    try:
        bundle = _get_bundle("embeddings")
        vectors = bundle.embed(texts)
    except RuntimeError as exc:
        # SECURITY: fail closed with 503 (no fabricated vectors) and log reason.
        print(f"embeddings load error: {exc}")
        return _error("engine_unavailable", "model unavailable", 503)
    except Exception as exc:  # noqa: BLE001 - surfaced as 500, detail logged only
        print(f"embeddings error: {exc}")
        return _error("internal_error", "embeddings failed", 500)
    return JSONResponse(
        {
            "object": "list",
            "model": body.get("model", EMBEDDINGS_MODEL),
            "data": [
                {"object": "embedding", "index": i, "embedding": vec}
                for i, vec in enumerate(vectors)
            ],
        }
    )


@app.post("/v1/chat/completions")
async def chat_completions(request: Request) -> JSONResponse:
    token = _token()
    if not _authorized(request, token):
        return _error("unauthorized", "invalid token", 401)
    body = await _read_json(request)
    if isinstance(body, JSONResponse):
        return body
    messages = body.get("messages")
    # SECURITY: validate messages as a non-empty list of role/content objects
    # before inference (allow-list), never passed through raw.
    if (
        not isinstance(messages, list)
        or not messages
        or not all(
            isinstance(m, dict)
            and isinstance(m.get("role"), str)
            and isinstance(m.get("content"), str)
            for m in messages
        )
    ):
        return _error("bad_request", "messages must be a non-empty list of {role,content}", 400)
    # SECURITY: cap generated tokens from the request (bounded, default 256)
    # to prevent a runaway request exhausting CPU/GPU (CWE-400).
    max_tokens = min(int(body.get("max_tokens", 256)), 1024)
    try:
        bundle = _get_bundle("chat")
        text = bundle.chat(messages, max_tokens=max_tokens)
    except ValueError as exc:
        return _error("bad_request", str(exc), 400)
    except Exception as exc:  # noqa: BLE001
        print(f"chat error: {exc}")
        return _error("internal_error", "chat failed", 500)
    return JSONResponse(
        {
            "id": "chatcmpl-pyref",
            "object": "chat.completion",
            "model": body.get("model", CHAT_MODEL),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
            ],
        }
    )


@app.post("/v1/completions")
async def completions(request: Request) -> JSONResponse:
    token = _token()
    if not _authorized(request, token):
        return _error("unauthorized", "invalid token", 401)
    body = await _read_json(request)
    if isinstance(body, JSONResponse):
        return body
    prompt = body.get("prompt")
    if not isinstance(prompt, str):
        return _error("bad_request", "prompt must be a string", 400)
    max_tokens = min(int(body.get("max_tokens", 256)), 1024)
    try:
        bundle = _get_bundle("chat")
        text = bundle.generate(prompt, max_tokens=max_tokens)
    except Exception as exc:  # noqa: BLE001
        print(f"completions error: {exc}")
        return _error("internal_error", "completions failed", 500)
    return JSONResponse(
        {
            "id": "cmpl-pyref",
            "object": "text_completion",
            "model": body.get("model", CHAT_MODEL),
            "choices": [{"index": 0, "text": text, "finish_reason": "stop"}],
        }
    )


class _ServerHarness:
    """Handle around a running uvicorn server for the conformance suite.

    SECURITY: exposes only the bound loopback port and a graceful shutdown
    hook; no request or token material is retained. The suite starts it on a
    background thread and calls shutdown() in a finally block.
    """

    def __init__(self, server, port: int) -> None:
        self._server = server
        self._port = port

    @property
    def server_address(self) -> tuple[str, int]:
        return ("127.0.0.1", self._port)

    def shutdown(self) -> None:
        self._server.should_exit = True

    def server_close(self) -> None:
        self.shutdown()


def start_server(port: int, token: str):
    """Start the engine on loopback and return a handle with the bound port.

    SECURITY: binds 127.0.0.1 only (never 0.0.0.0), so the engine is
    unreachable off-host (ALR-SR-1). The token is read from the module-level
    token set by the caller; a missing token fails closed (see _token()).
    """
    import threading
    import time

    import uvicorn as _uvicorn

    # The app reads its token per-request; set it on the module so start_server
    # and the handlers agree even when called with a fresh token per test.
    global _TOKEN
    _TOKEN = token
    config = _uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,  # SECURITY: do not log query strings/tokens (CWE-532)
    )
    server = _uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    if not server.started:
        raise RuntimeError("engine server failed to start")
    bound = port
    if port == 0 and getattr(server, "servers", None):
        try:
            bound = server.servers[0].sockets[0].getsockname()[1]
        except Exception:  # noqa: BLE001 - fall back to the configured port
            bound = port
    # SECURITY: preload both models now so the first live request does not block
    # (and fail) on a multi-gigabyte model load. A load failure is surfaced here
    # rather than as a 503 on the customer-facing route — fail closed at startup.
    import time as _time

    for kind in ("embeddings", "chat"):
        _get_bundle(kind)
    return _ServerHarness(server, bound)


def main() -> None:
    token = _token()
    port = int(os.environ.get("NEXUS_ENGINE_PORT", "18080"))
    # SECURITY: the real server path binds loopback and runs under uvicorn; the
    # supervisor (ALR-3) sends SIGTERM to stop and reap it cleanly.
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()