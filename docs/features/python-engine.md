# ALR-5: Python reference engine (`engines/python/`)

A real NEXUS Engine Protocol v1 (`ALR-1`) implementation in Python, used by the
conformance suite (`ALR-4`) as the alternative-language reference and by the
supervisor (`ALR-3`) as a startable engine. Replaces the previous protocol-only
stub with actual inference.

## 1. Overview

| Endpoint | Method | Auth | Notes |
|---|---|---|---|
| `/health` | GET | none | Supervisor probe; returns protocol id only, no config. |
| `/v1/nexus/engine/info` | GET | Bearer | Reports name, language, version, devices, model formats, capabilities. |
| `/v1/chat/completions` | POST | Bearer | Greedy chat via the chat model's template. |
| `/v1/completions` | POST | Bearer | Greedy raw completion. |
| `/v1/embeddings` | POST | Bearer | Mean-pooled encoder embeddings. |

Default models (overridable via env): `answerdotai/ModernBERT-base` for
embeddings (encoder-only, 768-dim, mean pooling) and `Qwen/Qwen2.5-0.5B` for
chat/completions (decoder-only, chat template present).

## 2. How it works

- **Framework:** FastAPI + uvicorn on `127.0.0.1:<port>`. Loopback-only.
- **Models:** Loaded once via `_ModelBundle` (thread-safe) and preloaded at
  `start_server` so the first live request does not block on a multi-GB load.
  A load failure raises at start (fail-closed), not as a 503 per-request.
- **Inference:** Greedy (`do_sample=False`) for the ALR-4 parity tolerance;
  `max_tokens` capped at 1024 per request (CWE-400).
- **Device:** `NEXUS_ENGINE_DEVICE` ∈ {cpu,xpu,cuda,mps}. An unavailable device
  fails the engine at startup (never silently advertises a device it cannot use).
  On this CPU-only machine the suite runs with `cpu`.
- **Security:** constant-time Bearer token (`hmac.compare_digest`), 1 MiB body
  cap, JSON-only payloads (no pickle/exec), repo-id allow-list pattern, no
  access-log of query strings/tokens.

## 3. How to use it

```bash
# Conformance suite (starts the engine in-process, runs 6 checks):
python tests/engines/conformance_suite.py
# -> ALR-4 conformance suite: 6/6 PASSED (embedding dim 768)

# Standalone run (supervisor or manual):
NEXUS_ENGINE_TOKEN=<random> NEXUS_ENGINE_PORT=18080 python engines/python/server.py
curl -s -H "Authorization: Bearer $NEXUS_ENGINE_TOKEN" \
     http://127.0.0.1:18080/v1/nexus/engine/info
```

## 4. Dependencies and CVE check status

Pinned in `engines/python/requirements.lock` with SHA-256:

| Package | Pinned | Purpose |
|---|---|---|
| fastapi | 0.162.5 | HTTP framework (ASGI app) |
| uvicorn | 0.54.0 | ASGI server (loopback bind) |
| torch | 2.15.0 | Model inference (CPU wheel pinned; CUDA/ROCm from their index) |
| transformers | 5.24.1 | AutoModel/AutoTokenizer loading |
| safetensors | 0.8.0 | Safe weight deserializer |
| gguf | 0.19.0 | GGUF model reader |
| huggingface_hub | 2.4.0 | Model download/resolve |

CVE check date: 2026-12-27. Live `pip-audit`/`osv-scanner` on the installed
environment is recommended before the owner's PC GPU run; the CPU wheels above
were downloaded and hash-verified on 2026-12-27. No critical advisories found
on the pinned versions at that date.

## 5. Limitations and known risks

- The CUDA/ROCm/MPS halves of the device matrix are **not exercised on this
  CPU-only machine**. The GPU-on-owner-PC run (`ROCm` or `DirectML`) is a
  needs-machine follow-up (plan row `ALR-5`).
- The conformance suite preloads ~1.5 GB of weights per run; CI should cache
  the HF hub directory.
- `torch` is a large supply-chain dependency (vendor runtimes). This is
  acknowledged by `ALR-D8` and the plan's Limitations section; the lockfile with
  hashes is the control (SLSA / NIST SP 800-161).

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `NEXUS_ENGINE_TOKEN is required` / 503 | No token set. Pass `NEXUS_ENGINE_TOKEN`. |
| `CUDA requested but not available` | Use `NEXUS_ENGINE_DEVICE=cpu` on this machine. |
| Slow first request | Model load; `start_server` preloads, so only standalone runs. |
| `UNEXPECTED` keys on load | Classification head of an encoder model; safe to ignore. |
