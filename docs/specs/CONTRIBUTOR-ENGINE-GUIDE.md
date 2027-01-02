# Contributor Guide: Alternative Engines (`ALR-12`)

> **Status note (truthful):** The Alternative Language Runtimes plan ([`ALTERNATIVE-RUNTIMES-PLAN.md`](../roadmap/ALTERNATIVE-RUNTIMES-PLAN.md)) remains **deferred by the owner (2026-12-02)** except for `ALR-2` (proxy multi-engine registration). This guide documents the existing Engine Protocol v1 contract, the reference Python engine, and the upgraded `ALR-4` conformance runner so contributors can test or prototype engines without waiting for supervisor/UI automation. Per `ALR-D7`, **alternative-engine results never count as evidence for the native Rust runtime.**

## 1. Related Specs & Files

- Protocol overview: [`engine-protocol-v1.md`](engine-protocol-v1.md)
- JSON Schema: [`engine-protocol-v1.schema.json`](engine-protocol-v1.schema.json)
- Reference Python engine: [`engines/python/server.py`](../../engines/python/server.py)
- Conformance suite: [`tests/engines/conformance_suite.py`](../../tests/engines/conformance_suite.py)
- Supervisor launch allow-list checker (library only, no caller yet): [`crates/nexus-runtime/src/engine_allowlist.rs`](../../crates/nexus-runtime/src/engine_allowlist.rs)

> **Known schema note:** `engine-protocol-v1.schema.json` marks `ok: boolean` required on `/health`, while `engines/python/server.py` currently returns `{"status": "ok", "protocol": "nexus-engine-v1"}`. New engines SHOULD include `"ok": true, "protocol": "nexus-engine-v1"` until `ALR-1` is formally finalized; `conformance_suite.py --url` accepts either form.

## 2. Implementing an Engine Speaking Protocol v1

An out-of-process engine is any local executable serving HTTP on loopback with these routes:

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| `GET` | `/health` | none | Return `200` JSON with `protocol: "nexus-engine-v1"` and `ok: true`. |
| `GET` | `/v1/nexus/engine/info` | Bearer | Return `name`, `language`, `version`, `devices`, `model_formats`, and `capabilities` (`streaming`, `mid_prompt_injection`, `images`, `audio`). |
| `POST` | `/v1/chat/completions` | Bearer | OpenAI-compatible JSON response (and optional SSE `text/event-stream` ending with `data: [DONE]` when `stream: true`). |
| `POST` | `/v1/completions` | Bearer | OpenAI-compatible text completion response. |
| `POST` | `/v1/embeddings` | Bearer | OpenAI-compatible list of embedding vectors (`data[0].embedding`). |

All error responses (`400`, `401`, `404`, `413`, `5xx`) MUST return the fixed JSON envelope:

```json
{ "error": { "code": "bad_request", "message": "human-readable summary" } }
```

## 3. Mandatory Security Rules (`ALR-SR-1` .. `ALR-SR-8`)

1. **Loopback only (`ALR-SR-1`, `CWE-306`):** Bind strictly to `127.0.0.1` or `::1` on an operator/supervisor-assigned port. Never bind `0.0.0.0`.
2. **Per-start Bearer auth (`ALR-SR-1`):** Accept a CSPRNG bearer token via environment/handoff (never log it). Require `Authorization: Bearer <token>` on every `/v1/*` route using constant-time comparison (`hmac.compare_digest` in Python, `ring::constant_time` in Rust).
3. **Least privilege (`ALR-SR-2`):** Run as a normal user without admin privileges and with no outbound network access beyond loopback where the OS supports isolation.
4. **No pickle or arbitrary code loaders (`ALR-SR-4`, `CWE-502`):** Load `safetensors` or `GGUF` only; if PyTorch is ever used, pass `weights_only=True` and keep `trust_remote_code` off by default.
5. **Bounded JSON payloads (`ALR-SR-7`, `CWE-400`):** Enforce a hard request body limit (`1 MiB` reference default; `4 MiB` max unless negotiated). Reject empty or oversized bodies with `413 payload_too_large` and malformed JSON with `400 bad_json`.
6. **Sanitized errors (`CWE-209`):** Never return stack traces, local file paths, tokens, or raw exception dumps in error bodies.
7. **Hash-verified dependencies (`ALR-SR-3`):** Python engines must pin dependencies with hashes (`pip install --require-hashes`) in an isolated venv; native plugins require signed binaries, ABI checks, and Rust-side file verification (`ALR-SR-5`, `ALR-SR-6`).
8. **GPU safety (`ALR-SR-8`):** Never allocate GPU memory or touch the display GPU without explicit user opt-in and memory-fraction caps.

## 4. Running the Conformance Suite (`ALR-4`)

Zero-arg self-test against the bundled Python reference engine:

```powershell
python -I tests/engines/conformance_suite.py
```

Testing an already-running engine on loopback:

```powershell
python -I tests/engines/conformance_suite.py `
  --url http://127.0.0.1:18080 `
  --token "$env:NEXUS_ENGINE_TOKEN" `
  --model my-model-id `
  --expect-language python
```

Add `--stream` when the engine advertises `"streaming": true` in `/v1/nexus/engine/info` to verify `text/event-stream` SSE framing through `data: [DONE]`. Add `--max-body-bytes <N>` if your engine negotiates a limit different from `1048576` bytes. Non-loopback URLs are refused by default so bearer tokens cannot leak off-host.

## 5. Benchmarking Fairly (`ALR-8`, `ALR-D7`)

When comparing an alternative engine against the native Rust runtime:

1. Use the **exact same model bytes**, prompt set, sampling parameters (temperature `0` / fixed seed for greedy parity), and hardware state.
2. Measure **cold** (first load / first token) and **warm** (steady-state decode) runs separately; verify host RAM stays above the `FLM-05` `1 GiB` floor.
3. Record engine name, version, language, device, quant format, and the explicit classification label (`native` vs `alternative`).
4. Archive raw results under `HistoryTest/` before citing numbers in roadmap docs.
5. Never cite an alternative-engine run as proof that the native Rust engine supports a feature or speed target.
