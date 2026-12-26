# NEXUS Engine Protocol v1 (`ALR-1`)

Version: `1.0.0`
Schema: [`registry/schemas/engine-protocol-v1.schema.json`](../../registry/schemas/engine-protocol-v1.schema.json)
Reference engine: [`engines/python/server.py`](../../engines/python/server.py) (`ALR-5`)
Conformance suite: [`tests/engines/conformance_suite.py`](../../tests/engines/conformance_suite.py) (`ALR-4`)

## Transport & Security Rules (`ALR-SR-1`, `ALR-SR-4`, `ALR-SR-7`)
- Engines MUST bind strictly to loopback (`127.0.0.1` / `::1`).
- Engines MUST require `Authorization: Bearer <token>` on all `/v1/*` routes using constant-time comparison (`hmac.compare_digest` / `ring::constant_time`).
- Request bodies are bounded (`1 MiB` reference default; `4 MiB` max unless explicitly negotiated) and JSON-only (no pickle or code-executing loaders, `CWE-502`).
- Unknown routes and malformed payloads MUST return fixed JSON error envelopes (`errorEnvelope`, `CWE-209`).

## Endpoints

| Method | Path | Auth | Request `$def` | Response `$def` |
|---|---|---|---|---|
| `GET` | `/health` | none | — | `healthResponse` |
| `GET` | `/v1/nexus/engine/info` | Bearer | — | `engineInfoResponse` |
| `POST` | `/v1/chat/completions` | Bearer | `chatCompletionsRequest` | `chatCompletionsResponse` |
| `POST` | `/v1/completions` | Bearer | `completionsRequest` | `completionsResponse` |
| `POST` | `/v1/embeddings` | Bearer | `embeddingsRequest` | `embeddingsResponse` |

## Standard Error Codes
- `400 bad_request` / `bad_json`: invalid `Content-Length` or malformed JSON body.
- `401 unauthorized`: missing or mismatched Bearer token.
- `404 not_found`: unknown route.
- `413 payload_too_large`: body empty or exceeds engine cap.
