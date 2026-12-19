# NEXUS Engine Protocol v1 (`ALR-1`)

Version: `1.0.0`

## Transport & Security Rules (`ALR-SR-1`, `ALR-SR-7`)
- Engines MUST bind to loopback (`127.0.0.1` / `::1`) only.
- Engines MUST require `Authorization: Bearer <token>` on all `/v1/*` routes using a constant-time comparison (`hmac.compare_digest` / `ring::constant_time`).
- Request bodies are capped (default `4 MiB`); unknown endpoints return fixed JSON error envelopes (`CWE-209`).

## Endpoints
- `GET /health` -> `200 OK` `{ "status": "ok", "protocol": "nexus-engine-v1" }`
- `GET /v1/nexus/engine/info` -> `200 OK` `{ "name": str, "language": str, "version": str, "devices": [str], "model_formats": [str], "capabilities": { "streaming": bool, "mid_prompt_injection": bool, "images": bool, "audio": bool } }`
- `POST /v1/chat/completions` -> OpenAI-compatible chat completion response
- `POST /v1/completions` -> OpenAI-compatible text completion response
- `POST /v1/embeddings` -> OpenAI-compatible embedding response
- Error envelope: `{ "error": { "code": str, "message": str } }`
