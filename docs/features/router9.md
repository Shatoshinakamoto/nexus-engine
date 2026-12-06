# 9router routing in NEXUS (`nexus-router9`, Experimental)

Status: **Experimental, opt-in** (2026-12-06). Off unless `NEXUS_ROUTER9=1` is set for `nexus-proxy`, or the
stand-alone `nexus-router9` binary is started. The existing desktop **Router** tab is unchanged; the new
**9router** tab (Engine group) drives this router.

## 1. Overview

[9router](https://github.com/decolua/9router) (MIT, decolua and contributors) is a model router: clients such as
Claude Code, Hermes Agent or any OpenAI client point at one address, and 9router sends each request to a
provider or to a *combo* (a named group of models with a routing strategy: fallback, round robin, smart switch,
fusion). NEXUS ports these capabilities into Rust as the `nexus-router9` crate, served at `/r9` on `nexus-proxy`
or on its own port, and fixes the problems people hit when 9router fronts **local Ollama models**:

| Problem seen with 9router v0.5.128 | Root cause (reproduced, see Test evidence) | What NEXUS does |
|---|---|---|
| Claude Code and Hermes "fail every prompt" with local models | 9router sends no `num_ctx`; Ollama uses its default window (4096 when VRAM < 24 GB), so a 10,700-token Claude Code prompt or 13,400-token Hermes prompt is **cut to 2,050 tokens**. The model never sees the tools or the system prompt. | Sizes `num_ctx` per request from the prompt (rounded up to 4096, at least `min_num_ctx`, at most `max_num_ctx` and the model's trained length). A prompt that still does not fit goes to the next member; it is **never truncated**. |
| Models load, stop, load, stop, with no status | 9router aborts a request when response headers take over 60 s. Ollama only sends headers after the model loads and the prompt is read, so a cold big model is aborted, retried 4 times, the account is locked 30 s and the next combo member loads (evicting the first). One client waited 6 min 40 s and got an error. | An explicit **preload** with its own `load_timeout_s` (default 900 s), one load at a time per Ollama server, `keep_alive` 30 min, separate first-token and stall timeouts, and **heartbeats** to the client while it waits. |
| Round robin over local models reloads every request | Round robin rotates to a model that is not in memory; with one model fitting, every request swaps. | Round robin rotates only among **loaded** local models (`local_round_robin_warm_only`); a `warm-first` strategy prefers loaded models. |
| Smart switch does nothing on local-only setups | 9router's smart mode asks a hosted router model by default; without it it silently falls back to list order. | Local heuristic classifier from what the request needs (tools, pictures, code, length, reasoning) and member tags, with session stickiness and a confidence threshold. No network call. |
| Hermes runs, then answers nonsense | 9router reports `context_length` 262,144 in `/v1/models` for every model, so Hermes (needs ≥ 64K) starts, then Ollama cuts the prompt. | `/v1/models` reports the real servable context (the smaller of `max_num_ctx` and the model's trained length). |

NEXUS additions beyond 9router: capability switching from Ollama's own model facts (a request with tools skips
members without the `tools` capability, pictures need `vision`), fallback on an empty answer before anything was
sent to the client, a live status ring with the phase and the reason for each fallback, honest context lengths,
and tool-call rescue for small local models that write a tool call as JSON text.

## 2. How it works

```mermaid
flowchart LR
  C[Client: Claude Code / Hermes / OpenAI SDK] -->|/v1/messages or /v1/chat/completions| A[client auth\nNEXUS_ROUTER9_KEY]
  A --> R[resolve model: combo, provider/model, alias, default]
  R --> O[order members: strategy + needs + loaded models]
  O --> T{try member}
  T -->|Ollama| P[ctx plan: num_ctx from prompt\ncapabilities check]
  P --> L[preload under per-server gate\nheartbeats while loading]
  L --> U[/api/chat stream/]
  T -->|OpenAI / Anthropic| U2[/chat/completions or /messages/]
  U --> B[buffer until real content\nfirst-token + stall timeouts]
  U2 --> B
  B -->|empty / timeout / error before commit| T
  B -->|content| S[translate + stream to client]
  O -.-> F[fusion: panel then judge]
  S --> ST[(status ring /api/status)]
```

Components (`crates/nexus-router9/src/`):

| File | Role |
|---|---|
| `config.rs` | Config types, defaults, validation (`key_env` names only, URL checks, size caps), alias lookup. |
| `translate.rs` | Anthropic Messages ⇄ internal (OpenAI shape) ⇄ Ollama `/api/chat`, streaming parsers, SSE encoder with heartbeats, tool-call rescue. |
| `ollama.rs` | `/api/ps`, `/api/show` (cached 5 min), token estimate, `plan_ctx`, preload. |
| `strategy.rs` | Fallback, round robin (warm-only for local), smart (tags + needs + stickiness), fusion order, warm-first. |
| `upstream.rs` | Opens the provider stream, reads the API key from the named environment variable at call time. |
| `status.rs` | Bounded status ring and counters, cleaned text (no control characters). |
| `server.rs` | axum routes, auth, resolve, dispatch, attempts, fusion, streaming. |
| `bin/nexus-router9.rs` | Stand-alone server. |

Endpoints (prefix `/r9` when nested in `nexus-proxy`):

| Method and path | Purpose | Auth |
|---|---|---|
| `GET /health` | Liveness | none |
| `POST /v1/chat/completions` | OpenAI clients (Hermes, OpenAI SDKs) | client key if set |
| `POST /v1/messages`, `POST /v1/messages/count_tokens` | Anthropic clients (Claude Code) | client key if set |
| `GET /v1/models` | Combos, aliases and provider models with honest context lengths | client key if set |
| `GET /api/status` | Active and recent requests, phases, attempts, loaded models, counters | management |
| `GET/PUT/POST /api/config` | Read or replace the config (atomic write) | management |
| `GET /api/providers` | The provider catalogue ([registry](../files/router9-providers.md)) | management |

Context sizing: `need = estimate(prompt) + max_tokens`; `num_ctx = round_up(max(need, min_num_ctx), 4096)`; if a
loaded copy already has a larger window it is reused (no reload). If `need` exceeds
`min(max_num_ctx, trained length)` the member is skipped with reason `too big for this model`.

## 3. How it is secure

Threat model (STRIDE): clients on the machine or network send prompts (untrusted); the config names upstream
URLs and key variables (person-controlled, changed from the desktop through an approval dialog); upstream model
output is untrusted text; status text is shown in the UI.

| Control | Detail | Standard |
|---|---|---|
| Off by default | `/r9` returns 404 `router9_off` unless `NEXUS_ROUTER9=1`; a bad config keeps it off (fail closed). | NIST CM-7, SSDF PW.9 |
| Loopback bind | The binary binds `127.0.0.1`; any other address needs `NEXUS_ROUTER9_KEY` of at least 16 characters. | NIST SC-7, AC-3 |
| Client key | Optional `NEXUS_ROUTER9_KEY` (Bearer or `x-api-key`), constant-time compare. | ASVS V2, CWE-208 |
| Management calls | Cross-origin requests refused unless the Origin is localhost/Tauri; `NEXUS_MANAGEMENT_TOKEN` required when set. Desktop saves go through the native approval dialog that lists every provider URL as Local or Remote. | CWE-352, CWE-862, NIST AC-6 |
| No secrets in config | `key_env` must be an UPPERCASE environment variable *name*; keys are read at call time and never stored, logged or returned (`/api/config` returns only `key_env_set: true/false`). | CWE-798, CWE-312, CWE-532 |
| URL validation | Provider URLs: `http`/`https` only, no userinfo, no `{placeholder}`, no spaces. | CWE-918 (partial, see §6) |
| Size caps | Config 1 MiB, 128 providers/combos/aliases, 32 members, 512-char strings, request body 24 MiB, stream line 4 MiB, status ring 200, session table 4096 (2 h TTL), model metadata 4 MiB. | CWE-400, CWE-770 |
| Timeouts | Load, first-token and stall timeouts on every upstream; heartbeats never hold resources past them. | CWE-400 |
| Log injection | Status and heartbeat text strip control characters and are capped at 200 characters. | CWE-117 |
| Tool-call rescue | Only for tools the client offered in that request, only when the whole answer is one JSON object with an object `arguments`; otherwise text is passed through unchanged. The client still runs (and asks about) the tool. | OWASP LLM06, CWE-20 |
| Atomic config writes | Temp file + rename, so a crash never leaves half a config. | CWE-367 (partial) |
| IDs | Request and tool-call ids from the OS CSPRNG (`getrandom`). | CWE-338 |
| Excluded providers | OAuth-login, web-cookie and client-impersonation providers from 9router are not ported. | ToS / CWE-287 |

## 4. How to use it

Inside NEXUS Desktop: open **9router** (Engine group). Turn the endpoint on by starting the proxy with
`NEXUS_ROUTER9=1`; the tab shows Live (requests, phases, loaded models, test prompt), Combos, Providers
(catalogue of 68), Clients & aliases (setup snippets) and Settings. Saving asks for approval.

Stand-alone:

```bash
# Print a default config, edit it, then start on 127.0.0.1:20129.
nexus-router9 --print-default-config > ~/.nexus/router9.json
nexus-router9 --config ~/.nexus/router9.json
```

Example config with a local fallback combo (see [config reference](../configuration/router9-json.md)):

```json
{
  "providers": [{"id": "ollama-local", "format": "ollama", "base_url": "http://127.0.0.1:11434"}],
  "combos": [{"name": "local", "strategy": "fallback",
              "models": ["ollama-local/qwen3:8b", "ollama-local/qwen3:1.7b"]}],
  "aliases": {"claude-*": "local"},
  "default_model": "local",
  "settings": {"max_num_ctx": 32768}
}
```

Claude Code (all Claude model names go to the `local` combo through the alias):

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:11435/r9 ANTHROPIC_AUTH_TOKEN=unused claude
```

Hermes Agent (`~/.hermes/config.yaml`): `model: {provider: custom, base_url: http://127.0.0.1:11435/r9/v1,
default: local, api_key: unused}`. Hermes refuses models under 64K context, so set `max_num_ctx` to 65536 and use
models trained for at least 64K (for example llama3.2, qwen3 with 40K is refused).

Watch a request: `curl -s http://127.0.0.1:20129/api/status`.

## 5. Dependencies

No new third-party crates. Uses workspace pins already in `Cargo.lock`: `axum` 0.7, `tokio`, `reqwest` 0.12
(rustls), `futures-util`, `serde`/`serde_json`, `clap`, `getrandom`. CVE check 2026-12-06: `cargo audit` is not
installed in the cloud box; no new packages were added, so the dependency surface is unchanged from the last
audited lockfile. Run `cargo audit` on the PC to confirm.

## 6. Limitations & known risks

- Provider URLs are not restricted to public addresses: a person can point a provider at any host (that is how
  local servers work). Changing the config is person-only (approval dialog, management token).
- Token counts are estimates (characters / 3.2); a prompt very near the limit can still be refused by Ollama.
- Fusion panel attempts are not listed per member in the status ring; fusion of local models runs one after another.
- The OpenAI response `model` field shows the model the client asked for.
- Small models (≤ 3B) often write tool calls as text or malformed JSON; rescue handles only well-formed single
  calls. Use 7B+ models for agents.
- OAuth/subscription providers from 9router are intentionally not ported.
- Real vendor clouds were not exercised; only local Ollama with real Claude Code and Hermes.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `/r9/...` returns 404 `router9_off` | Start `nexus-proxy` with `NEXUS_ROUTER9=1`; the body shows a config error if the file is bad. |
| 401 `missing or wrong router key` | Send `Authorization: Bearer $NEXUS_ROUTER9_KEY` or `x-api-key`. |
| Request fails with `too big for this model` | Raise `max_num_ctx` (memory permitting) or add a member with a longer context. |
| Long silence before the first token | Check `/api/status` phase: `loading` (cold model) or `waiting for first token` (prefill of a long prompt on CPU). |
| Hermes says the context is too small | Set `max_num_ctx` ≥ 65536 and use a model trained for ≥ 64K. |
| `model not installed` | `ollama pull <model>`; cloud-only Ollama entries (no local weights) are skipped. |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`070559Z_router9_311e1e0`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0/RUN.md) | Unit tests (router9, proxy, core parity, UI) | pass |
| [`-2`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-2/RUN.md) | Claude Code 2.1.337 A/B, qwen3:1.7b | 9router fail (2,050 tokens), NEXUS pass |
| [`-3`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-3/RUN.md) | Slow load (75 s) A/B | 9router error after 6 min 40 s, NEXUS done at 77 s |
| [`-4`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-4/RUN.md) | Round robin A/B | 9router 6 loads, NEXUS 1 |
| [`-5`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-5/RUN.md) | Fusion, smart, warm-first, `/r9` nest | pass |
| [`-6`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-6/RUN.md) | Hermes 0.19.0 A/B | partial: 3B passes only via NEXUS; 1B fails on both (model quality) |
