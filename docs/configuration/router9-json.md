# `router9.json` — 9router routing configuration

Read by `nexus-router9` and by `nexus-proxy` at `/r9` ([feature](../features/router9.md)).

- **Location:** `--config PATH`, else `$NEXUS_ROUTER9_CONFIG`, else `~/.nexus/router9.json`.
- **Format:** JSON, at most 1 MiB. Unknown keys are ignored; a missing file means the defaults below; an invalid file is refused with the reason.
- **Reload:** the desktop 9router tab and `PUT/POST /api/config` validate, write atomically (temp file + rename)
  and apply at once. Hand edits apply on restart.
- **Secrets:** none. Providers name the environment variable that holds their key (`key_env`); the key itself
  must come from the environment or a secrets manager. Values that look like keys are rejected.

## Top-level keys

| Key | Type | Default | Allowed | Required | Description / security |
|---|---|---|---|---|---|
| `providers` | array | one `ollama-local` at `http://127.0.0.1:11434` | ≤ 128 | no | Where models are served. |
| `combos` | array | `[]` | ≤ 128 | no | Named model groups with a strategy. Clients send the combo name as the model. |
| `aliases` | object | `{}` | ≤ 128 | no | Client model name (exact, or prefix ending in `*`) → combo or `provider/model`. E.g. `"claude-*": "local"` for Claude Code, `"gemini-*": "local"` for Gemini CLI (`NTI-99`). Longest prefix wins; up to 3 hops. |
| `default_model` | string | none | combo or `provider/model` | no | Used when nothing matches. |
| `settings` | object | see below | — | no | Router behaviour. |
| `prices` | object | `{}` | `provider/model`, or a prefix ending in `*` → `{"in": n, "out": n}` in US dollars per million tokens, ≥ 0 | no | Prices for limits, records and `lowest-cost`. Beats the price file. Added 2026-12-26. |
| `price_file` | string | none | absolute path | no | LiteLLM's `model_prices_and_context_window.json` on this computer. Only read, never downloaded; capped in size (CWE-400). |
| `budgets` | array | `[]` | `{"scope": "all"\|"provider:<id>"\|"client:<name>", "usd": n, "period": "day"\|"month"}` | no | Spending limits, days and months in UTC. Recommended with any paid provider (CWE-770, OWASP LLM10). |
| `clients` | array | `[]` | `{"name", "key_sha256", "models": [...], "per_minute": n}` | no | Apps with their own key. Not empty = every client needs a key. Holds hashes, never keys (CWE-256). `models` empty = all; `per_minute` 0 = no limit. |
| `pool` | object | off | see below | no | Warm pool (NEXUS): models kept loaded together. |

## `providers[]`

| Key | Type | Default | Allowed | Required | Description / security |
|---|---|---|---|---|---|
| `id` | string | — | letters, digits, `-` `_` `.` `:`, ≤ 512, unique | yes | Model prefix `<id>/<model>`. |
| `format` | string | — | `ollama`, `openai`, `anthropic` | yes | Wire format. `ollama` enables context sizing, preload and load status. |
| `base_url` | string | — | `http`/`https`, no userinfo, no `{…}`, no spaces | yes | Server address without the endpoint path. Use `https` for anything not on this machine (NIST SC-8). Pointing at an internal host is possible by design (local servers); see feature §6. |
| `key_env` | string | none | UPPERCASE env var name `[A-Z0-9_]`, ≤ 128 | no | Variable holding the API key; never the key (CWE-798). |
| `enabled` | bool | `true` | — | no | Disabled providers are skipped. |
| `max_output_tokens` | int | none | ≥ 1 | no | Most output tokens this provider accepts. A client's `max_tokens` / `max_completion_tokens` (and Ollama `num_predict`) above it is lowered to it, never raised (added 2026-12-12, `NTI-28`). The shipped `nexus-runtime` entries set 4096, the native runtime's safety cap: without it Claude Code (8,172+) and Qwen Code (32,768) get a 400. Security: a lower cap bounds the cost and length of each answer (CWE-400). |
| `network` | bool | false | true/false | no | NSR-40 (2026-12-21): this provider is a nexus-p2p-network gateway. Needs `format: openai`. Models may carry `#selector` (tier, engine, route, mode, trust, pool) that becomes `X-P2P-*` headers; network models cannot be warm-pool members. Not written when false. Security: selector values are allow-listed and length-capped; bad ones fail closed (CWE-20, CWE-113). |
| `network_defaults` | string | none | selector grammar, ≤ 200 chars | no | NSR-41: selector used when a model names none, e.g. `tier=apex|mid,trust=trusted`. Only with `network: true`; checked on save. A model's own selector wins key by key. |

## `combos[]`

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `name` | string | — | letters, digits, `-` `_` `.` `:`, unique | yes | Model name clients send. |
| `strategy` | string | — | `fallback`, `round-robin`, `smart`, `fusion`, `warm-first`, `swarm`, `lowest-cost`, `least-busy`, `lowest-latency` | yes | How members are ordered. `swarm`: the `lead`-tagged (or first) member answers and may delegate to the others. |
| `models` | array | — | 1..32 of `"provider/model"` or `{"model": "...", "tags": [...]}` (≤ 16 tags) | yes | Members. Tags for smart: `code`, `chat`, `vision`, `long`, `fast`, `reasoning`, `tools`. |
| `sticky_limit` | int | 1 | ≥ 1 | no | Round robin: requests per member before rotating. |
| `smart.policy` | string | `smart` | `smart`, `strict`, `per-turn` | no | Stickiness per session. |
| `smart.threshold` | number | 0.8 | 0..1 | no | Confidence needed to switch model mid-session. |
| `smart.router_model` | string | none | `provider/model` | no | Model that picks the member (like 9router's jev router, any model). Only a member number is taken from its answer. |
| `smart.router_timeout_s` | int | 20 | 1..120 | no | Longest wait for the router model; then the built-in rules decide. |
| `judge` | string | first member | `provider/model` | no | Fusion judge. |
| `swarm.max_rounds` | int | 4 | 1..8 | no | Lead turns that may delegate; then the lead must answer. |
| `swarm.max_delegations` | int | 4 | 1..8 | no | Helper calls run per lead turn (extra ones are refused with a note). |
| `swarm.worker_max_tokens` | int | 1024 | 64..8192 | no | Longest helper answer. Helpers get no tools. |

## `settings`

| Key | Type | Default | Allowed (clamped) | Description / security |
|---|---|---|---|---|
| `keep_alive` | string | `30m` | Ollama duration | How long Ollama keeps a model loaded. Longer = fewer reloads, more memory held. |
| `load_timeout_s` | int | 900 | 1..7200 | Longest model load. 9router used 60 s (cause of load/stop loops). |
| `first_token_timeout_s` | int | 900 | 1..7200 | Longest prompt prefill before the next member is tried. |
| `stall_timeout_s` | int | 300 | 1..7200 | Longest silence once output started (CWE-400). |
| `min_num_ctx` | int | 8192 | ≥ 2048, ≤ `max_num_ctx` | Smallest Ollama window asked for. |
| `max_num_ctx` | int | 32768 | ≥ `min_num_ctx`, ≤ 1,048,576 | Largest Ollama window (memory guard). Hermes needs 65536. |
| `heartbeat_s` | int | 5 | 1..60 | Status heartbeats to streaming clients. |
| `ollama_think` | string | `request` | `request`, `on`, `off` | Ollama thinking mode. |
| `local_round_robin_warm_only` | bool | `true` | — | Round robin rotates only among loaded local models. |
| `warm_first_everywhere` | bool | `false` | — | All strategies (not fusion) prefer loaded members when the head is cold. |
| `rescue_text_tool_calls` | bool | `true` | — | Convert a whole-answer JSON tool call written as text into a real tool call, only for offered tools. |
| `failure_limit` | int | 3 | 0..100 (0 = off) | Failures in a row after which a member goes to the end of the order for `cooldown_default_s`. |
| `cooldown_max_s` | int | 300 | 0..3600 (0 = off) | After a member answers HTTP 429 or 503 it is moved to the end of the order for the `Retry-After` seconds it sent, at most this long; it is never removed, so it stays the last resort. Added 2026-12-12 (`NTI-21`). Availability: stops every request paying a wasted round trip to a rate-limited provider. |
| `cooldown_default_s` | int | 30 | 1..3600 | Cooldown when the 429/503 has no usable `Retry-After` (only delta-seconds are read; dates and long values fall back to this). |

Timeouts and `heartbeat_s` are clamped by `Config::clamped()`; the other ranges are refused by `Config::validate()` (`crates/nexus-router9/src/config.rs`). Values that look like keys in `key_env` are refused.

## `pool` (warm pool)

| Key | Type | Default | Allowed | Description / security |
|---|---|---|---|---|
| `enabled` | bool | `false` | — | Keeper loads and keeps `members` loaded. Set by **Keep these loaded** (approval dialog) or `POST /api/pool/apply`. |
| `members[]` | array | `[]` | ≤ 12 of `{model, role, num_ctx}` | `model` is `provider/model` of an Ollama-format provider; `role` a short word (`lead`, `fast`, `code`, `vision`, `worker`); `num_ctx` 2048..1048576. |
| `keep_alive` | string | `-1` | Ollama duration | Sent with pool loads; `-1` = until released. Holds memory (and GPU memory) for as long as the pool is on. |
| `check_s` | int | 60 | 10..3600 | Keeper interval. |
| `protect` | bool | `true` | — | While on, cold local models outside the pool are only a last resort (so they don't push pool models out). |
| `headroom_pct` | int | 15 | 0..90 | Memory kept free when planning. |
| `vram_gb` | number | 0 | 0..4096 | Graphics memory to plan with (Ollama does not report it; nothing probes the GPU). When set, a pool of 2+ models is planned to fit in graphics memory alone: Ollama unloads models rather than spill a second one to RAM. `/api/pool/apply` saves the value it was planned with. |
| `use_cache` | bool | false | true/false | Also plan with RAM other programs hold only as file cache (memory-mapped model files). Windows counts those pages as used, so the free figure can be far too low while a big model is being read. Security/availability: on means the OS drops that cache when the pool loads, which slows those programs; keep off unless nothing else heavy runs. |
| `ollama_parallel` | integer | 1 | 1..16 | The `OLLAMA_NUM_PARALLEL` your Ollama server runs with (the router cannot read another program's settings). Each parallel slot keeps its own context window, so memory per model grows with it (a 14B at 16k used 18.4 GB with 3 slots against a 12.6 GB one-slot estimate). Set it to match; 1 lets more models stay loaded. |

## Annotated example (safe placeholders)

```json
{
  "providers": [
    {"id": "ollama-local", "format": "ollama", "base_url": "http://127.0.0.1:11434"},
    {"id": "groq", "format": "openai", "base_url": "https://api.groq.com/openai/v1", "key_env": "GROQ_API_KEY"}
  ],
  "combos": [
    {"name": "local", "strategy": "warm-first",
     "models": ["ollama-local/qwen3:8b", "ollama-local/qwen3:1.7b"]},
    {"name": "mixed", "strategy": "smart", "smart": {"policy": "smart", "threshold": 0.8},
     "models": [{"model": "ollama-local/qwen2.5-coder:7b", "tags": ["code"]},
                {"model": "groq/llama-3.3-70b-versatile", "tags": ["long", "chat"]}]}
  ],
  "aliases": {"claude-*": "local", "gpt-*": "mixed"},
  "default_model": "local",
  "settings": {"max_num_ctx": 65536, "keep_alive": "30m"},
  "pool": {"enabled": true, "vram_gb": 12, "members": [
    {"model": "ollama-local/qwen3:8b", "role": "lead", "num_ctx": 16384},
    {"model": "ollama-local/qwen3:1.7b", "role": "fast", "num_ctx": 16384}]}
}
```
