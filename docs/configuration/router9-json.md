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
| `aliases` | object | `{}` | ≤ 128 | no | Client model name (exact, or prefix ending in `*`) → combo or `provider/model`. E.g. `"claude-*": "local"` for Claude Code. Longest prefix wins; up to 3 hops. |
| `default_model` | string | none | combo or `provider/model` | no | Used when nothing matches. |
| `settings` | object | see below | — | no | Router behaviour. |

## `providers[]`

| Key | Type | Default | Allowed | Required | Description / security |
|---|---|---|---|---|---|
| `id` | string | — | letters, digits, `-` `_` `.` `:`, ≤ 512, unique | yes | Model prefix `<id>/<model>`. |
| `format` | string | — | `ollama`, `openai`, `anthropic` | yes | Wire format. `ollama` enables context sizing, preload and load status. |
| `base_url` | string | — | `http`/`https`, no userinfo, no `{…}`, no spaces | yes | Server address without the endpoint path. Use `https` for anything not on this machine (NIST SC-8). Pointing at an internal host is possible by design (local servers); see feature §6. |
| `key_env` | string | none | UPPERCASE env var name `[A-Z0-9_]`, ≤ 128 | no | Variable holding the API key; never the key (CWE-798). |
| `enabled` | bool | `true` | — | no | Disabled providers are skipped. |

## `combos[]`

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `name` | string | — | letters, digits, `-` `_` `.` `:`, unique | yes | Model name clients send. |
| `strategy` | string | — | `fallback`, `round-robin`, `smart`, `fusion`, `warm-first` | yes | How members are ordered. |
| `models` | array | — | 1..32 of `"provider/model"` or `{"model": "...", "tags": [...]}` (≤ 16 tags) | yes | Members. Tags for smart: `code`, `chat`, `vision`, `long`, `fast`, `reasoning`, `tools`. |
| `sticky_limit` | int | 1 | ≥ 1 | no | Round robin: requests per member before rotating. |
| `smart.policy` | string | `smart` | `smart`, `strict`, `per-turn` | no | Stickiness per session. |
| `smart.threshold` | number | 0.8 | 0..1 | no | Confidence needed to switch model mid-session. |
| `judge` | string | first member | `provider/model` | no | Fusion judge. |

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

Timeouts and `heartbeat_s` are clamped by `Config::clamped()`; the other ranges are refused by `Config::validate()` (`crates/nexus-router9/src/config.rs`). Values that look like keys in `key_env` are refused.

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
  "settings": {"max_num_ctx": 65536, "keep_alive": "30m"}
}
```
