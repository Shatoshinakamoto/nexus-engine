# Prompt cache-hit telemetry (NR-9)

## Overview

The native runtime already reuses the KV of a prompt's leading tokens from its **prefix cache** (RAM, disk,
picture prefixes, a late lookup, or an adopted concurrent flight) so a repeated prompt skips re-computing that
work. Until now the runtime reported only the *total* prompt token count (`prompt_eval_count`); it never told a
client how many of those tokens were served from the cache. Downstream, the P2P gateway's OpenAI **Responses** API
therefore hard-coded `usage.input_tokens_details.cached_tokens = 0` — a fabricated zero that hid a real,
measurable effect.

NR-9 exposes the genuine per-request cache-hit count end to end: the runtime measures how many prompt tokens came
from the prefix cache and reports it as `prompt_cache_hit_tokens`, so the gateway can surface a **real**
`cached_tokens` instead of a constant 0. When the prefix cache is off, misses, or the backend is upstream Ollama
(which does not report it), the value is `0` — honestly "nothing came from cache", never an invented number.

## How it works

```mermaid
flowchart LR
    A[prefix cache hit:<br/>RAM / disk / media /<br/>late lookup / flight adopt] -->|sets| B[GenSession.cached_prefix_tokens]
    B -->|finish| C[GenerationResult.cached_prompt_tokens]
    C --> D["/api/chat, /api/generate<br/>prompt_cache_hit_tokens + nexus_telemetry"]
    D --> E[P2P gateway node read]
    E --> F["Responses usage.input_tokens_details.cached_tokens"]
```

Key points:

- `GenSession.cached_prefix_tokens` is set **only** where cached KV is attached for *this* request's prompt, with
  `.max()` so it records the largest prefix actually served:
  1. session construction — the RAM/disk prefix match (`prefill_start`);
  2. `media_prefix_attach` — a whole-page, whole-picture image-prefix hit;
  3. the AR-02 **late lookup** in `prefill()` — a prefix another request finished just after this session was
     created;
  4. `start_from_kv` (MPX-10) — KV adopted from a concurrent prefix flight.
- Unlike `prefill_pos`, which advances through prefill to the whole prompt, `cached_prefix_tokens` never moves once
  set, so `finish()` reports the true cache-hit count.
- `GenerationResult.cached_prompt_tokens` is clamped to `prompt_tokens` (a cached prefix is always a prefix of the
  prompt) and defaults to `0` for backward compatibility with stored telemetry (`#[serde(default)]`).

## How it is secure

Threat model: this field is read-only telemetry derived from counts the engine already holds; it reveals no prompt
content and crosses no new trust boundary.

- **CWE-20 (input validation) / integer soundness:** the reported value is clamped to the prompt length in
  `finish()`; it is a count of this prompt's own leading tokens and can never describe other tokens.
- **CWE-200 (information exposure):** only an integer count is exposed — never cached text, keys, or other
  sessions' data. The prefix cache itself already matches by token ids / SHA-256 of picture rows and copies pages
  (CWE-345, CWE-362, CWE-664); NR-9 adds no new sharing.
- **No fabricated metrics (CISA Secure by Design — be honest):** replaces a hard-coded `0` with a measured value,
  and still reports `0` only when nothing was genuinely served from cache. Upstream Ollama backends, which do not
  report a cache-hit count, continue to yield `0`.
- `prompt_cache_hit_tokens` is an **additive** field: clients that do not know it ignore it, and it is absent from
  upstream Ollama responses, so no existing contract changes (NIST SSDF PW.4, backward-compatible API evolution).

Standards: NIST SSDF PW.4/PW.5; CWE-20, CWE-200; CISA Secure by Design (truthful telemetry).

## How to use it

`POST /api/chat` or `POST /api/generate` against the native runtime. The non-streamed body and the streamed final
event now include `prompt_cache_hit_tokens`, and `nexus_telemetry.cached_prompt_tokens` carries the same number:

```jsonc
{
  "model": "qwen3-0.6b",
  "message": { "role": "assistant", "content": "…" },
  "done": true,
  "prompt_eval_count": 512,
  "prompt_cache_hit_tokens": 448,   // 448 of the 512 prompt tokens were served from the prefix cache
  "eval_count": 64,
  "nexus_telemetry": { "cached_prompt_tokens": 448, "…": "…" }
}
```

The prefix cache must be on for a non-zero value (it is on by default for a loaded model unless the batching
scheduler owns the KV budget; see `engine::server_prefix_cache_default`). A fresh, never-seen prompt always reports
`0`.

## Dependencies

None added. Uses `serde`/`serde_json` already in the workspace.

## Limitations & known risks

- Non-zero only when the backend is the native NEXUS runtime. Upstream Ollama does not report a cache-hit count, so
  through such a backend the value stays `0` (honest "unknown/none").
- Counts tokens served from the KV **prefix** cache only; it does not count speculative-decoding savings or the
  `rewind` (MPX-11) prompt-edit path, which report their kept tokens to their own callers.
- A number alone is exposed; cache contents are never returned.

## Troubleshooting

- **Always 0:** the prefix cache is off (batching scheduler owns the KV budget, or `NEXUS_PREFIX_CACHE_MIB`/entries
  set to 0), the prompt is new, or the backend is upstream Ollama. Confirm with the `prefix_cache` block of the
  runtime status endpoint.
- **Lower than expected:** the cache serves whole pages and never the last prompt token, so the hit is page-aligned
  and at most `prompt_tokens - 1`.

## Test evidence

`crates/nexus-runtime/tests/runtime_integration.rs::prefix_sharing_reuses_pages_and_equals_cold_runs` asserts a
cold prompt reports `cached_prompt_tokens == 0` and a prompt sharing a 48-token (3-page) prefix reports exactly
`48`, matching the engine's own `prefix_cache_stats().reused_tokens`, and that the count never exceeds
`prompt_tokens`. Run: `cargo test -p nexus-runtime --test runtime_integration prefix_` (4/4 pass).
