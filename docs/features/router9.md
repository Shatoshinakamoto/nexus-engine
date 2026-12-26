# 9router routing in NEXUS (`nexus-router9`, Experimental)

Status: **Experimental, opt-in** (2026-12-06). Off unless `nexus-proxy` runs with `--router9` (or `NEXUS_ROUTER9=1`), or
the stand-alone `nexus-router9` binary is started. In NEXUS Desktop the switch is **Settings › Services › NEXUS Proxy ›
9router endpoint**. The existing desktop **Router** tab is unchanged; the new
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

### 1a. Warm pool, router model, swarm and the setup benchmark (NEXUS additions, 2026-12-06)

For people with several local models (owner request 2026-12-06): instead of 9router's "load when asked, unload
later" behaviour, NEXUS can keep a **planned set of models loaded together** and orchestrate them.

- **Warm pool** (`pool.rs`): reads this computer's memory (RAM; graphics memory is a number the person enters
  because Ollama does not report it), reads each installed model's size, layers and KV width from Ollama, and
  plans which models fit together with their context windows: as many as the person asks for ("models loaded at
  once"), or the best number when they leave it at 0. Each model gets a role (`lead` = biggest, `fast` = small
  helper/router, `code`, `vision`, `worker`). Benchmark results, when present, change which models are picked.
  Applying a plan turns on the **keeper**, which loads the members with `keep_alive -1`, checks `/api/ps` every
  `check_s`, reloads a member Ollama dropped, and parks a member dropped 3 times (with a warning that
  `OLLAMA_MAX_LOADED_MODELS` or memory is too low). While the pool is on, requests to a pool model reuse the
  window it was loaded with (a different `num_ctx` makes Ollama reload), and a cold local model outside the pool
  is only used as the last resort (`protect`), so the pool is not pushed out of memory.
- **Router model for smart switch** (`smart.router_model`): 9router's smart mode asks a hosted "System One"
  classifier (`oc/jev-1.13-free` by default), which local-only setups cannot use. NEXUS asks any configured model
  instead, typically a small warm pool model, with the member list (tags, tools, pictures, loaded or not) and the
  last user message as fenced data, and takes only a member number and a confidence from its JSON answer. Below
  the combo's threshold, or on timeout (`router_timeout_s`), the built-in rules decide.
- **Swarm strategy** (`strategy: swarm`): the `lead` member (or the first) answers; the router offers it a
  `nexus_delegate` tool listing the other members. When the lead calls it, the router runs the sub-tasks on those
  helpers (in parallel, no tools, task text only), returns their answers to the lead fenced as data, and repeats
  up to `max_rounds`; then the lead's final answer (text and any client tool calls) goes to the client. With all
  members in the warm pool nothing loads during a request. If the lead fails, the helpers are tried as plain
  fallbacks.
- **Setup benchmark** (`bench.rs`, "Warm pool & benchmark" tab): tests each chosen local model alone on six fixed
  tasks with checkable answers (exact instruction, arithmetic, reading code, JSON extraction, a real tool call, one
  fact in ~5k tokens), then loads the planned pool together and has every member answer at once (do they all stay
  loaded? any reload?), then compares **lead alone / swarm / smallest alone** on two multi-part tasks. Every task
  says whether the model or setup **could** or **couldn't** complete it, with the reason (wrong number, no tool
  call, timeout, ...). The report recommends the best single model for agents, the best setup, and a pool the
  person can apply with one click. Reports are saved in `<config dir>/router9-bench/`.
- **NEXUS Engine and auto-fill**: the Providers section scans the usual local ports (NEXUS runtime 11436 and proxy
  11435, Ollama 11434, LM Studio 1234, llama.cpp 8080, vLLM 8000) and offers each running server with its model
  list; **List models** fills the combo member pickers from any configured provider (Ollama tags or OpenAI /
  Anthropic `/models` with the key from its variable). The NEXUS runtime is added in Ollama format (it serves the
  Ollama API), so it gets context sizing, preload, load status and the warm pool too; an OpenAI-format entry
  (`nexus-runtime-openai`) is in the catalogue as well.

### 1b. P2P network provider (NSR-40..42, 2026-12-21)

A provider with `"network": true` is a **nexus-p2p-network gateway** (OpenAI format; catalogue entry `nexus-p2p`,
`http://127.0.0.1:8080/v1`, key from `NEXUS_P2P_API_KEY`). Its models may carry a selector after `#` that says where
on the network the request runs: `nexus-p2p/qwen2.5:7b#tier=apex|mid,engine=nexus-native,trust=trusted`,
`…#route=climb-up`, `…#distributed`. Keys: `tier` (1–8 names), `engine` (auto, ollama, nexus, nexus-proxy,
nexus-native, nexus-slice, mixed), `route` (climb-up, climb-down), `mode` (climb, tiered), `trust` (public, trusted,
private), `pool=distributed`. `src/p2p.rs` turns it into the gateway's `X-P2P-Engine-Policy`, `X-P2P-Mode`,
`X-P2P-Trust`, `X-P2P-Cluster` and `X-P2P-Route` (`custom:TIER[/lane],…` for tiers) headers and sends the bare model
name. `network_defaults` on the provider is used when a model names no selector; the model's own selector wins key by
key. The warm pool refuses network models (nothing loads on this computer); the setup benchmark can score up to 6
network models on the same single tasks (`network_models`). This tab only sends free requests; paid network use is in
the separate 9Router app (Network Wallet). Own code: nothing is shared with the 9Router fork (owner rule 2026-12-19).

### 1c. Prices, limits, app keys and new orders (ECO-REF-06..11, 2026-12-26)

Ideas from [LiteLLM](https://github.com/BerriAI/litellm) (MIT part only), own code:

- **Prices** per model, typed in or read from LiteLLM's public price file that you downloaded. The router never downloads it.
- **Spending limits** per day or month for everything, one provider or one app. When a limit is reached, paid models are refused
  and free models on this computer go on. A paid model with no known price is refused while a limit applies to it.
- **A key per app**, with its own models and requests per minute. Make one in the desktop's 9router tab or with
  `nexus-router9 --new-key APP`. Once one app has a key, every program needs one.
- **New orders** for a combo: `lowest-cost`, `least-busy`, `lowest-latency`. Members with a window too small for the prompt go last.
- **Rest after failures:** a member that failed `failure_limit` times in a row goes to the end of the order for a short time.
- **Desktop:** 9router tab > Spending shows calls, tokens and cost per app and model. `GET /api/spend` gives the same as JSON.

Limits count what this router sees. Your provider's invoice is what you pay.

Evidence: [all tests of the three crates](../../HistoryTest/runs/2026-12-26_141423Z_proxy_d6c051d/RUN.md).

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
| `upstream.rs` | Opens the provider stream, reads the API key from the named environment variable at call time; reads `Retry-After` on 429/503, trims output-token requests to the provider's `max_output_tokens` and hands the client's thinking budget on (`BML-11`, see below). |
| `responses.rs` | OpenAI Responses API ⇄ internal chat, and the Responses SSE event encoder (`NTI-28`). |
| `gemini.rs` | Gemini API (`generateContent`, `streamGenerateContent`, `countTokens`) ⇄ internal chat, and the Gemini SSE chunk encoder (`NTI-99`). |
| `status.rs` | Bounded status ring and counters, cleaned text (no control characters). |
| `server.rs` | axum routes, auth, resolve, dispatch, attempts, fusion, streaming. |
| `bin/nexus-router9.rs` | Stand-alone server. |

Endpoints (prefix `/r9` when nested in `nexus-proxy`):

| Method and path | Purpose | Auth |
|---|---|---|
| `GET /health` | Liveness | none |
| `POST /v1/chat/completions` | OpenAI clients (Hermes, OpenAI SDKs) | client key if set |
| `POST /v1/messages`, `POST /v1/messages/count_tokens` | Anthropic clients (Claude Code) | client key if set |
| `POST /v1/responses` | OpenAI Responses clients (Codex CLI), streaming and not; items mapped to chat, function tools kept, other tool kinds dropped with a status note (added 2026-12-12, `NTI-28`) | client key if set |
| `POST /v1beta/models/{model}:streamGenerateContent`, `:generateContent`, `:countTokens` | Gemini API clients (Gemini CLI), streaming (`data:` chunks) and not; `functionDeclarations` kept, hosted tools (Google Search, code execution, URL context) and image/file parts dropped with a status note; `countTokens` is the router's estimate (added 2026-12-13, `NTI-99`) | client key if set (also read from `x-goog-api-key`) |
| `GET /v1/models` | Combos, aliases and provider models with honest context lengths | client key if set |
| `GET /api/status` | Active and recent requests, phases, attempts, loaded models, counters | management |
| `GET/PUT/POST /api/config` | Read or replace the config (atomic write) | management |
| `GET /api/providers` | The provider catalogue ([registry](../files/router9-providers.md)) | management |
| `GET /api/discover` | Which known local servers (fixed loopback ports) are running, with their models | management |
| `GET /api/models?provider=<id>` | Model list of one configured provider (auto-fill) | management |
| `GET /api/pool` | Pool settings, keeper state per member, this computer's memory | management |
| `POST /api/pool/plan` | Plan a pool: `{target, num_ctx, models, vram_gb, use_cache}` (loads nothing) | management |
| `POST /api/pool/apply` | Turn the pool on: `{members, combo}` (desktop: approval dialog) | management |
| `POST /api/pool/release` | Turn the pool off and unload its models (desktop: approval dialog) | management |
| `GET /api/bench`, `POST /api/bench/start`, `POST /api/bench/stop` | Setup benchmark progress/report, start (`confirm_gpu: true` required; desktop: approval dialog), stop | management |

Context sizing: `need = estimate(prompt) + max_tokens`; `num_ctx = round_up(max(need, min_num_ctx), 4096)`; if a
loaded copy already has a larger window it is reused (no reload). If `need` exceeds
`min(max_num_ctx, trained length)` the member is skipped with reason `too big for this model`.

Thinking budget (`BML-11`, 2026-12-22): some clients say how many tokens a model may spend on thinking. The router hands
that number to a local provider in the request header `x-nexus-think-budget`. A NEXUS runtime then closes the model's
thinking block at that point, so it still answers ([mid-prompt extensions](mid-prompt-extensions.md)). Other local servers
ignore the header.

| Client | Field | Passed on |
|---|---|---|
| Anthropic (`/v1/messages`) | `"thinking": {"type": "enabled", "budget_tokens": n}` | when it is a whole number above 0 |
| Gemini (`/v1beta/...`) | `generationConfig.thinkingConfig.thinkingBudget` | when it is above 0; -1 (the model decides) and 0 (off) set no cap |
| OpenAI chat and Responses | NEXUS's own `nexus_max_think_tokens`, 0 to 16384 | when it is above 0; another value is refused with 400 |

If the router has to lower the reply limit, for example from 32,000 to a provider's 4,096, it lowers the budget to three
quarters of the reply, so an answer still fits. The router's own helper calls (router model, swarm, benchmark) send no
budget; the panel and the judge of a fusion combo do. Providers with an API key (`key_env`), Anthropic-format providers and
the P2P network never get the header.

## 3. How it is secure

Threat model (STRIDE): clients on the machine or network send prompts (untrusted); the config names upstream
URLs and key variables (person-controlled, changed from the desktop through an approval dialog); upstream model
output is untrusted text; status text is shown in the UI.

| Control | Detail | Standard |
|---|---|---|
| Off by default | `/r9` returns 404 `router9_off` unless the proxy runs with `--router9` or `NEXUS_ROUTER9=1`. The desktop's switch adds the option to the proxy's start options, which asks for a yes in the system dialog; a bad config keeps it off (fail closed). | NIST CM-7, SSDF PW.9 |
| Loopback bind | The binary binds `127.0.0.1`; any other address needs `NEXUS_ROUTER9_KEY` and, since 2026-12-26, `NEXUS_MANAGEMENT_TOKEN`, each of at least 16 characters: the key guards the model calls, the token the settings, status and pool. | NIST SC-7, AC-3 |
| Web pages | Every route refuses a foreign `Host`, and a foreign `Origin` on anything but plain reads ([who may call the local services](local-request-gate.md)). | CWE-350, CWE-352 |
| App keys and limits | A key has 256 random bits, is shown once, and only its SHA-256 is stored and compared in constant time. Limits fail closed: with an unreadable spending record or an unknown price, paid models are refused. The record holds names, counts and money, never prompts or keys. | CWE-256, CWE-208, CWE-636, CWE-770, CWE-532 |
| Client key | Optional `NEXUS_ROUTER9_KEY` (Bearer, `x-api-key` or, for Gemini clients, `x-goog-api-key`), constant-time compare. A key in the URL (`?key=`) is never accepted, so it cannot end up in logs. | ASVS V2, CWE-208, CWE-598 |
| Gemini surface (`NTI-99`) | The model name in the path is allow-listed (letters, digits, `-._:/@+`, 256 characters) and only three methods exist; the body must be a JSON object; contents (4,096), parts per content (4,096), function declarations (256), text per part (4 MiB) and schema depth (32) are capped; tool names must match `^[A-Za-z0-9_-]{1,64}$`; inline images, file links, executable code and hosted tools are dropped, never forwarded or run; `safetySettings` from the client are ignored, so a client cannot loosen a NEXUS guard (the locked child-safety rule stays); every SSE frame is one JSON object on one `data:` line (model text cannot add frames); a failure after streaming started is sent as a Gemini error object, so the client fails closed. | CWE-20, CWE-400, CWE-93, CWE-209, OWASP API4 |
| Management calls | Cross-origin requests refused unless the Origin is localhost/Tauri; `NEXUS_MANAGEMENT_TOKEN` required when set. Desktop saves go through the native approval dialog, which lists every provider (up to 128) with its whole address, whether it is on this computer, the name of the key it gets and whether it is off. "Local" is decided from the host of the address, so `http://localhost.example.com` is Remote. | CWE-352, CWE-862, NIST AC-6 |
| No secrets in config | `key_env` must be an UPPERCASE environment variable *name*; keys are read at call time and never stored, logged or returned (`/api/config` returns only `key_env_set: true/false`). | CWE-798, CWE-312, CWE-532 |
| URL validation | Provider URLs: `http`/`https` only, no userinfo, no `{placeholder}`, no spaces. | CWE-918 (partial, see §6) |
| Thinking budget header | The value is a number the router writes itself, 1 to 1,000,000, so no client text reaches a header line. It goes only to providers without an API key, so a cloud service learns nothing about the client's setup. It can only end thinking earlier. | CWE-113, CWE-20, CWE-200, CWE-400 |
| Size caps | Config 1 MiB, 128 providers/combos/aliases, 32 members, 512-char strings, request body 24 MiB, stream line 4 MiB, status ring 200, session table 4096 (2 h TTL), model metadata 4 MiB. | CWE-400, CWE-770 |
| Timeouts | Load, first-token and stall timeouts on every upstream; heartbeats never hold resources past them. | CWE-400 |
| Log injection | Status and heartbeat text strip control characters and are capped at 200 characters. | CWE-117 |
| Tool-call rescue | Only for tools the client offered in that request, only when the whole answer is one JSON object with an object `arguments`; otherwise text is passed through unchanged. The client still runs (and asks about) the tool. | OWASP LLM06, CWE-20 |
| Atomic config writes | Temp file + rename, so a crash never leaves half a config. | CWE-367 (partial) |
| IDs | Request and tool-call ids from the OS CSPRNG (`getrandom`). | CWE-338 |
| Excluded providers | OAuth-login, web-cookie and client-impersonation providers from 9router are not ported. | ToS / CWE-287 |
| Warm pool | Planning loads nothing; applying/releasing is person-only (approval dialog lists every model kept loaded); the keeper loads only planned members, one at a time per server, and parks members Ollama keeps evicting. | NIST AC-6, CWE-400 |
| Benchmark and the GPU | Needs `confirm_gpu: true` (approval dialog warns the screen may slow down, owner GPU rule 2026-12-01); fixed prompts only; one load at a time; per-task timeouts; Stop; the fake `write_file` tool is never run. | CWE-400, owner GPU rule |
| Router model | User text is passed as fenced data; only a member number is taken from the answer, so an injected prompt can at most pick another configured member. | OWASP LLM01 |
| Swarm | Helpers get only the lead's task text and no tools; answers return fenced as data; rounds, helpers per turn, task (32k chars) and answer (12k chars, `worker_max_tokens`) are capped; client tool calls still go to the client. | OWASP LLM01/LLM06, CWE-400 |
| Discovery | Probes a fixed list of loopback ports; nothing from the request picks the address. | CWE-918 |

P2P network selectors (NSR-40): every value is allow-listed (fixed word lists, tier names `[A-Za-z0-9_-]{1,32}`),
the selector is capped at 200 characters, 8 tiers and a 256-byte route header, and any bad, repeated or
contradictory item fails the attempt before anything is sent (CWE-20, CWE-113, CWE-400; NIST SI-10). Benchmark
network models must name an enabled network provider from the saved config (CWE-918), at most 6, and the approval
dialog says they are real requests to the network.

## 4. How to use it

Inside NEXUS Desktop: turn on **Settings › Services › NEXUS Proxy › 9router endpoint**, save, and restart the proxy. The
desktop never passes on `NEXUS_ROUTER9` from its own environment, so the variable works only for a proxy that you start by
hand. Then open **9router** (Engine group); the tab shows Live (requests, phases, loaded models, test prompt), Combos, Providers
(catalogue of 69, plus a scan for local servers), Clients & aliases (setup snippets) and Settings. Saving asks for approval.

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

Gemini CLI (`NTI-99`; checked with Gemini CLI 0.73.0). The CLI sends its own model names (`gemini-2.5-flash`,
`gemini-2.5-pro`, ...), so map them with an alias such as `"gemini-*": "local"`, or pass a router model with `-m`:

```bash
GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:20129 GEMINI_API_KEY=unused gemini -m local
# With NEXUS_ROUTER9_KEY set on the router, GEMINI_API_KEY must hold that key (sent as x-goog-api-key).
```

When the upstream is the NEXUS runtime, prefer `-m` with the router model: for Gemini model names the CLI's own system
prompt trips the runtime's locked child-safety check (it contains "explicit" and "kind", German for child; see
Troubleshooting), while the prompt it sends for other model names passes. Each request carries about 12k tokens of
system prompt and tool declarations, so a small CPU model needs minutes for the first answer (2026-12-13, item 12
section 9).

Turn the CLI's usage statistics off in `~/.gemini/settings.json` (`"privacy": {"usageStatisticsEnabled": false}`)
if you do not want it to report usage to Google; the router itself sends nothing to Google.

Watch a request: `curl -s http://127.0.0.1:20129/api/status`.

## 5. Dependencies

No new third-party crates. Uses workspace pins already in `Cargo.lock`: `axum` 0.7, `tokio`, `reqwest` 0.12
(rustls), `futures-util`, `serde`/`serde_json`, `clap`, `getrandom`. CVE check 2026-12-06: `cargo audit` is not
installed in the cloud box; no new packages were added, so the dependency surface is unchanged from the last
audited lockfile. Run `cargo audit` on the PC to confirm.

## 6. Limitations & known risks

- **NEXUS runtime before 7cb9901** had no `/api/show` facts for direct-load models and generated on an empty load request; the router still works with those builds (it falls back to `/api/tags` and sends `num_predict: 0` on load/unload) but plans their models with safe defaults. Newer runtimes answer `/api/show` and load/unload like Ollama.
- Provider URLs are not restricted to public addresses: a person can point a provider at any host (that is how
  local servers work). Changing the config is person-only (approval dialog, management token).
- Token counts are estimates (characters / 3.2); a prompt very near the limit can still be refused by Ollama.
- Fusion panel attempts are not listed per member in the status ring; fusion of local models runs one after another.
- The OpenAI response `model` field shows the model the client asked for.
- `/v1/responses` keeps only `function` tools; built-in Responses tools (`web_search`, namespaces) are dropped and
  named in the status ring, and stored-response features (`previous_response_id`, background mode) are not
  supported. The cooldown is per router process (not shared between replicas) and only reads delta-seconds
  `Retry-After` values.
- The Gemini surface (`NTI-99`) carries text, thoughts and function calls only. Images and files (`inlineData`,
  `fileData`), Google-hosted tools (Google Search, code execution, URL context), cached content, `embedContent` and
  the `GET /v1beta/models` listing are not served; dropped parts and tools are named in the status ring.
  `thoughtSignature` values are ignored (local models do not use them). `countTokens` is the router's estimate,
  not the model's tokenizer. No SSE comment heartbeats are sent on this route (the Gemini SDK would stall on them),
  so a client sees nothing while a cold model loads; Gemini CLI waits without a timeout of its own.
- Small models (≤ 3B) often write tool calls as text or malformed JSON; rescue handles only well-formed single
  calls. Use 7B+ models for agents.
- The thinking budget reaches a NEXUS runtime that is a provider itself (port 11436, as the one-click setup adds it). With
  `nexus-proxy` (port 11435) as the provider it is lost, because the proxy passes the request body on, not its headers.
- OAuth/subscription providers from 9router are intentionally not ported.
- Real vendor clouds were not exercised; only local Ollama with real Claude Code and Hermes.
- The planner's memory estimate (weights + f16 KV + 400 MiB) is an estimate; after loading, the keeper shows the
  size Ollama really reports. Graphics memory is not detected (the person enters it), and Ollama decides placement.
- Swarm lead turns are collected, not streamed token by token (the client gets status heartbeats meanwhile), and
  helpers add latency; the benchmark's orchestration comparison shows whether a swarm is worth it on your models.
- The benchmark's six tasks are a quick screen, not a quality ranking; small models often fail arithmetic and code
  reading even when they are fine for chat.

Warm pool and swarm from the desktop: **9router › Warm pool & benchmark**: set "Models loaded at once" (0 = auto),
the context per model and your graphics memory, press **Plan**, then **Keep these loaded + save swarm combo**
(approval dialog). Start Ollama with the variables the plan shows (for example `OLLAMA_MAX_LOADED_MODELS=3`).
Point clients at the saved swarm combo (for example `swarm-local`), or use the pool models in any combo.
**Run benchmark** first to let the results choose the models.

```bash
# Same from a terminal against the stand-alone router.
curl -s -X POST http://127.0.0.1:20129/api/pool/plan -H 'content-type: application/json' -d '{"target":3,"num_ctx":16384,"vram_gb":12}'
curl -s -X POST http://127.0.0.1:20129/api/bench/start -H 'content-type: application/json' -d '{"target":3,"num_ctx":8192,"confirm_gpu":true}'
curl -s http://127.0.0.1:20129/api/bench
```

- P2P network models (NSR-40..42): the router does not pay; a gateway that answers 402 for a model fails that
  attempt. Served-by facts (job id, served model) are not shown in this tab yet. Checked only against a loopback fake
  gateway in tests, not a live network.

- Spending: a limit stops new calls. Calls that already run finish, so the total can end slightly above it. Providers that send no
  token counts are estimated from the text length.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `/r9/...` returns 404 `router9_off` | Turn on **Settings › Services › NEXUS Proxy › 9router endpoint** and restart the proxy, or start `nexus-proxy` by hand with `--router9`. The body shows a config error if the file is bad. |
| 401 `missing or wrong router key` | Send `Authorization: Bearer $NEXUS_ROUTER9_KEY` or `x-api-key` (Gemini clients: `GEMINI_API_KEY` set to the router key, sent as `x-goog-api-key`; `?key=` in the URL is refused). |
| Gemini CLI: "not running in a trusted directory" | Headless runs need a trusted folder: trust it once in interactive mode, or set `GEMINI_CLI_TRUST_WORKSPACE=true` for a folder you trust. |
| Gemini CLI: 503 `no model could answer ... content-blocked:ms-child-safety-block:child-safety-prompt` | The runtime's locked child-safety check refused the CLI's own system prompt: for Gemini model names it contains "explicit" and "kind" (German for child). Run the CLI with the local model's own name (`-m provider/model`) instead of an alias from a `gemini-*` name. The rule is locked (owner decision D10). |
| Gemini CLI: no answer for minutes on a CPU box | The CLI sends about 12k tokens of system prompt and tools per request; a small CPU model needs minutes for the first one. Use a GPU or a faster machine, or raise the client timeout. |
| Gemini CLI: 404 `bad model name` or `unknown method` | Model names may hold letters, digits and `-._:/@+` only; map Gemini model names to a combo with an alias (`"gemini-*": "local"`). |
| Request fails with `too big for this model` | Raise `max_num_ctx` (memory permitting) or add a member with a longer context. |
| Long silence before the first token | Check `/api/status` phase: `loading` (cold model) or `waiting for first token` (prefill of a long prompt on CPU). |
| Hermes says the context is too small | Set `max_num_ctx` ≥ 65536 and use a model trained for ≥ 64K. |
| Pool models keep getting evicted / parked ("Ollama keeps fewer models than the pool") | On a GPU, all pool models must fit in graphics memory together. Enter the real `vram_gb`, set `OLLAMA_NUM_PARALLEL=1` (and `pool.ollama_parallel` to match), run the benchmark so measured sizes replace estimates, then plan again. |
| `model not installed` | `ollama pull <model>`; cloud-only Ollama entries (no local weights) are skipped. |
| Pool member shows `parked` | Ollama unloaded it 3 times: start Ollama with `OLLAMA_MAX_LOADED_MODELS` at least the pool size, or plan fewer models / a smaller context. |
| Plan says "not even one model fits" | Enter your graphics memory, lower the context per model, or free memory. |
| Benchmark refuses to start | It needs `confirm_gpu: true` (the desktop sends it after the approval dialog); only one run at a time. |
| Router model is ignored | Its confidence was below the combo threshold, or it answered too late (`router_timeout_s`); the route text in Live says which. |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`070559Z_router9_311e1e0`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0/RUN.md) | Unit tests (router9, proxy, core parity, UI) | pass |
| [`-2`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-2/RUN.md) | Claude Code 2.1.337 A/B, qwen3:1.7b | 9router fail (2,050 tokens), NEXUS pass |
| [`-3`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-3/RUN.md) | Slow load (75 s) A/B | 9router error after 6 min 40 s, NEXUS done at 77 s |
| [`-4`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-4/RUN.md) | Round robin A/B | 9router 6 loads, NEXUS 1 |
| [`-5`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-5/RUN.md) | Fusion, smart, warm-first, `/r9` nest | pass |
| [`-6`](../../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-6/RUN.md) | Hermes 0.19.0 A/B | partial: 3B passes only via NEXUS; 1B fails on both (model quality) |
| [`080955Z_router9_b170001`](../../HistoryTest/runs/2026-12-06_080955Z_router9_b170001/RUN.md) | Unit tests after warm pool, swarm, bench, auto-fill (router9, clippy, proxy, core, UI) | pass, 620 |
| [`073920Z_router9-bench_b170001`](../../HistoryTest/runs/2026-12-06_073920Z_router9-bench_b170001/RUN.md) | Setup benchmark run 1, 5 local models | fail: found keep_alive "-1" and swarm-lead bugs (fixed) |
| [`080039Z_router9-bench_b170001`](../../HistoryTest/runs/2026-12-06_080039Z_router9-bench_b170001/RUN.md) | Setup benchmark run 2 | pass: pool of 3 stayed warm, 0 reloads; per-model could/couldn't; lead alone 1/2, swarm 1/2, smallest 0/2 |
| [`075800Z_router9-swarm_b170001`](../../HistoryTest/runs/2026-12-06_075800Z_router9-swarm_b170001/RUN.md) | Live warm pool, swarm combo, router model | pass: swarm answered 45 with 1 delegation, 0 loads |
| [`112300Z_router9-bench_8b94fd5`](../../HistoryTest/runs/2026-12-06_112300Z_router9-bench_8b94fd5/RUN.md) | PC GPU benchmark, 8 Ollama models, 7900 XT 20 GB | partial: gpt-oss:20b 6/6, swarm 2/2 in 3.4 s; pool not kept together on the GPU (fixed 3b5b996c) |
| [`115205Z_router9_3b5b996`](../../HistoryTest/runs/2026-12-06_115205Z_router9_3b5b996/RUN.md) | Unit tests after the GPU pool fit fix | pass, 556 |
| [`201513Z_router9-runtime_d5dcfb6`](../../HistoryTest/runs/2026-12-06_201513Z_router9-runtime_d5dcfb6/RUN.md) | NEXUS runtime as a provider, live (Qwen2.5 0.5B) + OSV dependency check | pass after two router fixes |
| [`034406Z_router9-bench_2c7dc1b`](../../HistoryTest/runs/2026-12-07_034406Z_router9-bench_2c7dc1b/RUN.md) | PC GPU rerun of the warm pool (7900 XT) | pass: gpt-oss:20b + qwen2.5:3b stayed loaded, 0 reloads; chats 45 and 205 correct |
| [`035201Z_router9_e23c014`](../../HistoryTest/runs/2026-12-07_035201Z_router9_e23c014/RUN.md) | Unit tests after candidate/keeper fixes | pass, 32 |
| [`215910Z_router9-nti21_186ebd1`](../../HistoryTest/runs/2026-12-12_215910Z_router9-nti21_186ebd1/RUN.md) | Rate-limit cooldown (`NTI-21`), 20 requests, fallback `[limited, healthy]` | pass: limited member asked 1 time with the cooldown, 20 times without |
| [`223030Z_client-matrix-nti28_5c19dcb`](../../HistoryTest/runs/2026-12-12_223030Z_client-matrix-nti28_5c19dcb/RUN.md) | Client matrix (`NTI-28`): Claude Code, Codex, Gemini CLI, Qwen Code, Aider vs runtime and router9 | partial: 4/5 clients carry chat + tool calls through router9 (Codex after `/v1/responses`); real-model task fails are the 1.5B model; Gemini CLI has no surface ([item 12](../research/nti-items/12-client-matrix.md)) |
| [`023225Z_router9-gemini_277c4ab`](../../HistoryTest/runs/2026-12-13_023225Z_router9-gemini_277c4ab/RUN.md) | Gemini surface (`NTI-99`): router9 unit tests incl. Gemini translation, `NTI-21`, Gemini HTTP tests | pass, 55 |
| [`023242Z_client-matrix-nti99_277c4ab`](../../HistoryTest/runs/2026-12-13_023242Z_client-matrix-nti99_277c4ab/RUN.md) | Real Gemini CLI 0.73.0 through router9, protocol upstream, by name and by alias `gemini-2.5-flash` | pass, 2/2 cells ([item 12 section 9](../research/nti-items/12-client-matrix.md#9-gemini-cli-through-router9-nti-99-2026-12-13)) |
| [`034541Z_client-matrix-nti99_9a2f6a5`](../../HistoryTest/runs/2026-12-13_034541Z_client-matrix-nti99_9a2f6a5/RUN.md) | Real Gemini CLI through router9 to `nexus-runtime` (Qwen2.5-Coder 1.5B), chat cell: by alias and by name | fail, 0/2: alias refused by the locked child-safety check ("explicit" + German "kind" in the CLI's prompt, see the note), name timed out at 480 s cold |
| [`040459Z_client-matrix-nti99_9a2f6a5`](../../HistoryTest/runs/2026-12-13_040459Z_client-matrix-nti99_9a2f6a5/RUN.md) | Same chat cell, local model by name, 25-minute timeout | pass, 1/1 (`ready` after 266 s) |
| [`105301Z_router9_bb42b4b`](../../HistoryTest/runs/2026-12-21_105301Z_router9_bb42b4b/RUN.md) | NSR-40..42 network provider: selector headers, config rules, pool refusal (65 tests) | pass |
| [`164636Z_runtime-bml_b1e524c`](../../HistoryTest/runs/2026-12-22_164636Z_runtime-bml_b1e524c/RUN.md) | Thinking budget (`BML-11`): the header with a scripted upstream, then Qwen3-0.6B in a NEXUS runtime behind the gateway, as an Ollama-style and as an OpenAI-style provider | pass: with a budget of 24 tokens the model answers, without one it is still thinking when the reply ends |
| [`2026-12-22_170404Z_claude-rust_56b7b4d`](../../HistoryTest/runs/2026-12-22_170404Z_claude-rust_56b7b4d/RUN.md) | The save question with 1, 40, 41 and 128 providers names each one with its key; look-alike local addresses are Remote | pass |
