# Item 10: model routers and free-API tools vs `nexus-router9` (`NTI-21`)

Plan row `NTI-21` ([plan §5.13](../../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md#513-model-routers-and-free-api-tools-nti-21--study)):
a feature-diff table of the routers in the owner's list against NEXUS's 9router port
([`router9`](../../features/router9.md)), then build only gaps that the router9 tests can measure. Read from shallow
read-only clones on 2026-12-12; no code was copied; claims in the "they have" columns are each project's own README or
source, not measured here unless this page says so.

## 1. What was read

| Project | Commit read | Licence | Kind |
|---|---|---|---|
| `cheaper-inference/omniroute` | `68b36be` | MIT | Next.js gateway: 22 combo strategies, three resilience layers, compression, 477 providers (OAuth/subscription included) |
| `tashfeenahmed/freellmapi` | `dc8228c` | MIT | Node gateway over free tiers: 7 strategies, per-key RPM/TPM tracking, `/v1/responses`, `/v1beta`, sticky sessions, response cache |
| `BerriAI/litellm` | `acb0bc2` | MIT (except `enterprise/`) | Python SDK + proxy: Router with retries, fallbacks, cooldowns (`allowed_fails`, `cooldown_time`), spend tracking, caching |
| `1rgs/claude-code-proxy` | `5e45ba6` | none in repo (README says MIT only in passing): treat as all rights reserved, ideas only | Anthropic → OpenAI/Gemini translation through LiteLLM, BIG/SMALL model mapping |
| `alishahryar1/free-claude-code` | `5ef29f5` | **AGPL-3.0-only** | Claude Code front for NIM/OpenRouter/local servers, per-tier model mapping, reasoning-effort override (ideas only) |
| `yetone/magpie` | `3e5d6c0` | MIT | pools consumer **subscriptions** across agents, privacy masking of secrets before the vendor, usage/cost views |
| `open-free-llm-api/awesome-freellm-apis` | (list) | see list | list of free endpoints: catalog input for `NTI-22`, not a router |

## 2. Feature → `router9` today → gap

| Feature (who has it) | `router9` today | Gap | Decision |
|---|---|---|---|
| Fallback / priority order (all) | `fallback` | none | covered |
| Round robin, least-used, random, weighted (OmniRoute, FreeLLMAPI, magpie `rotate`/`usage`) | `round-robin` with sticky limit, warm-only for local | weighted/random not offered | not built: no measured need on local pools (warm-only rotation is the local fix) |
| Smart/auto scorer (OmniRoute 16 factors, FreeLLMAPI live scores) | `smart` (tags + needs + stickiness) + local router model | no live latency/success scores | not built now: needs real multi-provider traffic to measure; logged as idea |
| Fusion panel + judge (OmniRoute, FreeLLMAPI) | `fusion` | none | covered |
| Pipeline (OmniRoute) | `swarm` (lead delegates) | different shape, same idea | covered |
| Session stickiness (FreeLLMAPI 30 min, OmniRoute `priority`) | smart-switch stickiness per session | none | covered |
| **Cooldown after 429 / `Retry-After`** (OmniRoute connection cooldown, FreeLLMAPI per-key rate tracking, LiteLLM `cooldown_time`) | **none: a rate-limited member was tried first again on every request** | **measurable gap** | **built (`NTI-21`, section 3)** |
| Provider circuit breaker on 5xx bursts (OmniRoute) | none (each request tries in order) | partly covered by the cooldown (503 cools down) | 503 included in the cooldown; full breaker not built |
| Per-model lockout on 404 / access denied (OmniRoute) | none | small | not built: a 404 model is a config error the status page already shows |
| Load timeouts sized for local model loads | yes (NEXUS fix for 9router's 60 s abort) | NEXUS ahead | covered |
| Context sizing (`num_ctx` from prompt) | yes (NEXUS fix) | NEXUS ahead | covered |
| Warm pool, setup benchmark | yes (NEXUS additions) | NEXUS ahead | covered |
| Anthropic ⇄ OpenAI translation (claude-code-proxy, free-claude-code, FreeLLMAPI) | `/v1/messages` + `/v1/chat/completions` both ways, tool calls, streaming | none | covered |
| OpenAI Responses API `/v1/responses` (FreeLLMAPI; Codex CLI needs it) | **none in router9**; the native runtime has a non-streaming `/v1/responses` dialect | depends on `NTI-28` result | decided by the client matrix (item 11) |
| Gemini `/v1beta` surface (FreeLLMAPI) | none | Gemini CLI can also use an OpenAI base URL? (it cannot: it speaks Gemini only) | decided by the client matrix (item 11) |
| Plain-text tool-call rescue (FreeLLMAPI) | yes (`rescue_text_tool_calls`) | none | covered |
| Response cache / idempotency (FreeLLMAPI, LiteLLM) | none | agents rarely repeat identical requests; risk of stale answers | not built: no measured benefit on agent traffic |
| Prompt compression in the router (OmniRoute, FreeLLMAPI) | Airlock/Packer in nexus-proxy; `NTI-3` study | `NTI-3` gate not met | not built (router stays a router) |
| Spend tracking, per-key budgets (LiteLLM, OmniRoute, magpie) | status ring has token counts | `NTI-20` (usage ledger) owns it | moved to `NTI-20` |
| Privacy masking of secrets before a cloud vendor (magpie) | Airlock redaction in nexus-proxy (outbound) | router9 runs without the Airlock when used stand-alone | idea logged; mount under `/r9` gets the proxy's gates |
| Key pools across accounts, subscription pooling (OmniRoute, FreeLLMAPI, magpie) | API keys from env names only; OAuth/subscription impersonation left out | **intentional** | **not shipped** (provider terms; plan §5.13 risk) |
| Signed remote model catalog sync (FreeLLMAPI) | compiled-in registry (`router9-providers.json`) | none needed (no network fetch is safer) | not built |

## 3. Built: rate-limit cooldown (measured)

**Gap.** With a fallback combo `[limited, healthy]`, a member that answers HTTP 429 was asked again first on every
request, so every request paid one wasted round trip to a provider that had just said "slow down" (and, with real
providers, kept the account rate-limited longer).

**Change** (`crates/nexus-router9`): `upstream.rs` reads `Retry-After` (delta-seconds; anything else = default) on
429 and 503; `server.rs` keeps a per-member cooldown map and moves cooling members to the **end** of the order (never
dropped, so a cooled member is still the last resort); a member that answers ends its cooldown. Settings
`cooldown_max_s` (default 300, 0 = off, capped at 3600) and `cooldown_default_s` (default 30).

**Gate** (`crates/nexus-router9/tests/nti21_cooldown.rs`, two loopback test upstreams in OpenAI streaming format, 20
requests): see [section 5](#5-test-evidence) for the measured numbers.

## 4. Not built, and why

The other differences are either already covered, owned by another row (`NTI-20` usage ledger, `NTI-3` compression),
need real multi-provider cloud traffic to measure (live scorers, circuit breaker), or are refused on purpose (key and
subscription pooling). `free-claude-code` is AGPL and `claude-code-proxy` has no licence file: ideas only.

## 5. Test evidence

Filled in by the run archived in `HistoryTest/runs/` (area `router9-nti21`).
