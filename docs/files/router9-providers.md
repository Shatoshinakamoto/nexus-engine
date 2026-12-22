# `registry/router9-providers.json` — 9router provider catalogue

## What it is

The list of providers the desktop **9router** tab offers under Providers › Add from catalogue, and that
`GET /api/providers` returns. It is compiled into `nexus-router9` (`include_str!`), so changing it needs a
rebuild. Routing never reads it: only providers copied into a person's `router9.json` are used.
Feature: [router9](../features/router9.md). Config: [router9.json](../configuration/router9-json.md).

## Format

JSON, schema `nexus.router9.providers/v1`. Top-level: `schema`, `generated`, `note`, `providers[]`. Each provider:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Suggested provider id (letters, digits, `-` `_` `.` `:`). |
| `name` | string | Display name. |
| `format` | `openai` \| `anthropic` \| `ollama` | Wire format. 9router's `claude` format is mapped to `anthropic`. |
| `base_url` | string | API base URL (passes `check_base_url`). |
| `key_env` | string or null | Suggested environment variable NAME for the key. Never a key. |
| `max_output_tokens` | integer, optional | Most output tokens the provider accepts; copied into a config when the entry is added (2026-12-12, `NTI-28`). Set to 4096 on `nexus-runtime` and `nexus-runtime-openai` (the native runtime refuses more). |
| `local` | bool | Runs on this machine. |
| `network` | bool, optional | A nexus-p2p-network gateway; copied into the config when the entry is added (2026-12-21, NSR-40). |
| `website` | string | Provider home page. |
| `example_models` | string[] | A few model ids, when 9router listed them. |
| `source` | string | Where the entry came from (`9router v0.5.128` or `NEXUS addition`). |

Example entry:

```json
{"id": "groq", "name": "Groq", "format": "openai", "base_url": "https://api.groq.com/openai/v1",
 "key_env": "GROQ_API_KEY", "local": false, "website": "https://groq.com", "example_models": [], "source": "9router v0.5.128"}
```

## Entries

All entries were added on **2026-12-06** (69 entries), requested by the project owner (port of every 9router connection
NEXUS can support), by the thread "Port 9router routing into NEXUS Engine".

| id | Name | Format | Base URL | Key variable | Local | Why it is here |
|---|---|---|---|---|---|---|
| `llama-cpp` | llama.cpp server | `openai` | `http://127.0.0.1:8080/v1` | — | yes | NEXUS addition: local server people run next to NEXUS |
| `lm-studio` | LM Studio | `openai` | `http://127.0.0.1:1234/v1` | — | yes | NEXUS addition: local server people run next to NEXUS |
| `nexus-proxy` | NEXUS proxy (packer + cache in front of Ollama) | `ollama` | `http://127.0.0.1:11435` | — | yes | NEXUS addition: local server people run next to NEXUS |
| `nexus-runtime` | NEXUS runtime (native, Ollama-compatible API) | `ollama` | `http://127.0.0.1:11436` | — | yes | NEXUS addition: the native runtime serves the Ollama API, so the router can size context, preload and keep it in the warm pool (changed from `openai` format on 2026-12-06, owner asked for NEXUS Engine support in 9router) |
| `nexus-runtime-openai` | NEXUS runtime (native, OpenAI-compatible API) | `openai` | `http://127.0.0.1:11436/v1` | — | yes | NEXUS addition 2026-12-06: same runtime through its OpenAI API, for clients/combos that prefer it |
| `ollama-local` | Ollama Local | `ollama` | `http://127.0.0.1:11434` | — | yes | In 9router v0.5.128's API-key / free-tier provider list |
| `vllm` | vLLM | `openai` | `http://127.0.0.1:8000/v1` | — | yes | NEXUS addition: local server people run next to NEXUS |
| `nexus-p2p` | NEXUS P2P network (nexus-p2p-network gateway) | `openai` | `http://127.0.0.1:8080/v1` | `NEXUS_P2P_API_KEY` | no | Added 2026-12-21 (NSR-40, owner asked 2026-12-19 for nexus-p2p-network support in the 9router tab, thread "Plan network model selection and 9router support"). `network: true`. Point the base URL at your gateway; use https for a gateway on another machine. |
| `agnes` | Agnes AI | `openai` | `https://apihub.agnes-ai.com/v1` | `AGNES_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `alicode` | Alibaba | `openai` | `https://coding.dashscope.aliyuncs.com/v1` | `ALICODE_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `alicode-intl` | Alibaba Coding | `openai` | `https://coding-intl.dashscope.aliyuncs.com/v1` | `ALICODE_INTL_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `alims-intl` | Alibaba Studio | `openai` | `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` | `ALIMS_INTL_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `alitp-intl` | Alibaba Token Plan | `openai` | `https://token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1` | `ALITP_INTL_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `anthropic` | Anthropic | `anthropic` | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `api-airforce` | API.airforce | `openai` | `https://api.airforce/v1` | `API_AIRFORCE_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `atria` | Atria Dawn | `openai` | `https://api.atria-asi.ai/v1` | `ATRIA_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `bai` | B.AI | `openai` | `https://api.b.ai/v1` | `BAI_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `baidu` | Baidu Qianfan | `openai` | `https://qianfan.baidubce.com/v2` | `BAIDU_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `bazaarlink` | Bazaarlink | `openai` | `https://bazaarlink.ai/api/v1` | `BAZAARLINK_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `blackbox` | Blackbox AI | `openai` | `https://api.blackbox.ai/v1` | `BLACKBOX_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `bluesminds` | BluesMinds | `openai` | `https://api.bluesminds.com/v1` | `BLUESMINDS_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `byteplus` | BytePlus ModelArk | `openai` | `https://ark.ap-southeast.bytepluses.com/api/coding/v3` | `BYTEPLUS_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `cerebras` | Cerebras | `openai` | `https://api.cerebras.ai/v1` | `CEREBRAS_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `chutes` | Chutes AI | `openai` | `https://llm.chutes.ai/v1` | `CHUTES_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `cloudflare-ai` | Cloudflare | `openai` | `https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/v1` | `CLOUDFLARE_AI_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `cohere` | Cohere | `openai` | `https://api.cohere.ai/v1` | `COHERE_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `dahl` | Dahl Inference | `openai` | `https://inference.dahl.global/v1` | `DAHL_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `deeprelay` | DeepRelay | `openai` | `https://api.deeprelay.ai/v1` | `DEEPRELAY_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `deepseek` | DeepSeek | `openai` | `https://api.deepseek.com` | `DEEPSEEK_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `featherless` | Featherless | `openai` | `https://api.featherless.ai/v1` | `FEATHERLESS_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `fireworks` | Fireworks AI | `openai` | `https://api.fireworks.ai/inference/v1` | `FIREWORKS_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `gemini-openai` | Google Gemini (OpenAI-compatible) | `openai` | `https://generativelanguage.googleapis.com/v1beta/openai` | `GEMINI_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `glm-cn` | GLM (China) | `openai` | `https://open.bigmodel.cn/api/coding/paas/v4` | `GLM_CN_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `groq` | Groq | `openai` | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `huggingface-router` | Hugging Face Inference Providers | `openai` | `https://router.huggingface.co/v1` | `HF_TOKEN` | no | NEXUS addition: widely used API-key provider not in 9router's list |
| `hyperbolic` | Hyperbolic | `openai` | `https://api.hyperbolic.xyz/v1` | `HYPERBOLIC_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `kilo-gateway` | Kilo Gateway | `openai` | `https://api.kilo.ai/api/gateway` | `KILO_GATEWAY_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `kimchi` | Kimchi | `openai` | `https://llm.kimchi.dev/openai/v1` | `KIMCHI_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `llm7` | LLM7 | `openai` | `https://api.llm7.io/v1` | `LLM7_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `minimax` | Minimax Coding | `anthropic` | `https://api.minimax.io/anthropic/v1` | `MINIMAX_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `minimax-cn` | Minimax (China) | `anthropic` | `https://api.minimaxi.com/anthropic/v1` | `MINIMAX_CN_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `mistral` | Mistral | `openai` | `https://api.mistral.ai/v1` | `MISTRAL_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `morph` | Morph | `openai` | `https://api.morphllm.com/v1` | `MORPH_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `nebius` | Nebius AI | `openai` | `https://api.studio.nebius.ai/v1` | `NEBIUS_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `nous` | Nous Research | `openai` | `https://inference-api.nousresearch.com/v1` | `NOUS_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `nvidia` | NVIDIA NIM | `openai` | `https://integrate.api.nvidia.com/v1` | `NVIDIA_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `ollama` | Ollama Cloud | `ollama` | `https://ollama.com` | `OLLAMA_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `openai` | OpenAI | `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `opencode-go` | OpenCode Go | `openai` | `https://opencode.ai/inference/go/openai/v1` | `OPENCODE_GO_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `opencode-zen` | OpenCode Zen | `openai` | `https://opencode.ai/zen/v1` | `OPENCODE_ZEN_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `opendesign-go` | OpenDesign Go | `openai` | `https://amr-link.open-design.ai/v1` | `OPENDESIGN_GO_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `openrouter` | OpenRouter | `openai` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `perplexity` | Perplexity | `openai` | `https://api.perplexity.ai` | `PERPLEXITY_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `poolside` | Poolside | `openai` | `https://inference.poolside.ai/v1` | `POOLSIDE_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `qwencloud` | QwenCloud | `openai` | `https://token-plan.maas.qwencloudapi.com/compatible-mode/v1` | `QWENCLOUD_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `runcrate` | Runcrate | `openai` | `https://api.runcrate.ai/v1` | `RUNCRATE_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `sambanova` | SambaNova | `openai` | `https://api.sambanova.ai/v1` | `SAMBANOVA_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `sensenova` | SenseNova | `openai` | `https://token.sensenova.cn/v1` | `SENSENOVA_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `sensenova-intl` | SenseNova (Intl) | `openai` | `https://token.sensenova.ai/v1` | `SENSENOVA_INTL_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `siliconflow` | SiliconFlow | `openai` | `https://api.siliconflow.com/v1` | `SILICONFLOW_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `synthetic` | Synthetic | `openai` | `https://api.synthetic.new/openai/v1` | `SYNTHETIC_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `tencent` | Tencent Hunyuan | `openai` | `https://api.hunyuan.cloud.tencent.com/v1` | `TENCENT_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `together` | Together AI | `openai` | `https://api.together.xyz/v1` | `TOGETHER_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `tokenharbor` | Token Harbor | `openai` | `https://tokenharbor.ai/v1` | `TOKENHARBOR_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `tokenrouter` | TokenRouter | `openai` | `https://api.tokenrouter.com/v1` | `TOKENROUTER_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `venice` | Venice AI | `openai` | `https://api.venice.ai/api/v1` | `VENICE_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `vercel-ai-gateway` | Vercel AI Gateway | `openai` | `https://ai-gateway.vercel.sh/v1` | `VERCEL_AI_GATEWAY_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `volcengine-ark` | Volcengine Ark | `openai` | `https://ark.cn-beijing.volces.com/api/coding/v3` | `VOLCENGINE_ARK_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `xai` | xAI (API key) | `openai` | `https://api.x.ai/v1` | `XAI_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |
| `xiaomi-tokenplan` | Xiaomi MiMo (Token Plan) | `openai` | `https://token-plan-sgp.xiaomimimo.com/v1` | `XIAOMI_TOKENPLAN_API_KEY` | no | In 9router v0.5.128's API-key / free-tier provider list |

### Left out on purpose

| 9router provider kind | Why |
|---|---|
| OAuth / subscription logins (Claude Code, Codex, Gemini CLI, Qwen, iFlow, GitHub Copilot, Kiro, Cursor and similar) | They reuse a consumer subscription through a client's login; that impersonates another client and may break the provider's terms. |
| Web-cookie and browser-session providers | Reuse browser cookies (credential reuse, CWE-522). |
| `bedrock`, `bedrock-xai`, `vertex-partner` | Need AWS SigV4 / Google service-account signing, not an API key; not built yet. |
| `mmf` | No public API-key endpoint. |

## Changing entries safely

- Validate with `cargo test -p nexus-router9` (the `registry_is_valid_json_without_secrets` test checks every entry with the same
  rules as configs: ids, URL checks, `key_env` names, no duplicates).
- Prefer `https` base URLs for anything not on this machine. Never put a key, token or `user:pass@` in an entry.
- Changes are reviewed like code (owner approves the commit). The Develop thread's
  `scripts/gen-provider-catalog.py` may read this file later; keep the schema stable.

## Risks of misconfiguration

- A wrong `base_url` sends prompts (and the key from `key_env`) to the wrong host. The person sees each URL as
  Local or Remote in the approval dialog before a config is saved.
- A provider marked `local: true` that is really remote would mislead the person; keep `local` honest.
