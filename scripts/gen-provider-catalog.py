"""Generates claude-ui/src/lib/providerCatalog.ts from a curated list plus the models.dev catalog (MIT).

Usage: python3 scripts/gen-provider-catalog.py <models.dev api.json> <output .ts> [registry/router9-providers.json]
  The api.json file is downloaded by the person first (curl -fsSL https://models.dev/api.json -o api.json) and
  read as data only; this script makes no network requests (docs/commands/gen-provider-catalog.md).
Security: input is untrusted JSON (json.load only, no eval; CWE-95). Only providers whose npm package is
  @ai-sdk/openai-compatible (or @ai-sdk/openai), whose address is https with a plain host (no templates, credentials, query, local or
  IP hosts) and whose id, name and key name match allow-lists are written, so a poisoned catalog cannot point a
  preset at this computer or inject code into the generated file (CWE-918, CWE-94). Strings are written with
  json.dumps. Owner request 2026-12-06 (9router providers in Connections).
"""
import json, re, sys, datetime
src, out = sys.argv[1], sys.argv[2]
# Optional third input: the 9router provider registry kept by the 9router port (nexus.router9.providers/v1, read as
# data only). Its online OpenAI-format providers that are not listed yet join the curated list (2026-12-06).
reg_path = sys.argv[3] if len(sys.argv) > 3 else None
d = json.load(open(src))
NAME_OK = re.compile(r"^[\w .&()+/,'-]{1,48}$")
KEY_OK = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
URL_OK = re.compile(r"^https://[a-z0-9.-]+\.[a-z]{2,}(/[A-Za-z0-9._~/-]*)?$")
# Curated: providers 9router names, plus the big direct APIs. Base URLs from each vendor's OpenAI-compatibility docs
# (checked 2026-12-06) or models.dev where it lists one.
CURATED = [
  ("openai","OpenAI","https://api.openai.com/v1","OPENAI_API_KEY","https://platform.openai.com/docs/api-reference"),
  ("anthropic","Anthropic (OpenAI SDK compatibility)","https://api.anthropic.com/v1","ANTHROPIC_API_KEY","https://docs.claude.com/en/api/openai-sdk"),
  ("google","Google Gemini (OpenAI compatibility)","https://generativelanguage.googleapis.com/v1beta/openai","GEMINI_API_KEY","https://ai.google.dev/gemini-api/docs/openai"),
  ("openrouter",None,None,None,None),
  ("deepseek",None,None,None,None),
  ("groq","Groq","https://api.groq.com/openai/v1","GROQ_API_KEY","https://console.groq.com/docs/openai"),
  ("xai","xAI","https://api.x.ai/v1","XAI_API_KEY","https://docs.x.ai/docs/api-reference"),
  ("mistral","Mistral","https://api.mistral.ai/v1","MISTRAL_API_KEY","https://docs.mistral.ai/api/"),
  ("togetherai","Together AI","https://api.together.xyz/v1","TOGETHER_API_KEY","https://docs.together.ai/docs/openai-api-compatibility"),
  ("fireworks-ai",None,None,None,None),
  ("cerebras","Cerebras","https://api.cerebras.ai/v1","CEREBRAS_API_KEY","https://inference-docs.cerebras.ai/resources/openai"),
  ("cohere","Cohere (compatibility API)","https://api.cohere.ai/compatibility/v1","COHERE_API_KEY","https://docs.cohere.com/docs/compatibility-api"),
  ("deepinfra","Deep Infra","https://api.deepinfra.com/v1/openai","DEEPINFRA_API_KEY","https://deepinfra.com/docs/openai_api"),
  ("nvidia",None,None,None,None),
  ("siliconflow",None,None,None,None),
  ("moonshotai","Moonshot AI / Kimi",None,None,None),
  ("zai","Z.AI (GLM)",None,None,None),
  ("zhipuai","Zhipu AI (GLM, China)",None,None,None),
  ("nebius",None,None,None,None),
  ("chutes",None,None,None,None),
  ("huggingface",None,None,None,None),
  ("ollama-cloud",None,None,None,None),
  ("requesty",None,None,None,None),
  ("alibaba","Alibaba Qwen (DashScope)",None,None,None),
  ("sambanova",None,None,None,None),
  ("baseten",None,None,None,None),
  ("scaleway",None,None,None,None),
  ("ovhcloud",None,None,None,None),
  ("novita-ai",None,None,None,None),
  ("helicone",None,None,None,None),
  ("opencode","OpenCode Zen",None,None,None),
  ("github-copilot",None,None,None,None),
]
seen=set(); curated=[]; more=[]
def clean_url(u): return u.rstrip("/") if u else u
for pid,name,url,key,doc in CURATED:
    v=d.get(pid,{})
    e={"id":pid,"name":name or v.get("name"),"baseUrl":clean_url(url or v.get("api")),"keyName":key or (v.get("env") or [None])[0],"docs":doc or v.get("doc") or ""}
    assert e["name"] and e["baseUrl"] and URL_OK.match(e["baseUrl"]), e
    curated.append(e); seen.add(pid)
for pid,v in sorted(d.items()):
    if pid in seen: continue
    api=clean_url(v.get("api"))
    if v.get("npm") not in ("@ai-sdk/openai-compatible","@ai-sdk/openai") or not api or not URL_OK.match(api): continue
    name=(v.get("name") or pid).strip()
    if not NAME_OK.match(name): continue
    key=(v.get("env") or [None])[0]
    if key and not KEY_OK.match(key): key=None
    doc=v.get("doc") or ""
    if not doc.startswith("https://"): doc=""
    more.append({"id":pid,"name":name,"baseUrl":api,"keyName":key,"docs":doc})
if reg_path:
    reg = json.load(open(reg_path))
    have_ids = {e["id"] for e in curated} | {e["id"] for e in more}
    have_urls = {e["baseUrl"] for e in curated} | {e["baseUrl"] for e in more}
    for p in reg.get("providers", []):
        b = clean_url(p.get("base_url") or "")
        # SECURITY: same allow-lists as models.dev entries: OpenAI format, online, https plain host, no templates.
        if p.get("format") != "openai" or p.get("local") or not b or not URL_OK.match(b): continue
        if not re.match(r"^[a-z0-9][a-z0-9-]{0,47}$", p.get("id","")) or not NAME_OK.match(p.get("name","")): continue
        if b in have_urls: continue
        pid = p["id"] if p["id"] not in have_ids else p["id"] + "-9r"
        key = p.get("key_env") if p.get("key_env") and KEY_OK.match(p.get("key_env")) else None
        web = p.get("website") or ""
        curated.append({"id":pid,"name":p["name"],"baseUrl":b,"keyName":key,"docs":web if web.startswith("https://") else ""})
        have_ids.add(pid); have_urls.add(b)
    # The models.dev "more" list must not repeat what is now curated.
    more = [e for e in more if e["baseUrl"] not in {c["baseUrl"] for c in curated}]
def ts(l): return ",\n".join("  "+json.dumps(e,ensure_ascii=True) for e in l)
open(out,"w").write(f'''/**
 * File: claude-ui/src/lib/providerCatalog.ts  (GENERATED by scripts/gen-provider-catalog.py; do not edit by hand)
 * Purpose: One-click presets for Connections (owner request 2026-12-06): the API-key providers 9router lists plus
 *          the OpenAI-compatible providers in the models.dev catalog. A preset only fills the Add form; the person
 *          still saves it (native dialog naming the host) and adds the key under Settings › Keys.
 * Inputs: none at run time (static data). Generated {datetime.date.today().isoformat()} from models.dev api.json{" and registry/router9-providers.json" if reg_path else ""}.
 * Security: data only. Every address is https with a plain host name (checked by the generator and again by the shell's
 *           check_base_url, CWE-918); names are allow-listed characters; nothing here is a secret. Being listed is
 *           not a recommendation: the "more" list is community-maintained and unvetted.
 * Attribution: models.dev (MIT, (c) 2025 models.dev / OpenCode) for provider names and base URLs; 9router (MIT,
 *              decolua) for the provider selection. See CREDITS.md.
 */

export interface ProviderPreset {{
  id: string;
  name: string;
  /** OpenAI-compatible base address (routes are joined like OpenAI SDKs' base_url). */
  baseUrl: string;
  /** Suggested key name for Settings › Keys (the provider's usual environment variable), or null. */
  keyName: string | null;
  docs: string;
}}

/** The day this list was taken (plan OMS-E9); the page shows it. Refresh: docs/commands/gen-provider-catalog.md. */
export const PROVIDERS_AS_OF = "{datetime.date.today().isoformat()}";

/** Well-known providers, including every API-key provider 9router names that has an OpenAI-compatible API. */
export const PROVIDERS_CURATED: ProviderPreset[] = [
{ts(curated)},
];

/** More OpenAI-compatible providers from the models.dev catalog (community-maintained, not vetted). */
export const PROVIDERS_MORE: ProviderPreset[] = [
{ts(more)},
];
''')
print(len(curated), len(more))
