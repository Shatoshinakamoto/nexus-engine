/**
 * File: claude-ui/tests/provider-catalog.test.ts
 * Purpose: Checks the generated provider presets (lib/providerCatalog.ts): https-only plain-host addresses (no
 *          local, IP or templated hosts), unique ids, safe names and key names, and that the 9router API-key
 *          providers with OpenAI-compatible APIs are in the curated list.
 * Security: guards against a generator change that would let a preset point at a local address (CWE-918).
 * Dependencies: node:test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PROVIDERS_AS_OF, PROVIDERS_CURATED, PROVIDERS_MORE } from "../src/lib/providerCatalog";
import { ProviderCatalog, matchPreset } from "../src/components/ProviderCatalog";

const all = [...PROVIDERS_CURATED, ...PROVIDERS_MORE];

describe("provider catalog", () => {
  it("has only https addresses with a public-looking host name", () => {
    for (const p of all) {
      const u = new URL(p.baseUrl);
      assert.equal(u.protocol, "https:", p.id);
      assert.ok(!/^(localhost|127\.|10\.|192\.168\.|\[)/.test(u.hostname) && !/^\d+\.\d+\.\d+\.\d+$/.test(u.hostname), p.id);
      assert.ok(!p.baseUrl.includes("${") && !p.baseUrl.includes("{"), p.id);
      assert.ok(!p.baseUrl.endsWith("/"), p.id);
      assert.equal(u.username + u.password + u.search + u.hash, "", p.id);
    }
  });
  it("has unique ids and allow-listed names and key names", () => {
    assert.equal(new Set(all.map((p) => p.id)).size, all.length);
    for (const p of all) {
      assert.match(p.name, /^[\w .&()+/,'-]{1,48}$/);
      if (p.keyName) assert.match(p.keyName, /^[A-Za-z0-9_.-]{1,64}$/);
    }
  });
  it("shows the day the list was taken (OMS-E9)", () => {
    assert.match(PROVIDERS_AS_OF, /^20\d\d-\d\d-\d\d$/);
    const html = renderToStaticMarkup(createElement(ProviderCatalog, { keyNames: [], onPick: () => {}, onPickLocal: () => {}, onClose: () => {} }));
    assert.ok(html.includes(`as of ${PROVIDERS_AS_OF}`));
  });
  it("lists the 9router API-key providers", () => {
    const ids = new Set(PROVIDERS_CURATED.map((p) => p.id));
    for (const id of ["openrouter", "openai", "anthropic", "google", "deepseek", "groq", "xai", "mistral", "togetherai", "fireworks-ai", "cerebras", "cohere", "nvidia", "siliconflow", "moonshotai", "zai", "nebius", "chutes"]) assert.ok(ids.has(id), id);
    assert.ok(PROVIDERS_MORE.length > 100);
  });
  it("searches by name, id or host", () => {
    const groq = PROVIDERS_CURATED.find((p) => p.id === "groq")!;
    assert.ok(matchPreset(groq, "GROQ") && matchPreset(groq, "api.groq.com") && !matchPreset(groq, "zzz"));
  });
});
