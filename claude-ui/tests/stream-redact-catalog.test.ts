/**
 * File: claude-ui/tests/stream-redact-catalog.test.ts
 * Purpose: Unit tests for the chat stream decoder and receipt parser (src/shared/stream.ts), the redactor used for
 *          diagnostics and exported logs (src/shared/redact.ts), and the model catalog helpers
 *          (src/shared/catalog.ts).
 * Inputs: split, malformed and oversized streams; text with secrets; hostile catalog answers.
 * Security: stream line cap (CWE-400) and no evaluation of stream text (CWE-94); only `x-nexus-*` headers reach the
 *           UI (CWE-200); secrets and personal data are masked before export (CWE-532, NIST AU-9); catalog requests
 *           stay on fixed https hosts and links are rebuilt from ids (CWE-918, CWE-601).
 * Dependencies: node:test, node:assert.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { MAX_LINE_BYTES, NdjsonDecoder, chunkStats, chunkText, filterNexusHeaders, parseReceipt } from "../src/shared/stream.ts";
import { redact } from "../src/shared/redact.ts";
import { OLLAMA_PULL_REF, assertCatalogUrl, catalogRequest, installedNames, normalizeCatalog } from "../src/shared/catalog.ts";

test("NDJSON decoder joins lines split across chunks", () => {
  const d = new NdjsonDecoder();
  assert.deepEqual(d.push('{"message":{"content":"Hel'), []);
  assert.deepEqual(d.push('lo"}}\n{"done":'), [{ message: { content: "Hello" } }]);
  assert.deepEqual(d.push("true}"), []);
  assert.deepEqual(d.flush(), [{ done: true }]);
  assert.deepEqual(d.flush(), []);
});

test("NDJSON decoder accepts SSE framing and skips anything that is not a JSON object", () => {
  const d = new NdjsonDecoder();
  const out = d.push('data: {"choices":[{"delta":{"content":"a"}}]}\n\n[1,2]\n"text"\nnot json\nnull\ndata: [DONE]\n');
  assert.deepEqual(out, [{ choices: [{ delta: { content: "a" } }] }, { done: true }]);
});

test("NDJSON decoder refuses an unbounded line and recovers", () => {
  const d = new NdjsonDecoder();
  assert.throws(() => d.push("x".repeat(MAX_LINE_BYTES + 1)), /exceeded 1 MiB/);
  assert.deepEqual(d.push('{"ok":1}\n'), [{ ok: 1 }], "the buffer was cleared");
});

test("only x-nexus-* headers pass, lower-cased, capped in size and number", () => {
  const headers = filterNexusHeaders([
    ["Set-Cookie", "session=abc"],
    ["Authorization", "Bearer abc"],
    ["X-Nexus-Packed-Tokens", "412"],
    ["x-nexus-long", "v".repeat(1000)],
    [`x-nexus-${"n".repeat(80)}`, "too long a name"],
  ]);
  assert.deepEqual(Object.keys(headers).sort(), ["x-nexus-long", "x-nexus-packed-tokens"]);
  assert.equal(headers["x-nexus-long"].length, 256);
  const many = filterNexusHeaders(Array.from({ length: 100 }, (_, i) => [`x-nexus-h${i}`, "1"] as [string, string]));
  assert.equal(Object.keys(many).length, 32);
});

test("receipts compute savings only from real numbers", () => {
  const r = parseReceipt({ "x-nexus-original-tokens": "4812", "x-nexus-packed-tokens": "412", "x-nexus-prefix-hash": "9f3c2a71", "x-nexus-execution-mode": "mock" });
  assert.deepEqual(r, { originalTokens: 4812, packedTokens: 412, tokensSaved: 4400, savedPercent: 91.4, prefixHash: "9f3c2a71", executionMode: "mock", imagesDeduped: null });
  const empty = parseReceipt({});
  assert.deepEqual(empty, { originalTokens: null, packedTokens: null, tokensSaved: null, savedPercent: null, prefixHash: null, executionMode: null, imagesDeduped: null });
  const hostile = parseReceipt({ "x-nexus-original-tokens": "-5", "x-nexus-packed-tokens": "1e9", "x-nexus-prefix-hash": "<script>", "x-nexus-execution-mode": "a\nb" });
  assert.equal(hostile.originalTokens, null);
  assert.equal(hostile.packedTokens, null);
  assert.equal(hostile.prefixHash, null);
  assert.equal(hostile.executionMode, null);
  assert.equal(parseReceipt({ "x-nexus-original-tokens": "100", "x-nexus-packed-tokens": "150" }).tokensSaved, 0, "never negative");
});

test("chunk text and stats read Ollama and OpenAI shapes", () => {
  assert.equal(chunkText({ message: { content: "hi" } }), "hi");
  assert.equal(chunkText({ choices: [{ delta: { content: "yo" } }] }), "yo");
  assert.equal(chunkText({ response: "gen" }), "gen");
  assert.equal(chunkText({ message: { content: 5 } }), "");
  assert.deepEqual(chunkStats({ prompt_eval_count: 12, eval_count: 40, total_duration: 2_500_000_000 }), { promptTokens: 12, completionTokens: 40, totalMs: 2500 });
  assert.deepEqual(chunkStats({ eval_count: -1, total_duration: "x" }), { promptTokens: null, completionTokens: null, totalMs: null });
});

// Fake credentials, assembled at run time so secret scanners (gitleaks) do not flag this file.
const FAKE = {
  anthropic: ["sk", "ant", "TESTONLYVALUE1234567890"].join("-"),
  hf: "hf" + "_" + "abcdefghijklmnopqrstu",
  gh: "ghp" + "_" + "abcdefghijklmnopqrstuvwxyz0123",
  aws: "AK" + "IA" + "ABCDEFGHIJKLMNOP",
  apiKey: ["api", "key"].join("_") + "=" + "supersecretvalue",
};

test("redaction masks tokens, credentials, emails, home folders and private addresses", () => {
  const input = [
    "Authorization: Bearer abcdefghijklmnop",
    `key ${FAKE.anthropic} and ${FAKE.hf}`,
    `gh: ${FAKE.gh} aws ${FAKE.aws}`,
    `${FAKE.apiKey} password: 'hunter22'`,
    "mail me at someone@example.com",
    "/home/alice/models C:\\Users\\Bob\\AppData /Users/carol/x",
    "peer 192.168.1.20 and 10.0.0.5 and 172.20.1.1",
  ].join("\n");
  const out = redact(input);
  for (const leaked of ["abcdefghijklmnop", FAKE.anthropic, FAKE.hf, FAKE.gh, FAKE.aws, "supersecretvalue", "hunter22", "someone@example.com", "alice", "Bob", "carol", "192.168.1.20", "10.0.0.5", "172.20.1.1"]) {
    assert.ok(!out.includes(leaked), `leaked ${leaked} in:\n${out}`);
  }
  assert.match(out, /\[REDACTED_EMAIL\]/);
  assert.match(out, /\/home\/\[USER\]\/models/);
});

test("redaction leaves ordinary text, loopback addresses and public IPs alone", () => {
  const text = "Proxy listening on 127.0.0.1:11435; peer 8.8.8.8; token budget 2048; 172.32.0.1 is public";
  assert.equal(redact(text), text);
});

test("catalog search goes to the fixed Hugging Face host with an encoded, bounded query", () => {
  const r = catalogRequest("huggingface", "  llama & mistral/../x  ");
  assert.equal(r.host, "huggingface.co");
  assert.equal(new URL(r.url).searchParams.get("search"), "llama & mistral/../x");
  assert.equal(new URL(r.url).hostname, "huggingface.co");
  assert.equal(new URL(catalogRequest("huggingface", "q".repeat(500)).url).searchParams.get("search")?.length, 100);
  assert.throws(() => catalogRequest("ollama", "llama"), /no public search API/);
  assert.throws(() => catalogRequest("evil", "x"), /Unknown catalog source/);
});

test("catalog URLs must be plain https on the source's own host", () => {
  assertCatalogUrl("huggingface", "https://huggingface.co/api/models?search=x");
  for (const bad of ["http://huggingface.co/api", "https://huggingface.co.evil.example/api", "https://evil.example/huggingface.co", "https://u:p@huggingface.co/", "https://huggingface.co:8443/", "https://ollama.com/"]) {
    assert.throws(() => assertCatalogUrl("huggingface", bad), Error, bad);
  }
});

test("catalog rows are validated and links rebuilt from the id", () => {
  const rows = normalizeCatalog("huggingface", [
    { id: "meta-llama/Llama-3.2-1B", downloads: 1200, pipeline_tag: "text-generation", tags: ["gguf", 5, "llama"], lastModified: "2026-01-01" },
    { id: "javascript:alert(1)/x" },
    { id: "../../etc/passwd" },
    null,
    "row",
    { modelId: "org/model", downloads: -3, url: "https://evil.example" },
  ]);
  assert.deepEqual(
    rows.map((r) => [r.id, r.url, r.downloads]),
    [
      ["meta-llama/Llama-3.2-1B", "https://huggingface.co/meta-llama/Llama-3.2-1B", 1200],
      ["org/model", "https://huggingface.co/org/model", null],
    ],
  );
  assert.equal(rows[0].description, "text-generation · gguf · llama");
  const ollama = normalizeCatalog("ollama", { models: [{ name: "Llama3.2", pulls: 10 }, { name: "user/tool-model" }, { name: "bad name" }] });
  assert.deepEqual(ollama.map((r) => r.url), ["https://ollama.com/library/llama3.2", "https://ollama.com/user/tool-model"]);
  assert.equal(normalizeCatalog("huggingface", Array.from({ length: 80 }, (_, i) => ({ id: `o/m${i}` }))).length, 50);
});

test("pull names and installed model names", () => {
  for (const ok of ["llama3.2", "llama3.2:1b", "qwen2.5-coder:7b-instruct-q4_K_M", "user/model:latest"]) assert.ok(OLLAMA_PULL_REF.test(ok), ok);
  for (const bad of ["", "Llama3", "a b", "../x", "a/b/c", "x;rm", "https://evil.example/m", "-rf"]) assert.ok(!OLLAMA_PULL_REF.test(bad), bad);
  assert.deepEqual([...installedNames({ models: [{ name: "llama3.2:latest" }, { name: 5 }, {}, { name: "qwen:7b" }] })], ["llama3.2", "qwen"]);
  assert.equal(installedNames(null).size, 0);
});
