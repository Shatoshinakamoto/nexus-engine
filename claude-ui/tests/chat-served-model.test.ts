/**
 * File: claude-ui/tests/chat-served-model.test.ts
 * Purpose: NSR-15 and NSR-17 (nexus-p2p-network docs/features/network-selection-and-9router-plan.md section 2.2):
 *          the chat stores the model the proxy really answered with (x-nexus-served-model) and the backend that
 *          answered (x-nexus-upstream), and a new chat starts on the Settings default when the proxy serves it.
 * Inputs: header maps as the shell passes them on (already filtered to x-nexus-*).
 * Security: hostile header values (markup, control characters, huge strings) must be dropped, not stored
 *           (CWE-20, CWE-79, CWE-400; NIST SI-10).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { initialChatModel, servedFacts } from "../src/lib/chat.ts";

test("servedFacts keeps plain served model and upstream", () => {
  assert.deepEqual(servedFacts({ "x-nexus-served-model": "qwen2.5:1.5b", "x-nexus-upstream": "ollama" }), {
    servedModel: "qwen2.5:1.5b",
    upstream: "ollama",
  });
  assert.deepEqual(servedFacts({ "x-nexus-upstream": "remote:my-gateway" }), { upstream: "remote:my-gateway" });
  assert.deepEqual(servedFacts({ "x-nexus-served-model": "hf.co/org/model-GGUF:Q4_K_M" }), { servedModel: "hf.co/org/model-GGUF:Q4_K_M" });
});

test("servedFacts drops missing and hostile values", () => {
  assert.deepEqual(servedFacts(undefined), {});
  assert.deepEqual(servedFacts({}), {});
  assert.deepEqual(servedFacts({ "x-nexus-served-model": "<img src=x onerror=alert(1)>" }), {});
  assert.deepEqual(servedFacts({ "x-nexus-served-model": "a\nb" }), {});
  assert.deepEqual(servedFacts({ "x-nexus-served-model": "m".repeat(201) }), {});
  assert.deepEqual(servedFacts({ "x-nexus-upstream": "Ollama" }), {});
  assert.deepEqual(servedFacts({ "x-nexus-upstream": "remote:a b" }), {});
});

test("initialChatModel prefers the Settings default when it is served", () => {
  assert.equal(initialChatModel("llama3.2", ["qwen2.5:1.5b", "llama3.2:latest"]), "llama3.2:latest");
  assert.equal(initialChatModel("llama3.2", ["qwen2.5:1.5b"]), "qwen2.5:1.5b");
  assert.equal(initialChatModel("llama3.2", []), "llama3.2");
  assert.equal(initialChatModel("llama3.2", null), "llama3.2");
});
