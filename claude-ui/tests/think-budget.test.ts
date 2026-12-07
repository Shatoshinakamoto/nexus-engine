/**
 * File: claude-ui/tests/think-budget.test.ts
 * Purpose: DEV-18 Think on a NEXUS runtime model sends the runtime thinking budget (MPX-7) with the chat; other
 *          models never get it (the proxy refuses it for Ollama models instead of ignoring it).
 * Inputs: a fake bridge that records each chat.start; model-list entries as the proxy returns them.
 * Security: the budget is a fixed constant within the runtime's cap; the shell re-checks the range (CWE-20).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { isRuntimeModel, newConversation, sendMessage, THINK_BUDGET_TOKENS } from "../src/lib/chat.ts";
import type { Bridge } from "../src/bridge/types.ts";

function fakeBridge() {
  const starts: Record<string, unknown>[] = [];
  let n = 0;
  const bridge = {
    chat: {
      start: async (r: Record<string, unknown>) => {
        starts.push(r);
        return { ok: true, data: { streamId: `stream_${++n}` } };
      },
      cancel: async () => ({ ok: true, data: {} }),
    },
    store: { set: async () => ({ ok: true, data: {} }) },
  } as unknown as Bridge;
  return { bridge, starts };
}

test("runtime models are told apart from Ollama models by the proxy's model list", () => {
  assert.equal(isRuntimeModel({ name: "q", details: { format: "gguf-direct", nexus_direct_label: "q.gguf" } }), true);
  assert.equal(isRuntimeModel({ name: "n", details: { format: "nexus-v2" } }), true);
  assert.equal(isRuntimeModel({ name: "llama3.2:3b", details: { format: "gguf" } }), false);
  assert.equal(isRuntimeModel({ name: "x" }), false);
});

test("the thinking budget goes with the chat only when asked, within the runtime cap", async () => {
  const { bridge, starts } = fakeBridge();
  const convId = newConversation("qwen3-0.6b");
  await sendMessage(bridge, convId, "hi", { thinkTokens: THINK_BUDGET_TOKENS });
  await sendMessage(bridge, convId, "again");
  assert.equal(starts[0].thinkTokens, THINK_BUDGET_TOKENS);
  assert.ok(THINK_BUDGET_TOKENS > 0 && THINK_BUDGET_TOKENS <= 16384);
  assert.equal("thinkTokens" in starts[1], false);
});
