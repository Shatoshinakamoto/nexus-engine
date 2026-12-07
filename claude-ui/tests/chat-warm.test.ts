/**
 * File: claude-ui/tests/chat-warm.test.ts
 * Purpose: LC-43 (docs/research/latency-candidates.md): the chat asks the proxy to load its model once per model
 *          per app run (`modelWarm`), sends only the model name, and tries again later when the proxy failed.
 * Inputs: a fake bridge that records proxy calls.
 * Security: checks that nothing but the model name leaves the window with this call (CWE-200) and that empty names
 *           are not sent.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { warmModel } from "../src/lib/chat.ts";
import type { Bridge } from "../src/bridge/types.ts";

function fakeBridge(ok: boolean): { bridge: Bridge; calls: [string, unknown][] } {
  const calls: [string, unknown][] = [];
  const bridge = {
    proxy: {
      call: async (action: string, body: unknown) => {
        calls.push([action, body]);
        return ok ? { ok: true, data: { done: true } } : { ok: false, error: "proxy down" };
      },
    },
  } as unknown as Bridge;
  return { bridge, calls };
}

const tick = () => new Promise((r) => setTimeout(r, 0));

test("warms each model once and sends only its name", async () => {
  const { bridge, calls } = fakeBridge(true);
  warmModel(bridge, " qwen-a ");
  warmModel(bridge, "qwen-a");
  warmModel(bridge, "");
  await tick();
  assert.deepEqual(calls, [["modelWarm", { model: "qwen-a" }]]);
});

test("a failed warm-up is tried again on the next visit", async () => {
  const { bridge, calls } = fakeBridge(false);
  warmModel(bridge, "qwen-b");
  await tick();
  warmModel(bridge, "qwen-b");
  await tick();
  assert.equal(calls.length, 2);
});
