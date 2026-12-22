/**
 * File: claude-ui/tests/nxdb-store-pick.test.ts
 * Purpose: NXDB-PC-20 finding 2 (2026-12-21): a chat with an NXDB store picked sends its name (`nxdbStore`, which the
 *          shell turns into the runtime's `nexus_nxdb`); a chat with none sends nothing.
 * Inputs: a fake bridge that records each chat.start.
 * Security: only the store's name is sent; the shell re-checks it against the runtime's name allow-list (CWE-22).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { cleanNxdb, newConversation, nxdbChoices, nxdbPickerOptions, sendMessage } from "../src/lib/chat.ts";
import type { Bridge } from "../src/bridge/types.ts";

test("the picked NXDB store goes with the chat, and only when one is picked", async () => {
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
  const convId = newConversation("qwen3.5-0.8b");
  await sendMessage(bridge, convId, "what does semver say about major versions?", { nxdbStore: "semver" });
  await sendMessage(bridge, convId, "thanks");
  assert.equal(starts[0].nxdbStore, "semver");
  assert.equal("nxdbStore" in starts[1], false);
});

// NXDB-PC-26 (2026-12-21): the picker says when the runtime adds a store by itself, and replies keep their sources.
test("the empty choice names the store the runtime adds automatically", () => {
  const c = nxdbChoices({
    enabled: true,
    auto_bound: true,
    stores: [
      { name: "web", ok: true, model: "qwen3.5-0.8b.nxm" },
      { name: "docs", ok: true },
      { name: "gone", ok: false, model: "other" },
      { name: "../x", ok: true },
    ],
  });
  assert.deepEqual(c.names, ["web", "docs"]);
  assert.equal(nxdbPickerOptions(c, "qwen3.5-0.8b")[0].label, "Store: web (automatic)");
  assert.equal(nxdbPickerOptions(c, "llama3")[0].label, "No store");
  assert.equal(nxdbPickerOptions(nxdbChoices({ enabled: true, auto_bound: false, stores: [{ name: "web", ok: true, model: "qwen3.5-0.8b" }] }), "qwen3.5-0.8b")[0].label, "No store");
  assert.deepEqual(nxdbChoices({ enabled: false, stores: [{ name: "web", ok: true }] }).names, []);
});

test("a reply's NXDB sources are kept only in the shell's shape", () => {
  assert.deepEqual(cleanNxdb({ store: "web", sources: [{ n: 1, label: "https://semver.org/#part-2" }, { n: 0, label: "x" }, { n: 2, label: 5 }] }), {
    store: "web",
    sources: [{ n: 1, label: "https://semver.org/#part-2" }],
  });
  assert.equal(cleanNxdb({ store: "../x", sources: [] }), null);
  assert.equal(cleanNxdb(undefined), null);
  assert.deepEqual(cleanNxdb({ store: "web", sources: "no" }), { store: "web", sources: [] });
});
