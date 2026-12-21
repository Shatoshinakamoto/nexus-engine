/**
 * File: claude-ui/tests/nxdb-store-pick.test.ts
 * Purpose: NXDB-PC-20 finding 2 (2026-12-21): a chat with an NXDB store picked sends its name (`nxdbStore`, which the
 *          shell turns into the runtime's `nexus_nxdb`); a chat with none sends nothing.
 * Inputs: a fake bridge that records each chat.start.
 * Security: only the store's name is sent; the shell re-checks it against the runtime's name allow-list (CWE-22).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { newConversation, sendMessage } from "../src/lib/chat.ts";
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
