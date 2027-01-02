/**
 * File: claude-ui/tests/chat-addons.test.ts
 * Purpose: UIX-23: the add-ons of a model are read from the runtime's list, matched to the model of the chat, and sent with it.
 * Security: a wrong id or a wrong shape is left out (CWE-20); the shell and the proxy check the id again.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { Bridge } from "../src/bridge/types.ts";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { newConversation, sendMessage } from "../src/lib/chat.ts";
import { addonsFor, readAddons } from "../src/lib/chatAddons.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";

const ID = "0a".repeat(32);

test("only whole ids are listed, and a chat finds the add-ons of its own model", () => {
  const list = readAddons({ models: [{ model: "tiny", adapters: [{ update_id: ID, name: "Tone", bytes: 5 }, { update_id: "../x", name: "bad" }, { update_id: "ff".repeat(32), name: " " }] }, { model: "other", adapters: [] }, { model: 3 }] });
  assert.deepEqual(list, [{ model: "tiny", addons: [{ id: ID, name: "Tone", bytes: 5 }, { id: "ff".repeat(32), name: "Add-on ffffffff", bytes: 0 }] }, { model: "other", addons: [] }]);
  for (const name of ["tiny", "tiny.nexus", "Tiny.nxm"]) assert.equal(addonsFor(list, name).length, 2, name);
  assert.deepEqual(addonsFor(list, "tiny2"), []);
  for (const odd of [null, "x", { models: "x" }, { models: [null] }]) assert.deepEqual(readAddons(odd), []);
});

test("the chosen add-on goes with the message, and adding one asks first", async () => {
  const starts: Record<string, unknown>[] = [];
  const bridge = {
    chat: { start: async (r: Record<string, unknown>) => (starts.push(r), { ok: true, data: { streamId: `s${starts.length}` } }), cancel: async () => ({ ok: true, data: {} }) },
    store: { set: async () => ({ ok: true, data: {} }) },
  } as unknown as Bridge;
  const chat = newConversation("tiny");
  await sendMessage(bridge, chat, "hi", { adapter: ID });
  await sendMessage(bridge, chat, "hi again");
  assert.equal(starts[0].adapter, ID);
  assert.equal("adapter" in starts[1], false);
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("adapterLibraryAdd") && RUNTIME_ACTIONS.includes("adapterLibrary"));
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "adapterLibraryAdd", { model: "tiny", path: "/a/b.nxu", confirmed: true }), { method: "POST", path: "/v1/nexus/adapters/library", body: { model: "tiny", path: "/a/b.nxu" } });
});
