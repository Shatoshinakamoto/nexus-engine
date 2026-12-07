/**
 * File: claude-ui/tests/compare.test.ts
 * Purpose: Compare two models in a Develop chat (plan DEV-17): the second model gets the same earlier history and the
 *          last prompt, "Use this one" swaps the chat's last answer and model, "Keep this one" leaves the chat alone,
 *          and the comparison conversation is removed either way.
 * Inputs: a fake bridge (no shell) that records each chat.start; chat events as the shell sends them.
 * Security: Connection ids ("conn:...") and malformed names are refused, so a comparison never leaves the computer
 *           (CWE-20, CWE-200); a running comparison is cancelled on close (CWE-400).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { handleChatEvent, newConversation, sendMessage } from "../src/lib/chat.ts";
import { COMPARE_TITLE, compareAnswer, comparePoint, endCompare, startCompare } from "../src/lib/compare.ts";
import { getState } from "../src/lib/store.ts";
import type { Bridge } from "../src/bridge/types.ts";

function fakeBridge() {
  const starts: { model: string; messages: { role: string; content: string }[] }[] = [];
  const cancels: string[] = [];
  let n = 0;
  const bridge = {
    chat: {
      start: async (r: { model: string; messages: { role: string; content: string }[] }) => {
        starts.push(r);
        n += 1;
        return { ok: true, streamId: `stream_cmp${String(n).padStart(13, "0")}` };
      },
      cancel: async (id: string) => {
        cancels.push(id);
      },
    },
    vault: { write: async () => ({ ok: true }) },
  } as unknown as Bridge;
  return { bridge, starts, cancels };
}

const finish = (bridge: Bridge, sid: string, text: string) => {
  handleChatEvent(bridge, { streamId: sid, type: "delta", content: text } as never);
  handleChatEvent(bridge, { streamId: sid, type: "done", stats: { promptTokens: 10, completionTokens: 3, totalMs: 900 } } as never);
};
const turnsOf = (id: string) => getState().conversations.find((c) => c.id === id)?.turns.map((t) => `${t.role}:${t.content}`);

test("the second model gets the same history and prompt; Use this one swaps the answer and model", async () => {
  const { bridge, starts } = fakeBridge();
  const conv = newConversation("model-a");
  finish(bridge, (await sendMessage(bridge, conv, "first"))!, "A1");
  finish(bridge, (await sendMessage(bridge, conv, "second"))!, "A2");
  assert.equal(comparePoint(getState().conversations.find((c) => c.id === conv)!.turns)?.prompt.content, "second");
  const r = await startCompare(bridge, conv, "model-b", { systemPrompt: "sys" });
  assert.ok(r.ok);
  const cmp = (r as { convId: string }).convId;
  const last = starts.at(-1)!;
  assert.equal(last.model, "model-b");
  assert.deepEqual(last.messages.map((m) => `${m.role}:${m.content}`), ["system:sys", "user:first", "assistant:A1", "user:second"]);
  assert.equal(getState().conversations.find((c) => c.id === cmp)?.title, COMPARE_TITLE);
  assert.equal(compareAnswer(cmp)?.streaming, true);
  finish(bridge, "stream_cmp0000000000003", "B2");
  assert.equal(compareAnswer(cmp)?.content, "B2");
  assert.equal(endCompare(bridge, conv, cmp, true), true);
  assert.deepEqual(turnsOf(conv), ["user:first", "assistant:A1", "user:second", "assistant:B2"]);
  assert.equal(getState().conversations.find((c) => c.id === conv)?.model, "model-b");
  assert.equal(turnsOf(cmp), undefined, "comparison removed");
});

test("Keep this one leaves the chat alone; a running comparison is cancelled; bad names are refused", async () => {
  const { bridge, cancels } = fakeBridge();
  const conv = newConversation("model-a");
  assert.equal((await startCompare(bridge, conv, "model-b")).ok, false, "nothing to compare yet");
  finish(bridge, (await sendMessage(bridge, conv, "q"))!, "A");
  for (const bad of ["conn:abc/gpt", "bad name", ""]) assert.equal((await startCompare(bridge, conv, bad)).ok, false, bad);
  const r = await startCompare(bridge, conv, "model-b");
  assert.ok(r.ok);
  const cmp = (r as { convId: string }).convId;
  assert.equal(endCompare(bridge, conv, cmp, true), false, "an unfinished answer is never used");
  assert.equal(cancels.length, 1);
  assert.deepEqual(turnsOf(conv), ["user:q", "assistant:A"]);
  assert.equal(getState().conversations.find((c) => c.id === conv)?.model, "model-a");
  assert.equal(turnsOf(cmp), undefined);
});
