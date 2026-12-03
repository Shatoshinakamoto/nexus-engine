/**
 * File: claude-ui/tests/chat-follow-up.test.ts
 * Purpose: MPX-5 in the chat controller: a context update splits the reply with a "Context update:" turn, a queued
 *          follow-up splits it where the runtime says the follow-up's answer starts (now or when that text arrives),
 *          and follow-ups the answer never reached are reported when it ends.
 * Inputs: a fake bridge (no shell); chat events as the shell sends them.
 * Security: checks that untrusted event numbers cannot move text past what was received, that a follow-up event the
 *           window never queued changes nothing, and that only allow-listed option values are sent (CWE-20).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  canUndo,
  handleChatEvent,
  injectMessage,
  KEEP_GOING_PROMPT,
  KEEP_GOING_TOKENS,
  keepGoing,
  newConversation,
  queuedFollowUps,
  sendMessage,
  undoLastMessage,
} from "../src/lib/chat.ts";
import { getState } from "../src/lib/store.ts";
import type { Bridge, InjectOptions } from "../src/bridge/types.ts";

let n = 0;
function fakeBridge(): { bridge: Bridge; sent: (InjectOptions | undefined)[] } {
  const sent: (InjectOptions | undefined)[] = [];
  const id = `stream_00000000000000f${n++}`;
  const bridge = {
    chat: {
      start: async () => ({ ok: true, streamId: id }),
      cancel: async () => undefined,
      inject: async (_s: string, _c: string, o?: InjectOptions) => {
        sent.push(o);
        return { ok: true, mode: "native", when: o?.when ?? "now" };
      },
      undo: async () => ({ ok: true, undo: "dequeued" }),
    },
    vault: { write: async () => ({ ok: true }) },
  } as unknown as Bridge;
  return { bridge, sent };
}

const turns = (conv: string) => getState().conversations.find((c) => c.id === conv)!.turns.map((t) => `${t.role}:${t.content}`);
const stats = { promptTokens: null, completionTokens: null, totalMs: null };

test("a context update splits the reply and is sent with as=context", async () => {
  const { bridge, sent } = fakeBridge();
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "list"))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  ev({ type: "delta", content: "1, 2, " });
  assert.equal(await injectMessage(bridge, conv, "use semicolons", "context"), null);
  ev({ type: "delta", content: "3; 4" });
  ev({ type: "done", stats });
  assert.deepEqual(sent, [{ as: "context" }]);
  assert.deepEqual(turns(conv), ["user:list", "assistant:1, 2, ", "user:Context update: use semicolons", "assistant:3; 4"]);
});

test("a follow-up waits for the answer and splits where the runtime says, even inside a piece", async () => {
  const { bridge, sent } = fakeBridge();
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "hello?"))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  ev({ type: "delta", content: "HEL" });
  assert.equal(await injectMessage(bridge, conv, "now banana", "after"), null);
  assert.deepEqual(sent, [{ when: "after_answer" }]);
  assert.equal(queuedFollowUps(conv), 1);
  // MPX-5: a waiting follow-up can be undone before it enters the reply.
  assert.equal(canUndo(conv), true);
  // Nothing splits until the follow-up event.
  assert.deepEqual(turns(conv), ["user:hello?", "assistant:HEL"]);
  // The runtime says the follow-up's answer starts after 5 characters; 3 arrived so far.
  ev({ type: "follow-up", atChars: 5 });
  ev({ type: "delta", content: "LOBAN" });
  ev({ type: "delta", content: "ANA" });
  ev({ type: "done", stats });
  assert.deepEqual(turns(conv), ["user:hello?", "assistant:HELLO", "user:now banana", "assistant:BANANA"]);
});

test("a follow-up event for text already received moves the tail; restart mode splits at the next text", async () => {
  const { bridge } = fakeBridge();
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "q"))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  await injectMessage(bridge, conv, "one", "after");
  await injectMessage(bridge, conv, "two", "after");
  ev({ type: "delta", content: "ab" });
  ev({ type: "delta", content: "cd" });
  ev({ type: "follow-up", atChars: 2 });
  ev({ type: "follow-up", atChars: null });
  ev({ type: "delta", content: "ef" });
  // SECURITY: a follow-up event nobody queued changes nothing (CWE-20).
  ev({ type: "follow-up", atChars: 0 });
  ev({ type: "done", stats });
  assert.deepEqual(turns(conv), ["user:q", "assistant:ab", "user:one", "assistant:cd", "user:two", "assistant:ef"]);
  assert.equal(queuedFollowUps(conv), 0);
});

test("follow-ups the answer never reached are not split in and are reported", async () => {
  const { bridge } = fakeBridge();
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "q"))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  await injectMessage(bridge, conv, "later", "after");
  ev({ type: "delta", content: "cut" });
  ev({ type: "done", stats, followUpsDropped: 1 });
  assert.deepEqual(turns(conv), ["user:q", "assistant:cut"]);
  const t = getState().toasts ?? [];
  assert.ok(JSON.stringify(t).includes("Follow-up not sent"), JSON.stringify(t));
});

test("at most eight follow-ups wait per reply", async () => {
  const { bridge, sent } = fakeBridge();
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "q"))!;
  handleChatEvent(bridge, { streamId: sid, type: "inject-ready", mode: "native" });
  for (let i = 0; i < 8; i++) assert.equal(await injectMessage(bridge, conv, `f${i}`, "after"), null);
  assert.match((await injectMessage(bridge, conv, "f8", "after"))!, /Too many/);
  assert.equal(sent.length, 8);
});

test("MPX-5: undo removes the newest queued follow-up and returns its text; keepGoing sends extendTokens", async () => {
  const { bridge, sent } = fakeBridge();
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "write"))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  ev({ type: "delta", content: "Start" });
  assert.equal(await injectMessage(bridge, conv, "first follow-up", "after"), null);
  assert.equal(await injectMessage(bridge, conv, "second follow-up", "after"), null);
  assert.equal(queuedFollowUps(conv), 2);
  assert.equal(canUndo(conv), true);
  const undone = await undoLastMessage(bridge, conv);
  assert.deepEqual(undone, { ok: true, text: "second follow-up" });
  assert.equal(queuedFollowUps(conv), 1);
  assert.equal(await keepGoing(bridge, conv, KEEP_GOING_TOKENS), null);
  assert.equal(await injectMessage(bridge, conv, "finish cleanly", "boundary"), null);
  ev({ type: "done", stats });
  assert.deepEqual(sent.slice(-2), [
    { as: "context", extendTokens: KEEP_GOING_TOKENS },
    { when: "boundary" },
  ]);
  assert.ok(turns(conv).some((t) => t.includes(KEEP_GOING_PROMPT)));
});
