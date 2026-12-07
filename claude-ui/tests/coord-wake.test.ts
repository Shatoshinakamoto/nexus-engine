/**
 * File: claude-ui/tests/coord-wake.test.ts
 * Purpose: CWF-8 lib/coordWake: coordinator messages go into a running answer as a user turn (MPI), start
 *          an idle thread's next turn only when the person turned waking on, and stay unread otherwise.
 * Inputs: a fake bridge (coord.act inbox + chat events as the shell sends them); no shell, no model.
 * Security: the injected text starts with the fixed data header, carries the trust labels and escapes "<", and
 *           nothing is taken from the inbox when it cannot be delivered (no lost messages).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { handleChatEvent, newConversation, sendMessage } from "../src/lib/chat.ts";
import { wakeText, wakeThread, MAX_WAKE_CHARS } from "../src/lib/coordWake.ts";
import type { Bridge, InjectOptions } from "../src/bridge/types.ts";

const MSG = '<message id="ms_1" from="person" trust="person" kind="turn">\nYour turn on Owner PC &lt;now&gt;\n</message>\n';

let n = 0;
function fakeBridge(unread: number) {
  const injected: { content: string; o?: InjectOptions }[] = [];
  let inboxCalls = 0;
  let left = unread;
  const bridge = {
    chat: {
      start: async () => ({ ok: true, streamId: `stream_00000000000000e${n++}` }),
      cancel: async () => undefined,
      inject: async (_s: string, content: string, o?: InjectOptions) => {
        injected.push({ content, o });
        return { ok: true, mode: "native", when: "now" };
      },
    },
    coord: {
      act: async (action: string) => {
        assert.equal(action, "inbox");
        inboxCalls++;
        const got = left;
        left = 0;
        return { ok: true, value: { messages: Array.from({ length: got }, (_, i) => ({ id: `ms_${i}` })), rendered: got ? MSG : "", more: 0 } };
      },
    },
    vault: { write: async () => ({ ok: true }) },
  } as unknown as Bridge;
  return { bridge, injected, inbox: () => inboxCalls };
}

test("wake text: fixed data header, trust labels kept, bounded", () => {
  const t = wakeText(MSG);
  assert.ok(t.startsWith("[coordination] New messages"));
  assert.ok(t.includes('trust="person"') && t.includes("&lt;now&gt;"));
  assert.equal(wakeText("x".repeat(100_000)).length, MAX_WAKE_CHARS);
});

test("a running answer gets the messages as a new user turn (measured: changes course)", async () => {
  const { bridge, injected } = fakeBridge(1);
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "work on the build"))!;
  handleChatEvent(bridge, { streamId: sid, type: "inject-ready", mode: "native" } as never);
  handleChatEvent(bridge, { streamId: sid, type: "delta", content: "Running tests" } as never);
  let turns = 0;
  const r = await wakeThread(bridge, { threadId: "th_00000000000000b1", convId: conv, wakeIdle: false, startTurn: async () => void turns++ });
  assert.deepEqual(r, { how: "answer", delivered: 1 });
  assert.equal(turns, 0);
  assert.equal(injected.length, 1);
  assert.equal(injected[0]!.o, undefined, "plain turn injection, no as:context");
  assert.ok(injected[0]!.content.includes("Your turn on Owner PC"));
  handleChatEvent(bridge, { streamId: sid, type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } } as never);
});

test("an idle thread starts a turn only when waking is on; otherwise mail stays unread", async () => {
  const off = fakeBridge(2);
  const r1 = await wakeThread(off.bridge, { threadId: "th_00000000000000b1", convId: null, wakeIdle: false, startTurn: async () => assert.fail("no turn") });
  assert.deepEqual(r1, { how: "none", delivered: 0 });
  assert.equal(off.inbox(), 0, "nothing taken from the inbox");

  const on = fakeBridge(2);
  const sent: string[] = [];
  const r2 = await wakeThread(on.bridge, { threadId: "th_00000000000000b1", convId: null, wakeIdle: true, startTurn: async (t) => void sent.push(t) });
  assert.deepEqual(r2, { how: "turn", delivered: 2 });
  assert.equal(sent.length, 1);
  assert.ok(sent[0]!.startsWith("[coordination]"));
});

test("no mail: no turn, no injection", async () => {
  const { bridge, injected } = fakeBridge(0);
  const r = await wakeThread(bridge, { threadId: "th_00000000000000b1", convId: null, wakeIdle: true, startTurn: async () => assert.fail("no turn") });
  assert.deepEqual(r, { how: "none", delivered: 0 });
  assert.equal(injected.length, 0);
});
