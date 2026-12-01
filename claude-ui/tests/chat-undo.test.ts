/**
 * File: claude-ui/tests/chat-undo.test.ts
 * Purpose: Undo of an added message in the chat controller (RCR-6 follow-up to MPI-12): the added user turn goes,
 *          the reply continues in the turn before it, and a runtime rollback trims the text by Unicode code points.
 * Inputs: a fake bridge (no shell); chat events as the shell sends them.
 * Security: checks that a rollback never keeps more than was received and that undo is refused when nothing was
 *           added (no unexpected turn changes from untrusted event numbers, CWE-20).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { canUndo, handleChatEvent, injectMessage, newConversation, sendMessage, undoLastMessage } from "../src/lib/chat.ts";
import { getState } from "../src/lib/store.ts";
import type { Bridge } from "../src/bridge/types.ts";

function fakeBridge(undo: "dequeued" | "scheduled"): { bridge: Bridge; undos: string[] } {
  const undos: string[] = [];
  const bridge = {
    chat: {
      start: async () => ({ ok: true, streamId: "stream_00000000000000u1" }),
      cancel: async () => undefined,
      inject: async () => ({ ok: true, mode: "native" }),
      undo: async (id: string) => {
        undos.push(id);
        return { ok: true, undo };
      },
    },
    vault: { write: async () => ({ ok: true }) },
  } as unknown as Bridge;
  return { bridge, undos };
}

const turns = (conv: string) => getState().conversations.find((c) => c.id === conv)!.turns.map((t) => `${t.role}:${t.content}`);

test("undo of a dequeued message folds the reply back into one turn and returns the text", async () => {
  const { bridge, undos } = fakeBridge("dequeued");
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "count"))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  ev({ type: "delta", content: "1 2 " });
  assert.equal(canUndo(conv), false);
  assert.equal(await injectMessage(bridge, conv, "stop"), null);
  assert.equal(canUndo(conv), true);
  ev({ type: "delta", content: "3 " });
  assert.deepEqual(turns(conv), ["user:count", "assistant:1 2 ", "user:stop", "assistant:3 "]);
  const r = await undoLastMessage(bridge, conv);
  assert.deepEqual(r, { ok: true, text: "stop" });
  assert.deepEqual(undos, [sid]);
  assert.deepEqual(turns(conv), ["user:count", "assistant:1 2 3 "]);
  ev({ type: "delta", content: "4" });
  ev({ type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } });
  assert.deepEqual(turns(conv), ["user:count", "assistant:1 2 3 4"]);
  assert.equal((await undoLastMessage(bridge, conv)).ok, false);
});

test("a scheduled undo plus the runtime's rollback trims by code points and drops the added turn", async () => {
  const { bridge } = fakeBridge("scheduled");
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "count"))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  ev({ type: "delta", content: "é😀a" }); // 3 code points, 4 UTF-16 units
  await injectMessage(bridge, conv, "stop");
  ev({ type: "delta", content: "bc" }); // generated before the message entered
  ev({ type: "delta", content: "STOP" }); // after it entered
  // The rollback arrives before the undo answer: the runtime keeps 4 characters ("é😀ab").
  ev({ type: "rollback", keepChars: 4 });
  assert.deepEqual(turns(conv), ["user:count", "assistant:é😀a", "user:stop", "assistant:b"]);
  const r = await undoLastMessage(bridge, conv);
  assert.equal(r.ok, true);
  assert.deepEqual(turns(conv), ["user:count", "assistant:é😀ab"]);
  ev({ type: "delta", content: "c" });
  assert.deepEqual(turns(conv), ["user:count", "assistant:é😀abc"]);
  // SECURITY: a rollback asking to keep more than was received keeps what was received (CWE-20).
  ev({ type: "rollback", keepChars: 1_000_000 });
  assert.deepEqual(turns(conv), ["user:count", "assistant:é😀abc"]);
  // A rollback before an added message's start removes that turn and its user turn.
  await injectMessage(bridge, conv, "again");
  ev({ type: "delta", content: "zz" });
  ev({ type: "rollback", keepChars: 2 });
  assert.deepEqual(turns(conv), ["user:count", "assistant:é😀"]);
  assert.equal(canUndo(conv), false);
});
