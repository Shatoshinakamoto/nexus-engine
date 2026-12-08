/**
 * File: claude-ui/tests/chat-confidence.test.ts
 * Purpose: CAP-358 confidence colours in the chat controller: `epistemic` events from the shell land on the right
 *          turn, later spans re-colour earlier ones, a rollback trims colours with the text, a follow-up split moves
 *          colours onto the new turn, and the view's segments cover the text exactly by code points.
 * Inputs: a fake bridge (no shell); chat events as the shell sends them.
 * Security: malformed spans (bad colours, negative or reversed ranges, huge numbers) are dropped, and segments never
 *           reach past the text the turn holds (CWE-20, CWE-400).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { handleChatEvent, injectMessage, newConversation, sendMessage } from "../src/lib/chat.ts";
import { cleanSpan, coverage, MAX_TURN_SPANS, mergeSpans, segments } from "../src/lib/confidence.ts";
import { getState } from "../src/lib/store.ts";
import type { Bridge } from "../src/bridge/types.ts";

function fakeBridge(): { bridge: Bridge; starts: unknown[] } {
  const starts: unknown[] = [];
  const bridge = {
    chat: {
      start: async (req: unknown) => {
        starts.push(req);
        return { ok: true, streamId: `stream_0000000000000c${starts.length.toString().padStart(2, "0")}` };
      },
      cancel: async () => undefined,
      inject: async () => ({ ok: true, mode: "native" }),
    },
    vault: { write: async () => ({ ok: true }) },
  } as unknown as Bridge;
  return { bridge, starts };
}

const turnsOf = (conv: string) => getState().conversations.find((c) => c.id === conv)!.turns;
// Deferred patches are applied on the next frame (setStateDeferred); wait for it.
const frame = () => new Promise((r) => setTimeout(r, 40));

test("confidence is requested only when asked, and spans colour the streamed text", async () => {
  const { bridge, starts } = fakeBridge();
  const conv = newConversation("m");
  await sendMessage(bridge, conv, "plain");
  assert.equal((starts[0] as { confidence?: boolean }).confidence, undefined);
  const sid = (await sendMessage(bridge, conv, "The capital is Paris. Say it.", { confidence: true }))!;
  assert.equal((starts[1] as { confidence?: boolean }).confidence, true);
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "delta", content: "The capital is Paris. " });
  ev({ type: "epistemic", spans: [{ start: 0, end: 15, highlight: "yellow" }, { start: 15, end: 22, highlight: "red" }] });
  // The runtime re-colours a copied run green once it is long enough.
  ev({ type: "epistemic", spans: [{ start: 0, end: 21, highlight: "green" }] });
  ev({ type: "delta", content: "Ça va 👍" });
  ev({ type: "epistemic", spans: [{ start: 22, end: 30, highlight: "yellow" }, { start: -1, end: 3, highlight: "red" }, { start: 5, end: 2, highlight: "red" }, { start: 0, end: 2, highlight: "blue" }] });
  ev({ type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } });
  await frame();
  const reply = turnsOf(conv).at(-1)!;
  assert.equal(reply.content, "The capital is Paris. Ça va 👍");
  assert.deepEqual(reply.epistemic, [
    { start: 0, end: 21, highlight: "green" },
    { start: 21, end: 22, highlight: "red" },
    { start: 22, end: 30, highlight: "yellow" },
  ]);
  const segs = segments(reply.content, reply.epistemic);
  assert.equal(segs.map((s) => s.text).join(""), reply.content, "segments cover the text exactly");
  assert.deepEqual(segs.map((s) => s.highlight), ["green", "red", "yellow"]);
  assert.equal(segs[2].text, "Ça va 👍", "the emoji is one code point, never split");
  assert.deepEqual(coverage(reply.content, reply.epistemic), { green: 72, yellow: 24, red: 3 });
});

test("a rollback trims colours and a follow-up split moves them to the new turn", async () => {
  const { bridge } = fakeBridge();
  const conv = newConversation("m");
  const sid = (await sendMessage(bridge, conv, "count", { confidence: true }))!;
  const ev = (e: object) => handleChatEvent(bridge, { streamId: sid, ...e } as never);
  ev({ type: "inject-ready", mode: "native" });
  ev({ type: "delta", content: "1 2 3 " });
  ev({ type: "epistemic", spans: [{ start: 0, end: 6, highlight: "yellow" }] });
  ev({ type: "rollback", keepChars: 4 });
  await frame();
  assert.deepEqual(turnsOf(conv).at(-1)!.epistemic, [{ start: 0, end: 4, highlight: "yellow" }]);
  // An added message splits the reply: colours after the split belong to the new assistant turn.
  assert.equal(await injectMessage(bridge, conv, "stop"), null);
  ev({ type: "delta", content: "ok" });
  ev({ type: "epistemic", spans: [{ start: 2, end: 6, highlight: "red" }] });
  ev({ type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } });
  await frame();
  const t = turnsOf(conv);
  assert.deepEqual(t.map((x) => `${x.role}:${x.content}`), ["user:count", "assistant:1 2 ", "user:stop", "assistant:ok"]);
  assert.deepEqual(t[1].epistemic, [{ start: 0, end: 2, highlight: "yellow" }, { start: 2, end: 4, highlight: "red" }]);
  assert.deepEqual(t[3].epistemic, [{ start: 0, end: 2, highlight: "red" }]);
});

test("span checks and caps", () => {
  assert.equal(cleanSpan({ start: 0, end: 1, highlight: "green" })?.highlight, "green");
  for (const bad of [null, 3, { start: 0, end: 1 }, { start: 1.5, end: 2, highlight: "red" }, { start: 2, end: 2, highlight: "red" }, { start: 0, end: 1, highlight: "<b>" }]) {
    assert.equal(cleanSpan(bad), null, JSON.stringify(bad));
  }
  const many = Array.from({ length: MAX_TURN_SPANS + 500 }, (_, i) => ({ start: i, end: i + 1, highlight: (i % 2 ? "red" : "green") as "red" | "green" }));
  assert.equal(mergeSpans(undefined, many).length, MAX_TURN_SPANS);
  // Spans past the text are clipped, not shown.
  assert.deepEqual(segments("abc", [{ start: 1, end: 99, highlight: "red" }]), [
    { text: "a", highlight: null },
    { text: "bc", highlight: "red" },
  ]);
});
