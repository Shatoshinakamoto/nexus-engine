/**
 * File: claude-ui/tests/chat-history.test.ts
 * Purpose: Tests for fitHistory (friction F2): a long chat is cut to what the shell accepts and keeps working.
 * Dependencies: node:test; ../src/lib/chat-history.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { ChatMessage } from "../src/bridge/types.ts";
import { fitHistory, HISTORY_MAX_BYTES, HISTORY_MAX_MESSAGES, HISTORY_MAX_MESSAGE_CHARS } from "../src/lib/chat-history.ts";

const turn = (i: number, size = 20): ChatMessage => ({ role: i % 2 === 0 ? "user" : "assistant", content: `m${i} ` + "x".repeat(size) });

describe("fitHistory", () => {
  it("leaves a short chat alone", () => {
    const msgs = Array.from({ length: 10 }, (_, i) => turn(i));
    const r = fitHistory(msgs);
    assert.deepEqual(r.messages, msgs);
    assert.equal(r.dropped, 0);
  });
  it("keeps a 600-message chat under the shell's 500-message cap, newest messages and the system prompt kept", () => {
    const msgs: ChatMessage[] = [{ role: "system", content: "be brief" }, ...Array.from({ length: 599 }, (_, i) => turn(i))];
    const r = fitHistory(msgs);
    assert.ok(r.messages.length <= 500);
    assert.equal(r.messages.length, HISTORY_MAX_MESSAGES);
    assert.deepEqual(r.messages[0], msgs[0]);
    assert.deepEqual(r.messages.at(-1), msgs.at(-1));
    assert.equal(r.dropped, 599 - (HISTORY_MAX_MESSAGES - 1));
  });
  it("keeps twenty 100,000-character messages under the 2 MiB request cap", () => {
    const msgs = Array.from({ length: 30 }, (_, i) => turn(i, 99_000));
    const r = fitHistory(msgs);
    const bytes = new TextEncoder().encode(JSON.stringify({ model: "m", messages: r.messages })).length;
    assert.ok(bytes <= 2 * 1024 * 1024);
    assert.ok(r.messages.length >= 15);
    assert.deepEqual(r.messages.at(-1), msgs.at(-1));
  });
  it("counts multi-byte text by its UTF-8 size", () => {
    const msgs = Array.from({ length: 12 }, (_, i) => ({ role: i % 2 ? "assistant" : "user", content: "€".repeat(95_000) }) as ChatMessage);
    const r = fitHistory(msgs);
    assert.ok(new TextEncoder().encode(JSON.stringify(r.messages)).length <= HISTORY_MAX_BYTES);
  });
  it("always sends the newest message, shortened only when it is over the per-message cap", () => {
    const r = fitHistory([turn(0), { role: "user", content: "y".repeat(HISTORY_MAX_MESSAGE_CHARS + 50) }]);
    assert.equal(r.messages.at(-1)?.content.length, HISTORY_MAX_MESSAGE_CHARS);
  });
  it("handles an empty list", () => {
    assert.deepEqual(fitHistory([]), { messages: [], dropped: 0 });
  });
});
