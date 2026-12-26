/**
 * File: claude-ui/tests/needs-you.test.ts
 * Purpose: SHP-19 in the desktop: the rows and their answers (NeedsYou.tsx), the notification (lib/needsYou.ts) and the
 *          preview's list (mockNeedsYou.ts).
 * Security: a notification is a number only (CWE-200); hostile titles are text (CWE-79); a model sees nothing (AC-6).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { NeedsRow, NeedsYouList } from "../src/bridge/needs-you-types";
import { mockCoordAct } from "../src/bridge/mockCoord";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { NeedsYouCard, repliesOf } from "../src/components/develop/NeedsYou";
import { noticeFor } from "../src/lib/needsYou";

const row = (over: Partial<NeedsRow> = {}): NeedsRow => ({
  key: "question:ms_1", machine: "", state: "waiting", kind: "question", projectId: "pj_1", threadId: "th_1", title: "Builder", detail: "Which colour?", at: 0, options: [], recommended: null, asks: true, snoozed: false, ...over,
});
const list = (rows: NeedsRow[], over: Partial<NeedsYouList> = {}): NeedsYouList => ({ rows, waiting: rows.length, snoozed: 0, unread: [], notice: "", ...over });
const html = (l: NeedsYouList) => renderToStaticMarkup(createElement(NeedsYouCard, { list: l, busy: false, all: false, setAll: () => {}, send: () => {}, snooze: () => {} }));

test("a notification says a number and only when more things wait", () => {
  const evil = list([row({ title: "secret plan" })], { notice: "secret plan" });
  assert.equal(noticeFor(null, evil), "One thing needs you.");
  assert.equal(noticeFor(1, { ...evil, waiting: 3 }), "3 things need you.");
  assert.equal(noticeFor(3, { ...evil, waiting: 3 }), "");
  assert.equal(noticeFor(3, { ...evil, waiting: 1 }), "");
});

test("each kind gets the answers of its own store, and none is chosen by itself", () => {
  const d = repliesOf(row({ kind: "decision", key: "decision:dc_1", options: ["Yes", "No"], recommended: 1 }));
  assert.deepEqual(d.map((x) => [x.label, x.best, x.reply.action, x.reply.payload]), [
    ["Yes", false, "decisionAnswer", { id: "dc_1", chosen: 0 }],
    ["No", true, "decisionAnswer", { id: "dc_1", chosen: 1 }],
  ]);
  assert.deepEqual(repliesOf(row({ kind: "held", key: "held:0123456789abcdef" })).map((x) => x.reply.action), ["turnsResend", "turnsDrop"]);
  assert.deepEqual(repliesOf(row({ kind: "automation", state: "running" })), []);
  assert.deepEqual(repliesOf(row({ kind: "memory" })), []);
});

test("waiting rows come first, hostile text is text, and gaps are named", () => {
  const h = html(list([row({ title: "<img src=x onerror=alert(1)>" }), row({ key: "thread:th_2", kind: "thread", state: "running", title: "Runner" })], { unread: ["board"] }));
  assert.doesNotMatch(h, /<img/);
  assert.ok(h.indexOf("Waiting for you") < h.indexOf("Runner"));
  assert.match(h, /Not everything could be read: board/);
  assert.match(html(list([])), /Nothing waits for you/);
});

test("the preview: a snoozed chat comes back with a new question, a model is refused", () => {
  const act = (a: "needsYou" | "needsYouSnooze" | "needsYouWake", p = {}, as: "person" | "model" = "person") => mockDevelopAct(a, p, as) as unknown as { ok: boolean; value: NeedsYouList };
  assert.equal(act("needsYou", {}, "model").ok, false);
  const before = act("needsYou").value;
  assert.ok(before.waiting > 0);
  const r = before.rows.find((x) => x.kind === "decision")!;
  assert.equal(act("needsYouSnooze", { id: r.key }).ok, true);
  assert.equal(act("needsYou").value.waiting, before.waiting - 1);
  assert.equal(act("needsYouWake", { id: r.key }).ok, true);
  assert.equal(mockCoordAct("decisionAnswer", { id: r.key.slice(9), chosen: 0 }).ok, true);
  assert.ok(!act("needsYou").value.rows.some((x) => x.key === r.key));
  assert.equal(act("needsYouSnooze", { id: "decision:none" }).ok, false);
});
