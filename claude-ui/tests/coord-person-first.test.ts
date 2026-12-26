/**
 * File: claude-ui/tests/coord-person-first.test.ts
 * Purpose: SHP-17 in the desktop: the resource card's person-first controls (CoordResourceCard.tsx) and the preview
 *          store's take-over, emergency stop and resume (mockCoord.ts).
 * Security: checks that hostile names render as text (CWE-79), and that ordering never crosses a priority class.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { CoordResource } from "../src/bridge/coord-types";
import { mockCoordAct, mockCoordGet } from "../src/bridge/mockCoord";
import CoordResourceCard, { leftText, movedOrder } from "../src/components/develop/CoordResourceCard";

const A = "th_0000000000000001";
const B = "th_0000000000000002";
const res = (over: Partial<CoordResource> = {}): CoordResource => ({
  id: "rs_00000000000000a1", projectId: "pj_00000000000000d1", name: "Owner PC", capacity: 1, leaseSecs: 600, order: "fifo", backfill: true,
  holders: [{ threadId: A, units: 1, note: "bench", since: 0, until: 120_000 }], queue: [], heldMs: [], createdAt: 0, ...over,
});
const html = (r: CoordResource) => renderToStaticMarkup(createElement(CoordResourceCard, { res: r, name: (x: string) => (x === "person" ? "You" : x), act: async () => true, now: 0 }));

test("the card offers need, stop and the switch, and shows class and time left", () => {
  const h = html(res());
  assert.match(h, /I need it now/);
  assert.match(h, /Stop everyone/);
  assert.match(h, /Take over at once/);
  assert.match(h, /agent/); // a record from before SHP-17 has no class
  assert.match(h, /2 min left/);
  assert.doesNotMatch(h, /Resume|I am done with it/);
});

test("stopped and held states swap the buttons", () => {
  const stopped = html(res({ paused: true, holders: [] }));
  assert.match(stopped, /Stopped by you/);
  assert.match(stopped, /Resume/);
  assert.doesNotMatch(stopped, /Stop everyone/);
  const mine = html(res({ holders: [{ threadId: "person", class: "human", units: 1, note: "", since: 0, until: 1 }], movedAside: [[A, 2]], queue: [{ threadId: A, class: "agent", front: true, units: 1, note: "", joinedAt: 0, skipped: 0 }] }));
  assert.match(mine, /I am done with it/);
  assert.match(mine, /moved aside 2 time\(s\)/);
  assert.doesNotMatch(mine, /I need it now|Free it now/);
});

test("names and notes render as text", () => {
  const h = html(res({ name: "<img src=x onerror=alert(1)>", holders: [{ threadId: A, units: 1, note: "<script>x</script>", since: 0, until: 1 }] }));
  assert.doesNotMatch(h, /<img|<script/);
});

test("ordering stays inside a class", () => {
  const w = (threadId: string, c?: "human" | "agent" | "automation") => ({ threadId, class: c, units: 1, note: "", joinedAt: 0, skipped: 0 });
  const r = res({ queue: [w("person", "human"), w(A), w(B, "agent"), w("th_0000000000000003", "automation")] });
  assert.equal(movedOrder(r, 1, -1), null);
  assert.deepEqual(movedOrder(r, 1, 1), ["person", B, A, "th_0000000000000003"]);
  assert.equal(movedOrder(r, 2, 1), null);
  assert.equal(movedOrder(r, 0, -1), null);
  assert.equal(leftText(-5, 0), "time is up");
  assert.equal(leftText(40_000, 0), "40 s left");
});

test("preview: take over, stop and resume follow the shell", () => {
  const r0 = mockCoordGet().coord.resources[0]!;
  const id = { resourceId: r0.id };
  const holder = r0.holders[0]!.threadId;
  const now = () => mockCoordGet().coord.resources[0]!;
  // Without the switch the person waits first in line.
  assert.deepEqual(mockCoordAct("queueJoin", id), { ok: true, value: { granted: false, movedAside: [] } });
  assert.equal(now().queue[0]!.threadId, "person");
  assert.equal(mockCoordAct("queueLeave", id).ok, true);
  assert.equal(mockCoordAct("resourceSet", { ...id, takeover: true }).ok, true);
  assert.deepEqual(mockCoordAct("queueJoin", id), { ok: true, value: { granted: true, movedAside: [holder] } });
  assert.equal(now().queue[0]!.threadId, holder);
  assert.ok(mockCoordGet().coord.messages.some((m) => m.to === holder && m.kind === "moved-aside"));
  assert.equal(mockCoordAct("resourceStop", id).ok, true);
  assert.equal(now().holders.length, 0);
  assert.equal(mockCoordAct("resourceResume", id).ok, true);
  assert.equal(now().holders[0]!.threadId, holder);
  assert.equal(mockCoordAct("resourceResume", id).ok, false);
});
