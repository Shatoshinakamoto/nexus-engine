/**
 * File: claude-ui/tests/telemetry.test.ts
 * Purpose: Tests for the Runtime › Live telemetry tab helpers (lib/telemetry.ts) and the `telemetryRecent` endpoint
 *          rule (shared/endpoints.ts): filter validation, hostile answers, the bounded list, gap counting.
 * Security: hostile filters (upper case, spaces, separators, too many / too long names, non-strings) must be refused
 *           before any request, and malformed or non-finite events must be dropped (CWE-20, CWE-74, CWE-400).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { DB_TOPIC_GROUPS, MAX_EVENTS, MAX_TOPICS, merge, parsePage, parseTopicFilter, valueText, type TelemetryEvent } from "../src/lib/telemetry";
import { PROXY_ENDPOINTS, resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { PROXY_ACTIONS, RUNTIME_ACTIONS, SENSITIVE_PROXY_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

const ev = (seq: number, over: Partial<TelemetryEvent> = {}): TelemetryEvent => ({
  seq, at_unix_ms: 1_765_000_000_000 + seq, topic: "mesh.sync", id: "team", kind: "progress", value: seq, total: 10, done: false, coalesced: 0, ...over,
});

test("telemetryRecent is a read-only runtime action", () => {
  assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("telemetryRecent"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("telemetryRecent"));
});

test("topic filter: normalised, deduplicated, refused when malformed", () => {
  assert.deepEqual(parseTopicFilter(" Mesh.Sync,  mesh.sync cognitive_git.fork "), { ok: true, value: "mesh.sync,cognitive_git.fork" });
  assert.deepEqual(parseTopicFilter(""), { ok: true, value: "" });
  assert.equal(parseTopicFilter("mesh/sync").ok, false);
  assert.equal(parseTopicFilter("a".repeat(65)).ok, false);
  assert.equal(parseTopicFilter(Array.from({ length: MAX_TOPICS + 1 }, (_, i) => `t${i}`).join(",")).ok, false);
  assert.equal(parseTopicFilter("mesh.sync‮").ok, false);
});

test("endpoint: same rule as the runtime, cursor clamps to 0", () => {
  const r = (b: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS, "telemetryRecent", b);
  assert.deepEqual(r({ topics: "mesh.sync,cognitive_git.fork", after: 42 }), { method: "GET", path: "/v1/nexus/telemetry/recent?topics=mesh.sync,cognitive_git.fork&after=42" });
  assert.equal(r({}).path, "/v1/nexus/telemetry/recent?after=0");
  assert.equal(r({ topics: null, after: 7 }).path, "/v1/nexus/telemetry/recent?after=7");
  for (const after of [-1, 1.5, "9", 2 ** 53]) assert.ok(r({ topics: "mesh.sync", after }).path.endsWith("after=0"));
  for (const topics of ["Mesh.Sync", "mesh sync", "a".repeat(65), ["mesh.sync"], "mesh.sync%2F..", "mesh.sync&admin=1", Array.from({ length: 33 }, (_, i) => `t${i}`).join(",")]) {
    assert.throws(() => r({ topics }), /Invalid topics/);
  }
});

test("dbTelemetryRecent (SQLite-NX database bus, CAP-1286..1293): read-only proxy action, same rule, its own path", () => {
  assert.ok((PROXY_ACTIONS as readonly string[]).includes("dbTelemetryRecent"));
  assert.ok(!(SENSITIVE_PROXY_ACTIONS as readonly string[]).includes("dbTelemetryRecent"));
  const r = (b: unknown) => resolveEndpoint(PROXY_ENDPOINTS, "dbTelemetryRecent", b);
  assert.deepEqual(r({ topics: "db.twin_sync,db.hybrid", after: 9 }), { method: "GET", path: "/v1/nexus/db/telemetry/recent?topics=db.twin_sync,db.hybrid&after=9" });
  assert.equal(r(null).path, "/v1/nexus/db/telemetry/recent?after=0");
  for (const after of [-1, 1.5, "9", 2 ** 53]) assert.ok(r({ after }).path.endsWith("after=0"));
  for (const topics of ["DB.TWIN", "db twin", "db.twin&x=1", ["db.twin"], "db.twin/../x"]) assert.throws(() => r({ topics }), /Invalid topics/);
  // Every quick filter passes the same name rule.
  for (const g of DB_TOPIC_GROUPS) assert.ok(parseTopicFilter(g.topics).ok, g.label);
});

test("parsePage drops malformed events and sorts by seq", () => {
  const page = parsePage({
    events: [ev(3), ev(1), { ...ev(2), value: Number.NaN }, { ...ev(4), topic: "Bad Topic" }, { ...ev(5), kind: "secret" }, { ...ev(6), total: "x" }, null, "x", ev(7, { total: null })],
    stats: { published: 9, delivered: 7, coalesced: 2, dropped_invalid: 0 },
    last_seq: 7,
  });
  assert.deepEqual(page.events.map((e) => e.seq), [1, 3, 7]);
  assert.equal(page.stats?.coalesced, 2);
  assert.equal(page.last_seq, 7);
  assert.deepEqual(parsePage(null), { events: [], stats: null, last_seq: 0 });
  assert.equal(parsePage({ events: [], last_seq: 9, oldest_seq: 4 }).oldest_seq, 4);
});

test("merge keeps at most MAX_EVENTS and counts ring overflow", () => {
  let kept: TelemetryEvent[] = [];
  const first = merge(kept, { events: Array.from({ length: MAX_EVENTS + 20 }, (_, i) => ev(i + 1)), stats: null, last_seq: MAX_EVENTS + 20 }, 0, 4096);
  kept = first.events;
  assert.equal(kept.length, MAX_EVENTS);
  assert.equal(kept[kept.length - 1].seq, MAX_EVENTS + 20);
  assert.equal(first.skipped, 0);
  // The runtime issued 10 000 more events but its ring only holds 4096: the oldest returned is 5924 + after.
  const after = MAX_EVENTS + 20;
  const lastSeq = after + 10_000;
  const back = Array.from({ length: 4096 }, (_, i) => ev(lastSeq - 4095 + i));
  const second = merge(kept, { events: back, stats: null, last_seq: lastSeq }, after, 4096);
  assert.equal(second.skipped, 10_000 - 4096);
  // With the runtime's oldest_seq the count is exact.
  assert.equal(merge([], { events: [], stats: null, last_seq: 50, oldest_seq: 30 }, 10, 4096).skipped, 19);
  assert.equal(merge([], { events: [], stats: null, last_seq: 50, oldest_seq: 5 }, 10, 4096).skipped, 0);
  assert.equal(second.events.length, MAX_EVENTS);
  // Old events (seq <= after) are never added twice.
  assert.equal(merge(kept, { events: [ev(1)], stats: null, last_seq: after }, after, 4096).events.length, MAX_EVENTS);
});

test("valueText: decisions as yes/no, totals as a fraction", () => {
  assert.equal(valueText(ev(3)), "3 / 10");
  assert.equal(valueText(ev(1, { kind: "epistemic", value: 1, total: 1 })), "yes");
  assert.equal(valueText(ev(1, { kind: "epistemic", value: 0, total: 1 })), "no");
  assert.equal(valueText(ev(1, { value: 0.25, total: null })), "0.250");
});
