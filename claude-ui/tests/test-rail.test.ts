/**
 * File: claude-ui/tests/test-rail.test.ts
 * Purpose: SHP-8 in the desktop: the Test rail side panel (TestRailPanel.tsx), its place among the side panels and the
 *          preview answer (mockDevelop.ts).
 * Security: hostile test names and output render as text (CWE-79); a model gets no test output (NIST AC-6).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { RailTest, RailView } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { RailBody, railOrder, railTime } from "../src/components/develop/TestRailPanel";
import { loadPanels, SIDE_PANELS, togglePanel } from "../src/lib/develop";

const x = (over: Partial<RailTest>): RailTest => ({ suite: "s", name: "n", state: "passed", ms: null, detail: "", count: 1, ...over });
const base = {
  id: "r_0123456789ab01234567", command: "cargo test", format: "cargo", state: "running" as const, exitCode: null, startedAt: 0, updatedAt: 0,
  endedAt: null, counts: { passed: 1, failed: 1, skipped: 0, running: 1 }, testsLeftOut: 0,
};
const html = (v: RailView) => renderToStaticMarkup(createElement(RailBody, { view: v, pick: () => {} }));

test("with no runs the panel says what to type", () => {
  assert.match(html({ runs: [], run: null }), /nexus rail run -- cargo test/);
});

test("failures come first with their reason, then running tests", () => {
  const tests = [x({ name: "good", ms: 1200 }), x({ name: "slow", state: "running" }), x({ name: "bad", state: "failed", detail: "1 == 2" })];
  assert.deepEqual(railOrder(tests).map((t) => t.name), ["bad", "slow", "good"]);
  const h = html({ runs: [base], run: { ...base, tests, tail: "" } });
  assert.match(h, /1 passed, 1 failed, 0 skipped/);
  assert.match(h, /<details open="">.*1 == 2/);
  assert.match(h, /1\.2 s/);
  assert.doesNotMatch(h, /exit code/);
});

test("hostile names and output are text, and an unknown output shows its last lines", () => {
  const evil = "<img src=x onerror=alert(1)>";
  const run = { ...base, command: evil, state: "lost" as const, tests: [x({ suite: evil, name: evil, state: "failed", detail: evil })], tail: evil, testsLeftOut: 7 };
  const h = html({ runs: [run], run });
  assert.doesNotMatch(h, /<img/);
  assert.match(h, /ended without saying how/);
  assert.match(h, /7 more test\(s\)/);
  const plain = { ...base, state: "passed" as const, exitCode: 0, counts: { passed: 0, failed: 0, skipped: 0, running: 0 }, tests: [], tail: "done" };
  const p = html({ runs: [plain], run: plain });
  assert.match(p, /No test results recognised/);
  assert.match(p, /<details open="">.*done/);
  assert.equal(railTime(Number.NaN), "");
});

test("the panel can be opened, is remembered, and the preview refuses a model", () => {
  assert.ok(SIDE_PANELS.includes("rail"));
  assert.deepEqual(togglePanel(["context"], "rail"), ["context", "rail"]);
  assert.deepEqual(loadPanels('{"open":["rail","nope"]}').open, ["rail"]);
  const r = mockDevelopAct("railGet", {}, "person") as { ok: boolean; value?: { run: { state: string } } };
  assert.equal(r.value?.run.state, "failed");
  assert.equal((mockDevelopAct("railGet", {}, "model") as { ok: boolean }).ok, false);
});
