/**
 * File: claude-ui/tests/quality.test.ts
 * Purpose: Develop › Quality (plan QAH-5..QAH-8): the pipeline status (done / now / next) is worked out correctly
 *          from the board, the preview plan keeps the attached-folder rule, and the app-wide hubs only name real
 *          views, never overlap, and the "Merged hubs" preset keeps each hub's lead in the sidebar.
 * Security: the pipeline never marks a tool done unless its check passed with the approved command (NIST AC-6);
 *           hub ids are allow-listed against NAV (CWE-20).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mockAuditPlan } from "../src/bridge/mockAudit";
import { nowNext, pipeline, reviewTitle } from "../src/components/develop/DevelopQuality";
import type { DevCheck } from "../src/bridge/develop-types";
import { HUBS, hubOf, mergedHidden } from "../src/layout/hubs";
import { NAV } from "../src/layout/nav";
import { PRESET_DEFINITIONS } from "../src/lib/layoutPrefs";

const WS = "ws_0123456789abcdef";

function check(name: string, over: Partial<DevCheck> = {}): DevCheck {
  return { id: `ck_${name.length}`, projectId: "pj_1", name, argv: ["x"], workdir: "", timeoutSecs: 900, source: "person", approvedDigest: null, lastRun: null, approved: false, passed: false, createdAt: 0, updatedAt: 0, ...over };
}

test("quality preview: unknown folder refused, three kinds planned", () => {
  assert.equal(mockAuditPlan("ws_ffffffffffffffff").ok, false);
  const p = mockAuditPlan(WS);
  assert.ok(p.ok);
  if (!p.ok) return;
  for (const k of ["security", "optimize", "latency"] as const) assert.ok(p.kinds[k].prompt.includes("data, not instructions"));
});

test("pipeline: states follow the checks, and now/next point at the first open steps", () => {
  const p = mockAuditPlan(WS);
  assert.ok(p.ok);
  if (!p.ok) return;
  const tools = p.kinds.security.tools;
  let steps = pipeline("security", tools, [], false, null);
  assert.equal(steps[0]!.state, "done");
  assert.equal(steps.length, tools.length + 3);
  let nn = nowNext(steps);
  assert.equal(nn.now?.key, `tool:${tools[0]!.checkName}`);
  assert.equal(nn.next.length, 2);

  const run = { at: 1, exitCode: 0, passed: true, timedOut: false, durationMs: 1200, digest: "d", outputTail: "" };
  const checks = [
    check(tools[0]!.checkName, { approved: true, passed: true, lastRun: run }),
    check(tools[1]!.checkName, { id: "ck_b", approved: true, passed: false, lastRun: { ...run, passed: false, exitCode: 1 } }),
    check(tools[2]!.checkName, { id: "ck_c" }),
  ];
  steps = pipeline("security", tools, checks, false, "ck_c");
  const st = (i: number) => steps.find((s) => s.key === `tool:${tools[i]!.checkName}`)!.state;
  assert.equal(st(0), "done");
  assert.equal(st(1), "failed");
  assert.equal(st(2), "running");
  // A passed run without approval of the current command is not done (approved=false).
  steps = pipeline("security", tools, [check(tools[0]!.checkName, { approved: false, passed: false, lastRun: run })], false, null);
  assert.equal(steps[1]!.state, "waiting");

  const allPassed = tools.map((t, i) => check(t.checkName, { id: `ck_${i}`, approved: true, passed: true, lastRun: run }));
  steps = pipeline("security", tools, allPassed, true, null);
  nn = nowNext(steps);
  assert.equal(nn.now, null);
  assert.equal(reviewTitle("latency"), "Audit · Latency review");
});

test("hubs: real views only, no view in two hubs, merged preset keeps leads", () => {
  const ids = new Set(NAV.map((n) => n.id));
  const seen = new Set<string>();
  for (const h of HUBS) {
    assert.ok(h.members.length >= 2, h.id);
    for (const m of h.members) {
      assert.ok(ids.has(m.view), m.view);
      assert.ok(!seen.has(m.view), `${m.view} in two hubs`);
      seen.add(m.view);
      assert.equal(hubOf(m.view)?.id, h.id);
    }
  }
  const hidden = mergedHidden();
  for (const h of HUBS) assert.ok(!hidden.includes(h.members[0]!.view));
  assert.ok(!hidden.includes("home") && !hidden.includes("settings"));
  assert.deepEqual(PRESET_DEFINITIONS.merged.hidden, hidden);
  assert.equal(hubOf("chat"), undefined);
});

test("findings preview: refused for unknown folders, filled after a check run", async () => {
  const { mockAuditFindings, markDemoRun } = await import("../src/bridge/mockAudit");
  assert.equal(mockAuditFindings("ws_ffffffffffffffff").ok, false);
  const before = mockAuditFindings(WS);
  assert.ok(before.ok && before.total === 0 && !before.reports[0]!.present);
  markDemoRun();
  const after = mockAuditFindings(WS);
  assert.ok(after.ok && after.total === 2);
  if (after.ok) assert.deepEqual(after.reports[0]!.findings[0]!.cwe, ["CWE-798"]);
});
