/**
 * File: claude-ui/tests/missions.test.ts
 * Purpose: Unit tests for Missions (src/shared/missions.ts, desktop plan P24): acceptance checks, stored-mission
 *          validation and the fail-closed rules.
 * Inputs: made-up runs and hostile stored values. Outputs: node:test results.
 * Security: checks plain-text matching only, so pattern syntax and a huge summary cannot hang the window
 *           (CWE-1333); damaged stored missions are dropped (CWE-20); a missing step or an empty check list never
 *           passes (fail closed).
 * Dependencies: node:test, node:assert.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { MAX_CHECKS, cleanCheck, cleanMission, evaluateChecks, type RunForChecks } from "../src/shared/missions.ts";

const run: RunForChecks = {
  id: "run_1",
  status: "completed",
  completed: 2,
  total: 2,
  pausedAt: null,
  steps: [
    { success: true, summary: "Found 3 tools: fs:read, git:status", error: null },
    { success: true, summary: "working tree clean", error: null },
  ],
};

test("acceptance checks decide from the run's results", () => {
  const r = evaluateChecks(run, [
    { kind: "completed", step: 0, text: "" },
    { kind: "allSucceeded", step: 0, text: "" },
    { kind: "stepSucceeded", step: 2, text: "" },
    { kind: "contains", step: 2, text: "Working Tree CLEAN" },
    { kind: "notContains", step: 0, text: "error" },
  ], 1);
  assert.equal(r.passed, true, JSON.stringify(r));
  const paused = evaluateChecks({ ...run, pausedAt: 1, completed: 1, steps: [run.steps[0], { success: null, summary: "", error: null }] }, [{ kind: "completed", step: 0, text: "" }, { kind: "allSucceeded", step: 0, text: "" }]);
  assert.deepEqual(paused.checks.map((c) => c.ok), [false, false]);
});

test("missing steps, empty lists and pattern syntax fail closed", () => {
  assert.equal(evaluateChecks(run, [{ kind: "stepSucceeded", step: 9, text: "" }]).passed, false);
  assert.equal(evaluateChecks(run, [{ kind: "notContains", step: 9, text: "x" }]).passed, false, "a missing step cannot prove absence");
  assert.equal(evaluateChecks(run, []).passed, false, "no checks means not proven");
  assert.equal(evaluateChecks(run, [{ kind: "contains", step: 0, text: ".*" }]).passed, false, "plain text, not a pattern");
  const huge = { ...run, steps: [{ success: true, summary: "a".repeat(200_000), error: null }] };
  const t = Date.now();
  evaluateChecks(huge, [{ kind: "contains", step: 1, text: "(a+)+$" }]);
  assert.ok(Date.now() - t < 1000, "CWE-1333: no backtracking");
});

test("stored missions and checks are re-checked", () => {
  assert.equal(cleanCheck({ kind: "eval", step: 0 }), null);
  assert.equal(cleanCheck({ kind: "stepSucceeded", step: 0 }), null);
  assert.equal(cleanCheck({ kind: "contains", step: 1, text: "  " }), null);
  assert.deepEqual(cleanCheck({ kind: "contains", step: 1.5, text: "a\u0000b" }), { kind: "contains", step: 0, text: "a b" });
  const m = cleanMission({ id: "ms_1", goal: "Clean tree", workflowId: "wf_1", checks: Array.from({ length: 40 }, () => ({ kind: "allSucceeded" })), last: { passed: "yes" } });
  assert.ok(m);
  assert.equal(m.checks.length, MAX_CHECKS);
  assert.equal(m.last, null, "a malformed last result is dropped");
  for (const bad of [null, "x", { id: "../x", goal: "g", workflowId: "w" }, { id: "a", goal: "", workflowId: "w" }, { id: "a", goal: "g", workflowId: "w/../x" }]) assert.equal(cleanMission(bad), null);
});
