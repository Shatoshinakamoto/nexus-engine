/**
 * File: claude-ui/tests/read-only-runs.test.ts
 * Purpose: Unit tests for what NEXUS Desktop says about read-only mission runs (PRC-67): the run record made by
 *          executeWorkflow, the "Read-only runs" card state, the evidence record, the mission verdict
 *          (src/views/Workflows.tsx, src/shared/missions.ts) and the demo bridge's copy of the proxy's sandbox rule
 *          (src/bridge/mock.ts), which the browser smoke test relies on.
 * Inputs: made-up proxy answers (a proxy that confirms the sandbox, one that ignores the field, hostile values),
 *         damaged stored values and the demo bridge. Outputs: node:test results.
 * Security: the page may call a run sandboxed only on the proxy's own `sandboxed: true` (CWE-451: no wrong claim of
 *           confinement); every other answer and every damaged stored value means "not sandboxed", and such a run
 *           never passes a mission (fail closed, CWE-636).
 * Dependencies: node:test, node:assert.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { executeWorkflow, runMarkdown, sandboxCardState, sandboxOf, vaultHolder, type RunRecord } from "../src/views/Workflows.tsx";
import { MAX_CHECKS, SANDBOX_CHECK_LABEL, cleanMission, evaluateChecks, type RunForChecks } from "../src/shared/missions.ts";
import { createMockBridge } from "../src/bridge/mock.ts";
import type { Bridge } from "../src/bridge/types.ts";

/** One read-only step, then the built-in write step. */
const READ_THEN_WRITE = [
  { tool_name: "virtual:capability.find", args: { description: "list files" } },
  { tool_name: "virtual:task.update", args: { subgoal_id: "sg1", status: "completed" } },
];

/**
 * A bridge whose proxy answers every workflow run with `answer` and remembers the request bodies it was sent.
 * Only `proxy.call` exists: executeWorkflow uses nothing else.
 */
function fakeProxy(answer: Record<string, unknown>): { bridge: Bridge; bodies: Record<string, unknown>[] } {
  const bodies: Record<string, unknown>[] = [];
  const bridge = {
    proxy: {
      call: async (_action: string, body: unknown) => {
        bodies.push(body as Record<string, unknown>);
        return { ok: true as const, data: { status: "completed", completed_steps: 2, results: [], ...answer }, headers: {} };
      },
    },
  } as unknown as Bridge;
  return { bridge, bodies };
}

/** The demo bridge as the page gets it with `?<search>` in the address (the demo reads `location.search` once). */
function demoBridge(search = ""): Bridge {
  const g = globalThis as { location?: unknown };
  const before = g.location;
  g.location = { search };
  try {
    return createMockBridge();
  } finally {
    if (before === undefined) delete g.location;
    else g.location = before;
  }
}

test("a run is recorded as sandboxed only on the proxy's own confirmation", async () => {
  // Not asked for: the request says so and the record carries no sandbox state, whatever the proxy answers.
  const plain = fakeProxy({ sandboxed: true });
  const notAsked = await executeWorkflow(plain.bridge, "wf", "desktop", READ_THEN_WRITE);
  assert.equal(plain.bodies[0].sandboxed, false);
  assert.ok(notAsked.ok && !("sandbox" in notAsked.record), "a run that did not ask has no sandbox state");

  // Asked for and confirmed by the proxy.
  const confirming = fakeProxy({ sandboxed: true });
  const confirmed = await executeWorkflow(confirming.bridge, "wf", "desktop", READ_THEN_WRITE, true);
  assert.equal(confirming.bodies[0].sandboxed, true, "the request asks the proxy for the sandbox");
  assert.equal(confirmed.ok ? confirmed.record.sandbox : null, "confirmed");

  // A proxy built before PRC-67 ignores the field and answers without it: not sandboxed.
  const old = await executeWorkflow(fakeProxy({}).bridge, "wf", "desktop", READ_THEN_WRITE, true);
  assert.equal(old.ok ? old.record.sandbox : null, "unconfirmed");

  // Only a JSON `true` confirms (fail closed on anything else).
  for (const hostile of ["true", 1, {}, [], null, false]) {
    const r = await executeWorkflow(fakeProxy({ sandboxed: hostile }).bridge, "wf", "desktop", READ_THEN_WRITE, true);
    assert.equal(r.ok ? r.record.sandbox : null, "unconfirmed", JSON.stringify(hostile));
  }
});

test("the Read-only runs card says On only while the newest sandboxed run was confirmed", () => {
  const confirmed = { sandbox: "confirmed" };
  const unconfirmed = { sandbox: "unconfirmed" };
  const notAsked = {};
  assert.equal(sandboxCardState(false, [confirmed]), "off", "off is off, whatever earlier runs say");
  assert.equal(sandboxCardState(false, [unconfirmed]), "off");
  assert.equal(sandboxCardState(true, []), "on");
  assert.equal(sandboxCardState(true, [notAsked, confirmed]), "on");
  assert.equal(sandboxCardState(true, [unconfirmed, confirmed]), "unconfirmed", "runs are newest first");
  assert.equal(sandboxCardState(true, [notAsked, unconfirmed]), "unconfirmed", "runs that did not ask are skipped");
  assert.equal(sandboxCardState(true, [confirmed, unconfirmed]), "on", "a later confirmed run clears the warning");
  // A damaged stored value is never read as sandboxed.
  for (const damaged of ["yes", true, 1, "Confirmed", {}]) {
    assert.equal(sandboxOf({ sandbox: damaged }), "unconfirmed", JSON.stringify(damaged));
    assert.equal(sandboxCardState(true, [{ sandbox: damaged }, confirmed]), "unconfirmed", JSON.stringify(damaged));
  }
  assert.equal(sandboxOf({}), null);
  assert.equal(sandboxOf({ sandbox: null }), null);
  assert.equal(sandboxOf(confirmed), "confirmed");
});

test("the evidence record says whether the proxy confirmed read-only tools", () => {
  const run: RunRecord = {
    id: "r1",
    name: "Nightly check",
    sessionId: "desktop",
    ts: Date.UTC(2026, 11, 22, 12, 0, 0),
    durationMs: 90,
    status: "completed",
    completed: 1,
    total: 1,
    pausedAt: null,
    error: null,
    steps: [{ tool: "virtual:capability.find", success: true, cacheHit: false, summary: "{}", error: null, artifactId: null }],
  };
  assert.ok(!runMarkdown(run).includes("Sandbox"), "a run that did not ask for the sandbox does not mention it");
  assert.match(runMarkdown({ ...run, sandbox: "confirmed" }), /\n- Duration: [^\n]+\n- Read-only run: confirmed by the proxy\n/);
  const not = runMarkdown({ ...run, sandbox: "unconfirmed", error: "note" });
  assert.match(not, /\n- Read-only run: asked for, NOT confirmed by the proxy \(the steps ran without it\)\n- Note: note\n/);
  assert.ok(!not.includes("\n\n\n"), "no empty runs of lines");
});

test("a mission never passes on a run whose sandbox was not confirmed", () => {
  const run: RunForChecks = { id: "run_1", status: "completed", completed: 1, total: 1, pausedAt: null, steps: [{ success: true, summary: "ok", error: null }] };
  const checks = [{ kind: "allSucceeded" as const, step: 0, text: "" }];
  assert.equal(evaluateChecks(run, checks).passed, true, "the same run passes when it did not ask for the sandbox");
  const confirmed = evaluateChecks({ ...run, sandbox: "confirmed" }, checks);
  assert.equal(confirmed.passed, true);
  assert.deepEqual(confirmed.checks.map((c) => c.label), ["Every step succeeded"], "a confirmed sandbox adds no line");
  const unconfined = evaluateChecks({ ...run, sandbox: "unconfirmed" }, checks);
  assert.equal(unconfined.passed, false, "fail closed");
  assert.deepEqual(unconfined.checks, [{ label: SANDBOX_CHECK_LABEL, ok: false }, { label: "Every step succeeded", ok: true }]);
  assert.equal(evaluateChecks({ ...run, sandbox: "unconfirmed" }, []).passed, false, "no checks still means not proven");

  // The sandbox line survives a save and reload, also next to the largest allowed number of checks.
  const full = Array.from({ length: MAX_CHECKS }, () => ({ kind: "allSucceeded" as const, step: 0, text: "" }));
  const last = evaluateChecks({ ...run, sandbox: "unconfirmed" }, full);
  const back = cleanMission({ id: "ms_1", goal: "g", workflowId: "wf_1", checks: full, last });
  assert.equal(back?.last?.passed, false);
  assert.equal(back?.last?.checks.length, MAX_CHECKS + 1);
  assert.deepEqual(back?.last?.checks[0], { label: SANDBOX_CHECK_LABEL, ok: false });
});

test("the demo bridge follows the proxy's sandbox rule, and ?old-proxy ignores it", async () => {
  const call = async (bridge: Bridge, body: Record<string, unknown>) => {
    const r = await bridge.proxy.call<Record<string, unknown>>("workflowsExecute", body);
    assert.ok(r.ok);
    return r.data;
  };
  const demo = demoBridge();
  // Without the sandbox the built-in write step runs, and the answer has no `sandboxed` field.
  const open = await call(demo, { session_id: "desktop", steps: READ_THEN_WRITE, sandboxed: false });
  assert.deepEqual([open.status, open.completed_steps, "sandboxed" in open], ["completed", 2, false]);
  // With it the run stops at the write step, names the sandbox policy and confirms the sandbox.
  const held = await call(demo, { session_id: "desktop", steps: READ_THEN_WRITE, sandboxed: true });
  assert.deepEqual([held.status, held.completed_steps, held.paused_at_step, held.sandboxed], ["paused", 1, 1, true]);
  assert.equal(held.error, "Workflow paused: read-only run policy has not granted write execution for virtual:task.update");
  // Read-only steps still run under the sandbox.
  const readOnly = await call(demo, { session_id: "desktop", steps: READ_THEN_WRITE.slice(0, 1), sandboxed: true });
  assert.deepEqual([readOnly.status, readOnly.completed_steps, readOnly.sandboxed], ["completed", 1, true]);
  // Only a JSON `true` asks for the sandbox, and an unknown tool still pauses under the proxy's own policy.
  const text = await call(demo, { session_id: "desktop", steps: [{ tool_name: "never:seen", args: {} }], sandboxed: "true" });
  assert.deepEqual([text.status, "sandboxed" in text], ["paused", false]);
  assert.equal(text.error, "Workflow paused: server policy has not granted destructive execution for never:seen");

  // The page's record of both runs, end to end through executeWorkflow.
  const sandboxed = await executeWorkflow(demo, "wf", "desktop", READ_THEN_WRITE, true);
  assert.ok(sandboxed.ok);
  assert.deepEqual([sandboxed.record.sandbox, sandboxed.record.status, sandboxed.record.pausedAt, sandboxed.record.steps[1].success], ["confirmed", "paused", 1, null]);

  // `?old-proxy`: like a proxy built before PRC-67, it runs the write step and confirms nothing.
  const oldDemo = demoBridge("?old-proxy");
  const ignored = await call(oldDemo, { session_id: "desktop", steps: READ_THEN_WRITE, sandboxed: true });
  assert.deepEqual([ignored.status, ignored.completed_steps, "sandboxed" in ignored], ["completed", 2, false]);
  const unconfined = await executeWorkflow(oldDemo, "wf", "desktop", READ_THEN_WRITE, true);
  assert.ok(unconfined.ok);
  assert.deepEqual([unconfined.record.sandbox, unconfined.record.status, unconfined.record.steps[1].success], ["unconfirmed", "completed", true]);
  assert.equal(evaluateChecks(unconfined.record, [{ kind: "allSucceeded", step: 0, text: "" }]).passed, false, "its mission does not pass");
});

test("a change during a run is kept, and an early change does not replace the saved data", () => {
  const shown: unknown[] = [];
  const written: { runs: RunRecord[]; sandboxedRuns?: boolean }[] = [];
  const holder = vaultHolder((v) => shown.push(v), (v) => written.push(v));
  const run = (id: string) => ({ id }) as RunRecord;
  // Before the slot was read: the change is shown at once and written only on top of what was saved.
  holder.change((v) => ({ ...v, runs: [run("early"), ...v.runs] }));
  assert.equal(shown.length, 1);
  assert.equal(written.length, 0);
  holder.loaded({ schema: 1, items: [], runs: [run("saved")] });
  assert.deepEqual(written.at(-1)?.runs.map((r) => r.id), ["early", "saved"]);
  // A mission run starts, the person turns the switch on, the run ends: both changes are there.
  const endOfRun = (v: Parameters<Parameters<typeof holder.change>[0]>[0]) => ({ ...v, runs: [run("late"), ...v.runs] });
  holder.change((v) => ({ ...v, sandboxedRuns: true }));
  holder.change(endOfRun);
  assert.equal(written.at(-1)?.sandboxedRuns, true);
  assert.deepEqual(written.at(-1)?.runs.map((r) => r.id), ["late", "early", "saved"]);
  assert.equal(shown.at(-1), written.at(-1));
});
