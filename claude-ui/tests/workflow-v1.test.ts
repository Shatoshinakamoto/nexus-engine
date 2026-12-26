/**
 * File: claude-ui/tests/workflow-v1.test.ts
 * Purpose: The "Job records" tab in Workflows (lib/workflowV1.ts): what it sends for cancel, approve and verdict is what
 *          the proxy accepts, and its texts promise nothing that nobody enforces.
 * How:     The shared example registry/examples/workflow-v1/desktop-calls.example.json is also parsed with the proxy's
 *          own request types (crates/nexus-proxy/src/routes/workflows.rs) and compared in claude-rust/core.
 * Security: CWE-451 (a screen that claims a safeguard), CWE-636 (an odd answer never shows a task as free to take).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PROXY_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { approvalBody, canApprove, cancelBody, readTasks, verdictBody } from "../src/lib/workflowV1";

const example = JSON.parse(readFileSync(new URL("../../registry/examples/workflow-v1/desktop-calls.example.json", import.meta.url), "utf8")) as Record<
  string,
  { path: string; body: Record<string, unknown> }
>;
const job = { job_id: "job_1", tenant_id: "tenant_a" };
const task = { task_id: "task_1", kind: "repository.write", status: "ready", side_effect_class: "write", needs_approval: true, task_sha256: "ab".repeat(32) };

test("cancel, approve and verdict send the path and the fields that the proxy accepts", () => {
  const sent = {
    workflowV1Cancel: cancelBody(job),
    workflowV1Approve: approvalBody(job, task),
    workflowV1Verify: verdictBody(job, { taskId: "task_1", outcome: "passed", summary: "42 tests passed", evidence: "CD".repeat(32) }),
  };
  assert.deepEqual(Object.keys(sent).sort(), Object.keys(example).sort());
  for (const [action, body] of Object.entries(sent)) {
    const call = resolveEndpoint(PROXY_ENDPOINTS, action, body);
    assert.equal(call.path, example[action].path);
    assert.deepEqual(Object.keys(call.body as object).sort(), Object.keys(example[action].body).sort(), action);
    // Everything but the random ids is the same.
    for (const [k, v] of Object.entries(example[action].body)) {
      if (!/_id$/.test(k) || k === "task_id" || k === "tenant_id") assert.deepEqual((call.body as Record<string, unknown>)[k], v, `${action}.${k}`);
    }
  }
  assert.notEqual(cancelBody(job).event_id, cancelBody(job).event_id, "every call has its own event id");
});

test("a verdict on the whole job names no task, and an empty digest is left out", () => {
  const body = verdictBody(job, { taskId: " ", outcome: "failed", summary: " no ", evidence: "" });
  assert.equal("task_id" in body, false);
  assert.equal("evidence_sha256" in body, false);
  assert.equal(body.summary, "no");
});

test("tasks are read carefully: odd entries are dropped and an unknown need counts as a need", () => {
  assert.deepEqual(readTasks(null), []);
  assert.deepEqual(readTasks({ tasks: "x" }), []);
  const [only, ...rest] = readTasks({ tasks: [null, { task_id: "x" }, { ...task, needs_approval: undefined, side_effect_class: undefined }] });
  assert.equal(rest.length, 0);
  assert.equal(only.needs_approval, true);
  assert.equal(only.side_effect_class, "unspecified");
  assert.equal(canApprove(only), true);
  assert.equal(canApprove({ ...only, status: "completed" }), false);
  assert.equal(canApprove({ ...only, needs_approval: false }), false);
});

test("the Workflows page claims no routing, budget or isolation that nothing enforces", () => {
  const page = readFileSync(new URL("../src/views/Workflows.tsx", import.meta.url), "utf8");
  for (const claim of ["Stage Model Routing", "Fail-closed", "tenant-isolated", "Strong Orchestrator"]) assert.equal(page.includes(claim), false, claim);
  assert.match(page, /A job stored here is not run by NEXUS/);
  assert.match(page, /refuses every call on this page, because it has no management token/);
});
