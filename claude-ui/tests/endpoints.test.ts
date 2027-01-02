/**
 * File: claude-ui/tests/endpoints.test.ts
 * Purpose: Unit tests for the action → HTTP route tables (src/shared/endpoints.ts) that both shells use to turn a
 *          renderer request into a call on a loopback service.
 * Inputs: allow-listed and hostile action names and bodies. Outputs: node:test results.
 * Security: checks deny-by-default action lookup including prototype keys (CWE-749, CWE-1321), encoding of query
 *           values and path segments (CWE-74, CWE-22), the governor "what if" allow-list that stops a
 *           non-sensitive call from changing stored settings (CWE-915), and the forced `apply` flag on the tuner.
 * Dependencies: node:test, node:assert.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { GOVERNOR_SAMPLE_KEYS, PROXY_ENDPOINTS, RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { PROXY_ACTIONS, RUNTIME_ACTIONS, SENSITIVE_PROXY_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

test("every allow-listed action has exactly one route, and nothing else does", () => {
  assert.deepEqual(Object.keys(PROXY_ENDPOINTS).sort(), [...PROXY_ACTIONS].sort());
  assert.deepEqual(Object.keys(RUNTIME_ENDPOINTS).sort(), [...RUNTIME_ACTIONS].sort());
  for (const a of SENSITIVE_PROXY_ACTIONS) assert.ok(PROXY_ACTIONS.includes(a), a);
  for (const a of SENSITIVE_RUNTIME_ACTIONS) assert.ok(RUNTIME_ACTIONS.includes(a), a);
});

test("routes are absolute loopback paths without traversal, whatever the body", () => {
  // Fields that a route REQUIRES in a strict shape (ids, action/op enums, the boolean `enabled` of firingCapture)
  // carry valid values so every action builds a call; their refusals are tested in each feature's own test file
  // (e.g. tests/firing.test.ts refuses a non-boolean `enabled`; tests/media-studio.test.ts refuses a bad `turn`; tests/p2p-workspace.test.ts refuses a bad `area`). Everything else stays hostile.
  const hostile = { turn: "turn-1", output: "out_0123456789abcdef", session_id: "../../etc/passwd", q: "a&top_k=9999#x", limit: -5, peer_id: "peer-1", quorum_id: "quorum-1", job_id: "job_0123456789abcdef01234567", task_id: "task_0123456789abcdef01234567", id: "out_0123456789abcdef", lineage_or_peer: "ab12", top_k: "1e9", action: "disable", op: "stats", enabled: false, gib: 8, area: "node", rule_id: "ms-child-safety-broad-screen", document: "Li4vLi4vZXRjL3Bhc3N3ZA==", name: "../../etc/passwd.pdf", chunk_chars: -1 };
  for (const [table, actions] of [
    [PROXY_ENDPOINTS, PROXY_ACTIONS],
    [RUNTIME_ENDPOINTS, RUNTIME_ACTIONS],
  ] as const) {
    for (const action of actions) {
      const call = resolveEndpoint(table as Record<string, (b: unknown) => { path: string; method: string }>, action, hostile);
      const [path, query] = call.path.split("?");
      // The path is fixed text from the table (peer ids are a checked single segment); query values are encoded,
      // so "/" and ".." from the body can only appear percent-encoded after the "?".
      assert.match(path, /^\/[A-Za-z0-9/_.-]*$/, `${action}: ${call.path}`);
      assert.ok(!path.includes(".."), `${action}: ${call.path}`);
      if (query !== undefined) assert.match(query, /^[A-Za-z0-9_=&%.+-]*$/, `${action}: ${call.path}`);
      assert.ok(["GET", "POST", "DELETE"].includes(call.method));
    }
  }
});

test("unknown actions and prototype keys are refused", () => {
  for (const bad of ["nope", "__proto__", "constructor", "toString", "hasOwnProperty", "", 42, null, undefined, { toString: () => "health" }]) {
    assert.throws(() => resolveEndpoint(PROXY_ENDPOINTS, bad, {}), /Action is not allowed/);
    assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, bad, {}), /Action is not allowed/);
  }
});

test("query values are encoded and bounded; limits are clamped", () => {
  const route = resolveEndpoint(PROXY_ENDPOINTS, "toolsRoute", { q: "read & write?x=1", top_k: 999 });
  assert.equal(route.path, "/nexus/tools/route?q=read%20%26%20write%3Fx%3D1&top_k=50");
  const mem = resolveEndpoint(PROXY_ENDPOINTS, "memoriesList", { session_id: "a/b?c", limit: 10_000 });
  assert.equal(mem.path, "/nexus/memories?session_id=a%2Fb%3Fc&limit=500");
  assert.equal(resolveEndpoint(PROXY_ENDPOINTS, "memoriesList", { limit: 0 }).path, "/nexus/memories?limit=1");
  assert.equal(resolveEndpoint(PROXY_ENDPOINTS, "artifactsList", { limit: "abc" }).path, "/nexus/artifacts?limit=50");
  const long = resolveEndpoint(PROXY_ENDPOINTS, "graphGet", { session_id: "x".repeat(5000) });
  assert.ok(long.path.length < 600, "values are capped at 512 characters");
  assert.equal(resolveEndpoint(PROXY_ENDPOINTS, "graphGet", {}).path, "/nexus/graph?session_id=default-session");
});

test("bodies are plain objects; arrays and scalars become {}", () => {
  assert.deepEqual(resolveEndpoint(PROXY_ENDPOINTS, "toolsExecute", [1, 2]).body, {});
  assert.deepEqual(resolveEndpoint(PROXY_ENDPOINTS, "toolsExecute", "x").body, {});
  assert.deepEqual(resolveEndpoint(PROXY_ENDPOINTS, "toolsExecute", { tool_name: "fs:read" }).body, { tool_name: "fs:read" });
});

test("governor 'what if' forwards only sample fields, never settings or growth", () => {
  const body = {
    observed_cpu_pct: 60,
    observed_gpu_pct: 10,
    observed_ram_mb: 2048,
    prompt: "hello",
    turn_nonce: 3,
    connected_peer_count: 1,
    config: { total_model_b: 50_000 },
    model_growth_delta_b: 999,
    active_context_tokens: 2_000_000_000,
  };
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "governorEvaluate", body);
  assert.deepEqual(Object.keys(call.body as object).sort(), [...GOVERNOR_SAMPLE_KEYS].sort());
  // Inherited keys never pass, even when they are on the allow-list's prototype chain.
  const proto = Object.create({ observed_cpu_pct: 99 });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "governorEvaluate", proto).body, {});
});

test("the tuner's estimate can never apply, and apply is a separate action", () => {
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "tuneForDevice", { model_size_b: 7, apply: true }).body, { model_size_b: 7, apply: false });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "tuneForDeviceApply", { model_size_b: 7, apply: false }).body, { model_size_b: 7, apply: true });
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("tuneForDeviceApply"));
  assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes("tuneForDevice"));
});

test("peer removal takes one safe path segment", () => {
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "sweepPeersRemove", { peer_id: "lab-gpu.01" }), { method: "DELETE", path: "/v1/nexus/distributed/sweep/peers/lab-gpu.01" });
  for (const bad of ["../config", "a/b", "a%2Fb", "", " ", "x".repeat(65), "peer 1", null]) {
    assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "sweepPeersRemove", { peer_id: bad }), /Invalid peer_id/, String(bad));
  }
});

test("actions that change state or run code are marked sensitive", () => {
  for (const a of ["statePrune", "memoriesDelete", "failuresClear", "toolsExecute", "workflowsExecute", "configSet", "configReset"] as const) {
    assert.ok(SENSITIVE_PROXY_ACTIONS.includes(a), a);
  }
  for (const a of ["safeguardsToggle", "mediaSafeguardsToggle", "safeguardsProfile", "governorSet", "sweepPeersAdd", "sweepPeersRemove", "tuneForDeviceApply"] as const) {
    assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes(a), a);
  }
  // Read-only routes stay prompt-free.
  for (const a of ["health", "toolsList", "memoriesList", "configGet"] as const) assert.ok(!SENSITIVE_PROXY_ACTIONS.includes(a), a);
  for (const a of ["governorEvaluate", "quorumsEvaluate", "sweepPlan", "formatVerify"] as const) assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes(a), a);
});
