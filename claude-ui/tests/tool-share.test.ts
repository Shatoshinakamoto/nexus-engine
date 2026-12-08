/**
 * File: claude-ui/tests/tool-share.test.ts
 * Purpose: Tests Tools › Share (desktop redesign Phase 10): local tool rows keep well-formed entries only, the
 *          share form refuses bad input before any call, and the toolShare* actions map to the runtime routes with
 *          only their documented keys.
 * Security cases: a caller-chosen `level` is never forwarded (CWE-915); remote plain http is refused (NIST SC-8);
 *          malformed tool rows are dropped (CWE-20).
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { localToolRows, shareFormProblem } from "../src/components/ToolShare";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

test("localToolRows keeps well-formed rows only", () => {
  const rows = localToolRows({
    tools: [
      { server: "notes", tool: "find", level: "readonly", purpose: "p".repeat(400), shareable: true },
      { server: "notes", tool: "drop", level: "root", shareable: true },
      { server: 7, tool: "x", level: "readonly" },
      null,
    ],
  });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].purpose.length, 300);
  assert.deepEqual(localToolRows({ tools: "x" }), []);
});

test("shareFormProblem refuses bad input", () => {
  const ok = { gatewayUrl: "https://gw.example.org", apiKey: "k".repeat(20), projectId: "proj_1", name: "ann", picked: 2 };
  assert.equal(shareFormProblem(ok), "");
  assert.equal(shareFormProblem({ ...ok, gatewayUrl: "http://127.0.0.1:8080" }), "");
  assert.notEqual(shareFormProblem({ ...ok, gatewayUrl: "http://gw.example.org" }), "");
  assert.notEqual(shareFormProblem({ ...ok, gatewayUrl: "https://gw.example.org/x" }), "");
  assert.notEqual(shareFormProblem({ ...ok, gatewayUrl: "https://u@gw.example.org" }), "");
  assert.notEqual(shareFormProblem({ ...ok, apiKey: "short" }), "");
  assert.notEqual(shareFormProblem({ ...ok, apiKey: "k".repeat(10) + " " + "k".repeat(10) }), "");
  assert.notEqual(shareFormProblem({ ...ok, name: "Ann" }), "");
  assert.notEqual(shareFormProblem({ ...ok, projectId: "../x" }), "");
  assert.notEqual(shareFormProblem({ ...ok, picked: 0 }), "");
  assert.notEqual(shareFormProblem({ ...ok, picked: 33 }), "");
});

test("toolShare* actions map to the runtime routes and drop unknown keys", () => {
  const cases: [string, Record<string, unknown>, string, string[]][] = [
    ["toolShareStatus", {}, "/v1/nexus/p2p/control/tool-share", []],
    ["toolShareLocalTools", {}, "/v1/nexus/p2p/control/tool-share/local-tools", []],
    [
      "toolShareStart",
      { gateway_url: "https://a", api_key: "k", ca_pem: "c", project_id: "p", name: "n", tools: [], ttl_s: 60, level: "readonly", path: "/x" },
      "/v1/nexus/p2p/control/tool-share/start",
      ["gateway_url", "api_key", "ca_pem", "project_id", "name", "tools", "ttl_s"],
    ],
    ["toolShareStop", { id: "shr_0123456789abcdef", all: true }, "/v1/nexus/p2p/control/tool-share/stop", ["id"]],
    ["toolShareDecide", { call_id: "shc_0123456789abcdef", approve: true, run: "x" }, "/v1/nexus/p2p/control/tool-share/decide", ["call_id", "approve"]],
  ];
  for (const [action, body, path, keys] of cases) {
    const c = resolveEndpoint(RUNTIME_ENDPOINTS, action, body);
    assert.equal(c.path, path, action);
    if (c.method === "POST") assert.deepEqual(Object.keys(c.body as object).sort(), [...keys].sort(), action);
  }
});
