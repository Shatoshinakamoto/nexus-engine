/**
 * File: claude-ui/tests/share-compute.test.ts
 * Purpose: Tests the Share compute card's pure helpers and its bridge actions (p2p porting plan, Phase D simple mode):
 *          the join-file summary keeps public, well-formed fields only; the argument line quotes anything unusual;
 *          the four p2pControl* actions map to the runtime routes with only the allowed keys.
 * Security cases: a token-shaped field in the runtime answer is never kept (CWE-532); extra body keys are dropped
 *          (CWE-915); a shell-looking argument is shown quoted, never interpreted (CWE-78 display).
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { argsLine, joinSummary, parseModels, validNodeName } from "../src/components/ShareCompute";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

test("joinSummary keeps public fields only and refuses malformed answers", () => {
  const s = joinSummary({
    gateway_id: "p2p-gateway",
    gateway_url: "https://gw.example.org:8090",
    tls_pins: ["a".repeat(64), 7],
    has_ca: true,
    reach_relays: [],
    expires_unix: 1_800_000_000,
    role: "gateway",
    enroll_token: "must-not-survive",
  });
  assert.ok(s);
  assert.deepEqual(s.tls_pins, ["a".repeat(64)]);
  assert.equal(JSON.stringify(s).includes("must-not-survive"), false);
  assert.equal(joinSummary(null), null);
  assert.equal(joinSummary({ gateway_id: 1 }), null);
});

test("argsLine shows each argument and quotes unusual ones", () => {
  assert.equal(argsLine(["--role", "gateway", "--gateway-name", "my team"]), "--role gateway --gateway-name 'my team'");
  assert.equal(argsLine(["--x", "a'b;rm -rf /"]), "--x 'a'\\''b;rm -rf /'");
  assert.equal(argsLine("not a list"), "");
});

test("p2pControl actions map to the runtime routes with allowed keys only", () => {
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pControlStatus", {}), { method: "GET", path: "/v1/nexus/p2p/control" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pControlOptions", {}), { method: "GET", path: "/v1/nexus/p2p/control/options" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pControlArgs", { role: "node", shell: "x" }), {
    method: "POST",
    path: "/v1/nexus/p2p/control/args",
    body: { role: "node" },
  });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pControlJoin", { text: "{}", path: "/etc/passwd" }), {
    method: "POST",
    path: "/v1/nexus/p2p/control/join",
    body: { text: "{}" },
  });
});

test("node choices follow the runtime's allow-lists", () => {
  assert.deepEqual(parseModels("qwen2.5:0.5b, library/llama3.2:1b\n"), ["qwen2.5:0.5b", "library/llama3.2:1b"]);
  for (const bad of ["", "../x", "a b", "-flag", "/abs", "x;rm", "m".repeat(129)]) assert.equal(parseModels(bad), null, bad);
  assert.equal(parseModels(Array.from({ length: 33 }, (_, i) => `m${i}`).join(",")), null);
  assert.ok(validNodeName("nexus-desktop_1.a"));
  assert.equal(validNodeName("my node"), false);
  assert.equal(validNodeName(""), false);
});

test("p2pNode actions map to the node routes with allowed keys only", () => {
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pNodeStatus", {}), { method: "GET", path: "/v1/nexus/p2p/control/node" });
  const p = resolveEndpoint(RUNTIME_ENDPOINTS, "p2pNodePrepare", { join_text: "j", node_name: "n", models: ["m"], ollama_url: "http://10.0.0.5:11434" });
  assert.equal(p.path, "/v1/nexus/p2p/control/node/prepare");
  // SECURITY: no backend address passes from the page (CWE-915).
  assert.equal(JSON.stringify(p.body).includes("ollama_url"), false);
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pNodeStart", { anything: 1 }), { method: "POST", path: "/v1/nexus/p2p/control/node/start", body: {} });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pNodeStop", {}), { method: "POST", path: "/v1/nexus/p2p/control/node/stop", body: {} });
});
