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
import { argsLine, joinSummary } from "../src/components/ShareCompute";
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
