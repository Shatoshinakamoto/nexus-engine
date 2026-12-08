/**
 * File: claude-ui/tests/gateway-admin.test.ts
 * Purpose: Tests the owner's-gateway card (p2p porting plan, Phase A step 3 / Phase D) and the Join "Advanced"
 *          options: node rows keep well-formed peers only, caps parse strictly, the certificate banner warns below
 *          30 days, the advanced form gives only allow-listed prepare fields, and the p2pGateway* actions map to the
 *          runtime routes with only their allowed keys.
 * Security cases: a malformed peer id is dropped (CWE-20); a file path or role in a body is never forwarded
 *          (CWE-915); short or spaced tokens and Ollama's port are refused before the call (CWE-20); the node's live
 *          readings are bounded strings (CWE-79 display).
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { certWarning, nodeRows, parseCap } from "../src/components/GatewayAdmin";
import { advancedFields, isolationText, liveLines } from "../src/components/ShareCompute";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

const PEER = "0123456789abcdef0123456789abcdef01234567";
const TOKEN = "t".repeat(40);
const base = { backend: "ollama" as const, nexusPort: "", nexusToken: "", nativePort: "", nativeToken: "", stun: "" };

test("nodeRows keeps well-formed peers only and bounds the claims", () => {
  const rows = nodeRows({
    nodes: [
      { peer_id: PEER, node_name: "n".repeat(200), approved: false, routed: true, models: ["qwen", 7] },
      { peer_id: "../etc/passwd", node_name: "bad" },
      { peer_id: PEER.toUpperCase() },
      null,
    ],
  });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].node_name.length, 80);
  assert.deepEqual(rows[0].models, ["qwen"]);
  assert.equal(rows[0].approved, false);
  assert.deepEqual(nodeRows({ nodes: "x" }), []);
  assert.deepEqual(nodeRows(null), []);
});

test("parseCap accepts whole numbers or empty only", () => {
  assert.equal(parseCap(""), undefined);
  assert.equal(parseCap(" 5000 "), 5000);
  assert.equal(parseCap("-1"), null);
  assert.equal(parseCap("1e9"), null);
  assert.equal(parseCap("12345678901234"), null);
});

test("certWarning warns below 30 days and when expired", () => {
  assert.equal(certWarning("TLS certificate", { not_after_unix: 1, days_left: 400 }), "");
  assert.match(certWarning("TLS certificate", { not_after_unix: 1, days_left: 1 }), /expires in 1 day\./);
  assert.match(certWarning("TLS certificate", { not_after_unix: 1, days_left: 29 }), /29 days/);
  assert.match(certWarning("certificate authority", { not_after_unix: 1, days_left: -2 }), /has expired/);
  assert.equal(certWarning("x", null), "");
  assert.equal(certWarning("x", { days_left: "3" }), "");
});

test("advancedFields gives nothing extra for plain Ollama", () => {
  assert.deepEqual(advancedFields(base), {});
});

test("advancedFields builds the NEXUS proxy, native lane and STUN fields", () => {
  const v = advancedFields({ ...base, backend: "nexus-proxy", nexusPort: "11435", nexusToken: TOKEN, nativePort: "8099", nativeToken: TOKEN, stun: "stun.example.org:3478, 10.0.0.1:3478" });
  assert.deepEqual(v, {
    backend: "nexus-proxy",
    nexus_port: 11435,
    nexus_token: TOKEN,
    native_port: 8099,
    native_token: TOKEN,
    stun: ["stun.example.org:3478", "10.0.0.1:3478"],
  });
  assert.deepEqual(advancedFields({ ...base, backend: "nexus-proxy", nexusToken: TOKEN }), { backend: "nexus-proxy", nexus_token: TOKEN });
});

test("advancedFields refuses bad ports, tokens and STUN entries", () => {
  assert.equal(typeof advancedFields({ ...base, backend: "nexus-proxy", nexusToken: "short" }), "string");
  assert.equal(typeof advancedFields({ ...base, backend: "nexus-proxy", nexusToken: "t".repeat(20) + " " + "t".repeat(20) }), "string");
  assert.equal(typeof advancedFields({ ...base, backend: "nexus-proxy", nexusPort: "80", nexusToken: TOKEN }), "string");
  assert.equal(typeof advancedFields({ ...base, nativePort: "11434", nativeToken: TOKEN }), "string");
  assert.equal(typeof advancedFields({ ...base, nativePort: "70000", nativeToken: TOKEN }), "string");
  assert.equal(typeof advancedFields({ ...base, nativePort: "8099" }), "string");
  assert.equal(typeof advancedFields({ ...base, nativeToken: TOKEN }), "string");
  assert.equal(typeof advancedFields({ ...base, stun: "stun.example.org" }), "string");
  assert.equal(typeof advancedFields({ ...base, stun: "a b:1" }), "string");
});

test("liveLines shows bounded, typed readings only", () => {
  const lines = liveLines({ registered: true, mode: "m".repeat(100), loaded: ["a", "b"], jobs: 1, limits: { max_cpu_util_pct: 95, max_ram_util_pct: 90 }, secret: "x" });
  assert.deepEqual(lines, [
    ["Signed in to the coordinator", "yes"],
    ["Mode", "m".repeat(40)],
    ["Models loaded", "2"],
    ["Jobs running", "1"],
    ["Bounds", "CPU up to 95%, memory up to 90%"],
  ]);
  assert.deepEqual(
    liveLines({ hardware: { cpu_cores: 4, ram_gb: 15.71, gpus: [{ model: "RX 580", vram_gb: 8 }] }, limits: { max_cpu_util_pct: 95, max_ram_util_pct: 95, max_gpu_util_pct: 80 } }),
    [
      ["This computer", "4 CPU cores, 15.7 GB memory, RX 580 8.0 GB"],
      ["Bounds", "CPU up to 95%, memory up to 95%, GPU up to 80%"],
    ],
  );
  assert.deepEqual(liveLines(null), []);
  assert.deepEqual(liveLines({ registered: "yes" }), []);
});

test("p2pNodePrepare forwards the advanced keys and nothing else", () => {
  const c = resolveEndpoint(RUNTIME_ENDPOINTS, "p2pNodePrepare", { join_text: "j", node_name: "n", models: ["m"], backend: "nexus-proxy", nexus_port: 11435, nexus_token: TOKEN, native_port: 8099, native_token: TOKEN, stun: ["s:1"], config_path: "/etc/x" });
  assert.equal(c.path, "/v1/nexus/p2p/control/node/prepare");
  const b = c.body as Record<string, unknown>;
  assert.equal(b.config_path, undefined);
  assert.equal(b.backend, "nexus-proxy");
  assert.deepEqual(b.stun, ["s:1"]);
});

test("p2pGateway* actions map to the runtime routes and drop unknown keys", () => {
  const cases: [string, Record<string, unknown>, string, string[]][] = [
    ["p2pGatewayStatus", {}, "/v1/nexus/p2p/control/gateway", []],
    ["p2pGatewayNodes", {}, "/v1/nexus/p2p/control/gateway/nodes", []],
    ["p2pGatewayApprove", { peer_id: PEER, trust: "trusted", path: "/x" }, "/v1/nexus/p2p/control/gateway/nodes/approve", ["peer_id", "trust"]],
    ["p2pGatewayRevoke", { peer_id: PEER, trust: "x" }, "/v1/nexus/p2p/control/gateway/nodes/revoke", ["peer_id"]],
    ["p2pGatewayKeys", {}, "/v1/nexus/p2p/control/gateway/keys", []],
    ["p2pGatewayKeyCreate", { name: "a", monthly_cap: 5, min_trust: "private", role: "admin", file: "/x" }, "/v1/nexus/p2p/control/gateway/keys/create", ["name", "monthly_cap", "min_trust"]],
    ["p2pGatewayKeyUpdate", { id: "k", monthly_cap: 5, min_trust: "public", name: "z" }, "/v1/nexus/p2p/control/gateway/keys/update", ["id", "monthly_cap", "min_trust"]],
    ["p2pGatewayKeyDelete", { id: "k", all: true }, "/v1/nexus/p2p/control/gateway/keys/delete", ["id"]],
    ["p2pGatewayJoinFile", { hours: 24, file: "/tmp/x" }, "/v1/nexus/p2p/control/gateway/join-file", ["hours"]],
  ];
  for (const [action, body, path, keys] of cases) {
    const c = resolveEndpoint(RUNTIME_ENDPOINTS, action, body);
    assert.equal(c.path, path, action);
    if (c.method === "POST") assert.deepEqual(Object.keys(c.body as object).sort(), [...keys].sort(), action);
  }
});

test("isolationText names a profile or says the node is a native process", () => {
  assert.match(isolationText(null), /native process/);
  assert.equal(isolationText("linux-seccomp"), "linux-seccomp");
  assert.equal(isolationText({ name: "job-object" }), "job-object");
  assert.equal(isolationText({ name: "<script>" }), "profile set");
  assert.equal(isolationText("x".repeat(200)), "profile set");
});
