/**
 * File: claude-ui/tests/p2p-workspace.test.ts
 * Purpose: Tests the "P2P-AI Network" workspace (roadmap E6/E7, choice X5 option A): the 15 pages and the role rule,
 *          the allow-listed ids, the store's workspace/role transitions, the bounded row builders, and that every
 *          bridge action the pages call exists, maps to the documented runtime route and passes only its keys.
 * Security cases: unknown page or role ids fall back (CWE-20); a hostile page id from a stored value cannot open
 *          anything; peer ids that are not 40 hex and oversized claims are dropped or capped (CWE-400, CWE-79);
 *          a file path or backend address in a body is never forwarded (CWE-915).
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { P2P_PAGES, builtCount, isP2pPage, p2pPaletteEntries, pagesForRole, readRole, resolveP2pPage, statusPillText } from "../src/p2p/model";
import { FILES_AREA_TEXT, bytesText, commandLine, engineName, filesAreas, filesView, keyTotals, keyUseRows, nodeView, p2pAuditRows, splitView } from "../src/p2p/rows";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { getState, navigate, openP2pPage, setP2pRole, setWorkspace } from "../src/lib/store";

test("there are 15 pages, in the order of the P2P-AI app", () => {
  assert.deepEqual(
    P2P_PAGES.map((p) => p.id),
    ["setup", "models", "split", "nodes", "keys", "gateway", "network", "connectivity", "containers", "activity", "insight", "files", "security", "account", "other"],
  );
  assert.equal(P2P_PAGES.length, 15);
  assert.equal(builtCount(), 14);
  for (const p of P2P_PAGES) if (!p.built) assert.ok(p.needs && p.needs.length > 10, `${p.id} says what it waits for`);
});

test("the node role hides gateway-only pages; gateway and both see all 15", () => {
  const node = pagesForRole("node").map((p) => p.id);
  for (const id of ["nodes", "keys", "gateway", "insight", "split"]) assert.ok(!node.includes(id as never), id);
  assert.ok(node.includes("network") && node.includes("setup"));
  assert.equal(pagesForRole("gateway").length, 15);
  assert.equal(pagesForRole("both").length, 15);
});

test("ids are allow-listed", () => {
  assert.equal(readRole("both"), "both");
  assert.equal(readRole("root"), "node");
  assert.equal(readRole(undefined), "node");
  assert.equal(isP2pPage("keys"), true);
  assert.equal(isP2pPage("../../etc"), false);
  assert.equal(isP2pPage({ toString: () => "keys" }), false);
  assert.equal(resolveP2pPage("node", "keys"), "setup");
  assert.equal(resolveP2pPage("gateway", "keys"), "keys");
  assert.equal(resolveP2pPage("gateway", "__proto__"), "setup");
});

test("store: switching, opening pages and role changes follow X5", () => {
  assert.equal(getState().workspace, "nexus");
  openP2pPage("network");
  assert.equal(getState().workspace, "p2p");
  assert.equal(getState().p2pPage, "network");
  openP2pPage("keys"); // node role: not available
  assert.equal(getState().p2pPage, "setup");
  setP2pRole("gateway");
  openP2pPage("keys");
  assert.equal(getState().p2pPage, "keys");
  setP2pRole("node"); // keys is gateway-only: back to Setup
  assert.equal(getState().p2pPage, "setup");
  setP2pRole("evil");
  assert.equal(getState().p2pRole, "node");
  openP2pPage({});
  assert.equal(getState().p2pPage, "setup");
  setWorkspace("nexus");
  assert.equal(getState().workspace, "nexus");
  openP2pPage("setup");
  navigate("home"); // a NEXUS view always returns to the NEXUS workspace
  assert.equal(getState().workspace, "nexus");
});

test("palette and status pill", () => {
  assert.equal(p2pPaletteEntries("node").length, 10);
  assert.equal(p2pPaletteEntries("both").length, 15);
  assert.equal(statusPillText("node", "running"), "P2P-AI: node, node running");
  assert.equal(statusPillText("both", null), "P2P-AI: both, node stopped");
  assert.equal(statusPillText("gateway", "running"), "P2P-AI: gateway");
});

test("keyUseRows and keyTotals bound and sum", () => {
  const rows = keyUseRows({ keys: [{ id: "a", name: "n".repeat(300), total_tokens: 10, requests: 2, monthly_cap: 10 }, { id: 7 }, null, { id: "b", total_tokens: "x" }] });
  assert.equal(rows.length, 2);
  assert.equal(rows[0].name.length, 80);
  assert.equal(rows[1].total_tokens, 0);
  const t = keyTotals(rows);
  assert.deepEqual([t.keys, t.tokens, t.requests], [2, 10, 2]);
  assert.equal(t.overCap.length, 1);
  assert.deepEqual(keyUseRows("x"), []);
});

test("nodeView reads a node answer and survives garbage", () => {
  const v = nodeView({ prepared: true, node_name: "n", models: ["a", 1], running: { state: "running" }, live: { loaded: ["a"] }, native_lane: true });
  assert.equal(v.state, "running");
  assert.deepEqual(v.models, ["a"]);
  assert.deepEqual(v.loaded, ["a"]);
  assert.equal(v.nativeLane, true);
  const g = nodeView(null);
  assert.equal(g.state, "stopped");
  assert.equal(g.prepared, false);
});

test("audit rows keep only P2P-AI actions, newest first", () => {
  const e = (seq: number, ts: number, action: string) => ({ seq, ts, action, target: "", decision: "allowed" as const, detail: "", digest: "", prev: "" });
  const rows = p2pAuditRows([e(1, 1, "p2pNodeStart"), e(2, 2, "chat"), e(3, 3, "toolShareStart"), e(4, 4, "p2pGatewayApprove")]);
  assert.deepEqual(rows.map((r) => r.seq), [4, 3, 1]);
});

test("commandLine quotes unsafe arguments", () => {
  assert.equal(commandLine("deploy/volunteer/setup.sh", ["--role", "node", "--name", "my node"]), "deploy/volunteer/setup.sh --role node --name 'my node'");
  assert.equal(commandLine(null, ["a'b; rm -rf /"]), `setup.sh 'a'\\''b; rm -rf /'`);
});

test("every bridge action the pages call exists and passes only its keys", () => {
  const used = ["p2pControlStatus", "p2pControlArgs", "p2pNodeStatus", "p2pGatewayStatus", "p2pGatewayNodes", "p2pGatewayApprove", "p2pGatewayRevoke", "p2pGatewayKeys", "p2pGatewayKeyCreate", "p2pGatewayKeyDelete", "p2pGatewayJoinFile"];
  for (const a of used) assert.ok(Object.hasOwn(RUNTIME_ENDPOINTS, a), a);
  const c = resolveEndpoint(RUNTIME_ENDPOINTS, "p2pGatewayKeyCreate", { name: "x", monthly_cap: 5, min_trust: "private", path: "/etc/passwd", file: "/x" });
  assert.equal(c.path, "/v1/nexus/p2p/control/gateway/keys/create");
  assert.deepEqual(Object.keys((c.body ?? {}) as object).sort(), ["min_trust", "monthly_cap", "name"]);
});

test("split view is bounded, closed-list for engines, and survives garbage (Split page)", () => {
  const v = splitView({
    configured: true, helper_found: true, model_name: "m".repeat(500), arch: "llama", layers: 80, split: 40, backend: "cuda", head_gpu: 0, tail_gpu: 1,
    model_bytes: 42 * 1024 ** 3, engine: "rm -rf /", last_engine: "nexus", last_engine_reason: "r".repeat(400),
    helper_log: Array.from({ length: 50 }, (_, i) => `l${i}`), tail_log: [1, "ok"], head_log: [], secret: "x",
  });
  assert.equal(v.modelName.length, 256);
  assert.equal(v.engine, "auto");
  assert.equal(v.lastEngine, "nexus");
  assert.equal(v.lastEngineReason.length, 160);
  assert.equal(v.logs.length, 2);
  assert.equal(v.logs[0].lines.length, 12);
  assert.deepEqual(v.logs[1].lines, ["ok"]);
  assert.equal("secret" in v, false);
  const bad = splitView({ configured: "yes", layers: -1, split: 1.5, head_gpu: "0", last_engine: "evil" });
  assert.equal(bad.configured, false);
  assert.deepEqual([bad.layers, bad.split, bad.headGpu, bad.lastEngine], [0, 0, 0, ""]);
  assert.equal(splitView(null).configured, false);
  assert.equal(engineName("cpp"), "C++ runtime");
  assert.equal(engineName("x"), "Automatic");
  assert.equal(bytesText(42 * 1024 ** 3), "42 GiB");
  assert.equal(bytesText(-1), "0 B");
});

test("the split action is read-only: GET, fixed path, no body, whatever the caller sends", () => {
  const c = resolveEndpoint(RUNTIME_ENDPOINTS, "p2pSplitStatus", { path: "../../etc", start: true });
  assert.equal(c.method, "GET");
  assert.equal(c.path, "/v1/nexus/p2p/control/split");
  assert.equal(c.body, undefined);
});

test("files action: area is required and closed, nothing else reaches the route (Files page)", () => {
  for (const area of ["node", "handout", "gateway"]) {
    assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "p2pFilesList", { area, path: "/etc", dir: ".." }).path, `/v1/nexus/p2p/control/files?area=${area}`);
  }
  for (const bad of [undefined, "", "Node", "../..", "/etc", "node&area=gateway", "node%00", "node\n", { toString: () => "node" }, ["node"], 1, null]) {
    assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "p2pFilesList", { area: bad }), /Invalid area/, String(bad));
  }
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "p2pFilesList", {}), /Invalid area/);
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "p2pFilesList", null), /Invalid area/);
});

test("files view: roles pick folders, rows are bounded and shaped", () => {
  assert.deepEqual(filesAreas("node"), ["node"]);
  assert.deepEqual(filesAreas("gateway"), ["gateway", "handout"]);
  assert.deepEqual(filesAreas("both"), ["node", "gateway", "handout"]);
  for (const a of filesAreas("both")) assert.ok(FILES_AREA_TEXT[a].about.length > 20);
  const many = Array.from({ length: 700 }, (_, i) => ({ name: `f${i}`, kind: "file", bytes: 1, modified_unix: 1, owner_only: i === 0 }));
  const v = filesView({ exists: true, truncated: true, entries: [...many, { name: "n".repeat(500), kind: "device", bytes: -5 }, { kind: "file" }, null, "x"] });
  assert.equal(v.rows.length, 500);
  assert.equal(v.rows[0].ownerOnly, true);
  const odd = filesView({ exists: true, entries: [{ name: "n".repeat(500), kind: "device", bytes: -5, modified_unix: "x" }] });
  assert.deepEqual([odd.rows[0].name.length, odd.rows[0].kind, odd.rows[0].bytes, odd.rows[0].modified], [120, "other", 0, 0]);
  assert.deepEqual(filesView("garbage"), { exists: false, truncated: false, rows: [] });
});
