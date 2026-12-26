/**
 * File: claude-ui/tests/held-tool-calls.test.ts
 * Purpose: Checks NTI-86 "Ask me first" in the window code: the setting keeps only allowed tools in their order and
 *          is left out when empty; turning it off for a tool that stays allowed needs the native confirmation; the
 *          launch preview gives the gateway the hold list and a separate approver token and the proxy a destructive
 *          grant only for held tools; catalog tools marked requires_approval start with it on, and so do those of a
 *          tested .nxmcp.json; a tool that did not run or failed is not shown or recorded as finished; the preview
 *          bridge lists and declines held calls; and a list that could be read only in part is not called empty.
 * Security: malicious and edge inputs: names in another case, unknown names, non-text entries, an approver token
 *           equal to the gateway token (CWE-20, CWE-269, NIST AC-5).
 * Dependencies: node:test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { validateConfig } from "../src/shared/config.ts";
import { configChanges, needsConfirmation } from "../src/shared/config-diff.ts";
import { buildLaunchPlan, launchPreview } from "../src/shared/launch.ts";
import { createMockBridge } from "../src/bridge/mock.ts";
import { toolkitToServer } from "../src/views/Tools.tsx";
import { heldSubtitle } from "../src/views/Activity.tsx";
import registry from "../../registry/mcp-toolkits.json";
import { normalizeNxmcpToolkit } from "../src/components/McpStudioCard.tsx";
import { executeOutcome } from "../src/shared/tool-cards.ts";
import { MacroRecorder, runMacro } from "../src/shared/macros.ts";
import type { DesktopConfig } from "../src/bridge/types.ts";

const MCP = {
  servers: [{ name: "fs", type: "sse", url: "http://127.0.0.1:1/sse" }],
  allowedTools: ["fs:read", "fs:write_file", "fs:rm"],
  toolPolicies: { "fs:read": "readonly", "fs:write_file": "write", "fs:rm": "destructive" },
};

function cfg(approvalTools: unknown, extra: Record<string, unknown> = {}): DesktopConfig {
  const r = validateConfig({ services: { gateway: { enabled: true } }, mcp: { ...MCP, approvalTools }, ...extra });
  if (!r.ok) throw new Error(r.error);
  return r.config;
}

describe("the Ask me first setting", () => {
  it("keeps only allowed tools, in allowed order and spelling, whatever the case; an empty list is left out", () => {
    assert.deepEqual(cfg(["fs:rm", "fs:gone", "FS:READ", "fs:write_file"]).mcp.approvalTools, ["fs:read", "fs:write_file", "fs:rm"]);
    assert.equal("approvalTools" in cfg([]).mcp, false);
    for (const bad of ["fs:rm", [5], Array.from({ length: 513 }, () => "fs:rm")]) {
      assert.equal(validateConfig({ mcp: { ...MCP, approvalTools: bad } }).ok, false, JSON.stringify(bad).slice(0, 40));
    }
  });
  it("confirms turning it off for a tool that stays allowed, not turning it on", () => {
    const off = cfg([]);
    const on = cfg(["fs:write_file"]);
    assert.equal(needsConfirmation(off, on), false);
    assert.equal(needsConfirmation(on, off), true);
    assert.deepEqual(configChanges(on, off).map((c) => c.label), ["No longer asks before each call: fs:write_file"]);
  });
});

describe("launch plans", () => {
  const paths = { dataDir: "/d/" };
  const env = (r: ReturnType<typeof buildLaunchPlan>, name: string) => (r.ok ? r.plan.env.find((e) => e.name === name)?.value : undefined);
  it("grant a destructive tool to the proxy only when the gateway holds it", () => {
    const secrets = { gatewayToken: "t".repeat(64), approverToken: "a".repeat(64) };
    assert.equal(env(buildLaunchPlan(cfg([]), "proxy", paths, secrets), "NEXUS_ALLOW_DESTRUCTIVE_TOOLS"), undefined);
    const ask = cfg(["fs:rm"]);
    assert.equal(env(buildLaunchPlan(ask, "proxy", paths, secrets), "NEXUS_ALLOW_DESTRUCTIVE_TOOLS"), "fs:rm");
    assert.equal(env(buildLaunchPlan(ask, "proxy", paths, secrets), "NEXUS_MCP_APPROVER_TOKEN"), undefined, "the proxy never gets it");
    const gw = buildLaunchPlan(ask, "gateway", paths, secrets);
    assert.equal(env(gw, "NEXUS_MCP_APPROVAL_TOOLS"), "fs:rm");
    assert.equal(env(gw, "NEXUS_MCP_APPROVER_TOKEN"), "a".repeat(64));
  });
  it("refuse a missing, short or reused approver token and mask it in the preview", () => {
    const ask = cfg(["fs:rm"]);
    for (const approverToken of [undefined, "short", "t".repeat(64)]) {
      const r = buildLaunchPlan(ask, "gateway", paths, { gatewayToken: "t".repeat(64), approverToken });
      assert.equal(r.ok, false);
    }
    assert.match(env(launchPreview(ask, "gateway", paths), "NEXUS_MCP_APPROVER_TOKEN") ?? "", /^••••/u);
  });
});

describe("catalog and preview bridge", () => {
  it("turns Ask me first on for catalog tools marked requires_approval", () => {
    const toolkits = (registry as { toolkits: Parameters<typeof toolkitToServer>[0][] }).toolkits;
    const marked = toolkits.filter((t) => t.sample_tools.some((s) => s.requires_approval === true));
    assert.ok(marked.length > 0, "the catalog has such tools (NTI-42)");
    for (const t of marked) {
      const { approval, tools } = toolkitToServer(t);
      assert.deepEqual(approval, t.sample_tools.filter((s) => s.requires_approval === true).map((s) => `${t.id}:${s.name}`));
      for (const id of approval) assert.ok(tools.some(([name]) => name === id));
    }
  });
  it("lists nothing and refuses unknown ids in the preview", async () => {
    const b = createMockBridge();
    const l = await b.gatewayApprovals.list();
    assert.deepEqual(l, { ok: true, enabled: false, calls: [] });
    const r = await b.gatewayApprovals.decide("0123456789abcdef0123456789abcdef", "approve");
    assert.equal(r.ok, false);
  });
});

describe("an imported .nxmcp.json", () => {
  it("keeps the requires_approval marks, like the bundled registry", () => {
    const marked = registry.toolkits.filter((t) => t.sample_tools.some((s) => (s as { requires_approval?: boolean }).requires_approval === true));
    assert.ok(marked.length > 0, "the registry has a toolkit with a marked tool");
    for (const t of marked) {
      const r = normalizeNxmcpToolkit(JSON.stringify(t));
      assert.ok(r.ok, r.ok ? "" : r.error);
      assert.deepEqual(r.approval, t.sample_tools.filter((s) => (s as { requires_approval?: boolean }).requires_approval).map((s) => `${t.id}:${s.name}`));
    }
  });
  it("asks first unless the mark is a clear no, and never for a tool it does not list", () => {
    const of = (v: unknown) => {
      const r = normalizeNxmcpToolkit(JSON.stringify({ id: "Fs", command: "x", sample_tools: ["plain", { name: "rm", side_effect_level: "readonly", requires_approval: v }] }));
      return r.ok ? r.approval : r.error;
    };
    for (const no of [undefined, null, false]) assert.deepEqual(of(no), []);
    for (const yes of [true, "true", 1, "yes"]) assert.deepEqual(of(yes), ["fs:rm"], String(yes));
  });
});

describe("the line under Held tool calls", () => {
  it("says that nothing is waiting only when every list was read", () => {
    assert.equal(heldSubtitle(0, null), "Nothing is waiting");
    assert.equal(heldSubtitle(2, null), "2 waiting, oldest first");
    assert.ok(!heldSubtitle(0, "The proxy did not answer.").includes("Nothing"));
    assert.ok(heldSubtitle(2, "The proxy did not answer.").includes("not every held call"));
  });
});

describe("the outcome of a tool run", () => {
  it("is not a success when the proxy says that nothing ran or that the tool failed", () => {
    assert.deepEqual(executeOutcome({ success: true, summary: "x", error: null }), { ok: true });
    const held = executeOutcome({ success: false, error: "approval_required", summary: "Waiting", approval_id: "a".repeat(32) });
    assert.ok(!held.ok && held.error.includes("did not run"));
    assert.deepEqual(executeOutcome({ success: false, error: "no such file", summary: "s" }), { ok: false, error: "no such file" });
    assert.deepEqual(executeOutcome({ success: false, error: null, summary: "from the summary" }), { ok: false, error: "from the summary" });
    // A call held by the proxy's own gate: today's answer, and the one of a proxy from before 2026-12-26.
    for (const answer of [{ success: false, error: "approval_required", status: "approval_required" }, { status: "approval_required", card: {} }]) {
      const gate = executeOutcome(answer);
      assert.ok(!gate.ok && gate.error.includes("proxy's approval gate") && gate.error.includes("did not run"));
    }
    assert.deepEqual(executeOutcome({ started: false, error: "not started" }), { ok: false, error: "not started" });
    assert.deepEqual(executeOutcome({ summary: "an answer without success" }), { ok: true });
    const silent = executeOutcome({ success: false, error: " ", summary: 5 });
    assert.ok(!silent.ok && silent.error.length > 10);
    const long = executeOutcome({ success: false, error: "e".repeat(5000) });
    assert.ok(!long.ok && long.error.length === 2000);
  });
  it("ends a macro, so later steps do not build on a call that did not run", async () => {
    const recorder = new MacroRecorder();
    assert.equal(recorder.record("fs:rm", { path: "a" }, executeOutcome({ success: false, error: "approval_required" }).ok, null), null);
    const tools = ["fs:rm", "fs:read"].map((id) => ({ id, tool_name: id.slice(3), description: "d", input_schema: {} }));
    for (const id of ["fs:rm", "fs:read"]) recorder.record(id, {}, true, {});
    const macro = await recorder.finish("m", {}, tools);
    const called: string[] = [];
    const runs = await runMacro(macro, {}, tools, async (tool) => {
      called.push(tool);
      const outcome = executeOutcome({ success: false, error: "declined" });
      if (!outcome.ok) throw new Error(outcome.error);
      return {};
    });
    assert.deepEqual([called, runs.map((r) => r.ok)], [["fs:rm"], [false]]);
  });
});
