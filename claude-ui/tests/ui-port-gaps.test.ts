/**
 * File: claude-ui/tests/ui-port-gaps.test.ts
 * Purpose: Unit & mock-bridge tests covering the legacy-to-modern Desktop UI ported modules (`UIP-01`..`UIP-12`):
 *          Simple/Advanced display mode & layout presets, `.nxmcp.json` secret-ref normalization, `.nxquorum.json`
 *          validation, interactive tutorials data, and all 11 newly allow-listed runtime endpoints in mock/endpoints.
 * Inputs: sample valid/hostile layout preferences, `.nxmcp.json`, `.nxquorum.json`, and runtime calls.
 * Outputs: node:test assertions verifying correctness & security invariants.
 * Security:
 *  - Verifies locked views (`home`, `settings`) cannot be hidden in `layoutPrefs` (CWE-20).
 *  - Verifies `.nxmcp.json` turns secret-like env keys into `${secret:NAME}` references (CWE-798).
 *  - Verifies `quorumsDelete` rejects path traversal (`../x`) with `Invalid quorum_id` (CWE-22).
 *  - Verifies `autoConfigure` always forces `apply: false` (CWE-915).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { defaultLayoutPrefs, normalizeLayoutPrefs, visibleNavItems, SIMPLE_MODE_VIEWS } from "../src/lib/layoutPrefs.ts";
import { normalizeNxmcpToolkit } from "../src/components/McpStudioCard.tsx";
import { quorumFromDesign, validateNxQuorumJson } from "../src/components/QuorumStudio.tsx";
import { INTERACTIVE_TUTORIALS, PLAIN_ENGLISH_SUMMARIES } from "../src/views/help-tutorials.ts";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints.ts";
import { createMockBridge } from "../src/bridge/mock.ts";

test("layoutPrefs validates Simple/Advanced mode and keeps home/settings unhideable", () => {
  const base = defaultLayoutPrefs();
  assert.equal(base.displayMode, "advanced");
  // 17 views plus Develop and the IDE / ADE placeholder (2026-12-05, plan DEV-1, DEV-9), plus the 9router tab (2026-12-06),
  // plus the ARTEX "Agent security" tab (ARX-10, 2026-12-12) and the OmniRoute 3-way comparison tab (U22).
  assert.equal(visibleNavItems(base).length, 22);

  const simple = normalizeLayoutPrefs({ displayMode: "simple", hidden: ["home", "settings", "tools", "bogus"] });
  assert.equal(simple.displayMode, "simple");
  assert.ok(!simple.hidden.includes("home"));
  assert.ok(!simple.hidden.includes("settings"));
  assert.ok(simple.hidden.includes("tools"));
  const visibleIds = visibleNavItems(simple).map((n) => n.id);
  for (const id of visibleIds) assert.ok(SIMPLE_MODE_VIEWS.has(id));
  assert.ok(visibleIds.includes("home") && visibleIds.includes("settings"));
});

test("normalizeNxmcpToolkit converts secret env vars to keychain references", () => {
  const res = normalizeNxmcpToolkit(
    JSON.stringify({
      id: "demo-mcp",
      command: "npx",
      args: ["-y", "@example/mcp"],
      env: { GITHUB_TOKEN: "plain-leak", LOG_LEVEL: "info" },
      default_side_effect_level: "readonly",
      sample_tools: [{ name: "ping", side_effect_level: "readonly" }],
    }),
  );
  assert.equal(res.ok, true);
  if (res.ok && res.server.type === "stdio") {
    assert.equal(res.server.env.GITHUB_TOKEN, "${secret:GITHUB_TOKEN}");
    assert.equal(res.server.env.LOG_LEVEL, "info");
    assert.deepEqual(res.convertedSecrets, ["GITHUB_TOKEN"]);
  }
});

test("validateNxQuorumJson rejects bad ids and parses valid quorums", () => {
  assert.equal(validateNxQuorumJson("{bad").ok, false);
  assert.equal(validateNxQuorumJson(JSON.stringify({ id: "../evil", name: "X" })).ok, false);
  const ok = validateNxQuorumJson(JSON.stringify({ id: "audit-2", name: "Audit Quorum", pass_threshold: 0.8, members: [{ id: "a", role_name: "Auditor" }] }));
  assert.equal(ok.ok, true);
  // The runtime takes lower-case ids and 1 to 16 members; say so before sending.
  assert.equal(validateNxQuorumJson(JSON.stringify({ id: "Audit.2", name: "X", members: [{ id: "a", role_name: "A" }] })).ok, false);
  assert.equal(validateNxQuorumJson(JSON.stringify({ id: "audit-2", name: "X", members: [] })).ok, false);
});

test("ported endpoint parity & security guards match server expectations", () => {
  const auto = resolveEndpoint(RUNTIME_ENDPOINTS, "autoConfigure", { model_mode: "fourth_mode", apply: true });
  assert.equal((auto.body as { apply: boolean }).apply, false, "preview never mutates stored settings");
  const apply = resolveEndpoint(RUNTIME_ENDPOINTS, "autoConfigureApply", { model_mode: "fourth_mode", apply: false });
  assert.equal((apply.body as { apply: boolean }).apply, true);
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "quorumsDelete", { quorum_id: "../etc/passwd" }), /Invalid quorum_id/);
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "apiSurface", {}).path, "/v1/nexus/api/surface");
});

test("mock bridge handles all newly ported runtime actions cleanly", async () => {
  const bridge = createMockBridge();
  await bridge.services.start("runtime");
  const evalSg = await bridge.runtime.call("safeguardsEvaluate", { safeguard_id: "pentesting_offensive_security", action_summary: "Check local route", target_scope: "127.0.0.1/8" });
  assert.equal(evalSg.ok, true);
  const conv = await bridge.runtime.call("modelsConvert", { source: "m.gguf", output_name: "m-nxm", format: "nxm" });
  assert.equal(conv.ok, true);
  const sweep = await bridge.runtime.call("sweepsStep", { sweep_id: "s1", steps: 1, exhaust: true });
  assert.equal(sweep.ok, true);
  const savedQ = await bridge.runtime.call("quorumsSave", quorumFromDesign({ id: "demo-q", name: "Demo Q", rule: "majority", threshold: "0.7", tags: "a, b", leadRole: "Judge", leadWeight: "99", leadVeto: true }));
  assert.equal(savedQ.ok, true);
  // The shape of CustomQuorumDefinition in the runtime; it answered 422 to `seats` (fixed 2026-12-26).
  const q = (savedQ as { data: { quorum: { members: { id: string; role_name: string; weight: number; has_veto: boolean }[] } } }).data.quorum;
  assert.deepEqual(q.members.map((m) => [m.role_name, m.weight, m.has_veto]), [["Judge", 10, true], ["Builder", 1, false], ["Verifier", 1, false]]);
  assert.equal((await bridge.runtime.call("quorumsSave", { id: "demo-q", name: "Demo Q" })).ok, false);
  const diff = await bridge.runtime.call("stateDiff", { commit_a: "a", commit_b: "b" });
  assert.equal(diff.ok, true);
  const surface = await bridge.runtime.call("apiSurface");
  assert.equal(surface.ok, true);
});

test("interactive tutorials and plain-english summaries cover core workflows", () => {
  assert.ok(INTERACTIVE_TUTORIALS.length >= 6);
  assert.ok(PLAIN_ENGLISH_SUMMARIES.basics.tldr.length > 40);
});
