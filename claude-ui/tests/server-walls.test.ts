/**
 * File: claude-ui/tests/server-walls.test.ts
 * Purpose: Tests of the "Where it runs" choice of a local tool server (components/ServerWalls.tsx) and its saved form
 *          and change text (shared/config.ts, config-diff.ts, launch.ts), TRC-4.
 * Security: a missing wall is never shown as contained, and losing walls is always said (CWE-451, CWE-636, NIST AC-6).
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { buildContain, suggestImage, wallBadge, wallKind, WALL_OPTIONS } from "../src/components/ServerWalls";
import type { DesktopConfig, McpContain, McpServerConfig } from "../src/bridge/types";
import { validateConfig } from "../src/shared/config";
import { configChanges } from "../src/shared/config-diff";
import { buildLaunchPlan } from "../src/shared/launch";

const server = (contain?: McpContain): McpServerConfig => ({ name: "notes", type: "stdio", command: "npx", args: [], env: {}, ...(contain ? { contain } : {}) });
const config = (contain?: McpContain): DesktopConfig => {
  const r = validateConfig({ services: { gateway: { enabled: true } }, mcp: { servers: [server(contain)], allowedTools: ["notes:find"], toolPolicies: { "notes:find": "readonly" } } });
  assert.ok(r.ok);
  return r.config;
};

test("every choice becomes settings that are accepted and read back as the same choice", () => {
  for (const { value } of WALL_OPTIONS) {
    const c = buildContain(value, " node:22-alpine ", true, [{ path: "/w", write: true }, { path: " ", write: false }]);
    assert.equal(wallKind(c), value);
    assert.equal(wallKind((config(c).mcp.servers[0] as { contain?: McpContain }).contain), value);
  }
  // gVisor and limits set by hand stay when only the folders change; another program drops the runtime.
  const old: McpContain = { with: "docker", image: "a", runtime: "runsc", memory_mb: 512 };
  assert.deepEqual(buildContain("docker", "a", false, [], old), old);
  assert.deepEqual(buildContain("podman", "a", false, [], old), { with: "podman", image: "a", memory_mb: 512 });
});

test("the badge names every hole, and no walls is a warning", () => {
  assert.deepEqual(wallBadge(server()), { tone: "warn", text: "Runs directly on this computer" });
  assert.equal(wallBadge(server({ with: "docker", image: "a" })).text, "Runs in a container, no network, no folders");
  assert.equal(wallBadge(server({ with: "podman", image: "a", runtime: "krun", network: true, folders: [{ path: "/a" }, { path: "/b" }] })).text, "Runs in a virtual machine, with network and 2 folders");
  assert.equal(wallBadge({ name: "x", type: "sse", url: "http://127.0.0.1:1/sse" }).tone, "info");
  assert.equal(suggestImage("C:\\nodejs\\npx.cmd"), "node:22-alpine");
  assert.equal(suggestImage("my-server"), "");
});

test("losing the walls is said and confirmed; the walls reach the gateway", () => {
  const boxed: McpContain = { with: "docker", image: "node:22-alpine", folders: [{ path: "/w", write: true }] };
  const [lost] = configChanges(config(boxed), config());
  assert.equal(lost.sensitive, true);
  assert.match(lost.label, /no longer contained: runs directly on this computer/);
  assert.match(configChanges(config(), config(boxed))[0].label, /contained with docker, image node:22-alpine; no network; may change \/w/);
  const plan = buildLaunchPlan(config(boxed), "gateway", { dataDir: "/d" }, { gatewayToken: "t".repeat(64) }, false);
  assert.ok(plan.ok);
  const env = plan.plan.env.find((e) => e.name === "NEXUS_MCP_SERVERS");
  assert.deepEqual(JSON.parse(env?.value ?? "[]")[0].options.contain, boxed);
});
