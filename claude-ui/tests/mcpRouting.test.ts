/**
 * File: claude-ui/tests/mcpRouting.test.ts
 * Purpose: Unit tests for MCP-ROUTE-01..04 and SBX-CLOUD-01 (default-safe peer sandbox,
 *          containment guard, per-tool allowlist, and live route badge).
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  authorizePeerLocalMcpCall,
  defaultMcpRoutingPolicy,
  formatMcpRouteBadge,
} from "../src/lib/mcpRouting";

describe("MCP routing & containment policy (MCP-ROUTE-01..04)", () => {
  it("defaults to Peer Sandbox Only and refuses local host MCP calls", () => {
    const policy = defaultMcpRoutingPolicy();
    assert.equal(policy.routeMode, "peer-sandbox");
    assert.equal(policy.containment, "bubblewrap");
    assert.equal(policy.allowUncontainedDirect, false);
    const res = authorizePeerLocalMcpCall(policy, "filesystem.write");
    assert.equal(res.ok, false);
  });

  it("refuses uncontained direct execution without explicit opt-in and enforces approvedLocalTools", () => {
    const directDenied = authorizePeerLocalMcpCall(
      {
        routeMode: "hybrid",
        containment: "direct",
        sandboxTemplate: "language-runtime",
        allowUncontainedDirect: false,
        approvedLocalTools: ["filesystem.read"],
      },
      "filesystem.read",
    );
    assert.equal(directDenied.ok, false);

    const unapproved = authorizePeerLocalMcpCall(
      {
        routeMode: "hybrid",
        containment: "podman",
        sandboxTemplate: "docker-compose",
        allowUncontainedDirect: false,
        approvedLocalTools: ["filesystem.read"],
      },
      "shell.exec",
    );
    assert.equal(unapproved.ok, false);

    const allowed = authorizePeerLocalMcpCall(
      {
        routeMode: "hybrid",
        containment: "podman",
        sandboxTemplate: "docker-compose",
        allowUncontainedDirect: false,
        approvedLocalTools: ["filesystem.read"],
      },
      "filesystem.read",
    );
    assert.equal(allowed.ok, true);
  });

  it("formats live composer badge for route, containment, and sandbox template", () => {
    const badge = formatMcpRouteBadge({
      routeMode: "hybrid",
      containment: "vm",
      sandboxTemplate: "kernel-microvm",
    });
    assert.equal(badge, "Hybrid MCP · vm · kernel-microvm");
  });
});
