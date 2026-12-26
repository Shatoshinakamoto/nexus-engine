/**
 * File: claude-ui/tests/tool-places.test.ts
 * Purpose: Tests lib/toolPlaces.ts and the preview bridge's place check (TRC-5): the badge says "sandbox" only for a real
 *          one, a chat's limit lets only its places through, and a call outside it does not run.
 * Security: guards against a label that promises a wall that is not there (CWE-451) and a limit that fails open (CWE-636).
 *           The shell's own rule has its tests in claude-rust/core/src/tool_place.rs; the table here is the same.
 * Dependencies: node:test, tsx.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock";
import { PLACE_LIMITS, placeAllowed, placeBadge, placeSummary, toolPlace } from "../src/lib/toolPlaces";

describe("where tools run", () => {
  it("calls only a real sandbox one", () => {
    for (const iso of ["bubblewrap", "seatbelt"]) assert.equal(toolPlace("stdio-a", iso), "sandbox");
    for (const iso of ["windows-job", "windows-low-integrity", "none", "", "something-new"]) {
      assert.equal(toolPlace("stdio-a", iso), "computer");
      assert.equal(placeBadge(toolPlace("stdio-a", iso)).tone, "warn");
    }
    assert.equal(toolPlace("lin", "bubblewrap"), "elsewhere");
  });

  it("lets only the chosen places through", () => {
    const allowed = Object.fromEntries(PLACE_LIMITS.map((l) => [l.value, (["sandbox", "computer", "elsewhere"] as const).filter((p) => placeAllowed(l.value, p))]));
    assert.deepEqual(allowed, { any: ["sandbox", "computer", "elsewhere"], computer: ["sandbox", "computer"], sandbox: ["sandbox"], elsewhere: ["elsewhere"] });
  });

  it("sums up where the connectors of a chat run", () => {
    assert.equal(placeSummary(["sandbox"]), "1 connector · this computer");
    assert.equal(placeSummary(["elsewhere", "elsewhere"]), "2 connectors · elsewhere");
    assert.equal(placeSummary(["computer", "elsewhere"]), "2 connectors · this computer and elsewhere");
  });

  it("refuses a call outside the limit in the preview, before anything starts", async () => {
    const b = createMockBridge();
    await b.localMcp.save({ id: "stdio-mem", name: "Memory", argv: ["npx", "-y", "@modelcontextprotocol/server-memory@2.2.3"], env: [], folders: [], network: true });
    await b.connections.setEnabled(true);
    assert.equal((await b.mcp.tools("stdio-mem", "elsewhere")).ok, false);
    assert.equal((await b.mcp.call("stdio-mem", "search", {}, "elsewhere")).ok, false);
    const listed = await b.localMcp.list();
    assert.ok(listed.ok && listed.items[0].running === false);
    assert.equal((await b.mcp.call("stdio-mem", "search", {}, "sandbox")).ok, true);
  });
});
