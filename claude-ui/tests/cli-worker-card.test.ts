/**
 * File: claude-ui/tests/cli-worker-card.test.ts
 * Purpose: Tests for the Develop board's "Hand to a CLI worker" card (NTI-112): the usage line (DevelopCliWorker.tsx)
 *          and the browser preview's cliWorker* actions (src/bridge/mockDevelop.ts), and that the card claims a sandbox only where there is one.
 * Security: checks that a model may only read the presets (NIST AC-6) and that the run needs an item and a folder.
 * Dependencies: node:test, node:assert.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { CliWorkerRun } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { sandboxText, usageLine } from "../src/components/develop/DevelopCliWorker";

const run = (over: Partial<CliWorkerRun> = {}): CliWorkerRun => ({
  runId: "cw_0123456789abcdef", preset: "codex", model: "m", exitCode: 0, timedOut: false, seconds: 67.7,
  usage: { requests: 1, metered: 1, unmetered: 0, failed: 0, prompt: 1885, completion: 186, total: 2071, budget: 200000, budgetReached: false, refused: 0, blocked: 0 },
  changes: [], changesDigest: "", changeError: null, checks: [], outputTail: "", threadId: "", noteId: "", sandbox: "bubblewrap",
  copied: { files: 2, bytes: 1, skippedSecret: 0, skippedBig: 0, skippedLinks: 0 },
  ...over,
});

describe("CLI worker card (NTI-112)", () => {
  it("says what a run spent", () => {
    assert.equal(usageLine(run()), "2,071 of 200,000 tokens · 1 model call(s) · 68 s");
    const u = { ...run().usage, unmetered: 1, failed: 2, budgetReached: true };
    assert.match(usageLine(run({ usage: u, timedOut: true })), /1 without usage numbers · 2 refused by the runtime · budget reached · time limit reached$/);
  });

  it("claims a sandbox only where the shell reports one (CWE-693)", () => {
    for (const s of ["bubblewrap", "seatbelt"]) {
      assert.equal(sandboxText(s).confined, true);
      assert.ok(sandboxText(s).text.includes(s));
    }
    for (const s of ["none", "windows-job", "windows-low-integrity", "", undefined]) {
      const g = sandboxText(s);
      assert.equal(g.confined, false, String(s));
      assert.match(g.text, /No sandbox on this computer.*use the network/);
      assert.doesNotMatch(g.text, /without network|cannot read/);
    }
  });

  it("lets a model read the presets only", async () => {
    const pr = await mockDevelopAct("cliWorkerPresets", {}, "model");
    assert.equal(pr.ok, true);
    for (const a of ["cliWorkerRun", "cliWorkerApply", "cliWorkerDiscard"] as const) {
      const r = await mockDevelopAct(a, { workspaceId: "ws_1", itemId: "it_1", runId: "cw_0123456789abcdef" }, "model");
      assert.equal(r.ok, false, a);
    }
    assert.equal((await mockDevelopAct("cliWorkerRun", { itemId: "it_1" })).ok, false, "needs a folder");
    assert.equal((await mockDevelopAct("cliWorkerRun", { workspaceId: "ws_1" })).ok, false, "needs an item");
    const ok = await mockDevelopAct("cliWorkerRun", { workspaceId: "ws_1", itemId: "it_1", preset: "qwen-code", model: "m" });
    assert.equal(ok.ok, true);
  });
});
