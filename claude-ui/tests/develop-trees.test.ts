/**
 * File: claude-ui/tests/develop-trees.test.ts
 * Purpose: Tests of the Develop cards that work on a whole checkout: Checkpoints (SHP-2). Pure parts, a rendering with
 *          hostile text, and the browser preview's flow.
 * Security: labels and file names render as text (CWE-79); a model gets none of the actions (NIST AC-6); files whose
 *          names look like secrets are named, not saved, unless the person ticks them (CWE-538).
 * Dependencies: node:test, node:assert, react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { Checkpoint, CheckpointList, DevelopAction } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { CheckpointRow, someNames } from "../src/components/develop/DevelopCheckpoints";

const EVIL = "<img src=x onerror=alert(1)>";
const ws = "ws_0123456789abcdef";
const value = <T,>(a: DevelopAction, p: Record<string, unknown>): T => {
  const r = mockDevelopAct(a, p);
  assert.ok(r.ok, `${a}: ${JSON.stringify(r)}`);
  return (r as { value: T }).value;
};

describe("Checkpoints card (SHP-2)", () => {
  it("says how many names are not shown", () => {
    assert.equal(someNames({ count: 2, names: ["a", "b"] }), "a, b");
    assert.equal(someNames({ count: 5, names: ["a", "b"] }), "a, b and 3 more");
  });

  it("shows labels and file names as text", () => {
    const c: Checkpoint = { id: "1800000000000-00000001", commit: "a".repeat(40), head: "b".repeat(40), branch: EVIL, label: EVIL, createdMs: 1, skipped: { count: 1, names: [EVIL] }, included: { count: 0, names: [] }, by: "ide" };
    const html = renderToStaticMarkup(createElement(CheckpointRow, { c, busy: false, onDiff: () => {}, onRestore: () => {} }));
    assert.doesNotMatch(html, /<img/);
    assert.match(html, /Left out: &lt;img/);
    assert.match(html, /from the IDE/);
  });

  it("takes, compares and restores in the preview; a model gets nothing", () => {
    for (const a of ["checkpointList", "checkpointTake", "checkpointDiff", "checkpointRestore", "checkpointAuto"] as const) {
      assert.equal(mockDevelopAct(a, { workspaceId: ws }, "model").ok, false, a);
    }
    const list = () => value<CheckpointList>("checkpointList", { workspaceId: ws });
    const before = list().checkpoints.length;
    const c = value<Checkpoint>("checkpointTake", { workspaceId: ws, label: "mine" });
    assert.deepEqual(c.skipped.names, [".env"]);
    assert.equal(value<{ cut: boolean }>("checkpointDiff", { workspaceId: ws, id: c.id }).cut, false);
    const r = value<{ saved: string }>("checkpointRestore", { workspaceId: ws, id: c.id });
    assert.equal(list().checkpoints.length, before + 2);
    assert.equal(list().checkpoints[0]!.id, r.saved, "the state before is the newest");
    value("checkpointAuto", { workspaceId: ws, on: true });
    assert.equal(list().auto, true);
    assert.equal(mockDevelopAct("checkpointRestore", { workspaceId: ws, id: "x" }).ok, false);
  });
});
