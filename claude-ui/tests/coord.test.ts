/**
 * File: claude-ui/tests/coord.test.ts
 * Purpose: Checks for the Coordinator panel's bridge surface (plan CWF-9): the method names exist in the bridge
 *          allow-list, and the preview store follows the shell's hand-off rules (release tells the next thread and the
 *          coordinator; decision answers arrive as the person's words; directives reach every open thread).
 * Security: confirms the window's actions are person actions and that hand-off needs no polling.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { BRIDGE_METHODS } from "../src/bridge/methods";
import { mockCoordAct, mockCoordGet } from "../src/bridge/mockCoord";

test("coord methods are bridge methods", () => {
  assert.ok(BRIDGE_METHODS.includes("coord.get"));
  assert.ok(BRIDGE_METHODS.includes("coord.act"));
});

test("release hands the PC to the next thread and tells the coordinator", () => {
  const before = mockCoordGet().coord;
  const res = before.resources[0]!;
  const holder = res.holders[0]!.threadId;
  const next = res.queue[0]!.threadId;
  const r = mockCoordAct("release", { resourceId: res.id, threadId: holder });
  assert.equal(r.ok, true);
  const after = mockCoordGet().coord;
  assert.equal(after.resources[0]!.holders[0]!.threadId, next);
  assert.ok(after.messages.some((m) => m.to === next && m.kind === "turn"));
  assert.ok(after.messages.some((m) => m.kind === "handoff"));
});

test("decision answers arrive as the person's words", () => {
  const d = mockCoordGet().coord.decisions.find((x) => x.status === "open")!;
  assert.equal(d.reversible, false);
  assert.equal(mockCoordAct("decisionAnswer", { id: d.id, chosen: d.recommended }).ok, true);
  const m = mockCoordGet().coord.messages.find((x) => x.kind === "decision")!;
  assert.equal(m.trust, "person");
  assert.equal(m.to, d.threadId);
});

test("directive reaches every open thread", () => {
  const pj = mockCoordGet().coord.roles[0]!.projectId;
  const r = mockCoordAct("directivePost", { projectId: pj, text: "Desktop checks first.", saveAsRule: true });
  assert.equal(r.ok, true);
  const v = mockCoordGet().coord;
  const open = v.roles.filter((x) => x.status !== "done").length;
  assert.equal(v.messages.filter((m) => m.kind === "directive").length, open);
  assert.ok(v.rules.some((x) => x.text === "Desktop checks first."));
});
