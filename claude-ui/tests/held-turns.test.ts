/**
 * File: claude-ui/tests/held-turns.test.ts
 * Purpose: SHP-11 in the desktop: the "Held for review" card (HeldTurns.tsx) and the preview's answers (mockDevelop.ts).
 * Security: hostile titles and commands render as text (CWE-79); a model sees and decides nothing (NIST AC-6); a turn is
 *           decided once (CWE-694).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { HeldTurn } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { HeldTurnsCard, isThreadTurn } from "../src/components/develop/HeldTurns";

const turn = (over: Partial<HeldTurn> = {}): HeldTurn => ({
  id: "tn_00000000000000a1", session: "0123456789abcdef", uncertain: true, origin: "person", kind: "command", what: "the command [\"make\"]",
  title: "Release", files: [], changed: 0, ...over,
});
const html = (held: HeldTurn[]) => renderToStaticMarkup(createElement(HeldTurnsCard, { held, busy: false, decide: () => {} }));

test("with nothing held there is no card", () => {
  assert.equal(html([]), "");
});

test("an uncertain turn warns before it offers to send again", () => {
  const h = html([turn({ files: ["a.md", "b.md"] })]);
  assert.match(h, /May have been sent/);
  assert.match(h, /could do it twice/);
  assert.match(h, /Attached: a\.md, b\.md/);
  assert.match(h, /Send again/);
  assert.match(h, /Drop/);
  const safe = html([turn({ uncertain: false, session: "th_0000000000000001", origin: "message" })]);
  assert.match(safe, /Not sent/);
  assert.match(safe, /Goes back to the thread/);
  assert.doesNotMatch(safe, /twice/);
  assert.ok(isThreadTurn(turn({ session: "th_0000000000000001" })));
});

test("hostile text is text", () => {
  const evil = "<img src=x onerror=alert(1)>";
  assert.doesNotMatch(html([turn({ title: evil, what: evil, files: [evil] })]), /<img/);
});

test("the preview decides each turn once and refuses a model", () => {
  const act = (a: "turnsHeld" | "turnsDrop" | "turnsResend" | "turnsSwitch", p = {}, as: "person" | "model" = "person") => mockDevelopAct(a, p, as) as { ok: boolean; value?: { held: HeldTurn[] } };
  assert.equal(act("turnsHeld", {}, "model").ok, false);
  const held = act("turnsHeld").value!.held;
  assert.equal(held.length, 3);
  assert.equal(act("turnsResend", { id: held[0]!.id }).ok, true);
  assert.equal(act("turnsResend", { id: held[0]!.id }).ok, false);
  assert.equal(act("turnsDrop", { id: held[1]!.session }).ok, true);
  // SHP-15: only the run that waits for a usage limit can switch, and only to a named, allowed address.
  const limited = held[2]!;
  assert.ok(limited.limit);
  const to = { id: limited.id, endpoint: "https://two.example", model: "two" };
  assert.equal(act("turnsSwitch", to, "model").ok, false);
  assert.equal(act("turnsSwitch", { ...to, model: "" }).ok, false);
  assert.equal(act("turnsSwitch", { ...to, endpoint: "http://two.example" }).ok, false);
  assert.equal(act("turnsSwitch", to).ok, true);
  assert.equal(act("turnsHeld").value!.held.length, 0);
});
