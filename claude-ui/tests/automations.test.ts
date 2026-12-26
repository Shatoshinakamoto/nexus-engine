/**
 * File: claude-ui/tests/automations.test.ts
 * Purpose: SHP-20 in the desktop: the Automations card (AutomationsCard.tsx) and the preview's answers.
 * Security: approval is for the hash that is shown (CWE-367); a model decides nothing (NIST AC-6); hostile names, prompts
 *           and logs render as text (CWE-79).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { Automation, DevelopAction } from "../src/bridge/develop-types";
import { mockDevelopAct } from "../src/bridge/mockDevelop";
import { AutomationRow, questionText, template } from "../src/components/develop/AutomationsCard";

const act = (a: DevelopAction, p = {}, as: "person" | "model" = "person") => mockDevelopAct(a, p, as) as { ok: boolean; error?: string; value?: { automations: Automation[] } };
const list = () => act("automationList", { projectId: "pj_0000000000000001" }).value!.automations;
const html = (a: Automation) => renderToStaticMarkup(createElement(AutomationRow, { a, busy: false, act: () => {} }));

test("the row says what it does, its hash and what it asks", () => {
  const [ready, fresh] = list();
  const h = html(ready!);
  assert.match(h, /2\. Run the check/);
  assert.match(h, new RegExp(ready!.sha256));
  assert.match(h, /A planned run was missed/);
  assert.match(h, /Run now/);
  assert.doesNotMatch(h, />Approve</);
  const n = html(fresh!);
  assert.match(n, /Not approved/);
  assert.match(n, />Approve</);
  assert.doesNotMatch(n, /Run now/);
  assert.equal(questionText({ ...fresh!, question: { kind: "nudge", key: 1, note: "tests are red" } }), "Somebody asks for a run. tests are red");
});

test("hostile text is text", () => {
  const evil = "<img src=x onerror=alert(1)>";
  const a = structuredClone(list()[0]!);
  a.definition.name = evil;
  a.words = [evil];
  a.question = { kind: "nudge", key: 1, note: evil };
  a.runs[0]!.log = evil;
  a.runs[0]!.steps = [{ kind: evil, ok: false, note: evil }];
  assert.doesNotMatch(html(a), /<img/);
});

test("the preview follows the shell's rules", () => {
  const [ready, fresh] = list();
  for (const a of ["automationList", "automationSave", "automationApprove", "automationRun", "automationPause", "automationRemove", "automationDismiss"] as const) assert.equal(act(a, { id: ready!.id }, "model").ok, false, a);
  assert.equal(act("automationRun", { id: fresh!.id }).ok, false);
  assert.equal(act("automationApprove", { id: fresh!.id, sha256: "0" }).ok, false);
  assert.equal(act("automationApprove", { id: fresh!.id, sha256: fresh!.sha256 }).ok, true);
  assert.equal(act("automationRun", { id: fresh!.id }).ok, true);
  // A changed text needs a new approval.
  const text = JSON.stringify({ ...fresh!.definition, name: "Other" });
  assert.equal(act("automationSave", { id: fresh!.id, text }).value!.automations[0]!.isApproved, false);
  assert.equal(act("automationSave", { text: "{" }).ok, false);
  assert.equal(act("automationSave", { text: JSON.stringify({ name: "x", steps: [], caps: { tokens: 1 } }) }).ok, false);
});

test("the template is a definition with both limits", () => {
  const d = JSON.parse(template("pj_0000000000000001", "C:\\My \"folder\"")) as Automation["definition"];
  assert.equal(d.folder, "C:\\My \"folder\"");
  assert.ok(d.caps.tokens > 0 && d.caps.seconds > 0 && d.steps.length > 0);
});
