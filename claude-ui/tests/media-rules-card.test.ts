/**
 * File: claude-ui/tests/media-rules-card.test.ts
 * Purpose: Unit tests for the "Media safety rules" card on Runtime › Safeguards (child-safety broad screen switch,
 *          owner request 2026-12-13): parsing of the runtime's answer, the lock rule, the hover-hint texts, the endpoint
 *          mapping and the browser preview's refusal of the locked core.
 * Security: malformed or hostile fields are dropped (CWE-20); a malformed lock flag can only hide a switch, never show
 *           one; the toggle is a sensitive action (approval prompt, activity log); the locked core is refused.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { BROAD_SCREEN_HINT, BROAD_SCREEN_ID, CHILD_CORE_ID, CORE_HINT, SWITCHABLE_HINT, mediaRuleHint, mediaRuleRows, mediaRuleTitle, parseMediaSafeguards } from "../src/lib/mediaRules";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";

const rule = (id: string, locked: boolean, warning = "") => ({ id, kind: "all", locked, default_enabled: true, summary: `${id} summary`, source: "test", switch_off_warning: warning });

test("a normal answer is parsed and joined in rule order", () => {
  const m = parseMediaSafeguards({
    rules: [rule(CHILD_CORE_ID, true), rule(BROAD_SCREEN_ID, false, "disclaimer"), rule("ms-voice-cloning-consent", false, "w")],
    states: [
      { id: BROAD_SCREEN_ID, locked: false, enabled: false },
      { id: CHILD_CORE_ID, locked: true, enabled: true },
    ],
    locked_core: { ids: [CHILD_CORE_ID], intact: true },
  });
  assert.ok(m);
  assert.equal(m.lockedCoreIntact, true);
  const rows = mediaRuleRows(m);
  assert.deepEqual(rows.map((r) => [r.rule.id, r.enabled, r.locked]), [
    [CHILD_CORE_ID, true, true],
    [BROAD_SCREEN_ID, false, false],
    ["ms-voice-cloning-consent", false, false], // no state = shown off, never guessed on
  ]);
});

test("malformed and hostile parts are dropped; a bad lock flag only locks", () => {
  assert.equal(parseMediaSafeguards(null), null);
  assert.equal(parseMediaSafeguards({ rules: "x", states: [] }), null);
  const m = parseMediaSafeguards({
    rules: [
      { ...rule("ms-ok", false), summary: "s".repeat(10_000) },
      rule("<script>", false),
      rule("MS-UPPER", false),
      { ...rule("ms-lock-missing", false), locked: undefined },
      { ...rule("ms-lock-string", false), locked: "false" },
      42,
    ],
    states: [{ id: "ms-ok", locked: "no", enabled: "yes" }],
    locked_core: "x",
  });
  assert.ok(m);
  assert.deepEqual(m.rules.map((r) => r.id), ["ms-ok", "ms-lock-missing", "ms-lock-string"]);
  assert.equal(m.rules[0].summary.length, 2000, "text is capped");
  assert.equal(m.rules[1].locked, true, "a missing lock flag counts as locked");
  assert.equal(m.rules[2].locked, true, "a non-boolean lock flag counts as locked");
  const rows = mediaRuleRows(m);
  assert.equal(rows[0].enabled, false, "a non-boolean enabled flag counts as off");
  assert.equal(rows[0].locked, true, "the state's malformed lock flag locks the row");
  assert.equal(m.lockedCoreIntact, false);
  const many = parseMediaSafeguards({ rules: Array.from({ length: 500 }, (_, i) => rule(`ms-r${i}`, false)), states: [] });
  assert.equal(many!.rules.length, 64, "rule count is capped");
});

test("hover hints say why the broad screen is switchable and the core is not", () => {
  const core = { rule: rule(CHILD_CORE_ID, true), enabled: true, locked: true };
  const broad = { rule: rule(BROAD_SCREEN_ID, false, "d"), enabled: true, locked: false };
  const other = { rule: rule("ms-voice-cloning-consent", false), enabled: true, locked: false };
  assert.equal(mediaRuleHint(core), CORE_HINT);
  assert.equal(mediaRuleHint(broad), BROAD_SCREEN_HINT);
  assert.equal(mediaRuleHint(other), SWITCHABLE_HINT);
  assert.match(BROAD_SCREEN_HINT, /not yet fully reliable/);
  assert.match(BROAD_SCREEN_HINT, /does not switch child-safety protection off/);
  assert.match(CORE_HINT, /cannot be switched off/);
  assert.equal(mediaRuleTitle(BROAD_SCREEN_ID), "Child safety: broad screen");
  assert.equal(mediaRuleTitle("ms-new-rule"), "new rule");
});

test("endpoints: a body-less read and a validated, sensitive toggle", () => {
  assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("mediaSafeguardsGet"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("mediaSafeguardsGet"));
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("mediaSafeguardsToggle"));
  const g = resolveEndpoint(RUNTIME_ENDPOINTS, "mediaSafeguardsGet", { x: 1 });
  assert.equal(g?.method, "GET");
  assert.equal(g?.path, "/v1/nexus/media/safeguards");
  assert.equal((g as { body?: unknown })?.body, undefined);
  const t = resolveEndpoint(RUNTIME_ENDPOINTS, "mediaSafeguardsToggle", { rule_id: BROAD_SCREEN_ID, enabled: false, extra: "dropped" });
  assert.equal(t?.method, "POST");
  assert.equal(t?.path, "/v1/nexus/media/safeguards/toggle");
  assert.deepEqual((t as { body?: unknown })?.body, { rule_id: BROAD_SCREEN_ID, enabled: false });
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "mediaSafeguardsToggle", { rule_id: "../x", enabled: false }), /Invalid rule_id/);
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "mediaSafeguardsToggle", { rule_id: BROAD_SCREEN_ID, enabled: "false" }), /Invalid enabled/);
});

test("browser preview: the broad screen switches with its disclaimer; the core is refused", async () => {
  const b = createMockBridge();
  await b.services.start("runtime");
  const got = await b.runtime.call<unknown>("mediaSafeguardsGet");
  assert.ok(got.ok);
  const m = parseMediaSafeguards(got.data)!;
  assert.equal(m.lockedCoreIntact, true);
  const rows = mediaRuleRows(m);
  assert.deepEqual(rows.filter((r) => r.locked).map((r) => r.rule.id), [CHILD_CORE_ID]);
  const broad = rows.find((r) => r.rule.id === BROAD_SCREEN_ID)!;
  assert.equal(broad.enabled, true, "the broad screen ships on");
  assert.match(broad.rule.switch_off_warning, /does not turn child-safety protection off/);

  const off = await b.runtime.call<{ ok: boolean; warning?: string }>("mediaSafeguardsToggle", { rule_id: BROAD_SCREEN_ID, enabled: false });
  assert.ok(off.ok);
  assert.equal(off.data.ok, true);
  assert.match(String(off.data.warning), /not yet fully reliable/);
  const after = mediaRuleRows(parseMediaSafeguards((await b.runtime.call<unknown>("mediaSafeguardsGet")).data)!);
  assert.equal(after.find((r) => r.rule.id === BROAD_SCREEN_ID)!.enabled, false);

  const core = await b.runtime.call<{ ok: boolean; refused?: string }>("mediaSafeguardsToggle", { rule_id: CHILD_CORE_ID, enabled: false });
  assert.ok(core.ok, "the call itself succeeds (the runtime answers 200)");
  assert.equal(core.data.ok, false, "but the locked core is refused");
  assert.match(String(core.data.refused), /^locked-core:/);
  const still = parseMediaSafeguards((await b.runtime.call<unknown>("mediaSafeguardsGet")).data)!;
  assert.equal(still.lockedCoreIntact, true);
  // A fresh bridge starts from the safe defaults again.
  const fresh = createMockBridge();
  await fresh.services.start("runtime");
  const again = mediaRuleRows(parseMediaSafeguards((await fresh.runtime.call<unknown>("mediaSafeguardsGet")).data)!);
  assert.equal(again.find((r) => r.rule.id === BROAD_SCREEN_ID)!.enabled, true);
});

test("the preview's rule texts are the runtime's own, and none of them shows a plan number", async () => {
  const b = createMockBridge();
  await b.services.start("runtime");
  const answer = (await b.runtime.call<{ rules: { id: string; summary: string; source: string; switch_off_warning: string }[] }>("mediaSafeguardsGet")).data!;
  const rust = readFileSync(new URL("../../crates/nexus-runtime/src/media_safeguards.rs", import.meta.url), "utf8");
  for (const r of answer.rules) {
    for (const text of [r.summary, r.source, r.switch_off_warning]) {
      assert.ok(rust.includes(JSON.stringify(text)), `${r.id}: the runtime does not have "${text}"`);
      assert.doesNotMatch(text, /\b(?:UNX|RRB|NTI)-|page-0/, r.id);
    }
  }
});
