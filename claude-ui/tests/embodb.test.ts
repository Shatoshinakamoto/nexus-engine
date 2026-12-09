/**
 * File: claude-ui/tests/embodb.test.ts
 * Purpose: Checks the Embodied memory helpers (src/lib/embodb.ts) and the bridge rules for the three embodb actions:
 *          exact switch bodies (two booleans, writes imply on), refusal of non-boolean switches, extra keys dropped,
 *          the switch is sensitive, status summaries tolerate hostile or missing fields.
 * Inputs: fixed values. Outputs: node:test results.
 * Security: CWE-20 / CWE-915 input checks, NIST AC-3 deny by default, OWASP LLM06 (the window never runs a tool).
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { adviceLabel, competenceRows, configBody, summary } from "../src/lib/embodb";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

test("switch bodies: two booleans, writes imply on", () => {
  assert.deepEqual(configBody(true, true), { enabled: true, allow_write: true });
  assert.deepEqual(configBody(false, true), { enabled: false, allow_write: false });
  assert.deepEqual(configBody(true, false), { enabled: true, allow_write: false });
});

test("bridge: exact body, missing switch is false, non-boolean refused, sensitive", () => {
  const r = (b: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS as never, "embodbConfigSet", b);
  const c = r({ enabled: true, allow_write: true, path: "../x", files: { atlas: "/etc/passwd" } });
  assert.equal(c.method, "POST");
  assert.equal(c.path, "/v1/nexus/embodb/config");
  assert.deepEqual(c.body, { enabled: true, allow_write: true });
  assert.deepEqual(r({}).body, { enabled: false, allow_write: false });
  assert.deepEqual(r(null).body, { enabled: false, allow_write: false });
  assert.throws(() => r({ enabled: "yes" }));
  assert.throws(() => r({ enabled: true, allow_write: 1 }));
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("embodbConfigSet" as never));
  assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes("embodbStatus" as never));
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS as never, "embodbStatus", { path: "/x" }).path, "/v1/nexus/embodb/status");
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS as never, "embodbTools", {}).path, "/v1/nexus/embodb/tools");
  // The window has no action that runs a tool.
  assert.ok(!(RUNTIME_ACTIONS as readonly string[]).some((a) => /^embodbTool$|embodbCall/.test(a)));
});

test("status summary and competence rows tolerate hostile shapes", () => {
  const s = {
    enabled: true,
    allow_write: false,
    files: {},
    detail: {
      atlas: { apps: 2, states: 12, edges: 30, labelled: 1 },
      tasks: { checklist: "✓ a\n○ b", progress: { done: 4, pending: 5 } },
      skills: 1,
      competence: { domains: [{ domain: "notepad.save", successes: 9, total: 10, rate: 0.9, lower: 0.6, advice: "act_with_checks" }, { domain: 5 }, null] },
    },
  };
  assert.equal(summary(s as never), "12 screens in 2 apps, 1 skill, 4 of 9 tasks done");
  assert.equal(summary({ enabled: true, allow_write: false, files: {}, detail: { atlas: { states: -3 as never, apps: NaN } } }), "0 screens in 0 apps, 0 skills, 0 of 0 tasks done");
  assert.equal(competenceRows(s as never).length, 1);
  assert.deepEqual(competenceRows({ enabled: true, allow_write: false, files: {}, detail: { competence: { domains: "x" as never } } }), []);
  assert.equal(adviceLabel("act").tone, "ok");
  assert.equal(adviceLabel("<img onerror=1>").label, "Unknown");
});
