/**
 * File: claude-ui/tests/retrieval.test.ts
 * Purpose: Unit tests for sweep modes and retrieval settings in the desktop (owner 2026-11-30): form <-> profile
 *          mapping with the runtime's ranges, sweepRun bodies, endpoint allow-lists, and the sensitive-action list.
 * Security: checks that unknown keys are dropped (CWE-915), unsafe model names are refused (CWE-22) and saving
 *           settings needs native confirmation (NIST AC-3).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { emptyForm, fromForm, sweepBody, toForm } from "../src/lib/retrieval";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

test("form round trip keeps only set fields", () => {
  const f = { ...emptyForm(), mode: "until_answered", slices_per_cycle: "3", confirm: "true" };
  const r = fromForm(f);
  assert.ok("profile" in r);
  assert.deepEqual(r.profile, { mode: "until_answered", slices_per_cycle: 3, confirm: true });
  assert.deepEqual(toForm(r.profile), f);
});

test("form refuses out-of-range and unknown values", () => {
  assert.ok("error" in fromForm({ ...emptyForm(), slices_per_cycle: "0" }));
  assert.ok("error" in fromForm({ ...emptyForm(), max_new_tokens: "2000" }));
  assert.ok("error" in fromForm({ ...emptyForm(), mode: "everything" }));
  assert.ok("error" in fromForm({ ...emptyForm(), cycles: "1.5" }));
});

test("sweep body checks model, question, text and cycles", () => {
  assert.ok("error" in sweepBody("../x", "q?", "t", 1500, {}));
  assert.ok("error" in sweepBody("a:b", "q?", "t", 1500, {}));
  assert.ok("error" in sweepBody("m", "", "t", 1500, {}));
  assert.ok("error" in sweepBody("m", "q?", "t", 100, {}));
  assert.ok("error" in sweepBody("m", "q?", "t", 1500, { mode: "cycles" }));
  const ok = sweepBody("qwen05", "q?", "some text", 1500, { mode: "cycles", cycles: 2 });
  assert.deepEqual(ok, { model: "qwen05", question: "q?", text: "some text", slice_chars: 1500, options: { mode: "cycles", cycles: 2 } });
});

test("endpoints forward only documented keys", () => {
  const run = resolveEndpoint(RUNTIME_ENDPOINTS, "sweepRun", { model: "m", question: "q", text: "t", options: {}, evil: 1 });
  assert.deepEqual(run, { method: "POST", path: "/v1/nexus/sweep/run", body: { model: "m", question: "q", text: "t", options: {} } });
  const set = resolveEndpoint(RUNTIME_ENDPOINTS, "retrievalSettingsSet", { profile: {}, allow_model_defaults: false, x: 2 });
  assert.deepEqual(set, { method: "POST", path: "/v1/nexus/retrieval/settings", body: { profile: {}, allow_model_defaults: false } });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "retrievalSettingsGet", null), { method: "GET", path: "/v1/nexus/retrieval/settings" });
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("retrievalSettingsSet"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("sweepRun"));
});
