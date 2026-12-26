/**
 * File: claude-ui/tests/neuro.test.ts
 * Purpose: Unit tests for the Runtime → Speed (Neuro-Synaptic) tab (NNS-13): gate parsing, `neuroSet` body building
 *          with the runtime's ranges, endpoint allow-lists, the sensitive-action list and the honest preview.
 * Security: checks that unknown keys are dropped (CWE-915), path-like model names are refused (CWE-22), the internal
 *           `calibrate` mode cannot be chosen (CWE-20) and changing settings needs native confirmation (NIST AC-3).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { GATE_KINDS, neuroBody, parseGate } from "../src/lib/neuro";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";

test("runtime gate settings parse into the form, internal ones are read only", () => {
  assert.deepEqual(parseGate("off"), { kind: "off", value: "" });
  assert.deepEqual(parseGate("sffn=0.5"), { kind: "sffn", value: "0.5" });
  assert.deepEqual(parseGate("profile"), { kind: "profile", value: "" });
  assert.deepEqual(parseGate("calibrate=0.05"), { readOnly: "calibrate=0.05" });
  assert.ok("readOnly" in parseGate("off=1"));
});

test("the sffn hint gives the measured loss, also for the MoE models", () => {
  const hint = GATE_KINDS.find((g) => g.value === "sffn")?.hint ?? "";
  assert.match(hint, /12\.40 to 14\.27/, "perplexity rose by 15 % on one MoE model");
  assert.doesNotMatch(hint, /close/i);
});

test("neuroSet bodies use the runtime's ranges", () => {
  assert.deepEqual(neuroBody("qwen3-30b", "sffn", "0.5", "0.8"), { body: { model: "qwen3-30b", gate: "sffn=0.5", expert_mass: 0.8 } });
  assert.deepEqual(neuroBody("m", "off", "", ""), { body: { model: "m", gate: "off", expert_mass: null } });
  assert.deepEqual(neuroBody("m", "profile", "ignored", undefined), { body: { model: "m", gate: "profile" } });
  // PRC-27 (PC 2026-12-22): `profile` is refused when the model has no signed profile installed.
  assert.ok("error" in neuroBody("m", "profile", "", undefined, false));
  assert.deepEqual(neuroBody("m", "sffn", "0.5", undefined, false), { body: { model: "m", gate: "sffn=0.5" } });
  assert.deepEqual(neuroBody("m", "tau", "2", undefined), { body: { model: "m", gate: "tau=2" } });
  assert.deepEqual(neuroBody("m", "pred", "0.75", undefined), { body: { model: "m", gate: "pred=0.75" } });
  assert.deepEqual(parseGate("pred=0.75"), { kind: "pred", value: "0.75" });
  assert.ok("readOnly" in parseGate("lpred=0.5"));
  for (const [kind, value, mass] of [
    ["sffn", "0.01", undefined],
    ["sffn", "1.5", undefined],
    ["sffn", "", undefined],
    ["tau", "5", undefined],
    ["calibrate", "0.1", undefined],
    ["everything", "1", undefined],
    ["off", "", "0.2"],
    ["off", "", "1.1"],
    ["off", "", "abc"],
  ] as const) {
    assert.ok("error" in neuroBody("m", kind, value, mass), `${kind}=${value} mass ${mass}`);
  }
  for (const name of ["../m", "a/b", "c:\\x", ".hidden", "", "x".repeat(129), "a..b"]) {
    assert.ok("error" in neuroBody(name, "off", "", undefined), name);
  }
});

test("endpoints forward only documented keys; changing settings is sensitive", () => {
  assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("neuroGet"));
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "neuroGet", { evil: 1 }), { method: "GET", path: "/v1/nexus/neuro" });
  const set = resolveEndpoint(RUNTIME_ENDPOINTS, "neuroSet", { model: "m", gate: "off", expert_mass: null, path: "/etc/x" });
  assert.equal(set.path, "/v1/nexus/neuro/set");
  assert.deepEqual(set.body, { model: "m", gate: "off", expert_mass: null });
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("neuroSet"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("neuroGet"));
});

test("preview is honest: no loaded models, changes need the runtime", async () => {
  const b = createMockBridge();
  await b.services.start("runtime");
  const got = await b.runtime.call<{ models: unknown[] }>("neuroGet");
  assert.ok(got.ok);
  assert.deepEqual(got.ok && got.data, { models: [] });
  const set = await b.runtime.call("neuroSet", { model: "m", gate: "off" });
  assert.equal(set.ok, false);
});
