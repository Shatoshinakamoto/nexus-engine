/**
 * File: claude-ui/tests/direct-load.test.ts
 * Purpose: Unit tests for the direct model loading controls (NFL-1, owner 2026-11-30): the settings body builder,
 *          the endpoint allow-list, the sensitive-action list and the "direct" format check used by the model picker.
 * Security: checks that unknown keys are dropped (CWE-915), out-of-range values are refused before sending (CWE-20),
 *           that a folder on another computer is refused (CWE-918), and that saving the setting needs native
 *           confirmation (NIST AC-3).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { DIRECT_DEFAULTS, MAX_CAP_MB, directLoadBody, isDirectFormat } from "../src/components/DirectLoad";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

test("settings body keeps the documented keys and parses the cap", () => {
  const r = directLoadBody({ ...DIRECT_DEFAULTS, transcode: "q4_0" }, " 2048 ");
  assert.deepEqual(r, { body: { ...DIRECT_DEFAULTS, transcode: "q4_0", max_transcoded_mb: 2048 } });
  const none = directLoadBody(DIRECT_DEFAULTS, "");
  assert.ok("body" in none && none.body.max_transcoded_mb === null);
});

test("settings body refuses bad values", () => {
  for (const cap of ["0", "-1", "1.5", "abc", String(MAX_CAP_MB + 1), "1e9"]) {
    assert.ok("error" in directLoadBody(DIRECT_DEFAULTS, cap), cap);
  }
  assert.ok("error" in directLoadBody({ ...DIRECT_DEFAULTS, transcode: "ternary-all" as never }, ""));
  // NFL-6: identity comes from the fixed list only.
  assert.ok("error" in directLoadBody({ ...DIRECT_DEFAULTS, identity: "sometimes" as never }, ""));
  const v = directLoadBody({ ...DIRECT_DEFAULTS, identity: "verify" }, "");
  assert.ok("body" in v && v.body.identity === "verify");
  assert.ok("error" in directLoadBody({ ...DIRECT_DEFAULTS, extra_dirs: ["relative/dir"] }, ""));
  assert.ok("error" in directLoadBody({ ...DIRECT_DEFAULTS, extra_dirs: ["C:\\models\\..\\escape"] }, ""));
});

test("a network folder is refused as a model folder, a local one is kept", () => {
  for (const dir of ["\\\\host\\share", "//host/share", " \\/host/share", "\\\\?\\UNC\\host\\share"]) {
    const r = directLoadBody({ ...DIRECT_DEFAULTS, extra_dirs: ["/data/models", dir] }, "");
    assert.ok("error" in r && r.error.includes("network folder"), dir);
  }
  const ok = directLoadBody({ ...DIRECT_DEFAULTS, extra_dirs: ["/data/models", "D:\\Models", "E:/more"] }, "");
  assert.ok("body" in ok);
  assert.deepEqual(ok.body.extra_dirs, ["/data/models", "D:\\Models", "E:/more"]);
});

test("endpoints forward only documented keys; saving is sensitive", () => {
  const set = resolveEndpoint(RUNTIME_ENDPOINTS, "directLoadSet", { ...DIRECT_DEFAULTS, path: "/etc", __proto__: { x: 1 } });
  assert.deepEqual(set, { method: "POST", path: "/v1/nexus/direct-load", body: { ...DIRECT_DEFAULTS } });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "directLoadGet", null), { method: "GET", path: "/v1/nexus/direct-load" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "directLoadModels", null), { method: "GET", path: "/v1/nexus/direct-load/models" });
  for (const a of ["directLoadGet", "directLoadSet", "directLoadModels"]) assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("directLoadSet"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("directLoadModels"));
});

test("direct formats are recognised from the tags listing", () => {
  assert.ok(isDirectFormat("ollama-direct"));
  assert.ok(isDirectFormat("gguf-direct"));
  assert.ok(!isDirectFormat("nexus-v1"));
  assert.ok(!isDirectFormat(undefined));
  assert.ok(!isDirectFormat({ toString: () => "x-direct" }));
});
