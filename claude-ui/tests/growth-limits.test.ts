/**
 * File: claude-ui/tests/growth-limits.test.ts
 * Purpose: Tests for the Model Workshop growth limits settings (owner request 2026-11-30): the form converts billions
 *          and GiB to the runtime's exact body, the endpoint forwards only the policy keys, and saving is a sensitive
 *          (confirmed + audited) action.
 * Security: malicious inputs (exponents, hex, negatives, NaN, extra keys) must be refused or dropped (CWE-20).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { describe, fromForm, toForm } from "../src/lib/growthLimits";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

const GIB = 2 ** 30;

test("fromForm builds the exact runtime body; blank and 0 clear a cap", () => {
  assert.deepEqual(fromForm({ paramsB: "600", storageGiB: "400", freeGiB: "10" }), {
    ok: true,
    body: { max_parameters: 600e9, max_storage_bytes: 400 * GIB, min_free_disk_bytes: 10 * GIB },
  });
  assert.deepEqual(fromForm({ paramsB: "", storageGiB: "0", freeGiB: "0" }), {
    ok: true,
    body: { max_parameters: null, max_storage_bytes: null, min_free_disk_bytes: 0 },
  });
  assert.equal((fromForm({ paramsB: "1.5", storageGiB: "", freeGiB: "" }) as { body: { max_parameters: number } }).body.max_parameters, 1.5e9);
});

test("fromForm refuses anything that is not a plain decimal", () => {
  for (const bad of ["1e400", "0x10", "-5", "NaN", "Infinity", "1,000", " 1 2", "1.2.3", "１２"]) {
    assert.equal(fromForm({ paramsB: bad, storageGiB: "", freeGiB: "10" }).ok, false, bad);
    assert.equal(fromForm({ paramsB: "", storageGiB: bad, freeGiB: "10" }).ok, false, bad);
    assert.equal(fromForm({ paramsB: "", storageGiB: "", freeGiB: bad }).ok, false, bad);
  }
});

test("fromForm uses the runtime's parameter ceiling (1e15, which is 1000000 billions)", () => {
  assert.equal(fromForm({ paramsB: "1000000", storageGiB: "", freeGiB: "10" }).ok, true);
  assert.equal(fromForm({ paramsB: "1000001", storageGiB: "", freeGiB: "10" }).ok, false);
});

test("toForm and describe round-trip a policy", () => {
  const l = { max_parameters: 671e9, max_storage_bytes: 1200 * GIB, min_free_disk_bytes: 20 * GIB };
  assert.deepEqual(toForm(l), { paramsB: "671", storageGiB: "1200", freeGiB: "20" });
  assert.deepEqual(fromForm(toForm(l)), { ok: true, body: l });
  assert.equal(describe(l), "Up to 671B parameters, 1200 GiB on disk, keep 20 GiB free");
  assert.equal(describe({ max_parameters: null, max_storage_bytes: null, min_free_disk_bytes: 0 }), "No parameter cap, no disk cap, no free-space floor");
});

test("growthLimitsSet forwards only the policy keys and is a sensitive action", () => {
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "growthLimitsSet", {
    max_parameters: 1,
    max_storage_bytes: null,
    min_free_disk_bytes: 0,
    reset: false,
    path: "/etc/passwd",
    __proto__x: 1,
  });
  assert.equal(call.method, "POST");
  assert.equal(call.path, "/v1/nexus/growth/limits");
  assert.deepEqual(call.body, { max_parameters: 1, max_storage_bytes: null, min_free_disk_bytes: 0, reset: false });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "growthLimitsGet", null), { method: "GET", path: "/v1/nexus/growth/limits" });
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("growthLimitsSet"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("growthLimitsGet"));
});
