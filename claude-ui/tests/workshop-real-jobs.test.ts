/**
 * File: claude-ui/tests/workshop-real-jobs.test.ts
 * Purpose: Tests for the real Workshop job requests (mock audit 2026-11-29, MA-05..MA-08): the fuse and convert
 *          bodies match what nexus-runtime accepts, and the job-polling endpoints refuse ids that are not the
 *          runtime's own shape.
 * Security: malicious inputs (path-like job ids, bad output names, unknown policies) must be refused (CWE-20, CWE-22).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { CONVERT_POLICIES, convertRequest, fuseRequest, jobIsTerminal } from "../src/lib/unxModels";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

test("convertRequest sends a policy and format the runtime accepts", () => {
  const b = convertRequest("/m/smol.gguf", "smol-q8", "q8_0");
  assert.deepEqual(b, { source: "/m/smol.gguf", output_name: "smol-q8.nxm", policy: "q8_0", format: "nxm-v2", verify_digest: true });
  assert.equal(convertRequest("x", "a.nxm", "f16").output_name, "a.nxm");
  // The old invalid values are gone for good.
  assert.ok(!(CONVERT_POLICIES as readonly string[]).includes("nxm-v2"));
  assert.throws(() => convertRequest("x", "../evil", "q8_0"));
  assert.throws(() => convertRequest("x", "ok", "nxm-v2" as never));
});

test("fuseRequest builds the real /v1/nexus/jobs/fuse body", () => {
  const b = fuseRequest("linear", [{ model: "/m/a.gguf", weight: 0.3 }, { model: "/m/b.gguf", weight: 0.7 }], "ab", ["Apache-2.0", ""]);
  assert.equal(b.method, "linear");
  assert.deepEqual(b.models, ["/m/a.gguf", "/m/b.gguf"]);
  assert.ok(Math.abs((b.weights as number[]).reduce((x, y) => x + y, 0) - 1) < 1e-9);
  assert.deepEqual(b.parent_licenses, ["Apache-2.0", "NOASSERTION"]);
  assert.equal("base" in b, false);
  const t = fuseRequest("ties", [{ model: "a", weight: 0.5 }, { model: "b", weight: 0.5 }], "t", ["MIT", "MIT", "MIT"], "base");
  assert.equal(t.base, "base");
  assert.equal((t.parent_licenses as string[]).length, 3);
  assert.throws(() => fuseRequest("ties", [{ model: "a", weight: 0.5 }, { model: "b", weight: 0.5 }], "t", []), /base/);
  assert.throws(() => fuseRequest("linear", [{ model: "a", weight: 1 }], "t", []));
  assert.throws(() => fuseRequest("linear", [{ model: "a", weight: 0.5 }, { model: "b", weight: 0.5 }], "a/b", []));
  // A licence string with odd characters is not passed on; it becomes NOASSERTION.
  assert.deepEqual(fuseRequest("linear", [{ model: "a", weight: 0.5 }, { model: "b", weight: 0.5 }], "o", ["<script>", "MIT"]).parent_licenses, ["NOASSERTION", "MIT"]);
});

test("job endpoints: fuse is confirmed, job ids are strict", () => {
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("modelsFuse"));
  assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes("jobGet"));
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "modelsFuse", { method: "linear" }), { method: "POST", path: "/v1/nexus/jobs/fuse", body: { method: "linear" } });
  const id = "job_0123456789abcdef01234567";
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "jobGet", { job_id: id }).path, `/v1/nexus/jobs/${id}`);
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "jobResult", { job_id: id }).path, `/v1/nexus/jobs/${id}/result`);
  // Real ids are longer than 24 digits (seen in the real run: job_18ec6c81dcd68fba000000000001).
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "jobGet", { job_id: "job_18ec6c81dcd68fba000000000001" }).path, "/v1/nexus/jobs/job_18ec6c81dcd68fba000000000001");
  for (const bad of ["", "../x", "job_123", "job_" + "a".repeat(49), `${id}/cancel`, "job_0123456789ABCDEF01234567", 7])
    assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "jobGet", { job_id: bad }), String(bad));
  assert.equal(jobIsTerminal("completed"), true);
  assert.equal(jobIsTerminal("running"), false);
});
