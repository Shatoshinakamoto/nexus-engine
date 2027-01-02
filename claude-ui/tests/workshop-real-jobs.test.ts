/**
 * File: claude-ui/tests/workshop-real-jobs.test.ts
 * Purpose: Tests for the real Workshop job requests (mock audit 2026-11-29, MA-05..MA-08): the fuse and convert
 *          bodies match what nexus-runtime accepts, and the job-polling endpoints refuse ids that are not the
 *          runtime's own shape.
 * Security: malicious inputs (path-like job ids, bad output names, unknown policies) must be refused (CWE-20, CWE-22).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { CONVERT_POLICIES, QUALITY_LIMITS, convertRequest, heldConversion, fuseRequest, isNexusContainerFormat, jobIsTerminal } from "../src/lib/unxModels";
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

test("convertRequest builds an NXDB model folder body (NXDB-51)", () => {
  const b = convertRequest("/m/smol.gguf", "smol", "q8_0", "nxdb");
  assert.deepEqual(b, { source: "/m/smol.gguf", output_name: "smol.nxdbm", policy: "q8_0", format: "nxdb", verify_digest: true });
  // A name that already carries the folder suffix is not doubled; traversal is still refused.
  assert.equal(convertRequest("x", "a.nxdbm", "f16", "nxdb").output_name, "a.nxdbm");
  assert.throws(() => convertRequest("x", "../a.nxdbm", "q8_0", "nxdb"));
  // An NXDB folder source is repacked (no policy suffix on its output name) into the chosen container.
  assert.equal(convertRequest("/m/smol.nxdbm", "smol", "q8_0", "nexus-v1").output_name, "smol.nexus");
  assert.ok(isNexusContainerFormat("nxdb"));
  assert.ok(!isNexusContainerFormat("gguf"));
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

test("UIX-20: the shown quality limits are the runtime's, and a held conversion is read from its own sentence", () => {
  const root = new URL("../../", import.meta.url);
  const rows = JSON.parse(readFileSync(new URL("registry/unx-fidelity-thresholds.json", root), "utf8")).thresholds as { policy: string; min_mean_cosine_similarity: number | null }[];
  for (const p of CONVERT_POLICIES) assert.equal(QUALITY_LIMITS[p], rows.find((r) => r.policy === p)?.min_mean_cosine_similarity, p);
  const rust = readFileSync(new URL("crates/nexus-runtime/src/fidelity_gate.rs", root), "utf8").replace(/\\\n\s*/g, "");
  assert.match(rust, /measured a mean cosine similarity of \{m:\.4\}, below the \{t:\.4\} threshold/);
  assert.match(rust, /against the \{t:\.4\} threshold/);
  const tail = " threshold for policy 'q4_0'; the output was not committed. Re-run with accept_low_fidelity=true to accept it";
  assert.deepEqual(heldConversion(`the conversion measured a mean cosine similarity of 0.9120, below the 0.9800${tail}`), { measured: 0.912, limit: 0.98 });
  assert.deepEqual(heldConversion(`the conversion produced no fidelity metrics, so it cannot be checked against the 0.9800${tail}`), { measured: null, limit: 0.98 });
  for (const other of [undefined, "", "the conversion failed (bad header)", 3]) assert.equal(heldConversion(other), null);
});

test("UIX-20: a stricter limit and 'keep it anyway' are sent only when chosen", () => {
  const plain = convertRequest("/m/a.gguf", "a", "q4_0", "nexus-v1");
  assert.equal("accept_low_fidelity" in plain || "min_mean_cosine_similarity" in plain, false);
  const kept = convertRequest("/m/a.gguf", "a", "q4_0", "nxm-v2", { min: 0.99, keepAnyway: true });
  assert.equal(kept.accept_low_fidelity, true);
  assert.equal(kept.min_mean_cosine_similarity, 0.99);
  for (const bad of [-1, 2, Number.NaN]) assert.throws(() => convertRequest("/m/a.gguf", "a", "q4_0", "nexus-v1", { min: bad }));
});
