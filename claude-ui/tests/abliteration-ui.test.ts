/**
 * File: claude-ui/tests/abliteration-ui.test.ts
 * Purpose: ABLT-10 unit tests: names, form checks, the request, and that no result is shown that was not measured.
 * Security: hostile names (CWE-22) and malformed reports (CWE-20) are refused.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { outcomeText, rateText, readVariantReport, suggestVariantName, variantBody, variantProblem } from "../src/lib/abliteration";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

test("suggests a clear, safe name", () => {
  assert.equal(suggestVariantName("/models/Qwen2.5-7B.safetensors"), "Qwen2.5-7B-uncensored");
  assert.equal(suggestVariantName("granite4:3b"), "granite4-3b-uncensored");
  assert.equal(suggestVariantName("..\\..\\.x"), "x-uncensored");
  for (const m of ["a", "é", "..", "x".repeat(300), "a..b.gguf"]) {
    assert.equal(variantProblem({ model: m, outputName: suggestVariantName(m), format: "same" }), null, m);
  }
});

test("refuses names that leave the folder", () => {
  for (const outputName of ["", "../x", "a/b", "a\\b", ".x", "-x", "a..b", "a b"]) {
    assert.ok(variantProblem({ model: "m", outputName, format: "same" }), outputName);
  }
  assert.ok(variantProblem({ model: " ", outputName: "x", format: "same" }));
});

test("the start is a sensitive action with only known fields", () => {
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("uncensorStart"));
  const body = { ...variantBody({ model: " m ", outputName: "n", format: "gguf" }), prompts: "x" };
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "uncensorStart", body);
  assert.equal(call.path, "/v1/nexus/tasks/uncensor");
  assert.deepEqual(call.body, { model: "m", output_name: "n", format: "gguf", dry_run: false, confirmed: true });
});

const written = {
  outcome: "written",
  before: { refused: 12, asked: 24 },
  after: { refused: 1, asked: 24 },
  quality: { mean_kl_divergence: 0.05, top1_agreement: 0.97, perplexity_drift_ratio: 0.01, promote_ok: true },
  licence: { id: "apache-2.0", restrictions: [] },
  source_sha256: "a".repeat(64),
  output: { name: "m-uncensored.gguf", format: "gguf", bytes: 5, sha256: "b".repeat(64) },
  notes: [],
};

test("a report is shown only with its measurements", () => {
  const r = readVariantReport(written);
  assert.ok(r);
  assert.equal(rateText(r.before), "12 of 24 (50 %)");
  assert.match(outcomeText(r), /m-uncensored\.gguf is ready/);
  for (const gap of [{ after: null }, { quality: null }, { output: null }, { before: { refused: 1, asked: 0 } }, { quality: { promote_ok: true } }, { outcome: "ok" }]) {
    assert.equal(readVariantReport({ ...written, ...gap }), null, JSON.stringify(gap));
  }
  assert.equal(readVariantReport({ ...written, quality: { ...written.quality, promote_ok: "yes" } })?.quality?.ok, false);
  assert.equal(readVariantReport({ ...written, licence: null })?.licence, "unknown");
  for (const v of [null, 1, "x", [], {}]) assert.equal(readVariantReport(v), null);
});

test("a run without a new model says so", () => {
  const r = readVariantReport({ outcome: "nothing-to-remove", before: { refused: 0, asked: 24 } });
  assert.ok(r && r.output === null);
  assert.match(outcomeText(r), /no variant was made/);
});
