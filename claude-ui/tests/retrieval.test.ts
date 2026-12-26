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

// ---- 2026-12-07: sweep extras, model defaults and "Answer from a document" (SWP-C6/C7/C8, R2/R4/R7/R8, 17/18) ----
import { emptyExtras, extrasFromForm, modelDefaultsBody } from "../src/lib/retrieval";
import { documentAnswerText, documentSliceChars, documentSweepBody } from "../src/lib/documentAnswer";

test("extras form maps to the runtime's extras block and refuses bad ranges", () => {
  assert.deepEqual(extrasFromForm(emptyExtras()), { extras: {} });
  assert.deepEqual(extrasFromForm({ ...emptyExtras(), router: "auto", ranking: "hyde", votes: "3", minConfidence: "0.6", shards: "2" }), {
    extras: { auto: true, expand: "hyde", votes: { k: 3, temperature: 0.7 }, min_confidence: 0.6, parallel: { shards: 2 } },
  });
  assert.deepEqual(extrasFromForm({ ...emptyExtras(), router: "random_paired_antithetic", ranking: "two_level", group: "4" }), {
    extras: { policy: "random_paired_antithetic", two_level: { group: 4 } },
  });
  for (const bad of [{ votes: "1" }, { votes: "8" }, { minConfidence: "1.5" }, { shards: "9" }, { ranking: "two_level", group: "1" }]) {
    assert.ok("error" in extrasFromForm({ ...emptyExtras(), ...bad } as ReturnType<typeof emptyExtras>), JSON.stringify(bad));
  }
  assert.ok("error" in extrasFromForm({ ...emptyExtras(), router: "warp" as never }));
});

test("sweep body carries extras and refuses a parallel resume", () => {
  const b = sweepBody("m", "q?", "text", 1500, {}, undefined, { auto: true });
  assert.deepEqual(b, { model: "m", question: "q?", text: "text", slice_chars: 1500, options: {}, extras: { auto: true } });
  assert.ok("error" in sweepBody("m", "q?", "text", 1500, {}, { version: 1 }, { parallel: { shards: 2 } }));
  // Empty extras are not sent.
  assert.ok(!("extras" in (sweepBody("m", "q?", "text", 1500, {}, undefined, {}) as Record<string, unknown>)));
});

test("model defaults body names a new .nexus file and refuses unsafe or same names", () => {
  assert.deepEqual(modelDefaultsBody("tiny.nexus", "tiny-sweep", { mode: "cycles", cycles: 2 }), {
    model: "tiny",
    out: "tiny-sweep",
    retrieval: { mode: "cycles", cycles: 2 },
  });
  assert.deepEqual(modelDefaultsBody("tiny", "copy.nexus", null), { model: "tiny", out: "copy", retrieval: null });
  assert.ok("error" in modelDefaultsBody("tiny", "tiny", null));
  assert.ok("error" in modelDefaultsBody("x.nxm", "y", null));
  assert.ok("error" in modelDefaultsBody("tiny", "../evil", null));
  assert.ok("error" in modelDefaultsBody("tiny", "y", { mode: "cycles" }));
});

test("new endpoint keys are allow-listed and writing defaults is sensitive", () => {
  const run = resolveEndpoint(RUNTIME_ENDPOINTS, "sweepRun", { model: "m", question: "q", source: { document: "doc:1" }, extras: { auto: true }, evil: 1 });
  assert.deepEqual(run, { method: "POST", path: "/v1/nexus/sweep/run", body: { model: "m", question: "q", source: { document: "doc:1" }, extras: { auto: true } } });
  const md = resolveEndpoint(RUNTIME_ENDPOINTS, "retrievalModelDefaultsSet", { model: "m", out: "n", retrieval: null, path: "/etc" });
  assert.deepEqual(md, { method: "POST", path: "/v1/nexus/retrieval/model-defaults", body: { model: "m", out: "n", retrieval: null } });
  assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("retrievalModelDefaultsSet"));
});

test("document answers are labelled grounded or not verified", () => {
  const base = { status: "answered", cycles: [], slices_total: 10, slices_visited: 3, coverage: 0.3, prompt_tokens_total: 1, generated_tokens_total: 1, total_ms: 1, state: null } as const;
  const grounded = documentAnswerText(
    { ...base, unverified_candidate: null, answer: { text: "Violet", evidence: "The door is painted violet.", slice_id: "notes.txt#2", cycle: 1, confirmed: true, votes: 1 } },
    "notes.txt",
  );
  assert.match(grounded, /^Violet/);
  assert.match(grounded, /Found word for word in notes\.txt#2 \(3 of 10 parts of notes\.txt read, confirmed\)/);
  const unverified = documentAnswerText({ ...base, status: "exhausted", answer: null, unverified_candidate: "green" }, "");
  assert.match(unverified, /^No grounded answer/);
  assert.match(unverified, /not verified/);
  assert.match(documentAnswerText({ ...base, status: "exhausted", answer: null, unverified_candidate: null }, "a.md"), /does not seem to answer/);
  assert.deepEqual(documentSweepBody("m", "q?", "doc"), { model: "m", question: "q?", text: "doc", slice_chars: 1500, options: {}, extras: { auto: true } });
  assert.ok("error" in documentSweepBody("m", "q?", "x".repeat(8 * 1024 * 1024 + 1)));
  // A sweep that ran out of cycles must not say that the document has no answer.
  const early = { ...base, status: "cycle_limit", answer: null, unverified_candidate: null, stopped_early: "The sweep stopped after its limit of 32 cycles." } as const;
  const text = documentAnswerText(early, "a.md");
  assert.match(text, /^No answer in the parts that were read \(3 of 10 parts of a\.md read\)/);
  assert.match(text, /may be in a part that was not read/);
  assert.doesNotMatch(text, /does not seem to answer/);
});

test("large documents get slices that fit one sweep, and the size is measured as it is sent", () => {
  const cap = 8 * 1024 * 1024;
  assert.equal(documentSliceChars("doc"), 1500);
  // The runtime cuts at two thirds of the size at the earliest and takes at most 4,096 slices.
  assert.ok(cap / Math.floor((documentSliceChars("x".repeat(cap)) * 2) / 3) <= 4096);
  // 5 MiB fit. 5 MiB of line breaks or of two-byte letters are more than 8 MiB in the request.
  assert.ok(!("error" in documentSweepBody("m", "q?", "x".repeat(5 * 1024 * 1024))));
  assert.ok("error" in documentSweepBody("m", "q?", "x" + "\n".repeat(5 * 1024 * 1024)));
  assert.ok("error" in documentSweepBody("m", "q?", "é".repeat(5 * 1024 * 1024)));
});
