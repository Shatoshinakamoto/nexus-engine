/**
 * File: claude-ui/tests/model-card-adapter.test.ts
 * Purpose: the Model Card adapter maps a REAL `GET /nexus/models/explain` answer (captured 2026-11-29 from the release
 *          nexus-runtime for SmolLM2-135M-Instruct Q8_0, tests/fixtures/explain-smollm2-q8.json) to the card's fields
 *          (mock audit MA-17), and passes the demo bridge's shape through.
 * Security: hostile / malformed payloads must not throw or produce non-string display values (CWE-20).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { adaptEvidence, adaptExplained, adaptFit, fitBadgeTone } from "../src/lib/unxModels";

const real = JSON.parse(readFileSync(new URL("./fixtures/explain-smollm2-q8.json", import.meta.url), "utf8"));

test("real explain answer fills the card", () => {
  const c = adaptExplained(real)!;
  assert.equal(c.record?.primary_kind, "llm");
  assert.equal(c.record?.format?.primary, "gguf");
  assert.equal(c.record?.format?.trust, "derived");
  assert.equal(c.record?.format?.safety_class, "S0");
  assert.equal(c.record?.license, "apache-2.0");
  assert.deepEqual(c.record?.capabilities?.map((x) => [x.id, x.status]), [["text-generation", "derived"]]);
  assert.equal(c.store?.badge, "Plain folder");
  assert.equal(c.local_support?.status, "supported_now");
  assert.equal(c.local_support?.badge, "Runs locally now");
  assert.equal(c.fit?.level, "fits_in_memory");
  assert.equal(c.fit?.badge, "Fits in memory");
  assert.equal(fitBadgeTone(c.fit?.level), "ok");
  assert.equal(c.refusal, null);
  assert.equal(c.user_label, null);
});

test("refusal, not-ready status and a note map across", () => {
  const c = adaptExplained({
    ...real,
    refusal_guidance: { format_id: "pickle", safety_class: "S3", headline: "Blocked", explanation: "Pickle can run code", safe_next_step: "Convert in the sandbox" },
    local_status: [{ task: "text-generation", intrinsic_completeness: "complete", local_state: "hardware-insufficient", reason: "Needs 40 GiB" }],
    user_label: { subject_id: "m.gguf", tasks: [], roles: [], note: "mine", updated_at: "x" },
  })!;
  assert.deepEqual(c.refusal, { code: "pickle", headline: "Blocked", detail: "Pickle can run code", remediation: "Convert in the sandbox" });
  assert.equal(c.local_support?.status, "hardware-insufficient");
  assert.equal(c.local_support?.badge, "Not enough memory");
  assert.equal(c.user_label?.notes, "mine");
});

test("demo shape passes through; junk does not throw", () => {
  const demo = { local_support: { status: "supported_now", badge: "x" }, record: { primary_kind: "llm" } };
  assert.equal(adaptExplained(demo), demo);
  assert.equal(adaptExplained(null), undefined);
  assert.equal(adaptExplained([1, 2]), undefined);
  const junk = adaptExplained({ record: { roles: "x", tasks: [null, 5, { id: 7 }], format: 3 }, local_status: "no", fit: [] })!;
  assert.deepEqual(junk.record?.capabilities, []);
  assert.equal(junk.fit, undefined);
  assert.equal(adaptFit({ verdict: "too_large", badge_label: "Too large", reason: "r", total_estimated_bytes: 5 })?.level, "too_large");
});

test("an unknown fit is neutral, and an .nxm composite shows its version", () => {
  const fit = adaptFit({ verdict: "unknown", badge_label: "Fit unknown", reason: "No estimate: the size of the weights is not known.", total_estimated_bytes: 0 })!;
  assert.equal(fit.badge, "Fit unknown");
  assert.equal(fitBadgeTone(fit.level), "neutral");
  const nxm = (sniff: unknown) => adaptExplained({ record: { format: { container: "nxm-v2" } }, sniff })!.record?.format?.primary;
  assert.equal(nxm({ format: "nxm-v2", format_version: "2.1" }), "nxm-v2.1");
  assert.equal(nxm({ format: "nxm-v2" }), "nxm-v2");
  assert.equal(nxm("junk"), "nxm-v2");
});

// UNX-DET-09 (desktop half, 2026-12-07): "Why this tag" lines come from the real record's evidence.
test("real explain answer carries the why-this-tag evidence", () => {
  const c = adaptExplained(real)!;
  const why = c.record?.capabilities?.[0]?.why ?? [];
  assert.equal(why.length, 1);
  assert.equal(why[0].rule, "fp.text.decoder.gguf");
  assert.match(why[0].saw, /token_embd\.weight/);
});

test("evidence is bounded and type-checked (CWE-20, CWE-400)", () => {
  const long = "x".repeat(1000);
  const ev = adaptEvidence([{ saw: long, rule: 5, key: "k" }, { rule: "no-saw" }, null, ...Array(40).fill({ saw: "s" })]);
  assert.equal(ev.length, 16);
  assert.equal(ev[0].saw.length, 256);
  assert.equal(ev[0].rule, undefined);
  assert.equal(ev[0].key, "k");
  assert.deepEqual(adaptEvidence("nope"), []);
});

test("a file header and the missing parts of a model part are shown, junk is left out", () => {
  const c = adaptExplained({
    ...real,
    header: { headline: "Whisper speech recogniser (tiny)", facts: [{ label: "Width", value: "384" }, { label: "Bad", value: 5 }, null] },
    part_needs: [
      { capability: "text-to-image", missing: ["missing role: vae", "one of: denoiser-unet or denoiser-dit"] },
      { capability: "nx:voice-chat", missing: ["missing capability: text-to-speech"] },
      { capability: "x", missing: "vae" },
    ],
  })!;
  assert.deepEqual(c.header, { headline: "Whisper speech recogniser (tiny)", facts: [{ label: "Width", value: "384" }] });
  assert.deepEqual(c.part_needs, [
    { use: "text-to-image", missing: "vae, denoiser-unet or denoiser-dit" },
    { use: "voice-chat", missing: "text-to-speech" },
  ]);
  const old = adaptExplained(real)!;
  assert.equal(old.header, undefined);
  assert.deepEqual(old.part_needs, []);
});
