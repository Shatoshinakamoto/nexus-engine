/**
 * File: claude-ui/tests/generation-form.test.ts
 * Purpose: UNX-API-13 desktop half - the generation settings form is built from the REAL registry the runtime serves
 *          (registry/unx-generation-params.json, compiled into `GET /nexus/generation/schema`), marks settings a backend
 *          does not map, and checks typed values against the schema before a request body is built.
 * Security: hostile schema entries and hostile values must be dropped or refused, never thrown on (CWE-20, CWE-400).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fieldsFor, genRequestBody, parseGenSchema, validateGenValues } from "../src/lib/generationForm";

const registry = JSON.parse(readFileSync(new URL("../../registry/unx-generation-params.json", import.meta.url), "utf8"));

test("the real registry becomes form fields for every task", () => {
  const s = parseGenSchema(registry)!;
  assert.deepEqual(Object.keys(s.tasks).sort(), ["text-generation", "text-to-image", "text-to-speech"]);
  const text = fieldsFor(s, "text-generation");
  assert.deepEqual(text.map((f) => f.id), ["max_tokens", "temperature", "top_k", "top_p", "repetition_penalty", "seed", "stop_sequences"]);
  assert.equal(text.find((f) => f.id === "stop_sequences")?.type, "string-list");
  const img = fieldsFor(s, "text-to-image");
  const sched = img.find((f) => f.id === "scheduler")!;
  assert.equal(sched.type, "name");
  assert.ok(sched.options!.includes("ddim") && sched.options!.includes("euler"));
  // A `name` without a registry (the voice) is bounded free text.
  assert.equal(fieldsFor(s, "text-to-speech").find((f) => f.id === "voice")?.type, "string");
});

test("a backend marks the settings it does not map", () => {
  const s = parseGenSchema(registry)!;
  const native = fieldsFor(s, "text-generation", "nexus-native-nxm");
  assert.ok(native.every((f) => f.supported), "native maps every text-generation setting");
  const errs = validateGenValues(
    [{ id: "min_p", type: "number", meaning: "", min: 0, max: 1, supported: false }],
    { min_p: "0.1" },
  );
  assert.match(errs.min_p, /does not use/);
});

test("values are checked against the schema before a body is built", () => {
  const s = parseGenSchema(registry)!;
  const f = fieldsFor(s, "text-generation", "nexus-native-nxm");
  assert.deepEqual(validateGenValues(f, { temperature: "3", max_tokens: "1.5", top_p: "abc" }), {
    max_tokens: "Enter a whole number",
    temperature: "At most 2",
    top_p: "Enter a number",
  });
  const ok = { temperature: "0.2", max_tokens: "64", stop_sequences: "END, ###", seed: "" };
  assert.deepEqual(validateGenValues(f, ok), {});
  assert.deepEqual(genRequestBody(f, ok), { max_tokens: 64, temperature: 0.2, stop_sequences: ["END", "###"] });
  const img = fieldsFor(s, "text-to-image");
  assert.equal(validateGenValues(img, { scheduler: "rm -rf" }).scheduler, "Pick a name from the list");
  assert.match(validateGenValues(img, { negative_prompt: "x".repeat(5000) }).negative_prompt, /At most 4096 bytes/);
  assert.match(validateGenValues(f, { stop_sequences: Array(20).fill("a").join(",") }).stop_sequences, /At most 16 entries/);
});

test("hostile or malformed schemas are dropped, not thrown on", () => {
  assert.equal(parseGenSchema(null), undefined);
  assert.equal(parseGenSchema({ tasks: [] }), undefined);
  const s = parseGenSchema({
    tasks: {
      "<script>": { params: [{ id: "x", type: "integer" }] },
      ok: { params: [{ id: "a b", type: "integer" }, { id: "n", type: "eval" }, { id: "k", type: "integer", range: { min: "0" } }, null] },
    },
    backend_support: [{ backend_id: "../x" }, { backend_id: "b1", mapped_params: ["k", 5] }],
  })!;
  assert.deepEqual(Object.keys(s.tasks), ["ok"]);
  assert.deepEqual(s.tasks.ok.params.map((p) => p.id), ["k"]);
  assert.equal(s.tasks.ok.params[0].min, undefined);
  assert.deepEqual(s.backends.map((b) => [b.id, b.mapped]), [["b1", ["k"]]]);
});
