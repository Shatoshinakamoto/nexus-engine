/**
 * File: claude-ui/tests/schema-form.test.ts
 * Purpose: UIX-08: a tool's own schema becomes a form, and the form gives back the arguments.
 * Security: tool schemas come from outside programs, so large, cyclic-looking and prototype-named ones are tried here
 *           (CWE-20, CWE-400, CWE-1321).
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_ARGS_CHARS, argsFrom, argsProblem, formFields, labelOf, parseArgs, textFrom } from "../src/lib/schemaForm.ts";

const SEARCH = {
  type: "object",
  required: ["query"],
  properties: {
    maxResults: { type: "integer", minimum: 1, maximum: 50, default: 10 },
    query: { type: "string", description: "What to look for" },
    kind: { anyOf: [{ enum: ["code", "text"] }, { type: "null" }] },
    deep: { type: ["boolean", "null"] },
    tags: { type: "array", items: { type: "string" } },
    ids: { type: "array", items: { type: "integer" } },
    range: { type: "object", required: ["from"], properties: { from: { type: "string" }, to: { type: "integer" } } },
    extra: { type: "object" },
  },
};
const fields = formFields(SEARCH)!;
const path = (...p: string[]) => p.join("\u001f");

test("fields: required first, kinds, labels and optional wrappers", () => {
  assert.equal(fields[0].name, "query");
  assert.deepEqual(Object.fromEntries(fields.map((f) => [f.name, f.kind])), { query: "text", maxResults: "integer", kind: "choice", deep: "boolean", tags: "list", ids: "list", range: "group", extra: "json" });
  assert.equal(labelOf("max_results"), "Max results");
  assert.equal(fields.find((f) => f.name === "maxResults")!.fallback, "10");
});

test("filling the form gives typed arguments; empty boxes are left out", () => {
  const r = argsFrom(fields, { query: "x", maxResults: "5", deep: "false", tags: "a, b\nc", ids: "1, 2", [path("range", "from")]: "mon", extra: '{"k":1}' });
  assert.deepEqual(r.problems, {});
  assert.deepEqual(r.args, { query: "x", maxResults: 5, deep: false, tags: ["a, b", "c"], ids: [1, 2], range: { from: "mon" }, extra: { k: 1 } });
  assert.deepEqual(argsFrom(fields, textFrom(fields, r.args)).args, r.args, "round trip");
});

test("problems name the box, and an argument without a box is kept", () => {
  assert.equal(argsFrom(fields, {}).problems.query, "Query is required");
  assert.match(argsFrom(fields, { query: "x", maxResults: "51" }).problems.maxResults, /at most 50/);
  assert.match(argsFrom(fields, { query: "x", maxResults: "1.5" }).problems.maxResults, /whole number/);
  assert.match(argsFrom(fields, { query: "x", extra: "{" }).problems.extra, /not valid JSON/);
  assert.deepEqual(argsFrom(fields, { query: "x" }, { other: [1] }).args, { other: [1], query: "x" });
});

test("an empty optional group is left out, but a wrong value in it is never dropped in silence", () => {
  assert.deepEqual(argsFrom(fields, { query: "x" }).problems, {});
  assert.match(argsFrom(fields, { query: "x", [path("range", "to")]: "abc" }).problems[path("range", "to")], /whole number/);
});

test("arguments text: size limit, objects only", () => {
  assert.deepEqual(parseArgs(""), {});
  assert.equal(typeof parseArgs("[1]"), "string");
  assert.equal(typeof parseArgs("{"), "string");
  assert.equal(typeof parseArgs(`{"a":"${"x".repeat(MAX_ARGS_CHARS)}"}`), "string");
  assert.equal(argsProblem(SEARCH, '{"query":"x"}'), null);
  assert.equal(typeof argsProblem(SEARCH, "{}"), "string");
});

test("hostile schemas give a form, no form, or the JSON box, and never throw", () => {
  for (const bad of ["{", "7", null, 7, [], "[]", { properties: 5 }, { properties: { a: null, b: 7, c: [] } }, { type: "object", properties: { x: { enum: [{}] } } }]) formFields(bad);
  assert.equal(formFields("{"), null);
  const many = { type: "object", properties: Object.fromEntries(Array.from({ length: 5000 }, (_, i) => [`p${i}`, { type: "string" }])) };
  assert.equal(formFields(many), null, "too large for a form");
  let deep: object = { type: "string" };
  for (let i = 0; i < 5000; i++) deep = { type: "object", properties: { d: deep } };
  assert.ok(formFields(deep));
});

test("names such as __proto__ stay plain arguments", () => {
  const schema = JSON.parse('{"type":"object","properties":{"__proto__":{"type":"string"},"constructor":{"type":"string"}}}');
  const f = formFields(schema)!;
  assert.deepEqual(Object.values(textFrom(f, {})), ["", ""]);
  const { args } = argsFrom(f, Object.assign(Object.create(null), { ["__proto__"]: "a", constructor: "b" }));
  assert.equal(Object.getPrototypeOf(args), Object.prototype);
  assert.equal(JSON.stringify(args), '{"__proto__":"a","constructor":"b"}');
  assert.equal(({} as Record<string, unknown>).a, undefined);
});
