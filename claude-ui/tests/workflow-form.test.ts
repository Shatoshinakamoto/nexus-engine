/**
 * File: claude-ui/tests/workflow-form.test.ts
 * Purpose: The rules of the small run form (roadmap UIX-24, src/lib/workflowForm.ts).
 * Inputs: made-up workflows, schemas and hostile stored marks. Outputs: node:test results.
 * Security: proves that a form changes marked arguments only (CWE-915), that damaged marks are dropped (CWE-20, CWE-400)
 *           and that `__proto__` stays plain data (CWE-1321).
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { argsFrom, formFields, textFrom } from "../src/lib/schemaForm.ts";
import { MAX_INPUTS, askable, cleanInputs, fillSteps, moveInputs, workflowForm } from "../src/lib/workflowForm.ts";

const steps = [
  { tool_name: "fs:read", args: { path: "README.md", limit: 10 } },
  { tool_name: "git:log", args: { repo_path: "." } },
];
const schemas: Record<string, unknown> = {
  "fs:read": JSON.stringify({ type: "object", required: ["path"], properties: { path: { type: "string", title: "File" }, limit: { type: "integer", minimum: 1 } } }),
};
const schemaOf = (id: string) => schemas[id] ?? null;

test("the form has one box per mark, filled with the saved value", () => {
  const inputs = [{ step: 0, arg: "path" }, { step: 0, arg: "limit" }, { step: 1, arg: "repo_path", label: "Project folder" }];
  const { schema, answers } = workflowForm(steps, inputs, schemaOf);
  const fields = formFields(schema)!;
  assert.deepEqual(fields.map((f) => [f.name, f.label, f.kind, f.required]), [
    ["step1_path", "File", "text", true],
    ["step1_limit", "Limit", "integer", false],
    // No tool describes this one now, so its box follows the saved value.
    ["step2_repo_path", "Project folder", "text", false],
  ]);
  const text = textFrom(fields, JSON.parse(answers));
  assert.deepEqual({ ...text }, { step1_path: "README.md", step1_limit: "10", step2_repo_path: "." });
  const typed = argsFrom(fields, { ...text, step1_path: "notes.txt", step1_limit: "" }, JSON.parse(answers));
  const run = fillSteps(steps, inputs, JSON.stringify(typed.args));
  assert.deepEqual(run, { ok: true, steps: [{ tool_name: "fs:read", args: { path: "notes.txt" } }, { tool_name: "git:log", args: { repo_path: "." } }] });
  assert.deepEqual(steps[0].args, { path: "README.md", limit: 10 }, "the saved workflow is not changed");
});

test("only marked arguments change, whatever the answers hold", () => {
  const r = fillSteps(steps, [{ step: 0, arg: "limit" }], JSON.stringify({ step1_limit: 5, step1_path: "/etc/passwd", step2_repo_path: "/", tool_name: "x" }));
  assert.deepEqual(r, { ok: true, steps: [{ tool_name: "fs:read", args: { path: "README.md", limit: 5 } }, steps[1]] });
  assert.equal(fillSteps(steps, [], "[1]").ok, false);
});

test("an argument called __proto__ stays plain data", () => {
  const odd = [{ tool_name: "a:b", args: JSON.parse('{"__proto__": "saved"}') as Record<string, unknown> }];
  const r = fillSteps(odd, [{ step: 0, arg: "__proto__" }], '{"step1___proto__": {"admin": true}}');
  assert.ok(r.ok);
  assert.equal(Object.getPrototypeOf(r.steps[0].args), Object.prototype);
  assert.equal((r.steps[0].args as { admin?: boolean }).admin, undefined);
  assert.equal(JSON.stringify(r.steps[0].args), '{"__proto__":{"admin":true}}');
});

test("damaged marks from the store are dropped and their number is limited", () => {
  const raw = [null, 3, { step: 9, arg: "a" }, { step: -1, arg: "a" }, { step: 0.5, arg: "a" }, { step: 0, arg: "" }, { step: 0, arg: "x".repeat(200) }, { step: 0, arg: "a", label: "  " }, { step: 0, arg: "a" }, { step: 1, arg: "b", label: "L".repeat(500) }];
  assert.deepEqual(cleanInputs(raw, 2), [{ step: 0, arg: "a" }, { step: 1, arg: "b", label: "L".repeat(80) }]);
  assert.equal(cleanInputs(Array.from({ length: 99 }, (_, i) => ({ step: 0, arg: `a${i}` })), 1).length, MAX_INPUTS);
  assert.deepEqual(cleanInputs("x", 2), []);
});

test("marks follow their step when it moves and go when it is removed", () => {
  const inputs = [{ step: 0, arg: "a" }, { step: 1, arg: "b" }, { step: 2, arg: "c" }];
  assert.deepEqual(moveInputs(inputs, [1, 0, 2]), [{ step: 1, arg: "a" }, { step: 0, arg: "b" }, { step: 2, arg: "c" }]);
  assert.deepEqual(moveInputs(inputs, [0, -1, 1]), [{ step: 0, arg: "a" }, { step: 1, arg: "c" }]);
});

test("a step offers what its tool describes and what it already fills", () => {
  assert.deepEqual(askable(schemas["fs:read"], { path: "x", extra_flag: true }), [{ arg: "path", label: "File" }, { arg: "limit", label: "Limit" }, { arg: "extra_flag", label: "Extra flag" }]);
  assert.deepEqual(askable("not json", {}), []);
});
