/**
 * File: claude-ui/tests/desktop-nxu-tools.test.ts
 * Purpose: Tests for the Model Workshop's "Updates (.nxu)" step (owner request 2026-11-30: every model capability in
 *          the desktop app): the form checks and body builder (lib/nxuTools.ts) and the updateVerify / aggregateStart
 *          bridge actions.
 * Security: malicious inputs (relative and traversing paths, non-.nxu files, control characters, out-of-range numbers,
 *           exponents, extra keys) must be refused or dropped (CWE-20, CWE-22, CWE-915); combining updates signs
 *           with this computer's key, so it must be a sensitive (natively confirmed + audited) action.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { aggregateBody, aggregateProblem, nxuPath, updateLines, type AggregateForm } from "../src/lib/nxuTools";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

const form = (over: Partial<AggregateForm>): AggregateForm => ({
  model: "/models/toy.nexus",
  inbox: "/home/u/inbox",
  updates: "",
  reference: "",
  method: "trimmed-mean",
  trim: "0.2",
  krumF: "1",
  rank: "8",
  minUpdates: "3",
  output: "combined",
  ...over,
});

test("nxuPath accepts only absolute .nxu paths without ..", () => {
  assert.ok(nxuPath("/u/a.nxu"));
  assert.ok(nxuPath("A:\\u\\a.NXU"));
  for (const p of ["a.nxu", "/u/../a.nxu", "/u/a.nxu.txt", "/u/a.gguf", "/u/a\n.nxu", ""]) assert.equal(nxuPath(p), false, p);
  assert.deepEqual(updateLines(" /a.nxu \n\n/b.nxu\r\n/a.nxu"), ["/a.nxu", "/b.nxu"]);
});

test("aggregateProblem accepts an inbox or three listed files, and the body carries only the chosen method's settings", () => {
  assert.equal(aggregateProblem(form({})), null);
  const listed = form({ inbox: "", updates: "/u/1.nxu\n/u/2.nxu\n/u/3.nxu", method: "multi-krum", krumF: "1" });
  assert.equal(aggregateProblem(listed), null);
  const b = aggregateBody(listed);
  assert.deepEqual(b, { model: "/models/toy.nexus", updates: ["/u/1.nxu", "/u/2.nxu", "/u/3.nxu"], method: "multi-krum", rank: 8, min_updates: 3, output_name: "combined", confirmed: true, krum_f: 1 });
  assert.equal(aggregateBody(form({ reference: "/u/mine.nxu" })).trim, 0.2);
  assert.equal(aggregateBody(form({ method: "median" })).trim, undefined);
});

test("aggregateProblem refuses bad forms before the confirmation dialog", () => {
  const bad: Partial<AggregateForm>[] = [
    { model: "" },
    { inbox: "", updates: "" },
    { inbox: "inbox" },
    { inbox: "/home/../etc" },
    { updates: "relative.nxu" },
    { updates: "/u/x.gguf" },
    { inbox: "", updates: "/u/1.nxu\n/u/2.nxu" },
    { updates: Array.from({ length: 257 }, (_, i) => `/u/${i}.nxu`).join("\n") },
    { reference: "mine.nxu" },
    { updates: "/u/1.nxu", reference: "/u/1.nxu" },
    { trim: "0.5" },
    { trim: "1e-1" },
    { trim: "-0.1" },
    { method: "multi-krum", krumF: "0" },
    { rank: "65" },
    { rank: "1e1" },
    { minUpdates: "2" },
    { output: "bad/name" },
    { output: "" },
  ];
  for (const o of bad) assert.notEqual(aggregateProblem(form(o)), null, JSON.stringify(o));
});

test("updateVerify and aggregateStart forward only documented keys; combining is sensitive", () => {
  for (const a of ["updateVerify", "aggregateStart"]) assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "updateVerify", { model: "toy", path: "/u/a.nxu", max_rel_norm: 0.05, base: "/etc/passwd" }), {
    method: "POST",
    path: "/v1/nexus/updates/verify",
    body: { model: "toy", path: "/u/a.nxu", max_rel_norm: 0.05 },
  });
  const start = resolveEndpoint(RUNTIME_ENDPOINTS, "aggregateStart", { ...aggregateBody(form({})), key: "/etc/key", out: "/etc/x" });
  assert.equal(start.path, "/v1/nexus/jobs/aggregate");
  assert.deepEqual(Object.keys(start.body as object).sort(), ["confirmed", "inbox", "method", "min_updates", "model", "output_name", "rank", "trim", "updates"]);
  const sensitive = SENSITIVE_RUNTIME_ACTIONS as readonly string[];
  assert.ok(sensitive.includes("aggregateStart"));
  assert.ok(!sensitive.includes("updateVerify"));
});
