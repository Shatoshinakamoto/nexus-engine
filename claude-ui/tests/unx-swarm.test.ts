/**
 * File: claude-ui/tests/unx-swarm.test.ts
 * Purpose: Unit tests for the swarm graph helpers and the Convert/Fuse/Compose helpers.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { addNode, connect, emptyGraph, exportJSON, importJSON, isAcyclic, removeNode } from "../src/lib/swarmGraph";
import { composeSpec, convertCommand, conversionTargets, normalizeWeights, shellQuote, validateCompose, validateFuse } from "../src/lib/unxModels";

test("graph: cycle detection and removal", () => {
  let g = addNode(addNode(addNode(emptyGraph, { id: "a", label: "A" }), { id: "b", label: "B" }), { id: "c", label: "C" });
  g = connect(connect(g, "a", "b"), "b", "c");
  assert.equal(isAcyclic(g), true);
  assert.equal(isAcyclic(connect(g, "c", "a")), false);
  assert.equal(removeNode(g, "b").edges.length, 0);
});

test("graph: export/import round trip and bad input", () => {
  const g = connect(addNode(addNode(emptyGraph, { id: "a", label: "A" }), { id: "b", label: "B" }), "a", "b");
  assert.deepEqual(importJSON(exportJSON(g)), g);
  assert.deepEqual(importJSON("not json"), emptyGraph);
});

test("convert: ternary command is quoted and safetensors has a path", () => {
  assert.ok(conversionTargets("safetensors").some((t) => t.target === "nexus-ternary" && t.status === "available"));
  const r = convertCommand({ input: "/m/it's.safetensors", outputDir: "out", target: "nexus-ternary", calibrate: true, profileSparsity: false });
  assert.match(r.command, /compile_weights\.py --input '\/m\/it'\\''s\.safetensors' --output 'out' --calibrate/);
  assert.equal(convertCommand({ input: "x", outputDir: "o", target: "gguf", calibrate: false, profileSparsity: false }).status, "planned");
  assert.throws(() => shellQuote("a\nb"));
});

test("fuse: weights must sum to one; slerp takes two models", () => {
  assert.equal(validateFuse("linear", [{ model: "a", weight: 0.5 }, { model: "b", weight: 0.5 }]), null);
  assert.ok(validateFuse("linear", [{ model: "a", weight: 0.9 }, { model: "b", weight: 0.5 }]));
  assert.ok(validateFuse("slerp", [{ model: "a", weight: 0.3 }, { model: "b", weight: 0.3 }, { model: "c", weight: 0.4 }]));
  const n = normalizeWeights([{ model: "a", weight: 1 }, { model: "b", weight: 3 }]);
  assert.equal(n[1].weight, 0.75);
});

test("compose: validates name and payloads", () => {
  assert.ok(validateCompose({ name: "bad name", mode: "linked", payloads: ["a"] }));
  assert.ok(validateCompose({ name: "ok", mode: "linked", payloads: [] }));
  assert.match(composeSpec({ name: "ok", mode: "packed", payloads: ["a"] }), /ok\.nxm/);
});
