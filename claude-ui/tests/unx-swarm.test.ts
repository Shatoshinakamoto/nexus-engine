/**
 * File: claude-ui/tests/unx-swarm.test.ts
 * Purpose: Unit tests for the swarm graph helpers and the Convert/Fuse/Compose helpers.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { addNode, compileSwarmRun, connect, emptyGraph, exportJSON, importJSON, isAcyclic, removeNode, type SwarmGraph } from "../src/lib/swarmGraph";
import {
  composeSpec,
  convertCommand,
  conversionTargets,
  fitBadgeTone,
  formatCapabilityChip,
  formatKindBadge,
  formatSafetyBadge,
  formatSourceTrustBadge,
  matchesTaskGroup,
  normalizeWeights,
  shellQuote,
  validateCompose,
  validateFuse,
  validateProductionDraft,
} from "../src/lib/unxModels";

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

test("DR-01..DR-08 & UNX-SR-09: model card badges, fit tones, task groups, and 'You said' honesty", () => {
  assert.equal(formatKindBadge("vlm"), "Vision-language");
  assert.equal(formatCapabilityChip("tool-use"), "Tools");
  assert.deepEqual(formatSourceTrustBadge("verified", false), { label: "Verified from weights", tone: "ok" });
  // UNX-SR-09: User labels MUST always surface as 'You said' even if underlying record had 'verified'.
  assert.deepEqual(formatSourceTrustBadge("verified", true), { label: "You said", tone: "info" });
  assert.deepEqual(formatSafetyBadge("S3"), { label: "Unsafe pickle/code (S3)", tone: "danger" });
  assert.equal(fitBadgeTone("fits_comfortably"), "ok");
  assert.equal(fitBadgeTone("wont_fit"), "danger");
  assert.equal(matchesTaskGroup("whisper-large-v3.gguf", "gguf", "speech"), true);
  assert.equal(matchesTaskGroup("bge-m3-embed.safetensors", "safetensors", "chat"), false);
});

test("UNX-P9 / UNX-ETH-02: speech fine-tuning requires explicit speaker consent ID", () => {
  const refusal = validateProductionDraft({
    modality: "speech",
    jobKind: "fine-tune",
    consentId: "",
    parentSha: "a".repeat(64),
  });
  assert.ok(refusal);
  // A person reads this refusal, so it names no plan row.
  assert.doesNotMatch(refusal, /UNX-/);
  assert.equal(
    validateProductionDraft({
      modality: "speech",
      jobKind: "fine-tune",
      consentId: "consent-speaker01_2026",
      parentSha: "a".repeat(64),
    }),
    null,
  );
});

// NXLLM N4 (2026-12-08): router / cluster / peer nodes compile into a split run.
function n4Graph(peers: number, model = "Qwen3-0.6B-Q8_0.gguf"): SwarmGraph {
  let g = addNode(addNode(emptyGraph, { id: "r", label: "Router", kind: "router", model }), { id: "c", label: "Cluster", kind: "cluster" });
  g = connect(g, "r", "c");
  for (let i = 0; i < peers; i++) g = connect(addNode(g, { id: `p${i}`, label: "Peer", kind: "peer" }), "c", `p${i}`);
  return g;
}

test("graph N4: router -> cluster -> peers compiles to a split run", () => {
  assert.deepEqual(compileSwarmRun(n4Graph(1)), { run: { model: "Qwen3-0.6B-Q8_0.gguf", stages: 1 } });
  assert.deepEqual(compileSwarmRun(n4Graph(4)), { run: { model: "Qwen3-0.6B-Q8_0.gguf", stages: 4 } });
});

test("graph N4: bad graphs are refused with a sentence", () => {
  assert.ok("problem" in compileSwarmRun(emptyGraph));
  assert.ok("problem" in compileSwarmRun(n4Graph(0)));
  assert.ok("problem" in compileSwarmRun(n4Graph(5)));
  // SECURITY: folders, dot files and non-gguf names never reach the runtime (CWE-22).
  for (const m of ["../x.gguf", "a/b.gguf", "a\\b.gguf", ".hidden.gguf", "x.bin", ""]) assert.ok("problem" in compileSwarmRun(n4Graph(1, m)), m);
  const twoRouters = addNode(n4Graph(1), { id: "r2", label: "R", kind: "router", model: "a.gguf" });
  assert.ok("problem" in compileSwarmRun(twoRouters));
  assert.ok("problem" in compileSwarmRun(connect(n4Graph(1), "p0", "r")));
  // router straight to a peer (no cluster) is refused
  let g = addNode(addNode(emptyGraph, { id: "r", label: "R", kind: "router", model: "a.gguf" }), { id: "p", label: "P", kind: "peer" });
  assert.ok("problem" in compileSwarmRun(connect(g, "r", "p")));
});

test("graph N4: import keeps known kinds only", () => {
  const g = importJSON(JSON.stringify({ nodes: [{ id: "a", label: "A", kind: "router" }, { id: "b", label: "B", kind: "evil" }], edges: [] }));
  assert.equal(g.nodes[0].kind, "router");
  assert.equal(g.nodes[1].kind, undefined);
});
