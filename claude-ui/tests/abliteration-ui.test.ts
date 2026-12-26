/**
 * File: claude-ui/tests/abliteration-ui.test.ts
 * Purpose: Unit tests for Section A-5 / ABLT-04 format-agnostic direction-projection planner.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { detectModelFormatFamily, suggestVariantName, validateAbliterationPlan } from "../src/lib/abliteration";

test("detects container families and quantization repack flags across all Nexus formats", () => {
  assert.deepEqual(detectModelFormatFamily("/models/qwen2.5-7b-q4_k_m.gguf"), { family: "gguf", requiresQuantRepack: true });
  assert.deepEqual(detectModelFormatFamily("/models/qwen2.5-7b-bf16.gguf"), { family: "gguf", requiresQuantRepack: false });
  assert.deepEqual(detectModelFormatFamily("/models/model.safetensors"), { family: "safetensors", requiresQuantRepack: false });
  assert.deepEqual(detectModelFormatFamily("/models/gemma.nexus"), { family: "nexus-v1", requiresQuantRepack: true });
  assert.deepEqual(detectModelFormatFamily("/models/gemma.nxm"), { family: "nxm-v2", requiresQuantRepack: true });
  assert.deepEqual(detectModelFormatFamily("/models/gemma.dbrt"), { family: "dbrt", requiresQuantRepack: true });
  assert.deepEqual(detectModelFormatFamily("/models/gemma.nxdbm"), { family: "nxdbm", requiresQuantRepack: true });
  assert.deepEqual(detectModelFormatFamily("granite4:3b", "ollama"), { family: "ollama", requiresQuantRepack: true });
});

test("validates layer bounds, strength, source-overwrite refusal, and NTI-154 core invariant", () => {
  assert.equal(suggestVariantName("/models/Qwen2.5-7B.safetensors"), "Qwen2.5-7B-abliterated");

  const ok = validateAbliterationPlan({
    sourceModel: "/models/Qwen2.5-7B.safetensors",
    outputVariant: "Qwen2.5-7B-abliterated",
    startLayer: "6",
    endLayer: "22",
    strength: "1.0",
    preserveNorm: true,
    contrastSetId: "standard-refusal-contrast-v1",
  });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.plan.nti154CoreIntact, true);
    assert.equal(ok.plan.containerFamily, "safetensors");
    assert.equal(ok.plan.requiresQuantRepack, false);
  }

  // Never overwrite source model
  const overwrite = validateAbliterationPlan({
    sourceModel: "/models/Qwen2.5-7B.safetensors",
    outputVariant: "Qwen2.5-7B",
    startLayer: "6",
    endLayer: "22",
    strength: "1.0",
    preserveNorm: true,
    contrastSetId: "standard-refusal-contrast-v1",
  });
  assert.equal(overwrite.ok, false);

  // Out-of-range alpha
  const badAlpha = validateAbliterationPlan({
    sourceModel: "granite4:3b",
    outputVariant: "granite4-abliterated",
    startLayer: "2",
    endLayer: "10",
    strength: "2.0",
    preserveNorm: true,
    contrastSetId: "standard-refusal-contrast-v1",
  });
  assert.equal(badAlpha.ok, false);
});
