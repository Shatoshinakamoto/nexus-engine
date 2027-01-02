import assert from "node:assert/strict";
import test from "node:test";
import {
  BLOOD_VERSION_MIN,
  WARN_AGNES_FLASH_PLUGIN,
  WARN_FLM05_FLOOR_BREACH,
  WARN_GEMMA4_Q8_DRIFT,
  estimateStandardLaneCrossover,
  evaluateCompressionRetention,
  recommendHardwareModelKv,
  totalFourBucketBytes,
  validateLlamaBloodCompanion,
} from "../src/shared/hardwareKvDualLane.ts";

test("dual-lane crossover estimates 1/8/16/64 honestly and gates Llama-Blood >= 0.0.30", () => {
  const rows = estimateStandardLaneCrossover(4096, 256);
  assert.deepEqual(rows.map((r) => r.agentCount), [1, 8, 16, 64]);
  assert.equal(rows[0].recommendedMode, "fast_single_chat");
  assert.equal(rows[1].recommendedMode, "shared_prefix_multi_agent_swarm");
  assert.ok(rows.every((r) => r.estimatedOnly));
  assert.ok(rows[3].estimatedReadReductionRatio > rows[2].estimatedReadReductionRatio);

  assert.deepEqual(
    validateLlamaBloodCompanion({
      defaultEnabled: false,
      bloodVersion: BLOOD_VERSION_MIN,
      bloodVersionMin: BLOOD_VERSION_MIN,
      requiresLoopbackAuth: true,
      requiresDotnetSealCheck: true,
    }),
    { ok: true },
  );
  assert.equal(
    validateLlamaBloodCompanion({
      defaultEnabled: false,
      bloodVersion: "0.0.28",
      bloodVersionMin: BLOOD_VERSION_MIN,
      requiresLoopbackAuth: true,
      requiresDotnetSealCheck: true,
    }).ok,
    false,
  );
});

test("hardware/model/KV advisor enforces FLM-05, quarantines, and LastKV (1.81, 2.50)", () => {
  assert.equal(
    recommendHardwareModelKv({
      tier: "gb16",
      workload: "long_ctx_rag_100k_1m",
      availableOsRamMib: 16384,
      requestedQuant: "Q4_0",
    }).ok,
    false,
  );
  assert.equal(
    recommendHardwareModelKv({
      tier: "gb24",
      workload: "factual_qa",
      availableOsRamMib: 24576,
      requestedModelId: "kvbits-2",
    }).ok,
    false,
  );
  const low = recommendHardwareModelKv({
    tier: "under_8gb",
    workload: "fast_chat",
    availableOsRamMib: 512,
  });
  assert.equal(low.ok, true);
  if (low.ok) {
    assert.equal(low.recommendation.flm05Ok, false);
    assert.ok(low.recommendation.warnings.includes(WARN_FLM05_FLOOR_BREACH));
  }

  const lkv = recommendHardwareModelKv({
    tier: "gb24",
    workload: "long_ctx_rag_100k_1m",
    availableOsRamMib: 24576,
    requestedModelId: "gemma-4-27b",
    requestedQuant: "Q8_0",
    enableLastKv: true,
  });
  assert.equal(lkv.ok, true);
  if (lkv.ok) {
    assert.ok(lkv.recommendation.warnings.includes(WARN_GEMMA4_Q8_DRIFT));
    assert.ok(totalFourBucketBytes(lkv.recommendation.kvBuckets) > 0);
    assert.equal(lkv.recommendation.lastKv?.defaultEnabled, false);
    assert.equal(lkv.recommendation.lastKv?.prefillPenaltyMinX, 1.81);
    assert.equal(lkv.recommendation.lastKv?.prefillPenaltyMaxX, 2.5);
  }

  const agnes = recommendHardwareModelKv({
    tier: "gb16",
    workload: "web_video_research",
    availableOsRamMib: 16384,
    requestedModelId: "agnes-3.1-flash",
  });
  assert.equal(agnes.ok, true);
  if (agnes.ok) {
    assert.ok(agnes.recommendation.warnings.includes(WARN_AGNES_FLASH_PLUGIN));
  }
});

test("compression retention gate rejects savings-only claims and excessive drop", () => {
  assert.equal(
    evaluateCompressionRetention({
      methodId: "savings-only",
      tokenSavingsBps: 4000,
      maxAllowedDropBps: 200,
    }).ok,
    false,
  );
  assert.deepEqual(
    evaluateCompressionRetention({
      methodId: "too-lossy",
      baselinePassAt1Bps: 8500,
      compressedPassAt1Bps: 7800,
      tokenSavingsBps: 4000,
      maxAllowedDropBps: 200,
    }),
    { ok: true, accepted: false, passAt1DropBps: 700, reason: "accuracy_drop_exceeds_threshold" },
  );
});
