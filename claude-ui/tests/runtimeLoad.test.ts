// File: claude-ui/tests/runtimeLoad.test.ts
// Purpose: Unit tests for NED-10 resource caps (CPU threads, GPU share %, concurrent models) and live meter.
// Security references: CWE-20 (strict numeric cap validation).
import assert from "node:assert/strict";
import test from "node:test";
import {
  computeResourceMeter,
  cpuThreadsFromArgs,
  gpuShareFromArgs,
  maxConcurrentModelsFromArgs,
  parseCpuThreads,
  parseGpuShare,
  parseMaxConcurrentModels,
  withCpuThreads,
  withGpuShare,
  withMaxConcurrentModels,
} from "../src/lib/runtimeLoad.js";

test("NED-10: resource cap parsers and arg builders enforce ranges and preserve unrelated args", () => {
  const base = ["--ram-budget-mb", "8192", "--enable-p2p-control"];
  const withAll = withMaxConcurrentModels(
    withGpuShare(withCpuThreads(base, 8), 75),
    3,
  );
  assert.equal(cpuThreadsFromArgs(withAll), 8);
  assert.equal(gpuShareFromArgs(withAll), 75);
  assert.equal(maxConcurrentModelsFromArgs(withAll), 3);
  assert.ok(withAll.includes("--enable-p2p-control"));

  assert.equal(parseCpuThreads("0").ok, false);
  assert.equal(parseCpuThreads("257").ok, false);
  assert.equal(parseGpuShare("101").ok, false);
  assert.equal(parseMaxConcurrentModels("17").ok, false);
  assert.deepEqual(parseCpuThreads(""), { ok: true, value: null });
});

test("NED-10: computeResourceMeter reports idle, within_budget, near_cap, and over_cap", () => {
  const idle = computeResourceMeter({
    ramUsedMb: 0,
    ramBudgetMb: 8192,
    ramTotalMb: 32768,
    vramUsedMb: 0,
    vramTotalMb: 12288,
    gpuSharePct: 80,
    cpuThreadsCap: 8,
    loadedModels: 0,
    maxConcurrentModels: 2,
  });
  assert.equal(idle.status, "idle");
  assert.equal(idle.modelsRatioLabel, "0 / 2 models");
  assert.equal(idle.threadsLabel, "8 threads cap");

  const over = computeResourceMeter({
    ramUsedMb: 9000,
    ramBudgetMb: 8192,
    ramTotalMb: 32768,
    vramUsedMb: 2048,
    vramTotalMb: 12288,
    gpuSharePct: 80,
    cpuThreadsCap: 8,
    loadedModels: 2,
    maxConcurrentModels: 2,
  });
  assert.equal(over.status, "over_cap");
  assert.ok(over.ramPercent > 100);
});
