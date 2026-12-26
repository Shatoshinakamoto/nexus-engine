/**
 * File: claude-ui/tests/runtime-settings.test.ts
 * Purpose: Runtime › Overview says which saved settings the runtime uses and which it only saves
 *          (lib/runtimeSettings.ts), and the preview's demo runtime answers in the same shape.
 * Inputs: fixed settings and the demo bridge. Outputs: test results.
 * Trust boundary: none; no network and no runtime.
 * Security: a runtime that does not say what it uses never gets a "used" row for threads or drafting (NIST SI-10).
 * Dependencies: node:test, the demo bridge.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { createMockBridge } from "../src/bridge/mock";
import { settingRows, type RuntimeSettings, type RuntimeSettingsEffects } from "../src/lib/runtimeSettings";

const settings: RuntimeSettings = {
  active_mode: "native_nexus",
  quality_tier: "medium",
  compute_backend: "auto",
  context_tokens: 4096,
  threads: 6,
  batch_size: 128,
  kv_cache_dtype: "q8_0",
  ram_budget_mb: 2048,
  speculative_decoding: true,
  zero_skipping_enabled: true,
  default_max_tokens: 32,
  default_temperature: 0,
};
const effects: RuntimeSettingsEffects = {
  saved_not_used_yet: ["compute_backend", "kv_cache_dtype", "context_tokens", "batch_size", "ram_budget_mb", "gpu_offload_pct", "mmap_lookahead_horizon_k", "zero_skipping_enabled"],
  threads_in_use: 8,
  threads_after_restart: true,
  speculative_decoding_in_use: "prompt-lookup",
};
const names = (rows: [string, string][]) => rows.map(([k]) => k);
const value = (rows: [string, string][], name: string) => rows.find(([k]) => k === name)?.[1] ?? "";

test("settings that nothing reads are listed as saved only", () => {
  const { used, savedOnly } = settingRows(settings, "Native NEXUS", effects);
  assert.deepEqual(names(used), ["Threads", "Speculative decoding", "Answer length", "Temperature"]);
  assert.deepEqual(names(savedOnly), ["Mode", "Quality tier", "Compute", "Context", "Batch size", "KV cache", "Memory budget", "Skip zero weights"]);
  assert.ok(![...names(used), ...names(savedOnly)].some((n) => /gpu/i.test(n)), "the GPU offload share is not shown");
});

test("threads and drafting show what runs now, not only what is saved", () => {
  const now = settingRows(settings, "Native NEXUS", effects).used;
  assert.match(value(now, "Threads"), /^8 now; 6 saved for the next start/);
  assert.equal(value(now, "Speculative decoding"), "On (prompt-lookup)");
  const same = settingRows({ ...settings, threads: 8 }, "", { ...effects, threads_after_restart: false }).used;
  assert.equal(value(same, "Threads"), "8");
  const stopped = settingRows(settings, "", { ...effects, speculative_decoding_in_use: "off" }).used;
  assert.match(value(stopped, "Speculative decoding"), /^Off; saved: on\./);
});

test("a runtime that does not say what it uses gets no promise, and a used setting moves by itself", () => {
  const old = settingRows(settings, "Native NEXUS");
  assert.ok(names(old.savedOnly).includes("Threads") && names(old.savedOnly).includes("Speculative decoding"));
  assert.deepEqual(names(old.used), ["Answer length", "Temperature"]);
  const later = settingRows(settings, "", { ...effects, saved_not_used_yet: ["compute_backend"] });
  assert.ok(names(later.used).includes("Context") && !names(later.savedOnly).includes("Context"));
});

test("the preview answers in the runtime's shape", async () => {
  const b = createMockBridge();
  await b.services.start("runtime");
  const got = await b.runtime.call<{ runtime_config: RuntimeSettings; effects: RuntimeSettingsEffects }>("runtimeConfigGet");
  assert.ok(got.ok);
  if (!got.ok) return;
  assert.deepEqual(got.data.effects.saved_not_used_yet, effects.saved_not_used_yet);
  assert.ok(settingRows(got.data.runtime_config, "", got.data.effects).savedOnly.length > 0);
});
