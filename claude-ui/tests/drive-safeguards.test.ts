/**
 * File: claude-ui/tests/drive-safeguards.test.ts
 * Purpose: Unit tests for the "Drive safeguards" summary lines of the Big models screen (DRV-1..4 for slice runs,
 *          DRV-7 for fuses; docs/features/drive-safeguards.md): what the person reads after a run.
 * Security: the helpers return plain text that React escapes (CWE-79); a missing report reads as "off", never as
 *           a made-up result.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { storageSummary, throttleSummary, writeSummary } from "../src/components/BigModelTools";

test("a slice run without a storage report says the safeguards were off", () => {
  assert.equal(storageSummary(undefined), "off for this run");
});

test("a slice run summary names the drive, slow windows, cool-downs and the single reader", () => {
  const line = storageSummary({
    drive_kind: "rotational",
    bytes_read: 3 * 1024 ** 3,
    baseline_bytes_per_s: 0,
    slowest_bytes_per_s: 0,
    slow_windows: 2,
    cooldowns: 1,
    waited_ms: 3000,
    volume_warning: true,
    events: [{ at_ms: 1, kind: "hdd-single-reader", detail: "" }],
  });
  assert.equal(line, "spinning disk · 3.0 GB read · 2 slow windows · 1 cool-downs · 3.0 s waited · read-volume warning · one reader");
});

test("a fuse without a write report says the safeguards were off", () => {
  assert.equal(writeSummary(undefined), "off for this run");
});

test("a fuse summary gives bytes, write speed, lowest free space and pauses", () => {
  const line = writeSummary({
    config: { min_free_bytes: 16 * 1024 ** 3, slowdown_pause: true },
    bytes_written: 100 * 1024 ** 3,
    write_s: 50,
    baseline_bytes_per_s: 0,
    slowest_bytes_per_s: 0,
    slow_windows: 2,
    cooldowns: 1,
    paused_ms: 5000,
    free_checks: 30,
    min_free_seen: 200 * 1024 ** 3,
    events: [],
  });
  assert.equal(line, "100 GB written · 2.0 GB/s while writing · 200 GB lowest free · 2 slow windows · 1 pauses");
});

test("a fuse with the floor switched off says so", () => {
  const line = writeSummary({
    config: { min_free_bytes: null, slowdown_pause: false },
    bytes_written: 0,
    write_s: 0,
    baseline_bytes_per_s: 0,
    slowest_bytes_per_s: 0,
    slow_windows: 0,
    cooldowns: 0,
    paused_ms: 0,
    free_checks: 0,
    min_free_seen: 0,
    events: [],
  });
  assert.equal(line, "0 B written · free-space floor off");
});

test("the throttle part says when it engaged and the level range it chose", () => {
  assert.equal(throttleSummary(undefined), "");
  assert.equal(
    throttleSummary({ peak_bytes_per_s: 2 * 1024 ** 3, level_pct: 70, lowest_level_pct: 50, cycles: 12, throttled_s: 1440 }),
    "auto-throttle 24 min, 12 cycles, 50–70 % of 2.0 GB/s",
  );
  assert.equal(
    throttleSummary({ peak_bytes_per_s: 2 * 1024 ** 3, level_pct: 80, lowest_level_pct: 80, cycles: 0, throttled_s: 0 }),
    "auto-throttle ready (peak 2.0 GB/s, not needed)",
  );
});
