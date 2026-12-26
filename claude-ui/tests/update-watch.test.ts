/**
 * File: claude-ui/tests/update-watch.test.ts
 * @security Checks that the daily look for an update is off by default, needs both switches, and asks at most once a day
 *           (NIST SP 800-53 AC-21, CWE-770).
 * Purpose: unit tests of src/lib/updateWatch.ts. Inputs: a small in-memory store and a counting feed. Outputs: test results.
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { LOOK_EVERY_MS, dailyLookOn, lookDue, lookOnce, setDailyLook, type Store } from "../src/lib/updateWatch";
import type { UpdateCheck } from "../src/bridge/types";

const NOW = 1_800_000_000_000;

function memory(): Store {
  const m = new Map<string, string>();
  return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => void m.set(k, v) };
}

function feed(answer: UpdateCheck | Error) {
  const f = { asked: 0, check: async () => { f.asked += 1; if (answer instanceof Error) throw answer; return answer; } };
  return f;
}

const NEW: UpdateCheck = { ok: true, available: true, version: "9.9.9", current: "0.1.0", notes: "", date: null };

test("the daily look is off until it is turned on, and needs the update switch too", async () => {
  const store = memory();
  const f = feed(NEW);
  assert.equal(dailyLookOn(store), false);
  assert.equal(await lookOnce(true, f.check, NOW, store), null);
  setDailyLook(true, store);
  assert.equal(await lookOnce(false, f.check, NOW, store), null);
  assert.equal(f.asked, 0);
  assert.equal(await lookOnce(true, f.check, NOW, store), "9.9.9");
  setDailyLook(false, store);
  assert.equal(await lookOnce(true, f.check, NOW + 2 * LOOK_EVERY_MS, store), null);
  assert.equal(f.asked, 1);
});

test("the feed is asked once a day, also when it fails", async () => {
  const store = memory();
  setDailyLook(true, store);
  const down = feed(new Error("no network"));
  assert.equal(await lookOnce(true, down.check, NOW, store), null);
  assert.equal(await lookOnce(true, down.check, NOW + LOOK_EVERY_MS - 1, store), null);
  assert.equal(down.asked, 1);
  const refused = feed({ ok: false, error: "Update checks are turned off", code: "E_PRIVACY_LOCK" });
  assert.equal(await lookOnce(true, refused.check, NOW + LOOK_EVERY_MS, store), null);
  assert.equal(refused.asked, 1);
});

test("two turns at the same moment ask once", async () => {
  const store = memory();
  setDailyLook(true, store);
  const f = feed(NEW);
  assert.deepEqual(await Promise.all([lookOnce(true, f.check, NOW, store), lookOnce(true, f.check, NOW, store)]), ["9.9.9", null]);
  assert.equal(f.asked, 1);
});

test("a stored time that cannot be true does not stop the look", () => {
  assert.equal(lookDue(NOW, null), true);
  for (const bad of ["", "yesterday", "-5", "1e3", "9".repeat(40)]) assert.equal(lookDue(NOW, bad), true, bad);
  assert.equal(lookDue(NOW, String(NOW + 1)), true, "the clock was set back");
  assert.equal(lookDue(NOW, String(NOW)), false);
  assert.equal(lookDue(NOW, String(NOW - LOOK_EVERY_MS)), true);
});

test("without storage, or with one that refuses, nothing is asked", async () => {
  const f = feed(NEW);
  assert.equal(await lookOnce(true, f.check, NOW, null), null);
  const broken: Store = { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); } };
  setDailyLook(true, broken);
  assert.equal(dailyLookOn(broken), false);
  const full: Store = { getItem: (k) => (k.endsWith("daily") ? "1" : null), setItem: () => { throw new Error("full"); } };
  assert.equal(await lookOnce(true, f.check, NOW, full), null, "the time cannot be noted");
  assert.equal(f.asked, 0);
});
