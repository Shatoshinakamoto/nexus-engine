/**
 * File: claude-ui/tests/barge-in.test.ts
 * Purpose: Unit tests for lib/bargeIn.ts (plan OGEC-14): the speech onset detector stays quiet on room noise, clicks
 *          and short bursts, fires once on sustained speech, learns a steady hum, and ignores invalid levels.
 * Security: hostile inputs (NaN, negative, Infinity levels) must never trigger or break the detector (CWE-20).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_ONSET, rms, SpeechOnset } from "../src/lib/bargeIn.ts";

const feed = (d: SpeechOnset, levels: number[]) => levels.map((l) => d.push(l));

test("rms of a frame", () => {
  assert.equal(rms([]), 0);
  assert.equal(rms([0.5, -0.5, 0.5, -0.5]), 0.5);
});

test("sustained speech fires exactly once after the hold time", () => {
  const d = new SpeechOnset();
  const fires = feed(d, [...Array(20).fill(0.005), ...Array(10).fill(0.2), ...Array(10).fill(0.2)]);
  const at = fires.indexOf(true);
  assert.equal(at, 20 + DEFAULT_ONSET.holdFrames - 1);
  assert.equal(fires.filter(Boolean).length, 1);
});

test("clicks, short bursts and quiet rooms do not fire", () => {
  const d = new SpeechOnset();
  const burst = [0.3, 0.3, 0.3, 0.005, 0.005];
  const fires = feed(d, [...Array(20).fill(0.001), ...burst, ...burst, ...burst, 0.5, ...Array(30).fill(0.015)]);
  assert.ok(!fires.some(Boolean));
});

test("a steady hum is learned; speech above it still fires", () => {
  const d = new SpeechOnset();
  assert.ok(!feed(d, Array(200).fill(0.05)).some(Boolean));
  assert.ok(feed(d, Array(10).fill(0.4)).some(Boolean));
});

test("invalid levels are ignored", () => {
  const d = new SpeechOnset();
  feed(d, Array(20).fill(0.005));
  assert.ok(!feed(d, [NaN, -1, Infinity, NaN, NaN, NaN, NaN, NaN]).some(Boolean));
});
