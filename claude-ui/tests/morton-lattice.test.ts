/**
 * File: claude-ui/tests/morton-lattice.test.ts
 * Purpose: Verifies MATH-3D-04 63-bit Morton encoding round-trips and bounded Mandelbulb lattice sampling.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { MAX_GRID_DIM, mortonDecode3d, mortonEncode3d, sampleMandelbulbGrid } from "../src/lib/mortonLattice";

test("mortonEncode3d/mortonDecode3d round-trip 21-bit coordinates accurately", () => {
  for (const [x, y, z] of [
    [0, 0, 0],
    [1, 2, 3],
    [1023, 2047, 511],
    [0x1fffff, 0x0a5555, 0x15aaaa],
  ] as const) {
    const code = mortonEncode3d(x, y, z);
    assert.deepEqual(mortonDecode3d(code), [x, y, z]);
  }
  assert.throws(() => mortonEncode3d(-1, 0, 0), RangeError);
  assert.throws(() => mortonEncode3d(0x200000, 0, 0), RangeError);
});

test("sampleMandelbulbGrid is Z-order sorted and enforces hard dim cap", () => {
  const s = sampleMandelbulbGrid(4, 8, 8);
  assert.equal(s.length, 64);
  for (let i = 1; i < s.length; i++) {
    assert.ok(s[i].morton >= s[i - 1].morton);
    assert.ok(s[i].escape >= 0 && s[i].escape <= 1);
  }
  const capped = sampleMandelbulbGrid(999, 8, 8);
  assert.equal(capped.length, MAX_GRID_DIM ** 3);
});
