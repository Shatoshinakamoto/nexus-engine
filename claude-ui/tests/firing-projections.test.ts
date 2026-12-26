/**
 * File: claude-ui/tests/firing-projections.test.ts
 * Purpose: Unit tests for MATH-3D-02 projection modes (`ring`, `riemann`, `poincare`) in src/lib/firing.ts.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { emptyScene, project, type Scene, type ScenePoint } from "../src/lib/firing";

const sampleScene: Scene = {
  ...emptyScene(),
  maxLayer: 11,
  maxCell: 63,
  maxNorm: 4.0,
};

const samplePoints: ScenePoint[] = [
  { layer: 0, cell: 0, norm: 1.0, surprise: 0.1, born: 1000 },
  { layer: 5, cell: 17, norm: 2.5, surprise: 0.6, born: 1000 },
  { layer: 11, cell: 63, norm: 4.0, surprise: 1.0, born: 1000 },
];

test("all projection modes produce finite bounded screen positions", () => {
  for (const mode of ["ring", "riemann", "poincare"] as const) {
    for (const p of samplePoints) {
      const out = project(p, sampleScene, 0.7, 1100, 800, 420, mode);
      assert.ok(Number.isFinite(out.x) && Number.isFinite(out.y) && Number.isFinite(out.r) && Number.isFinite(out.depth), `${mode} non-finite`);
      assert.ok(out.x > 0 && out.x < 800 && out.y > 0 && out.y < 420, `${mode} clipped: ${out.x},${out.y}`);
      assert.ok(out.alpha >= 0 && out.alpha <= 1 && out.r >= 1, `${mode} bad alpha/r`);
    }
  }
});

test("riemann and poincare differ from default ring while default preserves ring", () => {
  const p = samplePoints[2];
  const d = project(p, sampleScene, 0.4, 1100, 800, 420);
  const ring = project(p, sampleScene, 0.4, 1100, 800, 420, "ring");
  const riemann = project(p, sampleScene, 0.4, 1100, 800, 420, "riemann");
  const poincare = project(p, sampleScene, 0.4, 1100, 800, 420, "poincare");
  assert.deepEqual(d, ring);
  assert.ok(Math.hypot(riemann.x - ring.x, riemann.y - ring.y) > 1);
  assert.ok(Math.hypot(poincare.x - ring.x, poincare.y - ring.y) > 1);
});
