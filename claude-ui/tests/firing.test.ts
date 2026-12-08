/**
 * File: claude-ui/tests/firing.test.ts
 * Purpose: Tests for the Runtime › Neural firing tab helpers (lib/firing.ts, fourth mode CAP-114) and its two
 *          endpoint rules (shared/endpoints.ts): the frame decoder against a golden frame that the runtime's own
 *          encoder produces byte for byte (crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs checks the same
 *          bytes), tamper / truncation / bad header refusal, the page shape check, the bounded scene and the 3D
 *          projection.
 * Security: hostile frames (flipped byte, cut short, wrong magic or version, inflated count, bad base64) must be
 *           refused whole; hostile cursors read as 0; a non-boolean capture switch is refused (CWE-20, CWE-345,
 *           CWE-400, CWE-915).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_POINTS, POINT_LIFE_MS, addToScene, b64ToBytes, decodeFiringFrame, emptyScene, parseFiringPage, project } from "../src/lib/firing";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

/** seq 9, dropped 2, events (0,3,1.5,0) (1,7,2.25,-0.5) (11,40,0.125,3): the runtime's `encode_firing_frame` output. */
export const GOLDEN_B64 = "TlhGVAEJAAAAAAAAAAIAAAAAAAAAAwAAAAAAAwAAAAAAwD8AAAAAAQAHAAAAAAAQQAAAAL8LACgAAAAAAAA+AABAQKN8XIIEh7Pi";

test("firing actions are runtime actions; neither needs a confirmation", () => {
  for (const a of ["firingRecent", "firingCapture"]) {
    assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a));
    assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a));
  }
});

test("golden frame decodes exactly", async () => {
  const f = await decodeFiringFrame(b64ToBytes(GOLDEN_B64));
  assert.equal(f.seq, 9);
  assert.equal(f.dropped, 2);
  assert.deepEqual(f.events, [
    { layer: 0, cell: 3, norm: 1.5, surprise: 0 },
    { layer: 1, cell: 7, norm: 2.25, surprise: -0.5 },
    { layer: 11, cell: 40, norm: 0.125, surprise: 3 },
  ]);
});

test("tampered, truncated and malformed frames are refused", async () => {
  const good = b64ToBytes(GOLDEN_B64);
  for (let i = 0; i < good.length; i++) {
    const bad = new Uint8Array(good);
    bad[i] ^= 0x01;
    await assert.rejects(decodeFiringFrame(bad), undefined, `flip at byte ${i}`);
  }
  await assert.rejects(decodeFiringFrame(good.subarray(0, good.length - 1)));
  await assert.rejects(decodeFiringFrame(new Uint8Array(10)));
  const inflated = new Uint8Array(good);
  new DataView(inflated.buffer).setUint32(21, 70_000, true);
  await assert.rejects(decodeFiringFrame(inflated), /length/);
  assert.throws(() => b64ToBytes("not base64!"));
  assert.throws(() => b64ToBytes("abc"));
  assert.throws(() => b64ToBytes("A".repeat(2_000_000)));
});

test("page answers are shape-checked", () => {
  const p = parseFiringPage({ enabled: true, frame: GOLDEN_B64, events: 3, last_id: 12, missed: 1, cell_size: 64, top_cells: 16, stats: { layers_seen: 4 } });
  assert.deepEqual(p, { enabled: true, frame: GOLDEN_B64, events: 3, last_id: 12, missed: 1, cell_size: 64, top_cells: 16, layers_seen: 4 });
  const h = parseFiringPage({ enabled: "yes", frame: 5, last_id: -3, missed: Number.NaN, stats: null });
  assert.equal(h.enabled, false);
  assert.equal(h.frame, "");
  assert.equal(h.last_id, 0);
  assert.equal(h.missed, 0);
  assert.equal(parseFiringPage(null).enabled, false);
  assert.equal(parseFiringPage([1, 2]).frame, "");
});

test("scene is bounded, fades and sizes the layout", () => {
  let s = emptyScene();
  const evs = Array.from({ length: MAX_POINTS + 100 }, (_, i) => ({ layer: i % 24, cell: i % 50, norm: 1 + (i % 7), surprise: 0 }));
  s = addToScene(s, evs, 1000);
  assert.equal(s.points.length, MAX_POINTS);
  assert.equal(s.maxLayer, 23);
  assert.equal(s.maxCell, 49);
  assert.equal(s.maxNorm, 7);
  s = addToScene(s, [], 1000 + POINT_LIFE_MS + 1);
  assert.equal(s.points.length, 0);
});

test("projection: inside the canvas, depth turns with the angle, surprise shifts the colour", () => {
  let s = emptyScene();
  s = addToScene(s, [{ layer: 0, cell: 0, norm: 1, surprise: 0 }, { layer: 9, cell: 5, norm: 4, surprise: 1 }], 0);
  const [a, b] = s.points;
  const pa = project(a, s, 0, 0, 800, 400);
  const pb = project(b, s, 0, 0, 800, 400);
  for (const p of [pa, pb]) {
    assert.ok(p.x > 0 && p.x < 800 && p.y > 0 && p.y < 400, JSON.stringify(p));
    assert.ok(p.alpha > 0 && p.alpha <= 1);
  }
  assert.ok(pb.depth > pa.depth, "the last layer is in front at angle 0");
  assert.ok(pb.r > pa.r, "stronger and nearer points are bigger");
  assert.ok(pb.hue < pa.hue, "surprising points shift from blue toward red");
  const turned = project(b, s, Math.PI, 0, 800, 400);
  assert.ok(turned.depth < 0, "half a turn moves the last layer to the back");
  assert.ok(project(a, s, 0, POINT_LIFE_MS, 800, 400).alpha === 0, "expired points are invisible");
});

test("endpoints: cursor clamps to 0, capture needs a boolean", () => {
  const r = (a: "firingRecent" | "firingCapture", b: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS, a, b);
  assert.deepEqual(r("firingRecent", { after: 42 }), { method: "GET", path: "/v1/nexus/telemetry/firing?after=42" });
  for (const after of [-1, 1.5, "9", 2 ** 53, null]) assert.equal(r("firingRecent", { after }).path, "/v1/nexus/telemetry/firing?after=0");
  assert.deepEqual(r("firingCapture", { enabled: true, path: "/etc/passwd" }), { method: "POST", path: "/v1/nexus/telemetry/firing/capture", body: { enabled: true } });
  for (const enabled of ["true", 1, null, undefined]) assert.throws(() => r("firingCapture", { enabled }), /Invalid enabled/);
});
