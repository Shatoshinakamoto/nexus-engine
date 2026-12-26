/**
 * File: claude-ui/src/lib/firing.ts
 * Purpose: Pure helpers for the desktop Runtime › Neural firing tab (fourth mode CAP-114, "Live 3D Neural Firing
 *          Telemetry"): decode the runtime's checksummed `NXFT` firing frames, check the page answer of
 *          `GET /v1/nexus/telemetry/firing`, keep a bounded scene of fading firing points, and project them into a
 *          slowly turning 3D view (layers along the depth axis, each layer's cells on a ring).
 * Inputs: runtime answers (untrusted JSON and base64 that already passed the shell's size caps).
 * Outputs: typed events, scene points, 2D screen positions. No I/O apart from WebCrypto's SHA-256.
 * Security:
 *  - Frames are checked exactly like the runtime's decoder (fourth_mode_iii_v_closure.rs `decode_firing_frame`):
 *    magic "NXFT", version 1, event count <= MAX_FRAME_EVENTS, exact length, and the 8-byte SHA-256 tag; a frame
 *    that fails any check is dropped whole (CWE-20, CWE-345).
 *  - Base64 is decoded with a strict alphabet check and a size cap before any allocation (CWE-400).
 *  - Non-finite numbers are dropped; the scene keeps at most MAX_POINTS points (CWE-400).
 *  - Events carry layer and cell numbers and two floats only: no prompt text or token ids (CWE-200).
 * Dependencies: none (WebCrypto `crypto.subtle`, present in the desktop webview and in Node 20+).
 */

/** Frame magic: "NXFT". */
const MAGIC = [0x4e, 0x58, 0x46, 0x54];
/** Most events one frame may carry (runtime MAX_FRAME_EVENTS). */
export const MAX_FRAME_EVENTS = 65_536;
/** Largest base64 text accepted: one full frame. */
export const MAX_FRAME_B64 = Math.ceil(((25 + MAX_FRAME_EVENTS * 14 + 8) / 3) * 4) + 4;
/** Most points the scene keeps. */
export const MAX_POINTS = 4096;
/** How long a firing point stays visible, in milliseconds. */
export const POINT_LIFE_MS = 1200;

/** One firing event: (layer, cell, activation norm, surprise). */
export interface FiringEvent {
  layer: number;
  cell: number;
  norm: number;
  surprise: number;
}

/** A decoded frame. */
export interface FiringFrame {
  seq: number;
  dropped: number;
  events: FiringEvent[];
}

/** The page answer of `GET /v1/nexus/telemetry/firing`, shape-checked. */
export interface FiringPage {
  enabled: boolean;
  frame: string;
  events: number;
  last_id: number;
  missed: number;
  cell_size: number;
  top_cells: number;
  layers_seen: number;
}

const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** Strict base64 to bytes. Throws on a bad alphabet, bad length or an oversize text. */
export function b64ToBytes(s: string): Uint8Array {
  if (typeof s !== "string" || s.length > MAX_FRAME_B64 || s.length % 4 !== 0 || !B64.test(s)) throw new Error("bad base64");
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Little-endian u64 at `off`, as a safe JavaScript number. */
function u64(dv: DataView, off: number): number {
  // Frames count events since the runtime started: far below 2^53, but clamp so a hostile value stays a number.
  const lo = dv.getUint32(off, true);
  const hi = dv.getUint32(off + 4, true);
  return Math.min(hi * 2 ** 32 + lo, Number.MAX_SAFE_INTEGER);
}

/**
 * Decodes and checks one `NXFT` frame. Throws on any failed check (the caller drops the frame).
 * Layout: magic(4) version(1) seq u64 dropped u64 count u32, then count × (layer u16, cell u32, norm f32,
 * surprise f32), then the first 8 bytes of SHA-256 over everything before it. All little-endian.
 */
export async function decodeFiringFrame(b: Uint8Array): Promise<FiringFrame> {
  if (b.length < 33 || MAGIC.some((m, i) => b[i] !== m) || b[4] !== 1) throw new Error("bad frame header");
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const count = dv.getUint32(21, true);
  if (count > MAX_FRAME_EVENTS || b.length !== 25 + count * 14 + 8) throw new Error("bad frame length");
  // Copy into a fresh ArrayBuffer-backed array (WebCrypto takes no SharedArrayBuffer views).
  const body = new Uint8Array(b.subarray(0, b.length - 8));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
  for (let i = 0; i < 8; i++) if (digest[i] !== b[b.length - 8 + i]) throw new Error("frame checksum mismatch");
  const events: FiringEvent[] = [];
  for (let i = 0; i < count; i++) {
    const o = 25 + i * 14;
    const ev = { layer: dv.getUint16(o, true), cell: dv.getUint32(o + 2, true), norm: dv.getFloat32(o + 6, true), surprise: dv.getFloat32(o + 10, true) };
    if (Number.isFinite(ev.norm) && Number.isFinite(ev.surprise)) events.push(ev);
  }
  return { seq: u64(dv, 5), dropped: u64(dv, 13), events };
}

const num = (v: unknown, d = 0): number => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : d);

/** Shape-checks the page answer; anything malformed reads as an empty, disabled page. */
export function parseFiringPage(data: unknown): FiringPage {
  const o = data !== null && typeof data === "object" && !Array.isArray(data) ? (data as Record<string, unknown>) : {};
  const stats = o.stats !== null && typeof o.stats === "object" ? (o.stats as Record<string, unknown>) : {};
  return {
    enabled: o.enabled === true,
    frame: typeof o.frame === "string" ? o.frame : "",
    events: num(o.events),
    last_id: num(o.last_id),
    missed: num(o.missed),
    cell_size: num(o.cell_size, 64),
    top_cells: num(o.top_cells, 16),
    layers_seen: num(stats.layers_seen),
  };
}

/** A point of the scene: an event plus when it arrived. */
export interface ScenePoint extends FiringEvent {
  born: number;
}

/** The scene: fading points plus the largest layer and cell seen (they size the 3D layout). */
export interface Scene {
  points: ScenePoint[];
  maxLayer: number;
  maxCell: number;
  maxNorm: number;
}

export const emptyScene = (): Scene => ({ points: [], maxLayer: 0, maxCell: 0, maxNorm: 1e-6 });

/** Adds a frame's events at time `now`, drops expired points, keeps at most MAX_POINTS (newest win). */
export function addToScene(s: Scene, events: FiringEvent[], now: number): Scene {
  const alive = s.points.filter((p) => now - p.born < POINT_LIFE_MS);
  for (const e of events) alive.push({ ...e, born: now });
  const points = alive.length > MAX_POINTS ? alive.slice(alive.length - MAX_POINTS) : alive;
  let { maxLayer, maxCell, maxNorm } = s;
  for (const e of events) {
    maxLayer = Math.max(maxLayer, e.layer);
    maxCell = Math.max(maxCell, e.cell);
    maxNorm = Math.max(maxNorm, e.norm);
  }
  return { points, maxLayer, maxCell, maxNorm };
}

/** A point on screen: position, radius, brightness 0..1 and hue (blue = usual, orange/red = surprising). */
export interface Projected {
  x: number;
  y: number;
  r: number;
  alpha: number;
  hue: number;
  depth: number;
}

/** Projection geometry for the 3D firing canvas (MATH-3D-02). */
export type ProjectionMode = "ring" | "riemann" | "poincare";

/**
 * Places a point in 3D and projects it to a `w` × `h` canvas.
 * - `ring` (default): layers along depth, cells on a ring.
 * - `riemann`: inverse stereographic projection onto the unit Riemann sphere S^2.
 * - `poincare`: hyperbolic Poincare-ball radial hierarchy (depth maps toward the boundary).
 */
export function project(p: ScenePoint, s: Scene, angle: number, now: number, w: number, h: number, mode: ProjectionMode = "ring"): Projected {
  const layers = s.maxLayer + 1;
  const cells = s.maxCell + 1;
  const layerT = layers > 1 ? p.layer / (layers - 1) : 0.5;
  const theta = (p.cell / cells) * Math.PI * 2;
  const strength = Math.max(0, Math.min(1, p.norm / s.maxNorm));
  let x0: number;
  let y0: number;
  let z0: number;
  if (mode === "riemann") {
    // Map (layer, cell) onto complex plane z = u + i*v, then stereographically onto S^2.
    const rad = 0.35 + layerT * 1.9 + strength * 0.25;
    const u = Math.cos(theta) * rad;
    const v = Math.sin(theta) * rad;
    const denom = 1 + u * u + v * v;
    x0 = ((2 * u) / denom) * 0.85;
    y0 = ((2 * v) / denom) * 0.85;
    z0 = ((u * u + v * v - 1) / denom) * 0.85;
  } else if (mode === "poincare") {
    // Conformal Poincare-disk hierarchy lifted slightly along Y by strength (clamped inside unit ball).
    const r = Math.min(0.92, Math.tanh(0.35 + layerT * 1.25));
    x0 = Math.cos(theta) * r * 0.9;
    z0 = Math.sin(theta) * r * 0.9;
    y0 = (strength - 0.5) * 0.55;
  } else {
    z0 = layers > 1 ? layerT * 2 - 1 : 0; // -1..1 along the model depth
    const ring = 0.55;
    x0 = Math.cos(theta) * ring;
    y0 = Math.sin(theta) * ring;
  }
  // Turn around the vertical (y) axis.
  const x = x0 * Math.cos(angle) + z0 * Math.sin(angle);
  const z = -x0 * Math.sin(angle) + z0 * Math.cos(angle);
  const cam = 3.2;
  const f = Math.min(w, h) * 0.9;
  const persp = f / (cam - z);
  const age = Math.max(0, Math.min(1, (now - p.born) / POINT_LIFE_MS));
  const hue = 210 - Math.max(0, Math.min(1, p.surprise)) * 190;
  return { x: w / 2 + x * persp, y: h / 2 - y0 * persp, r: Math.max(1, (1.5 + strength * 5) * (persp / f) * 3), alpha: (1 - age) * (0.25 + 0.75 * strength), hue, depth: z };
}
