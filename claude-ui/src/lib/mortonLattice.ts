/**
 * File: claude-ui/src/lib/mortonLattice.ts
 * Purpose: Section A-4 / MATH-3D-04 — exact 63-bit 3D Morton (Z-order) encoder/decoder matching
 *          `crates/nexus-bench/src/hyperbolic_3d.rs` bit-for-bit via `BigInt`, plus a bounded
 *          frame-budget-safe Mandelbulb escape-density sampler (`<= 16^3` points, `CCR-1`/`CCR-5`)
 *          for `SiteVisualLab` / Connectome Lab shader overlays.
 * Security: strict finite/range checks (`CWE-20`, `CWE-400`); hard caps grid dimension and iterations.
 */

const MASK_21 = 0x1fffffn;
const M0 = 0x001f00000000ffffn;
const M1 = 0x001f0000ff0000ffn;
const M2 = 0x100f00f00f00f00fn;
const M3 = 0x10c30c30c30c30c3n;
const M4 = 0x1249249249249249n;

export const MAX_GRID_DIM = 16;
export const MAX_MANDELBULB_ITERS = 64;

function splitBy3(x: number): bigint {
  if (!Number.isInteger(x) || x < 0 || x > 0x1fffff) {
    throw new RangeError("coordinate must be an integer in 0..2097151");
  }
  let v = BigInt(x) & MASK_21;
  v = (v | (v << 32n)) & M0;
  v = (v | (v << 16n)) & M1;
  v = (v | (v << 8n)) & M2;
  v = (v | (v << 4n)) & M3;
  return (v | (v << 2n)) & M4;
}

function compactBy3(code: bigint): number {
  let v = code & M4;
  v = (v ^ (v >> 2n)) & M3;
  v = (v ^ (v >> 4n)) & M2;
  v = (v ^ (v >> 8n)) & M1;
  v = (v ^ (v >> 16n)) & M0;
  return Number((v ^ (v >> 32n)) & MASK_21);
}

/** Encodes 21-bit `(x, y, z)` coordinates into a 63-bit Z-order Morton code. */
export function mortonEncode3d(x: number, y: number, z: number): bigint {
  return splitBy3(x) | (splitBy3(y) << 1n) | (splitBy3(z) << 2n);
}

/** Decodes a 63-bit Morton code back into `[x, y, z]`. */
export function mortonDecode3d(code: bigint): [number, number, number] {
  return [compactBy3(code), compactBy3(code >> 1n), compactBy3(code >> 2n)];
}

export interface LatticeSample {
  x: number;
  y: number;
  z: number;
  morton: bigint;
  /** Normalized escape fraction in [0, 1] (0 = interior, 1 = escaped immediately). */
  escape: number;
}

/**
 * Generates a bounded Z-order sorted Mandelbulb density lattice for lightweight
 * WebGL/Canvas rendering without blocking the foreground UI thread (`CCR-1`).
 */
export function sampleMandelbulbGrid(dim = 8, power = 8, maxIter = 16): LatticeSample[] {
  const n = Math.min(Math.max(2, Math.trunc(dim)), MAX_GRID_DIM);
  const p = Number.isFinite(power) ? Math.min(Math.max(2, power), 16) : 8;
  const iters = Math.min(Math.max(1, Math.trunc(maxIter)), MAX_MANDELBULB_ITERS);
  const samples: LatticeSample[] = [];
  for (let zi = 0; zi < n; zi++) {
    const cz = (zi / (n - 1)) * 2.4 - 1.2;
    for (let yi = 0; yi < n; yi++) {
      const cy = (yi / (n - 1)) * 2.4 - 1.2;
      for (let xi = 0; xi < n; xi++) {
        const cx = (xi / (n - 1)) * 2.4 - 1.2;
        let x = cx;
        let y = cy;
        let z = cz;
        let escapedAt = iters;
        for (let i = 0; i < iters; i++) {
          const r = Math.sqrt(x * x + y * y + z * z);
          if (r > 2) {
            escapedAt = i;
            break;
          }
          if (r < 1e-12) continue;
          const theta = Math.acos(Math.min(1, Math.max(-1, z / r))) * p;
          const phi = Math.atan2(y, x) * p;
          const zr = Math.pow(r, p);
          x = zr * Math.sin(theta) * Math.cos(phi) + cx;
          y = zr * Math.sin(theta) * Math.sin(phi) + cy;
          z = zr * Math.cos(theta) + cz;
        }
        samples.push({
          x: cx,
          y: cy,
          z: cz,
          morton: mortonEncode3d(xi, yi, zi),
          escape: 1 - escapedAt / iters,
        });
      }
    }
  }
  samples.sort((a, b) => (a.morton < b.morton ? -1 : a.morton > b.morton ? 1 : 0));
  return samples;
}
