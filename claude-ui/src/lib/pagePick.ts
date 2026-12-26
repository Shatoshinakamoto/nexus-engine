/**
 * File: claude-ui/src/lib/pagePick.ts
 * Purpose: SHP-7: pure helpers for pointing at a web page's picture: from the pointer to the page's pixels, the marked
 *          area, and what a press means. Used by components/develop/PagePicker.tsx.
 * Inputs: pointer places, the picture's box on the screen, the size the core gave. Outputs: whole pixels in the picture.
 * Security: results stay inside the picture; the core and `nexus-browse` check them again (CWE-20).
 * Dependencies: none.
 */

export interface Spot {
  x: number;
  y: number;
}
export interface Box extends Spot {
  w: number;
  h: number;
}

/** A pointer place as a pixel of the picture, kept inside it. */
export function spotAt(client: Spot, shown: { left: number; top: number; width: number; height: number }, size: { width: number; height: number }): Spot {
  const one = (at: number, from: number, len: number, max: number) => Math.min(max - 1, Math.max(0, Math.round(((at - from) / Math.max(1, len)) * max)));
  return { x: one(client.x, shown.left, shown.width, size.width), y: one(client.y, shown.top, shown.height, size.height) };
}

/** The area between two corners, in any order. */
export const boxOf = (a: Spot, b: Spot): Box => ({ x: Math.min(a.x, b.x), y: Math.min(a.y, b.y), w: Math.abs(a.x - b.x), h: Math.abs(a.y - b.y) });

/** A press that moved less than 6 pixels means the element there; a longer one marks an area. */
export function pressMeans(a: Spot, b: Spot): { op: "point"; x: number; y: number } | ({ op: "region" } & Box) {
  const box = boxOf(a, b);
  return box.w < 6 || box.h < 6 ? { op: "point", ...a } : { op: "region", ...box };
}

/** The cross of the keyboard after an arrow key (ten pixels, with Shift one); null for every other key. */
export function moveCross(at: Spot, key: string, fine: boolean, size: { width: number; height: number }): Spot | null {
  const d = fine ? 1 : 10;
  const by = { ArrowLeft: [-d, 0], ArrowRight: [d, 0], ArrowUp: [0, -d], ArrowDown: [0, d] }[key];
  return by ? { x: Math.min(size.width - 1, Math.max(0, at.x + by[0]!)), y: Math.min(size.height - 1, Math.max(0, at.y + by[1]!)) } : null;
}

/** A box as shares of the picture, for a mark that fits at every size. */
export const shareOf = (b: Box, size: { width: number; height: number }) => ({ left: `${(100 * b.x) / size.width}%`, top: `${(100 * b.y) / size.height}%`, width: `${(100 * b.w) / size.width}%`, height: `${(100 * b.h) / size.height}%` });
