/**
 * File: claude-ui/src/lib/mediaAssets.ts
 * Purpose: The logic behind Studio's list of stored files (LTX-D2): reads the runtime's output registry, sorts and searches
 *          it, and turns one file into something the page can show, make small, or hand to Chat.
 *          Manual: docs/features/studio-assets.md.
 * Inputs: runtime JSON (`/v1/nexus/production/outputs`) and one file as `{media_type, base64}` from the shell
 *         (`outputGet`).
 * Outputs: checked records and files for components/StudioAssets.tsx.
 * Security:
 *  - CWE-20: a record without a proper id, kind or time is left out; an id is the only thing sent back to the runtime.
 *  - CWE-200: file names and folders of this computer are never read from a record, so the page can't show them.
 *  - CWE-79 / CWE-94: pictures and sound go through the checks of lib/mediaStudio.ts (known type, strict base64, right first
 *    bytes); stored text is only ever shown as text.
 *  - CWE-400: at most 2,000 records, 20,000 characters of a text, and small pictures of 256 pixels in the list.
 * Dependencies: lib/mediaStudio.ts; the browser's own picture decoder and canvas.
 */

import { fitSize } from "./images";
import { readFile, type StudioFile } from "./mediaStudio";

/** What a stored file is, for the filter and the icon. */
export type AssetKind = "picture" | "clip" | "sound" | "text";

/** One stored file. Path-free: the runtime finds the file by its id. */
export interface Asset {
  id: string;
  kind: AssetKind;
  /** What the runtime calls it: `image`, `music`, `speech`, `transcript`, ... */
  media: string;
  model: string;
  engine: string;
  /** When it was made, in milliseconds. */
  made: number;
  sha256: string;
  /** The mark in the file carries this computer's signature. */
  signed: boolean;
}

/** The stored files and how many are set aside because a permission was withdrawn. */
export interface AssetList {
  assets: Asset[];
  setAside: number;
}

/** Record ids as the runtime writes them. */
export const OUTPUT_ID = /^out_[0-9a-f]{16}$/;
/** Longest side of a picture in the list, pixels. */
export const THUMB_SIDE = 256;
/** Files shown at once; "Show more" adds as many. */
export const ASSET_PAGE = 12;
const MAX_ASSETS = 2000;
const MAX_TEXT = 20_000;

function rec(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

const text = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");

/** The kind of a record; null for one the page has no way to show. */
function kindOf(media: string): AssetKind | null {
  if (media === "image") return "picture";
  if (media === "video") return "clip";
  if (["speech", "music", "audio", "sound"].includes(media)) return "sound";
  return ["text", "transcript"].includes(media) ? "text" : null;
}

/** Reads the runtime's list, newest first. Null when the answer is not a list. */
export function readAssets(data: unknown): AssetList | null {
  const d = rec(data);
  if (!Array.isArray(d.outputs)) return null;
  const assets: Asset[] = [];
  for (const o of d.outputs.slice(0, MAX_ASSETS).map(rec)) {
    const media = text(o.media, 40);
    const kind = kindOf(media);
    const made = Date.parse(text(o.created_utc, 40));
    if (typeof o.id !== "string" || !OUTPUT_ID.test(o.id) || !kind || !Number.isFinite(made)) continue;
    const sha = text(o.output_sha256, 64);
    assets.push({
      id: o.id,
      kind,
      media,
      model: text(o.model, 120),
      engine: text(o.backend, 120),
      made,
      sha256: /^[0-9a-f]{64}$/.test(sha) ? sha : "",
      signed: o.signed === true,
    });
  }
  assets.sort((a, b) => b.made - a.made || (a.id < b.id ? -1 : 1));
  return { assets, setAside: Array.isArray(d.quarantined) ? d.quarantined.length : 0 };
}

/** The files of one kind ("all" for every kind) whose model, engine, kind or id holds every typed word. */
export function searchAssets(assets: Asset[], kind: AssetKind | "all", query: string): Asset[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  return assets.filter((a) => {
    if (kind !== "all" && a.kind !== kind) return false;
    const hay = `${a.kind} ${a.media} ${a.model} ${a.engine} ${a.id}`.toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

/** One stored file, ready to show. */
export type AssetFile = StudioFile | { kind: "text"; text: string };

function bytesOf(base64: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
}

/** Reads the shell's `{media_type, base64}`; null for anything the page does not show. */
export function readAssetFile(data: unknown): AssetFile | null {
  const d = rec(data);
  if (d.media_type !== "text/plain") return readFile({ result: d });
  if (typeof d.base64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(d.base64)) return null;
  try {
    const all = new TextDecoder().decode(bytesOf(d.base64));
    return { kind: "text", text: all.length > MAX_TEXT ? `${all.slice(0, MAX_TEXT)}…` : all };
  } catch {
    return null;
  }
}

/** A picture's `data:` URL as a file for Chat's own picture intake. The name holds the record id and no path. */
export function pictureFile(id: string, src: string): File {
  const m = /^data:(image\/(?:png|gif));base64,([A-Za-z0-9+/]+={0,2})$/.exec(src);
  if (!m || !OUTPUT_ID.test(id)) throw new Error("This file is not a picture.");
  return new File([bytesOf(m[2])], `${id}.${m[1].slice(6)}`, { type: m[1] });
}

/**
 * A small copy of a picture for the list, so that the page does not hold every full picture.
 * @param src a checked `data:` URL of a PNG or GIF (a GIF gives its first frame).
 * @returns a `data:` URL, or null when the browser can't read the picture.
 */
export async function smallCopy(src: string): Promise<string | null> {
  try {
    const bitmap = await createImageBitmap(pictureFile("out_0000000000000000", src));
    const { w, h } = fitSize(bitmap.width, bitmap.height, THUMB_SIDE);
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    canvas.getContext("2d")?.drawImage(bitmap, 0, 0, w, h);
    bitmap.close();
    return canvas.toDataURL("image/png");
  } catch {
    return null;
  }
}
