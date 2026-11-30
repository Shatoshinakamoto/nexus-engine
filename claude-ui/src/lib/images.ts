/**
 * File: claude-ui/src/lib/images.ts
 * Purpose: turns a picture the person attached in Chat into what the native NEXUS vision runtime reads: a PNG,
 *          scaled so its longest side is at most 896 pixels (the SigLIP input size of Gemma 3), as base64. Before
 *          2026-11-30 the chat sent only the file names, so a vision model never saw the picture.
 * Inputs: a File chosen in the page's own file input (any browser-decodable picture: PNG, JPEG, WebP, GIF, BMP).
 * Outputs: { name, bytes, png } where png is base64 without a data: prefix.
 * Security:
 *  - The browser's own image decoder reads the file (createImageBitmap); no third-party parser. Files larger than
 *    25 MiB are refused before decoding, and the drawn canvas is bounded (896 px), so a huge picture cannot exhaust
 *    memory (CWE-400, CWE-409).
 *  - Re-encoding drops metadata such as EXIF location (CWE-359 privacy).
 *  - The shell checks the PNG signature and size caps again (claude-rust core/src/chat.rs), and the runtime decodes
 *    with its own bounded decoder.
 * Dependencies: browser canvas APIs only.
 */

/** Longest side of a sent picture, in pixels. */
export const MAX_IMAGE_SIDE = 896;
/** Largest picture file accepted for attaching. */
export const MAX_IMAGE_FILE_BYTES = 25 * 1024 * 1024;
/** Most pictures in one message (the runtime reads at most 8 per request). */
export const MAX_IMAGES_PER_MESSAGE = 4;

export interface AttachedImage {
  name: string;
  /** Size of the original file. */
  bytes: number;
  /** Base64 PNG, no data: prefix. */
  png: string;
}

/** Target size that keeps the aspect ratio and fits MAX_IMAGE_SIDE. */
export function fitSize(w: number, h: number, max = MAX_IMAGE_SIDE): { w: number; h: number } {
  if (!(w > 0 && h > 0)) throw new Error("The picture has no size.");
  const k = Math.min(1, max / Math.max(w, h));
  return { w: Math.max(1, Math.round(w * k)), h: Math.max(1, Math.round(h * k)) };
}

function blobToBase64(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onerror = () => reject(new Error("The picture could not be read."));
    r.onload = () => {
      const s = String(r.result ?? "");
      const comma = s.indexOf(",");
      resolve(comma >= 0 ? s.slice(comma + 1) : s);
    };
    r.readAsDataURL(blob);
  });
}

/**
 * Decodes, scales and re-encodes one picture as PNG.
 * @throws Error with a message for the person when the file is too big or not a picture.
 */
export async function toPngAttachment(file: File): Promise<AttachedImage> {
  if (file.size > MAX_IMAGE_FILE_BYTES) throw new Error(`${file.name} is larger than 25 MiB.`);
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error(`${file.name} is not a picture this app can read.`);
  }
  const { w, h } = fitSize(bitmap.width, bitmap.height);
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("The picture could not be prepared.");
  ctx.drawImage(bitmap, 0, 0, w, h);
  bitmap.close();
  const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
  if (!blob) throw new Error("The picture could not be prepared.");
  return { name: file.name.slice(0, 120), bytes: file.size, png: await blobToBase64(blob) };
}
