/**
 * File: claude-ui/src/lib/photos.ts
 * Purpose: Pictures from outside NEXUS (roadmap UIX-14, UIX-23): makes a chosen photo small enough to send to the runtime
 *          on this computer, the consent records that a change of such a photo needs, and the text read from a scan.
 * Inputs: a file the person picked; `mediaConsents` and `ocrRead` runtime answers. Outputs: checked values for the screens.
 * Security:
 *  - The photo is decoded by the browser and drawn again as a new JPEG, so hidden data such as the place it was taken
 *    stays behind (CWE-200), and its size and pixels are limited before and after (CWE-400). Nothing leaves the computer.
 *  - Record ids come from the system's random source (CWE-330). The runtime decides whether a record is valid
 *    (CWE-862, UNX-SR-22); the checks here only say earlier, in plain words, what is missing.
 * Dependencies: the browser's createImageBitmap and canvas (no blob: address, so the page's CSP stays as it is).
 */

const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const str = (v: unknown, max: number): string => (typeof v === "string" ? v.slice(0, max) : "");

/** What the file window offers. */
export const PHOTO_TYPES = "image/png,image/jpeg,image/webp";
/** Largest file that is opened. */
export const MAX_PHOTO_BYTES = 40 * 1024 * 1024;
/** Most base64 characters of a photo to change: with the words it stays inside one 256 KiB runtime call. */
export const CHANGE_CHARS = 200_000;
/** Most base64 characters of a scan to read: it stays inside the 4 MiB that the runtime takes for this route. */
export const SCAN_CHARS = 4_000_000;

/** A photo that is ready to send and to show. */
export interface Photo {
  name: string;
  base64: string;
  width: number;
  height: number;
}

export const photoSrc = (p: Photo): string => `data:image/jpeg;base64,${p.base64}`;

/** The size that fits `most` on its longer side, never enlarged and never zero. */
export function fit(w: number, h: number, most: number): { width: number; height: number } {
  const k = Math.min(1, most / Math.max(w, h));
  return { width: Math.max(1, Math.round(w * k)), height: Math.max(1, Math.round(h * k)) };
}

/** What is wrong with a chosen file before it is opened, or `null`. */
export function photoProblem(f: { type: string; size: number }): string | null {
  if (!PHOTO_TYPES.split(",").includes(f.type)) return "Choose a PNG, JPEG or WebP picture.";
  if (f.size > MAX_PHOTO_BYTES) return "That picture is larger than 40 MB.";
  return f.size === 0 ? "That file is empty." : null;
}

/**
 * Opens a picture and draws it again as a JPEG.
 * @param side Longest side in pixels. @param chars Most base64 characters of the result.
 * @throws Error with a sentence for the person.
 */
export async function openPhoto(f: File, side: number, chars: number): Promise<Photo> {
  const problem = photoProblem(f);
  if (problem) throw new Error(problem);
  const picture = await createImageBitmap(f).catch(() => {
    throw new Error("That picture could not be opened. It may be damaged.");
  });
  try {
    let most = side;
    // Lower quality first, then fewer pixels, until it fits.
    for (let round = 0; round < 6; round++, most = Math.round(most * 0.75)) {
      const { width, height } = fit(picture.width, picture.height, most);
      const canvas = document.createElement("canvas");
      canvas.width = width;
      canvas.height = height;
      const g = canvas.getContext("2d");
      if (!g) break;
      // JPEG has no see-through pixels; white is what a page would show.
      g.fillStyle = "#fff";
      g.fillRect(0, 0, width, height);
      g.drawImage(picture, 0, 0, width, height);
      for (const quality of [0.92, 0.8, 0.65]) {
        const url = canvas.toDataURL("image/jpeg", quality);
        const base64 = url.slice(url.indexOf(",") + 1);
        if (url.startsWith("data:image/jpeg;base64,") && base64.length <= chars) return { name: f.name.slice(0, 120), base64, width, height };
      }
    }
  } finally {
    picture.close();
  }
  throw new Error("That picture could not be made small enough.");
}

// ---------------------------------------------------------------------------------------------------------------------
// Consent records
// ---------------------------------------------------------------------------------------------------------------------

/** One consent on file in the runtime. */
export interface Consent {
  id: string;
  subject: string;
  purpose: string;
  date: string;
}

/** A new record as it is typed. */
export interface NewConsent {
  subject: string;
  purpose: string;
  date: string;
  written: boolean;
}

/** Ready-made purposes; any other words can be typed. */
export const PURPOSES = ["Change this picture for private use", "Change this picture to share it with others", "Change this picture for work"];

/** Today as YYYY-MM-DD on this computer. */
export const today = (d = new Date()): string => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

/** The picture consents that still count, newest first. */
export function readConsents(v: unknown): Consent[] {
  const list = obj(v).records;
  return (Array.isArray(list) ? list : [])
    .slice(0, 256)
    .map(obj)
    .filter((r) => typeof r.id === "string" && /^consent-[0-9a-f]{32}$/i.test(r.id) && r.scope === "face-identity" && r.written === true && r.revoked !== true)
    .map((r) => ({ id: String(r.id), subject: str(r.subject, 128), purpose: str(r.purpose, 512), date: str(r.granted_date, 10) }))
    .reverse();
}

/** What is missing in a new record, or `null`. The limits are the runtime's (media_safeguards.rs). */
export function consentProblem(c: NewConsent, now = today()): string | null {
  const plain = (s: string, max: number) => s.trim() !== "" && [...s.trim()].length <= max && !/\p{Cc}/u.test(s);
  if (!plain(c.subject, 128)) return "Say who agreed, in up to 128 characters.";
  if (!plain(c.purpose, 512)) return "Say what they agreed to, in up to 512 characters.";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(c.date) || Number.isNaN(Date.parse(c.date))) return "Choose the date on which they agreed.";
  if (c.date > now) return "The date is in the future.";
  return c.written ? null : "The consent must be in writing.";
}

/** The `mediaConsentAdd` body with a fresh id. */
export function consentBody(c: NewConsent): Record<string, unknown> & { id: string } {
  // SECURITY: the id is unguessable and says nothing about the person; only it is written into a finished picture (CWE-330).
  const id = `consent-${[...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
  return { id, subject: c.subject.trim(), purpose: c.purpose.trim(), granted_date: c.date, written: c.written };
}

/** The reason in a runtime answer that says no with `ok: false`, or `null` when it said yes. */
export function refusal(v: unknown): string | null {
  const o = obj(v);
  return o.ok === true ? null : str(o.refused, 200) || "The runtime refused it.";
}

// ---------------------------------------------------------------------------------------------------------------------
// Text from a picture
// ---------------------------------------------------------------------------------------------------------------------

/** The text of one scan. */
export interface ScanText {
  text: string;
  lines: number;
  model: string;
  cut: boolean;
}

/** Reads an `ocrRead` answer; `null` when it is not one. */
export function readScan(v: unknown): ScanText | null {
  const o = obj(v);
  if (o.ok !== true || typeof o.text !== "string") return null;
  return { text: o.text.slice(0, 200_000), lines: Array.isArray(o.lines) ? o.lines.length : 0, model: str(o.model, 128), cut: o.truncated === true };
}

/** A plain sentence for the runtime's fixed refusal codes. */
export function scanProblem(error: string): string {
  if (error.includes("ocr-model-not-found")) return "The model for this is not there yet. Studio › Models for Studio › Text has it.";
  if (error.includes("image-invalid")) return "The runtime could not open that picture.";
  return error;
}
