/**
 * File: claude-ui/src/lib/gallery.ts
 * Purpose: Pictures and the gallery (roadmap UIX-14, UIX-15) without any screen: the picture form, its checks and its
 *          request body; reading the runtime's options and gallery answers; and the settings a finished picture, clip or
 *          text was made with, so a person can use them again.
 * Inputs: form values; runtime answers (`imageOptions`, `galleryList`, `galleryItem`, `galleryVerify`); localStorage.
 * Outputs: request bodies with documented fields only; checked records; plain sentences for problems.
 * Security:
 *  - The runtime never stores a prompt (UNX-SR-22), so the settings are kept only in this window's own storage, by
 *    output id, at most MAX_MADE entries, and one button clears them. They hold what the person typed, never a file.
 *  - Runtime answers and stored settings are read field by field with type and range checks (CWE-20, CWE-502); lists are
 *    capped (CWE-400). A picture becomes a `data:` URL only from strict base64 with the PNG or GIF signature (CWE-79).
 *  - Values are checked here to help the person; the runtime checks all of them again (defence in depth).
 * Dependencies: lib/desktopTasks.ts (number checks).
 */

import { intIn, numIn, type ImageDecode } from "./desktopTasks";

export type PictureTask = "create" | "change" | "instruct";

/** The picture form, as typed. Empty text means "the usual value". */
export interface PictureForm {
  task: PictureTask;
  prompt: string;
  side: number;
  decode: ImageDecode;
  steps: string;
  seed: string;
  /** The gallery picture to start from (`change`, `instruct`). */
  from: string;
  strength: string;
  avoid: string;
  guidance: string;
  keep: string;
  sampler: string;
  adapters: { name: string; weight: string }[];
}

export const NEW_PICTURE: PictureForm = {
  task: "create",
  prompt: "a lighthouse on a cliff at sunset, oil painting",
  side: 512,
  decode: "preview",
  steps: "",
  seed: "",
  from: "",
  strength: "0.6",
  avoid: "",
  guidance: "",
  keep: "1.5",
  sampler: "",
  adapters: [],
};

/** What this computer can make (`GET /v1/nexus/image/options`). */
export interface PictureOptions {
  turbo: boolean;
  preview: boolean;
  multistep: boolean;
  instruct: boolean;
  safetyCheck: boolean;
  adapters: { name: string; bytes: number }[];
  samplers: string[];
  turboSteps: number;
  steps: number;
  guidance: number;
  keep: number;
  maxAdapters: number;
}

const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown, max = 200): string => (typeof v === "string" ? v.slice(0, max) : "");
const num = (v: unknown, or: number): number => (typeof v === "number" && Number.isFinite(v) ? v : or);

export const isOutputId = (id: unknown): id is string => typeof id === "string" && /^out_[0-9a-f]{16}$/.test(id);

/** Reads the options answer; missing limits get the runtime's own values. */
export function readOptions(v: unknown): PictureOptions {
  const m = obj(obj(v).models);
  const l = obj(obj(v).limits);
  return {
    turbo: m.turbo === true,
    preview: m.preview === true,
    multistep: m.multistep === true,
    instruct: m.instruct === true,
    safetyCheck: m.safety_check === true,
    adapters: arr(obj(v).adapters)
      .map((a) => ({ name: str(obj(a).name, 128), bytes: num(obj(a).bytes, 0) }))
      .filter((a) => a.name)
      .slice(0, 200),
    samplers: arr(obj(v).samplers)
      .map((s) => str(s, 32))
      .filter(Boolean)
      .slice(0, 16),
    turboSteps: num(l.turbo_steps, 8),
    steps: num(l.steps, 100),
    guidance: num(l.guidance, 20),
    keep: num(l.picture_guidance, 5),
    maxAdapters: num(l.adapters, 8),
  };
}

/** True when a new picture needs the detailed (multi-step) model instead of the fast one (runtime `wants_multistep`). */
export function needsDetailed(f: PictureForm, turboSteps: number): boolean {
  if (f.task !== "create") return false;
  return Number(f.steps) > turboSteps || Number(f.guidance) > 1 || f.avoid.trim() !== "" || f.sampler !== "" || f.adapters.length > 0;
}

/** A photo from outside the gallery, used instead of `form.from`. Not part of the form, so it is never remembered. */
export interface Outside {
  base64: string;
  consentId: string;
}

/**
 * A plain sentence that says what to correct, or `null` when the form can be sent. `o` is null while it is not known.
 * @param outside The photo to start from when it is not one from the gallery.
 */
export function pictureProblem(f: PictureForm, o: PictureOptions | null, outside?: Outside | null): string | null {
  if (!f.prompt.trim() || f.prompt.length > 2000) return f.task === "instruct" ? "Say what to change in 1 to 2000 characters." : "Describe the picture in 1 to 2000 characters.";
  if (f.task !== "create" && outside) {
    if (!outside.base64) return "Choose the photo to start from.";
    if (!outside.consentId) return "Choose or record the consent for this photo.";
  } else if (f.task !== "create" && !isOutputId(f.from)) return "Choose the picture to start from.";
  const detailed = needsDetailed(f, o?.turboSteps ?? 8);
  const most = f.task === "change" ? (o?.turboSteps ?? 8) : (o?.steps ?? 100);
  if (f.steps.trim() && intIn(f.steps, 1, most) === null) return `Steps is a whole number from 1 to ${most}.`;
  if (f.seed.trim() && !/^\d{1,15}$/.test(f.seed.trim())) return "The seed is a whole number, or empty for a new one.";
  if (f.task === "change" && numIn(f.strength, 0.05, 1) === null) return "How much to change is a number from 0.05 to 1.";
  if (f.task === "instruct" && numIn(f.keep, 1, o?.keep ?? 5) === null) return `How much to keep is a number from 1 to ${o?.keep ?? 5}.`;
  if (f.task !== "change") {
    if (f.guidance.trim() && numIn(f.guidance, 1, o?.guidance ?? 20) === null) return `How closely to follow the words is a number from 1 to ${o?.guidance ?? 20}.`;
    if (f.avoid.length > 2000) return "What to avoid is at most 2000 characters.";
  }
  if (f.adapters.length > (o?.maxAdapters ?? 8)) return `Use at most ${o?.maxAdapters ?? 8} style add-ons.`;
  if (f.task === "create" && f.adapters.some((a) => numIn(a.weight, 0, 2) === null)) return "A style add-on's strength is a number from 0 to 2.";
  if (o) {
    if (f.task === "instruct" && !o.instruct) return "Changing a picture with words needs the edit model (instruct-pix2pix), which is not installed.";
    if (f.task === "change" && !o.turbo) return "Changing a picture needs sd-turbo, which is not installed.";
    if (detailed && !o.multistep) return "These settings need the detailed picture model (Stable Diffusion 2), which is not installed. Use fewer steps and clear the advanced settings.";
  }
  return null;
}

/**
 * The `imageStart` body: only the fields the chosen task can use, so the runtime never has to refuse a left-over value.
 * @param seed Used instead of the typed seed ("same picture again").
 * @param outside The photo to start from when it is not one from the gallery.
 */
export function pictureBody(f: PictureForm, o: PictureOptions | null, seed?: number, outside?: Outside | null): Record<string, unknown> {
  const detailed = needsDetailed(f, o?.turboSteps ?? 8);
  const body: Record<string, unknown> = {
    prompt: f.prompt,
    width: f.side,
    height: f.side,
    // Only the fast model has the quick preview; the others always decode in full.
    decode: f.task === "instruct" || detailed ? "full" : f.decode,
  };
  if (f.steps.trim()) body.steps = Number(f.steps.trim());
  const s = seed ?? (f.seed.trim() ? Number(f.seed.trim()) : undefined);
  if (s !== undefined) body.seed = s;
  if (f.task === "create") {
    if (f.sampler) body.sampler = f.sampler;
    if (f.adapters.length) body.adapters = f.adapters.map((a) => ({ name: a.name, weight: Number(a.weight) }));
  } else {
    body.task = f.task;
    // SECURITY: a photo from outside always goes with its consent record; the runtime refuses it otherwise (CWE-862).
    if (outside) {
      body.init_image_base64 = outside.base64;
      body.consent_id = outside.consentId;
    } else body.init_output_id = f.from;
  }
  if (f.task === "change") body.strength = Number(f.strength);
  else {
    if (f.avoid.trim()) body.negative_prompt = f.avoid.trim();
    if (f.guidance.trim()) body.guidance = Number(f.guidance.trim());
  }
  if (f.task === "instruct") body.picture_guidance = Number(f.keep);
  return body;
}

// ---------------------------------------------------------------------------------------------------------------------
// Gallery answers
// ---------------------------------------------------------------------------------------------------------------------

/** One finished piece of work (runtime `OutputRecord`, only what the window shows). */
export interface Output {
  id: string;
  media: string;
  model: string;
  backend: string;
  created: string;
  signed: boolean;
  sha256: string;
}

/** Reads the gallery answer; anything without a well-formed id is left out. */
export function readGallery(v: unknown): { outputs: Output[]; total: number; locked: number } {
  const outputs = arr(obj(v).outputs)
    .slice(0, 200)
    .map(obj)
    .filter((o) => isOutputId(o.id))
    .map((o) => ({ id: str(o.id), media: str(o.media, 20), model: str(o.model), backend: str(o.backend), created: str(o.created_utc, 40), signed: o.signed === true, sha256: str(o.output_sha256, 64) }));
  return { outputs, total: num(obj(v).total, outputs.length), locked: num(obj(v).quarantined, 0) };
}

/** One opened output, ready to show. */
export type Opened = { kind: "picture"; src: string } | { kind: "sound"; base64: string } | { kind: "text"; text: string };

/** Turns a `galleryItem` answer into something safe to show, or `null`. */
export function readItem(v: unknown): Opened | null {
  const mime = str(obj(v).mime, 40);
  const b64 = obj(v).base64;
  // SECURITY: strict base64 and a size cap before anything is decoded or drawn (CWE-79, CWE-400).
  if (typeof b64 !== "string" || b64.length > 8 * 1024 * 1024 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
  if (mime === "image/png" && b64.startsWith("iVBORw0KGgo")) return { kind: "picture", src: `data:image/png;base64,${b64}` };
  if (mime === "image/gif" && b64.startsWith("R0lGOD")) return { kind: "picture", src: `data:image/gif;base64,${b64}` };
  if (mime === "audio/wav" && b64.startsWith("UklGR")) return { kind: "sound", base64: b64 };
  if (mime === "text/plain") return { kind: "text", text: new TextDecoder().decode(bytesOf(b64)) };
  return null;
}

/** The bytes of checked base64. */
export function bytesOf(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Files that can hold the mark of NEXUS, for the file window. */
export const MARK_TYPES = "image/png,image/gif,audio/wav,audio/x-wav,.png,.gif,.wav";
/** Largest file that the runtime checks. */
export const MAX_MARK_BYTES = 4_000_000;

/**
 * What is wrong with a file before its mark is checked, or `null`. The kind is read from the first bytes and not from the
 * name, because a file that cannot hold the mark would otherwise look as if it had none.
 */
export function markFileProblem(head: Uint8Array, size: number): string | null {
  if (size === 0) return "That file is empty.";
  if (size > MAX_MARK_BYTES) return "That file is larger than 4 MB. The runtime checks smaller files only.";
  const starts = String.fromCharCode(...head.slice(0, 4));
  if (starts !== "\x89PNG" && starts !== "GIF8" && starts !== "RIFF") return "Only PNG, GIF and WAV files can hold the mark. A picture that was saved again as JPEG or WebP has lost it.";
  return null;
}

/** What the check of a file from outside found: the sentence of {@link originText}, and what the mark says. */
export function fileOrigin(v: unknown): { tone: "ok" | "warn" | "danger"; text: string; facts: string | null } {
  const o = obj(v);
  // A missing mark says nothing: other programs write none, and a copy or a screenshot drops it.
  if (o.signature === "no-mark") return { tone: "warn", text: "No mark of NEXUS was found. This does not say that a person made the file: other AI programs use other marks, and saving a file again removes them.", facts: null };
  const facts = [str(o.media, 20), str(o.model, 120), str(o.created_utc, 40)].filter(Boolean).join(" · ");
  return { ...originText(v), facts: facts || null };
}

/** What "Check where it came from" found, in one sentence. */
export function originText(v: unknown): { tone: "ok" | "warn" | "danger"; text: string } {
  const o = obj(v);
  const sig = str(o.signature, 80);
  if (sig === "file-changed-after-storage") return { tone: "danger", text: "The file was changed after NEXUS stored it." };
  // SECURITY: the signature covers the mark alone. A genuine mark can be copied into another file (CWE-345).
  if (sig === "valid" && o.content_matches_mark === false) return { tone: "danger", text: "The mark is genuine, but it does not belong to this content. The file was changed, or the mark was copied from another file." };
  if (sig === "valid" && o.content_matches_mark !== true) return { tone: "warn", text: "The mark is genuine, but the content could not be compared with it." };
  if (sig === "valid" && o.made_by_this_installation === true) return { tone: "ok", text: "Made by NEXUS on this computer. The AI-generated mark and its signature are intact." };
  if (sig === "valid") return { tone: "warn", text: "The mark is intact, but it was signed by another NEXUS installation." };
  if (sig === "unsigned") return { tone: "warn", text: "It carries an AI-generated mark without a signature, so the mark could have been added by anyone." };
  if (sig === "no-mark") return { tone: "warn", text: "It carries no AI-generated mark." };
  return { tone: "danger", text: "The mark's signature is not valid, so the file may have been changed." };
}

// ---------------------------------------------------------------------------------------------------------------------
// "Use these settings again"
// ---------------------------------------------------------------------------------------------------------------------

/** What something was made with. `picture` is set for pictures only. */
export interface MadeWith {
  prompt: string;
  picture?: PictureForm;
}

/** Most entries kept; the oldest go first. */
export const MAX_MADE = 200;
const SLOT = "nexus.madeWith.v1";

type Store = Pick<Storage, "getItem" | "setItem" | "removeItem">;
const own = (): Store | null => {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
};

/** Checks a stored picture form field by field; `null` when it is not one (another version, or edited by hand). */
function readForm(v: unknown): PictureForm | null {
  const o = obj(v);
  if (o.task !== "create" && o.task !== "change" && o.task !== "instruct") return null;
  const text = (k: string, max = 20) => str(o[k], max);
  return {
    task: o.task,
    prompt: text("prompt", 2000),
    side: [256, 384, 512, 768].includes(o.side as number) ? (o.side as number) : 512,
    decode: o.decode === "full" ? "full" : "preview",
    steps: text("steps"),
    seed: text("seed"),
    from: isOutputId(o.from) ? o.from : "",
    strength: text("strength"),
    avoid: text("avoid", 2000),
    guidance: text("guidance"),
    keep: text("keep"),
    sampler: text("sampler", 32),
    adapters: arr(o.adapters)
      .slice(0, 8)
      .map((a) => ({ name: str(obj(a).name, 128), weight: str(obj(a).weight, 20) }))
      .filter((a) => a.name),
  };
}

/** Every remembered entry, oldest first. */
function readAll(store: Store | null): [string, MadeWith][] {
  let raw: unknown;
  try {
    raw = JSON.parse(store?.getItem(SLOT) ?? "[]");
  } catch {
    return [];
  }
  return arr(raw)
    .slice(-MAX_MADE)
    .flatMap((e): [string, MadeWith][] => {
      const [id, m] = arr(e);
      if (!isOutputId(id)) return [];
      const picture = readForm(obj(m).picture);
      return [[id, { prompt: str(obj(m).prompt, 2000), ...(picture ? { picture } : {}) }]];
    });
}

/** Keeps what an output was made with, on this computer only. A full or blocked store changes nothing. */
export function rememberMade(id: unknown, made: MadeWith, store = own()): void {
  if (!isOutputId(id) || !store) return;
  const all = [...readAll(store).filter(([x]) => x !== id), [id, made]].slice(-MAX_MADE);
  try {
    store.setItem(SLOT, JSON.stringify(all));
  } catch {
    // Storage is full or blocked: the picture itself is safe in the runtime.
  }
}

/** What an output was made with, when this window made it. */
export function madeWith(id: string, store = own()): MadeWith | null {
  return readAll(store).find(([x]) => x === id)?.[1] ?? null;
}

/** Forgets one entry, or all of them. */
export function forgetMade(id?: string, store = own()): void {
  try {
    if (id === undefined) store?.removeItem(SLOT);
    else store?.setItem(SLOT, JSON.stringify(readAll(store).filter(([x]) => x !== id)));
  } catch {
    // Nothing to do: the store is blocked, so nothing was kept either.
  }
}
