/**
 * File: claude-ui/src/lib/combined.ts
 * Purpose: pure helpers of Model Workshop > Bundle .nxm > "Change a combined model" (UIX-38): the runtime's description
 *          of a bundle as a short list of parts, and the request that adds one.
 * Security: the description comes from a file that may be someone else's, so it is checked by shape and capped before it
 *           is drawn (CWE-20, CWE-400). An unknown licence is left out, never guessed.
 */

export interface Part {
  id: string;
  name: string;
  role: string;
  licence: string;
  bytes: number;
  /** The part is a file next to the bundle, not inside it. */
  linked: boolean;
  /** Checksum of the part's file; `relink` names the part by it. */
  sha256: string;
}

export interface Combined {
  parts: Part[];
  /** Newest change in the runtime's words; empty for a new bundle. */
  lastChange: string;
  canUndo: boolean;
  signed: boolean;
}

/** What a part is for, in the words of the screen. Values: `COMPONENT_ROLES` in crates/nexus-ollama. */
export const PART_ROLES: readonly { value: string; label: string }[] = [
  { value: "backbone", label: "Main model" },
  { value: "draft", label: "Small helper model for drafting" },
  { value: "adapter", label: "Add-on (LoRA adapter)" },
  { value: "mm-projector", label: "Picture reader (mmproj)" },
  { value: "tokenizer", label: "Tokenizer" },
  { value: "data", label: "Other data" },
];

export const roleName = (role: string): string => PART_ROLES.find((r) => r.value === role)?.label ?? role;

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.slice(0, 256).map(obj) : []);
const text = (v: unknown, max = 200): string => (typeof v === "string" ? v.slice(0, max) : "");

/** Checks the `composite` of an answer; null when it is not a bundle. */
export function parseCombined(answer: unknown): Combined | null {
  const composite = obj(obj(answer).composite);
  const dir = obj(composite.directory);
  const identity = obj(dir.identity);
  if (!Array.isArray(identity.components)) return null;
  const places = list(obj(dir.location).blob_locations);
  const blobs = list(identity.blobs);
  const licences = list(identity.licenses);
  const last = list(obj(dir.ledger).entries).at(-1);
  return {
    parts: list(identity.components).map((c) => {
      const sha256 = text(c.blob_sha256, 64);
      const bytes = Number(blobs.find((b) => b.sha256 === sha256)?.byte_len);
      return {
        id: text(c.id),
        name: text(c.name) || text(c.id),
        role: text(c.role),
        licence: text(licences.find((l) => l.component_id === c.id)?.spdx_or_family),
        bytes: Number.isFinite(bytes) && bytes > 0 ? bytes : 0,
        linked: places.find((p) => p.sha256 === sha256)?.storage_mode === "linked",
        sha256,
      };
    }),
    lastChange: text(last?.summary, 300),
    canUndo: typeof last?.prev_directory_offset === "string",
    signed: Boolean(composite.signature),
  };
}

/** Why a part cannot be taken out, or null. The runtime would write a bundle without any main model. */
export function keepReason(c: Combined, p: Part): string | null {
  const mains = c.parts.filter((x) => x.role === "backbone").length;
  return p.role === "backbone" && mains <= 1 ? "A combined model needs its main model" : null;
}

/** A name for the next part that is not used yet. */
export function nextPartId(c: Combined): string {
  for (let i = 1; ; i++) if (!c.parts.some((p) => p.id === `part-${i}`)) return `part-${i}`;
}

/** The body that adds a file, or the reason it cannot be sent. */
export function addBody(container: string, c: Combined, part: { file: string; role: string; licence: string; inside: boolean }): Obj | string {
  const file = part.file.trim();
  if (!file) return "Choose the file to add.";
  if (file.length > 255 || /[\\/]|\p{Cc}/u.test(file)) return "Write only the name of a file in the runtime's models folder.";
  if (file === container) return "A combined model cannot be a part of itself.";
  if (c.parts.some((p) => p.name === file)) return "This file is already a part.";
  if (!PART_ROLES.some((r) => r.value === part.role)) return "Choose what the part is for.";
  const licence = part.licence.trim();
  if (licence && !/^[A-Za-z0-9.+-]{1,64}$/.test(licence)) return "Write the licence as its short SPDX name, for example Apache-2.0.";
  const dot = file.lastIndexOf(".");
  return {
    container_name: container,
    add: {
      id: nextPartId(c),
      name: file,
      role: part.role,
      format: dot > 0 ? file.slice(dot + 1).toLowerCase() : "file",
      required: false,
      file_name: file,
      storage_mode: part.inside ? "packed" : "linked",
      ...(licence ? { spdx_license: licence, license_flags: [] } : { license_flags: ["unknown-license"] }),
    },
  };
}
