/**
 * File: claude-ui/src/lib/shareUpdate.ts
 * Purpose: pure logic of the update notices on the Swarm page (community sharing hub plan row CSH-47,
 *          docs/features/community-sharing-hub.md). When the publisher of an installed item has listed a higher
 *          version, "My community items" says so, and "What changes" shows what the newer version does differently
 *          before it takes the place of the one that is here. This file reads the runtime's comparison and puts it into
 *          plain words.
 * Security: CWE-20 / NIST SP 800-53 SI-10 (every field is type-checked against an allow-list or a range), CWE-451 (what
 *          is cut, left out, not compared or could not be read is always said; characters that nobody can see are named,
 *          because a model reads them all the same), CWE-150 / CWE-117 (control and direction characters are removed),
 *          CWE-400 (files, lines and texts are capped), CWE-79 (the text is only ever rendered as React text nodes),
 *          OWASP ASVS V5.1.
 * Inputs:  the field `update` of `GET /v1/nexus/swarm/share/installed`, and the untyped JSON of
 *          `GET /v1/nexus/swarm/share/changes` (crates/nexus-runtime/src/share_update.rs).
 * Outputs: typed rows and sentences. No DOM, no network.
 * Trust boundary: the runtime is local, but titles, file names and lines come from a stranger's package.
 * Dependencies: lib/sharePreview (cleanText, formatBytes); no third-party package.
 */
import { cleanText, formatBytes } from "./sharePreview";

/** The address of a manifest: CIDv1, raw codec, SHA-256 (`nexus-share cid`). */
const ITEM_CID = /^bafkrei[a-z2-7]{52}$/;
const VERSION = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;
/** A path in a package: the runtime's own rule for every part, so nothing else can stand in its place. */
const PATH = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}(\/[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}){0,15}$/;

/** Most files, and most lines of one file, that are read from an answer. The runtime sends fewer of both. */
const MAX_FILES = 2000;
const MAX_LINES = 12_000;
/** The runtime shows at most 4,000 characters of a line; each can be written out as `[U+E0041]`. */
const MAX_LINE = 40_000;

/** A newer version of an installed item: listed on this computer, signed with the same key. */
export interface ItemUpdate {
  cid: string;
  version: string;
  /** Its files are on this computer already. */
  installed: boolean;
}

/** One line of a comparison: only in the newer version, only in the version that is here, or in both. */
export interface ChangeLine {
  op: "+" | "-" | " ";
  text: string;
  /** Characters of the line that are not shown. */
  more: number;
}

/** Lines that follow each other, with the number of the first one in both texts. */
export interface ChangeHunk {
  oldLine: number;
  newLine: number;
  lines: ChangeLine[];
}

/** How the text of one file differs. */
export interface TextChange {
  added: number;
  removed: number;
  hunks: ChangeHunk[];
  /** Changed lines that are not shown. */
  leftOut: number;
  /** A new line has characters that nobody can see. */
  unseen: boolean;
}

const STATES = ["added", "removed", "changed"] as const;

/** One file that is not the same in both versions. */
export interface FileChange {
  path: string;
  state: (typeof STATES)[number];
  /** Null when the version does not have the file. */
  bytesBefore: number | null;
  bytesAfter: number | null;
  script: boolean;
  text: TextChange | null;
  /** Why there is no text (a code for {@link whyText}). */
  why: string | null;
}

/** Something that the two listings say differently (a code for {@link noteText}). */
export interface ChangeNote {
  code: string;
  from: string | null;
  to: string | null;
}

/** The checked answer of `shareChanges`. */
export interface VersionChanges {
  fromVersion: string;
  toVersion: string;
  bytesBefore: number;
  bytesAfter: number;
  /** The files of the newer version are on this computer. */
  installed: boolean;
  /** The newer version names the version that is here as the one before it. */
  follows: boolean;
  /** Its publisher only lists it: the files are not shared through NEXUS. */
  pointerOnly: boolean;
  notes: ChangeNote[];
  files: FileChange[];
  /** Files that are the same in both versions. */
  same: number;
  /** False: texts are missing, because the newer version is not on this computer yet. */
  read: boolean;
  /** Rows that this version of the window could not read. */
  unreadable: number;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const count = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);
const size = (v: unknown): number | null => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/** A cleaned text with something in it, or null. */
function text(v: unknown, max: number): string | null {
  const t = cleanText(v, max)?.trim();
  return t ? t : null;
}

/**
 * Reads the notice of an installed item; null when there is none or it is malformed.
 *
 * Security: an address and a version of the exact form or nothing (CWE-20).
 */
export function parseUpdate(v: unknown): ItemUpdate | null {
  const o = rec(v);
  if (typeof o.cid !== "string" || !ITEM_CID.test(o.cid) || typeof o.version !== "string" || !VERSION.test(o.version)) return null;
  return { cid: o.cid, version: o.version, installed: o.installed === true };
}

function parseLine(v: unknown): ChangeLine | null {
  const o = rec(v);
  const t = cleanText(o.text, MAX_LINE);
  if ((o.op !== "+" && o.op !== "-" && o.op !== " ") || t === null) return null;
  return { op: o.op, text: t, more: count(o.more) + ((o.text as string).length > MAX_LINE ? (o.text as string).length - MAX_LINE : 0) };
}

/** Reads the lines of one file. A line that cannot be read, or is one too many, is counted as left out (CWE-451). */
function parseText(v: unknown): TextChange | null {
  const o = rec(v);
  if (!Array.isArray(o.hunks)) return null;
  let leftOut = count(o.left_out);
  let room = MAX_LINES;
  const hunks: ChangeHunk[] = [];
  for (const h of o.hunks) {
    const row = rec(h);
    const lines: ChangeLine[] = [];
    for (const l of list(row.lines)) {
      const line = room > 0 ? parseLine(l) : null;
      if (line) {
        lines.push(line);
        room -= 1;
      } else leftOut += 1;
    }
    if (lines.length) hunks.push({ oldLine: count(row.old_line), newLine: count(row.new_line), lines });
  }
  return { added: count(o.added), removed: count(o.removed), hunks, leftOut, unseen: o.unseen === true };
}

function parseFile(v: unknown): FileChange | null {
  const o = rec(v);
  const state = STATES.find((s) => s === o.state);
  if (typeof o.path !== "string" || !PATH.test(o.path) || !state) return null;
  const t = o.text === undefined || o.text === null ? null : parseText(o.text);
  return {
    path: o.path,
    state,
    bytesBefore: size(o.bytes_before),
    bytesAfter: size(o.bytes_after),
    script: o.script === true,
    text: t,
    why: t ? null : (text(o.why, 40) ?? "unreadable"),
  };
}

function parseNote(v: unknown): ChangeNote | null {
  const o = rec(v);
  const code = text(o.code, 40);
  return code ? { code, from: text(o.from, 600), to: text(o.to, 600) } : null;
}

/** Reads the answer of `shareChanges`; null when it is not one. */
export function parseChanges(v: unknown): VersionChanges | null {
  const o = rec(v);
  const [from, to] = [rec(o.from), rec(o.to)];
  if (o.ok !== true || typeof from.version !== "string" || !VERSION.test(from.version) || typeof to.version !== "string" || !VERSION.test(to.version)) return null;
  const rawFiles = list(o.files);
  const files = rawFiles.slice(0, MAX_FILES).map(parseFile).filter((f): f is FileChange => f !== null);
  const rawNotes = list(o.notes);
  const notes = rawNotes.slice(0, 32).map(parseNote).filter((n): n is ChangeNote => n !== null);
  return {
    fromVersion: from.version,
    toVersion: to.version,
    bytesBefore: count(from.bytes),
    bytesAfter: count(to.bytes),
    installed: to.installed === true,
    follows: o.follows === true,
    pointerOnly: o.pointer_only === true,
    notes,
    files,
    same: count(o.same),
    // SECURITY: only a clear yes counts as "every text was read" (CWE-451).
    read: o.read === true,
    unreadable: rawFiles.length - files.length + (rawNotes.length - notes.length),
  };
}

const quoted = (s: string | null): string => (s ? `"${s}"` : "nothing");

/** What one difference between the listings means. The ones to look at again carry `warn`. */
export function noteText(n: ChangeNote): { text: string; warn: boolean } {
  switch (n.code) {
    case "scripts_added": return { text: "The newer version contains scripts. The version you have does not.", warn: true };
    case "mature_added": return { text: "The newer version is marked as mature (18+). The version you have is not.", warn: true };
    case "licence": return { text: `The licence changes from ${n.from ?? "none"} to ${n.to ?? "none"}.`, warn: true };
    case "base": return { text: `The newer version is made for another base model: ${n.to ?? "it does not say which"}. Before it was ${n.from ?? "not stated"}.`, warn: true };
    case "signature_weaker": return { text: "The version you have also carries a post-quantum signature. The newer one does not.", warn: true };
    case "title": return { text: `The title changes from ${quoted(n.from)} to ${quoted(n.to)}.`, warn: false };
    case "summary": return { text: `The summary is now: ${quoted(n.to)}`, warn: false };
    // SECURITY: a difference that this window does not know is still said (CWE-451).
    default: return { text: `Something else changes that this version of NEXUS cannot explain (${n.code}).`, warn: true };
  }
}

const lines = (n: number): string => `${n.toLocaleString("en-US")} ${n === 1 ? "line" : "lines"}`;

/** The size of a file in both versions, for a file whose text is not shown. */
function sizes(f: FileChange): string {
  if (f.bytesBefore === null) return f.bytesAfter === null ? "" : `Size: ${formatBytes(f.bytesAfter)}.`;
  if (f.bytesAfter === null) return `Size: ${formatBytes(f.bytesBefore)}.`;
  return f.bytesBefore === f.bytesAfter ? `Size: ${formatBytes(f.bytesAfter)}, as before.` : `Size: ${formatBytes(f.bytesBefore)} before, ${formatBytes(f.bytesAfter)} now.`;
}

/** What happened to one file, in a few words behind its name. */
export function fileText(f: FileChange): string {
  const script = f.script ? " It is a script." : "";
  if (f.state === "removed") return `is not part of the newer version.${script}`;
  const start = f.state === "added" ? "is new." : "has changed.";
  if (!f.text) return `${start}${script}`;
  if (f.state === "added") return `is new, with ${lines(f.text.added)}.${script}`;
  const { added, removed } = f.text;
  if (!added && !removed) return `has other line breaks. No line reads differently.${script}`;
  return `has ${lines(added)} added and ${lines(removed)} taken out.${script}`;
}

/** Why the text of a file is not shown; an empty text when it is. */
export function whyText(f: FileChange): string {
  if (f.text || f.state === "removed") return "";
  switch (f.why) {
    // Said once for all files, above the list.
    case "not_here": return sizes(f);
    case "changed_here": return "This file was changed on your computer, so it cannot be compared.";
    case "not_text": return `This is not a text. ${sizes(f)}`.trimEnd();
    case "too_large": return `It is too large to be compared line by line. ${sizes(f)}`.trimEnd();
    case "too_much": return `There are too many differences to show them here. ${sizes(f)}`.trimEnd();
    case "record": return 'It is a signed test record. "What was measured" shows what it says.';
    default: return `NEXUS could not compare it. ${sizes(f)}`.trimEnd();
  }
}

/** The first sentence over the comparison. */
export function changesSummary(c: VersionChanges): string {
  const same = c.same ? ` ${c.same === 1 ? "1 file stays" : `${c.same.toLocaleString("en-US")} files stay`} the same.` : "";
  const size = c.bytesBefore === c.bytesAfter ? "" : ` The item has ${formatBytes(c.bytesAfter)} instead of ${formatBytes(c.bytesBefore)}.`;
  const n = c.files.length;
  const what = n === 0 ? "no file changes" : `${n === 1 ? "1 file is" : `${n.toLocaleString("en-US")} files are`} different`;
  return `From version ${c.fromVersion} to ${c.toVersion}: ${what}.${same}${size}`;
}
