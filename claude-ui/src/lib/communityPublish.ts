/**
 * File: claude-ui/src/lib/communityPublish.ts
 * Purpose: pure helpers for the publish wizard of the desktop Community card (community sharing hub plan row CSH-10,
 *          docs/features/community-sharing-hub.md): check the form before a call, build the request body, read the
 *          runtime's review and pack answers, and put its refusal codes into plain sentences.
 * Inputs: what the person typed; runtime answers (local, still shape-checked).
 * Outputs: plain objects and sentences for React to render as text.
 * Security: the runtime makes every decision again (folder, names, licence, redaction). The checks here follow the
 *  same allow-lists (CWE-20) so a mistake is explained early; every shown file name passes cleanText (CWE-150); the
 *  review holds rule names and line numbers only, so a found secret is never on screen (CWE-532).
 * Dependencies: ./sharePreview (cleanText, SHARE_KINDS).
 */

import { cleanText, SHARE_KINDS } from "./sharePreview";

/** What the person fills in. Tags, categories and source links are typed as comma- or line-separated text. */
export interface PublishForm {
  source: string;
  kind: string;
  name: string;
  version: string;
  title: string;
  summary: string;
  licence: string;
  tags: string;
  sourceUrls: string;
  pointerOnly: boolean;
  mature: boolean;
  hybrid: boolean;
}

export const EMPTY_FORM: PublishForm = {
  source: "",
  kind: "",
  name: "",
  version: "1.0.0",
  title: "",
  summary: "",
  licence: "",
  tags: "",
  sourceUrls: "",
  pointerOnly: false,
  mature: false,
  hybrid: false,
};

const list = (s: string): string[] => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

/** What is wrong with the form in one sentence, or null when it can be sent. */
export function publishProblem(f: PublishForm): string | null {
  const src = f.source.trim();
  if (!src) return "Enter the folder to publish.";
  if (!/^(\/|[A-Za-z]:[\\/])/.test(src) || src.length > 4096) return "Enter the folder's full path (starting with / or a drive letter).";
  if (!(SHARE_KINDS as readonly string[]).includes(f.kind)) return "Pick what kind of package this is.";
  if (f.name.length > 64 || !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(f.name)) return "The name is up to 64 lowercase letters and digits, with single '-' between words.";
  if (!/^(0|[1-9]\d{0,5})(\.(0|[1-9]\d{0,5})){2}$/.test(f.version)) return "The version looks like 1.0.0.";
  if (!f.title.trim() || f.title.length > 120) return "Write a title of up to 120 characters.";
  if (!f.summary.trim() || f.summary.length > 500) return "Write a summary of up to 500 characters.";
  if (!/^[A-Za-z0-9 .+()-]{1,128}$/.test(f.licence)) return "Enter the licence as an SPDX id, such as MIT, Apache-2.0 or CC-BY-4.0.";
  if (f.pointerOnly && list(f.sourceUrls).length === 0) return "A pointer-only package needs a link to the original files.";
  return null;
}

/** The request body; only fields the runtime knows, empty lists left out. */
export function publishBody(f: PublishForm, step: { dryRun: boolean; applyRedaction?: boolean }): Record<string, unknown> {
  const body: Record<string, unknown> = {
    source: f.source.trim(),
    kind: f.kind,
    name: f.name,
    version: f.version,
    title: f.title.trim(),
    summary: f.summary.trim(),
    licence: f.licence.trim(),
    dry_run: step.dryRun,
  };
  if (list(f.tags).length) body.tags = list(f.tags);
  if (f.pointerOnly) {
    body.pointer_only = true;
    body.source_urls = list(f.sourceUrls);
  }
  if (f.mature) body.mature = true;
  if (f.hybrid) body.hybrid = true;
  if (step.applyRedaction) body.apply_redaction = true;
  return body;
}

const RULES: Record<string, string> = {
  private_key: "private key",
  token: "access token",
  secret_value: "password or secret",
  auth_header: "sign-in header",
  email: "e-mail address",
  home_path: "user name in a folder path",
  private_ip: "private network address",
};

/** The review: what would be published and what would be removed first. */
export interface PublishReview {
  package: string;
  files: number;
  bytes: number;
  removed: number;
  containsScripts: boolean;
  findings: { path: string; what: string }[];
  /** Findings beyond the ones listed. */
  more: number;
  notScanned: string[];
}

const num = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);
const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/** Reads a dry-run answer; null when it is not one (then nothing may be signed). */
export function parseReview(v: unknown): PublishReview | null {
  const o = rec(v);
  const r = rec(o.review);
  const red = rec(r.redaction);
  if (r.dry_run !== true || typeof o.package !== "string" || !Array.isArray(r.files) || !Array.isArray(red.files)) return null;
  const all: { path: string; what: string }[] = [];
  for (const f of red.files) {
    const e = rec(f);
    const path = cleanText(e.path, 512) ?? "?";
    // Several findings of one rule on one line read better as one row with a count.
    const seen = new Map<string, number>();
    for (const x of arr(e.findings)) {
      const what = `line ${num(rec(x).line)}: ${RULES[String(rec(x).rule)] ?? "personal detail"}`;
      seen.set(what, (seen.get(what) ?? 0) + 1);
    }
    if (seen.size === 0) seen.set(`${num(e.removed)} item(s)`, 1);
    for (const [what, n] of seen) all.push({ path, what: n > 1 ? `${what} (${n})` : what });
  }
  return {
    package: cleanText(o.package, 100) ?? "?",
    files: r.files.length,
    bytes: num(r.bytes),
    removed: num(red.removed),
    containsScripts: r.contains_scripts === true,
    findings: all.slice(0, 50),
    more: Math.max(0, all.length - 50),
    notScanned: arr(red.not_scanned).map((x) => cleanText(x, 512)).filter((x): x is string => !!x).slice(0, 50),
  };
}

/** Reads a pack answer: the new package folder's name and its manifest CID. */
export function parsePacked(v: unknown): { package: string; manifestCid: string; removed: number } | null {
  const o = rec(v);
  const p = rec(o.packed);
  if (typeof o.package !== "string" || typeof p.manifest_cid !== "string" || !/^b[a-z2-7]{20,120}$/.test(p.manifest_cid)) return null;
  return { package: o.package, manifestCid: p.manifest_cid, removed: num(p.redacted) };
}

const REFUSED: [RegExp, string][] = [
  [/source_too_wide/, "This is your home folder, or contains it. Pick the folder that holds only what you want to share."],
  [/source_is_link/, "This folder is a link. Enter the real folder."],
  [/source_not_absolute/, "Enter the folder's full path."],
  [/source_not_found/, "There is no such folder on this computer."],
  [/source_not_allowed/, "This folder holds NEXUS keys or shared packages, so it cannot be published."],
  [/package_exists/, "You already made this name and version. Use a new version number."],
  [/secrets_in:title/, "The title holds an e-mail address or a secret. Change it."],
  [/secrets_in:summary/, "The summary holds an e-mail address or a secret. Change it."],
  [/secrets_in:tags/, "A tag holds an e-mail address or a secret. Change it."],
  [/secrets_in:file_name/, "A file name holds an e-mail address or a secret. Rename the file."],
  [/secrets_found/, "The files hold secrets or personal details. Check the folder again and accept the cleaned copy."],
  [/licence_file_missing/, "This licence asks for its text: add a LICENSE file to the folder."],
  [/licence_pointer_only/, "This licence does not allow copies. Share it as a link only."],
  [/pickle_refused|executable_refused/, "The folder holds a program or a pickle file, which can run code. Remove it."],
  [/symlink_refused/, "The folder holds a link. Replace it with the real file."],
  [/kind_not_enabled/, "This kind of package is turned off on this computer. Datasets are allowed in Settings › Services › NEXUS Runtime › Datasets in community sharing; restart the runtime after the change."],
];

/** A refusal in plain words; the runtime's own text when it has no entry here. */
export function publishRefusal(error: string | undefined): string {
  const t = cleanText(error ?? "", 300) || "Unknown reason";
  const file = /(?:file_not_allowed|bad_path|not_utf8):(.+)/.exec(t);
  if (file) return `This file cannot be in this kind of package: ${file[1]}`;
  return REFUSED.find(([re]) => re.test(t))?.[1] ?? t;
}

/** The IPFS status the card needs; null when the runtime has no IPFS routes or answered badly. */
export function parseIpfs(v: unknown): { on: boolean; offline: boolean; canPin: boolean; last: string | null } | null {
  const o = rec(v);
  const s = rec(o.settings);
  if (typeof s.enabled !== "boolean") return null;
  const last = rec(o.last);
  return {
    on: s.enabled,
    offline: o.offline_mode === true,
    canPin: typeof s.pinning_url === "string" || typeof s.kubo_rpc === "string",
    last: typeof last.state === "string" ? [cleanText(last.state, 20), cleanText(last.error, 200)].filter(Boolean).join(": ") : null,
  };
}
