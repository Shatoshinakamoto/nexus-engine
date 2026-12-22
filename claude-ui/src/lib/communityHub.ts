/**
 * File: claude-ui/src/lib/communityHub.ts
 * Purpose: pure helpers for the community hub part of the desktop Community card (plan rows CSH-10 and CSH-18,
 *          docs/features/community-sharing-hub.md): check the hub form, build the settings request, read the runtime's
 *          hub status and put its codes into plain sentences.
 * Inputs: what the person typed; runtime answers (local, still shape-checked).
 * Outputs: plain objects and sentences for React to render as text.
 * Security: the runtime checks every value again. The checks here follow its allow-lists (CWE-20, CWE-918: https, or
 *  http on this computer only), so a mistake is explained early. The access key is only ever sent, never read back:
 *  the status holds "saved", "environment" or "none" (CWE-522). Every shown text passes cleanText (CWE-150).
 * Dependencies: ./sharePreview (cleanText).
 */

import { cleanText } from "./sharePreview";

/** What the person fills in. An empty access key keeps the saved one. */
export interface HubForm {
  url: string;
  accessKey: string;
  mature: boolean;
  revocationsUrl: string;
  revocationsKey: string;
}

export const EMPTY_HUB: HubForm = { url: "", accessKey: "", mature: false, revocationsUrl: "", revocationsKey: "" };

const tidy = (s: string): string => s.trim().replace(/\/+$/, "");

/** True for an address the runtime accepts: https with a DNS name, or http on this computer with a port. */
export function hubAddressOk(raw: string): boolean {
  const u = tidy(raw);
  if (u.length > 512 || /[?#@\\%\s]/.test(u) || /\/\.{0,2}(\/|$)/.test(u.replace(/^https?:\/\//, ""))) return false;
  if (/^http:\/\/(127\.0\.0\.1|localhost|\[::1\]):\d{1,5}(\/|$)/.test(u)) return true;
  const m = /^https:\/\/([A-Za-z0-9.-]+)(:\d{1,5})?(\/|$)/.exec(u);
  // The last label needs a letter, so an IP address is not a DNS name.
  return m !== null && /[A-Za-z]/.test(m[1].split(".").pop() ?? "");
}

/** What is wrong with the form in one sentence, or null when it can be saved. */
export function hubProblem(f: HubForm): string | null {
  if (!tidy(f.url)) return "Enter the hub's address.";
  if (!hubAddressOk(f.url)) return "The hub's address starts with https:// and is a name, not a number.";
  const key = f.accessKey.trim();
  if (key && !/^[\x21-\x7e]{8,512}$/.test(key)) return "The access key is 8 to 512 characters without spaces.";
  const master = tidy(f.revocationsUrl);
  const pin = f.revocationsKey.trim();
  if (!master !== !pin) return "The revocation list needs both its address and its key.";
  if (master && !hubAddressOk(master)) return "The revocation list's address starts with https:// and is a name, not a number.";
  if (pin && !/^[0-9a-f]{64}$/.test(pin)) return "The revocation key is 64 characters, 0-9 and a-f.";
  return null;
}

/** The settings request. The access key is sent only when the person typed one. */
export function hubBody(f: HubForm): Record<string, unknown> {
  const body: Record<string, unknown> = { url: tidy(f.url), mature: f.mature };
  if (f.accessKey.trim()) body.access_key = f.accessKey.trim();
  if (tidy(f.revocationsUrl)) {
    body.revocations_url = tidy(f.revocationsUrl);
    body.revocations_key = f.revocationsKey.trim();
  }
  return body;
}

/** The hub status the card shows. */
export interface HubStatus {
  set: boolean;
  /** Why the saved settings cannot be used; nothing is sent while this is set. */
  error: string | null;
  url: string;
  accessKey: "saved" | "environment" | "none" | "invalid";
  mature: boolean;
  offline: boolean;
  busy: boolean;
  authority: { url: string; key: string; checked: number; items: number; publishers: number; error: string | null } | null;
  /** Installed packages that were revoked afterwards (manifest CIDs). */
  revokedInstalled: string[];
  last: { job: string; state: string; text: string } | null;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const num = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);
const text = (v: unknown, max: number): string => cleanText(v, max) ?? "";

const CODES: [RegExp, string][] = [
  [/^revoked$/, "The hub's authority has withdrawn this package or its publisher."],
  [/not_mirrored/, "The hub lists this package but does not hold its files. Get it from the community or from IPFS."],
  [/already_installed/, "This package is already installed."],
  [/hub_refused:40[13]:?(invalid_api_key|forbidden)?$/, "The hub did not accept the access key."],
  [/hub_refused:404/, "This address has no community hub (or it is turned off there)."],
  [/hub_refused:409:conflict/, "This publisher already listed a different package with this name and version."],
  [/hub_refused:429/, "The hub asks to slow down. Try again in a moment."],
  [/hub_refused:507/, "The hub is full."],
  [/hub_refused:30\d/, "The hub answered with a redirect, which NEXUS does not follow. Enter its final address."],
  [/hub_unreachable|hub_timeout|http_failed|timeout/, "The hub did not answer."],
  [/revocations_signature/, "The revocation list is not signed with the key you entered. The list you already have stays in use."],
  [/revocations_unreadable/, "The saved revocation list is damaged, so downloads are stopped. Get new listings to fetch it again."],
  [/hub_settings_unreadable/, "The saved hub settings are damaged. Enter them again."],
  [/offline mode is on/, "Offline Mode is on, so nothing is sent to the hub."],
  [/no hub is set/, "Set up a hub first."],
  [/a hub job is running/, "The hub is still busy with the last request."],
  [/bad_hub_url|bad_revocations_url/, "That address is not allowed. Use https:// and a name."],
  [/pointer_only/, "This listing is a link only. Open its source link instead."],
  [/root_mismatch|bad_block|hash/, "The hub sent files that do not match the signed listing. Nothing was installed."],
];

/** A hub code in plain words; the runtime's own text when it has no entry here. */
export function hubRefusal(error: string | undefined): string {
  const t = text(error ?? "", 300) || "Unknown reason";
  return CODES.find(([re]) => re.test(t))?.[1] ?? t;
}

function lastJob(v: unknown): HubStatus["last"] {
  const l = rec(v);
  if (typeof l.state !== "string" || typeof l.job !== "string") return null;
  const r = rec(l.result);
  const job = text(l.job, 20);
  let line = "";
  if (l.state === "failed") line = hubRefusal(typeof l.error === "string" ? l.error : undefined);
  else if (l.state === "done" && job === "sync") {
    line = `${num(r.added)} new, ${num(r.known)} already known, ${num(r.refused)} refused, ${num(r.revoked)} withdrawn`;
    if (r.more === true) line += "; there are more, get listings again";
    if (typeof r.revocations_error === "string") line += `. Revocation list not renewed: ${hubRefusal(r.revocations_error)}`;
  } else if (l.state === "done" && job === "publish") {
    line = r.mirrored === true ? "listed, files uploaded" : typeof r.mirror_error === "string" ? `listed; files not uploaded: ${hubRefusal(r.mirror_error)}` : "listed";
  } else if (l.state === "done" && job === "fetch") line = "installed";
  return { job, state: text(l.state, 20), text: line };
}

/** Reads a hub status answer; null when the runtime has no hub routes or answered badly. */
export function parseHubStatus(v: unknown): HubStatus | null {
  const o = rec(v);
  if (typeof o.set !== "boolean") return null;
  const a = rec(o.authority);
  const key = o.access_key === "saved" || o.access_key === "environment" || o.access_key === "invalid" ? o.access_key : "none";
  return {
    set: o.set,
    error: typeof o.error === "string" ? hubRefusal(o.error) : null,
    url: text(o.url, 512),
    accessKey: key,
    mature: o.mature === true,
    offline: o.offline_mode === true,
    busy: o.busy === true,
    authority:
      typeof a.url === "string"
        ? {
            url: text(a.url, 512),
            key: text(a.key, 64),
            checked: num(a.checked),
            items: num(a.items),
            publishers: num(a.publishers),
            error: typeof a.error === "string" ? hubRefusal(a.error) : null,
          }
        : null,
    revokedInstalled: (Array.isArray(o.revoked_installed) ? o.revoked_installed : [])
      .filter((x): x is string => typeof x === "string" && /^b[a-z2-7]{20,120}$/.test(x))
      .slice(0, 100),
    last: lastJob(o.last),
  };
}

/** True when a transfer can be asked for now. */
export function hubReady(s: HubStatus | null): s is HubStatus {
  return s !== null && s.set && !s.error && !s.offline;
}
