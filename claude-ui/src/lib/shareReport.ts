/**
 * File: claude-ui/src/lib/shareReport.ts
 * Purpose: pure logic of "Report this item" (community sharing hub plan row CSH-55,
 *          docs/features/community-sharing-hub.md): the reasons, the check of the note, the answer and the refusals.
 * Security: CWE-20 / NIST SP 800-53 SI-10 (fixed reasons, short plain text), CWE-117 (no control characters), CWE-209
 *          (refusals without internals), CWE-79 (texts are only rendered as React text nodes), OWASP ASVS V5.1.
 * Inputs:  what the person chose; the untyped JSON of `POST /v1/nexus/swarm/share/report`
 *          (crates/nexus-runtime/src/share_report.rs).
 * Outputs: typed values and sentences. No DOM, no network.
 * Trust boundary: the state of an item comes from the authority of the person's hub.
 * Dependencies: lib/sharePreview (cleanText), lib/communityHub and lib/communityItems (refusals); no third-party package.
 */
import { hubRefusal } from "./communityHub";
import { itemRefusal } from "./communityItems";
import { cleanText } from "./sharePreview";

/** The reasons the authority accepts, in the order of nexus-share `REPORT_REASONS`. */
export const REPORT_REASONS = ["malware", "secret_leak", "illegal", "child_safety", "spam", "licence", "impersonation", "other"] as const;
export type ReportReason = (typeof REPORT_REASONS)[number];
/** The authority's limit. */
export const MAX_REPORT_NOTE = 500;
/** Largest note in bytes, so that the whole request stays inside the 1 KiB the authority reads. */
const MAX_NOTE_BYTES = 850;

/** What the reasons mean, for the choice in the window. */
export const REASON_TEXT: Record<ReportReason, string> = {
  malware: "Harmful code, or it tricks people",
  secret_leak: "Contains passwords, keys or private data",
  illegal: "Illegal content",
  child_safety: "Harms or sexualises children",
  spam: "Spam or empty",
  licence: "Shared without permission",
  impersonation: "Pretends to be from somebody else",
  other: "Something else",
};

/** What is wrong with the note, or null. The runtime checks it again. */
export function reportNoteProblem(note: string): string | null {
  const t = note.trim();
  // eslint-disable-next-line no-control-regex -- SECURITY: control characters are what is refused here (CWE-117).
  if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(t)) return "Write the note as one line of plain text.";
  if (t.length > MAX_REPORT_NOTE || new TextEncoder().encode(JSON.stringify(t)).length > MAX_NOTE_BYTES) return "The note is too long. Make it shorter.";
  return null;
}

/** The authority's answer. */
export interface ReportAnswer {
  /** False: this computer reported the item before. */
  counted: boolean;
  status: "open" | "revoked" | "dismissed";
}

/** Reads the answer about `cid`; null when it is not one. */
export function parseReport(v: unknown, cid: string): ReportAnswer | null {
  const o = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
  const status = (["open", "revoked", "dismissed"] as const).find((s) => s === o.status);
  return o.ok === true && o.cid === cid && typeof o.counted === "boolean" && status ? { counted: o.counted, status } : null;
}

/** What happens next, in words. */
export function reportText(a: ReportAnswer): string {
  if (a.status === "revoked") return "The moderators have already withdrawn this item. Get new listings to remove it here.";
  if (a.status === "dismissed") return "The moderators looked at this item before and left it in the community.";
  return a.counted ? "Your report is with the moderators of your hub." : "You reported this item before. The moderators have not decided yet.";
}

const SENTENCES: Record<string, string> = {
  no_authority: "Your hub settings name no authority, so there is nobody to report to. Its address and key are under \"Community hub\", as \"Revocation list\".",
  bad_reason: "Choose a reason first.",
  bad_note: "Write the note as one short line of plain text.",
  bad_report_answer: "The authority's answer could not be read, so NEXUS cannot tell whether your report arrived.",
  report_unavailable: "NEXUS could not send this. The log of the runtime on Home says more.",
};

/** A refusal in plain words. */
export function reportRefusal(error: string | null | undefined): string {
  // The desktop shell adds a sentence to every 404; the code stands in front of it.
  const e = cleanText(error, 300) ?? "";
  const code = e.split(/[ :(]/, 1)[0];
  if (Object.hasOwn(SENTENCES, code)) return SENTENCES[code];
  if (/^hub_refused:404/.test(e)) return "The authority of your hub does not take reports.";
  if (/^hub_refused:429/.test(e)) return "You have sent many reports today. Try again tomorrow.";
  if (/^hub_refused:507/.test(e)) return "The moderators' list is full. Try again later.";
  if (/^hub_(unreachable|timeout)/.test(e)) return "The authority of your hub did not answer. Nothing was reported.";
  return /^(hub_|offline mode is on|no hub is set)/.test(e) ? hubRefusal(e) : itemRefusal(error);
}
