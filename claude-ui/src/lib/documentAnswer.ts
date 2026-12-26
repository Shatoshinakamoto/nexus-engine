/**
 * File: claude-ui/src/lib/documentAnswer.ts
 * Purpose: SWP-C7 "Answer from a document" in Chat: builds the `sweepRun` body for a document and a question (the
 *          rule router picks the sweep mode unless the person chose one), and turns the sweep report into the
 *          chat reply text, saying plainly whether the answer is grounded (quote found word for word) or not.
 * Inputs: document text and question from the person (untrusted); the runtime's sweep report (untrusted text).
 * Outputs: a request body with allow-listed keys only, and a plain-text reply.
 * Security: CWE-20 (sizes and model name checked here and again in the runtime), CWE-79 (plain text; rendered by
 *           lib/markdown.tsx as React nodes), honest labelling (an unverified suggestion is never shown as an answer).
 * Dependencies: lib/retrieval.ts.
 */
import { MAX_SWEEP_SLICES, MAX_SWEEP_TEXT_BYTES, sweepBody, sweepTextTooLong, type SweepReport } from "./retrieval";

/** Largest document the chat sends (the runtime's slice-set cap is 8 MiB). */
export const MAX_DOCUMENT_CHARS = MAX_SWEEP_TEXT_BYTES;

/**
 * Slice size for a document: 1,500 characters, or larger when the document would make more slices than one sweep takes.
 * The runtime never cuts a slice before two thirds of its size, so this size always fits (same rule as its own default).
 */
export function documentSliceChars(document: string): number {
  return Math.max(1500, Math.ceil((document.length * 3) / (2 * MAX_SWEEP_SLICES)) + 1);
}

/**
 * Body for `sweepRun`: the document cut into slices, the auto router on.
 * @returns the body or a readable error.
 */
export function documentSweepBody(model: string, question: string, document: string): Record<string, unknown> | { error: string } {
  if (sweepTextTooLong(document)) return { error: "The document is too large. At most 8 MiB fit, and line breaks and quotes count twice." };
  return sweepBody(model, question, document, documentSliceChars(document), {}, undefined, { auto: true });
}

/** Chat reply text for a finished sweep. */
export function documentAnswerText(report: SweepReport, documentName: string): string {
  const read = `${report.slices_visited} of ${report.slices_total} parts of ${documentName || "the document"} read`;
  if (report.answer) {
    const a = report.answer;
    return `${a.text}\n\n> ${a.evidence}\n\nFound word for word in ${a.slice_id} (${read}${a.confirmed ? ", confirmed" : ""}).`;
  }
  // The sweep has a cycle limit. An answer may then stand in a part nobody read, so "not found" would claim too much.
  const unread = report.stopped_early ? " The reading stopped at its limit, so the answer may be in a part that was not read." : "";
  if (report.unverified_candidate) {
    return `No grounded answer: the model suggested "${report.unverified_candidate}", but its quote was not found in the document, so it is not verified (${read}).${unread}`;
  }
  if (unread) return `No answer in the parts that were read (${read}).${unread}`;
  return `The document does not seem to answer this (${read}).`;
}

/* ------------------------------------------------------------ document drop extraction (DR-35) */

export interface DocumentExtractionProgress {
  fileName: string;
  totalPages: number;
  extractedPages: number;
  unreadablePages: readonly number[];
  scannedPages: readonly number[];
  ocrCapabilityAvailable: boolean;
}

/**
 * `DR-35`: Summarizes extraction progress for a document dropped into chat, including a plain note
 * for unreadable pages and automatic OCR status when text recognition is available.
 */
export function summarizeDocumentExtraction(p: DocumentExtractionProgress): {
  progressPct: number;
  ocrAutoTriggered: boolean;
  note: string;
} {
  const total = Math.max(1, p.totalPages);
  const progressPct = Math.min(100, Math.round((Math.max(0, p.extractedPages) / total) * 100));
  const ocrAutoTriggered = p.scannedPages.length > 0 && p.ocrCapabilityAvailable;
  const parts = [`Extracted ${p.extractedPages} of ${p.totalPages} pages from ${p.fileName || "document"} (${progressPct}%).`];
  if (p.unreadablePages.length > 0) {
    parts.push(`Could not read page(s): ${p.unreadablePages.join(", ")}.`);
  }
  if (p.scannedPages.length > 0) {
    parts.push(
      ocrAutoTriggered
        ? `Recognising ${p.scannedPages.length} scanned page(s) automatically with OCR.`
        : `${p.scannedPages.length} scanned page(s) need a text-recognition (OCR) model to read.`,
    );
  }
  return { progressPct, ocrAutoTriggered, note: parts.join(" ") };
}

