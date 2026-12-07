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
import { sweepBody, type SweepReport } from "./retrieval";

/** Largest document the chat sends (the runtime's slice-set cap is 8 MiB). */
export const MAX_DOCUMENT_CHARS = 8 * 1024 * 1024;

/**
 * Body for `sweepRun`: the document cut into 1,500-character slices, the auto router on.
 * @returns the body or a readable error.
 */
export function documentSweepBody(model: string, question: string, document: string): Record<string, unknown> | { error: string } {
  if (document.length > MAX_DOCUMENT_CHARS) return { error: "The document is larger than 8 MiB." };
  return sweepBody(model, question, document, 1500, {}, undefined, { auto: true });
}

/** Chat reply text for a finished sweep. */
export function documentAnswerText(report: SweepReport, documentName: string): string {
  const read = `${report.slices_visited} of ${report.slices_total} parts of ${documentName || "the document"} read`;
  if (report.answer) {
    const a = report.answer;
    return `${a.text}\n\n> ${a.evidence}\n\nFound word for word in ${a.slice_id} (${read}${a.confirmed ? ", confirmed" : ""}).`;
  }
  if (report.unverified_candidate) {
    return `No grounded answer: the model suggested "${report.unverified_candidate}", but its quote was not found in the document, so it is not verified (${read}).`;
  }
  return `The document does not seem to answer this (${read}).`;
}
