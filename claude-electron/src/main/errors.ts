/**
 * File: claude-electron/src/main/errors.ts
 * Purpose: The shell's error type with the stable error codes of the bridge contract (claude-ui
 *          `bridge/types.ts` ErrorCode, plan section 4.6), and helpers that turn untrusted text into short, safe
 *          messages for the renderer.
 * Inputs: messages written by the shell, or text from a service reply (untrusted).
 * Outputs: BridgeError instances and sanitised strings.
 * Security:
 *  - Messages shown to the person never carry stack traces, file contents or internals (CWE-209, CWE-497,
 *    STIG APSC-DV-002570); anything unexpected becomes E_INTERNAL with generic text and the detail goes only to
 *    the redacted log.
 *  - Text from services is stripped of control characters and cut short, so it cannot forge log lines or flood
 *    the interface (CWE-117, CWE-400).
 * Dependencies: claude-ui shared redact (secrets in upstream errors are masked, CWE-532).
 */

import type { ErrorCode } from "../../../claude-ui/src/bridge/types.ts";
import { redact } from "../../../claude-ui/src/shared/redact.ts";
import { MAX_UPSTREAM_ERROR_CHARS } from "./limits.ts";

export type { ErrorCode };

/** An expected failure with a code the interface knows how to explain. */
export class BridgeError extends Error {
  readonly code: ErrorCode;
  readonly status?: number;
  constructor(code: ErrorCode, message: string, status?: number) {
    super(message);
    this.name = "BridgeError";
    this.code = code;
    this.status = status;
  }
}

/** Throws a BridgeError; reads well at call sites (`if (!ok) fail("E_BAD_REQUEST", "...")`). */
export function fail(code: ErrorCode, message: string, status?: number): never {
  throw new BridgeError(code, message, status);
}

/** Generic text for unexpected failures; the detail is logged, never shown (CWE-209). */
export const INTERNAL_MESSAGE = "NEXUS Desktop could not finish that. Details are in the app log.";

/**
 * Makes untrusted text safe to show: no control characters, secrets masked, at most `max` characters.
 * @param text any value; non-strings become "".
 * @param max longest result (default MAX_UPSTREAM_ERROR_CHARS).
 */
export function cleanText(text: unknown, max = MAX_UPSTREAM_ERROR_CHARS): string {
  if (typeof text !== "string") return "";
  // SECURITY: C0/C1 controls and line breaks are replaced, so a reply cannot fake extra log lines (CWE-117).
  const flat = text.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").replace(/\s{2,}/g, " ").trim();
  const masked = redact(flat);
  return masked.length > max ? `${masked.slice(0, max - 1)}…` : masked;
}

/** Converts any thrown value into a BridgeError, hiding unexpected detail. */
export function toBridgeError(error: unknown): BridgeError {
  if (error instanceof BridgeError) return error;
  return new BridgeError("E_INTERNAL", INTERNAL_MESSAGE);
}
