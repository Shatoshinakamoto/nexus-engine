/**
 * File: claude-ui/src/lib/usageLimit.ts
 * Purpose: SHP-15, the typed usage limit of a model provider as the window keeps it (from chat events and answers of a
 *          connection; typed by core/src/usage_limit.rs), shown by components/UsageLimitNote.tsx.
 * Security: data from the shell is taken only in its exact shape, defence in depth (CWE-20).
 */

export interface UsageLimit {
  code: string;
  /** Seconds until a new try makes sense, when the provider said so. */
  retryAfter: number | null;
}

/** Keeps a limit only in the shape the shell sends; anything else is no limit. */
export function cleanLimit(v: unknown): UsageLimit | null {
  const o = v as { code?: unknown; retryAfter?: unknown } | null;
  if (!o || typeof o !== "object" || typeof o.code !== "string" || !/^[a-z_]{1,40}$/.test(o.code)) return null;
  const n = o.retryAfter;
  return { code: o.code, retryAfter: typeof n === "number" && Number.isInteger(n) && n > 0 && n <= 366 * 86_400 ? n : null };
}
